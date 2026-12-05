package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"gopkg.in/yaml.v3"
)

const (
	argonMemory         = 64 * 1024 // 64 MB
	argonIterations     = 3
	argonParallelism    = 4
	argonSaltLen        = 16
	argonKeyLen         = 32
	argonHashPartsCount = 6
	argonParamsPartIdx  = 3
	argonSaltPartIdx    = 4
	argonHashPartIdx    = 5
	minArgonMemory      = 8 * 1024   // 8 MiB floor
	maxArgonMemory      = 512 * 1024 // 512 MiB cap against OOM DoS
	minArgonIterations  = 1
	maxArgonIterations  = 20
	minArgonParallelism = 1
	maxArgonParallelism = 16
	minSaltLen          = 8
	maxSaltLen          = 128
	minDecodedHashLen   = 16
	maxDecodedHashLen   = 1024
	maxPasswordBytes    = 1024
	// MaxPasswordBytes defines the maximum accepted plaintext password length for Argon2id hashing.
	MaxPasswordBytes   = maxPasswordBytes
	filePermUserOnly   = 0o600
	fileRetryAttempts  = 5
	fileRetryBaseDelay = 10 * time.Millisecond
	dummyArgon2idHash  = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHR2YWx1ZTEyMw$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" //#nosec:G101 // Constant dummy hash for timing equalization
)

// LocalAuthenticator manages local user accounts stored in users.yaml.
type LocalAuthenticator struct {
	usersFilePath string
	lastModTime   time.Time
	lastSize      int64
	lock          sync.RWMutex
	directory     UserDirectory
}

var (
	// ErrInvalidCredentials is returned when username or password authentication fails.
	ErrInvalidCredentials = errors.New("invalid username or password")
	// ErrNonLocalUserHash is returned when a non-local users.yaml account stores a local password hash.
	ErrNonLocalUserHash = errors.New("non-local user account must not carry a local password hash")
	// ErrUserDisabled is returned when the user account is flagged as disabled.
	ErrUserDisabled = errors.New("user account is disabled")
	// ErrUserNotFound is returned when the specified user account does not exist.
	ErrUserNotFound = errors.New("user account not found")
)

// NewLocalAuthenticator creates a new local authenticator backed by users.yaml.
func NewLocalAuthenticator(usersFilePath string) (*LocalAuthenticator, error) {
	la := &LocalAuthenticator{
		usersFilePath: usersFilePath,
	}

	if usersFilePath != "" {
		if err := la.LoadUsers(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("failed to load users file '%s': %w", usersFilePath, err)
		}
	}

	return la, nil
}

// AddUser adds or updates a user in the in-memory local directory.
func (la *LocalAuthenticator) AddUser(rec UserRecord) error {
	la.lock.Lock()
	defer la.lock.Unlock()

	la.directory = UpsertUser(la.directory, rec)
	return nil
}

// reloadIfNeeded/lookupUserCopy/loadUsers* placed after exported methods below for funcorder compliance.

// AuthenticateBasic parses and verifies HTTP Basic Auth credentials against local users.yaml directory.
func (la *LocalAuthenticator) AuthenticateBasic(r *http.Request) (*UserIdentity, error) {
	username, password, ok := r.BasicAuth()
	if !ok || username == "" {
		return nil, ErrInvalidCredentials
	}
	return la.AuthenticateCredentials(username, password)
}

// AuthenticateCredentials validates raw username/password credentials against users.yaml.
func (la *LocalAuthenticator) AuthenticateCredentials(username, password string) (*UserIdentity, error) {
	if username == "" || password == "" || len(password) > maxPasswordBytes {
		return nil, ErrInvalidCredentials
	}

	u, err := la.lookupActiveLocalUser(username)
	if err != nil {
		if errors.Is(err, ErrUserNotFound) || errors.Is(err, ErrUserDisabled) || errors.Is(err, ErrInvalidCredentials) {
			_ = VerifyPassword(password, dummyArgon2idHash)
		}
		return nil, err
	}
	if u.Hash == "" {
		_ = VerifyPassword(password, dummyArgon2idHash)
		return nil, ErrInvalidCredentials
	}
	if !VerifyPassword(password, u.Hash) {
		return nil, ErrInvalidCredentials
	}

	return &UserIdentity{
		Username: u.Username,
		Email:    u.Email,
		Groups:   u.Groups,
		Provider: "local",
		AuthTime: time.Now(),
	}, nil
}

// DeleteUser removes a user from the local directory atomically under cross-process file lock.
func (la *LocalAuthenticator) DeleteUser(username string) error {
	return la.UpdateUsers(func(dir UserDirectory) (UserDirectory, error) {
		newUsers := make([]UserRecord, 0, len(dir.Users))
		found := false
		for _, u := range dir.Users {
			if strings.EqualFold(u.Username, username) {
				found = true
				continue
			}
			newUsers = append(newUsers, u)
		}
		if !found {
			return dir, ErrUserNotFound
		}
		dir.Users = newUsers
		return dir, nil
	})
}

// ListUsers returns a copy of all user records in directory.
func (la *LocalAuthenticator) ListUsers() []UserRecord {
	la.lock.RLock()
	defer la.lock.RUnlock()

	result := make([]UserRecord, len(la.directory.Users))
	copy(result, la.directory.Users)
	for i := range result {
		result[i].Groups = slices.Clone(result[i].Groups)
	}
	return result
}

// LoadUsers reads and parses users.yaml from disk with transient file-operation retries.
func (la *LocalAuthenticator) LoadUsers() error {
	la.lock.Lock()
	defer la.lock.Unlock()
	return la.loadUsersWithRetryLocked()
}

// LookupActiveUser reloads users.yaml if modified and returns the enrolled account record
// across all configured providers if it exists and is not disabled.
func (la *LocalAuthenticator) LookupActiveUser(username string) (UserRecord, error) {
	if strings.TrimSpace(username) == "" {
		return UserRecord{}, ErrInvalidCredentials
	}
	if err := la.reloadIfNeeded(); err != nil {
		return UserRecord{}, fmt.Errorf("reloading users directory: %w", err)
	}
	u, found := la.lookupUserCopy(username)
	if !found {
		return UserRecord{}, ErrUserNotFound
	}
	if u.Disabled {
		return UserRecord{}, ErrUserDisabled
	}
	return u, nil
}

// LookupUserRecord reloads users.yaml if modified and returns the enrolled account record
// regardless of disabled state so callers can attribute provider-bound audit events accurately.
func (la *LocalAuthenticator) LookupUserRecord(username string) (UserRecord, bool, error) {
	if strings.TrimSpace(username) == "" {
		return UserRecord{}, false, ErrInvalidCredentials
	}
	if err := la.reloadIfNeeded(); err != nil {
		return UserRecord{}, false, fmt.Errorf("reloading users directory: %w", err)
	}
	u, found := la.lookupUserCopy(username)
	return u, found, nil
}

// ResolveActiveIdentity reloads users.yaml if modified and returns the current active identity across all providers.
func (la *LocalAuthenticator) ResolveActiveIdentity(username string) (*UserIdentity, error) {
	if username == "" {
		return nil, ErrInvalidCredentials
	}
	u, err := la.LookupActiveUser(username)
	if err != nil {
		return nil, err
	}

	return &UserIdentity{
		Username: u.Username,
		Email:    u.Email,
		Groups:   u.Groups,
		Provider: NormalizeProvider(u.Provider),
		AuthTime: time.Now(),
	}, nil
}

// SaveUsers persists the current UserDirectory atomically to disk under a cross-process file lock.
func (la *LocalAuthenticator) SaveUsers() error {
	la.lock.Lock()
	defer la.lock.Unlock()

	if la.usersFilePath == "" {
		return errors.New("no usersFilePath configured")
	}
	return la.withUserFileLock(la.saveDirectoryLocked)
}

// UpdateUsers acquires an exclusive cross-process file lock, reloads the latest directory,
// applies mutator, and persists the updated users directory atomically.
func (la *LocalAuthenticator) UpdateUsers(mutator func(UserDirectory) (UserDirectory, error)) error {
	la.lock.Lock()
	defer la.lock.Unlock()

	if la.usersFilePath == "" {
		return errors.New("no usersFilePath configured")
	}
	return la.withUserFileLock(func() error {
		if err := la.loadUsersWithRetryLocked(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		prevDir := UserDirectory{Users: slices.Clone(la.directory.Users)}
		for i := range prevDir.Users {
			prevDir.Users[i].Groups = slices.Clone(prevDir.Users[i].Groups)
		}
		candidateDir := UserDirectory{Users: slices.Clone(la.directory.Users)}
		for i := range candidateDir.Users {
			candidateDir.Users[i].Groups = slices.Clone(candidateDir.Users[i].Groups)
		}
		updated, err := mutator(candidateDir)
		if err != nil {
			return err
		}
		la.directory = updated
		if err := la.saveDirectoryLocked(); err != nil {
			la.directory = prevDir
			return err
		}
		return nil
	})
}

func (la *LocalAuthenticator) loadUsersLocked() error {
	if la.usersFilePath == "" {
		la.directory = UserDirectory{}
		la.lastModTime = time.Time{}
		la.lastSize = 0
		return nil
	}

	info, err := os.Stat(la.usersFilePath)
	if err != nil {
		return fmt.Errorf("stat users file: %w", err)
	}

	data, err := os.ReadFile(la.usersFilePath)
	if err != nil {
		return fmt.Errorf("read users file: %w", err)
	}

	var dir UserDirectory
	if err := yaml.Unmarshal(data, &dir); err != nil {
		return fmt.Errorf("yaml parse error in users file: %w", err)
	}

	for i := range dir.Users {
		provider := NormalizeProvider(dir.Users[i].Provider)
		if !IsValidProvider(provider) {
			return fmt.Errorf("invalid provider %q for user %q in users file", dir.Users[i].Provider, dir.Users[i].Username)
		}
		if provider != "local" && strings.TrimSpace(dir.Users[i].Hash) != "" {
			return fmt.Errorf("%w: user %q (%s)", ErrNonLocalUserHash, dir.Users[i].Username, provider)
		}
		dir.Users[i].Provider = provider
	}

	la.directory = dir
	la.lastModTime = info.ModTime()
	la.lastSize = info.Size()
	return nil
}

func (la *LocalAuthenticator) loadUsersWithRetryLocked() error {
	return retryFileOp(la.loadUsersLocked)
}

func (la *LocalAuthenticator) lookupActiveLocalUser(username string) (UserRecord, error) {
	u, err := la.LookupActiveUser(username)
	if err != nil {
		return UserRecord{}, err
	}
	if NormalizeProvider(u.Provider) != "local" {
		return UserRecord{}, ErrInvalidCredentials
	}
	return u, nil
}

func (la *LocalAuthenticator) lookupUserCopy(username string) (UserRecord, bool) {
	la.lock.RLock()
	defer la.lock.RUnlock()

	for _, u := range la.directory.Users {
		if strings.EqualFold(u.Username, username) {
			copied := u
			copied.Groups = slices.Clone(u.Groups)
			return copied, true
		}
	}
	return UserRecord{}, false
}

// reloadIfNeeded refreshes the in-memory directory when usersFilePath mtime/size changes or clears it if removed.
func (la *LocalAuthenticator) reloadIfNeeded() error {
	if la.usersFilePath == "" {
		return nil
	}

	la.lock.RLock()
	lastMod := la.lastModTime
	lastSize := la.lastSize
	la.lock.RUnlock()

	info, err := os.Stat(la.usersFilePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if lastMod.IsZero() {
				return nil
			}
			la.lock.Lock()
			if !la.lastModTime.IsZero() {
				if _, statErr := os.Stat(la.usersFilePath); errors.Is(statErr, os.ErrNotExist) {
					la.directory = UserDirectory{}
					la.lastModTime = time.Time{}
					la.lastSize = 0
				}
			}
			la.lock.Unlock()
			return nil
		}
		return fmt.Errorf("stat users file: %w", err)
	}
	if info.ModTime().Equal(lastMod) && info.Size() == lastSize {
		return nil
	}

	la.lock.Lock()
	defer la.lock.Unlock()

	info, err = os.Stat(la.usersFilePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if !la.lastModTime.IsZero() {
				la.directory = UserDirectory{}
				la.lastModTime = time.Time{}
				la.lastSize = 0
			}
			return nil
		}
		return fmt.Errorf("stat users file: %w", err)
	}
	if info.ModTime().Equal(la.lastModTime) && info.Size() == la.lastSize {
		return nil
	}

	return la.loadUsersWithRetryLocked()
}

func (la *LocalAuthenticator) saveDirectoryLocked() error {
	data, err := yaml.Marshal(&la.directory)
	if err != nil {
		return fmt.Errorf("failed to marshal user directory: %w", err)
	}

	tmp, err := os.CreateTemp(filepath.Dir(la.usersFilePath), ".users-*.yaml.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temp user file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to write temp user file: %w", err)
	}
	if err := tmp.Chmod(filePermUserOnly); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to chmod temp user file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed to close temp user file: %w", err)
	}

	if err := retryFileOp(func() error { return os.Rename(tmpPath, la.usersFilePath) }); err != nil {
		return fmt.Errorf("failed to replace users file: %w", err)
	}
	cleanup = false

	if info, err := os.Stat(la.usersFilePath); err == nil {
		la.lastModTime = info.ModTime()
		la.lastSize = info.Size()
	}
	return nil
}

func (la *LocalAuthenticator) withUserFileLock(fn func() error) error {
	lockPath := la.usersFilePath + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, filePermUserOnly) //#nosec:G304 -- Sibling lockfile for configured usersFilePath
	if err != nil {
		return fmt.Errorf("opening users lock file: %w", err)
	}
	defer func() { _ = f.Close() }()

	if err := lockFileExclusive(f); err != nil {
		return err
	}
	defer func() { _ = unlockFileExclusive(f) }()

	return fn()
}

// EqualizePasswordTiming performs constant-time dummy Argon2id work when non-local or missing accounts
// are submitted over password login endpoints so response latency does not leak account existence.
func EqualizePasswordTiming(password string) {
	if password != "" {
		_ = VerifyPassword(password, dummyArgon2idHash)
	}
}

// HashPassword generates an OWASP-compliant Argon2id hash string for a plaintext password.
func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("failed to generate random salt: %w", err)
	}

	hash := argon2.IDKey([]byte(password), salt, argonIterations, argonMemory, argonParallelism, argonKeyLen)

	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)

	encoded := fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonIterations, argonParallelism, b64Salt, b64Hash)

	return encoded, nil
}

// IsValidProvider reports whether p is a supported OTS authentication provider name.
func IsValidProvider(p string) bool {
	switch NormalizeProvider(p) {
	case "local", "forwardauth", "oidc", "ldap":
		return true
	default:
		return false
	}
}

// NormalizeProvider trims, lowercases, and defaults empty provider values to "local".
func NormalizeProvider(p string) string {
	trimmed := strings.ToLower(strings.TrimSpace(p))
	if trimmed == "" {
		return "local"
	}
	return trimmed
}

// UpsertUser inserts or updates a UserRecord inside dir (case-insensitive username match).
func UpsertUser(dir UserDirectory, rec UserRecord) UserDirectory {
	if rec.Provider == "" {
		rec.Provider = "local"
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now()
	}

	for i, u := range dir.Users {
		if strings.EqualFold(u.Username, rec.Username) {
			dir.Users[i] = rec
			return dir
		}
	}

	dir.Users = append(dir.Users, rec)
	return dir
}

// VerifyPassword checks if a plaintext password matches an encoded Argon2id hash.
func VerifyPassword(password, encodedHash string) bool {
	salt, decodedHash, memory, iterations, parallelism, ok := parseArgon2Hash(encodedHash)
	if !ok {
		return false
	}

	// #nosec G115 -- Length of decoded hash is explicitly bounded <= 1024 bytes inside parseArgon2Hash
	calculatedHash := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, uint32(len(decodedHash)))

	return subtle.ConstantTimeCompare(decodedHash, calculatedHash) == 1
}

func retryFileOp(op func() error) error {
	var err error
	delay := fileRetryBaseDelay
	for attempt := range fileRetryAttempts {
		if err = op(); err == nil {
			return nil
		}
		if attempt < fileRetryAttempts-1 {
			time.Sleep(delay)
			delay *= 2
		}
	}
	return err
}

func decodeB64(s string) ([]byte, error) {
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("base64 decode: %w", err)
	}
	return b, nil
}

func validArgon2CostParams(memory, iterations uint32, parallelism uint8) bool {
	return memory >= minArgonMemory && memory <= maxArgonMemory &&
		iterations >= minArgonIterations && iterations <= maxArgonIterations &&
		parallelism >= minArgonParallelism && parallelism <= maxArgonParallelism
}

func parseArgon2Hash(encodedHash string) (salt, decodedHash []byte, memory, iterations uint32, parallelism uint8, ok bool) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != argonHashPartsCount || parts[1] != "argon2id" {
		return nil, nil, 0, 0, 0, false
	}

	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return nil, nil, 0, 0, 0, false
	}

	if _, err := fmt.Sscanf(parts[argonParamsPartIdx], "m=%d,t=%d,p=%d", &memory, &iterations, &parallelism); err != nil ||
		!validArgon2CostParams(memory, iterations, parallelism) {
		return nil, nil, 0, 0, 0, false
	}

	salt, err := decodeB64(parts[argonSaltPartIdx])
	if err != nil || len(salt) < minSaltLen || len(salt) > maxSaltLen {
		return nil, nil, 0, 0, 0, false
	}

	decodedHash, err = decodeB64(parts[argonHashPartIdx])
	if err != nil || len(decodedHash) < minDecodedHashLen || len(decodedHash) > maxDecodedHashLen {
		return nil, nil, 0, 0, 0, false
	}

	return salt, decodedHash, memory, iterations, parallelism, true
}
