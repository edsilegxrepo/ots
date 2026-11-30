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
	filePermUserOnly    = 0o600
	fileRetryAttempts   = 5
	fileRetryBaseDelay  = 10 * time.Millisecond
)

// LocalAuthenticator manages local user accounts stored in users.yaml.
type LocalAuthenticator struct {
	usersFilePath string
	lastModTime   time.Time
	lock          sync.RWMutex
	directory     UserDirectory
}

var (
	// ErrInvalidCredentials is returned when username or password authentication fails.
	ErrInvalidCredentials = errors.New("invalid username or password")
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

// AddUser adds or updates a user in the local directory.
func (la *LocalAuthenticator) AddUser(rec UserRecord) error {
	la.lock.Lock()
	defer la.lock.Unlock()

	if rec.Provider == "" {
		rec.Provider = "local"
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now()
	}

	found := false
	for i, u := range la.directory.Users {
		if strings.EqualFold(u.Username, rec.Username) {
			la.directory.Users[i] = rec
			found = true
			break
		}
	}

	if !found {
		la.directory.Users = append(la.directory.Users, rec)
	}

	return nil
}

// reloadIfNeeded/lookupUserCopy/loadUsers* placed after exported methods below for funcorder compliance.

// AuthenticateBasic parses and verifies HTTP Basic Auth credentials against local users.yaml directory.
func (la *LocalAuthenticator) AuthenticateBasic(r *http.Request) (*UserIdentity, error) {
	username, password, ok := r.BasicAuth()
	if !ok || username == "" {
		return nil, ErrInvalidCredentials
	}

	if err := la.reloadIfNeeded(); err != nil {
		return nil, fmt.Errorf("reloading users directory: %w", err)
	}

	// Copy record under RLock and execute CPU/memory-heavy Argon2id verification lock-free
	u, found := la.lookupUserCopy(username)
	if !found {
		return nil, ErrUserNotFound
	}
	if u.Disabled {
		return nil, ErrUserDisabled
	}

	// Fail closed: reject accounts without local provider/password hash or empty credentials.
	if u.Provider != "" && !strings.EqualFold(u.Provider, "local") {
		return nil, ErrInvalidCredentials
	}
	if password == "" || u.Hash == "" || !VerifyPassword(password, u.Hash) {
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

// DeleteUser removes a user from the local directory atomically.
func (la *LocalAuthenticator) DeleteUser(username string) error {
	la.lock.Lock()

	newUsers := make([]UserRecord, 0, len(la.directory.Users))
	found := false
	for _, u := range la.directory.Users {
		if strings.EqualFold(u.Username, username) {
			found = true
			continue
		}
		newUsers = append(newUsers, u)
	}

	if !found {
		la.lock.Unlock()
		return ErrUserNotFound
	}

	la.directory.Users = newUsers
	la.lock.Unlock()

	return la.SaveUsers()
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

// LoadUsers reads and parses users.yaml from disk.
func (la *LocalAuthenticator) LoadUsers() error {
	la.lock.Lock()
	defer la.lock.Unlock()
	return la.loadUsersLocked()
}

// SaveUsers persists the current UserDirectory atomically to disk.
func (la *LocalAuthenticator) SaveUsers() error {
	la.lock.Lock()
	defer la.lock.Unlock()

	if la.usersFilePath == "" {
		return errors.New("no usersFilePath configured")
	}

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
	}

	return nil
}

func (la *LocalAuthenticator) loadUsersLocked() error {
	if la.usersFilePath == "" {
		la.directory = UserDirectory{}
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

	la.directory = dir
	la.lastModTime = info.ModTime()
	return nil
}

func (la *LocalAuthenticator) loadUsersWithRetryLocked() error {
	return retryFileOp(la.loadUsersLocked)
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

// reloadIfNeeded refreshes the in-memory directory only when usersFilePath mtime advances.
func (la *LocalAuthenticator) reloadIfNeeded() error {
	if la.usersFilePath == "" {
		return nil
	}

	la.lock.RLock()
	lastMod := la.lastModTime
	la.lock.RUnlock()

	info, err := os.Stat(la.usersFilePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat users file: %w", err)
	}
	if !info.ModTime().After(lastMod) {
		return nil
	}

	la.lock.Lock()
	defer la.lock.Unlock()

	info, err = os.Stat(la.usersFilePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat users file: %w", err)
	}
	if !info.ModTime().After(la.lastModTime) {
		return nil
	}

	return la.loadUsersWithRetryLocked()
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
