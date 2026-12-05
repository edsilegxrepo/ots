// Package secsecrets wraps github.com/edsilegxrepo/secretprotector/pkg/libsecsecrets
// to resolve local OTS configuration and environment secrets uniformly without retaining
// master keys or decrypted temporary byte buffers in memory.
package secsecrets

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/edsilegxrepo/secretprotector/pkg/libsecsecrets"
)

const (
	// DefaultKeyEnv is the default environment variable holding the SecretProtector master key.
	DefaultKeyEnv = libsecsecrets.DefaultKeyEnv
	// KeyFileEnv is the environment variable pointing to the SecretProtector master key file.
	KeyFileEnv = "SECRETPROTECTOR_KEY_FILE"
	// StrictEnv enables strict encrypted-secret enforcement when set to true.
	StrictEnv = "SECRETPROTECTOR_STRICT"
	// EncryptedPrefix is the canonical AES-256-GCM ciphertext prefix.
	EncryptedPrefix = libsecsecrets.EncryptedPrefix

	minVersionHeaderLen = 5
)

type (
	// FieldTarget associates a human-safe configuration field label with a mutable string or byte-slice pointer.
	// When both Value and BytesValue are set, ResolveFields reads raw input from Value, clears Value, and stores
	// resolved secret bytes in BytesValue so decrypted ciphertexts avoid string heap allocations.
	FieldTarget struct {
		Name       string
		Value      *string
		BytesValue *[]byte
	}

	// Options controls master key lookup and strict encrypted-secret policy for startup secret unwrapping.
	Options struct {
		MasterKeyFile     string
		ExplicitKeyFile   bool
		SuppressEnvKeyRef bool
		RequireEncrypted  bool
	}
)

var (
	// ErrEncryptedRedisURL indicates an unsupported v1:gcm: ciphertext embedded inside REDIS_URL.
	ErrEncryptedRedisURL = errors.New("v1:gcm: ciphertexts inside REDIS_URL are unsupported; move secrets to REDIS_PASSWORD or REDIS_SENTINEL_PASSWORD")
	// ErrPlaintextSecret indicates a non-empty secret lacking the v1:gcm: prefix when encryption is required.
	ErrPlaintextSecret = errors.New("plaintext secret rejected: v1:gcm: encryption is required")
)

// DecryptBytes unwraps a single raw secret value into a caller-managed byte slice.
// Plaintext values pass through unchanged unless opts.RequireEncrypted is set.
func DecryptBytes(ctx context.Context, raw string, opts Options, masterKey []byte) ([]byte, error) {
	if raw == "" {
		return nil, nil
	}

	if !IsCiphertext(raw) {
		if opts.RequireEncrypted {
			return nil, ErrPlaintextSecret
		}
		return []byte(raw), nil
	}

	resolvedKey := masterKey
	if len(resolvedKey) == 0 {
		var err error
		resolvedKey, err = ResolveMasterKey(ctx, opts)
		if err != nil {
			return nil, err
		}
		defer ZeroBuffer(resolvedKey)
	}

	plain, err := libsecsecrets.DecryptBytes(ctx, []byte(strings.TrimSpace(raw)), resolvedKey)
	if err != nil {
		return nil, fmt.Errorf("decrypting v1:gcm: secret: %w", err)
	}
	return plain, nil
}

// DecryptString unwraps a raw secret value into a string and zeroes the temporary plaintext buffer.
func DecryptString(ctx context.Context, raw string, opts Options, masterKey []byte) (string, error) {
	if raw == "" {
		return "", nil
	}
	plain, err := DecryptBytes(ctx, raw, opts, masterKey)
	if err != nil {
		return "", err
	}
	defer ZeroBuffer(plain)
	return string(plain), nil
}

// IsCiphertext reports whether raw begins with v1:gcm: or any structured v<N>:<alg>: SecretProtector header
// (ignoring surrounding whitespace), including truncated "v1:gcm:" prefixes so malformed values fail closed.
func IsCiphertext(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if libsecsecrets.IsEncrypted(trimmed) || strings.HasPrefix(trimmed, EncryptedPrefix) {
		return true
	}
	return hasStructuredVersionHeader(trimmed)
}

func hasStructuredVersionHeader(s string) bool {
	if len(s) < minVersionHeaderLen || s[0] != 'v' {
		return false
	}
	i := 1
	digits := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		digits++
		i++
	}
	if digits == 0 || i >= len(s) || s[i] != ':' {
		return false
	}
	i++
	algChars := 0
	for i < len(s) && (isASCIIAlphaNum(s[i]) || s[i] == '_' || s[i] == '-') {
		algChars++
		i++
	}
	return algChars > 0 && i < len(s) && s[i] == ':'
}

func isASCIIAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// ResolveFields validates and decrypts all non-empty named FieldTargets in place using a single
// ephemerally resolved master key that is scrubbed before returning.
func ResolveFields(ctx context.Context, opts Options, targets []FieldTarget) error {
	if len(targets) == 0 {
		return nil
	}

	var (
		masterKey []byte
		keyLoaded bool
	)
	defer func() {
		if len(masterKey) > 0 {
			ZeroBuffer(masterKey)
		}
	}()

	for _, target := range targets {
		raw, ok := readTargetRaw(target)
		if !ok {
			continue
		}
		if !IsCiphertext(raw) {
			if opts.RequireEncrypted {
				return fmt.Errorf("%s: %w", target.Name, ErrPlaintextSecret)
			}
			if target.BytesValue != nil {
				*target.BytesValue = []byte(raw)
			}
			continue
		}
		if !keyLoaded {
			var err error
			masterKey, err = ResolveMasterKey(ctx, opts)
			if err != nil {
				return fmt.Errorf("%s: %w", target.Name, err)
			}
			keyLoaded = true
		}
		plain, err := DecryptBytes(ctx, raw, opts, masterKey)
		if err != nil {
			return fmt.Errorf("%s: %w", target.Name, err)
		}
		assignTargetPlaintext(target, plain)
	}

	return nil
}

func readTargetRaw(target FieldTarget) (string, bool) {
	if target.Value == nil || *target.Value == "" {
		return "", false
	}
	raw := *target.Value
	if target.BytesValue != nil {
		*target.Value = ""
	}
	return raw, true
}

func assignTargetPlaintext(target FieldTarget, plain []byte) {
	if target.BytesValue != nil {
		*target.BytesValue = plain
		return
	}
	*target.Value = string(plain)
	ZeroBuffer(plain)
}

// ResolveMasterKey loads and validates the 32-byte SecretProtector master key using OS security guards.
// Explicit key-file flags or SECRETPROTECTOR_KEY_FILE take precedence over ambient SECRETPROTECTOR_MASTER_KEY;
// config-file key paths act as fallback after the environment variable.
func ResolveMasterKey(ctx context.Context, opts Options) ([]byte, error) {
	keyFile := strings.TrimSpace(opts.MasterKeyFile)
	explicit := opts.ExplicitKeyFile
	if keyFile == "" && !opts.SuppressEnvKeyRef {
		if envPath := strings.TrimSpace(os.Getenv(KeyFileEnv)); envPath != "" {
			keyFile = envPath
			explicit = true
		}
	}

	envName := DefaultKeyEnv
	if explicit && keyFile != "" {
		envName = ""
	}

	key, err := libsecsecrets.ResolveKey(ctx, "", envName, keyFile)
	if err != nil {
		return nil, fmt.Errorf("resolving secretprotector master key: %w", err)
	}
	return key, nil
}

// ZeroBuffer overwrites b with zeros to limit in-memory exposure of key or secret material.
func ZeroBuffer(b []byte) {
	libsecsecrets.ZeroBuffer(b)
}
