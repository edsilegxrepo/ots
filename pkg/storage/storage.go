// Package storage defines the pluggable storage interface and UUID generation.
package storage

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"strings"
	"time"
)

const (
	binaryEntryMagic     = byte(0x02)
	binaryEntryHeaderLen = 5

	uuidTimeHiVersionByte = 6
	uuidClockSeqHiByte    = 8
	uuidTimeMidEndByte    = 4
	uuidNodeStartByte     = 10
	uuidLowNibbleMask     = 0x0f
	uuidVariantMask       = 0x3f
	uuidVersion4Bits      = 0x40
	uuidRFC4122Bits       = 0x80
	minWindowsDriveLen    = 3
)

type (
	// Storage is the interface to implement in each storage provider
	Storage interface {
		// Count returns the number of stored secrets
		Count() (int64, error)
		// Create inserts a raw binary secret blob with total allowed reads and returns its ID
		Create(payload []byte, expireIn time.Duration, reads int) (string, error)
		// ReadAndDestroy returns raw binary secret payload, decrements remaining reads, and destroys entry when reads <= 0
		ReadAndDestroy(id string) (payload []byte, readsRemaining int, err error)
		// Purge immediately destroys a secret entry in a single atomic operation without looping decrements
		Purge(id string) (payload []byte, err error)
		// Type returns the canonical storage backend identifier (e.g. "memory", "sqlite", "badger", "redis", "memcached")
		Type() string
	}

	// ByteSizeProvider is optionally implemented by backends able to report total live non-expired payload bytes.
	ByteSizeProvider interface {
		// StorageBytes returns the total live non-expired payload size stored in bytes.
		StorageBytes() (int64, error)
	}

	// PingChecker is optionally implemented by backends supporting connection/liveness verification.
	PingChecker interface {
		// Ping verifies connectivity to the backing storage engine.
		Ping() error
	}

	// HashPurger is optionally implemented by backends supporting emergency secret purge by lowercase SHA-256 secret ID digest.
	HashPurger interface {
		// PurgeByHash destroys an active secret matching the supplied SHA-256 hex ID digest.
		PurgeByHash(idHash string) (payload []byte, err error)
	}
)

// ErrSecretNotFound is a generic error to be returned when a secret
// does not exist in the backend. It will then be handled by API.
var ErrSecretNotFound = errors.New("secret not found")

// EncodeBinaryEntry packs reads_remaining (uint32 BE) and raw payload bytes into a compact 5-byte-prefixed frame.
func EncodeBinaryEntry(reads int, payload []byte) []byte {
	normalized := max(0, min(NormalizeReads(reads), math.MaxUint32))
	buf := make([]byte, binaryEntryHeaderLen+len(payload))
	buf[0] = binaryEntryMagic
	binary.BigEndian.PutUint32(buf[1:binaryEntryHeaderLen], uint32(normalized)) //#nosec G115 -- Clamped to [0, math.MaxUint32] above
	copy(buf[binaryEntryHeaderLen:], payload)
	return buf
}

// DecodeBinaryEntry unpacks reads_remaining and raw payload bytes from a 5-byte-prefixed binary storage frame.
func DecodeBinaryEntry(raw []byte) (reads int, payload []byte, err error) {
	if len(raw) < binaryEntryHeaderLen || raw[0] != binaryEntryMagic {
		return 0, nil, fmt.Errorf("invalid binary storage entry frame")
	}
	return int(binary.BigEndian.Uint32(raw[1:binaryEntryHeaderLen])), raw[binaryEntryHeaderLen:], nil
}

// GenerateUUID generates a cryptographically random RFC 4122 version 4 UUID string using Go standard library crypto/rand.
// Fails closed by panicking if the OS cryptographic RNG cannot be read.
func GenerateUUID() string {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand failure generating UUID: %v", err))
	}
	b[uuidTimeHiVersionByte] = (b[uuidTimeHiVersionByte] & uuidLowNibbleMask) | uuidVersion4Bits // Version 4
	b[uuidClockSeqHiByte] = (b[uuidClockSeqHiByte] & uuidVariantMask) | uuidRFC4122Bits          // Variant RFC 4122
	return fmt.Sprintf(
		"%x-%x-%x-%x-%x",
		b[0:uuidTimeMidEndByte],
		b[uuidTimeMidEndByte:uuidTimeHiVersionByte],
		b[uuidTimeHiVersionByte:uuidClockSeqHiByte],
		b[uuidClockSeqHiByte:uuidNodeStartByte],
		b[uuidNodeStartByte:],
	)
}

// NormalizeReads ensures total allowed reads is at least 1
func NormalizeReads(reads int) int {
	if reads < 1 {
		return 1
	}
	return reads
}

// MatchesIDHash compares the SHA-256 hex digest of secret id against targetHash in constant time.
func MatchesIDHash(id, targetHash string) bool {
	if id == "" {
		return false
	}
	normalized := strings.ToLower(strings.TrimSpace(targetHash))
	if len(normalized) != sha256.Size*2 {
		return false
	}
	sum := sha256.Sum256([]byte(id))
	encoded := hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(encoded), []byte(normalized)) == 1
}

// CalculateExpiry returns the future expiration timestamp for a duration, or zero Time if duration <= 0
func CalculateExpiry(expireIn time.Duration) time.Time {
	if expireIn > 0 {
		return time.Now().Add(expireIn)
	}
	return time.Time{}
}

// CalculateExpiryUnix returns the Unix timestamp for a duration, or 0 if duration <= 0
func CalculateExpiryUnix(expireIn time.Duration) int64 {
	if expireIn > 0 {
		return time.Now().Add(expireIn).Unix()
	}
	return 0
}

func trimStorageScheme(trimmed, scheme string) string {
	for _, prefix := range []string{scheme + "://", scheme + ":"} {
		if len(trimmed) >= len(prefix) && strings.EqualFold(trimmed[:len(prefix)], prefix) {
			trimmed = trimmed[len(prefix):]
			break
		}
	}
	if len(trimmed) >= len("file://") && strings.EqualFold(trimmed[:len("file://")], "file://") {
		trimmed = trimmed[len("file://"):]
	}
	return trimmed
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

// ParseStorageURIPath parses scheme-prefixed local file or ":memory:" storage URIs cross-platform,
// preserving relative paths ("./data.db"), Unix paths ("/var/data"), and Windows drive letters ("C:\data").
func ParseStorageURIPath(connStr, scheme string) (path string, inMemory bool) {
	trimmed := strings.TrimSpace(connStr)
	if trimmed == "" {
		return "", true
	}

	trimmed = trimStorageScheme(trimmed, scheme)
	if trimmed == "" || trimmed == ":memory:" {
		return "", true
	}

	// Normalize "/C:/..." URI form into "C:/..." before filepath.Clean
	if len(trimmed) >= minWindowsDriveLen && trimmed[0] == '/' && trimmed[2] == ':' && isASCIIAlpha(trimmed[1]) {
		trimmed = trimmed[1:]
	}

	return filepath.Clean(filepath.FromSlash(trimmed)), false
}
