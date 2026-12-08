// Package memcached implements the OTS storage.Storage interface backed by a distributed Memcached cluster.
package memcached

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bradfitz/gomemcache/memcache"

	"github.com/edsilegxrepo/ots/pkg/storage"
)

const (
	defaultMemcachedTTLSeconds int32 = 86400   // Default 24h fallback TTL
	maxCASRetries              int32 = 5       // Maximum Compare-And-Swap retry attempts
	memcachedMaxRelativeTTL    int64 = 2592000 // 30 days in seconds per Memcached protocol spec
	memcachedEntryMagic        byte  = 0x03    // 1B magic + 4B reads + 8B expiresAtUnix
	memcachedReadsEndOffset    int   = 5
	memcachedEntryHeaderLen    int   = 13
)

// MemcachedClient abstracts the gomemcache.Client methods for dependency injection and mocking.
type MemcachedClient interface { //nolint:revive // Preserves public pkg/storage/memcached interface name for callers
	// Get retrieves a key item from Memcached.
	Get(key string) (*memcache.Item, error)
	// Set stores an item in Memcached.
	Set(item *memcache.Item) error
	// Delete removes a key from Memcached.
	Delete(key string) error
	// CompareAndSwap atomically updates an item using CAS ID.
	CompareAndSwap(item *memcache.Item) error
}

// Storage implements the storage.Storage interface backed by Memcached.
type Storage struct {
	client       MemcachedClient
	countTracker atomic.Int64
}

// New initializes a Memcached storage instance from a connection string (e.g., "memcached://127.0.0.1:11211,127.0.0.1:11212").
func New(connStr string) (*Storage, error) {
	servers := []string{"127.0.0.1:11211"}
	if connStr != "" {
		trimmed := connStr
		if len(connStr) >= len("memcached://") && strings.EqualFold(connStr[:len("memcached://")], "memcached://") {
			trimmed = connStr[len("memcached://"):]
		}
		if trimmed != "" {
			u, err := url.Parse("http://" + trimmed)
			if err == nil && u.Host != "" {
				servers = strings.Split(u.Host, ",")
			} else {
				servers = strings.Split(trimmed, ",")
			}
		}
	}

	mc := memcache.New(servers...)
	return &Storage{
		client: mc,
	}, nil
}

// NewWithClient creates a Storage instance using a provided MemcachedClient (useful for unit testing).
func NewWithClient(client MemcachedClient) *Storage {
	return &Storage{
		client: client,
	}
}

// Close satisfies io.Closer for uniform server shutdown cleanup.
func (s *Storage) Close() error {
	if c, ok := s.client.(io.Closer); ok {
		if err := c.Close(); err != nil {
			return fmt.Errorf("closing memcached client: %w", err)
		}
	}
	return nil
}

// Count returns the estimated number of active secrets.
func (s *Storage) Count() (int64, error) {
	c := s.countTracker.Load()
	if c < 0 {
		return 0, nil
	}
	return c, nil
}

// Create inserts a raw binary secret blob with TTL expiration and total allowed reads.
func (s *Storage) Create(payload []byte, expireIn time.Duration, reads int) (string, error) {
	id := storage.GenerateUUID()
	effectiveTTL := expireIn
	if effectiveTTL <= 0 {
		effectiveTTL = time.Duration(defaultMemcachedTTLSeconds) * time.Second
	}
	expiresAtUnix := time.Now().Add(effectiveTTL).Unix()
	expiration := memcachedExpirationForUnix(expiresAtUnix, effectiveTTL)
	data := encodeMemcachedEntry(reads, expiresAtUnix, payload)

	err := s.client.Set(&memcache.Item{
		Expiration: expiration,
		Key:        id,
		Value:      data,
	})
	if err != nil {
		return "", fmt.Errorf("writing memcached key: %w", err)
	}

	s.countTracker.Add(1)
	return id, nil
}

// Ping verifies connectivity to configured Memcached servers when supported by the underlying client.
func (s *Storage) Ping() error {
	if p, ok := s.client.(interface{ Ping() error }); ok {
		if err := p.Ping(); err != nil {
			return fmt.Errorf("memcached ping: %w", err)
		}
	}
	return nil
}

// Purge immediately destroys a stored secret entry in Memcached.
func (s *Storage) Purge(id string) ([]byte, error) {
	item, err := s.client.Get(id)
	if err != nil {
		if errors.Is(err, memcache.ErrCacheMiss) {
			return nil, storage.ErrSecretNotFound
		}
		return nil, fmt.Errorf("memcached get purge: %w", err)
	}

	_, expiresAtUnix, content, err := decodeMemcachedEntry(item.Value)
	if err != nil {
		return nil, fmt.Errorf("decoding memcached purge entry: %w", err)
	}

	if err := s.client.Delete(id); err != nil {
		if errors.Is(err, memcache.ErrCacheMiss) {
			return nil, storage.ErrSecretNotFound
		}
		return nil, fmt.Errorf("memcached delete purge: %w", err)
	}

	s.countTracker.Add(-1)
	if expiresAtUnix > 0 && time.Now().Unix() >= expiresAtUnix {
		return nil, storage.ErrSecretNotFound
	}
	return content, nil
}

// ReadAndDestroy returns raw binary secret payload, atomically decrements remaining reads via CAS, and deletes key when reads <= 0.
func (s *Storage) ReadAndDestroy(id string) ([]byte, int, error) {
	for range maxCASRetries {
		content, readsRemaining, retry, err := s.tryReadAndDestroyOnce(id)
		if !retry {
			return content, readsRemaining, err
		}
	}

	// Fallback if CAS retries exhausted
	return nil, 0, storage.ErrSecretNotFound
}

// Type returns the canonical storage backend identifier.
func (*Storage) Type() string { return "memcached" }

func (s *Storage) tryReadAndDestroyOnce(id string) (content []byte, readsRemaining int, retry bool, err error) {
	item, err := s.client.Get(id)
	if err != nil {
		if errors.Is(err, memcache.ErrCacheMiss) {
			return nil, 0, false, storage.ErrSecretNotFound
		}
		return nil, 0, false, fmt.Errorf("getting memcached item: %w", err)
	}

	readsRemaining, expiresAtUnix, content, err := decodeMemcachedEntry(item.Value)
	if err != nil {
		return nil, 0, false, fmt.Errorf("decoding memcached entry: %w", err)
	}

	if expiresAtUnix > 0 && time.Now().Unix() >= expiresAtUnix {
		_ = s.client.Delete(id)
		s.countTracker.Add(-1)
		return nil, 0, false, storage.ErrSecretNotFound
	}

	readsRemaining--
	if readsRemaining <= 0 {
		// Delete atomically and check ErrCacheMiss to prevent concurrent final-read double retrieval
		if delErr := s.client.Delete(id); delErr != nil {
			if errors.Is(delErr, memcache.ErrCacheMiss) {
				return nil, 0, false, storage.ErrSecretNotFound
			}
			return nil, 0, false, fmt.Errorf("deleting memcached key: %w", delErr)
		}
		s.countTracker.Add(-1)
		return content, 0, false, nil
	}

	if expiresAtUnix > 0 {
		remaining := time.Until(time.Unix(expiresAtUnix, 0))
		if remaining <= 0 {
			_ = s.client.Delete(id)
			s.countTracker.Add(-1)
			return nil, 0, false, storage.ErrSecretNotFound
		}
		item.Expiration = memcachedExpirationForUnix(expiresAtUnix, remaining)
	}

	item.Value = encodeMemcachedEntry(readsRemaining, expiresAtUnix, content)
	err = s.client.CompareAndSwap(item)
	if err == nil {
		return content, readsRemaining, false, nil
	}
	if errors.Is(err, memcache.ErrCacheMiss) {
		return nil, 0, false, storage.ErrSecretNotFound
	}
	if !errors.Is(err, memcache.ErrCASConflict) {
		return nil, 0, false, fmt.Errorf("memcached CAS error: %w", err)
	}
	return nil, 0, true, nil
}

func encodeMemcachedEntry(reads int, expiresAtUnix int64, payload []byte) []byte {
	normalized := max(0, min(storage.NormalizeReads(reads), math.MaxUint32))
	buf := make([]byte, memcachedEntryHeaderLen+len(payload))
	buf[0] = memcachedEntryMagic
	binary.BigEndian.PutUint32(buf[1:memcachedReadsEndOffset], uint32(normalized)) //#nosec G115 -- Clamped to [0, math.MaxUint32] above
	if expiresAtUnix < 0 {
		expiresAtUnix = 0
	}
	binary.BigEndian.PutUint64(buf[memcachedReadsEndOffset:memcachedEntryHeaderLen], uint64(expiresAtUnix))
	copy(buf[memcachedEntryHeaderLen:], payload)
	return buf
}

func decodeMemcachedEntry(raw []byte) (reads int, expiresAtUnix int64, payload []byte, err error) {
	if len(raw) >= memcachedEntryHeaderLen && raw[0] == memcachedEntryMagic {
		reads = int(binary.BigEndian.Uint32(raw[1:memcachedReadsEndOffset]))
		expU64 := min(binary.BigEndian.Uint64(raw[memcachedReadsEndOffset:memcachedEntryHeaderLen]), math.MaxInt64)
		return reads, int64(expU64), raw[memcachedEntryHeaderLen:], nil
	}
	reads, payload, err = storage.DecodeBinaryEntry(raw)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("decoding fallback memcached entry: %w", err)
	}
	return reads, 0, payload, nil
}

func memcachedExpirationForUnix(expiresAtUnix int64, ttl time.Duration) int32 {
	ttlSec := int64(ttl.Seconds())
	if ttlSec <= 0 {
		return 1
	}
	if ttlSec > memcachedMaxRelativeTTL {
		if expiresAtUnix > math.MaxInt32 {
			return math.MaxInt32
		}
		return int32(expiresAtUnix) //#nosec:G115 // Clamped within int32 above
	}
	return int32(ttlSec) //#nosec:G115 // Bounded <= 2592000s above
}
