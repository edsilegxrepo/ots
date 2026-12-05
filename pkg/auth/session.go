package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	redis "github.com/redis/go-redis/v9"
)

const (
	// SessionCookieName is the HttpOnly session cookie issued by local authentication.
	SessionCookieName = "ots_session"
	// DefaultSessionTTL defines the server-side lifetime for interactive UI sessions.
	DefaultSessionTTL = 8 * time.Hour

	redisSessionPrefix   = "io.ots.session:"
	redisSessionOpTimout = 3 * time.Second
	sessionCleanupPeriod = time.Minute
	sessionTokenBytes    = 32
)

type (
	// SessionStore manages stateful opaque session tokens for browser authentication.
	SessionStore interface {
		// Create issues a new CSPRNG opaque session token bound to identity.
		Create(identity *UserIdentity) (string, error)
		// Get resolves an active session identity for rawToken or returns ErrSessionNotFound.
		Get(rawToken string) (*UserIdentity, error)
		// Delete revokes an existing session token immediately.
		Delete(rawToken string) error
		// Close releases background session reaper resources cleanly.
		Close() error
	}

	// MemorySessionStore provides an in-memory TTL-enforced SessionStore for single-node deployments.
	MemorySessionStore struct {
		mu        sync.RWMutex
		sessions  map[string]sessionEntry
		ttl       time.Duration
		stopChan  chan struct{}
		closeOnce sync.Once
		wg        sync.WaitGroup
	}

	// RedisSessionStore provides a Redis-backed shared SessionStore (SETEX) for HA multi-node setups.
	RedisSessionStore struct {
		client redis.UniversalClient
		prefix string
		ttl    time.Duration
	}

	redisClientProvider interface {
		RedisClient() redis.UniversalClient
	}

	redisKeyPrefixProvider interface {
		RedisKeyPrefix() string
	}

	sessionEntry struct {
		Identity  UserIdentity `json:"identity"`
		ExpiresAt time.Time    `json:"expires_at"`
	}
)

// ErrSessionNotFound is returned when an opaque session token is missing, malformed, or expired.
var ErrSessionNotFound = errors.New("session not found or expired")

// NewMemorySessionStore initializes an in-memory SessionStore with periodic background TTL eviction.
func NewMemorySessionStore(ttl time.Duration) *MemorySessionStore {
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	s := &MemorySessionStore{
		sessions: make(map[string]sessionEntry),
		ttl:      ttl,
		stopChan: make(chan struct{}),
	}
	s.wg.Go(func() {
		ticker := time.NewTicker(sessionCleanupPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-s.stopChan:
				return
			case <-ticker.C:
				s.cleanupExpired()
			}
		}
	})
	return s
}

// NewRedisSessionStore initializes a Redis-backed SessionStore sharing an existing pooled Redis UniversalClient.
func NewRedisSessionStore(client redis.UniversalClient, ttl time.Duration) (*RedisSessionStore, error) {
	if client == nil {
		return nil, errors.New("redis client cannot be nil")
	}
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	return &RedisSessionStore{
		client: client,
		prefix: redisSessionPrefix,
		ttl:    ttl,
	}, nil
}

// NewSessionStoreForStorage returns a RedisSessionStore when storage exposes Redis, otherwise an in-memory store.
func NewSessionStoreForStorage(store any, ttl time.Duration) SessionStore {
	prefix := resolveAuthRedisPrefix(store, redisSessionPrefix, "session")
	if c, ok := store.(redis.UniversalClient); ok && c != nil {
		if rs, err := NewRedisSessionStore(c, ttl); err == nil {
			rs.prefix = prefix
			return rs
		}
	}
	if rp, ok := store.(redisClientProvider); ok && rp.RedisClient() != nil {
		if rs, err := NewRedisSessionStore(rp.RedisClient(), ttl); err == nil {
			rs.prefix = prefix
			return rs
		}
	}
	return NewMemorySessionStore(ttl)
}

func resolveAuthRedisPrefix(store any, defaultPrefix, suffix string) string {
	var raw string
	if pp, ok := store.(redisKeyPrefixProvider); ok {
		raw = pp.RedisKeyPrefix()
	}
	if raw == "" {
		raw = os.Getenv("REDIS_KEY")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "io.ots.secret" {
		return defaultPrefix
	}
	return strings.TrimRight(raw, ":.") + "." + suffix + ":"
}

// Close stops background session expiration cleanup cleanly.
func (m *MemorySessionStore) Close() error {
	if m == nil {
		return nil
	}
	m.closeOnce.Do(func() {
		close(m.stopChan)
		m.wg.Wait()
	})
	return nil
}

// Create generates a CSPRNG opaque token, stores its SHA-256 digest with identity metadata, and returns the raw token.
func (m *MemorySessionStore) Create(identity *UserIdentity) (string, error) {
	return m.CreateWithTTL(identity, m.ttl)
}

// CreateWithTTL generates a CSPRNG opaque token using custom ttl (clamped cleanly to the store default).
func (m *MemorySessionStore) CreateWithTTL(identity *UserIdentity, ttl time.Duration) (string, error) {
	if identity == nil {
		return "", errors.New("identity cannot be nil")
	}
	if ttl <= 0 || ttl > m.ttl {
		ttl = m.ttl
	}
	rawToken, tokenHash, err := generateSessionToken()
	if err != nil {
		return "", err
	}

	cloned := cloneUserIdentity(identity)
	m.mu.Lock()
	m.sessions[tokenHash] = sessionEntry{
		Identity:  cloned,
		ExpiresAt: time.Now().UTC().Add(ttl),
	}
	m.mu.Unlock()
	return rawToken, nil
}

// Delete revokes an existing session token immediately.
func (m *MemorySessionStore) Delete(rawToken string) error {
	tokenHash := hashSessionToken(rawToken)
	if tokenHash == "" {
		return nil
	}
	m.mu.Lock()
	delete(m.sessions, tokenHash)
	m.mu.Unlock()
	return nil
}

// Get retrieves an active session identity for the opaque token or returns ErrSessionNotFound when expired/absent.
func (m *MemorySessionStore) Get(rawToken string) (*UserIdentity, error) {
	tokenHash := hashSessionToken(rawToken)
	if tokenHash == "" {
		return nil, ErrSessionNotFound
	}

	now := time.Now().UTC()
	m.mu.RLock()
	entry, ok := m.sessions[tokenHash]
	m.mu.RUnlock()
	if !ok {
		return nil, ErrSessionNotFound
	}
	if !entry.ExpiresAt.After(now) {
		m.mu.Lock()
		if cur, exists := m.sessions[tokenHash]; exists && !cur.ExpiresAt.After(now) {
			delete(m.sessions, tokenHash)
		}
		m.mu.Unlock()
		return nil, ErrSessionNotFound
	}

	ident := cloneUserIdentity(&entry.Identity)
	return &ident, nil
}

func (m *MemorySessionStore) cleanupExpired() {
	now := time.Now().UTC()
	m.mu.Lock()
	for k, entry := range m.sessions {
		if !entry.ExpiresAt.After(now) {
			delete(m.sessions, k)
		}
	}
	m.mu.Unlock()
}

// Close is a no-op for RedisSessionStore because the Redis pool lifecycle belongs to storage.
func (*RedisSessionStore) Close() error { return nil }

// Create generates a CSPRNG opaque token, persists its SHA-256 digest in Redis with SETEX TTL, and returns the raw token.
func (r *RedisSessionStore) Create(identity *UserIdentity) (string, error) {
	return r.CreateWithTTL(identity, r.ttl)
}

// CreateWithTTL generates a CSPRNG opaque token persisted in Redis using custom ttl (clamped cleanly to the store default).
func (r *RedisSessionStore) CreateWithTTL(identity *UserIdentity, ttl time.Duration) (string, error) {
	if identity == nil {
		return "", errors.New("identity cannot be nil")
	}
	if ttl <= 0 || ttl > r.ttl {
		ttl = r.ttl
	}
	rawToken, tokenHash, err := generateSessionToken()
	if err != nil {
		return "", err
	}

	entry := sessionEntry{
		Identity:  cloneUserIdentity(identity),
		ExpiresAt: time.Now().UTC().Add(ttl),
	}
	payload, err := json.Marshal(entry)
	if err != nil {
		return "", fmt.Errorf("marshaling redis session: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), redisSessionOpTimout)
	defer cancel()
	if err := r.client.Set(ctx, r.keyPrefix()+tokenHash, payload, ttl).Err(); err != nil {
		return "", fmt.Errorf("persisting redis session: %w", err)
	}
	return rawToken, nil
}

// Delete removes the hashed session key from Redis immediately.
func (r *RedisSessionStore) Delete(rawToken string) error {
	tokenHash := hashSessionToken(rawToken)
	if tokenHash == "" {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), redisSessionOpTimout)
	defer cancel()
	if err := r.client.Del(ctx, r.keyPrefix()+tokenHash).Err(); err != nil {
		return fmt.Errorf("deleting redis session: %w", err)
	}
	return nil
}

// Get fetches and decodes a non-expired session identity from Redis using the SHA-256 digest of rawToken.
func (r *RedisSessionStore) Get(rawToken string) (*UserIdentity, error) {
	tokenHash := hashSessionToken(rawToken)
	if tokenHash == "" {
		return nil, ErrSessionNotFound
	}

	ctx, cancel := context.WithTimeout(context.Background(), redisSessionOpTimout)
	defer cancel()
	raw, err := r.client.Get(ctx, r.keyPrefix()+tokenHash).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, ErrSessionNotFound
		}
		return nil, fmt.Errorf("fetching redis session: %w", err)
	}

	var entry sessionEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, ErrSessionNotFound
	}
	if !entry.ExpiresAt.After(time.Now().UTC()) {
		return nil, ErrSessionNotFound
	}

	ident := cloneUserIdentity(&entry.Identity)
	return &ident, nil
}

func (r *RedisSessionStore) keyPrefix() string {
	if r.prefix != "" {
		return r.prefix
	}
	return redisSessionPrefix
}

func cloneUserIdentity(src *UserIdentity) UserIdentity {
	return UserIdentity{
		Username:            src.Username,
		Email:               src.Email,
		Groups:              slices.Clone(src.Groups),
		GroupsFromDirectory: src.GroupsFromDirectory,
		Provider:            src.Provider,
		AuthTime:            src.AuthTime,
	}
}

func generateSessionToken() (rawToken, tokenHash string, err error) {
	buf := make([]byte, sessionTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generating session token entropy: %w", err)
	}
	rawToken = base64.RawURLEncoding.EncodeToString(buf)
	return rawToken, hashSessionToken(rawToken), nil
}

func hashSessionToken(rawToken string) string {
	if rawToken == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}
