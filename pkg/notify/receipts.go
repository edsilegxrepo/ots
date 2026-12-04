package notify

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	// ReceiptStatusUnread indicates the secret exists and has not yet been revealed or burned.
	ReceiptStatusUnread = "unread"
	// ReceiptStatusRevealed indicates the secret was accessed by a recipient via /api/get/{id}.
	ReceiptStatusRevealed = "revealed"
	// ReceiptStatusBurned indicates the secret was explicitly purged prior to final reveal.
	ReceiptStatusBurned = "burned"

	defaultReceiptTTL        = 24 * time.Hour
	receiptRedisPrefix       = "io.ots.receipt:"
	receiptRedisOpTimeout    = 5 * time.Second
	receiptCleanupPeriod     = 2 * time.Minute
	receiptHMACKeyBytes      = 32
	receiptWatchMaxRetries   = 5
	defaultMaxMemoryReceipts = 100000
)

type (
	// ReceiptRecord tracks non-sensitive delivery/reveal metadata keyed solely by secret ID SHA-256 hash.
	ReceiptRecord struct {
		SecretHash     string     `json:"secret_hash"`
		SecretIDPrefix string     `json:"secret_id_prefix,omitempty"`
		CreatorEmail   string     `json:"creator_email,omitempty"`
		CreatorUser    string     `json:"creator_user,omitempty"`
		Status         string     `json:"status"`
		ReadsRemaining int        `json:"reads_remaining"`
		CreatedAt      time.Time  `json:"created_at"`
		AccessedAt     *time.Time `json:"accessed_at,omitempty"`
		BurnedAt       *time.Time `json:"burned_at,omitempty"`
		ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	}

	// ReceiptStore persists Read Receipt records in memory or shared Redis Sentinel/Cluster storage.
	ReceiptStore interface {
		// Save stores an initial Read Receipt tracking record for ttl duration.
		Save(rec ReceiptRecord, ttl time.Duration) error
		// RecordAccess updates remaining reads and access timestamp when a secret is retrieved.
		RecordAccess(secretHash string, readsRemaining int, at time.Time) (ReceiptRecord, bool, error)
		// RecordBurn marks a watched secret as burned when purged prior to final reveal.
		RecordBurn(secretHash string, at time.Time) (ReceiptRecord, bool, error)
		// Get retrieves a Read Receipt record by hashed secret ID if still present.
		Get(secretHash string) (ReceiptRecord, bool, error)
		// Close shuts down background cleanup resources held by the store.
		Close() error
	}

	// ReceiptTokenSigner issues and verifies stateless HMAC-SHA256 receipt lookup tokens bound to secretHash.
	ReceiptTokenSigner struct {
		key []byte
	}

	receiptTokenClaims struct {
		SecretHash string `json:"h"`
		Purpose    string `json:"p,omitempty"`
		ExpiresAt  int64  `json:"e"`
	}

	redisClientProvider interface {
		RedisClient() redis.UniversalClient
	}

	redisKeyPrefixProvider interface {
		RedisKeyPrefix() string
	}

	memoryReceiptEntry struct {
		rec       ReceiptRecord
		expiresAt time.Time
	}

	memoryReceiptStore struct {
		mu        sync.Mutex
		items     map[string]memoryReceiptEntry
		stopChan  chan struct{}
		closeOnce sync.Once
		wg        sync.WaitGroup
	}

	redisReceiptStore struct {
		client redis.UniversalClient
		prefix string
	}
)

// NewReceiptTokenSigner initializes an HMAC-SHA256 signer for Read Receipt status tokens.
// Generates a cryptographically random 32-byte key when signingSecret is omitted.
func NewReceiptTokenSigner(signingSecret string) (*ReceiptTokenSigner, error) {
	if trimmed := strings.TrimSpace(signingSecret); trimmed != "" {
		return &ReceiptTokenSigner{key: []byte(trimmed)}, nil
	}
	key := make([]byte, receiptHMACKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generating receipt signing key: %w", err)
	}
	return &ReceiptTokenSigner{key: key}, nil
}

// Sign encodes an HMAC-SHA256 status token scoped strictly to secretHash and expiresAt.
func (s *ReceiptTokenSigner) Sign(secretHash string, expiresAt time.Time) (string, error) {
	return s.SignScoped(secretHash, "receipt", expiresAt)
}

// SignScoped encodes an HMAC-SHA256 token scoped strictly to secretHash, purpose, and expiresAt.
func (s *ReceiptTokenSigner) SignScoped(secretHash, purpose string, expiresAt time.Time) (string, error) {
	if s == nil || len(s.key) == 0 {
		return "", errors.New("receipt token signer not initialized")
	}
	if secretHash == "" {
		return "", errors.New("secretHash cannot be empty")
	}
	purpose = strings.TrimSpace(purpose)
	if purpose == "" {
		purpose = "receipt"
	}
	if expiresAt.IsZero() {
		expiresAt = time.Now().UTC().Add(defaultReceiptTTL)
	}
	claimsRaw, err := json.Marshal(receiptTokenClaims{
		SecretHash: secretHash,
		Purpose:    purpose,
		ExpiresAt:  expiresAt.UTC().Unix(),
	})
	if err != nil {
		return "", fmt.Errorf("marshaling token claims: %w", err)
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(claimsRaw)
	sig := computeReceiptMAC(payloadB64, s.key)
	return payloadB64 + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Verify checks the HMAC signature and expiration timestamp for Read Receipt tokens, returning the authenticated secretHash.
func (s *ReceiptTokenSigner) Verify(token string) (secretHash string, ok bool) {
	return s.VerifyScoped(token, "receipt")
}

// VerifyScoped verifies signature, expiry, and expected token purpose to prevent cross-endpoint token confusion.
func (s *ReceiptTokenSigner) VerifyScoped(token, expectedPurpose string) (secretHash string, ok bool) {
	claims, decodedOK := s.decodeVerifiedClaims(token)
	if !decodedOK || claims.SecretHash == "" {
		return "", false
	}
	expected := strings.TrimSpace(expectedPurpose)
	if expected == "" {
		expected = "receipt"
	}
	actual := strings.TrimSpace(claims.Purpose)
	if actual == "" {
		actual = "receipt"
	}
	if actual != expected || claims.ExpiresAt <= 0 || time.Now().UTC().Unix() > claims.ExpiresAt {
		return "", false
	}
	return claims.SecretHash, true
}

func (s *ReceiptTokenSigner) decodeVerifiedClaims(token string) (receiptTokenClaims, bool) {
	if s == nil || len(s.key) == 0 {
		return receiptTokenClaims{}, false
	}
	payloadB64, sigB64, hasDot := strings.Cut(strings.TrimSpace(token), ".")
	if !hasDot || payloadB64 == "" || sigB64 == "" {
		return receiptTokenClaims{}, false
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || !hmac.Equal(gotSig, computeReceiptMAC(payloadB64, s.key)) {
		return receiptTokenClaims{}, false
	}
	claimsRaw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return receiptTokenClaims{}, false
	}
	var claims receiptTokenClaims
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		return receiptTokenClaims{}, false
	}
	return claims, true
}

// NewReceiptStoreForStorage selects Redis Sentinel/Cluster storage when available, falling back to bounded memory.
func NewReceiptStoreForStorage(store any) ReceiptStore {
	prefix := resolveReceiptPrefix(store)
	if c, ok := store.(redis.UniversalClient); ok && c != nil {
		return &redisReceiptStore{client: c, prefix: prefix}
	}
	if rp, ok := store.(redisClientProvider); ok && rp.RedisClient() != nil {
		return &redisReceiptStore{client: rp.RedisClient(), prefix: prefix}
	}
	return newMemoryReceiptStore()
}

func computeReceiptMAC(payloadB64 string, key []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(payloadB64))
	return mac.Sum(nil)
}

func resolveReceiptPrefix(store any) string {
	var raw string
	if pp, ok := store.(redisKeyPrefixProvider); ok {
		raw = pp.RedisKeyPrefix()
	}
	if raw == "" {
		raw = os.Getenv("REDIS_KEY")
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "io.ots.secret" {
		return receiptRedisPrefix
	}
	return strings.TrimRight(raw, ":.") + ".receipt:"
}

func newMemoryReceiptStore() *memoryReceiptStore {
	s := &memoryReceiptStore{
		items:    make(map[string]memoryReceiptEntry),
		stopChan: make(chan struct{}),
	}
	s.wg.Go(func() {
		ticker := time.NewTicker(receiptCleanupPeriod)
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

func (m *memoryReceiptStore) Close() error {
	m.closeOnce.Do(func() {
		close(m.stopChan)
	})
	m.wg.Wait()
	return nil
}

func (m *memoryReceiptStore) Get(secretHash string) (ReceiptRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	entry, ok := m.items[secretHash]
	if !ok {
		return ReceiptRecord{}, false, nil
	}
	if time.Now().UTC().After(entry.expiresAt) {
		delete(m.items, secretHash)
		return ReceiptRecord{}, false, nil
	}
	return entry.rec, true, nil
}

func (m *memoryReceiptStore) RecordAccess(secretHash string, readsRemaining int, at time.Time) (ReceiptRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	entry, ok := m.items[secretHash]
	if !ok || time.Now().UTC().After(entry.expiresAt) {
		delete(m.items, secretHash)
		return ReceiptRecord{}, false, nil
	}
	applyReceiptAccessTransition(&entry.rec, readsRemaining, at)
	m.items[secretHash] = entry
	return entry.rec, true, nil
}

func (m *memoryReceiptStore) RecordBurn(secretHash string, at time.Time) (ReceiptRecord, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	entry, ok := m.items[secretHash]
	if !ok || time.Now().UTC().After(entry.expiresAt) {
		delete(m.items, secretHash)
		return ReceiptRecord{}, false, nil
	}
	applyReceiptBurnTransition(&entry.rec, at)
	m.items[secretHash] = entry
	return entry.rec, true, nil
}

func (m *memoryReceiptStore) Save(rec ReceiptRecord, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = defaultReceiptTTL
	}
	now := time.Now().UTC()
	m.mu.Lock()
	if _, exists := m.items[rec.SecretHash]; !exists && len(m.items) >= defaultMaxMemoryReceipts {
		for k, v := range m.items {
			if now.After(v.expiresAt) {
				delete(m.items, k)
			}
		}
		if len(m.items) >= defaultMaxMemoryReceipts {
			var oldestKey string
			var oldestExp time.Time
			for k, v := range m.items {
				if oldestKey == "" || v.expiresAt.Before(oldestExp) {
					oldestKey = k
					oldestExp = v.expiresAt
				}
			}
			if oldestKey != "" {
				delete(m.items, oldestKey)
			}
		}
	}
	m.items[rec.SecretHash] = memoryReceiptEntry{
		rec:       rec,
		expiresAt: now.Add(ttl),
	}
	m.mu.Unlock()
	return nil
}

func (m *memoryReceiptStore) cleanupExpired() {
	now := time.Now().UTC()
	m.mu.Lock()
	for k, v := range m.items {
		if now.After(v.expiresAt) {
			delete(m.items, k)
		}
	}
	m.mu.Unlock()
}

func (*redisReceiptStore) Close() error { return nil }

func (r *redisReceiptStore) Get(secretHash string) (ReceiptRecord, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), receiptRedisOpTimeout)
	defer cancel()
	raw, err := r.client.Get(ctx, r.keyPrefix()+secretHash).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return ReceiptRecord{}, false, nil
		}
		return ReceiptRecord{}, false, fmt.Errorf("getting redis receipt: %w", err)
	}
	var rec ReceiptRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return ReceiptRecord{}, false, nil
	}
	return rec, true, nil
}

func (r *redisReceiptStore) RecordAccess(secretHash string, readsRemaining int, at time.Time) (ReceiptRecord, bool, error) {
	return r.updateRecord(secretHash, func(rec *ReceiptRecord) {
		applyReceiptAccessTransition(rec, readsRemaining, at)
	})
}

func (r *redisReceiptStore) RecordBurn(secretHash string, at time.Time) (ReceiptRecord, bool, error) {
	return r.updateRecord(secretHash, func(rec *ReceiptRecord) {
		applyReceiptBurnTransition(rec, at)
	})
}

func (r *redisReceiptStore) Save(rec ReceiptRecord, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = defaultReceiptTTL
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshaling redis receipt: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), receiptRedisOpTimeout)
	defer cancel()
	if err := r.client.Set(ctx, r.keyPrefix()+rec.SecretHash, raw, ttl).Err(); err != nil {
		return fmt.Errorf("saving redis receipt: %w", err)
	}
	return nil
}

func (r *redisReceiptStore) keyPrefix() string {
	if r.prefix != "" {
		return r.prefix
	}
	return receiptRedisPrefix
}

func applyReceiptAccessTransition(rec *ReceiptRecord, readsRemaining int, at time.Time) {
	if rec.Status == ReceiptStatusBurned {
		return
	}
	ts := at.UTC()
	if rec.Status == ReceiptStatusRevealed {
		if readsRemaining < rec.ReadsRemaining {
			rec.ReadsRemaining = readsRemaining
		}
		rec.AccessedAt = &ts
		return
	}
	rec.Status = ReceiptStatusRevealed
	rec.ReadsRemaining = readsRemaining
	rec.AccessedAt = &ts
}

func applyReceiptBurnTransition(rec *ReceiptRecord, at time.Time) {
	ts := at.UTC()
	rec.Status = ReceiptStatusBurned
	rec.ReadsRemaining = 0
	rec.BurnedAt = &ts
}

func (r *redisReceiptStore) updateRecord(secretHash string, fn func(*ReceiptRecord)) (ReceiptRecord, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), receiptRedisOpTimeout)
	defer cancel()
	key := r.keyPrefix() + secretHash

	for range receiptWatchMaxRetries {
		var (
			result    ReceiptRecord
			found     bool
			abortIter bool
		)
		err := r.client.Watch(ctx, func(tx *redis.Tx) error {
			raw, getErr := tx.Get(ctx, key).Bytes()
			if getErr != nil {
				if errors.Is(getErr, redis.Nil) {
					abortIter = true
					return nil
				}
				return fmt.Errorf("loading redis receipt for update: %w", getErr)
			}
			var rec ReceiptRecord
			if unmarshalErr := json.Unmarshal(raw, &rec); unmarshalErr != nil {
				return fmt.Errorf("decoding redis receipt record: %w", unmarshalErr)
			}
			fn(&rec)

			updated, marshalErr := json.Marshal(rec)
			if marshalErr != nil {
				return fmt.Errorf("marshaling updated redis receipt: %w", marshalErr)
			}
			ttl := defaultReceiptTTL
			if remTTL, ttlErr := tx.PTTL(ctx, key).Result(); ttlErr == nil && remTTL > 0 {
				ttl = remTTL
			} else if rec.ExpiresAt != nil && rec.ExpiresAt.After(time.Now().UTC()) {
				ttl = time.Until(*rec.ExpiresAt)
			}
			_, pipeErr := tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.Set(ctx, key, updated, ttl)
				return nil
			})
			if pipeErr != nil {
				return fmt.Errorf("committing redis receipt update: %w", pipeErr)
			}
			result = rec
			found = true
			return nil
		}, key)
		if abortIter {
			return ReceiptRecord{}, false, nil
		}
		if err == nil {
			return result, found, nil
		}
		if errors.Is(err, redis.TxFailedErr) {
			continue
		}
		return ReceiptRecord{}, false, fmt.Errorf("watching redis receipt: %w", err)
	}
	return ReceiptRecord{}, false, errors.New("updating redis receipt exceeded optimistic transaction retries")
}
