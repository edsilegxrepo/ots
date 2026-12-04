// Package memcached - Distributed Memcached Storage Engine Unit Test Suite
//
// Test Strategy Explanation:
// - Connection URI Parsing: Verifies instantiation of gomemcache Client across comma-separated daemon addresses.
// - Resilience & Offline Safety: Exercises graceful handling when target Memcached daemons are unavailable or keys missing.
package memcached

import (
	"sync"
	"testing"
	"time"

	"github.com/bradfitz/gomemcache/memcache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/storage"
)

type mockMemcachedClient struct {
	mu          sync.Mutex
	items       map[string]*memcache.Item
	casCounter  uint64
	casFailOnce bool
}

type failingMemcachedClient struct {
	*mockMemcachedClient
	pingErr      error
	forceCASFail bool
}

func (f *failingMemcachedClient) CompareAndSwap(item *memcache.Item) error {
	if f.forceCASFail {
		return memcache.ErrCASConflict
	}
	return f.mockMemcachedClient.CompareAndSwap(item)
}

func (f *failingMemcachedClient) Ping() error {
	return f.pingErr
}

func newMockMemcachedClient() *mockMemcachedClient {
	return &mockMemcachedClient{
		items: make(map[string]*memcache.Item),
	}
}

func (m *mockMemcachedClient) CompareAndSwap(item *memcache.Item) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.casFailOnce {
		m.casFailOnce = false
		return memcache.ErrCASConflict
	}

	existing, ok := m.items[item.Key]
	if !ok {
		return memcache.ErrCacheMiss
	}

	if existing.CasID != item.CasID {
		return memcache.ErrCASConflict
	}

	m.casCounter++
	item.CasID = m.casCounter
	cp := *item
	m.items[item.Key] = &cp
	return nil
}

func (m *mockMemcachedClient) Delete(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.items[key]; !ok {
		return memcache.ErrCacheMiss
	}
	delete(m.items, key)
	return nil
}

func (m *mockMemcachedClient) Get(key string) (*memcache.Item, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	item, ok := m.items[key]
	if !ok {
		return nil, memcache.ErrCacheMiss
	}
	// Return a copy with current CAS id
	cp := *item
	return &cp, nil
}

func (m *mockMemcachedClient) Set(item *memcache.Item) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.casCounter++
	item.CasID = m.casCounter
	cp := *item
	m.items[item.Key] = &cp
	return nil
}

func TestMemcachedStorageInterfaceContract(t *testing.T) {
	store, err := New("memcached://127.0.0.1:11211,127.0.0.1:11212")
	require.NoError(t, err)
	assert.NotNil(t, store)

	// Read non-existent secret (returns error if missing or offline daemon)
	_, _, err = store.ReadAndDestroy("non_existent_secret_id")
	assert.Error(t, err)
}

func TestMockMemcachedStorageLifecycle(t *testing.T) {
	mock := newMockMemcachedClient()
	store := NewWithClient(mock)

	// Count initial
	count, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(0), count)

	// Create single-read secret
	id1, err := store.Create([]byte("mc_secret_1"), time.Hour, 1)
	require.NoError(t, err)
	assert.NotEmpty(t, id1)

	count, err = store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(1), count)

	// Read & destroy single read secret
	content, remaining, err := store.ReadAndDestroy(id1)
	require.NoError(t, err)
	assert.Equal(t, []byte("mc_secret_1"), content)
	assert.Equal(t, 0, remaining)

	// Second read returns ErrSecretNotFound
	_, _, err = store.ReadAndDestroy(id1)
	assert.Equal(t, storage.ErrSecretNotFound, err)

	// Create multi-read secret with CAS retry simulation
	mock.casFailOnce = true
	id2, err := store.Create([]byte("mc_secret_multi"), time.Hour, 2)
	require.NoError(t, err)

	// Read 1 (1 remaining) - exercises CAS retry on 1st attempt and preserves non-zero expiration
	content, remaining, err = store.ReadAndDestroy(id2)
	require.NoError(t, err)
	assert.Equal(t, []byte("mc_secret_multi"), content)
	assert.Equal(t, 1, remaining)
	multiItemAfterRead1, err := mock.Get(id2)
	require.NoError(t, err)
	assert.Positive(t, multiItemAfterRead1.Expiration)

	// Read 2 (0 remaining)
	_, remaining, err = store.ReadAndDestroy(id2)
	require.NoError(t, err)
	assert.Equal(t, 0, remaining)

	// Test Purge
	pID, err := store.Create([]byte("mc_purge_payload"), time.Hour, 1)
	require.NoError(t, err)

	purged, err := store.Purge(pID)
	require.NoError(t, err)
	assert.Equal(t, []byte("mc_purge_payload"), purged)

	// Purge non-existent secret
	_, err = store.Purge("missing-mc-id")
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	// TTL > 30 days converts to absolute Unix timestamp
	idLong, err := store.Create([]byte("long_ttl"), 40*24*time.Hour, 1)
	require.NoError(t, err)
	rawItem, err := mock.Get(idLong)
	require.NoError(t, err)
	assert.Greater(t, int64(rawItem.Expiration), time.Now().Unix())
	_, _, err = store.ReadAndDestroy(idLong)
	require.NoError(t, err)

	// Concurrent final-read race: Delete ErrCacheMiss ensures only one caller reads the secret
	raceID, err := store.Create([]byte("one_time_only"), time.Hour, 1)
	require.NoError(t, err)
	var wg sync.WaitGroup
	var winners, misses int
	var mu sync.Mutex
	for range 8 {
		wg.Go(func() {
			_, _, readErr := store.ReadAndDestroy(raceID)
			mu.Lock()
			defer mu.Unlock()
			switch readErr {
			case nil:
				winners++
			case storage.ErrSecretNotFound:
				misses++
			}
		})
	}
	wg.Wait()
	assert.Equal(t, 1, winners)
	assert.Equal(t, 7, misses)

	// Expired secret returns ErrSecretNotFound on ReadAndDestroy
	expiredID := storage.GenerateUUID()
	require.NoError(t, mock.Set(&memcache.Item{
		Expiration: 60,
		Key:        expiredID,
		Value:      encodeMemcachedEntry(1, time.Now().Add(-time.Minute).Unix(), []byte("expired_mc")),
	}))
	_, _, err = store.ReadAndDestroy(expiredID)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	require.NoError(t, store.Close())
}

func TestMemcachedPurgeExpiredCASExhaustionAndCorruptFrame(t *testing.T) {
	inner := newMockMemcachedClient()
	fc := &failingMemcachedClient{mockMemcachedClient: inner, pingErr: assert.AnError}
	store := NewWithClient(fc)

	require.ErrorIs(t, store.Ping(), assert.AnError)

	// Expired item returns ErrSecretNotFound on Purge
	expiredID := storage.GenerateUUID()
	require.NoError(t, inner.Set(&memcache.Item{
		Expiration: 60,
		Key:        expiredID,
		Value:      encodeMemcachedEntry(1, time.Now().Add(-time.Minute).Unix(), []byte("expired_purge")),
	}))
	_, err := store.Purge(expiredID)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	// Corrupt frame returns error on ReadAndDestroy and Purge
	require.NoError(t, inner.Set(&memcache.Item{
		Expiration: 60,
		Key:        "corrupt-frame",
		Value:      []byte{0x01, 0x02},
	}))
	_, _, err = store.ReadAndDestroy("corrupt-frame")
	require.Error(t, err)
	_, err = store.Purge("corrupt-frame")
	require.Error(t, err)

	// Persistent CAS conflict exhausts maxCASRetries on multi-read ReadAndDestroy
	fc.forceCASFail = true
	casID, err := store.Create([]byte("cas-exhaust"), time.Minute, 2)
	require.NoError(t, err)
	_, _, err = store.ReadAndDestroy(casID)
	require.Error(t, err)
}
