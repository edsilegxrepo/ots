package memory

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/storage"
)

func TestMemoryStorageLifecycle(t *testing.T) {
	store := New()

	// Initial count
	count, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(0), count)

	// Create a secret with 1 hour expiration and 2 allowed reads
	id, err := store.Create([]byte("top_secret_data"), 1*time.Hour, 2)
	require.NoError(t, err)
	assert.NotEmpty(t, id)

	count, err = store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(1), count)

	// First read (should leave 1 read remaining)
	data, readsRem, err := store.ReadAndDestroy(id)
	require.NoError(t, err)
	assert.Equal(t, []byte("top_secret_data"), data)
	assert.Equal(t, 1, readsRem)

	// Second read (should reach 0 remaining and destroy entry)
	data, readsRem, err = store.ReadAndDestroy(id)
	require.NoError(t, err)
	assert.Equal(t, []byte("top_secret_data"), data)
	assert.Equal(t, 0, readsRem)

	// Count after destroy
	count, err = store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(0), count)

	// Third read should fail with ErrSecretNotFound
	_, _, err = store.ReadAndDestroy(id)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)
}

func TestMemoryStorageExpiration(t *testing.T) {
	store := New().(*storageMem)

	// Secret expired in the past
	id := "expired_id"
	store.store[id] = memStorageSecret{
		Expiry:         time.Now().Add(-1 * time.Second),
		ReadsRemaining: 1,
		Payload:        []byte("expired_secret"),
	}

	_, _, err := store.ReadAndDestroy(id)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	// Test pruneStore explicitly
	store.store[id] = memStorageSecret{
		Expiry:         time.Now().Add(-1 * time.Second),
		ReadsRemaining: 1,
		Payload:        []byte("old"),
	}
	store.pruneStore()

	_, ok := store.store[id]
	assert.False(t, ok)
}

func TestMemoryStorageConcurrencyAndSynctestExpiration(t *testing.T) {
	t.Run("SynctestVirtualClockPruning", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rawStore := New()
			memStore := rawStore.(*storageMem)
			defer func() { _ = memStore.Close() }()

			id, err := rawStore.Create([]byte("virtual-expiring"), 10*time.Second, 1)
			require.NoError(t, err)

			// Advance virtual clock past TTL + 1m pruner ticker
			time.Sleep(65 * time.Second)
			synctest.Wait()

			count, err := rawStore.Count()
			require.NoError(t, err)
			assert.Equal(t, int64(0), count)

			_, _, err = rawStore.ReadAndDestroy(id)
			assert.ErrorIs(t, err, storage.ErrSecretNotFound)
		})
	})

	t.Run("ConcurrentSingleWinnerRaceStress", func(t *testing.T) {
		store := New()
		defer func() { _ = store.(*storageMem).Close() }()

		id, err := store.Create([]byte("race-payload"), time.Hour, 1)
		require.NoError(t, err)

		var winners, misses atomic.Int32
		var wg sync.WaitGroup
		for range 32 {
			wg.Go(func() {
				data, rem, readErr := store.ReadAndDestroy(id)
				if readErr == nil {
					assert.Equal(t, []byte("race-payload"), data)
					assert.Equal(t, 0, rem)
					winners.Add(1)
				} else {
					require.ErrorIs(t, readErr, storage.ErrSecretNotFound)
					misses.Add(1)
				}
			})
		}
		wg.Wait()
		assert.Equal(t, int32(1), winners.Load())
		assert.Equal(t, int32(31), misses.Load())
	})
}

func TestMemoryPurgeByHash(t *testing.T) {
	store := New()
	defer func() { _ = store.(*storageMem).Close() }()

	id, err := store.Create([]byte("hash-purge-mem"), time.Hour, 1)
	require.NoError(t, err)
	sum := sha256.Sum256([]byte(id))

	hp := store.(storage.HashPurger)
	payload, err := hp.PurgeByHash(hex.EncodeToString(sum[:]))
	require.NoError(t, err)
	assert.Equal(t, []byte("hash-purge-mem"), payload)

	_, err = hp.PurgeByHash(hex.EncodeToString(sum[:]))
	require.ErrorIs(t, err, storage.ErrSecretNotFound)
}

func TestMemoryPurgePingStorageBytesAndClose(t *testing.T) {
	rawStore := New()
	mem := rawStore.(*storageMem)

	require.NoError(t, rawStore.(storage.PingChecker).Ping())

	bsp := rawStore.(storage.ByteSizeProvider)
	b0, err := bsp.StorageBytes()
	require.NoError(t, err)
	assert.Equal(t, int64(0), b0)

	id1, err := rawStore.Create([]byte("abc"), time.Hour, 1)
	require.NoError(t, err)
	id2, err := rawStore.Create([]byte("noexp"), 0, 2)
	require.NoError(t, err)

	mem.Lock()
	mem.store["expired-mem"] = memStorageSecret{
		Expiry:         time.Now().Add(-time.Second),
		ReadsRemaining: 1,
		Payload:        []byte("stale"),
	}
	mem.Unlock()

	b1, err := bsp.StorageBytes()
	require.NoError(t, err)
	assert.Equal(t, int64(len("abc")+len("noexp")), b1)

	purged, err := rawStore.Purge(id1)
	require.NoError(t, err)
	assert.Equal(t, []byte("abc"), purged)
	_, err = rawStore.Purge(id1)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)
	_, err = rawStore.Purge("expired-mem")
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	data, rem, err := rawStore.ReadAndDestroy(id2)
	require.NoError(t, err)
	assert.Equal(t, []byte("noexp"), data)
	assert.Equal(t, 1, rem)

	b2, err := bsp.StorageBytes()
	require.NoError(t, err)
	assert.Equal(t, int64(len("noexp")), b2)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			assert.NoError(t, mem.Close())
		})
	}
	wg.Wait()
}
