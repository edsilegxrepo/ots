// Package badger - Pure Go BadgerDB LSM Storage Engine Unit Test Suite
//
// Test Strategy Explanation:
// - Interface Contract Verification: Ensures BadgerDB engine complies with storage.Storage interface.
// - In-Memory & Disk Initialization: Tests diskless memory mode ("badger://:memory:") and directory-backed persistence.
// - Multi-Read & Native Expiration: Tests atomic multi-read decrements and native BadgerDB entry TTL expiration.
package badger

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/storage"
)

func TestBadgerStorageInterfaceContract(t *testing.T) {
	store, err := New("badger://:memory:")
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	// Count initial
	count, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(0), count)

	// Create single-read secret
	id1, err := store.Create([]byte("secret_content_badger"), time.Hour, 1)
	require.NoError(t, err)
	assert.NotEmpty(t, id1)

	count, err = store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(1), count)

	// Read and destroy single-read secret
	content, remaining, err := store.ReadAndDestroy(id1)
	require.NoError(t, err)
	assert.Equal(t, []byte("secret_content_badger"), content)
	assert.Equal(t, 0, remaining)

	// Second read returns ErrSecretNotFound
	_, _, err = store.ReadAndDestroy(id1)
	assert.Equal(t, storage.ErrSecretNotFound, err)

	// Create multi-read secret (3 reads)
	id2, err := store.Create([]byte("multi_read_badger"), time.Hour, 3)
	require.NoError(t, err)

	// Read 1 (2 remaining)
	content, remaining, err = store.ReadAndDestroy(id2)
	require.NoError(t, err)
	assert.Equal(t, []byte("multi_read_badger"), content)
	assert.Equal(t, 2, remaining)

	// Read 2 (1 remaining)
	_, remaining, err = store.ReadAndDestroy(id2)
	require.NoError(t, err)
	assert.Equal(t, 1, remaining)

	// Read 3 (0 remaining)
	_, remaining, err = store.ReadAndDestroy(id2)
	require.NoError(t, err)
	assert.Equal(t, 0, remaining)

	// Read 4 returns ErrSecretNotFound
	_, _, err = store.ReadAndDestroy(id2)
	assert.Equal(t, storage.ErrSecretNotFound, err)
}

func TestBadgerDiskStorage(t *testing.T) {
	dir := t.TempDir()
	store, err := New("badger://" + dir)
	require.NoError(t, err)

	id, err := store.Create([]byte("disk_badger_secret"), time.Hour, 1)
	require.NoError(t, err)

	content, remaining, err := store.ReadAndDestroy(id)
	require.NoError(t, err)
	assert.Equal(t, []byte("disk_badger_secret"), content)
	assert.Equal(t, 0, remaining)

	require.NoError(t, store.Close())
}

func TestBadgerPurgeAndExpiredFallback(t *testing.T) {
	store, err := New("")
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	// Test Purge
	id, err := store.Create([]byte("purge_badger_payload"), time.Hour, 1)
	require.NoError(t, err)

	purged, err := store.Purge(id)
	require.NoError(t, err)
	assert.Equal(t, []byte("purge_badger_payload"), purged)

	_, err = store.Purge(id)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	// Purge missing secret
	_, err = store.Purge("non-existent-badger-id")
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	// Count decrements accurately on Purge
	countID, err := store.Create([]byte("count_purge"), time.Hour, 1)
	require.NoError(t, err)
	c, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(1), c)

	_, err = store.Purge(countID)
	require.NoError(t, err)
	c, err = store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(0), c)

	// Test Expired Fallback in ReadAndDestroy & Purge
	expID, err := store.Create([]byte("expired_payload"), 1*time.Millisecond, 1)
	require.NoError(t, err)
	expPurgeID, err := store.Create([]byte("expired_purge_payload"), 1*time.Millisecond, 1)
	require.NoError(t, err)
	time.Sleep(10 * time.Millisecond)

	_, _, err = store.ReadAndDestroy(expID)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)
	_, err = store.Purge(expPurgeID)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)
}

func TestBadgerDiskRestartInitializesCount(t *testing.T) {
	dir := t.TempDir()
	s1, err := New("badger://" + dir)
	require.NoError(t, err)

	_, err = s1.Create([]byte("persisted_one"), time.Hour, 1)
	require.NoError(t, err)
	require.NoError(t, s1.Close())

	s2, err := New("badger://" + dir)
	require.NoError(t, err)
	defer func() { _ = s2.Close() }()

	c, err := s2.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(1), c)

	bytesTotal, err := s2.StorageBytes()
	require.NoError(t, err)
	assert.Equal(t, int64(len("persisted_one")), bytesTotal)
}

func TestBadgerConcurrencyStress(t *testing.T) {
	store, err := New("badger://" + t.TempDir())
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	raceID, err := store.Create([]byte("badger-race-secret"), time.Hour, 1)
	require.NoError(t, err)

	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			_, _, readErr := store.ReadAndDestroy(raceID)
			if readErr == nil {
				winners.Add(1)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int32(1), winners.Load())

	hashID, err := store.Create([]byte("hash-purge-badger"), time.Hour, 1)
	require.NoError(t, err)
	sum := sha256.Sum256([]byte(hashID))
	var _ storage.HashPurger = store
	payload, err := store.PurgeByHash(hex.EncodeToString(sum[:]))
	require.NoError(t, err)
	assert.Equal(t, []byte("hash-purge-badger"), payload)
	_, err = store.PurgeByHash(hex.EncodeToString(sum[:]))
	require.ErrorIs(t, err, storage.ErrSecretNotFound)
}

func TestBadgerCloseErrorsNoExpiryAndPing(t *testing.T) {
	dir := t.TempDir()
	store, err := New("badger://" + dir)
	require.NoError(t, err)
	require.NoError(t, store.Ping())

	id, err := store.Create([]byte("badger-no-ttl"), 0, 2)
	require.NoError(t, err)
	b1, err := store.StorageBytes()
	require.NoError(t, err)
	assert.Equal(t, int64(len("badger-no-ttl")), b1)

	got, rem, err := store.ReadAndDestroy(id)
	require.NoError(t, err)
	assert.Equal(t, []byte("badger-no-ttl"), got)
	assert.Equal(t, 1, rem)

	var closeWG sync.WaitGroup
	for range 4 {
		closeWG.Go(func() {
			assert.NoError(t, store.Close())
		})
	}
	closeWG.Wait()

	require.Error(t, store.Ping())
	_, err = store.Count()
	require.Error(t, err)
	_, err = store.StorageBytes()
	require.Error(t, err)
	_, err = store.Create([]byte("after-close"), time.Minute, 1)
	require.Error(t, err)
	_, _, err = store.ReadAndDestroy(id)
	require.Error(t, err)
	_, err = store.PurgeByHash(strings.Repeat("0", 64))
	require.Error(t, err)
}
