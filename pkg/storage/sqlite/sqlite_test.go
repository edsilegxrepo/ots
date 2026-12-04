// Package sqlite - Pure Go SQLite Storage Engine Unit Test Suite
//
// Test Strategy Explanation:
// - Interface Contract Conformance: Verifies that SQLite engine satisfies the core storage.Storage interface contract.
// - Creation & Multi-Read Destruction: Validates atomic secret creation, multi-read counter decrement, and final read deletion.
// - Expiration & Background Purge: Tests secret TTL boundary expiration and periodic background ticker cleanup routines.
package sqlite

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/storage"
)

func TestSQLiteStorageInterfaceContract(t *testing.T) {
	store, err := New("sqlite://:memory:")
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	// Count initial
	count, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(0), count)

	// Create single-read secret
	id1, err := store.Create([]byte("secret_content_1"), time.Hour, 1)
	require.NoError(t, err)
	assert.NotEmpty(t, id1)

	count, err = store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(1), count)

	// Read and destroy single-read secret
	content, remaining, err := store.ReadAndDestroy(id1)
	require.NoError(t, err)
	assert.Equal(t, []byte("secret_content_1"), content)
	assert.Equal(t, 0, remaining)

	// Second read returns ErrSecretNotFound
	_, _, err = store.ReadAndDestroy(id1)
	assert.Equal(t, storage.ErrSecretNotFound, err)

	// Create multi-read secret (3 reads)
	id2, err := store.Create([]byte("multi_read_secret"), time.Hour, 3)
	require.NoError(t, err)

	// Read 1 (2 remaining)
	content, remaining, err = store.ReadAndDestroy(id2)
	require.NoError(t, err)
	assert.Equal(t, []byte("multi_read_secret"), content)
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

func TestSQLiteDiskStorage(t *testing.T) {
	tmpDir := t.TempDir()
	dbFile := tmpDir + "/ots_test.db"
	store, err := New("sqlite://" + dbFile)
	require.NoError(t, err)

	id, err := store.Create([]byte("disk_sqlite_secret"), time.Hour, 1)
	require.NoError(t, err)

	content, remaining, err := store.ReadAndDestroy(id)
	require.NoError(t, err)
	assert.Equal(t, []byte("disk_sqlite_secret"), content)
	assert.Equal(t, 0, remaining)

	require.NoError(t, store.Close())
}

func TestSQLiteExpiration(t *testing.T) {
	store, err := New("sqlite://:memory:")
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	id, err := store.Create([]byte("expired_secret"), time.Second, 1)
	require.NoError(t, err)

	time.Sleep(1500 * time.Millisecond)

	_, _, err = store.ReadAndDestroy(id)
	assert.Equal(t, storage.ErrSecretNotFound, err)
}

func TestSQLitePurgeAndCleanup(t *testing.T) {
	store, err := New("sqlite://:memory:")
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	// Test Purge
	id, err := store.Create([]byte("purge_sqlite_payload"), time.Hour, 1)
	require.NoError(t, err)

	purged, err := store.Purge(id)
	require.NoError(t, err)
	assert.Equal(t, []byte("purge_sqlite_payload"), purged)

	// Purging deleted secret returns ErrSecretNotFound
	_, err = store.Purge(id)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	// Purge non-existent secret
	_, err = store.Purge("missing-id")
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	// Test Expired Secret via ReadAndDestroy & Purge
	expID, err := store.Create([]byte("expired_payload"), time.Millisecond, 1)
	require.NoError(t, err)
	expPurgeID, err := store.Create([]byte("expired_purge_payload"), time.Millisecond, 1)
	require.NoError(t, err)
	time.Sleep(1100 * time.Millisecond)

	_, _, err = store.ReadAndDestroy(expID)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)
	_, err = store.Purge(expPurgeID)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	c, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(0), c)

	// Test URI path parsing for relative and drive paths
	relPath, mem := storage.ParseStorageURIPath("sqlite://./sub/ots.db", "sqlite")
	assert.False(t, mem)
	assert.Contains(t, relPath, "sub")
	winPath, mem := storage.ParseStorageURIPath("sqlite:///C:/temp/ots.db", "sqlite")
	assert.False(t, mem)
	assert.Contains(t, winPath, "C:")
}

func TestSQLiteDiskRestartAndConcurrencyStress(t *testing.T) {
	dbFile := filepath.Join(t.TempDir(), "persist.db")

	s1, err := New("sqlite://" + dbFile)
	require.NoError(t, err)

	id, err := s1.Create([]byte("across-restart-secret"), time.Hour, 2)
	require.NoError(t, err)
	got1, rem1, err := s1.ReadAndDestroy(id)
	require.NoError(t, err)
	assert.Equal(t, []byte("across-restart-secret"), got1)
	assert.Equal(t, 1, rem1)
	require.NoError(t, s1.Close())

	// Reopen DB and verify remaining read survived cleanly
	s2, err := New("sqlite://" + dbFile)
	require.NoError(t, err)
	defer func() { _ = s2.Close() }()

	got2, rem2, err := s2.ReadAndDestroy(id)
	require.NoError(t, err)
	assert.Equal(t, []byte("across-restart-secret"), got2)
	assert.Equal(t, 0, rem2)

	// Concurrent single-winner ReadAndDestroy stress
	raceID, err := s2.Create([]byte("sqlite-race-secret"), time.Hour, 1)
	require.NoError(t, err)

	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			_, _, readErr := s2.ReadAndDestroy(raceID)
			if readErr == nil {
				winners.Add(1)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int32(1), winners.Load())

	hashID, err := s2.Create([]byte("hash-purge-sqlite"), time.Hour, 1)
	require.NoError(t, err)
	sum := sha256.Sum256([]byte(hashID))
	var _ storage.HashPurger = s2
	payload, err := s2.PurgeByHash(hex.EncodeToString(sum[:]))
	require.NoError(t, err)
	assert.Equal(t, []byte("hash-purge-sqlite"), payload)
	_, err = s2.PurgeByHash(hex.EncodeToString(sum[:]))
	require.ErrorIs(t, err, storage.ErrSecretNotFound)
}

func TestSQLiteBytesPingCloseAndNoExpiry(t *testing.T) {
	subDB := filepath.Join(t.TempDir(), "ots.db")
	store, err := New("sqlite://" + subDB)
	require.NoError(t, err)

	require.NoError(t, store.Ping())
	b0, err := store.StorageBytes()
	require.NoError(t, err)
	assert.Equal(t, int64(0), b0)

	// Zero expireIn persists without TTL and updates StorageBytes until final read.
	id, err := store.Create([]byte("no-ttl"), 0, 2)
	require.NoError(t, err)
	b1, err := store.StorageBytes()
	require.NoError(t, err)
	assert.Equal(t, int64(len("no-ttl")), b1)

	got1, rem1, err := store.ReadAndDestroy(id)
	require.NoError(t, err)
	assert.Equal(t, []byte("no-ttl"), got1)
	assert.Equal(t, 1, rem1)
	bMid, err := store.StorageBytes()
	require.NoError(t, err)
	assert.Equal(t, int64(len("no-ttl")), bMid)

	_, rem2, err := store.ReadAndDestroy(id)
	require.NoError(t, err)
	assert.Equal(t, 0, rem2)
	bEnd, err := store.StorageBytes()
	require.NoError(t, err)
	assert.Equal(t, int64(0), bEnd)

	// Concurrent reads/purges across pool + Close() idempotency and post-close Ping() error.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			cid, cErr := store.Create([]byte("pool"), time.Minute, 1)
			if assert.NoError(t, cErr) {
				_, pErr := store.Purge(cid)
				assert.NoError(t, pErr)
			}
		})
	}
	wg.Wait()

	require.NoError(t, store.Close())
	require.NoError(t, store.Close())
	require.Error(t, store.Ping())
}
