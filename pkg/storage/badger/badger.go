// Package badger implements the OTS storage.Storage interface backed by BadgerDB v4 LSM-tree key-value store.
//
// Objectives:
// - Provide high-performance embedded disk or in-memory persistence using log-structured merge trees.
// - Leverage BadgerDB's native entry-level TTL expiration (WithTTL) and ACID transactions.
// - Periodically trigger value log garbage collection (RunValueLogGC) to maintain optimal disk space utilization.
//
// Core Components:
// - Storage: Wraps *badgerdb.DB instance, close sync.Once, and background GC ticker.
// - badgerSecretEntry: Internal JSON struct encapsulating secret payload, expiry timestamp, and remaining reads.
// - New, Create, ReadAndDestroy, Delete, CleanupExpired: Implements atomic one-time secret operations.
//
// Data Flow:
// 1. New() -> Open badgerdb.DefaultOptions (in-memory or disk path) -> Start background GC ticker.
// 2. Create() -> Marshal badgerSecretEntry -> db.Update Tx -> SetEntry with WithTTL(expireIn).
// 3. ReadAndDestroy() -> db.Update Tx -> Get item -> Unmarshal entry -> Decrement remaining reads or Delete -> Commit.
package badger

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	badgerdb "github.com/dgraph-io/badger/v4"
	"github.com/dgraph-io/badger/v4/options"

	"github.com/edsilegxrepo/ots/pkg/storage"
)

const (
	badgerMaxConflictRetries = 8
	badgerGCInterval         = 5 * time.Minute
	badgerGCDiscardRatio     = 0.5
)

type badgerSecretEntry struct {
	Content        []byte    `json:"c"`
	ExpiresAt      time.Time `json:"e"`
	ReadsRemaining int       `json:"r"`
}

// Storage implements storage.Storage backed by BadgerDB
type Storage struct {
	countTracker atomic.Int64
	db           *badgerdb.DB
	closeOnce    sync.Once
	closeErr     error
	stopChan     chan struct{}
	wg           sync.WaitGroup
}

// New initializes a BadgerDB storage instance (e.g. "badger:///path/to/data" or "badger://:memory:")
func New(connStr string) (*Storage, error) {
	dbPath, inMemory := storage.ParseStorageURIPath(connStr, "badger")

	var opts badgerdb.Options
	if inMemory || dbPath == "" {
		opts = badgerdb.DefaultOptions("").WithInMemory(true)
	} else {
		opts = badgerdb.DefaultOptions(dbPath)
	}
	opts = opts.WithLogger(nil).WithCompression(options.ZSTD)

	db, err := badgerdb.Open(opts)
	if err != nil {
		return nil, fmt.Errorf("badger open db: %w", err)
	}

	s := &Storage{
		db:       db,
		stopChan: make(chan struct{}),
	}

	if !inMemory {
		if err := s.initCount(); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("badger initial key count: %w", err)
		}
	}

	// Start value log GC ticker
	s.wg.Go(s.startGCTicker)

	return s, nil
}

// Close closes the BadgerDB database and stops background tickers, syncing disk state cleanly for Active-Standby failover.
func (s *Storage) Close() error {
	s.closeOnce.Do(func() {
		close(s.stopChan)
		s.wg.Wait()
		if !s.db.Opts().InMemory && !s.db.IsClosed() {
			if err := s.db.Sync(); err != nil {
				_ = s.db.Close()
				s.closeErr = fmt.Errorf("badger sync db: %w", err)
				return
			}
		}
		if err := s.db.Close(); err != nil {
			s.closeErr = fmt.Errorf("badger close db: %w", err)
		}
	})
	return s.closeErr
}

// Count returns the accurate number of live non-expired secrets in BadgerDB.
func (s *Storage) Count() (int64, error) {
	if s.db.IsClosed() {
		return 0, errors.New("badger database is closed")
	}
	var count int64
	opts := badgerdb.DefaultIteratorOptions
	opts.PrefetchValues = false
	if err := s.db.View(func(txn *badgerdb.Txn) error {
		it := txn.NewIterator(opts)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			count++
		}
		return nil
	}); err != nil {
		return 0, fmt.Errorf("badger count scan: %w", err)
	}
	s.countTracker.Store(count)
	return count, nil
}

// Create inserts a raw binary secret blob with native TTL expiration and total allowed reads
func (s *Storage) Create(payload []byte, expireIn time.Duration, reads int) (string, error) {
	id := storage.GenerateUUID()
	reads = storage.NormalizeReads(reads)
	expiresAt := storage.CalculateExpiry(expireIn)

	entry := badgerSecretEntry{
		Content:        payload,
		ExpiresAt:      expiresAt,
		ReadsRemaining: reads,
	}

	data, err := json.Marshal(entry)
	if err != nil {
		return "", fmt.Errorf("badger marshal entry: %w", err)
	}

	err = s.updateWithRetry(func(txn *badgerdb.Txn) error {
		e := badgerdb.NewEntry([]byte(id), data)
		if expireIn > 0 {
			e = e.WithTTL(expireIn)
		}
		if setErr := txn.SetEntry(e); setErr != nil {
			return fmt.Errorf("badger set entry: %w", setErr)
		}
		return nil
	})
	if err != nil {
		return "", err
	}

	s.countTracker.Add(1)
	return id, nil
}

// Ping verifies that the BadgerDB instance is still open.
func (s *Storage) Ping() error {
	if s.db.IsClosed() {
		return errors.New("badger database is closed")
	}
	return nil
}

// Purge immediately destroys a stored secret entry in BadgerDB
func (s *Storage) Purge(id string) ([]byte, error) {
	var (
		content  []byte
		notFound bool
		expired  bool
	)

	err := s.updateWithRetry(func(txn *badgerdb.Txn) error {
		content = nil
		notFound = false
		expired = false

		item, err := txn.Get([]byte(id))
		if err != nil {
			if errors.Is(err, badgerdb.ErrKeyNotFound) {
				notFound = true
				return storage.ErrSecretNotFound
			}
			return fmt.Errorf("badger get purge item: %w", err)
		}

		var entry badgerSecretEntry
		err = item.Value(func(val []byte) error {
			return json.Unmarshal(val, &entry)
		})
		if err != nil {
			return fmt.Errorf("badger read purge value: %w", err)
		}

		if !entry.ExpiresAt.IsZero() && !time.Now().Before(entry.ExpiresAt) {
			expired = true
		} else {
			content = entry.Content
		}
		if delErr := txn.Delete([]byte(id)); delErr != nil {
			return fmt.Errorf("badger purge delete: %w", delErr)
		}
		return nil
	})

	if notFound || errors.Is(err, badgerdb.ErrKeyNotFound) || errors.Is(err, storage.ErrSecretNotFound) {
		return nil, storage.ErrSecretNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("badger purge transaction: %w", err)
	}

	s.countTracker.Add(-1)
	if expired {
		return nil, storage.ErrSecretNotFound
	}

	return content, nil
}

// PurgeByHash destroys the active BadgerDB secret whose ID SHA-256 hex digest equals idHash.
func (s *Storage) PurgeByHash(idHash string) ([]byte, error) {
	if s.db.IsClosed() {
		return nil, errors.New("badger database is closed")
	}
	var matchedID string
	opts := badgerdb.DefaultIteratorOptions
	opts.PrefetchValues = false
	if err := s.db.View(func(txn *badgerdb.Txn) error {
		it := txn.NewIterator(opts)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			candidate := string(it.Item().Key())
			if storage.MatchesIDHash(candidate, idHash) {
				matchedID = candidate
				return nil
			}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("badger scan hash: %w", err)
	}
	if matchedID == "" {
		return nil, storage.ErrSecretNotFound
	}
	return s.Purge(matchedID)
}

// ReadAndDestroy returns raw binary secret payload, decrements remaining reads, and destroys entry when reads <= 0
func (s *Storage) ReadAndDestroy(id string) ([]byte, int, error) {
	var (
		content        []byte
		readsRemaining int
		notFound       bool
		expiredDeleted bool
		destroyed      bool
	)

	err := s.updateWithRetry(func(txn *badgerdb.Txn) error {
		content = nil
		readsRemaining = 0
		notFound = false
		expiredDeleted = false
		destroyed = false

		item, err := txn.Get([]byte(id))
		if err != nil {
			if errors.Is(err, badgerdb.ErrKeyNotFound) {
				notFound = true
				return storage.ErrSecretNotFound
			}
			return fmt.Errorf("badger get item: %w", err)
		}

		var entry badgerSecretEntry
		err = item.Value(func(val []byte) error {
			return json.Unmarshal(val, &entry)
		})
		if err != nil {
			return fmt.Errorf("badger read value: %w", err)
		}

		// Check expiration fallback
		if !entry.ExpiresAt.IsZero() && !time.Now().Before(entry.ExpiresAt) {
			if delErr := txn.Delete([]byte(id)); delErr != nil {
				return fmt.Errorf("badger delete expired entry: %w", delErr)
			}
			expiredDeleted = true
			return nil
		}

		content = entry.Content
		readsRemaining, destroyed, err = decrementOrDeleteBadgerTx(txn, id, entry)
		return err
	})

	if notFound || errors.Is(err, storage.ErrSecretNotFound) {
		return nil, 0, storage.ErrSecretNotFound
	}
	if err != nil {
		return nil, 0, fmt.Errorf("badger update transaction: %w", err)
	}
	if expiredDeleted {
		s.countTracker.Add(-1)
		return nil, 0, storage.ErrSecretNotFound
	}
	if destroyed {
		s.countTracker.Add(-1)
	}

	return content, readsRemaining, nil
}

// StorageBytes returns the total payload byte size of all non-expired secrets in BadgerDB.
func (s *Storage) StorageBytes() (int64, error) {
	now := time.Now()
	var total int64
	err := s.db.View(func(txn *badgerdb.Txn) error {
		it := txn.NewIterator(badgerdb.DefaultIteratorOptions)
		defer it.Close()
		for it.Rewind(); it.Valid(); it.Next() {
			var entry badgerSecretEntry
			if err := it.Item().Value(func(val []byte) error {
				return json.Unmarshal(val, &entry)
			}); err != nil {
				continue
			}
			if !entry.ExpiresAt.IsZero() && !now.Before(entry.ExpiresAt) {
				continue
			}
			total += int64(len(entry.Content))
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("badger storage bytes scan: %w", err)
	}
	return total, nil
}

// Type returns the canonical storage backend identifier.
func (*Storage) Type() string { return "badger" }

func (s *Storage) initCount() error {
	_, err := s.Count()
	return err
}

func (s *Storage) startGCTicker() {
	ticker := time.NewTicker(badgerGCInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopChan:
			return
		case <-ticker.C:
			for {
				if err := s.db.RunValueLogGC(badgerGCDiscardRatio); err != nil {
					break
				}
			}
			_, _ = s.Count()
		}
	}
}

func (s *Storage) updateWithRetry(fn func(*badgerdb.Txn) error) error {
	var err error
	for range badgerMaxConflictRetries {
		err = s.db.Update(fn)
		if err == nil || !errors.Is(err, badgerdb.ErrConflict) {
			if err != nil {
				return fmt.Errorf("badger transaction failed: %w", err)
			}
			return nil
		}
	}
	return fmt.Errorf("badger transaction conflict retries exhausted: %w", err)
}

func decrementOrDeleteBadgerTx(txn *badgerdb.Txn, id string, entry badgerSecretEntry) (readsRemaining int, destroyed bool, err error) {
	entry.ReadsRemaining--
	readsRemaining = entry.ReadsRemaining

	if entry.ReadsRemaining <= 0 {
		if delErr := txn.Delete([]byte(id)); delErr != nil {
			return 0, false, fmt.Errorf("badger delete read entry: %w", delErr)
		}
		return 0, true, nil
	}

	updatedData, err := json.Marshal(entry)
	if err != nil {
		return 0, false, fmt.Errorf("badger marshal updated entry: %w", err)
	}

	e := badgerdb.NewEntry([]byte(id), updatedData)
	if !entry.ExpiresAt.IsZero() {
		if remainingTTL := time.Until(entry.ExpiresAt); remainingTTL > 0 {
			e = e.WithTTL(remainingTTL)
		}
	}

	if setErr := txn.SetEntry(e); setErr != nil {
		return 0, false, fmt.Errorf("badger update entry: %w", setErr)
	}
	return readsRemaining, false, nil
}
