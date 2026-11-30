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

const badgerMaxConflictRetries = 8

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
	stopChan     chan struct{}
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
		return nil, err
	}

	s := &Storage{
		db:       db,
		stopChan: make(chan struct{}),
	}

	if !inMemory {
		s.initCount()
	}

	// Start value log GC ticker
	go s.startGCTicker()

	return s, nil
}

func (s *Storage) initCount() {
	now := time.Now()
	var count int64
	_ = s.db.View(func(txn *badgerdb.Txn) error {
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
			count++
		}
		return nil
	})
	s.countTracker.Store(count)
}

// Close closes the BadgerDB database and stops background tickers
func (s *Storage) Close() error {
	s.closeOnce.Do(func() {
		close(s.stopChan)
	})
	return s.db.Close()
}

func (s *Storage) startGCTicker() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopChan:
			return
		case <-ticker.C:
			for s.db.RunValueLogGC(0.5) == nil {
			}
		}
	}
}

// Ping verifies that the BadgerDB instance is still open.
func (s *Storage) Ping() error {
	if s.db.IsClosed() {
		return errors.New("badger database is closed")
	}
	return nil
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

// Count returns the estimated number of active secrets
func (s *Storage) Count() (int64, error) {
	c := s.countTracker.Load()
	if c < 0 {
		return 0, nil
	}
	return c, nil
}

func (s *Storage) updateWithRetry(fn func(*badgerdb.Txn) error) error {
	var err error
	for range badgerMaxConflictRetries {
		err = s.db.Update(fn)
		if err == nil || !errors.Is(err, badgerdb.ErrConflict) {
			return err
		}
	}
	return err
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
		return "", err
	}

	err = s.updateWithRetry(func(txn *badgerdb.Txn) error {
		e := badgerdb.NewEntry([]byte(id), data)
		if expireIn > 0 {
			e = e.WithTTL(expireIn)
		}
		return txn.SetEntry(e)
	})
	if err != nil {
		return "", err
	}

	s.countTracker.Add(1)
	return id, nil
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
			if err == badgerdb.ErrKeyNotFound {
				notFound = true
				return storage.ErrSecretNotFound
			}
			return err
		}

		var entry badgerSecretEntry
		err = item.Value(func(val []byte) error {
			return json.Unmarshal(val, &entry)
		})
		if err != nil {
			return err
		}

		// Check expiration fallback
		if !entry.ExpiresAt.IsZero() && !time.Now().Before(entry.ExpiresAt) {
			if delErr := txn.Delete([]byte(id)); delErr != nil {
				return delErr
			}
			expiredDeleted = true
			return nil
		}

		entry.ReadsRemaining--
		content = entry.Content
		readsRemaining = entry.ReadsRemaining

		if entry.ReadsRemaining <= 0 {
			destroyed = true
			return txn.Delete([]byte(id))
		}

		// Re-save with updated remaining reads and remaining TTL
		updatedData, err := json.Marshal(entry)
		if err != nil {
			return err
		}

		e := badgerdb.NewEntry([]byte(id), updatedData)
		if !entry.ExpiresAt.IsZero() {
			remainingTTL := time.Until(entry.ExpiresAt)
			if remainingTTL > 0 {
				e = e.WithTTL(remainingTTL)
			}
		}

		return txn.SetEntry(e)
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
			return err
		}

		var entry badgerSecretEntry
		err = item.Value(func(val []byte) error {
			return json.Unmarshal(val, &entry)
		})
		if err != nil {
			return err
		}

		if !entry.ExpiresAt.IsZero() && !time.Now().Before(entry.ExpiresAt) {
			expired = true
			return txn.Delete([]byte(id))
		}

		content = entry.Content
		return txn.Delete([]byte(id))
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
