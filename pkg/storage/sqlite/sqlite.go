// Package sqlite implements the OTS storage.Storage interface backed by a 100% pure Go, CGO-free SQLite database.
//
// Objectives:
// - Provide lightweight, zero-dependency embedded file or in-memory persistence for secrets.
// - Ensure high-concurrency safety using WAL journal mode, busy timeouts, and SQL transactions.
// - Automatically purge expired secrets via a background periodic cleanup ticker.
//
// Core Components:
// - Storage: Encapsulating database handle (*sql.DB), cleanup ticker stop channel, and close sync.Once.
// - New: Parses connection URIs ("sqlite:///path/to/ots.db" or "sqlite://:memory:"), initializes WAL mode, and creates table schemas.
// - Create, ReadAndDestroy, Delete, CleanupExpired: Perform atomic CRUD operations and read-and-destroy one-time access semantics.
//
// Data Flow:
// 1. New() -> Open modernc.org/sqlite DB -> Enable WAL & busy_timeout -> CREATE TABLE IF NOT EXISTS secrets.
// 2. Create() -> Insert secret with calculated expires_at and requested_reads count.
// 3. ReadAndDestroy() -> BeginTx -> SELECT secret & remaining reads -> Decrement reads or DELETE if final read -> Commit.
package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	_ "modernc.org/sqlite" // SQLite database driver registration

	"github.com/edsilegxrepo/ots/pkg/storage"
)

const (
	sqliteMaxOpenConns    = 10
	sqliteMaxIdleConns    = 5
	sqlitePingTimeout     = 2 * time.Second
	sqliteOpTimeout       = 5 * time.Second
	sqliteCleanupInterval = 30 * time.Second
)

// Storage implements the storage.Storage interface backed by SQLite
type Storage struct {
	db        *sql.DB
	inMemory  bool
	closeOnce sync.Once
	stopChan  chan struct{}
	wg        sync.WaitGroup
}

// New initializes a pure Go SQLite storage instance (e.g. "sqlite:///path/to/ots.db" or "sqlite://:memory:")
func New(connStr string) (*Storage, error) {
	dbPath, inMemory := storage.ParseStorageURIPath(connStr, "sqlite")

	pragmas := "_pragma=busy_timeout(5000)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-64000)&_txlock=immediate"
	var dsn string
	if inMemory {
		dsn = "file::memory:?" + pragmas
	} else {
		pragmas += "&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
		if runtime.GOOS == "windows" {
			pragmas += "&_pragma=locking_mode(NORMAL)"
		} else {
			pragmas += "&_pragma=mmap_size(268435456)"
		}
		dsn = filepath.ToSlash(dbPath) + "?" + pragmas
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlite open database: %w", err)
	}

	if inMemory {
		// Single pooled connection keeps in-memory DB state consistent across concurrent queries
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
	} else {
		db.SetMaxOpenConns(sqliteMaxOpenConns)
		db.SetMaxIdleConns(sqliteMaxIdleConns)
		if runtime.GOOS == "windows" {
			db.SetMaxIdleConns(2)
		}
	}

	// Initialize table schema
	schema := `
	CREATE TABLE IF NOT EXISTS secrets (
		id TEXT PRIMARY KEY,
		payload BLOB NOT NULL,
		reads INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_expires_at ON secrets(expires_at);
	`
	initCtx, initCancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer initCancel()
	if _, err := db.ExecContext(initCtx, schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite init schema: %w", err)
	}

	s := &Storage{
		db:       db,
		inMemory: inMemory,
		stopChan: make(chan struct{}),
	}

	// Start background cleanup ticker
	s.wg.Go(s.startExpirationTicker)

	return s, nil
}

// Close closes the SQLite database connection cleanly (checkpointing WAL inside closeOnce for file-backed Active-Standby failover).
func (s *Storage) Close() error {
	var checkpointErr error
	s.closeOnce.Do(func() {
		close(s.stopChan)
		s.wg.Wait()
		if !s.inMemory {
			checkpointErr = s.checkpointWALTruncate()
		}
	})
	if err := s.db.Close(); err != nil {
		if checkpointErr != nil {
			return fmt.Errorf("sqlite close db (%w; %w)", checkpointErr, err)
		}
		return fmt.Errorf("sqlite close db: %w", err)
	}
	return checkpointErr
}

// Count returns the total number of unexpired secrets
func (s *Storage) Count() (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	now := time.Now().Unix()
	var count int64
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM secrets WHERE expires_at = 0 OR expires_at > ?;", now).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("sqlite count query: %w", err)
	}
	return count, nil
}

// Create inserts a raw binary secret blob with total allowed reads and returns its ID
func (s *Storage) Create(payload []byte, expireIn time.Duration, reads int) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()

	id := storage.GenerateUUID()
	reads = storage.NormalizeReads(reads)
	expiresAt := storage.CalculateExpiryUnix(expireIn)

	query := "INSERT INTO secrets (id, payload, reads, expires_at) VALUES (?, ?, ?, ?);"
	_, err := s.db.ExecContext(ctx, query, id, payload, reads, expiresAt)
	if err != nil {
		return "", fmt.Errorf("sqlite insert secret: %w", err)
	}

	return id, nil
}

// Ping verifies SQLite database connectivity.
func (s *Storage) Ping() error {
	ctx, cancel := context.WithTimeout(context.Background(), sqlitePingTimeout)
	defer cancel()
	if err := s.db.PingContext(ctx); err != nil {
		return fmt.Errorf("sqlite ping: %w", err)
	}
	return nil
}

// Purge immediately destroys a stored secret entry in a single atomic SQL transaction
func (s *Storage) Purge(id string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("sqlite begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().Unix()
	var (
		payload   []byte
		expiresAt int64
	)
	err = tx.QueryRowContext(ctx, "SELECT payload, expires_at FROM secrets WHERE id = ?;", id).Scan(&payload, &expiresAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, storage.ErrSecretNotFound
		}
		return nil, fmt.Errorf("sqlite select payload: %w", err)
	}

	_, err = tx.ExecContext(ctx, "DELETE FROM secrets WHERE id = ?;", id)
	if err != nil {
		return nil, fmt.Errorf("sqlite purge delete: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("sqlite commit purge: %w", err)
	}

	if expiresAt > 0 && expiresAt <= now {
		return nil, storage.ErrSecretNotFound
	}

	return payload, nil
}

// PurgeByHash destroys the active SQLite secret whose ID SHA-256 hex digest equals idHash.
func (s *Storage) PurgeByHash(idHash string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()

	matchedID, err := s.findMatchingIDByHash(ctx, idHash)
	if err != nil {
		return nil, err
	}
	if matchedID == "" {
		return nil, storage.ErrSecretNotFound
	}
	return s.Purge(matchedID)
}

// ReadAndDestroy returns raw binary secret payload, decrements remaining reads, and destroys entry when reads <= 0
func (s *Storage) ReadAndDestroy(id string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("sqlite begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().Unix()
	var (
		payload   []byte
		reads     int
		expiresAt int64
	)

	query := "SELECT payload, reads, expires_at FROM secrets WHERE id = ?;"
	err = tx.QueryRowContext(ctx, query, id).Scan(&payload, &reads, &expiresAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, 0, storage.ErrSecretNotFound
		}
		return nil, 0, fmt.Errorf("sqlite scan row: %w", err)
	}

	// Check expiration
	if expiresAt > 0 && expiresAt <= now {
		_, _ = tx.ExecContext(ctx, "DELETE FROM secrets WHERE id = ?;", id)
		_ = tx.Commit()
		return nil, 0, storage.ErrSecretNotFound
	}

	readsRemaining := reads - 1

	if readsRemaining <= 0 {
		_, err = tx.ExecContext(ctx, "DELETE FROM secrets WHERE id = ?;", id)
		if err != nil {
			return nil, 0, fmt.Errorf("sqlite delete secret: %w", err)
		}
	} else {
		_, err = tx.ExecContext(ctx, "UPDATE secrets SET reads = ? WHERE id = ?;", readsRemaining, id)
		if err != nil {
			return nil, 0, fmt.Errorf("sqlite update remaining reads: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, 0, fmt.Errorf("sqlite commit transaction: %w", err)
	}

	return payload, readsRemaining, nil
}

// StorageBytes returns the sum of live non-expired payload bytes in SQLite.
func (s *Storage) StorageBytes() (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	now := time.Now().Unix()
	var total int64
	err := s.db.QueryRowContext(ctx, "SELECT COALESCE(SUM(LENGTH(payload)), 0) FROM secrets WHERE expires_at = 0 OR expires_at > ?;", now).Scan(&total)
	if err != nil {
		return 0, fmt.Errorf("sqlite storage bytes query: %w", err)
	}
	return total, nil
}

// Type returns the canonical storage backend identifier.
func (*Storage) Type() string { return "sqlite" }

func (s *Storage) checkpointWALTruncate() error {
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	var busy, logFrames, checkpointed int
	if err := s.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE);").Scan(&busy, &logFrames, &checkpointed); err != nil {
		return fmt.Errorf("sqlite wal checkpoint: %w", err)
	}
	if busy != 0 {
		return fmt.Errorf("sqlite wal checkpoint busy (busy=%d, log=%d, checkpointed=%d)", busy, logFrames, checkpointed)
	}
	return nil
}

func (s *Storage) findMatchingIDByHash(ctx context.Context, idHash string) (string, error) {
	now := time.Now().Unix()
	rows, err := s.db.QueryContext(ctx, "SELECT id FROM secrets WHERE expires_at = 0 OR expires_at > ?;", now)
	if err != nil {
		return "", fmt.Errorf("sqlite query hashes: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var id string
		if scanErr := rows.Scan(&id); scanErr != nil {
			return "", fmt.Errorf("sqlite scan secret id: %w", scanErr)
		}
		if storage.MatchesIDHash(id, idHash) {
			return id, nil
		}
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		return "", fmt.Errorf("sqlite iterate secret hashes: %w", rowsErr)
	}
	return "", nil
}

func (s *Storage) startExpirationTicker() {
	ticker := time.NewTicker(sqliteCleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopChan:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
			now := time.Now().Unix()
			_, _ = s.db.ExecContext(ctx, "DELETE FROM secrets WHERE expires_at > 0 AND expires_at <= ?;", now)
			cancel()
		}
	}
}
