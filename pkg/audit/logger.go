package audit

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultBufferSize sets the default async audit event queue capacity.
	DefaultBufferSize = 10000

	auditFileMode        = 0o640
	eventIDRandomBytes   = 6
	timestampFormatMilli = "2006-01-02T15:04:05.000Z"
)

type (
	// Config configures the asynchronous NDJSON audit pipeline.
	Config struct {
		LogPath    string
		BufferSize int
		FailClosed bool
		Logger     *slog.Logger
		OnDrop     func()
	}

	// Logger asynchronously serializes and flushes NDJSON audit events without blocking request handlers.
	Logger struct {
		mu          sync.RWMutex
		ch          chan Event
		closed      bool
		writer      io.WriteCloser
		syncer      interface{ Sync() error }
		failClosed  bool
		writeFailed atomic.Bool
		dropWarned  atomic.Bool
		onDrop      func()
		slog        *slog.Logger
		wg          sync.WaitGroup
	}
)

var (
	// ErrBufferFull indicates the non-blocking audit channel reached capacity in fail-closed mode.
	ErrBufferFull = errors.New("audit event buffer is full")
	// ErrAuditClosed indicates events cannot be emitted after Close was called in fail-closed mode.
	ErrAuditClosed = errors.New("audit logger is closed")
	// ErrAuditWriteFailed indicates underlying audit file writes failed while fail-closed mode is active.
	ErrAuditWriteFailed = errors.New("audit log write failed")
)

// New opens LogPath append-only (0640) and starts the background NDJSON drain worker.
func New(cfg Config) (*Logger, error) {
	if strings.TrimSpace(cfg.LogPath) == "" {
		return nil, errors.New("audit log path cannot be empty")
	}

	// #nosec G302,G304 -- Operator-configured audit file uses strict 0640 permissions
	f, err := os.OpenFile(cfg.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, auditFileMode)
	if err != nil {
		return nil, fmt.Errorf("opening audit log %q: %w", cfg.LogPath, err)
	}
	return NewWithWriter(f, cfg)
}

// NewWithWriter initializes an async audit Logger writing NDJSON lines into w (useful for tests).
func NewWithWriter(w io.WriteCloser, cfg Config) (*Logger, error) {
	if w == nil {
		return nil, errors.New("audit writer cannot be nil")
	}
	bufSize := cfg.BufferSize
	if bufSize <= 0 {
		bufSize = DefaultBufferSize
	}
	slogger := cfg.Logger
	if slogger == nil {
		slogger = slog.New(slog.DiscardHandler)
	}

	l := &Logger{
		ch:         make(chan Event, bufSize),
		writer:     w,
		failClosed: cfg.FailClosed,
		onDrop:     cfg.OnDrop,
		slog:       slogger,
	}
	if s, ok := w.(interface{ Sync() error }); ok {
		l.syncer = s
	}

	l.wg.Go(l.drainLoop)
	return l, nil
}

// BufferSize returns the configured capacity of the async audit queue.
func (l *Logger) BufferSize() int {
	if l == nil {
		return 0
	}
	return cap(l.ch)
}

// Close closes the intake channel, drains all queued events to disk, syncs, and closes the underlying writer.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}

	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.ch)
	}
	l.mu.Unlock()

	l.wg.Wait()

	var syncErr error
	if l.syncer != nil {
		syncErr = l.syncer.Sync()
	}
	closeErr := l.writer.Close()
	if closeErr != nil {
		return fmt.Errorf("closing audit writer: %w", closeErr)
	}
	if syncErr != nil && !errors.Is(syncErr, os.ErrInvalid) {
		return fmt.Errorf("syncing audit writer: %w", syncErr)
	}
	return nil
}

// EnsureEventDefaults populates missing Timestamp and EventID fields so upstream
// observers (e.g. webhooks) receive the exact same delivery identifier written to NDJSON logs.
func EnsureEventDefaults(ev *Event) {
	if ev == nil {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(timestampFormatMilli)
	}
	if ev.EventID == "" {
		ev.EventID = newEventID()
	}
}

// Emit enqueues an audit event non-blockingly. In default (fail-open) mode drops are metered and never fail callers.
func (l *Logger) Emit(ev Event) error {
	if l == nil {
		return nil
	}

	EnsureEventDefaults(&ev)

	l.mu.RLock()
	defer l.mu.RUnlock()

	if l.closed {
		l.recordDrop("audit logger closed")
		if l.failClosed {
			return ErrAuditClosed
		}
		return nil
	}
	if l.failClosed && l.writeFailed.Load() {
		l.recordDrop("previous audit disk write failed")
		return ErrAuditWriteFailed
	}

	select {
	case l.ch <- ev:
		return nil
	default:
		l.recordDrop("audit event buffer full")
		if l.failClosed {
			return ErrBufferFull
		}
		return nil
	}
}

// EnsureAvailable verifies the audit pipeline can accept events before executing irreversible operations.
func (l *Logger) EnsureAvailable() error {
	if l == nil || !l.failClosed {
		return nil
	}
	if l.writeFailed.Load() {
		return ErrAuditWriteFailed
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		return ErrAuditClosed
	}
	if len(l.ch) >= cap(l.ch) {
		return ErrBufferFull
	}
	return nil
}

// FailClosed reports whether requests should reject when audit writes cannot be queued/persisted.
func (l *Logger) FailClosed() bool {
	return l != nil && l.failClosed
}

func (l *Logger) drainLoop() {
	for ev := range l.ch {
		l.writeEvent(ev)
	}
}

func (l *Logger) recordDrop(reason string) {
	if l.onDrop != nil {
		l.onDrop()
	}
	if l.dropWarned.CompareAndSwap(false, true) {
		l.slog.Error("audit event dropped", "reason", reason)
	}
}

func (l *Logger) writeEvent(ev Event) {
	line, err := json.Marshal(ev)
	if err != nil {
		l.recordDrop("marshaling audit event")
		l.slog.Error("failed to marshal audit event", "event_type", ev.EventType, "error", err)
		return
	}
	line = append(line, '\n')

	if _, err := l.writer.Write(line); err != nil {
		l.writeFailed.Store(true)
		l.recordDrop("writing audit event to file")
		l.slog.Error("failed to write audit event", "event_type", ev.EventType, "error", err)
	}
}

func newEventID() string {
	var b [eventIDRandomBytes]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return fmt.Sprintf("evt_%d", time.Now().UnixNano())
	}
	return "evt_" + hex.EncodeToString(b[:])
}
