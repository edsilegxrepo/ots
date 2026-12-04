package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type blockingTestWriter struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	gate     chan struct{}
	closed   bool
	failNext bool
}

func (w *blockingTestWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	return nil
}

func (w *blockingTestWriter) Lines() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	raw := strings.TrimSpace(w.buf.String())
	if raw == "" {
		return nil
	}
	return strings.Split(raw, "\n")
}

func (w *blockingTestWriter) Write(p []byte) (int, error) {
	if w.gate != nil {
		<-w.gate
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failNext {
		return 0, errors.New("simulated disk full")
	}
	n, err := w.buf.Write(p)
	if err != nil {
		return n, fmt.Errorf("test buffer write: %w", err)
	}
	return n, nil
}

func TestAuditLoggerGracefulDrainAndHashing(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.ndjson")
	var drops atomic.Int64

	l, err := New(Config{
		LogPath:    auditPath,
		BufferSize: 16,
		OnDrop: func() {
			drops.Add(1)
		},
	})
	require.NoError(t, err)
	assert.Equal(t, 16, l.BufferSize())

	// Zero or negative buffer size defaults cleanly to DefaultBufferSize.
	defaulted, err := NewWithWriter(&blockingTestWriter{gate: make(chan struct{})}, Config{BufferSize: 0})
	require.NoError(t, err)
	assert.Equal(t, DefaultBufferSize, defaulted.BufferSize())
	require.NoError(t, defaulted.Close())

	rawID := "4f8a2b3c-4d5e-6f7a-8b9c-0d1e2f3a4b5c"
	reads := 1
	require.NoError(t, l.Emit(Event{
		EventType: EventSecretCreated,
		Actor: Actor{
			IP:           "127.0.0.1",
			User:         "alice",
			Groups:       []string{"DevOps"},
			AuthProvider: "local",
		},
		Resource: Resource{
			SecretIDPrefix:   PrefixSecretID(rawID),
			RedisKeyHash:     HashResourceID(rawID),
			StorageBackend:   "sqlite",
			PayloadSizeBytes: 512,
			ExpirySeconds:    3600,
			ReadsRemaining:   &reads,
		},
		Access: Access{
			Type:       "create",
			HTTPMethod: "POST",
			Path:       SanitizeAuditPath("/api/create/raw"),
			StatusCode: 201,
			DurationMS: 1.5,
		},
	}))
	require.NoError(t, l.Emit(Event{
		EventType: EventAuthFailure,
		Actor: Actor{
			IP:           "127.0.0.1",
			User:         "anonymous",
			AuthProvider: "none",
		},
		Access: Access{
			Type:       "auth",
			HTTPMethod: "GET",
			Path:       "/api/get/{id}",
			StatusCode: 401,
		},
	}))
	require.NoError(t, l.Close())
	assert.Zero(t, drops.Load())

	f, err := os.ReadFile(auditPath) //#nosec:G304 // Test path under t.TempDir()
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(f)), "\n")
	require.Len(t, lines, 2)
	assert.NotContains(t, lines[0], rawID)
	assert.Contains(t, lines[0], `"redis_key_hash":"`+HashResourceID(rawID)+`"`)
	assert.Contains(t, lines[0], `"secret_id_prefix":"4f8a..."`)
	assert.Contains(t, lines[1], `"groups":[]`)
	assert.NotContains(t, lines[1], `"groups":null`)

	var decoded Event
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &decoded))
	assert.Equal(t, EventSecretCreated, decoded.EventType)
	assert.Equal(t, "/api/get/{id}", SanitizeAuditPath("/api/get/"+rawID))
	assert.Equal(t, "/api/get/{id}", SanitizeAuditPath("/get/"+rawID))
	assert.Equal(t, "/api/burn/{id}", SanitizeAuditPath("/api/burn/"+rawID))
	assert.Equal(t, "/api/burn/{id}", SanitizeAuditPath("/burn/"+rawID))
	assert.Equal(t, "/api/create/raw", SanitizeAuditPath("/create/raw"))
}

func TestAuditLoggerDropAndFailClosed(t *testing.T) {
	t.Run("fail-open meters drops on full buffer", func(t *testing.T) {
		gate := make(chan struct{})
		w := &blockingTestWriter{gate: gate}
		var drops atomic.Int64
		l, err := NewWithWriter(w, Config{
			BufferSize: 1,
			FailClosed: false,
			OnDrop:     func() { drops.Add(1) },
		})
		require.NoError(t, err)

		for range 8 {
			require.NoError(t, l.Emit(Event{EventType: EventSecretCreated}))
		}
		assert.Positive(t, drops.Load())

		close(gate)
		require.NoError(t, l.Close())
		assert.True(t, w.closed)
		assert.NotEmpty(t, w.Lines())
	})

	t.Run("fail-closed rejects when buffer full or write failed", func(t *testing.T) {
		gate := make(chan struct{})
		w := &blockingTestWriter{gate: gate}
		var drops atomic.Int64
		l, err := NewWithWriter(w, Config{
			BufferSize: 1,
			FailClosed: true,
			OnDrop:     func() { drops.Add(1) },
		})
		require.NoError(t, err)

		var sawFull bool
		for range 8 {
			if emitErr := l.Emit(Event{EventType: EventSecretBurned}); errors.Is(emitErr, ErrBufferFull) {
				sawFull = true
				break
			}
		}
		assert.True(t, sawFull)
		assert.Positive(t, drops.Load())

		close(gate)
		require.NoError(t, l.Close())
		require.ErrorIs(t, l.Emit(Event{EventType: EventSecretBurned}), ErrAuditClosed)
		require.ErrorIs(t, l.EnsureAvailable(), ErrAuditClosed)
	})

	t.Run("validation, SanitizeAuditPath & write failure", func(t *testing.T) {
		_, errEmpty := New(Config{LogPath: "   "})
		require.Error(t, errEmpty)
		_, errDir := New(Config{LogPath: t.TempDir()})
		require.Error(t, errDir)

		assert.Equal(t, "/api/admin/stats", SanitizeAuditPath("/admin/stats"))
		assert.Equal(t, "/api/admin/users/{username}", SanitizeAuditPath("/admin/users/alice"))
		assert.Equal(t, "/api/admin/audit", SanitizeAuditPath("/admin/audit"))
		assert.Equal(t, "/api/admin/purge", SanitizeAuditPath("/admin/purge"))
		assert.Equal(t, "/api/admin/smtp/test", SanitizeAuditPath("/admin/smtp/test"))
		assert.Equal(t, "/api/notify/email", SanitizeAuditPath("/notify/email"))
		assert.Equal(t, "/api/receipt/status", SanitizeAuditPath("/receipt/status"))
		assert.Equal(t, "/api/auth/oidc/callback", SanitizeAuditPath("/auth/oidc/callback"))

		failW := &blockingTestWriter{failNext: true}
		lFail, err := NewWithWriter(failW, Config{BufferSize: 4, FailClosed: true})
		require.NoError(t, err)
		require.NoError(t, lFail.Emit(Event{EventType: EventAdminAction}))
		require.Eventually(t, func() bool {
			return errors.Is(lFail.EnsureAvailable(), ErrAuditWriteFailed)
		}, 2*time.Second, 10*time.Millisecond)
		_ = lFail.Close()
	})
}
