package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/audit"
)

type stubRedisStorage struct {
	client goredis.UniversalClient
	prefix string
}

type capturedWebhookDelivery struct {
	eventType string
	delivery  string
	signature string
	body      []byte
}

func (s stubRedisStorage) RedisClient() goredis.UniversalClient { return s.client }
func (s stubRedisStorage) RedisKeyPrefix() string               { return s.prefix }

func startTestWebhookServer(t *testing.T) (*httptest.Server, *[]capturedWebhookDelivery, *sync.Mutex) {
	t.Helper()
	var (
		mu       sync.Mutex
		received []capturedWebhookDelivery
		attempts atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		mu.Lock()
		received = append(received, capturedWebhookDelivery{
			eventType: r.Header.Get("X-Ots-Event"),
			delivery:  r.Header.Get("X-Ots-Delivery"),
			signature: r.Header.Get("X-Ots-Signature-256"),
			body:      body,
		})
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv, &received, &mu
}

func TestWebhookDispatcherSigningFormatsAndFiltering(t *testing.T) {
	srv, received, mu := startTestWebhookServer(t)

	var dispatched atomic.Int32
	dispatcher, err := NewWebhookDispatcher([]WebhookEndpoint{
		{ //#nosec:G101 // Unit test HMAC signing secret
			Name:   "siem",
			URL:    srv.URL,
			Secret: "whsec-test-secret",
			Events: []string{audit.EventSecretAccessed},
			Format: "json",
		},
		{
			Name:   "slack-ops",
			URL:    srv.URL,
			Events: []string{audit.EventSecretCreated},
			Format: "slack",
		},
		{
			Name:   "teams-sec",
			URL:    srv.URL,
			Events: []string{audit.EventAuthzDenied},
			Format: "teams",
		},
	}, WebhookOptions{
		OnDispatched: func() { dispatched.Add(1) },
	})
	require.NoError(t, err)

	// Unsubscribed event ignored cleanly.
	dispatcher.Publish(audit.Event{
		EventID:   "evt_burn",
		EventType: audit.EventSecretBurned,
		Access:    audit.Access{Path: "/api/burn/{id}", StatusCode: 200},
	})
	dispatcher.Publish(audit.Event{
		EventID:   "evt_access",
		EventType: audit.EventSecretAccessed,
		Actor:     audit.Actor{User: "alice"},
		Resource:  audit.Resource{SecretIDPrefix: "abcd...", StorageBackend: "redis"},
		Access:    audit.Access{Path: "/api/get/{id}", StatusCode: 200},
	})
	dispatcher.Publish(audit.Event{
		EventID:   "evt_create",
		EventType: audit.EventSecretCreated,
		Actor:     audit.Actor{User: "bob"},
		Resource:  audit.Resource{SecretIDPrefix: "wxyz...", StorageBackend: "redis"},
		Access:    audit.Access{Path: "/api/create/raw", StatusCode: 201},
	})
	dispatcher.Publish(audit.Event{
		EventID:   "evt_authz",
		EventType: audit.EventAuthzDenied,
		Actor:     audit.Actor{User: "eve"},
		Access:    audit.Access{Path: "/api/admin/stats", StatusCode: 403},
	})

	require.NoError(t, dispatcher.Close())
	assert.Equal(t, int32(3), dispatched.Load())

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, *received, 3)

	// Verify HMAC signature on evt_access JSON webhook.
	var foundSigned bool
	for _, rec := range *received {
		if rec.eventType == audit.EventSecretAccessed {
			foundSigned = true
			mac := hmac.New(sha256.New, []byte("whsec-test-secret"))
			_, _ = mac.Write(rec.body)
			assert.Equal(t, "sha256="+hex.EncodeToString(mac.Sum(nil)), rec.signature)
			var parsed audit.Event
			require.NoError(t, json.Unmarshal(rec.body, &parsed))
			assert.Equal(t, "evt_access", rec.delivery)
			assert.Equal(t, "abcd...", parsed.Resource.SecretIDPrefix)
		}
		if rec.eventType == audit.EventSecretCreated {
			assert.Contains(t, string(rec.body), `"text"`)
		}
		if rec.eventType == audit.EventAuthzDenied {
			assert.Contains(t, string(rec.body), `"MessageCard"`)
		}
	}
	assert.True(t, foundSigned)

	// Non-loopback plain HTTP endpoints are rejected by default.
	_, badErr := NewWebhookDispatcher([]WebhookEndpoint{{URL: "http://siem.example.com/hook"}}, WebhookOptions{})
	require.Error(t, badErr)
}

func TestSMTPDualChannelStrictKeyIsolationAndValidation(t *testing.T) {
	mailer, err := NewSMTPMailer(SMTPConfig{
		Enabled:                 true,
		Host:                    "smtp.example.com",
		Port:                    587,
		From:                    "ots@example.com",
		ExternalBaseURL:         "https://vault.example.com",
		AllowedRecipientDomains: []string{"example.com"},
	})
	require.NoError(t, err)

	var (
		capturedFrom string
		capturedTo   []string
		capturedMsg  string
	)
	mailer.SetTestSendFunc(func(_ string, _ smtp.Auth, from string, to []string, msg []byte) error {
		capturedFrom = from
		capturedTo = to
		capturedMsg = string(msg)
		return nil
	})

	exp := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	require.NoError(t, mailer.SendDualChannelEmail(t.Context(), DualChannelEmailRequest{ //#nosec:G101 // Unit test sample UUID
		RecipientEmail: "recipient@example.com",
		SecretID:       "9b6e6fd1-4e78-43de-b8e5-4f632e1f1122",
		SenderName:     "Alice <script>",
		SenderEmail:    "alice@example.com",
		ExpiresAt:      &exp,
	}))
	assert.Equal(t, "ots@example.com", capturedFrom)
	assert.Equal(t, []string{"recipient@example.com"}, capturedTo)
	assert.Contains(t, capturedMsg, "https://vault.example.com/#9b6e6fd1-4e78-43de-b8e5-4f632e1f1122")
	assert.Contains(t, capturedMsg, "&lt;script&gt;")
	assert.NotContains(t, capturedMsg, "|")

	// Reject any attempt to smuggle key fragments or URLs into secret_id.
	for _, badID := range []string{
		"",
		"sec-123|DecryptionKey!",
		"sec-123#DecryptionKey!",
		"https://vault.example.com/#sec-123",
		"sec-123?foo=bar",
	} {
		err := mailer.SendDualChannelEmail(t.Context(), DualChannelEmailRequest{
			RecipientEmail: "recipient@example.com",
			SecretID:       badID,
		})
		require.ErrorIs(t, err, ErrInvalidSecretID, badID)
	}

	// Reject disallowed domains and header-injection attempts.
	for _, badRecipient := range []string{
		"attacker@evil.org",
		"recipient@example.com\r\nBcc: spy@evil.org",
		"not-an-email",
	} {
		err := mailer.SendDualChannelEmail(t.Context(), DualChannelEmailRequest{
			RecipientEmail: badRecipient,
			SecretID:       "valid-secret-id-123",
		})
		require.ErrorIs(t, err, ErrInvalidRecipient, badRecipient)
	}

	// Verify Read Receipt email rendering.
	require.NoError(t, mailer.SendReadReceiptEmail(t.Context(), ReadReceiptEmailRequest{
		RecipientEmail: "creator@example.com",
		SecretIDPrefix: "9b6e...",
		Status:         ReceiptStatusRevealed,
		ReadsRemaining: 0,
		OccurredAt:     exp,
	}))
	assert.Contains(t, capturedMsg, "9b6e...")
	assert.Contains(t, capturedMsg, ReceiptStatusRevealed)
}

func TestReceiptTokensAndRedisIsolation(t *testing.T) {
	signer, err := NewReceiptTokenSigner("unit-test-hmac-key")
	require.NoError(t, err)

	hash := audit.HashResourceID("sec-abc-123")
	tok, err := signer.Sign(hash, time.Now().UTC().Add(time.Minute))
	require.NoError(t, err)

	gotHash, ok := signer.Verify(tok)
	require.True(t, ok)
	assert.Equal(t, hash, gotHash)

	_, badSig := signer.Verify(tok + "tampered")
	assert.False(t, badSig)

	expiredTok, err := signer.Sign(hash, time.Now().UTC().Add(-time.Minute))
	require.NoError(t, err)
	_, expiredOK := signer.Verify(expiredTok)
	assert.False(t, expiredOK)

	// Redis store honors custom REDIS_KEY isolation (.receipt:) and lifecycle transitions.
	mr := miniredis.RunT(t)
	uc := goredis.NewUniversalClient(&goredis.UniversalOptions{Addrs: []string{mr.Addr()}})
	defer func() { _ = uc.Close() }()

	store := NewReceiptStoreForStorage(stubRedisStorage{client: uc, prefix: "tenant.ots"})
	defer func() { _ = store.Close() }()

	require.NoError(t, store.Save(ReceiptRecord{
		SecretHash:     hash,
		SecretIDPrefix: "sec-...",
		CreatorEmail:   "creator@example.com",
		Status:         ReceiptStatusUnread,
		ReadsRemaining: 2,
		CreatedAt:      time.Now().UTC(),
	}, time.Minute))
	assert.True(t, mr.Exists("tenant.ots.receipt:"+hash))
	assert.False(t, mr.Exists("tenant.ots:"+hash))

	rec, found, err := store.RecordAccess(hash, 1, time.Now().UTC())
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, ReceiptStatusRevealed, rec.Status)
	assert.Equal(t, 1, rec.ReadsRemaining)
	assert.NotNil(t, rec.AccessedAt)

	recBurn, found, err := store.RecordBurn(hash, time.Now().UTC())
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, ReceiptStatusBurned, recBurn.Status)
	assert.Equal(t, 0, recBurn.ReadsRemaining)
	assert.NotNil(t, recBurn.BurnedAt)

	// Zero-epoch / non-positive expiration tokens must always be rejected.
	zeroExpTok, err := signer.Sign(hash, time.Unix(0, 0))
	require.NoError(t, err)
	_, zeroOK := signer.Verify(zeroExpTok)
	assert.False(t, zeroOK)
}

func TestWebhookRejects3xxRedirectAndBaseURLSecurity(t *testing.T) {
	_, err := validateBaseURL("https://user:pass@vault.example.com/prefix")
	require.ErrorIs(t, err, ErrInvalidBaseURL)

	clean, err := validateBaseURL("https://vault.example.com/subpath?foo=bar")
	require.NoError(t, err)
	assert.Equal(t, "https://vault.example.com", clean)

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "http://127.0.0.1/evil")
		w.WriteHeader(http.StatusFound)
	}))
	defer redirectSrv.Close()

	var dropped atomic.Int64
	d, err := NewWebhookDispatcher(
		[]WebhookEndpoint{{Name: "redir", URL: redirectSrv.URL}},
		WebhookOptions{OnDropped: func() { dropped.Add(1) }},
	)
	require.NoError(t, err)
	d.Publish(audit.Event{EventType: audit.EventSecretCreated})
	require.NoError(t, d.Close())
	assert.Equal(t, int64(1), dropped.Load())
}
