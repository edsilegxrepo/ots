package notify

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"strconv"
	"strings"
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

type mockTLSSMTPOpts struct {
	implicitTLS bool
	requireAuth bool
	username    string
	password    string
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

	// Scoped notify vs receipt tokens must never verify across endpoints.
	notifyTok, err := signer.SignScoped(hash, "notify", time.Now().UTC().Add(time.Minute))
	require.NoError(t, err)
	_, okAsReceipt := signer.Verify(notifyTok)
	assert.False(t, okAsReceipt)
	gotNotifyHash, okAsNotify := signer.VerifyScoped(notifyTok, "notify")
	assert.True(t, okAsNotify)
	assert.Equal(t, hash, gotNotifyHash)
}

func startFakePlaintextSMTPServer(t *testing.T) (host string, port int) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go handleFakeSMTPConn(conn)
		}
	}()

	h, pStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	p, err := strconv.Atoi(pStr)
	require.NoError(t, err)
	return h, p
}

func handleFakeSMTPConn(c net.Conn) {
	defer func() { _ = c.Close() }()
	rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
	_, _ = rw.WriteString("220 fake.relay ESMTP\r\n")
	_ = rw.Flush()
	for {
		line, readErr := rw.ReadString('\n')
		if readErr != nil {
			return
		}
		if !processFakeSMTPCommand(rw, line) {
			return
		}
	}
}

func processFakeSMTPCommand(rw *bufio.ReadWriter, line string) bool {
	cmd := strings.ToUpper(strings.TrimSpace(line))
	switch {
	case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
		_, _ = rw.WriteString("250 fake.relay\r\n")
	case cmd == "DATA":
		_, _ = rw.WriteString("354 End data with <CR><LF>.<CR><LF>\r\n")
		_ = rw.Flush()
		consumeFakeSMTPData(rw)
		_, _ = rw.WriteString("250 queued\r\n")
	case cmd == "QUIT":
		_, _ = rw.WriteString("221 Bye\r\n")
		_ = rw.Flush()
		return false
	default:
		_, _ = rw.WriteString("250 OK\r\n")
	}
	_ = rw.Flush()
	return true
}

func consumeFakeSMTPData(rw *bufio.ReadWriter) {
	for {
		dline, derr := rw.ReadString('\n')
		if derr != nil || strings.TrimSpace(dline) == "." {
			return
		}
	}
}

func TestSMTPSubnetRelayAndAuthTLSPolicy(t *testing.T) {
	// Open-relay guard rejects unauthenticated SMTP without allowedRecipientDomains unless explicitly overridden.
	_, err := NewSMTPMailer(SMTPConfig{
		Enabled:              true,
		Host:                 "127.0.0.1",
		Port:                 25,
		From:                 "ots@example.com",
		AllowUnauthenticated: true,
	})
	require.Error(t, err)

	host, port := startFakePlaintextSMTPServer(t)

	// Rule 1: NO AUTH (username == "") permits subnet plaintext relay when STARTTLS is absent.
	subnetMailer, err := NewSMTPMailer(SMTPConfig{
		Enabled:                 true,
		Host:                    host,
		Port:                    port,
		From:                    "ots@example.com",
		ExternalBaseURL:         "https://vault.example.com",
		AllowedRecipientDomains: []string{"example.com"},
		AllowUnauthenticated:    true,
	})
	require.NoError(t, err)

	res, err := subnetMailer.TestConnection(t.Context(), "ops@example.com")
	require.NoError(t, err)
	assert.Equal(t, "plaintext", res.TLSMode)
	assert.False(t, res.Authenticated)
	assert.True(t, res.TestEmailSent)

	// Disallowed recipient in TestConnection is rejected before dialing.
	_, badRcptErr := subnetMailer.TestConnection(t.Context(), "evil@outside.org")
	require.ErrorIs(t, badRcptErr, ErrInvalidRecipient)

	// RequireTLS override rejects plaintext even without AUTH.
	strictNoAuth, err := NewSMTPMailer(SMTPConfig{
		Enabled:    true,
		Host:       host,
		Port:       port,
		From:       "ots@example.com",
		RequireTLS: true,
	})
	require.NoError(t, err)
	_, tlsErr := strictNoAuth.TestConnection(t.Context(), "")
	require.Error(t, tlsErr)
	assert.Contains(t, tlsErr.Error(), "STARTTLS")

	// Rule 2: When SMTP AUTH is configured (username != ""), STARTTLS or ImplicitTLS is strictly required.
	authMailer, err := NewSMTPMailer(SMTPConfig{
		Enabled:  true,
		Host:     host,
		Port:     port,
		Username: "smtp-svc",
		Password: "secret",
		From:     "ots@example.com",
	})
	require.NoError(t, err)
	_, authTLSErr := authMailer.TestConnection(t.Context(), "")
	require.Error(t, authTLSErr)
	assert.Contains(t, authTLSErr.Error(), "STARTTLS")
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

	// Ensure redirect Location target is never dialed, non-loopback AllowInsecureHTTP works, wildcard "*" matches, and invalid format/scheme fails.
	var evilHit atomic.Bool
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		evilHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()
	redir2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", targetSrv.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer redir2.Close()

	_, badSchemeErr := NewWebhookDispatcher([]WebhookEndpoint{{Name: "ftp", URL: "ftp://example.com"}}, WebhookOptions{})
	require.Error(t, badSchemeErr)
	_, badFmtErr := NewWebhookDispatcher([]WebhookEndpoint{{Name: "xml", URL: targetSrv.URL, Format: "xml"}}, WebhookOptions{})
	require.Error(t, badFmtErr)
	_, nonLoopErr := NewWebhookDispatcher([]WebhookEndpoint{{Name: "http-ext", URL: "http://example.org/hook"}}, WebhookOptions{})
	require.Error(t, nonLoopErr)

	var slackBody string
	var teamsBody string
	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		slackBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer slackSrv.Close()
	teamsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		teamsBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer teamsSrv.Close()

	d2, err := NewWebhookDispatcher([]WebhookEndpoint{
		{Name: "r2", URL: redir2.URL, Events: []string{"*"}},
		{Name: "slack", URL: slackSrv.URL, Format: "slack", AllowInsecureHTTP: true},
		{Name: "teams", URL: teamsSrv.URL, Format: "teams", AllowInsecureHTTP: true},
	}, WebhookOptions{})
	require.NoError(t, err)
	d2.Publish(audit.Event{EventType: audit.EventAdminAction, Access: audit.Access{Path: "/api/admin/stats", StatusCode: 200}})
	require.NoError(t, d2.Close())
	d2.Publish(audit.Event{EventType: audit.EventSecretCreated}) // safe no-op after Close
	assert.False(t, evilHit.Load())
	assert.Contains(t, slackBody, `"text":"OTS Event`)
	assert.Contains(t, teamsBody, `"@type":"MessageCard"`)
}

func generateTestSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"127.0.0.1", "localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func startMockTLSSMTPServer(t *testing.T, opts mockTLSSMTPOpts) (host string, port int) {
	t.Helper()
	cert := generateTestSelfSignedCert(t)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	var ln net.Listener
	var err error
	if opts.implicitTLS {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	}
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go serveMockTLSSMTPConn(conn, tlsCfg, opts)
		}
	}()

	h, pStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	p, err := strconv.Atoi(pStr)
	require.NoError(t, err)
	return h, p
}

func serveMockTLSSMTPConn(c net.Conn, tlsCfg *tls.Config, opts mockTLSSMTPOpts) {
	defer func() { _ = c.Close() }()
	rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
	_, _ = rw.WriteString("220 mock.tls.relay ESMTP\r\n")
	_ = rw.Flush()
	expectedPlain := base64.StdEncoding.EncodeToString([]byte("\x00" + opts.username + "\x00" + opts.password))
	tlsActive := opts.implicitTLS
	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			if !tlsActive {
				_, _ = rw.WriteString("250-mock.tls.relay\r\n250-AUTH PLAIN\r\n250 STARTTLS\r\n")
			} else {
				_, _ = rw.WriteString("250-mock.tls.relay\r\n250 AUTH PLAIN\r\n")
			}
		case cmd == "STARTTLS" && !tlsActive:
			_, _ = rw.WriteString("220 Ready to start TLS\r\n")
			_ = rw.Flush()
			tlsConn := tls.Server(c, tlsCfg)
			if hsErr := tlsConn.HandshakeContext(context.Background()); hsErr != nil {
				return
			}
			c = tlsConn
			rw = bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
			tlsActive = true
			continue
		case strings.HasPrefix(cmd, "AUTH PLAIN"):
			if !opts.requireAuth || strings.TrimSpace(line[len("AUTH PLAIN"):]) == expectedPlain {
				_, _ = rw.WriteString("235 Authentication successful\r\n")
			} else {
				_, _ = rw.WriteString("535 Authentication credentials invalid\r\n")
			}
		case cmd == "DATA":
			_, _ = rw.WriteString("354 End data\r\n")
			_ = rw.Flush()
			consumeFakeSMTPData(rw)
			_, _ = rw.WriteString("250 Queued\r\n")
		case cmd == "QUIT":
			_, _ = rw.WriteString("221 Bye\r\n")
			_ = rw.Flush()
			return
		default:
			_, _ = rw.WriteString("250 OK\r\n")
		}
		_ = rw.Flush()
	}
}

func TestSMTPRealSTARTTLSImplicitTLSAuthAndMemoryReceipts(t *testing.T) {
	// 1. STARTTLS + AUTH PLAIN with strict vs AllowInsecureTLS cert check
	host, port := startMockTLSSMTPServer(t, mockTLSSMTPOpts{
		requireAuth: true,
		username:    "relay-svc",
		password:    "GoodPass!1",
	})
	strictCertMailer, err := NewSMTPMailer(SMTPConfig{
		Enabled:             true,
		Host:                host,
		Port:                port,
		Username:            "relay-svc",
		Password:            "GoodPass!1",
		From:                "ots@example.com",
		AllowOpenRecipients: true,
	})
	require.NoError(t, err)
	_, certErr := strictCertMailer.TestConnection(t.Context(), "")
	require.Error(t, certErr)

	startTLSMailer, err := NewSMTPMailer(SMTPConfig{
		Enabled:          true,
		Host:             host,
		Port:             port,
		Username:         "relay-svc",
		Password:         "GoodPass!1",
		From:             "ots@example.com",
		AllowInsecureTLS: true,
	})
	require.NoError(t, err)
	res, err := startTLSMailer.TestConnection(t.Context(), "")
	require.NoError(t, err)
	assert.Equal(t, "starttls", res.TLSMode)

	badPassMailer, err := NewSMTPMailer(SMTPConfig{
		Enabled:          true,
		Host:             host,
		Port:             port,
		Username:         "relay-svc",
		Password:         "WrongPass",
		From:             "ots@example.com",
		AllowInsecureTLS: true,
	})
	require.NoError(t, err)
	_, authErr := badPassMailer.TestConnection(t.Context(), "")
	require.Error(t, authErr)
	assert.Contains(t, authErr.Error(), "authentication")

	// 2. ImplicitTLS SMTPS handshake + AllowOpenRecipients open-domain send
	impHost, impPort := startMockTLSSMTPServer(t, mockTLSSMTPOpts{implicitTLS: true})
	impMailer, err := NewSMTPMailer(SMTPConfig{
		Enabled:              true,
		Host:                 impHost,
		Port:                 impPort,
		From:                 "ots@example.com",
		ImplicitTLS:          true,
		AllowInsecureTLS:     true,
		AllowUnauthenticated: true,
		AllowOpenRecipients:  true,
	})
	require.NoError(t, err)
	impRes, err := impMailer.TestConnection(t.Context(), "open@external.org")
	require.NoError(t, err)
	assert.Equal(t, "implicit-tls", impRes.TLSMode)
	assert.True(t, impRes.TestEmailSent)

	// 3. memoryReceiptStore lifecycle + TTL expiration
	ms := newMemoryReceiptStore()
	defer func() { _ = ms.Close() }()
	now := time.Now().UTC()
	expFuture := now.Add(time.Minute)
	require.NoError(t, ms.Save(ReceiptRecord{
		SecretHash:     "mem-hash-1",
		SecretIDPrefix: "mem1...",
		Status:         ReceiptStatusUnread,
		ReadsRemaining: 2,
		CreatedAt:      now,
		ExpiresAt:      &expFuture,
	}, time.Minute))
	rec1, updated, err := ms.RecordAccess("mem-hash-1", 1, now.Add(time.Second))
	require.NoError(t, err)
	assert.True(t, updated)
	assert.Equal(t, ReceiptStatusRevealed, rec1.Status)
	assert.Equal(t, 1, rec1.ReadsRemaining)

	recBurn, updatedBurn, err := ms.RecordBurn("mem-hash-1", now.Add(2*time.Second))
	require.NoError(t, err)
	assert.True(t, updatedBurn)
	assert.Equal(t, ReceiptStatusBurned, recBurn.Status)
	assert.NotNil(t, recBurn.BurnedAt)

	expPast := now.Add(-time.Second)
	require.NoError(t, ms.Save(ReceiptRecord{
		SecretHash: "mem-exp-1", //#nosec:G101 // Synthetic test receipt hash identifier
		Status:     ReceiptStatusUnread,
		ExpiresAt:  &expPast,
	}, 20*time.Millisecond))
	time.Sleep(35 * time.Millisecond)
	_, ok, err := ms.Get("mem-exp-1")
	require.NoError(t, err)
	assert.False(t, ok)
}
