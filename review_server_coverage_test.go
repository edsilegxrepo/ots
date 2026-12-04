package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/audit"
	"github.com/edsilegxrepo/ots/pkg/auth"
	"github.com/edsilegxrepo/ots/pkg/notify"
	"github.com/edsilegxrepo/ots/pkg/storage/memory"
)

func TestStandaloneSMTPConfigWarningsAndStartupProbe(t *testing.T) {
	// mergeNotificationsConfig honors SMTP_PORT env / CLI flag precedence and domain splitting.
	t.Setenv("SMTP_PORT", "2525")
	merged := mergeNotificationsConfig(auth.NotificationsConfig{
		SMTP: auth.SMTPConfig{Host: "yaml.relay", Port: 25},
	}, serverConfig{
		SMTPEnabled:        true,
		SMTPPort:           2525,
		SMTPFrom:           "ots@example.com",
		SMTPAllowedDomains: " example.com , corp.example ",
		SMTPAllowUnauth:    true,
	})
	assert.True(t, merged.SMTP.Enabled)
	assert.Equal(t, "yaml.relay", merged.SMTP.Host)
	assert.Equal(t, 2525, merged.SMTP.Port)
	assert.Equal(t, []string{"example.com", "corp.example"}, merged.SMTP.AllowedRecipientDomains)

	// Server.handler() initializes standalone SMTP without --iam-config and allows /api/notify/email.
	store := memory.New()
	api := NewAPI(store, testCollector)
	defer func() { _ = api.Close() }()

	srv := &Server{
		cfg: serverConfig{
			SMTPEnabled:        true,
			SMTPHost:           "127.0.0.1",
			SMTPPort:           25,
			SMTPFrom:           "ots@example.com",
			SMTPAllowedDomains: "example.com",
		},
		api: api,
	}
	hdl, exitCode, err := srv.handler()
	require.NoError(t, err)
	assert.Equal(t, ExitSuccess, exitCode)
	require.NotNil(t, api.smtpMailer)
	api.smtpMailer.SetTestSendFunc(func(_ string, _ smtp.Auth, _ string, _ []string, _ []byte) error { return nil })

	// Settings shows smtpAllowUnauthenticated=true and authRequired=false
	recSet := httptest.NewRecorder()
	hdl.ServeHTTP(recSet, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/settings", nil))
	require.Equal(t, http.StatusOK, recSet.Code)
	assert.Contains(t, recSet.Body.String(), `"smtpNotificationsEnabled":true`)
	assert.Contains(t, recSet.Body.String(), `"smtpAllowUnauthenticated":true`)
	assert.Contains(t, recSet.Body.String(), `"authRequired":false`)

	// Admin SMTP probe rejects cleanly when IAM is disabled
	recAdmin := httptest.NewRecorder()
	hdl.ServeHTTP(recAdmin, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/admin/smtp/test", strings.NewReader("{}")))
	assert.Equal(t, http.StatusForbidden, recAdmin.Code)

	// launchStartupSMTPProbe logs non-fatal warning on closed relay & info on success
	var logBuf bytes.Buffer
	testLogger := newSlogLogger(&logBuf, "text", slog.LevelInfo)
	var wg sync.WaitGroup
	api.smtpMailer.SetTestConnectionFunc(func(context.Context) (string, error) { return "", io.EOF })
	launchStartupSMTPProbe(t.Context(), api, &wg, testLogger)
	wg.Wait()
	assert.Contains(t, logBuf.String(), "startup connectivity check failed")

	logBuf.Reset()
	api.smtpMailer.SetTestConnectionFunc(func(context.Context) (string, error) { return "starttls", nil })
	launchStartupSMTPProbe(t.Context(), api, &wg, testLogger)
	wg.Wait()
	assert.Contains(t, logBuf.String(), "startup connectivity check succeeded")

	// logSMTPConfigWarnings emits explicit warnings for unset externalBaseUrl & open relay without auth
	logBuf.Reset()
	apiWarn := NewAPIWithLogger(store, testCollector, testLogger)
	defer func() { _ = apiWarn.Close() }()
	require.NoError(t, apiWarn.ConfigureNotificationsWithAuth(auth.NotificationsConfig{
		SMTP: auth.SMTPConfig{
			Enabled:              true,
			Host:                 "relay.internal",
			Port:                 25,
			From:                 "ots@example.com",
			AllowUnauthenticated: true,
			AllowOpenRecipients:  true,
		},
	}, false))
	assert.Contains(t, logBuf.String(), "externalBaseUrl is unset")
	assert.Contains(t, logBuf.String(), "allowOpenRecipients is enabled")
}

func TestOverlayFSAndAssetDelivery(t *testing.T) {
	// Missing OverlayFSPath yields ExitFileIOError from run()
	prevCfg := cfg
	prevCust := cust
	defer func() {
		cfg = prevCfg
		cust = prevCust
	}()
	badCustPath := filepath.Join(t.TempDir(), "bad-cust.yaml")
	require.NoError(t, os.WriteFile(badCustPath, []byte("overlayFSPath: \""+filepath.ToSlash(filepath.Join(t.TempDir(), "does-not-exist"))+"\"\n"), 0o600))
	t.Setenv("CUSTOMIZE", badCustPath)
	t.Setenv("LOG_LEVEL", "warn")
	assert.Equal(t, ExitFileIOError, run())

	t.Setenv("CUSTOMIZE", "")
	t.Setenv("ENABLE_TLS", "true")
	t.Setenv("TLS_SELF_SIGNED", "false")
	t.Setenv("SSL_CERT", "")
	t.Setenv("SSL_KEY", "")
	assert.Equal(t, ExitConfigError, run())

	t.Setenv("ENABLE_TLS", "false")
	t.Setenv("STORAGE_TYPE", "invalid://uri")
	assert.Equal(t, ExitStorageError, run())

	// Valid OverlayFSPath overrides static assets safely via os.OpenRoot
	overlayDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(overlayDir, "brand.txt"), []byte("custom-overlay-asset"), 0o600))
	okCustPath := filepath.Join(t.TempDir(), "ok-cust.yaml")
	require.NoError(t, os.WriteFile(okCustPath, []byte("overlayFSPath: \""+filepath.ToSlash(overlayDir)+"\"\n"), 0o600))
	t.Setenv("STORAGE_TYPE", "mem://")
	t.Setenv("CUSTOMIZE", okCustPath)
	_, _, initErr := initApp()
	require.NoError(t, initErr)
	t.Cleanup(func() {
		if overlayRootHandle != nil {
			_ = overlayRootHandle.Close()
			overlayRootHandle = nil
		}
	})

	reqAsset := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/brand.txt", nil)
	recAsset := httptest.NewRecorder()
	assetDelivery(recAsset, reqAsset)
	require.Equal(t, http.StatusOK, recAsset.Code)
	assert.Equal(t, "public, max-age=86400", recAsset.Header().Get("Cache-Control"))
	assert.Equal(t, "custom-overlay-asset", recAsset.Body.String())

	reqHead := httptest.NewRequestWithContext(t.Context(), http.MethodHead, "/brand.txt", nil)
	recHead := httptest.NewRecorder()
	assetDelivery(recHead, reqHead)
	assert.Equal(t, http.StatusOK, recHead.Code)
	assert.Contains(t, recHead.Header().Get("Content-Type"), "text/plain")

	recEscape := httptest.NewRecorder()
	assetDelivery(recEscape, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/../../etc/passwd", nil))
	assert.Equal(t, http.StatusNotFound, recEscape.Code)

	recPost := httptest.NewRecorder()
	assetDelivery(recPost, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/brand.txt", nil))
	assert.Equal(t, http.StatusMethodNotAllowed, recPost.Code)
	assert.Equal(t, "GET, HEAD", recPost.Header().Get("Allow"))
}

func TestGzipCSPAndRateLimiterEdges(t *testing.T) {
	// gzipMiddleware skips precompressed .woff2, honors q=0, sets Vary, and supports Flush/Unwrap
	gzHandler := gzipMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		_, _ = w.Write([]byte("plain-body"))
	}))
	reqWoff := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/font.woff2", nil)
	reqWoff.Header.Set("Accept-Encoding", "gzip")
	recWoff := httptest.NewRecorder()
	gzHandler.ServeHTTP(recWoff, reqWoff)
	assert.Empty(t, recWoff.Header().Get("Content-Encoding"))

	reqQ0 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/app.js", nil)
	reqQ0.Header.Set("Accept-Encoding", "gzip;q=0")
	recQ0 := httptest.NewRecorder()
	gzHandler.ServeHTTP(recQ0, reqQ0)
	assert.Empty(t, recQ0.Header().Get("Content-Encoding"))
	assert.Equal(t, "Accept-Encoding", recQ0.Header().Get("Vary"))

	// Deterministic CSP.String() & X-Real-IP fallback
	policy := CSP{"script-src": []string{"'self'"}, "default-src": []string{"'none'"}}
	assert.Equal(t, "default-src 'none'; script-src 'self'", policy.String())

	cust.TrustedProxies = []string{"10.0.0.0/8"}
	cust.ApplyFixes()
	defer func() {
		cust.TrustedProxies = nil
		cust.ApplyFixes()
	}()
	reqRealIP := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	reqRealIP.RemoteAddr = "10.0.0.1:8080"
	reqRealIP.Header.Set("X-Real-IP", "198.51.100.88")
	assert.Equal(t, "198.51.100.88", getClientIP(reqRealIP))

	// Shard capacity eviction prevents unbounded growth past defaultMaxLimiterKeysPerShard
	lim := newIPRateLimiter(5, time.Minute)
	defer lim.Close()
	for i := range defaultMaxLimiterKeysPerShard*4 + 200 {
		assert.True(t, lim.Allow(strings.Repeat("x", 3)+string(rune(i))))
	}
	for _, shard := range lim.shards {
		shard.mu.Lock()
		n := len(shard.requests)
		shard.mu.Unlock()
		assert.LessOrEqual(t, n, defaultMaxLimiterKeysPerShard)
	}
}

func TestCreateValidationFormReceiptAndCrossOriginProtection(t *testing.T) {
	store := memory.New()
	api := NewAPI(store, testCollector)
	defer func() { _ = api.Close() }()

	// ConfigureNotifications with IAM disabled rejects open unauthenticated relay without domain allowlist
	errOpen := api.ConfigureNotifications(auth.NotificationsConfig{
		SMTP: auth.SMTPConfig{Enabled: true, Host: "relay.local", Port: 25, From: "ots@example.com"},
	})
	require.Error(t, errOpen)

	require.NoError(t, api.ConfigureNotificationsWithAuth(auth.NotificationsConfig{
		SMTP: auth.SMTPConfig{
			Enabled:                 true,
			Host:                    "relay.local",
			Port:                    25,
			From:                    "ots@example.com",
			AllowedRecipientDomains: []string{"example.com"},
		},
		ReadReceipts: auth.ReadReceiptConfig{Enabled: true, SigningSecret: "receipt-hmac-secret"}, //#nosec:G101 // Test HMAC signing key
	}, false))

	// Form-urlencoded receipt=true creates receipt_token + notify_token
	form := url.Values{}
	form.Set("secret", "form-receipt-secret")
	form.Set("receipt", "true")
	reqForm := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", strings.NewReader(form.Encode()))
	reqForm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recForm := httptest.NewRecorder()
	api.handleCreate(recForm, reqForm)
	require.Equal(t, http.StatusCreated, recForm.Code)
	var formResp apiResponse
	require.NoError(t, json.NewDecoder(recForm.Body).Decode(&formResp))
	assert.NotEmpty(t, formResp.ReceiptToken)
	assert.NotEmpty(t, formResp.NotifyToken)

	// Invalid reads / expiry overrides / empty secret constraints
	prevReads, prevDisReus, prevDisExp := cust.MaxSecretReads, cust.DisableReusabilityOverride, cust.DisableExpiryOverride
	cust.MaxSecretReads = 3
	cust.DisableReusabilityOverride = false
	cust.DisableExpiryOverride = true
	defer func() {
		cust.MaxSecretReads = prevReads
		cust.DisableReusabilityOverride = prevDisReus
		cust.DisableExpiryOverride = prevDisExp
	}()

	for _, body := range []string{`{"secret":""}`, `{"secret":"ok","reads":-1}`, `{"secret":"ok","reads":9}`} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		api.handleCreate(rec, req)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	}

	recExpRaw := httptest.NewRecorder()
	api.handleCreateRaw(recExpRaw, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw?expire=10", strings.NewReader("raw")))
	assert.Equal(t, http.StatusBadRequest, recExpRaw.Code)

	recEmptyRaw := httptest.NewRecorder()
	api.handleCreateRaw(recEmptyRaw, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", strings.NewReader("")))
	assert.Equal(t, http.StatusBadRequest, recEmptyRaw.Code)

	// CrossOriginProtection blocks cross-origin POST on auth, burn, notify, and admin endpoints
	mux := http.NewServeMux()
	api.MountAPI(mux)
	csrfH := http.NewCrossOriginProtection().Handler(mux)
	for _, path := range []string{"/api/auth/login", "/api/burn/abc", "/api/notify/email", "/api/admin/purge"} {
		reqCSRF := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader("{}"))
		reqCSRF.Host = "ots.local"
		reqCSRF.Header.Set("Origin", "https://evil.example")
		reqCSRF.Header.Set("Sec-Fetch-Site", "cross-site")
		recCSRF := httptest.NewRecorder()
		csrfH.ServeHTTP(recCSRF, reqCSRF)
		assert.Equal(t, http.StatusForbidden, recCSRF.Code, "expected 403 CSRF block on %s", path)
	}
}

func doCoverageReq(t *testing.T, method, rawURL, user, pass string, hdrs map[string]string, body string) *http.Response {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, rawURL, bodyReader)
	require.NoError(t, err)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	return resp
}

func setupReviewAdminTestServer(t *testing.T) (*httptest.Server, *APIServer, string) {
	t.Helper()
	store := memory.New()
	api := NewAPI(store, testCollector)
	t.Cleanup(func() { _ = api.Close() })

	usersPath := filepath.Join(t.TempDir(), "users.yaml")
	la, err := auth.NewLocalAuthenticator(usersPath)
	require.NoError(t, err)
	h, err := auth.HashPassword("AdminPass!1")
	require.NoError(t, err)
	require.NoError(t, la.AddUser(auth.UserRecord{Username: "admin", Provider: "local", Hash: h, Email: "admin@example.com", Groups: []string{"OTS-Admins"}}))
	require.NoError(t, la.SaveUsers())
	api.SetAdminUserDirectory(la)

	auditPath := filepath.Join(t.TempDir(), "audit.ndjson")
	auditLog, err := audit.New(audit.Config{LogPath: auditPath, BufferSize: 64})
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditLog.Close() })
	api.SetAuditLogger(auditLog)

	am, err := auth.NewAuthMiddleware(auth.IAMConfig{
		Enabled:   true,
		Connector: "local",
		Policy:    auth.IAMPolicy{DefaultPolicy: "deny", AdminGroups: []string{"OTS-Admins"}, AllowedGroups: []string{"OTS-Admins"}},
	}, la)
	require.NoError(t, err)
	t.Cleanup(func() { _ = am.Close() })
	api.SetAuthMiddleware(am)

	mux := http.NewServeMux()
	api.MountAPI(mux)
	srv := httptest.NewServer(am.Handler(mux))
	t.Cleanup(srv.Close)
	return srv, api, auditPath
}

func TestAdminSMTPTestAndAuditEdges(t *testing.T) {
	srv, api, auditPath := setupReviewAdminTestServer(t)

	// /api/admin/smtp/test: 401 unauth, 503 nil mailer, then 502/400/200 probe
	rUnauth := doCoverageReq(t, http.MethodPost, srv.URL+"/api/admin/smtp/test", "", "", nil, "{}")
	_ = rUnauth.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, rUnauth.StatusCode)

	rNilMailer := doCoverageReq(t, http.MethodPost, srv.URL+"/api/admin/smtp/test", "admin", "AdminPass!1", nil, "{}")
	_ = rNilMailer.Body.Close()
	assert.Equal(t, http.StatusServiceUnavailable, rNilMailer.StatusCode)

	require.NoError(t, api.ConfigureNotificationsWithAuth(auth.NotificationsConfig{
		SMTP: auth.SMTPConfig{
			Enabled:                 true,
			Host:                    "relay.local",
			Port:                    25,
			From:                    "ots@example.com",
			AllowedRecipientDomains: []string{"example.com"},
			UserEmailRateLimit:      2,
		},
		ReadReceipts: auth.ReadReceiptConfig{Enabled: true, EmailOnReveal: false},
	}, true))

	api.smtpMailer.SetTestConnectionFunc(func(context.Context) (string, error) { return "", io.ErrUnexpectedEOF })
	r502 := doCoverageReq(t, http.MethodPost, srv.URL+"/api/admin/smtp/test", "admin", "AdminPass!1", nil, "{}")
	_ = r502.Body.Close()
	assert.Equal(t, http.StatusBadGateway, r502.StatusCode)

	api.smtpMailer.SetTestConnectionFunc(func(context.Context) (string, error) { return "starttls", nil })
	rProbeOnly := doCoverageReq(t, http.MethodPost, srv.URL+"/api/admin/smtp/test", "admin", "AdminPass!1", nil, "{}")
	var probeRes notify.SMTPTestResult
	require.NoError(t, json.NewDecoder(rProbeOnly.Body).Decode(&probeRes))
	_ = rProbeOnly.Body.Close()
	assert.Equal(t, http.StatusOK, rProbeOnly.StatusCode)
	assert.False(t, probeRes.TestEmailSent)

	// /api/admin/audit missing log path -> 400; invalid limit -> 400; /api/admin/purge 404 & user switch clears hash
	rNoPath := doCoverageReq(t, http.MethodGet, srv.URL+"/api/admin/audit", "admin", "AdminPass!1", nil, "")
	_ = rNoPath.Body.Close()
	assert.Equal(t, http.StatusBadRequest, rNoPath.StatusCode)
	api.SetAuditLogPath(auditPath)
	rBadLim := doCoverageReq(t, http.MethodGet, srv.URL+"/api/admin/audit?limit=0", "admin", "AdminPass!1", nil, "")
	_ = rBadLim.Body.Close()
	assert.Equal(t, http.StatusBadRequest, rBadLim.StatusCode)

	rPurge404 := doCoverageReq(t, http.MethodPost, srv.URL+"/api/admin/purge", "admin", "AdminPass!1", nil, `{"secret_id":"nonexistent-id"}`)
	_ = rPurge404.Body.Close()
	assert.Equal(t, http.StatusNotFound, rPurge404.StatusCode)

	rSwitch := doCoverageReq(t, http.MethodPost, srv.URL+"/api/admin/users", "admin", "AdminPass!1", nil, `{"username":"oidcuser","provider":"oidc","groups":["OTS-Admins"]}`)
	_ = rSwitch.Body.Close()
	assert.Equal(t, http.StatusOK, rSwitch.StatusCode)
}

func TestReceiptHeaderBurnAndNotifyQuotaEdges(t *testing.T) {
	prevReads, prevDisReus := cust.MaxSecretReads, cust.DisableReusabilityOverride
	cust.MaxSecretReads = 3
	cust.DisableReusabilityOverride = false
	defer func() {
		cust.MaxSecretReads = prevReads
		cust.DisableReusabilityOverride = prevDisReus
	}()

	srv, api, _ := setupReviewAdminTestServer(t)
	require.NoError(t, api.ConfigureNotificationsWithAuth(auth.NotificationsConfig{
		SMTP: auth.SMTPConfig{
			Enabled:                 true,
			Host:                    "relay.local",
			Port:                    25,
			From:                    "ots@example.com",
			AllowedRecipientDomains: []string{"example.com"},
			UserEmailRateLimit:      2,
		},
		ReadReceipts: auth.ReadReceiptConfig{Enabled: true, EmailOnReveal: false},
	}, true))

	// Receipt via X-Ots-Receipt-Token header & Burn status transition + disabled emailOnReveal
	rCreate := doCoverageReq(t, http.MethodPost, srv.URL+"/api/create/raw?receipt=true&reads=2", "admin", "AdminPass!1", nil, "tracked-secret")
	var created apiResponse
	require.NoError(t, json.NewDecoder(rCreate.Body).Decode(&created))
	_ = rCreate.Body.Close()
	require.Equal(t, http.StatusCreated, rCreate.StatusCode)

	rBurn := doCoverageReq(t, http.MethodPost, srv.URL+"/api/burn/"+created.SecretID, "admin", "AdminPass!1", nil, "")
	_ = rBurn.Body.Close()
	assert.Equal(t, http.StatusOK, rBurn.StatusCode)

	rStatus := doCoverageReq(t, http.MethodGet, srv.URL+"/api/receipt/status", "", "", map[string]string{"X-Ots-Receipt-Token": created.ReceiptToken}, "")
	var stBody map[string]any
	require.NoError(t, json.NewDecoder(rStatus.Body).Decode(&stBody))
	_ = rStatus.Body.Close()
	assert.Equal(t, http.StatusOK, rStatus.StatusCode)
	assert.Equal(t, notify.ReceiptStatusBurned, stBody["status"])

	// Notify 502 send error refunds secretNotifyCounts quota & UserEmailRateLimit triggers 429
	api.smtpMailer.SetTestSendFunc(func(_ string, _ smtp.Auth, _ string, _ []string, _ []byte) error {
		return io.ErrClosedPipe
	})
	notifyPayload := `{"recipient_email":"bob@example.com","secret_id":"` + created.SecretID + `","notify_token":"` + created.NotifyToken + `"}`
	rNotifyFail := doCoverageReq(t, http.MethodPost, srv.URL+"/api/notify/email", "admin", "AdminPass!1", nil, notifyPayload)
	_ = rNotifyFail.Body.Close()
	assert.Equal(t, http.StatusBadGateway, rNotifyFail.StatusCode)

	api.smtpMailer.SetTestSendFunc(func(_ string, _ smtp.Auth, _ string, _ []string, _ []byte) error { return nil })
	rOK1 := doCoverageReq(t, http.MethodPost, srv.URL+"/api/notify/email", "admin", "AdminPass!1", nil, notifyPayload)
	_ = rOK1.Body.Close()
	assert.Equal(t, http.StatusOK, rOK1.StatusCode)

	r429 := doCoverageReq(t, http.MethodPost, srv.URL+"/api/notify/email", "admin", "AdminPass!1", nil, notifyPayload)
	_ = r429.Body.Close()
	assert.Equal(t, http.StatusTooManyRequests, r429.StatusCode)
}

func TestEmailOnRevealAndAuditFilterE2E(t *testing.T) {
	prevReads, prevDisReus := cust.MaxSecretReads, cust.DisableReusabilityOverride
	cust.MaxSecretReads = 3
	cust.DisableReusabilityOverride = false
	defer func() {
		cust.MaxSecretReads = prevReads
		cust.DisableReusabilityOverride = prevDisReus
	}()

	srv, api, auditPath := setupReviewAdminTestServer(t)
	require.NoError(t, api.ConfigureNotificationsWithAuth(auth.NotificationsConfig{
		SMTP: auth.SMTPConfig{
			Enabled:                 true,
			Host:                    "relay.local",
			Port:                    25,
			From:                    "ots@example.com",
			AllowedRecipientDomains: []string{"example.com"},
			UserEmailRateLimit:      5,
		},
		ReadReceipts: auth.ReadReceiptConfig{Enabled: true, EmailOnReveal: true},
	}, true))

	var mu sync.Mutex
	var sent [][]string
	api.smtpMailer.SetTestSendFunc(func(_ string, _ smtp.Auth, _ string, to []string, msg []byte) error {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, []string{strings.Join(to, ","), string(msg)})
		return nil
	})
	api.smtpMailer.SetTestConnectionFunc(func(context.Context) (string, error) { return "plain", nil })

	// Create 2-read secret with receipt, verify intermediate reveal skips emailOnReveal and final read sends it.
	rCreate := doCoverageReq(t, http.MethodPost, srv.URL+"/api/create/raw?receipt=true&reads=2", "admin", "AdminPass!1", nil, "reveal-body")
	var created apiResponse
	require.NoError(t, json.NewDecoder(rCreate.Body).Decode(&created))
	_ = rCreate.Body.Close()
	require.Equal(t, http.StatusCreated, rCreate.StatusCode)

	rGet1 := doCoverageReq(t, http.MethodGet, srv.URL+"/api/get/"+created.SecretID, "", "", nil, "")
	_ = rGet1.Body.Close()
	require.Equal(t, http.StatusOK, rGet1.StatusCode)
	time.Sleep(30 * time.Millisecond)
	mu.Lock()
	assert.Empty(t, sent)
	mu.Unlock()

	rGet2 := doCoverageReq(t, http.MethodGet, srv.URL+"/api/get/"+created.SecretID, "", "", nil, "")
	_ = rGet2.Body.Close()
	require.Equal(t, http.StatusOK, rGet2.StatusCode)
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(sent) == 1
	}, 2*time.Second, 20*time.Millisecond)
	mu.Lock()
	assert.Equal(t, "admin@example.com", sent[0][0])
	assert.Contains(t, sent[0][1], "revealed")
	mu.Unlock()

	// POST /api/admin/smtp/test with recipient sends test email
	rTestEmail := doCoverageReq(t, http.MethodPost, srv.URL+"/api/admin/smtp/test", "admin", "AdminPass!1", nil, `{"recipient_email":"ops@example.com"}`)
	var testRes notify.SMTPTestResult
	require.NoError(t, json.NewDecoder(rTestEmail.Body).Decode(&testRes))
	_ = rTestEmail.Body.Close()
	assert.Equal(t, http.StatusOK, rTestEmail.StatusCode)
	assert.True(t, testRes.TestEmailSent)

	// GET /api/admin/audit with event_type and user query filters
	api.SetAuditLogPath(auditPath)
	rAudit := doCoverageReq(t, http.MethodGet, srv.URL+"/api/admin/audit?event_type=secret_created&user=admin&limit=10", "admin", "AdminPass!1", nil, "")
	var auditRes struct {
		Events []audit.Event `json:"events"`
	}
	require.NoError(t, json.NewDecoder(rAudit.Body).Decode(&auditRes))
	_ = rAudit.Body.Close()
	assert.Equal(t, http.StatusOK, rAudit.StatusCode)
	require.NotEmpty(t, auditRes.Events)
	assert.Equal(t, audit.EventSecretCreated, auditRes.Events[0].EventType)
}
