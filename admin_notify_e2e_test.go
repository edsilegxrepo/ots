//go:build e2e

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"net/url"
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

type capturedSMTPMessage struct {
	from string
	to   []string
	body string
}

type capturedWebhook struct {
	eventType string
	delivery  string
	signature string
	body      []byte
}

func setupPhase9CLocalAuth(t *testing.T, usersPath string) *auth.LocalAuthenticator {
	t.Helper()
	adminHash, err := auth.HashPassword("AdminSecret!123")
	require.NoError(t, err)
	creatorHash, err := auth.HashPassword("CreatorSecret!123")
	require.NoError(t, err)

	localAuth, err := auth.NewLocalAuthenticator(usersPath)
	require.NoError(t, err)
	require.NoError(t, localAuth.AddUser(auth.UserRecord{
		Username: "ops-admin",
		Provider: "local",
		Hash:     adminHash,
		Email:    "ops-admin@example.com",
		Groups:   []string{"OTS-Creators", "OTS-Admins"},
	}))
	require.NoError(t, localAuth.AddUser(auth.UserRecord{
		Username: "creator-user",
		Provider: "local",
		Hash:     creatorHash,
		Email:    "creator-user@example.com",
		Groups:   []string{"OTS-Creators"},
	}))
	require.NoError(t, localAuth.SaveUsers())
	return localAuth
}

func buildPhase9CIAMConfig(usersPath, whURL string) auth.IAMConfig {
	return auth.IAMConfig{
		Enabled:            true,
		Connector:          "local",
		UsersFilePath:      usersPath,
		ProtectedEndpoints: []string{"/api/create", "/api/create/raw"},
		Policy:             auth.IAMPolicy{DefaultPolicy: "deny", AllowedGroups: []string{"OTS-Creators", "OTS-Admins"}, AdminGroups: []string{"OTS-Admins"}},
		Notifications: auth.NotificationsConfig{
			Webhooks: []auth.WebhookConfig{{ //#nosec:G101 // E2E test HMAC signing secret
				Name:   "test-siem",
				URL:    whURL,
				Secret: "e2e-wh-secret",
				Format: "json",
			}},
			SMTP: auth.SMTPConfig{
				Enabled:                 true,
				Host:                    "smtp.example.com",
				Port:                    587,
				From:                    "ots@example.com",
				ExternalBaseURL:         "https://vault.example.com",
				AllowedRecipientDomains: []string{"example.com"},
				UserEmailRateLimit:      5,
			},
			ReadReceipts: auth.ReadReceiptConfig{ //#nosec:G101 // E2E test receipt HMAC signing secret
				Enabled:       true,
				SigningSecret: "e2e-receipt-hmac-key",
				EmailOnReveal: true,
			},
		},
	}
}

func setupPhase9CEnvironment(t *testing.T) (
	srv *httptest.Server,
	emails *[]capturedSMTPMessage,
	emailsMu *sync.Mutex,
	webhooks *[]capturedWebhook,
	webhooksMu *sync.Mutex,
) {
	t.Helper()

	tmpDir := t.TempDir()
	auditPath := filepath.Join(tmpDir, "audit.ndjson")
	usersPath := filepath.Join(tmpDir, "users.yaml")
	localAuth := setupPhase9CLocalAuth(t, usersPath)

	var (
		whMu   sync.Mutex
		whList []capturedWebhook
	)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		whMu.Lock()
		whList = append(whList, capturedWebhook{
			eventType: r.Header.Get("X-Ots-Event"),
			delivery:  r.Header.Get("X-Ots-Delivery"),
			signature: r.Header.Get("X-Ots-Signature-256"),
			body:      raw,
		})
		whMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(whSrv.Close)

	store := memory.New()
	api := NewAPI(store, testCollector)
	api.SetAdminUserDirectory(localAuth)
	api.SetAuditLogPath(auditPath)

	auditLogger, err := audit.New(audit.Config{LogPath: auditPath, BufferSize: 128, OnDrop: testCollector.CountAuditEventDropped})
	require.NoError(t, err)
	api.SetAuditLogger(auditLogger)

	iamCfg := buildPhase9CIAMConfig(usersPath, whSrv.URL)
	require.NoError(t, api.ConfigureNotifications(iamCfg.Notifications))

	var (
		mailMu   sync.Mutex
		mailList []capturedSMTPMessage
	)
	smtpMailer, err := notify.NewSMTPMailer(notify.SMTPConfig{
		Enabled:                 true,
		Host:                    "smtp.example.com",
		Port:                    587,
		From:                    "ots@example.com",
		ExternalBaseURL:         "https://vault.example.com",
		AllowedRecipientDomains: []string{"example.com"},
	})
	require.NoError(t, err)
	smtpMailer.SetTestSendFunc(func(_ string, _ smtp.Auth, from string, to []string, msg []byte) error {
		mailMu.Lock()
		mailList = append(mailList, capturedSMTPMessage{from: from, to: to, body: string(msg)})
		mailMu.Unlock()
		return nil
	})
	api.SetSMTPMailer(smtpMailer)

	authMW, err := auth.NewAuthMiddlewareWithLogger(iamCfg, localAuth, nil)
	require.NoError(t, err)
	authMW.WithAuditLogger(auditLogger, getClientIP)
	authMW.WithAuditObserver(api.publishWebhookEvent)
	api.SetAuthMiddleware(authMW)

	mux := http.NewServeMux()
	api.MountAPI(mux)
	srv = httptest.NewServer(authMW.Handler(mux))
	t.Cleanup(func() {
		srv.Close()
		_ = api.Close()
		_ = auditLogger.Close()
		_ = store.(io.Closer).Close()
	})
	return srv, &mailList, &mailMu, &whList, &whMu
}

func doBasicAuthRequest(t *testing.T, method, targetURL, user, pass, body string) *http.Response {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, targetURL, bodyReader)
	require.NoError(t, err)
	req.SetBasicAuth(user, pass)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	return resp
}

func verifyPhase9CNotifyAndReceipts(t *testing.T, baseURL string, emails *[]capturedSMTPMessage, emailsMu *sync.Mutex) string {
	t.Helper()

	respCreate := doBasicAuthRequest(t, http.MethodPost, baseURL+"/api/create/raw?receipt=true", "creator-user", "CreatorSecret!123", "phase9c-cipher-blob")
	var created apiResponse
	require.NoError(t, json.NewDecoder(respCreate.Body).Decode(&created))
	_ = respCreate.Body.Close()
	require.Equal(t, http.StatusCreated, respCreate.StatusCode)
	require.NotEmpty(t, created.ReceiptToken)

	respStatus := mustDoRequest(t, http.MethodGet, baseURL+"/api/receipt/status?token="+url.QueryEscape(created.ReceiptToken), nil, nil)
	var statusBody map[string]any
	require.NoError(t, json.NewDecoder(respStatus.Body).Decode(&statusBody))
	_ = respStatus.Body.Close()
	require.Equal(t, http.StatusOK, respStatus.StatusCode)
	assert.Equal(t, "unread", statusBody["status"])

	respTampered := mustDoRequest(t, http.MethodGet, baseURL+"/api/receipt/status?token="+url.QueryEscape(created.ReceiptToken+"tamper"), nil, nil)
	_ = respTampered.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respTampered.StatusCode)

	anonEmail := mustDoRequest(t, http.MethodPost, baseURL+"/api/notify/email", map[string]string{"Content-Type": "application/json"}, strings.NewReader(`{"recipient_email":"bob@example.com","secret_id":"`+created.SecretID+`"}`))
	_ = anonEmail.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, anonEmail.StatusCode)

	respSmuggle := doBasicAuthRequest(t, http.MethodPost, baseURL+"/api/notify/email", "creator-user", "CreatorSecret!123", `{"recipient_email":"bob@example.com","secret_id":"`+created.SecretID+`|LEAKED_KEY"}`)
	_ = respSmuggle.Body.Close()
	assert.Equal(t, http.StatusBadRequest, respSmuggle.StatusCode)

	respValid := doBasicAuthRequest(t, http.MethodPost, baseURL+"/api/notify/email", "creator-user", "CreatorSecret!123", `{"recipient_email":"bob@example.com","secret_id":"`+created.SecretID+`"}`)
	_ = respValid.Body.Close()
	require.Equal(t, http.StatusOK, respValid.StatusCode)

	emailsMu.Lock()
	require.Len(t, *emails, 1)
	assert.Contains(t, (*emails)[0].body, "https://vault.example.com/#"+created.SecretID)
	assert.NotContains(t, (*emails)[0].body, "LEAKED_KEY")
	emailsMu.Unlock()

	respRead := mustDoRequest(t, http.MethodGet, baseURL+"/api/get/"+created.SecretID, map[string]string{"Accept": "application/octet-stream"}, nil)
	_ = respRead.Body.Close()
	require.Equal(t, http.StatusOK, respRead.StatusCode)

	require.Eventually(t, func() bool {
		emailsMu.Lock()
		defer emailsMu.Unlock()
		return len(*emails) >= 2
	}, 3*time.Second, 25*time.Millisecond)

	respAfter := mustDoRequest(t, http.MethodGet, baseURL+"/api/receipt/status?token="+url.QueryEscape(created.ReceiptToken), nil, nil)
	var afterBody map[string]any
	require.NoError(t, json.NewDecoder(respAfter.Body).Decode(&afterBody))
	_ = respAfter.Body.Close()
	assert.Equal(t, "revealed", afterBody["status"])

	return created.SecretID
}

func TestPhase9CWebhooksDualChannelEmailReceiptsAndAdminE2E(t *testing.T) {
	srv, emails, emailsMu, webhooks, webhooksMu := setupPhase9CEnvironment(t)
	createdID := verifyPhase9CNotifyAndReceipts(t, srv.URL, emails, emailsMu)

	respNonAdmin := doBasicAuthRequest(t, http.MethodGet, srv.URL+"/api/admin/stats", "creator-user", "CreatorSecret!123", "")
	_ = respNonAdmin.Body.Close()
	assert.Equal(t, http.StatusForbidden, respNonAdmin.StatusCode)

	verifyAdminE2EOperations(t, srv.URL)

	require.Eventually(t, func() bool {
		webhooksMu.Lock()
		defer webhooksMu.Unlock()
		return len(*webhooks) >= 4
	}, 3*time.Second, 25*time.Millisecond)

	webhooksMu.Lock()
	defer webhooksMu.Unlock()
	seenTypes := make(map[string]bool)
	for _, wh := range *webhooks {
		seenTypes[wh.eventType] = true
		assert.NotEmpty(t, wh.delivery)
		mac := hmac.New(sha256.New, []byte("e2e-wh-secret"))
		_, _ = mac.Write(wh.body)
		assert.Equal(t, "sha256="+hex.EncodeToString(mac.Sum(nil)), wh.signature)
		assert.NotContains(t, string(wh.body), createdID)
	}
	assert.True(t, seenTypes[audit.EventSecretCreated])
	assert.True(t, seenTypes[audit.EventSecretAccessed])
	assert.True(t, seenTypes[audit.EventNotificationSent])
	assert.True(t, seenTypes[audit.EventAdminAction])
}

func verifyAdminE2EOperations(t *testing.T, baseURL string) {
	t.Helper()

	respSecret2 := doBasicAuthRequest(t, http.MethodPost, baseURL+"/api/create/raw", "ops-admin", "AdminSecret!123", "purge-target-secret")
	var created2 apiResponse
	require.NoError(t, json.NewDecoder(respSecret2.Body).Decode(&created2))
	_ = respSecret2.Body.Close()
	require.Equal(t, http.StatusCreated, respSecret2.StatusCode)

	respMeAdmin := doBasicAuthRequest(t, http.MethodGet, baseURL+"/api/auth/me", "ops-admin", "AdminSecret!123", "")
	var meAdmin map[string]any
	require.NoError(t, json.NewDecoder(respMeAdmin.Body).Decode(&meAdmin))
	_ = respMeAdmin.Body.Close()
	assert.Equal(t, true, meAdmin["isAdmin"])

	respStats := doBasicAuthRequest(t, http.MethodGet, baseURL+"/api/admin/stats", "ops-admin", "AdminSecret!123", "")
	var stats map[string]any
	require.NoError(t, json.NewDecoder(respStats.Body).Decode(&stats))
	_ = respStats.Body.Close()
	require.Equal(t, http.StatusOK, respStats.StatusCode)
	assert.Equal(t, "memory", stats["storage_backend"])
	assert.InDelta(t, float64(1), stats["stored_secrets_count"], 0)

	respUpsert := doBasicAuthRequest(t, http.MethodPost, baseURL+"/api/admin/users", "ops-admin", "AdminSecret!123", `{"username":"temp-op","provider":"local","password":"TempOpPassword!1","email":"temp@example.com","groups":["OTS-Creators"]}`)
	_ = respUpsert.Body.Close()
	require.Equal(t, http.StatusOK, respUpsert.StatusCode)

	respUsers := doBasicAuthRequest(t, http.MethodGet, baseURL+"/api/admin/users", "ops-admin", "AdminSecret!123", "")
	usersRaw, _ := io.ReadAll(respUsers.Body)
	_ = respUsers.Body.Close()
	require.Equal(t, http.StatusOK, respUsers.StatusCode)
	assert.Contains(t, string(usersRaw), "temp-op")
	assert.NotContains(t, string(usersRaw), "$argon2id$")

	respDel := doBasicAuthRequest(t, http.MethodDelete, baseURL+"/api/admin/users/temp-op", "ops-admin", "AdminSecret!123", "")
	_ = respDel.Body.Close()
	require.Equal(t, http.StatusOK, respDel.StatusCode)

	hash2 := audit.HashResourceID(created2.SecretID)
	respPurge := doBasicAuthRequest(t, http.MethodPost, baseURL+"/api/admin/purge", "ops-admin", "AdminSecret!123", `{"redis_key_hash":"`+hash2+`"}`)
	_ = respPurge.Body.Close()
	require.Equal(t, http.StatusOK, respPurge.StatusCode)

	respGone := mustDoRequest(t, http.MethodGet, baseURL+"/api/get/"+created2.SecretID, nil, nil)
	_ = respGone.Body.Close()
	assert.Equal(t, http.StatusNotFound, respGone.StatusCode)

	require.Eventually(t, func() bool {
		respAudit := doBasicAuthRequest(t, http.MethodGet, baseURL+"/api/admin/audit?limit=10", "ops-admin", "AdminSecret!123", "")
		defer func() { _ = respAudit.Body.Close() }()
		var payload struct {
			Events []audit.Event `json:"events"`
		}
		_ = json.NewDecoder(respAudit.Body).Decode(&payload)
		return len(payload.Events) >= 4
	}, 3*time.Second, 25*time.Millisecond)
}
