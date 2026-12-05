//go:build e2e

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/audit"
	"github.com/edsilegxrepo/ots/pkg/auth"
	"github.com/edsilegxrepo/ots/pkg/storage/memory"
)

const (
	e2eMultiLocalUser       = "user1"
	e2eMultiOIDCUser        = "user3"
	e2eMultiForwardAuthUser = "user4"
	e2eMultiUnknownUser     = "unknown"
	e2eMultiCreatorGroup    = "OTS-Creators"
	e2eMultiPassword        = "MultiAuthE2EPass!9"
)

func setupMultiAuthE2EServer(t *testing.T) (string, *e2eMockOIDC, string) {
	t.Helper()
	idp := startE2EMockOIDC(t)
	idp.mu.Lock()
	idp.nextGroups = []string{e2eMultiCreatorGroup}
	idp.mu.Unlock()

	tmpDir := t.TempDir()
	usersPath := filepath.Join(tmpDir, "users.yaml")
	auditPath := filepath.Join(tmpDir, "audit.ndjson")
	iamPath := filepath.Join(tmpDir, "iam.yaml")

	pwHash, err := auth.HashPassword(e2eMultiPassword)
	require.NoError(t, err)

	la, err := auth.NewLocalAuthenticator(usersPath)
	require.NoError(t, err)
	require.NoError(t, la.AddUser(auth.UserRecord{
		Username: e2eMultiLocalUser,
		Email:    "user1@example.com",
		Provider: "local",
		Hash:     pwHash,
		Groups:   []string{e2eMultiCreatorGroup},
	}))
	require.NoError(t, la.AddUser(auth.UserRecord{
		Username: e2eMultiOIDCUser,
		Email:    "user3@example.com",
		Provider: "oidc",
		Groups:   []string{e2eMultiCreatorGroup},
	}))
	require.NoError(t, la.AddUser(auth.UserRecord{
		Username: e2eMultiForwardAuthUser,
		Email:    "user4@example.com",
		Provider: "forwardauth",
		Groups:   []string{e2eMultiCreatorGroup},
	}))
	require.NoError(t, la.SaveUsers())

	yamlCfg := fmt.Sprintf(`iam:
  enabled: true
  connector: "multi"
  usersFilePath: %q
  protectedEndpoints:
    - "/api/create"
    - "/api/create/raw"
  policy:
    defaultPolicy: "deny"
    allowedGroups:
      - %q
  connectors:
    local:
      enabled: true
    forwardauth:
      enabled: true
      userHeader: "Remote-User"
      groupsHeader: "Remote-Groups"
      headerDelimiter: ","
      trustedProxies:
        - "127.0.0.1"
    oidc:
      enabled: true
      issuer: %q
      clientId: "ots-e2e"
`, usersPath, e2eMultiCreatorGroup, idp.server.URL)
	require.NoError(t, os.WriteFile(iamPath, []byte(yamlCfg), 0o600))

	prevCfg, prevCust := cfg, cust
	t.Cleanup(func() {
		cfg = prevCfg
		cust = prevCust
	})
	cfg.IAMConfigFile = iamPath
	cfg.EnableTLS = false
	cfg.LogRequests = false
	cfg.AuditLogPath = auditPath
	cfg.AuditLogBufferSize = 64
	cust.TrustedProxies = []string{"127.0.0.1/32"}
	cust.ApplyFixes()

	store := memory.New()
	api := NewAPI(store, testCollector)
	t.Cleanup(func() { _ = api.Close() })

	auditLog, err := audit.New(audit.Config{LogPath: auditPath, BufferSize: 64})
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditLog.Close() })
	api.SetAuditLogger(auditLog)

	hdl, exitCode, err := setupHTTPHandler(api)
	require.NoError(t, err)
	require.Equal(t, ExitSuccess, exitCode)

	srv := httptest.NewServer(hdl)
	t.Cleanup(srv.Close)
	return srv.URL, idp, auditPath
}

func completeE2EOIDCPKCEForUser(t *testing.T, idp *e2eMockOIDC, srvURL, username string) (*http.Cookie, int) {
	t.Helper()
	idp.mu.Lock()
	idp.nextUser = username
	idp.mu.Unlock()

	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	reqStart, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srvURL+"/api/auth/oidc/login", nil)
	reqStart.Header.Set("X-Forwarded-Proto", "https")
	respStart, err := noRedirect.Do(reqStart)
	require.NoError(t, err)
	_ = respStart.Body.Close()
	require.Equal(t, http.StatusFound, respStart.StatusCode)

	loc, err := url.Parse(respStart.Header.Get("Location"))
	require.NoError(t, err)
	idp.setAuthState(loc.Query().Get("code_challenge"), loc.Query().Get("nonce"))

	reqCB, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srvURL+"/api/auth/oidc/callback?code=ok&state="+url.QueryEscape(loc.Query().Get("state")), nil)
	reqCB.Header.Set("X-Forwarded-Proto", "https")
	for _, c := range respStart.Cookies() {
		reqCB.AddCookie(c)
	}
	respCB, err := noRedirect.Do(reqCB)
	require.NoError(t, err)
	_ = respCB.Body.Close()

	for _, c := range respCB.Cookies() {
		if c.Name == auth.SessionCookieName && c.Value != "" {
			return c, respCB.StatusCode
		}
	}
	return nil, respCB.StatusCode
}

func TestPhaseBMultiAuthIsolationE2E(t *testing.T) {
	srvURL, idp, auditPath := setupMultiAuthE2EServer(t)

	// 1. /api/settings reports multi-auth discovery cleanly.
	respSettings := mustDoRequest(t, http.MethodGet, srvURL+"/api/settings", nil, nil)
	var settings struct {
		AuthRequired  bool     `json:"authRequired"`
		AuthProvider  string   `json:"authProvider"`
		AuthProviders []string `json:"authProviders"`
	}
	require.NoError(t, json.NewDecoder(respSettings.Body).Decode(&settings))
	_ = respSettings.Body.Close()
	assert.True(t, settings.AuthRequired)
	assert.Equal(t, "multi", settings.AuthProvider)
	assert.Equal(t, []string{"local", "oidc", "forwardauth"}, settings.AuthProviders)

	// 2. user1 (local): POST /api/auth/login -> ots_session creates secret, fails via ForwardAuth.
	reqLogin, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srvURL+"/api/auth/login",
		bytes.NewBufferString(fmt.Sprintf(`{"username":%q,"password":%q}`, e2eMultiLocalUser, e2eMultiPassword)))
	reqLogin.Header.Set("Content-Type", "application/json")
	reqLogin.Header.Set("Origin", srvURL)
	respLogin, err := http.DefaultClient.Do(reqLogin)
	require.NoError(t, err)
	_ = respLogin.Body.Close()
	require.Equal(t, http.StatusOK, respLogin.StatusCode)

	var localCookie *http.Cookie
	for _, c := range respLogin.Cookies() {
		if c.Name == auth.SessionCookieName && c.Value != "" {
			localCookie = c
		}
	}
	require.NotNil(t, localCookie)

	reqCreateLocal, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srvURL+"/api/create/raw", strings.NewReader("local-e2e-cipher"))
	reqCreateLocal.Header.Set("Origin", srvURL)
	reqCreateLocal.AddCookie(localCookie)
	respCreateLocal, err := http.DefaultClient.Do(reqCreateLocal)
	require.NoError(t, err)
	_ = respCreateLocal.Body.Close()
	assert.Equal(t, http.StatusCreated, respCreateLocal.StatusCode)

	respLocalViaFwd := mustDoRequest(t, http.MethodPost, srvURL+"/api/create/raw", map[string]string{
		"Origin":        srvURL,
		"Remote-User":   e2eMultiLocalUser,
		"Remote-Groups": e2eMultiCreatorGroup,
	}, strings.NewReader("denied"))
	_ = respLocalViaFwd.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respLocalViaFwd.StatusCode)

	// 3. user3 (oidc): PKCE flow succeeds, creates secret with ots_session, rejects ForwardAuth & local user, rejects unknown.
	oidcCookie, oidcOKCode := completeE2EOIDCPKCEForUser(t, idp, srvURL, e2eMultiOIDCUser)
	require.Equal(t, http.StatusFound, oidcOKCode)
	require.NotNil(t, oidcCookie)

	reqCreateOIDC, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srvURL+"/api/create/raw", strings.NewReader("oidc-e2e-cipher"))
	reqCreateOIDC.Header.Set("Origin", srvURL)
	reqCreateOIDC.AddCookie(oidcCookie)
	respCreateOIDC, err := http.DefaultClient.Do(reqCreateOIDC)
	require.NoError(t, err)
	_ = respCreateOIDC.Body.Close()
	assert.Equal(t, http.StatusCreated, respCreateOIDC.StatusCode)

	_, oidcLocalCode := completeE2EOIDCPKCEForUser(t, idp, srvURL, e2eMultiLocalUser)
	assert.Equal(t, http.StatusUnauthorized, oidcLocalCode)

	_, oidcUnknownCode := completeE2EOIDCPKCEForUser(t, idp, srvURL, e2eMultiUnknownUser)
	assert.Equal(t, http.StatusUnauthorized, oidcUnknownCode)

	// 4. user4 (forwardauth) succeeds via trusted proxy; unknown rejected unconditionally.
	respFwdOK := mustDoRequest(t, http.MethodPost, srvURL+"/api/create/raw", map[string]string{
		"Origin":      srvURL,
		"Remote-User": e2eMultiForwardAuthUser,
	}, strings.NewReader("fwd-e2e-cipher"))
	_ = respFwdOK.Body.Close()
	assert.Equal(t, http.StatusCreated, respFwdOK.StatusCode)

	respUnknownFwd := mustDoRequest(t, http.MethodPost, srvURL+"/api/create/raw", map[string]string{
		"Origin":        srvURL,
		"Remote-User":   e2eMultiUnknownUser,
		"Remote-Groups": e2eMultiCreatorGroup,
	}, strings.NewReader("denied"))
	_ = respUnknownFwd.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respUnknownFwd.StatusCode)

	verifyMultiAuthBasicAndBearer(t, srvURL, idp)
	verifyMultiAuthAuditProviders(t, auditPath)
}

func verifyMultiAuthBasicAndBearer(t *testing.T, srvURL string, idp *e2eMockOIDC) {
	t.Helper()
	// Local user Basic Auth succeeds; OIDC user Basic Auth denied.
	reqBasicOK, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srvURL+"/api/create/raw", strings.NewReader("basic-e2e"))
	reqBasicOK.SetBasicAuth(e2eMultiLocalUser, e2eMultiPassword)
	respBasicOK, err := http.DefaultClient.Do(reqBasicOK)
	require.NoError(t, err)
	_ = respBasicOK.Body.Close()
	assert.Equal(t, http.StatusCreated, respBasicOK.StatusCode)

	reqBasicWrong, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srvURL+"/api/create/raw", strings.NewReader("denied"))
	reqBasicWrong.SetBasicAuth(e2eMultiOIDCUser, e2eMultiPassword)
	respBasicWrong, err := http.DefaultClient.Do(reqBasicWrong)
	require.NoError(t, err)
	_ = respBasicWrong.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respBasicWrong.StatusCode)

	// OIDC user Bearer JWT succeeds; Local & unknown Bearer JWTs denied.
	bearerOK := idp.signJWTWithGroupsAndUser("", "ots-e2e", []string{e2eMultiCreatorGroup}, e2eMultiOIDCUser)
	respBearerOK := mustDoRequest(t, http.MethodPost, srvURL+"/api/create/raw", map[string]string{
		"Authorization": "Bearer " + bearerOK,
	}, strings.NewReader("bearer-e2e"))
	_ = respBearerOK.Body.Close()
	assert.Equal(t, http.StatusCreated, respBearerOK.StatusCode)

	for _, deniedUser := range []string{e2eMultiLocalUser, e2eMultiUnknownUser} {
		tok := idp.signJWTWithGroupsAndUser("", "ots-e2e", []string{e2eMultiCreatorGroup}, deniedUser)
		respDenied := mustDoRequest(t, http.MethodPost, srvURL+"/api/create/raw", map[string]string{
			"Authorization": "Bearer " + tok,
		}, strings.NewReader("denied"))
		_ = respDenied.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, respDenied.StatusCode)
	}
}

func verifyMultiAuthAuditProviders(t *testing.T, auditPath string) {
	t.Helper()
	// Verify audit NDJSON records accurate auth_provider values for local, oidc, and forwardauth creates.
	require.Eventually(t, func() bool {
		rawAudit, readErr := os.ReadFile(auditPath) //#nosec:G304 // Test temp file
		if readErr != nil {
			return false
		}
		var sawLocal, sawOIDC, sawForwardAuth bool
		for line := range strings.SplitSeq(strings.TrimSpace(string(rawAudit)), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var evt audit.Event
			if json.Unmarshal([]byte(line), &evt) == nil && evt.EventType == audit.EventSecretCreated {
				switch evt.Actor.AuthProvider {
				case "local":
					sawLocal = true
				case "oidc":
					sawOIDC = true
				case "forwardauth":
					sawForwardAuth = true
				}
			}
		}
		return sawLocal && sawOIDC && sawForwardAuth
	}, 3*time.Second, 25*time.Millisecond)
}
