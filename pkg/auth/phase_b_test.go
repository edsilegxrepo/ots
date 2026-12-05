package auth

import (
	"bytes"
	"encoding/json"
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
)

const (
	testOIDCUser          = "user3"
	testLocalUser         = "user1"
	testForwardAuthUser   = "user4"
	testUnknownUser       = "unknown"
	testCreatorGroup      = "OTS-Creators"
	testUserPassword      = "PhaseBPass123!"
	testCreateEndpoint    = "/api/create"
	testMeEndpoint        = "/api/auth/me"
	testOIDCLoginEndpoint = "/api/auth/oidc/login"
)

func setupPhaseBMultiAuthFixture(t *testing.T) (*AuthMiddleware, *LocalAuthenticator, *mockOIDCServer) {
	t.Helper()
	idp := newMockOIDCServer(t)
	usersFile := filepath.Join(t.TempDir(), "users.yaml")
	hash, err := HashPassword(testUserPassword)
	require.NoError(t, err)

	la, err := NewLocalAuthenticator(usersFile)
	require.NoError(t, err)
	require.NoError(t, la.AddUser(UserRecord{
		Username: testLocalUser,
		Email:    "user1@example.com",
		Provider: "local",
		Hash:     hash,
		Groups:   []string{testCreatorGroup},
	}))
	require.NoError(t, la.AddUser(UserRecord{
		Username: testOIDCUser,
		Email:    "user3@example.com",
		Provider: "oidc",
		Groups:   []string{testCreatorGroup},
	}))
	require.NoError(t, la.AddUser(UserRecord{
		Username: testForwardAuthUser,
		Email:    "user4@example.com",
		Provider: "forwardauth",
		Groups:   []string{testCreatorGroup},
	}))
	require.NoError(t, la.SaveUsers())

	cfg := IAMConfig{
		Enabled:            true,
		Connector:          "multi",
		UsersFilePath:      usersFile,
		ProtectedEndpoints: []string{testCreateEndpoint},
		Policy: IAMPolicy{
			DefaultPolicy: "deny",
			AllowedGroups: []string{testCreatorGroup},
		},
		Connectors: IAMConnectors{
			Local: LocalAuthConfig{Enabled: true},
			ForwardAuth: ForwardAuthConfig{
				Enabled:         true,
				UserHeader:      "Remote-User",
				GroupsHeader:    "Remote-Groups",
				HeaderDelimiter: ",",
				TrustedProxies:  []string{"127.0.0.1"},
			},
			OIDC: OIDCConfig{
				Enabled:     true,
				Issuer:      idp.server.URL,
				ClientID:    "ots-client",
				RedirectURL: "http://ots.local/api/auth/oidc/callback",
			},
		},
	}

	am, err := NewAuthMiddlewareWithLogger(cfg, la, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = am.Close() })
	return am, la, idp
}

func completeOIDCCallbackForUser(t *testing.T, am *AuthMiddleware, idp *mockOIDCServer, username string) (*http.Cookie, int) {
	t.Helper()
	idp.mu.Lock()
	idp.nextUsername = username
	idp.nextSubject = "sub-" + username
	idp.nextEmail = username + "@example.com"
	idp.nextGroups = []string{testCreatorGroup}
	idp.mu.Unlock()

	txCookie, loc := startTestOIDCTx(t, am, idp)
	cbURL := "/api/auth/oidc/callback?code=valid-code&state=" + url.QueryEscape(loc.Query().Get("state"))
	reqCB := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cbURL, nil)
	reqCB.Host = "ots.local"
	reqCB.AddCookie(txCookie)
	recCB := httptest.NewRecorder()
	am.HandleOIDCCallback(recCB, reqCB)

	for _, c := range recCB.Result().Cookies() {
		if c.Name == SessionCookieName && c.Value != "" {
			return c, recCB.Code
		}
	}
	return nil, recCB.Code
}

func loginLocalUser(t *testing.T, am *AuthMiddleware, username, password string) (*http.Cookie, int) {
	t.Helper()
	body := `{"username":"` + username + `","password":"` + password + `"}`
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login", bytes.NewBufferString(body))
	req.RemoteAddr = "198.51.100.55:1234"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	am.HandleLogin(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookieName && c.Value != "" {
			return c, rec.Code
		}
	}
	return nil, rec.Code
}

func TestPhaseBMandatoryPreEnrollmentAndHashGuards(t *testing.T) {
	_, err := NewAuthMiddlewareWithLogger(IAMConfig{
		Enabled:   true,
		Connector: "local",
	}, nil, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "LocalAuthenticator")

	hash, err := HashPassword(testUserPassword)
	require.NoError(t, err)

	for _, provider := range []string{"forwardauth", "oidc", "ldap"} {
		t.Run("reject_non_local_hash_"+provider, func(t *testing.T) {
			usersFile := filepath.Join(t.TempDir(), "users.yaml")
			content := "users:\n  - username: tampered\n    provider: " + provider + "\n    hash: " + hash + "\n"
			require.NoError(t, os.WriteFile(usersFile, []byte(content), 0o600))
			_, loadErr := NewLocalAuthenticator(usersFile)
			require.Error(t, loadErr)
			assert.ErrorIs(t, loadErr, ErrNonLocalUserHash)
		})
	}

	t.Run("reject_invalid_provider", func(t *testing.T) {
		usersFile := filepath.Join(t.TempDir(), "users.yaml")
		require.NoError(t, os.WriteFile(usersFile, []byte("users:\n  - username: bad\n    provider: saml\n"), 0o600))
		_, loadErr := NewLocalAuthenticator(usersFile)
		require.Error(t, loadErr)
	})

	t.Run("resolve_active_identity_all_providers", func(t *testing.T) {
		la, laErr := NewLocalAuthenticator("")
		require.NoError(t, laErr)
		require.NoError(t, la.AddUser(UserRecord{Username: "u_oidc", Provider: "oidc", Groups: []string{testCreatorGroup}}))
		require.NoError(t, la.AddUser(UserRecord{Username: "u_ldap", Provider: "ldap", Disabled: true}))

		idOIDC, idErr := la.ResolveActiveIdentity("u_oidc")
		require.NoError(t, idErr)
		assert.Equal(t, "oidc", idOIDC.Provider)

		_, disabledErr := la.ResolveActiveIdentity("u_ldap")
		require.ErrorIs(t, disabledErr, ErrUserDisabled)

		EqualizePasswordTiming(testUserPassword)
	})
}

func TestPhaseBMultiAuthCrossProviderIsolation(t *testing.T) {
	am, _, idp := setupPhaseBMultiAuthFixture(t)

	assert.Equal(t, []string{"local", "oidc", "forwardauth"}, am.ActiveConnectors())
	assert.Equal(t, "multi", am.ActiveConnector())

	handler := am.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ident := GetUserIdentity(r)
		if ident == nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(ident.Provider + ":" + ident.Username))
	}))

	// 1. user1 (local) succeeds only via local Basic/Login, fails OIDC & ForwardAuth.
	reqBasicOK := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testCreateEndpoint, nil)
	reqBasicOK.SetBasicAuth(testLocalUser, testUserPassword)
	recBasicOK := httptest.NewRecorder()
	handler.ServeHTTP(recBasicOK, reqBasicOK)
	assert.Equal(t, http.StatusOK, recBasicOK.Code)
	assert.Equal(t, "local:user1", recBasicOK.Body.String())

	reqFwdWrongProvider := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testCreateEndpoint, nil)
	reqFwdWrongProvider.RemoteAddr = "127.0.0.1:4444"
	reqFwdWrongProvider.Header.Set("Remote-User", testLocalUser)
	reqFwdWrongProvider.Header.Set("Remote-Groups", testCreatorGroup)
	recFwdWrong := httptest.NewRecorder()
	handler.ServeHTTP(recFwdWrong, reqFwdWrongProvider)
	assert.Equal(t, http.StatusUnauthorized, recFwdWrong.Code)

	_, codeOIDCWrong := completeOIDCCallbackForUser(t, am, idp, testLocalUser)
	assert.Equal(t, http.StatusUnauthorized, codeOIDCWrong)

	// 2. user3 (oidc) succeeds via OIDC PKCE & Bearer JWT, fails local & ForwardAuth.
	sessOIDC, codeOIDC := completeOIDCCallbackForUser(t, am, idp, testOIDCUser)
	require.Equal(t, http.StatusFound, codeOIDC)
	require.NotNil(t, sessOIDC)

	reqBearerOK := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testCreateEndpoint, nil)
	reqBearerOK.Header.Set("Authorization", "Bearer "+idp.signIDToken("", "ots-client", time.Now().Add(time.Hour)))
	recBearerOK := httptest.NewRecorder()
	handler.ServeHTTP(recBearerOK, reqBearerOK)
	assert.Equal(t, http.StatusOK, recBearerOK.Code)
	assert.Equal(t, "oidc:user3", recBearerOK.Body.String())

	_, codeLoginWrong := loginLocalUser(t, am, testOIDCUser, testUserPassword)
	assert.Equal(t, http.StatusUnauthorized, codeLoginWrong)

	// 3. user4 (forwardauth) succeeds via trusted proxy header, fails OIDC & Basic.
	reqFwdOK := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testCreateEndpoint, nil)
	reqFwdOK.RemoteAddr = "127.0.0.1:4445"
	reqFwdOK.Header.Set("Remote-User", testForwardAuthUser)
	recFwdOK := httptest.NewRecorder()
	handler.ServeHTTP(recFwdOK, reqFwdOK)
	assert.Equal(t, http.StatusOK, recFwdOK.Code)
	assert.Equal(t, "forwardauth:user4", recFwdOK.Body.String())

	_, codeOIDCForFwd := completeOIDCCallbackForUser(t, am, idp, testForwardAuthUser)
	assert.Equal(t, http.StatusUnauthorized, codeOIDCForFwd)

	// 4. unknown fails unconditionally across all connectors.
	reqUnkBasic := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testCreateEndpoint, nil)
	reqUnkBasic.SetBasicAuth(testUnknownUser, testUserPassword)
	recUnkBasic := httptest.NewRecorder()
	handler.ServeHTTP(recUnkBasic, reqUnkBasic)
	assert.Equal(t, http.StatusUnauthorized, recUnkBasic.Code)

	reqUnkFwd := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testCreateEndpoint, nil)
	reqUnkFwd.RemoteAddr = "127.0.0.1:4446"
	reqUnkFwd.Header.Set("Remote-User", testUnknownUser)
	reqUnkFwd.Header.Set("Remote-Groups", testCreatorGroup)
	recUnkFwd := httptest.NewRecorder()
	handler.ServeHTTP(recUnkFwd, reqUnkFwd)
	assert.Equal(t, http.StatusUnauthorized, recUnkFwd.Code)

	_, codeUnkOIDC := completeOIDCCallbackForUser(t, am, idp, testUnknownUser)
	assert.Equal(t, http.StatusUnauthorized, codeUnkOIDC)
}

func TestPhaseBCredentialPriorityAndSessionRevocation(t *testing.T) {
	am, la, idp := setupPhaseBMultiAuthFixture(t)
	handler := am.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ident := GetUserIdentity(r)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(ident.Provider + ":" + ident.Username))
	}))

	sessLocal, codeLocal := loginLocalUser(t, am, testLocalUser, testUserPassword)
	require.Equal(t, http.StatusOK, codeLocal)
	require.NotNil(t, sessLocal)

	sessOIDC, codeOIDC := completeOIDCCallbackForUser(t, am, idp, testOIDCUser)
	require.Equal(t, http.StatusFound, codeOIDC)
	require.NotNil(t, sessOIDC)

	// Priority: Bearer overrides ots_session; invalid Bearer fails closed without fallback.
	reqBearerPriority := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testCreateEndpoint, nil)
	reqBearerPriority.AddCookie(sessLocal)
	reqBearerPriority.Header.Set("Authorization", "Bearer "+idp.signIDToken("", "ots-client", time.Now().Add(time.Hour)))
	recBearerPriority := httptest.NewRecorder()
	handler.ServeHTTP(recBearerPriority, reqBearerPriority)
	assert.Equal(t, http.StatusOK, recBearerPriority.Code)
	assert.Equal(t, "oidc:user3", recBearerPriority.Body.String())

	reqBadBearer := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testCreateEndpoint, nil)
	reqBadBearer.AddCookie(sessLocal)
	reqBadBearer.Header.Set("Authorization", "Bearer invalid.jwt.token")
	recBadBearer := httptest.NewRecorder()
	handler.ServeHTTP(recBadBearer, reqBadBearer)
	assert.Equal(t, http.StatusUnauthorized, recBadBearer.Code)

	// Direct Basic/Bearer requests on untrusted RemoteAddr must succeed (no ErrUntrustedProxy shadowing).
	reqDirectBasic := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testCreateEndpoint, nil)
	reqDirectBasic.RemoteAddr = "203.0.113.40:5555"
	reqDirectBasic.SetBasicAuth(testLocalUser, testUserPassword)
	recDirectBasic := httptest.NewRecorder()
	handler.ServeHTTP(recDirectBasic, reqDirectBasic)
	assert.Equal(t, http.StatusOK, recDirectBasic.Code)

	// Disabling OIDC user immediately revokes existing ots_session cookie.
	require.NoError(t, la.UpdateUsers(func(dir UserDirectory) (UserDirectory, error) {
		return UpsertUser(dir, UserRecord{
			Username: testOIDCUser,
			Provider: "oidc",
			Groups:   []string{testCreatorGroup},
			Disabled: true,
		}), nil
	}))
	reqMeRevoked := httptest.NewRequestWithContext(t.Context(), http.MethodGet, testMeEndpoint, nil)
	reqMeRevoked.AddCookie(sessOIDC)
	recMeRevoked := httptest.NewRecorder()
	am.HandleMe(recMeRevoked, reqMeRevoked)
	assert.Equal(t, http.StatusUnauthorized, recMeRevoked.Code)

	// Rebinding local user to oidc immediately revokes existing local ots_session cookie.
	require.NoError(t, la.UpdateUsers(func(dir UserDirectory) (UserDirectory, error) {
		return UpsertUser(dir, UserRecord{
			Username: testLocalUser,
			Provider: "oidc",
			Groups:   []string{testCreatorGroup},
		}), nil
	}))
	reqLocalRevoked := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testCreateEndpoint, nil)
	reqLocalRevoked.AddCookie(sessLocal)
	recLocalRevoked := httptest.NewRecorder()
	handler.ServeHTTP(recLocalRevoked, reqLocalRevoked)
	assert.Equal(t, http.StatusUnauthorized, recLocalRevoked.Code)
}

func TestPhaseBRateLimitersIsolatedAndClosed(t *testing.T) {
	am, la, idp := setupPhaseBMultiAuthFixture(t)
	_ = la
	_ = idp
	const sharedIP = "198.51.100.77:9999"

	// Exhaust local login IP limit (defaultLoginIPLimit = 15) across distinct usernames.
	for i := range defaultLoginIPLimit + 1 {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"username":"nonexistent-`+string(rune('a'+i))+`","password":"wrong"}`))
		req.RemoteAddr = sharedIP
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		am.HandleLogin(rec, req)
		if i < defaultLoginIPLimit {
			assert.Equal(t, http.StatusUnauthorized, rec.Code)
		} else {
			assert.Equal(t, http.StatusTooManyRequests, rec.Code)
		}
	}

	// Exhausted loginLimiter must NOT block oidcStartLimiter from the same IP.
	reqOIDC := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://ots.local"+testOIDCLoginEndpoint, nil)
	reqOIDC.Host = "ots.local"
	reqOIDC.RemoteAddr = sharedIP
	recOIDC := httptest.NewRecorder()
	am.HandleOIDCLogin(recOIDC, reqOIDC)
	assert.Equal(t, http.StatusFound, recOIDC.Code)

	// Exhaust oidcStartLimiter from a second IP and confirm HandleLogin remains unblocked.
	const secondIP = "198.51.100.88:9999"
	for i := range defaultOIDCStartLimit + 1 {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://ots.local"+testOIDCLoginEndpoint, nil)
		req.Host = "ots.local"
		req.RemoteAddr = secondIP
		rec := httptest.NewRecorder()
		am.HandleOIDCLogin(rec, req)
		if i < defaultOIDCStartLimit {
			assert.Equal(t, http.StatusFound, rec.Code)
		} else {
			assert.Equal(t, http.StatusTooManyRequests, rec.Code)
		}
	}
	reqLoginOK := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login",
		bytes.NewBufferString(`{"username":"`+testLocalUser+`","password":"`+testUserPassword+`"}`))
	reqLoginOK.RemoteAddr = secondIP
	reqLoginOK.Header.Set("Content-Type", "application/json")
	recLoginOK := httptest.NewRecorder()
	am.HandleLogin(recLoginOK, reqLoginOK)
	assert.Equal(t, http.StatusOK, recLoginOK.Code)

	// Verify idempotent Close().
	assert.NoError(t, am.Close())
	assert.NoError(t, am.Close())
}

func TestPhaseBProviderHintDisabledLocalOversizedAndEmptyDir(t *testing.T) {
	am, _, _ := setupPhaseBMultiAuthFixture(t)

	// Mismatched provider hint fails login cleanly.
	reqHint := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login",
		bytes.NewBufferString(`{"username":"`+testLocalUser+`","password":"`+testUserPassword+`","provider":"oidc"}`))
	reqHint.RemoteAddr = "198.51.100.12:1234"
	reqHint.Header.Set("Content-Type", "application/json")
	recHint := httptest.NewRecorder()
	am.HandleLogin(recHint, reqHint)
	assert.Equal(t, http.StatusUnauthorized, recHint.Code)

	// Oversized Basic Auth password (> maxPasswordBytes) fails immediately without Argon2id work.
	h := am.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	reqHuge := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testCreateEndpoint, nil)
	reqHuge.SetBasicAuth(testLocalUser, strings.Repeat("x", maxPasswordBytes+64))
	recHuge := httptest.NewRecorder()
	h.ServeHTTP(recHuge, reqHuge)
	assert.Equal(t, http.StatusUnauthorized, recHuge.Code)

	// Multi-connector without local returns 400 on /api/auth/login and rejects empty users.yaml at runtime.
	idp := newMockOIDCServer(t)
	emptyUsersFile := filepath.Join(t.TempDir(), "empty-users.yaml")
	require.NoError(t, os.WriteFile(emptyUsersFile, nil, 0o600))
	laEmpty, err := NewLocalAuthenticator(emptyUsersFile)
	require.NoError(t, err)
	noLocalAM, err := NewAuthMiddlewareWithLogger(IAMConfig{
		Enabled:            true,
		Connector:          "multi",
		UsersFilePath:      emptyUsersFile,
		ProtectedEndpoints: []string{testCreateEndpoint},
		Policy:             IAMPolicy{DefaultPolicy: "deny", AllowedGroups: []string{testCreatorGroup}},
		Connectors: IAMConnectors{
			ForwardAuth: ForwardAuthConfig{Enabled: true, TrustedProxies: []string{"127.0.0.1"}},
			OIDC:        OIDCConfig{Enabled: true, Issuer: idp.server.URL, ClientID: "ots-client"},
		},
	}, laEmpty, nil)
	require.NoError(t, err)
	defer func() { _ = noLocalAM.Close() }()

	recNoLocal := httptest.NewRecorder()
	noLocalAM.HandleLogin(recNoLocal, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login",
		bytes.NewBufferString(`{"username":"user1","password":"pw"}`)))
	assert.Equal(t, http.StatusBadRequest, recNoLocal.Code)

	noLocalHandler := noLocalAM.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	reqOIDCEmpty := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testCreateEndpoint, nil)
	reqOIDCEmpty.Header.Set("Authorization", "Bearer "+idp.signIDToken("", "ots-client", time.Now().Add(time.Hour)))
	recOIDCEmpty := httptest.NewRecorder()
	noLocalHandler.ServeHTTP(recOIDCEmpty, reqOIDCEmpty)
	assert.Equal(t, http.StatusUnauthorized, recOIDCEmpty.Code)
}

func TestPhaseBOIDCDirectoryGroupRefreshAndAuditAttemptUser(t *testing.T) {
	am, la, idp := setupPhaseBMultiAuthFixture(t)
	auditPath := filepath.Join(t.TempDir(), "audit.ndjson")
	auditLog, err := audit.New(audit.Config{LogPath: auditPath, BufferSize: 16})
	require.NoError(t, err)
	am.WithAuditLogger(auditLog, nil)

	// 1. OIDC user authenticating without groups in ID token falls back to users.yaml groups.
	idp.mu.Lock()
	idp.nextUsername = testOIDCUser
	idp.nextSubject = "sub-oidc-refresh"
	idp.nextGroups = nil
	idp.mu.Unlock()

	txCookie, loc := startTestOIDCTx(t, am, idp)
	reqCB := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		"/api/auth/oidc/callback?code=valid-code&state="+url.QueryEscape(loc.Query().Get("state")), nil)
	reqCB.Host = "ots.local"
	reqCB.AddCookie(txCookie)
	recCB := httptest.NewRecorder()
	am.HandleOIDCCallback(recCB, reqCB)
	require.Equal(t, http.StatusFound, recCB.Code)

	var sessCookie *http.Cookie
	for _, c := range recCB.Result().Cookies() {
		if c.Name == SessionCookieName && c.Value != "" {
			sessCookie = c
		}
	}
	require.NotNil(t, sessCookie)

	h := am.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	reqAllowed := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testCreateEndpoint, nil)
	reqAllowed.AddCookie(sessCookie)
	recAllowed := httptest.NewRecorder()
	h.ServeHTTP(recAllowed, reqAllowed)
	assert.Equal(t, http.StatusOK, recAllowed.Code)

	// Remove fallback group from users.yaml -> active OIDC session immediately loses permission (403).
	require.NoError(t, la.UpdateUsers(func(dir UserDirectory) (UserDirectory, error) {
		return UpsertUser(dir, UserRecord{
			Username: testOIDCUser,
			Provider: "oidc",
			Groups:   []string{"Viewers"},
		}), nil
	}))
	reqRevokedGroup := httptest.NewRequestWithContext(t.Context(), http.MethodPost, testCreateEndpoint, nil)
	reqRevokedGroup.AddCookie(sessCookie)
	recRevokedGroup := httptest.NewRecorder()
	h.ServeHTTP(recRevokedGroup, reqRevokedGroup)
	assert.Equal(t, http.StatusForbidden, recRevokedGroup.Code)

	// 2. Rejected OIDC pre-enrollment logs the attempted username in EventAuthFailure.
	_, denyCode := completeOIDCCallbackForUser(t, am, idp, testLocalUser)
	assert.Equal(t, http.StatusUnauthorized, denyCode)
	require.NoError(t, auditLog.Close())

	rawAudit, readErr := os.ReadFile(auditPath) //#nosec:G304 // Test temp file
	require.NoError(t, readErr)
	var sawAttemptedUser bool
	for line := range strings.SplitSeq(strings.TrimSpace(string(rawAudit)), "\n") {
		var evt audit.Event
		if json.Unmarshal([]byte(line), &evt) == nil && evt.EventType == audit.EventAuthFailure && evt.Actor.User == testLocalUser {
			sawAttemptedUser = true
		}
	}
	assert.True(t, sawAttemptedUser)
}
