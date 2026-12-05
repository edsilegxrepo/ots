package auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	redissrv "github.com/alicebob/miniredis/v2/server"
	goredis "github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/audit"
)

type mockOIDCServer struct {
	mu                sync.Mutex
	server            *httptest.Server
	privKey           *rsa.PrivateKey
	kid               string
	lastChallenge     string
	lastNonce         string
	lastClientID      string
	lastGrantType     string
	authorizeHits     int
	tokenHits         int
	expectedClientID  string
	nextSubject       string
	nextUsername      string
	nextEmail         string
	nextEmailVerified *bool
	nextGroups        any
	nextAud           string
	nextExpOffset     time.Duration
}

type universalStorageStub struct {
	client goredis.UniversalClient
	prefix string
}

func (u universalStorageStub) RedisClient() goredis.UniversalClient { return u.client }
func (u universalStorageStub) RedisKeyPrefix() string               { return u.prefix }

func newMockOIDCServer(t *testing.T) *mockOIDCServer {
	t.Helper()
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	m := &mockOIDCServer{
		privKey:          privKey,
		kid:              "test-key-1",
		expectedClientID: "ots-client",
		nextSubject:      "sub-123",
		nextUsername:     "alice",
		nextEmail:        "alice@example.com",
		nextGroups:       []string{"OTS-Creators", "DevOps"},
		nextAud:          "ots-client",
		nextExpOffset:    time.Hour,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", m.handleDiscovery)
	mux.HandleFunc("/jwks.json", m.handleJWKS)
	mux.HandleFunc("/authorize", m.handleAuthorize)
	mux.HandleFunc("/token", m.handleToken)
	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockOIDCServer) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.authorizeHits++
	m.lastChallenge = r.URL.Query().Get("code_challenge")
	m.lastNonce = r.URL.Query().Get("nonce")
	m.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (m *mockOIDCServer) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"issuer":"` + m.server.URL + `","authorization_endpoint":"` + m.server.URL + `/authorize","token_endpoint":"` + m.server.URL + `/token","jwks_uri":"` + m.server.URL + `/jwks.json","id_token_signing_alg_values_supported":["RS256"]}`))
}

func (m *mockOIDCServer) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	pub := &m.privKey.PublicKey
	eBytes := big.NewInt(int64(pub.E)).Bytes()
	raw, err := json.Marshal(struct {
		Keys []map[string]string `json:"keys"`
	}{
		Keys: []map[string]string{
			{
				"kty": "RSA",
				"use": "sig",
				"alg": "RS256",
				"kid": m.kid,
				"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(eBytes),
			},
		},
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func (m *mockOIDCServer) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	clientID := r.FormValue("client_id")
	if clientID == "" {
		if basicUser, _, ok := r.BasicAuth(); ok {
			clientID = basicUser
		}
	}
	m.mu.Lock()
	m.tokenHits++
	m.lastClientID = clientID
	m.lastGrantType = r.FormValue("grant_type")
	expectedClientID := m.expectedClientID
	lastChallenge := m.lastChallenge
	lastNonce := m.lastNonce
	nextAud := m.nextAud
	expOffset := m.nextExpOffset
	m.mu.Unlock()

	if grantType := r.FormValue("grant_type"); grantType != "authorization_code" {
		http.Error(w, "invalid grant_type", http.StatusBadRequest)
		return
	}
	if expectedClientID != "" && clientID != expectedClientID {
		http.Error(w, "invalid client_id", http.StatusUnauthorized)
		return
	}
	if r.FormValue("code") != "valid-code" {
		http.Error(w, "invalid code", http.StatusBadRequest)
		return
	}
	verifier := r.FormValue("code_verifier")
	if lastChallenge != "" {
		sum := sha256.Sum256([]byte(verifier))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != lastChallenge {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}
	}

	raw, err := json.Marshal(map[string]string{
		"access_token": "opaque-access-token",
		"token_type":   "Bearer",
		"id_token":     m.signIDToken(lastNonce, nextAud, time.Now().Add(expOffset)),
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func (m *mockOIDCServer) setAuthState(challenge, nonce string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastChallenge = challenge
	m.lastNonce = nonce
}

func (m *mockOIDCServer) signIDToken(nonce, aud string, exp time.Time) string {
	hdrBytes, err := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
		"kid": m.kid,
	})
	if err != nil {
		panic(err)
	}
	m.mu.Lock()
	sub := m.nextSubject
	username := m.nextUsername
	email := m.nextEmail
	emailVerified := true
	if m.nextEmailVerified != nil {
		emailVerified = *m.nextEmailVerified
	}
	groups := m.nextGroups
	m.mu.Unlock()

	type jwtClaims struct {
		Iss               string `json:"iss"`
		Sub               string `json:"sub"`
		Aud               string `json:"aud"`
		Exp               int64  `json:"exp"`
		Iat               int64  `json:"iat"`
		PreferredUsername string `json:"preferred_username"`
		Email             string `json:"email"`
		EmailVerified     bool   `json:"email_verified"`
		Groups            any    `json:"groups"`
		Nonce             string `json:"nonce,omitempty"`
	}
	payloadBytes, err := json.Marshal(jwtClaims{
		Iss:               m.server.URL,
		Sub:               sub,
		Aud:               aud,
		Exp:               exp.Unix(),
		Iat:               time.Now().Unix(),
		PreferredUsername: username,
		Email:             email,
		EmailVerified:     emailVerified,
		Groups:            groups,
		Nonce:             nonce,
	})
	if err != nil {
		panic(err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, m.privKey, crypto.SHA256, digest[:])
	if err != nil {
		panic(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func newTestOIDCDirectory(t *testing.T, usernames ...string) *LocalAuthenticator {
	t.Helper()
	la, err := NewLocalAuthenticator("")
	require.NoError(t, err)
	for _, u := range usernames {
		require.NoError(t, la.AddUser(UserRecord{
			Username: u,
			Provider: "oidc",
		}))
	}
	return la
}

func setupOIDCTestMiddleware(t *testing.T, idp *mockOIDCServer) *AuthMiddleware {
	t.Helper()
	cfg := IAMConfig{
		Enabled:            true,
		Connector:          "oidc",
		ProtectedEndpoints: []string{"/api/create", "/api/create/raw"},
		Policy: IAMPolicy{
			DefaultPolicy: "deny",
			AllowedGroups: []string{"OTS-Creators"},
		},
		Connectors: IAMConnectors{
			OIDC: OIDCConfig{
				Enabled:  true,
				Issuer:   idp.server.URL,
				ClientID: "ots-client",
			},
		},
	}

	am, err := NewAuthMiddlewareWithLogger(cfg, newTestOIDCDirectory(t, "alice", "sub-fallback-user"), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = am.Close() })
	return am
}

func TestOIDCPKCEFlow(t *testing.T) {
	idp := newMockOIDCServer(t)
	am := setupOIDCTestMiddleware(t, idp)
	assert.Equal(t, "oidc", am.ActiveConnector())

	// 1. Begin OIDC PKCE login redirect
	reqStart := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://ots.local/api/auth/oidc/login", nil)
	reqStart.Host = "ots.local"
	recStart := httptest.NewRecorder()
	am.HandleOIDCLogin(recStart, reqStart)
	require.Equal(t, http.StatusFound, recStart.Code)

	txCookies := recStart.Result().Cookies()
	require.Len(t, txCookies, 1)
	assert.Equal(t, oidcTxCookieName, txCookies[0].Name)
	assert.True(t, txCookies[0].HttpOnly)

	loc, err := url.Parse(recStart.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, "S256", loc.Query().Get("code_challenge_method"))
	assert.NotEmpty(t, loc.Query().Get("code_challenge"))
	state := loc.Query().Get("state")

	reqAuthz, err := http.NewRequestWithContext(t.Context(), http.MethodGet, loc.String(), nil)
	require.NoError(t, err)
	respAuthz, err := http.DefaultClient.Do(reqAuthz)
	require.NoError(t, err)
	_ = respAuthz.Body.Close()
	require.Equal(t, http.StatusOK, respAuthz.StatusCode)

	// 2. Complete callback -> issues ots_session opaque cookie & clears tx cookie
	cbURL := "/api/auth/oidc/callback?code=valid-code&state=" + url.QueryEscape(state)
	reqCB := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cbURL, nil)
	reqCB.Host = "ots.local"
	reqCB.AddCookie(txCookies[0])
	recCB := httptest.NewRecorder()
	am.HandleOIDCCallback(recCB, reqCB)
	require.Equal(t, http.StatusFound, recCB.Code)
	assert.Equal(t, "/", recCB.Header().Get("Location"))

	idp.mu.Lock()
	assert.Equal(t, 1, idp.authorizeHits)
	assert.Equal(t, 1, idp.tokenHits)
	assert.Equal(t, "ots-client", idp.lastClientID)
	assert.Equal(t, "authorization_code", idp.lastGrantType)
	idp.mu.Unlock()

	var sessionCookie *http.Cookie
	for _, c := range recCB.Result().Cookies() {
		if c.Name == SessionCookieName && c.Value != "" {
			sessionCookie = c
		}
	}
	require.NotNil(t, sessionCookie)

	// Replaying the consumed callback tx cookie must fail with 401.
	reqReplay := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cbURL, nil)
	reqReplay.AddCookie(txCookies[0])
	recReplay := httptest.NewRecorder()
	am.HandleOIDCCallback(recReplay, reqReplay)
	assert.Equal(t, http.StatusUnauthorized, recReplay.Code)

	// 3. Session cookie resolves /api/auth/me cleanly with authorized=true
	reqMe := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/me", nil)
	reqMe.AddCookie(sessionCookie)
	recMe := httptest.NewRecorder()
	am.HandleMe(recMe, reqMe)
	require.Equal(t, http.StatusOK, recMe.Code)
	assert.Contains(t, recMe.Body.String(), `"provider":"oidc"`)
	assert.Contains(t, recMe.Body.String(), `"username":"alice"`)
	assert.Contains(t, recMe.Body.String(), `"authorized":true`)
}

func TestOIDCBearerVerification(t *testing.T) {
	idp := newMockOIDCServer(t)
	am := setupOIDCTestMiddleware(t, idp)

	h := am.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ident := GetUserIdentity(r)
		if ident == nil || ident.Provider != "oidc" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))

	reqBearer := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
	reqBearer.Header.Set("Authorization", "Bearer "+idp.signIDToken("", "ots-client", time.Now().Add(time.Hour)))
	recBearer := httptest.NewRecorder()
	h.ServeHTTP(recBearer, reqBearer)
	assert.Equal(t, http.StatusCreated, recBearer.Code)

	reqBadAud := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
	reqBadAud.Header.Set("Authorization", "Bearer "+idp.signIDToken("", "other-client", time.Now().Add(time.Hour)))
	recBadAud := httptest.NewRecorder()
	h.ServeHTTP(recBadAud, reqBadAud)
	assert.Equal(t, http.StatusUnauthorized, recBadAud.Code)
	assert.Contains(t, recBadAud.Header().Get("WWW-Authenticate"), "Bearer")
}

func TestOIDCCallbackAuditRollbackOnFailClosed(t *testing.T) {
	idp := newMockOIDCServer(t)
	rPipe, wPipe := io.Pipe()
	require.NoError(t, rPipe.Close())
	auditLog, auditErr := audit.NewWithWriter(wPipe, audit.Config{BufferSize: 2, FailClosed: true})
	require.NoError(t, auditErr)
	defer func() { _ = auditLog.Close() }()
	require.NoError(t, auditLog.Emit(audit.Event{EventType: audit.EventAuthFailure}))
	require.Eventually(t, func() bool { return auditLog.EnsureAvailable() != nil }, 2*time.Second, 10*time.Millisecond)

	cfg := IAMConfig{
		Enabled:   true,
		Connector: "oidc",
		Policy:    IAMPolicy{DefaultPolicy: "allow"},
		Connectors: IAMConnectors{
			OIDC: OIDCConfig{
				Enabled:     true,
				Issuer:      idp.server.URL,
				ClientID:    "ots-client",
				RedirectURL: "http://ots.local/api/auth/oidc/callback",
			},
		},
	}

	am, err := NewAuthMiddlewareWithLogger(cfg, newTestOIDCDirectory(t, "alice"), nil)
	require.NoError(t, err)
	defer func() { _ = am.Close() }()
	am.WithAuditLogger(auditLog, nil)

	reqStart := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/oidc/login", nil)
	recStart := httptest.NewRecorder()
	am.HandleOIDCLogin(recStart, reqStart)
	require.Equal(t, http.StatusFound, recStart.Code)
	txCookies := recStart.Result().Cookies()
	require.Len(t, txCookies, 1)

	loc, err := url.Parse(recStart.Header().Get("Location"))
	require.NoError(t, err)
	idp.setAuthState(loc.Query().Get("code_challenge"), loc.Query().Get("nonce"))

	cbURL := "/api/auth/oidc/callback?code=valid-code&state=" + url.QueryEscape(loc.Query().Get("state"))
	reqCB := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cbURL, nil)
	reqCB.AddCookie(txCookies[0])
	recCB := httptest.NewRecorder()
	am.HandleOIDCCallback(recCB, reqCB)
	assert.Equal(t, http.StatusServiceUnavailable, recCB.Code)
	for _, c := range recCB.Result().Cookies() {
		assert.NotEqual(t, SessionCookieName, c.Name)
	}
}

func TestRBACEvaluateFeatureAndIsFeatureAllowed(t *testing.T) {
	rbac := NewRBACEvaluator(IAMPolicy{
		DefaultPolicy: "deny",
		AllowedGroups: []string{"OTS-Creators", "Guests"},
		FeaturePolicies: map[string]FeaturePolicy{
			"create": {
				AllowedGroups: []string{"OTS-Creators"},
				MaxSizeBytes:  1024,
			},
			"create_raw": {
				AllowedGroups: []string{"DevOps"},
				MaxSizeBytes:  65536,
			},
			"smtp": {
				AllowedGroups: []string{"OTS-Admins"},
				AllowedUsers:  []string{"eve"},
			},
		},
	}, []string{"/api/create"})

	creator := &UserIdentity{Username: "alice", Groups: []string{"ots-creators"}, Provider: "local"}
	devops := &UserIdentity{Username: "bob", Groups: []string{"OTS-Creators", "DevOps"}, Provider: "oidc"}
	guest := &UserIdentity{Username: "eve", Groups: []string{"Guests"}, Provider: "local"}
	outsider := &UserIdentity{Username: "mallory", Groups: []string{"Blocked"}, Provider: "local"}

	decCreate := rbac.EvaluateFeature(creator, "create")
	assert.True(t, decCreate.Allowed)
	assert.Equal(t, int64(1024), decCreate.MaxSizeBytes)
	assert.True(t, rbac.IsFeatureAllowed(creator, "CREATE"))
	assert.False(t, rbac.IsFeatureAllowed(creator, "create_raw"))
	assert.True(t, rbac.IsFeatureAllowed(creator, "unrestricted_feature"))
	assert.False(t, rbac.IsFeatureAllowed(creator, "smtp"))
	assert.True(t, rbac.IsFeatureAllowed(guest, "smtp"))
	assert.True(t, rbac.IsProtectedEndpoint("/api/notify/email"))
	rbac.SetAllowUnauthenticatedNotify(true)
	assert.False(t, rbac.IsProtectedEndpoint("/api/notify/email"))

	decRaw := rbac.EvaluateFeature(devops, "create_raw")
	assert.True(t, decRaw.Allowed)
	assert.Equal(t, int64(65536), decRaw.MaxSizeBytes)

	assert.False(t, rbac.IsFeatureAllowed(guest, "create"))
	assert.False(t, rbac.IsFeatureAllowed(outsider, "unrestricted_feature"))
	assert.False(t, rbac.IsFeatureAllowed(nil, "create"))

	var nilRBAC *RBACEvaluator
	assert.True(t, nilRBAC.IsFeatureAllowed(nil, "create"))
}

func TestExtractGroupsClaimVariants(t *testing.T) {
	assert.Equal(t, []string{"A", "B"}, extractGroupsClaim([]any{"A", " ", "B"}))
	assert.Equal(t, []string{"A", "B"}, extractGroupsClaim(" A , B "))
	assert.Equal(t, []string{"A", "B"}, extractGroupsClaim("A B"))
	assert.Empty(t, extractGroupsClaim(12345))
}

func startTestOIDCTx(t *testing.T, targetAM *AuthMiddleware, idp *mockOIDCServer) (*http.Cookie, *url.URL) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://ots.local/api/auth/oidc/login", nil)
	req.Host = "ots.local"
	rec := httptest.NewRecorder()
	targetAM.HandleOIDCLogin(rec, req)
	require.Equal(t, http.StatusFound, rec.Code)
	loc, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	idp.setAuthState(loc.Query().Get("code_challenge"), loc.Query().Get("nonce"))
	txCookies := rec.Result().Cookies()
	require.Len(t, txCookies, 1)
	return txCookies[0], loc
}

func TestOIDCNegativeCallbacks(t *testing.T) {
	idp := newMockOIDCServer(t)
	am := setupOIDCTestMiddleware(t, idp)

	txCookieErr, locErr := startTestOIDCTx(t, am, idp)
	reqErr := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/oidc/callback?error=access_denied&state="+url.QueryEscape(locErr.Query().Get("state")), nil)
	reqErr.AddCookie(txCookieErr)
	recErr := httptest.NewRecorder()
	am.HandleOIDCCallback(recErr, reqErr)
	assert.Equal(t, http.StatusUnauthorized, recErr.Code)

	reqAfter := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/oidc/callback?code=valid-code&state="+url.QueryEscape(locErr.Query().Get("state")), nil)
	reqAfter.AddCookie(txCookieErr)
	recAfter := httptest.NewRecorder()
	am.HandleOIDCCallback(recAfter, reqAfter)
	assert.Equal(t, http.StatusUnauthorized, recAfter.Code)

	txCookie, loc := startTestOIDCTx(t, am, idp)
	state := loc.Query().Get("state")

	reqNoCookie := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/oidc/callback?code=valid-code&state="+url.QueryEscape(state), nil)
	recNoCookie := httptest.NewRecorder()
	am.HandleOIDCCallback(recNoCookie, reqNoCookie)
	assert.Equal(t, http.StatusUnauthorized, recNoCookie.Code)

	reqBadState := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/oidc/callback?code=valid-code&state=wrong-state", nil)
	reqBadState.AddCookie(txCookie)
	recBadState := httptest.NewRecorder()
	am.HandleOIDCCallback(recBadState, reqBadState)
	assert.Equal(t, http.StatusUnauthorized, recBadState.Code)

	txCookie2, loc2 := startTestOIDCTx(t, am, idp)
	idp.setAuthState(loc2.Query().Get("code_challenge"), "mismatched-nonce")
	reqBadNonce := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/oidc/callback?code=valid-code&state="+url.QueryEscape(loc2.Query().Get("state")), nil)
	reqBadNonce.AddCookie(txCookie2)
	recBadNonce := httptest.NewRecorder()
	am.HandleOIDCCallback(recBadNonce, reqBadNonce)
	assert.Equal(t, http.StatusUnauthorized, recBadNonce.Code)

	txCookie3, loc3 := startTestOIDCTx(t, am, idp)
	idp.setAuthState("wrong-pkce-challenge", loc3.Query().Get("nonce"))
	reqBadPKCE := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/oidc/callback?code=valid-code&state="+url.QueryEscape(loc3.Query().Get("state")), nil)
	reqBadPKCE.AddCookie(txCookie3)
	recBadPKCE := httptest.NewRecorder()
	am.HandleOIDCCallback(recBadPKCE, reqBadPKCE)
	assert.Equal(t, http.StatusUnauthorized, recBadPKCE.Code)
}

func TestOIDCUnverifiedEmailAndTTLClamping(t *testing.T) {
	idp := newMockOIDCServer(t)
	am := setupOIDCTestMiddleware(t, idp)

	unverified := false
	idp.mu.Lock()
	idp.nextEmailVerified = &unverified
	idp.nextUsername = ""
	idp.nextSubject = "sub-fallback-user"
	idp.nextGroups = []string{"Unrelated-Group"}
	idp.nextExpOffset = 90 * time.Second
	idp.mu.Unlock()

	txCookie, loc := startTestOIDCTx(t, am, idp)
	reqCB := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/oidc/callback?code=valid-code&state="+url.QueryEscape(loc.Query().Get("state")), nil)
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
	assert.LessOrEqual(t, sessCookie.MaxAge, 90)
	assert.Positive(t, sessCookie.MaxAge)

	reqMe := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/me", nil)
	reqMe.AddCookie(sessCookie)
	recMe := httptest.NewRecorder()
	am.HandleMe(recMe, reqMe)
	require.Equal(t, http.StatusOK, recMe.Code)
	body := recMe.Body.String()
	assert.Contains(t, body, `"username":"sub-fallback-user"`)
	assert.NotContains(t, body, `"alice@example.com"`)
	assert.Contains(t, body, `"authorized":false`)
}

func TestOIDCEmptyConnectorAndCustomAudience(t *testing.T) {
	idp := newMockOIDCServer(t)
	cfg := IAMConfig{
		Enabled:            true,
		Connector:          "",
		ProtectedEndpoints: []string{"/api/create"},
		Policy: IAMPolicy{
			DefaultPolicy: "deny",
			AllowedGroups: []string{"OTS-Creators"},
		},
		Connectors: IAMConnectors{
			OIDC: OIDCConfig{
				Enabled:  true,
				Issuer:   idp.server.URL,
				ClientID: "ots-client",
				Audience: "custom-api-aud",
			},
		},
	}
	customAM, err := NewAuthMiddlewareWithLogger(cfg, newTestOIDCDirectory(t, "alice"), nil)
	require.NoError(t, err)
	defer func() { _ = customAM.Close() }()
	assert.Equal(t, "oidc", customAM.ActiveConnector())

	h := customAM.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))

	reqWrongAud := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
	reqWrongAud.Header.Set("Authorization", "Bearer "+idp.signIDToken("", "ots-client", time.Now().Add(time.Hour)))
	recWrongAud := httptest.NewRecorder()
	h.ServeHTTP(recWrongAud, reqWrongAud)
	assert.Equal(t, http.StatusUnauthorized, recWrongAud.Code)

	reqCustomAud := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create", nil)
	reqCustomAud.Header.Set("Authorization", "Bearer "+idp.signIDToken("", "custom-api-aud", time.Now().Add(time.Hour)))
	recCustomAud := httptest.NewRecorder()
	h.ServeHTTP(recCustomAud, reqCustomAud)
	assert.Equal(t, http.StatusCreated, recCustomAud.Code)
}

func setupRedisBackedOIDCMiddleware(t *testing.T, idp *mockOIDCServer, rc *goredis.Client) *AuthMiddleware {
	t.Helper()
	cfg := IAMConfig{
		Enabled:   true,
		Connector: "oidc",
		Policy:    IAMPolicy{DefaultPolicy: "allow"},
		Connectors: IAMConnectors{
			OIDC: OIDCConfig{
				Enabled:  true,
				Issuer:   idp.server.URL,
				ClientID: "ots-client",
			},
		},
	}
	am, err := NewAuthMiddlewareWithLogger(cfg, newTestOIDCDirectory(t, "alice"), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = am.Close() })
	am.WithOIDCTxStore(NewOIDCTxStoreForStorage(rc))
	sess, err := NewRedisSessionStore(rc, DefaultSessionTTL)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sess.Close() })
	am.WithSessionStore(sess)
	return am
}

func TestOIDCRedisTxStoreCrossInstance(t *testing.T) {
	idp := newMockOIDCServer(t)
	mr := miniredis.RunT(t)
	rc := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	defer func() { _ = rc.Close() }()

	am1 := setupRedisBackedOIDCMiddleware(t, idp, rc)
	am2 := setupRedisBackedOIDCMiddleware(t, idp, rc)

	txCookie, loc := startTestOIDCTx(t, am1, idp)
	cbURL := "/api/auth/oidc/callback?code=valid-code&state=" + url.QueryEscape(loc.Query().Get("state"))
	reqCB := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cbURL, nil)
	reqCB.Host = "ots.local"
	reqCB.AddCookie(txCookie)
	recCB := httptest.NewRecorder()
	am2.HandleOIDCCallback(recCB, reqCB)
	require.Equal(t, http.StatusFound, recCB.Code)

	var sessCookie *http.Cookie
	for _, c := range recCB.Result().Cookies() {
		if c.Name == SessionCookieName && c.Value != "" {
			sessCookie = c
		}
	}
	require.NotNil(t, sessCookie)

	reqMe := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/me", nil)
	reqMe.RemoteAddr = "198.51.100.12:1234"
	reqMe.AddCookie(sessCookie)
	recMe := httptest.NewRecorder()
	am1.HandleMe(recMe, reqMe)
	assert.Equal(t, http.StatusOK, recMe.Code)
}

func TestOIDCLoginIPRateLimitAndRedirectHost(t *testing.T) {
	idp := newMockOIDCServer(t)
	am := setupOIDCTestMiddleware(t, idp)

	reqBadHost := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/oidc/login", nil)
	reqBadHost.Host = "evil.com/path?x=1"
	reqBadHost.RemoteAddr = "198.51.100.10:1234"
	assert.Empty(t, am.resolveOIDCRedirectURL(reqBadHost))
	recBadHost := httptest.NewRecorder()
	am.HandleOIDCLogin(recBadHost, reqBadHost)
	assert.Equal(t, http.StatusBadRequest, recBadHost.Code)

	for i := range defaultOIDCStartLimit + 1 {
		reqRL := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://ots.local/api/auth/oidc/login", nil)
		reqRL.Host = "ots.local"
		reqRL.RemoteAddr = "198.51.100.99:4321"
		recRL := httptest.NewRecorder()
		am.HandleOIDCLogin(recRL, reqRL)
		if i < defaultOIDCStartLimit {
			assert.Equal(t, http.StatusFound, recRL.Code)
		} else {
			assert.Equal(t, http.StatusTooManyRequests, recRL.Code)
			assert.NotEmpty(t, recRL.Header().Get("Retry-After"))
		}
	}
}

func TestLoadIAMConfigDisabledPointer(t *testing.T) {
	content := []byte("iam:\n  enabled: false\n  connector: oidc\n")

	cfg, err := LoadIAMConfig(content)
	require.NoError(t, err)
	assert.False(t, cfg.Enabled)
	assert.Equal(t, "oidc", cfg.Connector)
}

func TestAuthUniversalClientSessionAndOIDCTx(t *testing.T) {
	mr := miniredis.RunT(t)
	uClient := goredis.NewUniversalClient(&goredis.UniversalOptions{
		Addrs: []string{mr.Addr()},
	})
	defer func() { _ = uClient.Close() }()

	sessStore := NewSessionStoreForStorage(universalStorageStub{client: uClient}, time.Minute)
	defer func() { _ = sessStore.Close() }()
	_, isRedisSess := sessStore.(*RedisSessionStore)
	assert.True(t, isRedisSess)

	tok, err := sessStore.Create(&UserIdentity{Username: "ha-user", Provider: "oidc", Groups: []string{"OTS-Creators"}})
	require.NoError(t, err)
	ident, err := sessStore.Get(tok)
	require.NoError(t, err)
	assert.Equal(t, "ha-user", ident.Username)

	txStore := NewOIDCTxStoreForStorage(universalStorageStub{client: uClient})
	defer func() { _ = txStore.Close() }()
	_, isRedisTx := txStore.(*redisOIDCTxStore)
	assert.True(t, isRedisTx)

	require.NoError(t, txStore.Save("tx-ha-1", oidcTransaction{
		State:       "st-1",
		Nonce:       "nc-1",
		Verifier:    "vf-1",
		RedirectURL: "https://ots.example.com/api/auth/oidc/callback",
		ExpiresAt:   time.Now().UTC().Add(time.Minute),
	}, time.Minute))
	gotTx, ok, err := txStore.Consume("tx-ha-1")
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, "st-1", gotTx.State)
}

func attachTestClusterSlotsHook(mr1, mr2 *miniredis.Miniredis) {
	p1, _ := strconv.Atoi(mr1.Port())
	p2, _ := strconv.Atoi(mr2.Port())
	slotHook := func(c *redissrv.Peer, cmd string, args ...string) bool {
		switch strings.ToUpper(cmd) {
		case "CLUSTER":
			if len(args) > 0 && strings.EqualFold(args[0], "SLOTS") {
				c.WriteLen(2)
				c.WriteLen(3)
				c.WriteInt(0)
				c.WriteInt(8191)
				c.WriteLen(2)
				c.WriteBulk("127.0.0.1")
				c.WriteInt(p1)
				c.WriteLen(3)
				c.WriteInt(8192)
				c.WriteInt(16383)
				c.WriteLen(2)
				c.WriteBulk("127.0.0.1")
				c.WriteInt(p2)
				return true
			}
			c.WriteOK()
			return true
		case "READONLY":
			c.WriteOK()
			return true
		default:
			return false
		}
	}
	mr1.Server().SetPreHook(slotHook)
	mr2.Server().SetPreHook(slotHook)
}

func TestAuthClusterClientAndPrefixIsolation(t *testing.T) {
	mr1 := miniredis.RunT(t)
	mr2 := miniredis.RunT(t)
	attachTestClusterSlotsHook(mr1, mr2)

	cc := goredis.NewClusterClient(&goredis.ClusterOptions{Addrs: []string{mr1.Addr()}})
	defer func() { _ = cc.Close() }()

	stub := universalStorageStub{client: cc, prefix: "tenant.ots"}
	cs := NewSessionStoreForStorage(stub, time.Minute)
	defer func() { _ = cs.Close() }()
	ct := NewOIDCTxStoreForStorage(stub)
	defer func() { _ = ct.Close() }()

	for i := range 6 {
		tokCluster, createErr := cs.Create(&UserIdentity{Username: "cluster-u", Provider: "oidc"})
		require.NoError(t, createErr)
		gotIdent, getErr := cs.Get(tokCluster)
		require.NoError(t, getErr)
		assert.Equal(t, "cluster-u", gotIdent.Username)
		if i == 0 {
			require.NoError(t, cs.Delete(tokCluster))
			_, delErr := cs.Get(tokCluster)
			require.ErrorIs(t, delErr, ErrSessionNotFound)
		}

		txID := "cluster-tx-" + strconv.Itoa(i)
		require.NoError(t, ct.Save(txID, oidcTransaction{State: "st-" + strconv.Itoa(i), ExpiresAt: time.Now().UTC().Add(time.Minute)}, time.Minute))
	}

	allKeys := append(mr1.Keys(), mr2.Keys()...)
	var hasSessionPrefix, hasTxPrefix bool
	for _, k := range allKeys {
		assert.False(t, strings.HasPrefix(k, "tenant.ots:"), "auth key %q must not match secret Count() prefix tenant.ots:*", k)
		if strings.HasPrefix(k, "tenant.ots.session:") {
			hasSessionPrefix = true
		}
		if strings.HasPrefix(k, "tenant.ots.oidc_tx:") {
			hasTxPrefix = true
		}
	}
	assert.True(t, hasSessionPrefix)
	assert.True(t, hasTxPrefix)

	txGot, okConsume, consumeErr := ct.Consume("cluster-tx-1")
	require.NoError(t, consumeErr)
	require.True(t, okConsume)
	assert.Equal(t, "st-1", txGot.State)
	_, okReplay, replayErr := ct.Consume("cluster-tx-1")
	require.NoError(t, replayErr)
	assert.False(t, okReplay)
}

func TestAuthFailoverClientSessionAndOIDCTx(t *testing.T) {
	mrSent := miniredis.RunT(t)
	mrMaster := miniredis.RunT(t)
	mrMaster.Server().SetPreHook(func(c *redissrv.Peer, cmd string, _ ...string) bool {
		if strings.EqualFold(cmd, "ROLE") {
			c.WriteLen(3)
			c.WriteBulk("master")
			c.WriteInt(0)
			c.WriteLen(0)
			return true
		}
		return false
	})
	mrSent.Server().SetPreHook(func(c *redissrv.Peer, cmd string, args ...string) bool {
		if !strings.EqualFold(cmd, "SENTINEL") || len(args) == 0 {
			return false
		}
		if strings.EqualFold(args[0], "GET-MASTER-ADDR-BY-NAME") {
			c.WriteLen(2)
			c.WriteBulk("127.0.0.1")
			c.WriteBulk(mrMaster.Port())
			return true
		}
		c.WriteLen(0)
		return true
	})

	fc := goredis.NewFailoverClient(&goredis.FailoverOptions{
		MasterName:    "auth-master",
		SentinelAddrs: []string{mrSent.Addr()},
	})
	defer func() { _ = fc.Close() }()

	fs := NewSessionStoreForStorage(universalStorageStub{client: fc}, time.Minute)
	defer func() { _ = fs.Close() }()
	ft := NewOIDCTxStoreForStorage(universalStorageStub{client: fc})
	defer func() { _ = ft.Close() }()

	fTok, err := fs.Create(&UserIdentity{Username: "sent-u", Provider: "oidc"})
	require.NoError(t, err)
	fIdent, err := fs.Get(fTok)
	require.NoError(t, err)
	assert.Equal(t, "sent-u", fIdent.Username)

	require.NoError(t, ft.Save("sent-tx-1", oidcTransaction{State: "sent-st", ExpiresAt: time.Now().UTC().Add(time.Minute)}, time.Minute))
	fTx, ok, err := ft.Consume("sent-tx-1")
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, "sent-st", fTx.State)
}

func TestRBACAdminAllowedUsersFeaturePolicy(t *testing.T) {
	r := NewRBACEvaluator(IAMPolicy{
		DefaultPolicy: "deny",
		AllowedGroups: []string{"OTS-Creators"},
		FeaturePolicies: map[string]FeaturePolicy{
			"admin": {
				AllowedGroups: []string{"OTS-Admins"},
				AllowedUsers:  []string{"solo-admin"},
			},
		},
	}, nil)

	assert.True(t, r.IsAdmin(&UserIdentity{Username: "solo-admin", Groups: []string{"OTS-Creators"}}))
	assert.True(t, r.IsAdmin(&UserIdentity{Username: "ops", Groups: []string{"OTS-Admins"}}))
	assert.False(t, r.IsAdmin(&UserIdentity{Username: "other", Groups: []string{"OTS-Creators"}}))
}
