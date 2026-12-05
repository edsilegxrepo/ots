package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/audit"
)

type failingAuditWriter struct{}

func (failingAuditWriter) Close() error { return nil }
func (failingAuditWriter) Write([]byte) (int, error) {
	return 0, errors.New("audit disk full")
}

func TestOIDCUsernameEmailVerifiedGuardAndEdgeCases(t *testing.T) {
	idp := newMockOIDCServer(t)
	cfg := IAMConfig{
		Enabled:   true,
		Connector: "oidc",
		Policy: IAMPolicy{
			DefaultPolicy: "deny",
			AllowedGroups: []string{"OTS-Creators"},
		},
		Connectors: IAMConnectors{
			OIDC: OIDCConfig{
				Enabled:       true,
				Issuer:        idp.server.URL,
				ClientID:      "ots-client",
				RedirectURL:   "http://ots.local/api/auth/oidc/callback",
				UsernameClaim: "email",
				EmailClaim:    "email",
				GroupsClaim:   "groups",
			},
		},
	}
	la, err := NewLocalAuthenticator("")
	require.NoError(t, err)
	require.NoError(t, la.AddUser(UserRecord{Username: "sub-verified-fallback", Provider: "oidc"}))
	am, err := NewAuthMiddleware(cfg, la)
	require.NoError(t, err)
	t.Cleanup(func() { _ = am.Close() })

	unverified := false
	idp.mu.Lock()
	idp.nextEmailVerified = &unverified
	idp.nextUsername = "spoofed@example.com"
	idp.nextEmail = "spoofed@example.com"
	idp.nextSubject = "sub-verified-fallback"
	idp.nextGroups = []string{"OTS-Creators"}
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
	reqMe := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/me", nil)
	reqMe.AddCookie(sessCookie)
	recMe := httptest.NewRecorder()
	am.HandleMe(recMe, reqMe)
	require.Equal(t, http.StatusOK, recMe.Code)
	assert.Contains(t, recMe.Body.String(), `"username":"sub-verified-fallback"`)
	assert.NotContains(t, recMe.Body.String(), `"spoofed@example.com"`)
}

func TestOIDCDisabledAndForwardedHostRedirectURL(t *testing.T) {
	idp := newMockOIDCServer(t)

	// Unconfigured OIDC endpoints reject cleanly with 400.
	laTmp, err := NewLocalAuthenticator("")
	require.NoError(t, err)
	noOIDC, err := NewAuthMiddleware(IAMConfig{Enabled: true, Connector: "local"}, laTmp)
	require.NoError(t, err)
	defer func() { _ = noOIDC.Close() }()
	rDis := httptest.NewRecorder()
	noOIDC.HandleOIDCLogin(rDis, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/oidc/login", nil))
	assert.Equal(t, http.StatusBadRequest, rDis.Code)
	rCBDis := httptest.NewRecorder()
	noOIDC.HandleOIDCCallback(rCBDis, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/oidc/callback", nil))
	assert.Equal(t, http.StatusBadRequest, rCBDis.Code)

	// resolveOIDCRedirectURL respects X-Forwarded-Host only on trusted proxies.
	amTrusted, err := NewAuthMiddleware(IAMConfig{
		Enabled:   true,
		Connector: "oidc",
		Connectors: IAMConnectors{
			ForwardAuth: ForwardAuthConfig{TrustedProxies: []string{"10.0.0.0/8"}},
			OIDC:        OIDCConfig{Enabled: true, Issuer: idp.server.URL, ClientID: "ots-web"},
		},
	}, laTmp)
	require.NoError(t, err)
	defer func() { _ = amTrusted.Close() }()
	amTrusted.WithCookieSecurity(false, func(req *http.Request) bool {
		return strings.HasPrefix(req.RemoteAddr, "10.")
	})

	reqTrusted := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/oidc/login", nil)
	reqTrusted.RemoteAddr = "10.1.2.3:1234"
	reqTrusted.Host = "internal.svc"
	reqTrusted.Header.Set("X-Forwarded-Proto", "https")
	reqTrusted.Header.Set("X-Forwarded-Host", "vault.corp.example")
	assert.Equal(t, "https://vault.corp.example/api/auth/oidc/callback", amTrusted.resolveOIDCRedirectURL(reqTrusted))

	reqUntrusted := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/oidc/login", nil)
	reqUntrusted.RemoteAddr = "203.0.113.5:1234"
	reqUntrusted.Host = "ots.local"
	reqUntrusted.Header.Set("X-Forwarded-Proto", "https")
	reqUntrusted.Header.Set("X-Forwarded-Host", "evil.example")
	assert.Equal(t, "http://ots.local/api/auth/oidc/callback", amTrusted.resolveOIDCRedirectURL(reqUntrusted))
}

func TestSessionTTLClampingAndForwardAuth(t *testing.T) {
	// Memory & Redis SessionStore CreateWithTTL clamp bounds
	ms := NewMemorySessionStore(2 * time.Minute)
	defer func() { _ = ms.Close() }()
	_, err := ms.CreateWithTTL(nil, time.Minute)
	require.Error(t, err)
	tShort, err := ms.CreateWithTTL(&UserIdentity{Username: "u1", Provider: "local"}, 50*time.Millisecond)
	require.NoError(t, err)
	_, err = ms.CreateWithTTL(&UserIdentity{Username: "u2", Provider: "local"}, 10*time.Minute)
	require.NoError(t, err)
	time.Sleep(80 * time.Millisecond)
	_, err = ms.Get(tShort)
	require.ErrorIs(t, err, ErrSessionNotFound)

	mr := miniredis.RunT(t)
	rc := goredis.NewClient(&goredis.Options{Addr: mr.Addr()})
	defer func() { _ = rc.Close() }()
	rs := NewSessionStoreForStorage(universalStorageStub{client: rc, prefix: "ttl.test"}, time.Minute)
	defer func() { _ = rs.Close() }()
	rsTTL, hasTTL := rs.(ttlSessionStore)
	require.True(t, hasTTL)
	rTok, err := rsTTL.CreateWithTTL(&UserIdentity{Username: "u3", Provider: "oidc"}, 30*time.Second)
	require.NoError(t, err)
	ttl := mr.TTL("ttl.test.session:" + hashSessionToken(rTok))
	assert.Greater(t, ttl, 10*time.Second)
	assert.LessOrEqual(t, ttl, time.Minute)

	// Invalid TrustedProxies fails ForwardAuth init; custom delimiter parses cleanly
	_, badFA := NewForwardAuthAuthenticator(ForwardAuthConfig{Enabled: true, TrustedProxies: []string{"not-a-cidr"}})
	require.Error(t, badFA)
	_, emptyFA := NewForwardAuthAuthenticator(ForwardAuthConfig{Enabled: true})
	require.Error(t, emptyFA)
	fa, err := NewForwardAuthAuthenticator(ForwardAuthConfig{
		Enabled:         true,
		TrustedProxies:  []string{"127.0.0.1/32"},
		HeaderDelimiter: ";",
	})
	require.NoError(t, err)
	reqFA := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/create", nil)
	reqFA.RemoteAddr = "127.0.0.1:4444"
	reqFA.Header.Set("Remote-User", "carol")
	reqFA.Header.Set("Remote-Groups", "DevOps;Admins")
	identFA, err := fa.Authenticate(reqFA)
	require.NoError(t, err)
	assert.Equal(t, []string{"DevOps", "Admins"}, identFA.Groups)
}

func TestRBACFeatureLimitsAndLoginAuditEdges(t *testing.T) {
	// RBACEvaluator: AdminGroups grants IsAuthorized without AllowedGroups; empty feature groups/users still applies MaxSizeBytes
	r := NewRBACEvaluator(IAMPolicy{
		DefaultPolicy: "deny",
		AdminGroups:   []string{"RootAdmins"},
		FeaturePolicies: map[string]FeaturePolicy{
			"create_raw": {MaxSizeBytes: 512},
		},
	}, nil)
	adminIdent := &UserIdentity{Username: "root", Groups: []string{"RootAdmins"}}
	assert.True(t, r.IsAuthorized(adminIdent))
	dec := r.EvaluateFeature(adminIdent, "create_raw")
	assert.True(t, dec.Allowed)
	assert.Equal(t, int64(512), dec.MaxSizeBytes)

	// Login failure ClearAccount on success + HandleLogout fail-closed 503
	la, err := NewLocalAuthenticator(filepath.Join(t.TempDir(), "users.yaml"))
	require.NoError(t, err)
	h, err := HashPassword("Pass123!")
	require.NoError(t, err)
	require.NoError(t, la.AddUser(UserRecord{Username: "alice", Provider: "local", Hash: h, Groups: []string{"OTS-Creators"}}))
	require.NoError(t, la.SaveUsers())

	am, err := NewAuthMiddleware(IAMConfig{
		Enabled:   true,
		Connector: "local",
		Policy:    IAMPolicy{DefaultPolicy: "deny", AllowedGroups: []string{"OTS-Creators"}},
	}, la)
	require.NoError(t, err)
	defer func() { _ = am.Close() }()

	badLogin := httptest.NewRecorder()
	am.HandleLogin(badLogin, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login", strings.NewReader("{bad")))
	assert.Equal(t, http.StatusUnauthorized, badLogin.Code)

	wrongPass := httptest.NewRecorder()
	am.HandleLogin(wrongPass, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"alice","password":"wrong"}`)))
	assert.Equal(t, http.StatusUnauthorized, wrongPass.Code)

	okLogin := httptest.NewRecorder()
	am.HandleLogin(okLogin, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"alice","password":"Pass123!"}`)))
	require.Equal(t, http.StatusOK, okLogin.Code)
	var sessCookie *http.Cookie
	for _, c := range okLogin.Result().Cookies() {
		if c.Name == SessionCookieName && c.Value != "" {
			sessCookie = c
		}
	}
	require.NotNil(t, sessCookie)

	// Fail-closed audit failure returns 503 on HandleLogout
	auditFail, err := audit.NewWithWriter(failingAuditWriter{}, audit.Config{BufferSize: 1, FailClosed: true})
	require.NoError(t, err)
	defer func() { _ = auditFail.Close() }()
	am.WithAuditLogger(auditFail, func(*http.Request) string { return "127.0.0.1" })
	require.NoError(t, auditFail.Emit(audit.Event{EventType: audit.EventAuthSuccess}))
	require.Eventually(t, func() bool {
		return errors.Is(auditFail.EnsureAvailable(), audit.ErrAuditWriteFailed)
	}, 2*time.Second, 10*time.Millisecond)

	reqLogout := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/logout", nil)
	reqLogout.AddCookie(sessCookie)
	recLogout := httptest.NewRecorder()
	am.HandleLogout(recLogout, reqLogout)
	assert.Equal(t, http.StatusServiceUnavailable, recLogout.Code)
}
