//go:build e2e

package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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
	"github.com/edsilegxrepo/ots/pkg/storage/memory"
)

type (
	e2eMockOIDC struct {
		mu            sync.Mutex
		server        *httptest.Server
		privKey       *rsa.PrivateKey
		lastChallenge string
		lastNonce     string
		nextGroups    []string
		nextUser      string
	}

	phase9ASyncWriter struct {
		mu sync.Mutex
		sb strings.Builder
	}

	panicOnReadReader struct{}
)

func (panicOnReadReader) Read([]byte) (int, error) {
	return 0, errors.New("unexpected body read before Content-Length check")
}

func (*phase9ASyncWriter) Close() error { return nil }

func (w *phase9ASyncWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.sb.String()
}

func (w *phase9ASyncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.sb.Write(p) //nolint:wrapcheck // Test io.Writer
}

func startE2EMockOIDC(t *testing.T) *e2eMockOIDC {
	t.Helper()
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	m := &e2eMockOIDC{
		privKey:    privKey,
		nextGroups: []string{"OTS-Creators"},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"issuer":"` + m.server.URL + `","authorization_endpoint":"` + m.server.URL + `/authorize","token_endpoint":"` + m.server.URL + `/token","jwks_uri":"` + m.server.URL + `/jwks.json","id_token_signing_alg_values_supported":["RS256"]}`))
	})
	mux.HandleFunc("/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		raw, mErr := json.Marshal(struct {
			Keys []map[string]string `json:"keys"`
		}{
			Keys: []map[string]string{
				{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": "e2e-k1",
					"n":   base64.RawURLEncoding.EncodeToString(privKey.N.Bytes()),
					"e":   "AQAB",
				},
			},
		})
		if mErr != nil {
			http.Error(w, mErr.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if pErr := r.ParseForm(); pErr != nil {
			http.Error(w, pErr.Error(), http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		lastChallenge := m.lastChallenge
		lastNonce := m.lastNonce
		m.mu.Unlock()
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if lastChallenge != base64.RawURLEncoding.EncodeToString(sum[:]) {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}
		raw, mErr := json.Marshal(map[string]string{
			"access_token": "tok",
			"token_type":   "Bearer",
			"id_token":     m.signJWT(lastNonce, "ots-e2e"),
		})
		if mErr != nil {
			http.Error(w, mErr.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func (m *e2eMockOIDC) setAuthState(challenge, nonce string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastChallenge = challenge
	m.lastNonce = nonce
}

func (m *e2eMockOIDC) signJWT(nonce, aud string) string {
	m.mu.Lock()
	groups := append([]string(nil), m.nextGroups...)
	user := m.nextUser
	m.mu.Unlock()
	return m.signJWTWithGroupsAndUser(nonce, aud, groups, user)
}

func (m *e2eMockOIDC) signJWTWithGroups(nonce, aud string, groups []string) string {
	return m.signJWTWithGroupsAndUser(nonce, aud, groups, "")
}

func (m *e2eMockOIDC) signJWTWithGroupsAndUser(nonce, aud string, groups []string, user string) string {
	if user == "" {
		user = "oidc-alice"
	}
	hdr, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "e2e-k1"})
	if err != nil {
		panic(err)
	}
	type e2eClaims struct {
		Iss               string   `json:"iss"`
		Sub               string   `json:"sub"`
		Aud               string   `json:"aud"`
		Exp               int64    `json:"exp"`
		Iat               int64    `json:"iat"`
		PreferredUsername string   `json:"preferred_username"`
		Email             string   `json:"email"`
		Groups            []string `json:"groups"`
		Nonce             string   `json:"nonce,omitempty"`
	}
	payload, err := json.Marshal(e2eClaims{
		Iss:               m.server.URL,
		Sub:               user,
		Aud:               aud,
		Exp:               time.Now().Add(time.Hour).Unix(),
		Iat:               time.Now().Unix(),
		PreferredUsername: user,
		Email:             user + "@example.com",
		Groups:            groups,
		Nonce:             nonce,
	})
	if err != nil {
		panic(err)
	}
	input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, m.privKey, crypto.SHA256, digest[:])
	if err != nil {
		panic(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func setupPhase9AFeatureServer(t *testing.T) (*httptest.Server, *audit.Logger, *phase9ASyncWriter) {
	t.Helper()
	store := memory.New()
	api := NewAPI(store, testCollector)
	t.Cleanup(func() { _ = api.Close() })

	auditBuf := &phase9ASyncWriter{}
	auditLog, err := audit.NewWithWriter(auditBuf, audit.Config{BufferSize: 64})
	require.NoError(t, err)
	api.SetAuditLogger(auditLog)

	localAuth, err := auth.NewLocalAuthenticator("")
	require.NoError(t, err)
	hash, err := auth.HashPassword("Pass123!")
	require.NoError(t, err)
	require.NoError(t, localAuth.AddUser(auth.UserRecord{Username: "alice", Provider: "local", Hash: hash, Groups: []string{"OTS-Creators"}}))
	require.NoError(t, localAuth.AddUser(auth.UserRecord{Username: "bob", Provider: "local", Hash: hash, Groups: []string{"OTS-Creators"}}))
	require.NoError(t, localAuth.AddUser(auth.UserRecord{Username: "carol", Provider: "local", Hash: hash, Groups: []string{"OTS-Creators", "DevOps"}}))

	cfg := auth.IAMConfig{
		Enabled:            true,
		Connector:          "local",
		ProtectedEndpoints: []string{"/api/create", "/api/create/raw"},
		Policy: auth.IAMPolicy{
			DefaultPolicy: "deny",
			AllowedGroups: []string{"OTS-Creators"},
			FeaturePolicies: map[string]auth.FeaturePolicy{
				"create":     {AllowedGroups: []string{"OTS-Creators"}, MaxSizeBytes: 32},
				"create_raw": {AllowedGroups: []string{"DevOps"}, MaxSizeBytes: 256},
			},
		},
	}
	authMW, err := auth.NewAuthMiddleware(cfg, localAuth)
	require.NoError(t, err)
	authMW.WithAuditLogger(auditLog, getClientIP)
	api.ConfigureUserRateLimiter(2, time.Minute)
	api.SetAuthMiddleware(authMW)

	mux := http.NewServeMux()
	api.MountAPI(mux)
	srv := httptest.NewServer(http.NewCrossOriginProtection().Handler(authMW.Handler(mux)))
	t.Cleanup(srv.Close)
	return srv, auditLog, auditBuf
}

func TestPhase9AFeaturePoliciesAndDualTierUserRateLimitE2E(t *testing.T) {
	srv, auditLog, auditBuf := setupPhase9AFeatureServer(t)

	// 1. FeaturePolicy denies create_raw for alice (missing DevOps), grants for carol (has DevOps).
	reqRawAlice, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/create/raw", strings.NewReader("raw-bytes"))
	reqRawAlice.SetBasicAuth("alice", "Pass123!")
	respRawAlice, err := http.DefaultClient.Do(reqRawAlice)
	require.NoError(t, err)
	_ = respRawAlice.Body.Close()
	assert.Equal(t, http.StatusForbidden, respRawAlice.StatusCode)

	reqRawCarol, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/create/raw", strings.NewReader("raw-bytes-carol"))
	reqRawCarol.SetBasicAuth("carol", "Pass123!")
	respRawCarol, err := http.DefaultClient.Do(reqRawCarol)
	require.NoError(t, err)
	_ = respRawCarol.Body.Close()
	assert.Equal(t, http.StatusCreated, respRawCarol.StatusCode)

	// 2. FeaturePolicy MaxSizeBytes caps JSON secret payload at 32 bytes.
	bigBody := `{"secret":"` + strings.Repeat("x", 40) + `"}`
	reqBig, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/create", strings.NewReader(bigBody))
	reqBig.Header.Set("Content-Type", "application/json")
	reqBig.SetBasicAuth("alice", "Pass123!")
	respBig, err := http.DefaultClient.Do(reqBig)
	require.NoError(t, err)
	_ = respBig.Body.Close()
	assert.Equal(t, http.StatusForbidden, respBig.StatusCode)

	// 3. Per-user rate limit: bob gets 2 creates, 3rd returns 429; carol from same IP still gets 201.
	for range 2 {
		reqOK, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/create", strings.NewReader(`{"secret":"ok"}`))
		reqOK.Header.Set("Content-Type", "application/json")
		reqOK.SetBasicAuth("bob", "Pass123!")
		respOK, doErr := http.DefaultClient.Do(reqOK)
		require.NoError(t, doErr)
		_ = respOK.Body.Close()
		assert.Equal(t, http.StatusCreated, respOK.StatusCode)
	}
	req429, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/create", strings.NewReader(`{"secret":"ok"}`))
	req429.Header.Set("Content-Type", "application/json")
	req429.SetBasicAuth("bob", "Pass123!")
	resp429, err := http.DefaultClient.Do(req429)
	require.NoError(t, err)
	_ = resp429.Body.Close()
	assert.Equal(t, http.StatusTooManyRequests, resp429.StatusCode)
	assert.NotEmpty(t, resp429.Header.Get("Retry-After"))

	reqCarol, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/create", strings.NewReader(`{"secret":"carol-ok"}`))
	reqCarol.Header.Set("Content-Type", "application/json")
	reqCarol.SetBasicAuth("carol", "Pass123!")
	respCarol, err := http.DefaultClient.Do(reqCarol)
	require.NoError(t, err)
	_ = respCarol.Body.Close()
	assert.Equal(t, http.StatusCreated, respCarol.StatusCode)

	require.NoError(t, auditLog.Close())
	assert.Contains(t, auditBuf.String(), audit.EventAuthzDenied)
}

func setupPhase9AOIDCServer(t *testing.T, idp *e2eMockOIDC) *httptest.Server {
	t.Helper()
	store := memory.New()
	api := NewAPI(store, testCollector)
	t.Cleanup(func() { _ = api.Close() })

	cfg := auth.IAMConfig{
		Enabled:            true,
		Connector:          "oidc",
		ProtectedEndpoints: []string{"/api/create", "/api/create/raw"},
		Policy: auth.IAMPolicy{
			DefaultPolicy: "deny",
			AllowedGroups: []string{"OTS-Creators"},
		},
		Connectors: auth.IAMConnectors{
			OIDC: auth.OIDCConfig{
				Enabled:  true,
				Issuer:   idp.server.URL,
				ClientID: "ots-e2e",
			},
		},
	}
	localAuth, err := auth.NewLocalAuthenticator("")
	require.NoError(t, err)
	require.NoError(t, localAuth.AddUser(auth.UserRecord{Username: "oidc-alice", Provider: "oidc"}))

	authMW, err := auth.NewAuthMiddlewareWithLogger(cfg, localAuth, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = authMW.Close() })
	api.SetAuthMiddleware(authMW)

	mux := http.NewServeMux()
	api.MountAPI(mux)
	srv := httptest.NewServer(http.NewCrossOriginProtection().Handler(authMW.Handler(mux)))
	t.Cleanup(srv.Close)
	return srv
}

func TestPhase9AOIDCFlowAndBearerE2E(t *testing.T) {
	idp := startE2EMockOIDC(t)
	srv := setupPhase9AOIDCServer(t, idp)

	// 1. /api/settings exposes authProvider=oidc
	respSet := mustDoRequest(t, http.MethodGet, srv.URL+"/api/settings", nil, nil)
	var settingsMap map[string]any
	require.NoError(t, json.NewDecoder(respSet.Body).Decode(&settingsMap))
	_ = respSet.Body.Close()
	assert.Equal(t, true, settingsMap["authRequired"])
	assert.Equal(t, "oidc", settingsMap["authProvider"])

	// 2. PKCE login redirect + callback + session cookie secret create/read/logout
	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	reqStart, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/api/auth/oidc/login", nil)
	respStart, err := noRedirectClient.Do(reqStart)
	require.NoError(t, err)
	_ = respStart.Body.Close()
	require.Equal(t, http.StatusFound, respStart.StatusCode)
	loc, err := url.Parse(respStart.Header.Get("Location"))
	require.NoError(t, err)
	idp.setAuthState(loc.Query().Get("code_challenge"), loc.Query().Get("nonce"))

	cbURL := srv.URL + "/api/auth/oidc/callback?code=ok&state=" + url.QueryEscape(loc.Query().Get("state"))
	reqCB, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, cbURL, nil)
	for _, c := range respStart.Cookies() {
		reqCB.AddCookie(c)
	}
	respCB, err := noRedirectClient.Do(reqCB)
	require.NoError(t, err)
	_ = respCB.Body.Close()
	require.Equal(t, http.StatusFound, respCB.StatusCode)

	var sessCookie *http.Cookie
	for _, c := range respCB.Cookies() {
		if c.Name == auth.SessionCookieName && c.Value != "" {
			sessCookie = c
		}
	}
	require.NotNil(t, sessCookie)

	reqCreate, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/create/raw", strings.NewReader("oidc-cookie-secret"))
	reqCreate.Header.Set("Content-Type", "application/octet-stream")
	reqCreate.AddCookie(sessCookie)
	respCreate, err := http.DefaultClient.Do(reqCreate)
	require.NoError(t, err)
	var created apiResponse
	require.NoError(t, json.NewDecoder(respCreate.Body).Decode(&created))
	_ = respCreate.Body.Close()
	require.Equal(t, http.StatusCreated, respCreate.StatusCode)

	respGet := mustDoRequest(t, http.MethodGet, srv.URL+"/api/get/"+created.SecretID, map[string]string{"Accept": "application/octet-stream"}, nil)
	got, err := io.ReadAll(respGet.Body)
	require.NoError(t, err)
	_ = respGet.Body.Close()
	assert.Equal(t, "oidc-cookie-secret", string(got))

	// 3. Headless Bearer JWT succeeds directly on /api/create/raw
	reqBearer, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/create/raw", strings.NewReader("oidc-bearer-secret"))
	reqBearer.Header.Set("Content-Type", "application/octet-stream")
	reqBearer.Header.Set("Authorization", "Bearer "+idp.signJWT("", "ots-e2e"))
	respBearer, err := http.DefaultClient.Do(reqBearer)
	require.NoError(t, err)
	_ = respBearer.Body.Close()
	assert.Equal(t, http.StatusCreated, respBearer.StatusCode)
}

func TestPhase9AAuditPathAndPreReadAttachments(t *testing.T) {
	assert.Equal(t, "/api/burn/{id}", audit.SanitizeAuditPath("/api//burn/5e0065ee-5734-4548-9fd3-bb0bcd4c899d"))
	assert.Equal(t, "/api/get/{id}", audit.SanitizeAuditPath(" /api//get/5e0065ee-5734-4548-9fd3-bb0bcd4c899d "))

	store := memory.New()
	api := NewAPI(store, testCollector)
	t.Cleanup(func() { _ = api.Close() })

	localAuth, err := auth.NewLocalAuthenticator("")
	require.NoError(t, err)
	hash, err := auth.HashPassword("Pass123!")
	require.NoError(t, err)
	require.NoError(t, localAuth.AddUser(auth.UserRecord{Username: "creator", Provider: "local", Hash: hash, Groups: []string{"OTS-Creators", "DevOps"}}))
	require.NoError(t, localAuth.AddUser(auth.UserRecord{Username: "uploader", Provider: "local", Hash: hash, Groups: []string{"OTS-Creators", "DevOps", "Attachments"}}))

	cfg := auth.IAMConfig{
		Enabled:            true,
		Connector:          "local",
		ProtectedEndpoints: []string{"/api/create", "/api/create/raw"},
		Policy: auth.IAMPolicy{
			DefaultPolicy: "deny",
			AllowedGroups: []string{"OTS-Creators"},
			FeaturePolicies: map[string]auth.FeaturePolicy{
				"create":      {AllowedGroups: []string{"DevOps"}, MaxSizeBytes: 256},
				"attachments": {AllowedGroups: []string{"Attachments"}, MaxSizeBytes: 24},
			},
		},
	}
	authMW, err := auth.NewAuthMiddleware(cfg, localAuth)
	require.NoError(t, err)
	t.Cleanup(func() { _ = authMW.Close() })
	api.SetAuthMiddleware(authMW)

	mux := http.NewServeMux()
	api.MountAPI(mux)
	handler := authMW.Handler(mux)

	reqPreRead := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", panicOnReadReader{})
	reqPreRead.ContentLength = 4096
	reqPreRead.SetBasicAuth("uploader", "Pass123!")
	reqPreRead.RemoteAddr = "203.0.113.10:1234"
	recPreRead := httptest.NewRecorder()
	handler.ServeHTTP(recPreRead, reqPreRead)
	assert.Equal(t, http.StatusForbidden, recPreRead.Code)

	reqNoAttach := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", strings.NewReader("tiny"))
	reqNoAttach.SetBasicAuth("creator", "Pass123!")
	reqNoAttach.RemoteAddr = "203.0.113.11:1234"
	recNoAttach := httptest.NewRecorder()
	handler.ServeHTTP(recNoAttach, reqNoAttach)
	assert.Equal(t, http.StatusForbidden, recNoAttach.Code)
}

func TestPhase9ACreateRawPolicyInherit(t *testing.T) {
	store := memory.New()
	api := NewAPI(store, testCollector)
	t.Cleanup(func() { _ = api.Close() })

	localAuth, err := auth.NewLocalAuthenticator("")
	require.NoError(t, err)
	hash, err := auth.HashPassword("Pass123!")
	require.NoError(t, err)
	require.NoError(t, localAuth.AddUser(auth.UserRecord{Username: "creator", Provider: "local", Hash: hash, Groups: []string{"OTS-Creators", "DevOps"}}))

	cfgInherit := auth.IAMConfig{
		Enabled:            true,
		Connector:          "local",
		ProtectedEndpoints: []string{"/api/create", "/api/create/raw"},
		Policy: auth.IAMPolicy{
			DefaultPolicy: "deny",
			AllowedGroups: []string{"OTS-Creators"},
			FeaturePolicies: map[string]auth.FeaturePolicy{
				"create": {AllowedGroups: []string{"DevOps"}, MaxSizeBytes: 16},
			},
		},
	}
	authInherit, err := auth.NewAuthMiddleware(cfgInherit, localAuth)
	require.NoError(t, err)
	t.Cleanup(func() { _ = authInherit.Close() })
	api.SetAuthMiddleware(authInherit)

	mux := http.NewServeMux()
	api.MountAPI(mux)
	hInherit := authInherit.Handler(mux)

	reqTooBig := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", strings.NewReader(strings.Repeat("a", 20)))
	reqTooBig.SetBasicAuth("creator", "Pass123!")
	reqTooBig.RemoteAddr = "203.0.113.20:1111"
	recTooBig := httptest.NewRecorder()
	hInherit.ServeHTTP(recTooBig, reqTooBig)
	assert.Equal(t, http.StatusForbidden, recTooBig.Code)

	reqSmall := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", strings.NewReader("ok-small"))
	reqSmall.SetBasicAuth("creator", "Pass123!")
	reqSmall.RemoteAddr = "203.0.113.21:1111"
	recSmall := httptest.NewRecorder()
	hInherit.ServeHTTP(recSmall, reqSmall)
	assert.Equal(t, http.StatusCreated, recSmall.Code)
}

func TestPhase9AUserRatePreservesSharedIP(t *testing.T) {
	store := memory.New()
	api := NewAPI(store, testCollector)
	t.Cleanup(func() { _ = api.Close() })

	api.rateLimiter.Close()
	api.rateLimiter = newIPRateLimiter(2, time.Minute)
	api.ConfigureUserRateLimiter(1, time.Minute)

	localAuth, err := auth.NewLocalAuthenticator("")
	require.NoError(t, err)
	hash, err := auth.HashPassword("Pass123!")
	require.NoError(t, err)
	require.NoError(t, localAuth.AddUser(auth.UserRecord{Username: "creator", Provider: "local", Hash: hash, Groups: []string{"OTS-Creators", "DevOps"}}))
	require.NoError(t, localAuth.AddUser(auth.UserRecord{Username: "uploader", Provider: "local", Hash: hash, Groups: []string{"OTS-Creators", "DevOps"}}))

	cfg := auth.IAMConfig{
		Enabled:            true,
		Connector:          "local",
		ProtectedEndpoints: []string{"/api/create", "/api/create/raw"},
		Policy: auth.IAMPolicy{
			DefaultPolicy: "deny",
			AllowedGroups: []string{"OTS-Creators"},
		},
	}
	authMW, err := auth.NewAuthMiddleware(cfg, localAuth)
	require.NoError(t, err)
	t.Cleanup(func() { _ = authMW.Close() })
	api.SetAuthMiddleware(authMW)

	mux := http.NewServeMux()
	api.MountAPI(mux)
	handler := authMW.Handler(mux)

	for i := range 3 {
		reqU := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", strings.NewReader("ok-u"))
		reqU.SetBasicAuth("uploader", "Pass123!")
		reqU.RemoteAddr = "198.51.100.77:5000"
		recU := httptest.NewRecorder()
		handler.ServeHTTP(recU, reqU)
		if i == 0 {
			assert.Equal(t, http.StatusCreated, recU.Code)
		} else {
			assert.Equal(t, http.StatusTooManyRequests, recU.Code)
		}
	}
	reqPeer := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", strings.NewReader("ok-c"))
	reqPeer.SetBasicAuth("creator", "Pass123!")
	reqPeer.RemoteAddr = "198.51.100.77:5000"
	recPeer := httptest.NewRecorder()
	handler.ServeHTTP(recPeer, reqPeer)
	assert.Equal(t, http.StatusCreated, recPeer.Code)
}

func completeE2EOIDCPKCE(t *testing.T, idp *e2eMockOIDC, srvURL string) *http.Cookie {
	t.Helper()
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
		assert.True(t, c.Secure)
		reqCB.AddCookie(c)
	}
	respCB, err := noRedirect.Do(reqCB)
	require.NoError(t, err)
	_ = respCB.Body.Close()
	require.Equal(t, http.StatusFound, respCB.StatusCode)

	for _, c := range respCB.Cookies() {
		if c.Name == auth.SessionCookieName && c.Value != "" {
			assert.True(t, c.Secure)
			return c
		}
	}
	t.Fatal("missing ots_session cookie after OIDC callback")
	return nil
}

func TestPhase9AOIDCSetupHTTPHandlerFullIntegration(t *testing.T) {
	idp := startE2EMockOIDC(t)
	iamPath := filepath.Join(t.TempDir(), "iam.yaml")
	usersPath := filepath.Join(t.TempDir(), "users.yaml")
	require.NoError(t, os.WriteFile(usersPath, []byte("users:\n  - username: oidc-alice\n    provider: oidc\n"), 0o600))
	yamlContent := fmt.Sprintf("iam:\n  enabled: true\n  connector: \"\"\n  usersFilePath: %q\n  protectedEndpoints:\n    - \"/api/create\"\n    - \"/api/create/raw\"\n  policy:\n    defaultPolicy: \"deny\"\n    allowedGroups:\n      - \"OTS-Creators\"\n  connectors:\n    oidc:\n      enabled: true\n      issuer: %q\n      clientId: \"ots-e2e\"\n", usersPath, idp.server.URL)
	require.NoError(t, os.WriteFile(iamPath, []byte(yamlContent), 0o600))

	prevCfg, prevCust := cfg, cust
	t.Cleanup(func() {
		cfg = prevCfg
		cust = prevCust
	})
	cfg.IAMConfigFile, cfg.EnableTLS, cfg.LogRequests = iamPath, false, false
	cust.TrustedProxies = []string{"127.0.0.1/32"}
	cust.ApplyFixes()

	store := memory.New()
	api := NewAPI(store, testCollector)
	t.Cleanup(func() { _ = api.Close() })

	hdl, exitCode, err := setupHTTPHandler(api)
	require.NoError(t, err)
	require.Equal(t, ExitSuccess, exitCode)
	srv := httptest.NewServer(hdl)
	t.Cleanup(srv.Close)

	respUnauth := mustDoRequest(t, http.MethodPost, srv.URL+"/api/create/raw", nil, strings.NewReader("no-auth"))
	_ = respUnauth.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respUnauth.StatusCode)
	assert.Contains(t, respUnauth.Header.Get("WWW-Authenticate"), "Bearer")

	reqForbidden, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/create/raw", strings.NewReader("denied"))
	reqForbidden.Header.Set("Authorization", "Bearer "+idp.signJWTWithGroups("", "ots-e2e", []string{"Viewer"}))
	respForbidden, err := http.DefaultClient.Do(reqForbidden)
	require.NoError(t, err)
	_ = respForbidden.Body.Close()
	assert.Equal(t, http.StatusForbidden, respForbidden.StatusCode)

	sessCookie := completeE2EOIDCPKCE(t, idp, srv.URL)

	reqCSRF, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/create/raw", strings.NewReader("csrf-blocked"))
	reqCSRF.Header.Set("Origin", "https://evil.example")
	reqCSRF.AddCookie(sessCookie)
	respCSRF, err := http.DefaultClient.Do(reqCSRF)
	require.NoError(t, err)
	_ = respCSRF.Body.Close()
	assert.Equal(t, http.StatusForbidden, respCSRF.StatusCode)

	reqLogout, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/auth/logout", nil)
	reqLogout.Header.Set("Origin", srv.URL)
	reqLogout.AddCookie(sessCookie)
	respLogout, err := http.DefaultClient.Do(reqLogout)
	require.NoError(t, err)
	_ = respLogout.Body.Close()
	assert.Equal(t, http.StatusOK, respLogout.StatusCode)

	reqAfterLogout, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/api/create/raw", strings.NewReader("after-logout"))
	reqAfterLogout.Header.Set("Origin", srv.URL)
	reqAfterLogout.AddCookie(sessCookie)
	respAfterLogout, err := http.DefaultClient.Do(reqAfterLogout)
	require.NoError(t, err)
	_ = respAfterLogout.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respAfterLogout.StatusCode)
}
