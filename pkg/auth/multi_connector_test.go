package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/audit"
)

func setupFourConnectorAuthMiddleware(t *testing.T) (am *AuthMiddleware, auditLog *audit.Logger, usersFile, auditPath, issuerURL string, privKey *rsa.PrivateKey) {
	t.Helper()
	caFile, tlsCfg := generateTestLDAPCerts(t)
	ldapSrv := startMockLDAPServer(t, tlsCfg, mockTransportLDAPS)
	ldapSrv.mu.Lock()
	for _, uname := range []string{"user1", "user2", "user3", "user4", "unknown"} {
		ldapSrv.users[uname] = mockLDAPUser{
			dn:       "uid=" + uname + ",ou=Users," + testLDAPBaseDN,
			uid:      uname,
			email:    uname + "@corp.example",
			password: testLDAPUserPass,
			memberOf: []string{"CN=OTS-Creators,OU=Groups,DC=corp,DC=example"},
		}
	}
	ldapSrv.mu.Unlock()

	var err error
	privKey, err = rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			type oidcDiscovery struct {
				Issuer        string `json:"issuer"`
				AuthEndpoint  string `json:"authorization_endpoint"`
				TokenEndpoint string `json:"token_endpoint"`
				JWKSURI       string `json:"jwks_uri"`
			}
			if encErr := json.NewEncoder(w).Encode(oidcDiscovery{
				Issuer:        "http://" + r.Host,
				AuthEndpoint:  "http://" + r.Host + "/auth",
				TokenEndpoint: "http://" + r.Host + "/token",
				JWKSURI:       "http://" + r.Host + "/jwks",
			}); encErr != nil {
				http.Error(w, encErr.Error(), http.StatusInternalServerError)
			}
			return
		}
		jwk := jose.JSONWebKey{Key: &privKey.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}
		type jwksResp struct {
			Keys []jose.JSONWebKey `json:"keys"`
		}
		if encErr := json.NewEncoder(w).Encode(jwksResp{Keys: []jose.JSONWebKey{jwk}}); encErr != nil {
			http.Error(w, encErr.Error(), http.StatusInternalServerError)
		}
	}))
	t.Cleanup(jwksSrv.Close)
	issuerURL = jwksSrv.URL

	usersFile = filepath.Join(t.TempDir(), "users.yaml")
	localHash, err := HashPassword("LocalPass!1")
	require.NoError(t, err)
	la, err := NewLocalAuthenticator(usersFile)
	require.NoError(t, err)
	for _, rec := range []UserRecord{
		{Username: "user1", Provider: "local", Hash: localHash, Groups: []string{"OTS-Creators"}},
		{Username: "user2", Provider: "ldap", Groups: []string{"OTS-Creators"}},
		{Username: "user3", Provider: "oidc", Groups: []string{"OTS-Creators"}},
		{Username: "user4", Provider: "forwardauth", Groups: []string{"OTS-Creators"}},
	} {
		require.NoError(t, la.AddUser(rec))
	}
	require.NoError(t, la.SaveUsers())

	auditPath = filepath.Join(t.TempDir(), "audit.ndjson")
	auditLog, err = audit.New(audit.Config{LogPath: auditPath, BufferSize: 64})
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditLog.Close() })

	am, err = NewAuthMiddleware(IAMConfig{
		Enabled:       true,
		Connector:     "multi",
		UsersFilePath: usersFile,
		Policy:        IAMPolicy{DefaultPolicy: "deny", AllowedGroups: []string{"OTS-Creators"}},
		Connectors: IAMConnectors{
			Local: LocalAuthConfig{Enabled: true},
			LDAP: LDAPConfig{
				Enabled:      true,
				URLs:         []string{ldapSrv.addrURL()},
				CAFile:       caFile,
				BindDN:       testLDAPBindDN,
				BindPassword: testLDAPBindPass,
				UserBaseDN:   testLDAPBaseDN,
			},
			OIDC: OIDCConfig{
				Enabled:  true,
				Issuer:   issuerURL,
				ClientID: "ots-unit",
			},
			ForwardAuth: ForwardAuthConfig{
				Enabled:        true,
				TrustedProxies: []string{"127.0.0.1"},
			},
		},
	}, la)
	require.NoError(t, err)
	am.WithAuditLogger(auditLog, nil)
	t.Cleanup(func() { _ = am.Close() })
	return am, auditLog, usersFile, auditPath, issuerURL, privKey
}

func mintUnitOIDCBearer(t *testing.T, privKey *rsa.PrivateKey, issuer, sub string) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: privKey}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
	require.NoError(t, err)
	raw, err := jwt.Signed(signer).Claims(map[string]any{
		"iss":                issuer,
		"aud":                "ots-unit",
		"sub":                sub,
		"preferred_username": sub,
		"groups":             []string{"OTS-Creators"},
		"exp":                9999999999,
	}).Serialize()
	require.NoError(t, err)
	return raw
}

func TestFourConnectorMiddlewareIsolationAndDisabledLDAPAudit(t *testing.T) {
	am, auditLog, usersFile, auditPath, issuerURL, privKey := setupFourConnectorAuthMiddleware(t)
	handler := am.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Allowed native channels per bound provider
	req1 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", nil)
	req1.SetBasicAuth("user1", "LocalPass!1")
	w1 := httptest.NewRecorder()
	handler.ServeHTTP(w1, req1)
	assert.Equal(t, http.StatusOK, w1.Code)

	req2 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", nil)
	req2.SetBasicAuth("user2", testLDAPUserPass)
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, req2)
	assert.Equal(t, http.StatusOK, w2.Code)

	req3 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", nil)
	req3.Header.Set("Authorization", "Bearer "+mintUnitOIDCBearer(t, privKey, issuerURL, "user3"))
	w3 := httptest.NewRecorder()
	handler.ServeHTTP(w3, req3)
	assert.Equal(t, http.StatusOK, w3.Code)

	req4 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", nil)
	req4.RemoteAddr = "127.0.0.1:4444"
	req4.Header.Set("Remote-User", "user4")
	w4 := httptest.NewRecorder()
	handler.ServeHTTP(w4, req4)
	assert.Equal(t, http.StatusOK, w4.Code)

	// Cross-provider rejections (user1 via LDAPS/OIDC/Fwd, user2 via OIDC/Fwd, user3 via Basic/Fwd, user4 via Basic/OIDC, unknown across all)
	for _, user := range []string{"user1", "user3", "user4", "unknown"} {
		reqBasicLDAP := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", nil)
		reqBasicLDAP.SetBasicAuth(user, testLDAPUserPass)
		wb := httptest.NewRecorder()
		handler.ServeHTTP(wb, reqBasicLDAP)
		assert.Equal(t, http.StatusUnauthorized, wb.Code)

		reqBearer := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", nil)
		reqBearer.Header.Set("Authorization", "Bearer "+mintUnitOIDCBearer(t, privKey, issuerURL, user))
		if user != "user3" {
			wo := httptest.NewRecorder()
			handler.ServeHTTP(wo, reqBearer)
			assert.Equal(t, http.StatusUnauthorized, wo.Code)
		}

		if user != "user4" {
			reqFwd := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/create/raw", nil)
			reqFwd.RemoteAddr = "127.0.0.1:4444"
			reqFwd.Header.Set("Remote-User", user)
			wf := httptest.NewRecorder()
			handler.ServeHTTP(wf, reqFwd)
			assert.Equal(t, http.StatusUnauthorized, wf.Code)
		}
	}

	// Disabled user2 emits EventAuthFailure with auth_provider: "ldap"
	require.NoError(t, am.localAuth.UpdateUsers(func(dir UserDirectory) (UserDirectory, error) {
		return UpsertUser(dir, UserRecord{Username: "user2", Provider: "ldap", Disabled: true}), nil
	}))
	reqDisabled := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"user2","password":"`+testLDAPUserPass+`"}`))
	reqDisabled.RemoteAddr = "127.0.0.1:5555"
	wd := httptest.NewRecorder()
	am.HandleLogin(wd, reqDisabled)
	assert.Equal(t, http.StatusUnauthorized, wd.Code)

	_ = usersFile
	_ = am.Close()
	require.NoError(t, auditLog.Close())
	rawAudit, err := os.ReadFile(auditPath) //#nosec:G304 -- Test temp path
	require.NoError(t, err)
	assert.Contains(t, string(rawAudit), `"user":"user2","groups":[],"auth_provider":"ldap"`)
}
