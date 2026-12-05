package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/auth"
	"github.com/edsilegxrepo/ots/pkg/storage/memory"
)

func TestPhaseBUsersFileFailClosedAndSettings(t *testing.T) {
	prevCfg, prevCust := cfg, cust
	t.Cleanup(func() {
		cfg = prevCfg
		cust = prevCust
	})

	tmpDir := t.TempDir()
	iamNoUsers := filepath.Join(tmpDir, "iam-no-users.yaml")
	require.NoError(t, os.WriteFile(iamNoUsers, []byte(`
iam:
  enabled: true
  connector: "oidc"
  connectors:
    oidc:
      enabled: true
      issuer: "https://idp.example.com"
      clientId: "ots-client"
`), 0o600))

	cfg.IAMConfigFile = iamNoUsers
	cfg.LogRequests = false
	cust.ApplyFixes()

	store := memory.New()
	api := NewAPI(store, testCollector)
	t.Cleanup(func() { _ = api.Close() })

	_, exitCode, err := setupHTTPHandler(api)
	require.Error(t, err)
	assert.Equal(t, ExitAuthError, exitCode)
	assert.Contains(t, err.Error(), "usersFilePath")
}

func TestPhaseBAdminRejectsNonLocalPasswordAndSettingsProviders(t *testing.T) {
	srv, api, _ := setupReviewAdminTestServer(t)

	// Rebind api middleware to concurrent multi-auth (local + forwardauth) and inspect /api/settings.
	usersFile := filepath.Join(t.TempDir(), "users.yaml")
	adminHash, err := auth.HashPassword("AdminPass!1")
	require.NoError(t, err)
	la, err := auth.NewLocalAuthenticator(usersFile)
	require.NoError(t, err)
	require.NoError(t, la.AddUser(auth.UserRecord{
		Username: "admin",
		Email:    "admin@example.com",
		Provider: "local",
		Hash:     adminHash,
		Groups:   []string{"OTS-Admins"},
	}))
	require.NoError(t, la.SaveUsers())
	api.SetAdminUserDirectory(la)

	am, err := auth.NewAuthMiddleware(auth.IAMConfig{
		Enabled:       true,
		Connector:     "multi",
		UsersFilePath: usersFile,
		Policy:        auth.IAMPolicy{DefaultPolicy: "deny", AdminGroups: []string{"OTS-Admins"}, AllowedGroups: []string{"OTS-Admins"}},
		Connectors: auth.IAMConnectors{
			Local: auth.LocalAuthConfig{Enabled: true},
			ForwardAuth: auth.ForwardAuthConfig{
				Enabled:        true,
				TrustedProxies: []string{"127.0.0.1"},
			},
		},
	}, la)
	require.NoError(t, err)
	t.Cleanup(func() { _ = am.Close() })
	api.SetAuthMiddleware(am)

	rSettings := doCoverageReq(t, http.MethodGet, srv.URL+"/api/settings", "", "", nil, "")
	var settingsResp struct {
		AuthRequired  bool     `json:"authRequired"`
		AuthProvider  string   `json:"authProvider"`
		AuthProviders []string `json:"authProviders"`
	}
	require.NoError(t, json.NewDecoder(rSettings.Body).Decode(&settingsResp))
	_ = rSettings.Body.Close()
	require.Equal(t, http.StatusOK, rSettings.StatusCode)
	assert.True(t, settingsResp.AuthRequired)
	assert.Equal(t, "multi", settingsResp.AuthProvider)
	assert.Equal(t, []string{"local", "forwardauth"}, settingsResp.AuthProviders)

	// Non-local account creation with non-empty password fails with 400.
	rRejectOIDC := doCoverageReq(t, http.MethodPost, srv.URL+"/api/admin/users", "admin", "AdminPass!1", nil, `{"username":"oidc1","provider":"oidc","password":"ForbiddenPassword123"}`)
	_ = rRejectOIDC.Body.Close()
	assert.Equal(t, http.StatusBadRequest, rRejectOIDC.StatusCode)

	rRejectFwd := doCoverageReq(t, http.MethodPost, srv.URL+"/api/admin/users", "admin", "AdminPass!1", nil, `{"username":"fwd1","provider":"forwardauth","password":"ForbiddenPassword123"}`)
	_ = rRejectFwd.Body.Close()
	assert.Equal(t, http.StatusBadRequest, rRejectFwd.StatusCode)

	// Empty password succeeds cleanly for OIDC account and omits hash.
	rAllowOIDC := doCoverageReq(t, http.MethodPost, srv.URL+"/api/admin/users", "admin", "AdminPass!1", nil, `{"username":"oidc1","provider":"oidc","groups":["OTS-Admins"]}`)
	_ = rAllowOIDC.Body.Close()
	assert.Equal(t, http.StatusOK, rAllowOIDC.StatusCode)

	// Converting an existing local user (with hash) to forwardauth scrubs its stored hash on disk.
	rLocal := doCoverageReq(t, http.MethodPost, srv.URL+"/api/admin/users", "admin", "AdminPass!1", nil, `{"username":"rebind_u","provider":"local","password":"RebindPass123!","groups":["OTS-Admins"]}`)
	_ = rLocal.Body.Close()
	require.Equal(t, http.StatusOK, rLocal.StatusCode)
	rRebind := doCoverageReq(t, http.MethodPost, srv.URL+"/api/admin/users", "admin", "AdminPass!1", nil, `{"username":"rebind_u","provider":"forwardauth","groups":["OTS-Admins"]}`)
	_ = rRebind.Body.Close()
	require.Equal(t, http.StatusOK, rRebind.StatusCode)

	reloaded, reloadErr := auth.NewLocalAuthenticator(usersFile)
	require.NoError(t, reloadErr)
	var found, foundRebind bool
	for _, u := range reloaded.ListUsers() {
		if u.Username == "oidc1" {
			found = true
			assert.Equal(t, "oidc", u.Provider)
			assert.Empty(t, u.Hash)
		}
		if u.Username == "rebind_u" {
			foundRebind = true
			assert.Equal(t, "forwardauth", u.Provider)
			assert.Empty(t, u.Hash)
		}
	}
	assert.True(t, found)
	assert.True(t, foundRebind)

	// Malformed JSON payload returns 400 Bad Request when authenticated as admin.
	rBad := doCoverageReq(t, http.MethodPost, srv.URL+"/api/admin/users", "admin", "AdminPass!1", nil, "{bad")
	_ = rBad.Body.Close()
	assert.Equal(t, http.StatusBadRequest, rBad.StatusCode)
}
