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

func TestPhaseCStartupLDAPBindPasswordSecretResolution(t *testing.T) {
	keyFile, _, decodedKey := createSecretTestKeyFile(t)
	ctBind := encryptTestValue(t, decodedKey, "SvcBindPass!99")

	usersPath := filepath.Join(t.TempDir(), "users.yaml")
	require.NoError(t, os.WriteFile(usersPath, []byte("users: []\n"), 0o600))

	iamStrict := filepath.Join(t.TempDir(), "iam-ldap-strict.yaml")
	require.NoError(t, os.WriteFile(iamStrict, []byte(`iam:
  enabled: true
  masterKeyFile: "`+filepath.ToSlash(keyFile)+`"
  requireEncryptedSecrets: true
  connector: "ldap"
  usersFilePath: "`+filepath.ToSlash(usersPath)+`"
  connectors:
    ldap:
      enabled: true
      urls: ["ldaps://127.0.0.1:636"]
      bindDn: "cn=ots,dc=corp,dc=example"
      bindPassword: "plaintext-rejected"
      userBaseDn: "dc=corp,dc=example"
`), 0o600))

	scStrict := serverConfig{IAMConfigFile: iamStrict, StorageType: "mem"}
	_, exitCode, err := resolveStartupSecrets(scStrict)
	require.Error(t, err)
	assert.Equal(t, ExitAuthError, exitCode)

	// Encrypted LDAP_BIND_PASSWORD overrides and decrypts cleanly without writing plaintext to env.
	iamEnv := filepath.Join(t.TempDir(), "iam-ldap-env.yaml")
	require.NoError(t, os.WriteFile(iamEnv, []byte(`iam:
  enabled: true
  masterKeyFile: "`+filepath.ToSlash(keyFile)+`"
  requireEncryptedSecrets: true
  connector: "ldap"
  usersFilePath: "`+filepath.ToSlash(usersPath)+`"
  connectors:
    ldap:
      enabled: true
      urls: ["ldaps://127.0.0.1:636"]
      bindDn: "cn=ots,dc=corp,dc=example"
      userBaseDn: "dc=corp,dc=example"
`), 0o600))

	t.Setenv("LDAP_BIND_PASSWORD", ctBind)
	resolved, exitOK, err := resolveStartupSecrets(serverConfig{IAMConfigFile: iamEnv, StorageType: "mem"})
	require.NoError(t, err)
	assert.Equal(t, ExitSuccess, exitOK)
	require.NotNil(t, resolved.iamCfg)
	assert.Empty(t, resolved.iamCfg.Connectors.LDAP.BindPassword)
	assert.Equal(t, []byte("SvcBindPass!99"), resolved.iamCfg.Connectors.LDAP.BindPasswordBytes)
	assert.Equal(t, ctBind, os.Getenv("LDAP_BIND_PASSWORD"))

	// setupHTTPHandlerWithSecrets hands bytes to LDAPAuthenticator and scrubs source BindPasswordBytes slice.
	prevCfg := cfg
	t.Cleanup(func() { cfg = prevCfg })
	cfg.IAMConfigFile = iamEnv
	cfg.MasterKeyFile = keyFile
	cfg.EnableTLS = false
	_, _, err = setupHTTPHandlerWithSecrets(NewAPI(memory.New(), testCollector), resolved)
	require.NoError(t, err)
	assert.Nil(t, resolved.iamCfg.Connectors.LDAP.BindPasswordBytes)

	// Plaintext ldap:// without startTls: true fails startup cleanly with ExitAuthError.
	iamPlain := filepath.Join(t.TempDir(), "iam-ldap-plain.yaml")
	require.NoError(t, os.WriteFile(iamPlain, []byte(`iam:
  enabled: true
  connector: "ldap"
  usersFilePath: "`+filepath.ToSlash(usersPath)+`"
  connectors:
    ldap:
      enabled: true
      urls: ["ldap://127.0.0.1:389"]
      startTls: false
      userBaseDn: "dc=corp,dc=example"
`), 0o600))
	loadedPlain, loadErr := loadIAMConfigFile(iamPlain)
	require.NoError(t, loadErr)
	_, plainExit, plainErr := setupHTTPHandlerWithSecrets(NewAPI(memory.New(), testCollector), resolvedRuntimeSecrets{
		iamCfg: &loadedPlain,
	})
	require.Error(t, plainErr)
	assert.Equal(t, ExitAuthError, plainExit)
}

func TestPhaseCAdminUpsertLDAPAndMultiAuthSettings(t *testing.T) {
	srv, api, _ := setupReviewAdminTestServer(t)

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
			LDAP: auth.LDAPConfig{
				Enabled:    true,
				URLs:       []string{"ldaps://127.0.0.1:636"},
				UserBaseDN: "dc=corp,dc=example",
			},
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
	var settings struct {
		AuthProvider  string   `json:"authProvider"`
		AuthProviders []string `json:"authProviders"`
	}
	require.NoError(t, json.NewDecoder(rSettings.Body).Decode(&settings))
	_ = rSettings.Body.Close()
	require.Equal(t, http.StatusOK, rSettings.StatusCode)
	assert.Equal(t, "multi", settings.AuthProvider)
	assert.Equal(t, []string{"local", "ldap", "forwardauth"}, settings.AuthProviders)

	// POST /api/admin/users accepts provider: "ldap" with empty password and rejects non-empty password.
	rReject := doCoverageReq(t, http.MethodPost, srv.URL+"/api/admin/users", "admin", "AdminPass!1", nil, `{"username":"user2","provider":"ldap","password":"bad"}`)
	_ = rReject.Body.Close()
	assert.Equal(t, http.StatusBadRequest, rReject.StatusCode)

	rAllow := doCoverageReq(t, http.MethodPost, srv.URL+"/api/admin/users", "admin", "AdminPass!1", nil, `{"username":"user2","provider":"ldap","groups":["OTS-Admins"]}`)
	_ = rAllow.Body.Close()
	assert.Equal(t, http.StatusOK, rAllow.StatusCode)

	reloaded, err := auth.NewLocalAuthenticator(usersFile)
	require.NoError(t, err)
	var found bool
	for _, u := range reloaded.ListUsers() {
		if u.Username == "user2" {
			found = true
			assert.Equal(t, "ldap", u.Provider)
			assert.Empty(t, u.Hash)
		}
	}
	assert.True(t, found)
}
