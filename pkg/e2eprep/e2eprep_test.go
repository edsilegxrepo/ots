package e2eprep

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/secsecrets"
)

func TestGenerateEphemeralStackArtifactsAndSecrets(t *testing.T) {
	t.Parallel()

	dir, err := os.MkdirTemp(".", "e2eprep-test-*") //nolint:usetesting // Must stay outside OS %TEMP% on Windows
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	outDir := filepath.Join(dir, "e2e-stage")
	m, err := Generate(t.Context(), outDir, Options{})
	require.NoError(t, err)

	// 1. CA & server TLS certificates validate cleanly with expected SANs.
	caPEM, err := os.ReadFile(m.CAFile)
	require.NoError(t, err)
	caBlock, _ := pem.Decode(caPEM)
	require.NotNil(t, caBlock)
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	require.NoError(t, err)
	assert.True(t, caCert.IsCA)

	leafPEM, err := os.ReadFile(m.ServerCertFile)
	require.NoError(t, err)
	leafBlock, _ := pem.Decode(leafPEM)
	require.NotNil(t, leafBlock)
	leafCert, err := x509.ParseCertificate(leafBlock.Bytes)
	require.NoError(t, err)

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	_, err = leafCert.Verify(x509.VerifyOptions{
		DNSName: "openldap-1",
		Roots:   pool,
	})
	require.NoError(t, err)
	_, err = leafCert.Verify(x509.VerifyOptions{
		DNSName: "127.0.0.1",
		Roots:   pool,
	})
	require.NoError(t, err)

	// 2. Master key permissions on Unix are strictly 0400 and v1:gcm: secrets round-trip cleanly.
	keyInfo, err := os.Stat(m.MasterKeyFile)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o400), keyInfo.Mode().Perm())
	}

	loadedKey, err := secsecrets.ResolveMasterKey(t.Context(), secsecrets.Options{
		MasterKeyFile:     m.MasterKeyFile,
		ExplicitKeyFile:   true,
		SuppressEnvKeyRef: true,
	})
	require.NoError(t, err)
	defer secsecrets.ZeroBuffer(loadedKey)

	for _, pair := range [][2]string{
		{m.LDAPBindPasswordEnc, m.LDAPBindPasswordPlain},
		{m.RedisPasswordEnc, m.RedisPasswordPlain},
		{m.OIDCClientSecretEnc, m.OIDCClientSecretPlain},
		{m.SMTPPasswordEnc, m.SMTPPasswordPlain},
		{m.NotifySigningSecretEnc, m.NotifySigningSecretPlain},
		{m.ReceiptSigningSecretEnc, m.ReceiptSigningSecretPlain},
	} {
		assert.True(t, secsecrets.IsCiphertext(pair[0]))
		dec, decErr := secsecrets.DecryptString(t.Context(), pair[0], secsecrets.Options{}, loadedKey)
		require.NoError(t, decErr)
		assert.Equal(t, pair[1], dec)
	}

	// 3. LDIF, Authelia, Redis, and .env.e2e configs contain dynamic ports & non-empty secrets.
	assertRenderedConfigs(t, outDir, m)
}

func assertRenderedConfigs(t *testing.T, outDir string, m *Manifest) {
	t.Helper()
	ldifRaw, err := os.ReadFile(filepath.Join(outDir, "ldap", "01-bootstrap.ldif")) //#nosec G304 -- Test temp path
	require.NoError(t, err)
	assert.Contains(t, string(ldifRaw), "uid: user2")
	assert.Contains(t, string(ldifRaw), "cn=OTS-Admins")
	assert.Contains(t, string(ldifRaw), "cn=OTS-Creators")

	autheliaRaw, err := os.ReadFile(filepath.Join(outDir, "authelia", "configuration.yml")) //#nosec G304 -- Test temp path
	require.NoError(t, err)
	assert.Contains(t, string(autheliaRaw), m.OTSCallbackURL)
	assert.Contains(t, string(autheliaRaw), m.AutheliaBaseURL)

	usersDB, err := os.ReadFile(filepath.Join(outDir, "authelia", "users_database.yml")) //#nosec G304 -- Test temp path
	require.NoError(t, err)
	assert.Contains(t, string(usersDB), "user3:")
	assert.Contains(t, string(usersDB), "user4:")
	assert.Contains(t, string(usersDB), "$argon2id$v=19$")

	sentinelRaw, err := os.ReadFile(filepath.Join(outDir, "redis", "sentinel.conf")) //#nosec G304 -- Test temp path
	require.NoError(t, err)
	assert.Contains(t, string(sentinelRaw), "sentinel monitor ots-master 127.0.0.1")

	envRaw, err := os.ReadFile(m.OTSE2EEnvFile) //#nosec G304 -- Test temp path
	require.NoError(t, err)
	assert.Contains(t, string(envRaw), "OTS_E2E_CLUSTER_PORT_3=")

	loadedM, err := LoadManifest(filepath.Join(outDir, "manifest.json"))
	require.NoError(t, err)
	assert.Equal(t, m.AutheliaPort, loadedM.AutheliaPort)

	exports := FormatExports("/tmp/m.json", "/tmp/ep.json", m.CAFile, &Endpoints{
		RedisStandaloneAddr: "127.0.0.1:41001",
		RedisSentinelAddr:   "127.0.0.1:41002",
		RedisClusterAddrs:   []string{"127.0.0.1:41003", "127.0.0.1:41004"},
		MemcachedAddrs:      []string{"127.0.0.1:41005", "127.0.0.1:41006"},
		LDAPPrimaryLDAPS:    "ldaps://127.0.0.1:41007",
		MailpitHTTPURL:      "http://127.0.0.1:41008",
	})
	assert.Contains(t, exports, `export OTS_E2E_MANIFEST="/tmp/m.json"`)
	assert.Contains(t, exports, `export OTS_E2E_REDIS_CLUSTER="127.0.0.1:41003,127.0.0.1:41004"`)

	sanitized, err := sanitizeDockerConfigJSON([]byte(`{
		"cliPluginsExtraDirs": ["/mnt/c/plugins"],
		"credsStore": "wincred.exe",
		"credHelpers": {"ghcr.io": "missing-helper"}
	}`), func(string) bool { return false })
	require.NoError(t, err)
	assert.Contains(t, string(sanitized), "cliPluginsExtraDirs")
	assert.NotContains(t, string(sanitized), "credsStore")
	assert.NotContains(t, string(sanitized), "credHelpers")

	epPath := filepath.Join(outDir, "endpoints.json")
	require.NoError(t, os.WriteFile(epPath, []byte(`{"redisStandaloneAddr":"127.0.0.1:41001"}`), 0o600))
	loadedEP, epErr := LoadEndpoints(epPath)
	require.NoError(t, epErr)
	assert.Equal(t, "127.0.0.1:41001", loadedEP.RedisStandaloneAddr)
}

func TestRequireContainerE2EEnvAndWaitProfile(t *testing.T) {
	tmpDir := t.TempDir()
	manifestPath := filepath.Join(tmpDir, "manifest.json")
	epPath := filepath.Join(tmpDir, "endpoints.json")
	require.NoError(t, os.WriteFile(manifestPath, []byte(`{"autheliaPort":41009}`), 0o600))
	require.NoError(t, os.WriteFile(epPath, []byte(`{"redisStandaloneAddr":"127.0.0.1:41001"}`), 0o600))

	t.Setenv(EnvManifestPath, manifestPath)
	t.Setenv(EnvEndpointsPath, epPath)
	envM, envEP := RequireContainerE2EEnv(t)
	assert.Equal(t, 41009, envM.AutheliaPort)
	assert.Equal(t, "127.0.0.1:41001", envEP.RedisStandaloneAddr)

	_, waitErr := WaitReadyProfile(t.Context(), envM, "tools/e2e-compose.yml", "ots-e2e-invalid", "bogus-profile")
	require.Error(t, waitErr)
	assert.Contains(t, waitErr.Error(), "unsupported e2e profile")
}
