package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/edsilegxrepo/secretprotector/pkg/libsecsecrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/auth"
	"github.com/edsilegxrepo/ots/pkg/metrics"
	"github.com/edsilegxrepo/ots/pkg/secsecrets"
	"github.com/edsilegxrepo/ots/pkg/storage/memory"
)

func createSecretTestKeyFile(t *testing.T) (keyFilePath, rawKey string, decodedKey []byte) {
	t.Helper()

	var err error
	rawKey, err = libsecsecrets.GenerateRawKey()
	require.NoError(t, err)

	decodedKey, err = libsecsecrets.ResolveKey(t.Context(), rawKey, "", "")
	require.NoError(t, err)
	t.Cleanup(func() { secsecrets.ZeroBuffer(decodedKey) })

	// Place key file outside OS temp dirs on Windows so libsecsecrets ErrInsecureLocation is respected.
	dir, err := os.MkdirTemp(".", "ots-main-keytest-*") //nolint:usetesting // Must stay outside OS %TEMP% on Windows
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	keyFilePath = filepath.Join(dir, "master.key")
	require.NoError(t, os.WriteFile(keyFilePath, []byte(rawKey), 0o600))
	return keyFilePath, rawKey, decodedKey
}

func encryptTestValue(t *testing.T, key []byte, plaintext string) string {
	t.Helper()
	ct, err := libsecsecrets.Encrypt(t.Context(), plaintext, key)
	require.NoError(t, err)
	return ct
}

func writeEncryptedIAMFixture(t *testing.T, keyFile string, keyBytes []byte) string {
	t.Helper()

	ctOIDC := encryptTestValue(t, keyBytes, "oidc-client-secret-plain")
	ctSMTP := encryptTestValue(t, keyBytes, "smtp-relay-pass-plain")
	ctNotifySign := encryptTestValue(t, keyBytes, "notify-hmac-key-plain")
	ctReceiptSign := encryptTestValue(t, keyBytes, "receipt-hmac-key-plain")
	ctWebhook := encryptTestValue(t, keyBytes, "webhook-hmac-secret-plain")

	tmpDir := t.TempDir()
	usersPath := filepath.Join(tmpDir, "users.yaml")
	require.NoError(t, os.WriteFile(usersPath, []byte("users: []\n"), 0o600))

	iamPath := filepath.Join(tmpDir, "iam.yaml")
	iamYAML := `iam:
  enabled: true
  masterKeyFile: "` + filepath.ToSlash(keyFile) + `"
  requireEncryptedSecrets: true
  connector: "local"
  usersFilePath: "` + filepath.ToSlash(usersPath) + `"
  connectors:
    local:
      enabled: true
    oidc:
      enabled: false
      issuer: "https://idp.example.com"
      clientId: "ots-web"
      clientSecret: "` + ctOIDC + `"
  notifications:
    smtp:
      enabled: false
      password: "` + ctSMTP + `"
      notifySigningSecret: "` + ctNotifySign + `"
    readReceipts:
      enabled: true
      signingSecret: "` + ctReceiptSign + `"
    webhooks:
      - name: "audit"
        url: "https://hooks.example.com/ots"
        secret: "` + ctWebhook + `"
`
	require.NoError(t, os.WriteFile(iamPath, []byte(iamYAML), 0o600))
	return iamPath
}

func TestResolveStartupSecretsFullInventory(t *testing.T) {
	keyFile, _, keyBytes := createSecretTestKeyFile(t)
	iamPath := writeEncryptedIAMFixture(t, keyFile, keyBytes)

	ctRedis := encryptTestValue(t, keyBytes, "redis-auth-plain")
	ctSentinel := encryptTestValue(t, keyBytes, "sentinel-auth-plain")
	ctCLISmtp := encryptTestValue(t, keyBytes, "cli-smtp-override-plain")

	t.Setenv(secsecrets.DefaultKeyEnv, "")
	t.Setenv(secsecrets.KeyFileEnv, "")
	t.Setenv("REDIS_PASSWORD", ctRedis)
	t.Setenv("REDIS_SENTINEL_PASSWORD", ctSentinel)

	resolved, exitCode, err := resolveStartupSecrets(serverConfig{
		StorageType:   "redis://127.0.0.1:6379/0",
		IAMConfigFile: iamPath,
		SMTPPassword:  ctCLISmtp,
	})
	require.NoError(t, err)
	assert.Equal(t, ExitSuccess, exitCode)
	require.NotNil(t, resolved.iamCfg)

	assert.Equal(t, "oidc-client-secret-plain", resolved.iamCfg.Connectors.OIDC.ClientSecret)
	assert.Equal(t, "smtp-relay-pass-plain", resolved.iamCfg.Notifications.SMTP.Password)
	assert.Equal(t, "notify-hmac-key-plain", resolved.iamCfg.Notifications.SMTP.NotifySigningSecret)
	assert.Equal(t, "receipt-hmac-key-plain", resolved.iamCfg.Notifications.ReadReceipts.SigningSecret)
	require.Len(t, resolved.iamCfg.Notifications.Webhooks, 1)
	assert.Equal(t, "webhook-hmac-secret-plain", resolved.iamCfg.Notifications.Webhooks[0].Secret)
	assert.Equal(t, "cli-smtp-override-plain", resolved.smtpPassword)
	assert.True(t, resolved.redisCreds.HasPassword)
	assert.Equal(t, "redis-auth-plain", resolved.redisCreds.Password)
	assert.True(t, resolved.redisCreds.HasSentinelPassword)
	assert.Equal(t, "sentinel-auth-plain", resolved.redisCreds.SentinelPassword)

	// Decrypted secrets must never be written back into process environment variables.
	assert.Equal(t, ctRedis, os.Getenv("REDIS_PASSWORD"))
	assert.Equal(t, ctSentinel, os.Getenv("REDIS_SENTINEL_PASSWORD"))

	// Miniredis integration via getStorageWithRedisCredentials using the unwrapped password.
	mr := miniredis.RunT(t)
	mr.RequireAuth("redis-auth-plain")
	resolved.redisCreds.SentinelPassword = ""
	resolved.redisCreds.HasSentinelPassword = false
	store, storeErr := getStorageWithRedisCredentials("redis://"+mr.Addr()+"/0", resolved.redisCreds)
	require.NoError(t, storeErr)
	require.NoError(t, store.(interface{ Close() error }).Close())
}

func TestResolveStartupSecretsFailureModesAndStandalone(t *testing.T) {
	keyFile, _, keyBytes := createSecretTestKeyFile(t)
	ctCLISmtp := encryptTestValue(t, keyBytes, "cli-smtp-override-plain")

	t.Setenv(secsecrets.DefaultKeyEnv, "")
	t.Setenv(secsecrets.KeyFileEnv, "")

	t.Run("standalone mode unwraps SMTP_PASSWORD without IAM config", func(t *testing.T) {
		standaloneResolved, code, sErr := resolveStartupSecrets(serverConfig{
			StorageType:             "mem",
			MasterKeyFile:           keyFile,
			RequireEncryptedSecrets: true,
			SMTPPassword:            ctCLISmtp,
		})
		require.NoError(t, sErr)
		assert.Equal(t, ExitSuccess, code)
		assert.Equal(t, "cli-smtp-override-plain", standaloneResolved.smtpPassword)
	})

	t.Run("aborts with ExitAuthError when strict mode encounters plaintext secret", func(t *testing.T) {
		_, code, strictErr := resolveStartupSecrets(serverConfig{
			StorageType:             "mem",
			MasterKeyFile:           keyFile,
			RequireEncryptedSecrets: true,
			SMTPPassword:            "unencrypted-secret-never-logged", //#nosec:G101 // Negative test input
		})
		require.Error(t, strictErr)
		assert.Equal(t, ExitAuthError, code)
		assert.NotContains(t, strictErr.Error(), "unencrypted-secret-never-logged")
	})

	t.Run("aborts with ExitAuthError on missing master key for ciphertext", func(t *testing.T) {
		_, code, missingErr := resolveStartupSecrets(serverConfig{
			StorageType:  "mem",
			SMTPPassword: ctCLISmtp,
		})
		require.ErrorIs(t, missingErr, libsecsecrets.ErrNoKeySource)
		assert.Equal(t, ExitAuthError, code)
	})
	t.Run("explicit empty --master-key-file suppresses SECRETPROTECTOR_KEY_FILE fallback", func(t *testing.T) {
		t.Setenv(secsecrets.KeyFileEnv, keyFile)
		_, code, suppressedErr := resolveStartupSecrets(serverConfig{
			StorageType:      "mem",
			MasterKeyFile:    "",
			masterKeyFileSet: true,
			SMTPPassword:     ctCLISmtp,
		})
		require.ErrorIs(t, suppressedErr, libsecsecrets.ErrNoKeySource)
		assert.Equal(t, ExitAuthError, code)
	})
}

func TestSetupHTTPHandlerDirectEncryptedStandaloneAndIAM(t *testing.T) {
	keyFile, _, keyBytes := createSecretTestKeyFile(t)
	ctSMTP := encryptTestValue(t, keyBytes, "direct-smtp-pass")
	iamPath := writeEncryptedIAMFixture(t, keyFile, keyBytes)

	prevCfg := cfg
	t.Cleanup(func() { cfg = prevCfg })

	t.Setenv(secsecrets.DefaultKeyEnv, "")
	t.Setenv(secsecrets.KeyFileEnv, "")

	t.Run("standalone encrypted SMTPPassword unwraps cleanly via setupHTTPHandler", func(t *testing.T) {
		api := NewAPIWithLogger(memory.New(), metrics.New(), nil)
		t.Cleanup(func() { _ = api.Close() })

		cfg = serverConfig{
			StorageType: "mem", MasterKeyFile: keyFile, RequireEncryptedSecrets: true,
			SMTPEnabled: true, SMTPHost: "127.0.0.1", SMTPPort: 2525,
			SMTPUsername: "mailer", SMTPPassword: ctSMTP, SMTPFrom: "ots@example.com",
			SMTPBaseURL: "https://ots.example.com", SMTPAllowedDomains: "example.com",
		}
		hdl, code, err := setupHTTPHandler(api)
		require.NoError(t, err)
		assert.Equal(t, ExitSuccess, code)

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/healthz", nil)
		rec := httptest.NewRecorder()
		hdl.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)

		// Direct strict check even when SMTP is disabled.
		apiStrict := NewAPIWithLogger(memory.New(), metrics.New(), nil)
		t.Cleanup(func() { _ = apiStrict.Close() })
		cfg = serverConfig{StorageType: "mem", MasterKeyFile: keyFile, RequireEncryptedSecrets: true, SMTPPassword: "plain-disabled-smtp"} //#nosec:G101 // Negative test input
		_, strictCode, strictErr := setupHTTPHandler(apiStrict)
		require.Error(t, strictErr)
		assert.Equal(t, ExitAuthError, strictCode)
	})

	t.Run("IAM yaml encrypted secrets unwrap and reject bad ciphertexts via setupHTTPHandler", func(t *testing.T) {
		apiIAM := NewAPIWithLogger(memory.New(), metrics.New(), nil)
		t.Cleanup(func() { _ = apiIAM.Close() })

		cfg = serverConfig{StorageType: "mem", IAMConfigFile: iamPath}
		hdl, code, err := setupHTTPHandler(apiIAM)
		require.NoError(t, err)
		assert.Equal(t, ExitSuccess, code)
		require.NotNil(t, hdl)

		apiBadIAM := NewAPIWithLogger(memory.New(), metrics.New(), nil)
		t.Cleanup(func() { _ = apiBadIAM.Close() })
		cfg = serverConfig{StorageType: "mem", IAMConfigFile: iamPath, MasterKeyFile: "", masterKeyFileSet: true}
		badDir := t.TempDir()
		badIAMPath := filepath.Join(badDir, "bad-iam.yaml")
		require.NoError(t, os.WriteFile(badIAMPath, []byte("iam:\n  enabled: false\n  requireEncryptedSecrets: true\n  notifications:\n    readReceipts:\n      signingSecret: plaintext-secret\n"), 0o600))
		cfg.IAMConfigFile = badIAMPath
		_, badCode, badErr := setupHTTPHandler(apiBadIAM)
		require.ErrorIs(t, badErr, secsecrets.ErrPlaintextSecret)
		assert.Equal(t, ExitAuthError, badCode)
	})
	_ = auth.IAMConfig{}
}
