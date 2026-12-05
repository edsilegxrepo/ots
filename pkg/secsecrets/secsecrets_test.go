package secsecrets_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/edsilegxrepo/secretprotector/pkg/libsecsecrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/secsecrets"
)

func generateAndEncryptSample(t *testing.T, plaintext string) (rawKey, ciphertext string, decodedKey []byte) {
	t.Helper()

	rawKey, err := libsecsecrets.GenerateRawKey()
	require.NoError(t, err)

	decodedKey, err = libsecsecrets.ResolveKey(t.Context(), rawKey, "", "")
	require.NoError(t, err)
	t.Cleanup(func() { secsecrets.ZeroBuffer(decodedKey) })

	ciphertext, err = libsecsecrets.Encrypt(t.Context(), plaintext, decodedKey)
	require.NoError(t, err)
	require.True(t, secsecrets.IsCiphertext(ciphertext))
	return rawKey, ciphertext, decodedKey
}

func createRepoScopedKeyFile(t *testing.T, keyContent string) string {
	t.Helper()
	// Avoid t.TempDir() on Windows because libsecsecrets intentionally rejects %TEMP% with ErrInsecureLocation.
	dir, err := os.MkdirTemp(".", "secsecrets-keytest-*") //nolint:usetesting // Must stay outside OS %TEMP% on Windows
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	keyPath := filepath.Join(dir, "master.key")
	require.NoError(t, os.WriteFile(keyPath, []byte(keyContent), 0o600))
	return keyPath
}

func TestIsCiphertextAndZeroBuffer(t *testing.T) {
	t.Parallel()

	assert.True(t, secsecrets.IsCiphertext("v1:gcm:abc123"))
	assert.True(t, secsecrets.IsCiphertext("  v1:gcm:abc123 \n"))
	assert.True(t, secsecrets.IsCiphertext("v1:gcm:"))
	assert.True(t, secsecrets.IsCiphertext("v2:gcm:abc123"))
	assert.False(t, secsecrets.IsCiphertext(""))
	assert.False(t, secsecrets.IsCiphertext("plain-secret"))
	assert.False(t, secsecrets.IsCiphertext("v2-plaintext-token"))

	buf := []byte("sensitive-master-key-bytes-32len")
	secsecrets.ZeroBuffer(buf)
	for _, b := range buf {
		assert.Equal(t, byte(0), b)
	}
}

func TestResolveFieldsPlaintextStrictAndEmptyHandling(t *testing.T) {
	t.Setenv(secsecrets.DefaultKeyEnv, "")
	t.Setenv(secsecrets.KeyFileEnv, "")

	plain := "legacy-plain"
	empty := ""
	err := secsecrets.ResolveFields(t.Context(), secsecrets.Options{RequireEncrypted: false}, []secsecrets.FieldTarget{
		{Name: "smtp", Value: &plain},
		{Name: "optional", Value: &empty},
	})
	require.NoError(t, err)
	assert.Equal(t, "legacy-plain", plain)

	// Empty fields must not fail even under strict encryption mode.
	err = secsecrets.ResolveFields(t.Context(), secsecrets.Options{RequireEncrypted: true}, []secsecrets.FieldTarget{
		{Name: "optional", Value: &empty},
	})
	require.NoError(t, err)

	// Non-empty plaintext secret must fail closed with field label and without exposing the secret value.
	err = secsecrets.ResolveFields(t.Context(), secsecrets.Options{RequireEncrypted: true}, []secsecrets.FieldTarget{
		{Name: "iam.connectors.oidc.clientSecret", Value: &plain},
	})
	require.ErrorIs(t, err, secsecrets.ErrPlaintextSecret)
	assert.Contains(t, err.Error(), "iam.connectors.oidc.clientSecret")
	assert.NotContains(t, err.Error(), plain)
}

func TestResolveFieldsAndKeyPrecedence(t *testing.T) {
	rawKey1, ct1, _ := generateAndEncryptSample(t, "oidc-secret-value")
	rawKey2, ct2, _ := generateAndEncryptSample(t, "smtp-secret-value")
	rawKey3, _, _ := generateAndEncryptSample(t, "other")

	keyFile2 := createRepoScopedKeyFile(t, rawKey2)

	t.Run("resolves multiple encrypted fields using SECRETPROTECTOR_MASTER_KEY", func(t *testing.T) {
		t.Setenv(secsecrets.DefaultKeyEnv, rawKey1)
		t.Setenv(secsecrets.KeyFileEnv, "")

		oidcSecret := " " + ct1 + "\n"
		err := secsecrets.ResolveFields(t.Context(), secsecrets.Options{}, []secsecrets.FieldTarget{
			{Name: "iam.connectors.oidc.clientSecret", Value: &oidcSecret},
		})
		require.NoError(t, err)
		assert.Equal(t, "oidc-secret-value", oidcSecret)
	})

	t.Run("explicit key file overrides ambient env key", func(t *testing.T) {
		t.Setenv(secsecrets.DefaultKeyEnv, rawKey1)
		t.Setenv(secsecrets.KeyFileEnv, "")

		smtpPass := ct2
		err := secsecrets.ResolveFields(t.Context(), secsecrets.Options{
			MasterKeyFile:    keyFile2,
			ExplicitKeyFile:  true,
			RequireEncrypted: true,
		}, []secsecrets.FieldTarget{
			{Name: "iam.notifications.smtp.password", Value: &smtpPass},
		})
		require.NoError(t, err)
		assert.Equal(t, "smtp-secret-value", smtpPass)
	})

	t.Run("config-level key file acts as fallback after env key", func(t *testing.T) {
		t.Setenv(secsecrets.DefaultKeyEnv, rawKey1)
		t.Setenv(secsecrets.KeyFileEnv, "")

		oidcSecret := ct1
		err := secsecrets.ResolveFields(t.Context(), secsecrets.Options{
			MasterKeyFile:   keyFile2,
			ExplicitKeyFile: false,
		}, []secsecrets.FieldTarget{
			{Name: "iam.connectors.oidc.clientSecret", Value: &oidcSecret},
		})
		require.NoError(t, err)
		assert.Equal(t, "oidc-secret-value", oidcSecret)

		// When env var is unset, config key file is used.
		t.Setenv(secsecrets.DefaultKeyEnv, "")
		smtpPass := ct2
		err = secsecrets.ResolveFields(t.Context(), secsecrets.Options{
			MasterKeyFile:   keyFile2,
			ExplicitKeyFile: false,
		}, []secsecrets.FieldTarget{
			{Name: "smtp-password", Value: &smtpPass},
		})
		require.NoError(t, err)
		assert.Equal(t, "smtp-secret-value", smtpPass)
	})

	t.Run("SECRETPROTECTOR_KEY_FILE env overrides ambient SECRETPROTECTOR_MASTER_KEY", func(t *testing.T) {
		t.Setenv(secsecrets.DefaultKeyEnv, rawKey3)
		t.Setenv(secsecrets.KeyFileEnv, keyFile2)

		smtpPass := ct2
		err := secsecrets.ResolveFields(t.Context(), secsecrets.Options{}, []secsecrets.FieldTarget{
			{Name: "smtp-password", Value: &smtpPass},
		})
		require.NoError(t, err)
		assert.Equal(t, "smtp-secret-value", smtpPass)
	})
}

func TestResolveFieldsNegativeGuards(t *testing.T) {
	rawKey, ciphertext, _ := generateAndEncryptSample(t, "webhook-hmac-secret")

	t.Run("missing master key returns ErrNoKeySource", func(t *testing.T) {
		t.Setenv(secsecrets.DefaultKeyEnv, "")
		t.Setenv(secsecrets.KeyFileEnv, "")

		val := ciphertext
		err := secsecrets.ResolveFields(t.Context(), secsecrets.Options{}, []secsecrets.FieldTarget{
			{Name: "iam.notifications.webhooks[0].secret", Value: &val},
		})
		require.ErrorIs(t, err, libsecsecrets.ErrNoKeySource)
		assert.Contains(t, err.Error(), "iam.notifications.webhooks[0].secret")
	})

	t.Run("tampered ciphertext fails GCM authentication", func(t *testing.T) {
		t.Setenv(secsecrets.DefaultKeyEnv, rawKey)
		t.Setenv(secsecrets.KeyFileEnv, "")

		tampered := ciphertext[:len(ciphertext)-2] + "AA"
		if tampered == ciphertext {
			tampered = ciphertext[:len(ciphertext)-2] + "BB"
		}
		err := secsecrets.ResolveFields(t.Context(), secsecrets.Options{}, []secsecrets.FieldTarget{
			{Name: "iam.notifications.readReceipts.signingSecret", Value: &tampered},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "iam.notifications.readReceipts.signingSecret")
	})

	t.Run("truncated v1:gcm: and unsupported v2:gcm: headers fail closed instead of passing as plaintext", func(t *testing.T) {
		t.Setenv(secsecrets.DefaultKeyEnv, rawKey)
		t.Setenv(secsecrets.KeyFileEnv, "")

		val := "v1:gcm:"
		err := secsecrets.ResolveFields(t.Context(), secsecrets.Options{}, []secsecrets.FieldTarget{
			{Name: "REDIS_PASSWORD", Value: &val},
		})
		require.ErrorIs(t, err, libsecsecrets.ErrCiphertextTooShort)

		valV2 := "v2:gcm:YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU="
		err = secsecrets.ResolveFields(t.Context(), secsecrets.Options{}, []secsecrets.FieldTarget{
			{Name: "REDIS_PASSWORD", Value: &valV2},
		})
		require.ErrorIs(t, err, libsecsecrets.ErrUnsupportedVersion)
	})

	t.Run("DecryptBytes enforces RequireEncrypted directly", func(t *testing.T) {
		t.Setenv(secsecrets.DefaultKeyEnv, "")
		t.Setenv(secsecrets.KeyFileEnv, "")

		_, err := secsecrets.DecryptBytes(t.Context(), "plain-direct", secsecrets.Options{RequireEncrypted: true}, nil)
		require.ErrorIs(t, err, secsecrets.ErrPlaintextSecret)
	})

	t.Run("platform master key file location or permission guard", func(t *testing.T) {
		t.Setenv(secsecrets.DefaultKeyEnv, "")
		t.Setenv(secsecrets.KeyFileEnv, "")

		if runtime.GOOS == "windows" {
			tempKey := filepath.Join(t.TempDir(), "temp.key")
			require.NoError(t, os.WriteFile(tempKey, []byte(rawKey), 0o600))
			val := ciphertext
			err := secsecrets.ResolveFields(t.Context(), secsecrets.Options{
				MasterKeyFile:   tempKey,
				ExplicitKeyFile: true,
			}, []secsecrets.FieldTarget{
				{Name: "smtp-password", Value: &val},
			})
			require.ErrorIs(t, err, libsecsecrets.ErrInsecureLocation)
		} else {
			unixKey := filepath.Join(t.TempDir(), "world.key")
			require.NoError(t, os.WriteFile(unixKey, []byte(rawKey), 0o644)) // #nosec G306 -- Deliberate insecure permissions for negative security test
			val := ciphertext
			err := secsecrets.ResolveFields(t.Context(), secsecrets.Options{
				MasterKeyFile:   unixKey,
				ExplicitKeyFile: true,
			}, []secsecrets.FieldTarget{
				{Name: "smtp-password", Value: &val},
			})
			require.ErrorIs(t, err, libsecsecrets.ErrInsecurePermissions)
		}
	})

	t.Run("DecryptString scrubs cleanly and honors canceled context", func(t *testing.T) {
		t.Setenv(secsecrets.DefaultKeyEnv, rawKey)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		_, err := secsecrets.DecryptString(ctx, ciphertext, secsecrets.Options{}, nil)
		require.ErrorIs(t, err, context.Canceled)

		plain, err := secsecrets.DecryptString(t.Context(), strings.TrimSpace(ciphertext), secsecrets.Options{}, nil)
		require.NoError(t, err)
		assert.Equal(t, "webhook-hmac-secret", plain)
	})
}
