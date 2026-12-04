package client

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAES256GCMEncryptionDecryption(t *testing.T) {
	passphrase := "SecurePassphrase123!@#"
	plaintext := []byte("Sensitive payload to be protected with AES-256-GCM AEAD.")

	// EncryptGCM returns raw OTSGCM2 binary bytes (zero Base64)
	encryptedRaw, err := EncryptGCM(passphrase, plaintext)
	require.NoError(t, err)
	assert.True(t, bytes.HasPrefix(encryptedRaw, []byte("OTSGCM2")))

	// DecryptGCM and Decrypt both decode raw OTSGCM2 binary bytes directly
	decrypted, err := DecryptGCM(passphrase, encryptedRaw)
	require.NoError(t, err)
	assert.Equal(t, plaintext, decrypted)

	decryptedRouter, err := Decrypt(passphrase, encryptedRaw)
	require.NoError(t, err)
	assert.Equal(t, plaintext, decryptedRouter)
}

func TestAES256GCMTagAndHeaderAADVerificationTampering(t *testing.T) {
	passphrase := "SecretKey456"
	plaintext := []byte("Top secret payload requiring tamper resistance")

	encryptedRaw, err := EncryptGCM(passphrase, plaintext)
	require.NoError(t, err)

	// Tamper with auth tag (last byte)
	tamperedTag := bytes.Clone(encryptedRaw)
	tamperedTag[len(tamperedTag)-1] ^= 0xFF
	_, err = DecryptGCM(passphrase, tamperedTag)
	require.ErrorIs(t, err, ErrGCMAuthenticationFailed)

	// Tamper with header AAD (salt byte at index 10)
	tamperedHeader := bytes.Clone(encryptedRaw)
	tamperedHeader[10] ^= 0x01
	_, err = Decrypt(passphrase, tamperedHeader)
	assert.ErrorIs(t, err, ErrGCMAuthenticationFailed)
}

func TestAES256GCMWrongPassword(t *testing.T) {
	passphrase := "RightPassword"
	wrongPassphrase := "WrongPassword"
	plaintext := []byte("Payload for wrong password check")

	encryptedRaw, err := EncryptGCM(passphrase, plaintext)
	require.NoError(t, err)

	_, err = DecryptGCM(wrongPassphrase, encryptedRaw)
	require.ErrorIs(t, err, ErrGCMAuthenticationFailed)

	_, err = Decrypt(wrongPassphrase, encryptedRaw)
	assert.ErrorIs(t, err, ErrGCMAuthenticationFailed)
}

func TestPasswordLength32(t *testing.T) {
	assert.Equal(t, 32, PasswordLength)

	pass, err := genPass()
	require.NoError(t, err)
	assert.Len(t, pass, 32)
}

func TestAES256GCMNonceAndSaltUniqueness(t *testing.T) {
	passphrase := "UniqueNonceTestPass"
	plaintext := []byte("Constant Secret Message")

	seen := make(map[string]bool)
	for range 10 {
		enc, err := EncryptGCM(passphrase, plaintext)
		require.NoError(t, err)

		encStr := string(enc)
		assert.False(t, seen[encStr], "Nonce or salt collision detected in GCM encryption")
		seen[encStr] = true
	}
}

func TestAES256GCMTruncatedPayloadHandling(t *testing.T) {
	passphrase := "TruncatedPayloadPass"

	dec, err := DecryptGCM(passphrase, nil)
	require.NoError(t, err)
	assert.Nil(t, dec)

	truncatedPayloads := [][]byte{
		[]byte("OTSGCM2"),
		[]byte("OTSGCM21234567890123456"),
		[]byte("OTSGCM2123456789012345678901234"),
		[]byte("Salted__legacy"),
	}

	for _, trunc := range truncatedPayloads {
		_, err := DecryptGCM(passphrase, trunc)
		require.ErrorIs(t, err, ErrInvalidCiphertext)

		_, err = Decrypt(passphrase, trunc)
		assert.ErrorIs(t, err, ErrInvalidCiphertext)
	}
}

func TestAES256GCMSecretWithAttachmentsSerialization(t *testing.T) {
	passphrase := "AttachmentGCMPass"
	original := Secret{
		Secret: "Multi-attachment secret payload under GCM",
		Attachments: []SecretAttachment{
			{
				Name:    "document.pdf",
				Type:    "application/pdf",
				Content: []byte("%PDF-1.5 Confidential GCM Document"),
			},
			{
				Name:    "image.png",
				Type:    "image/png",
				Content: []byte("\x89PNG\r\n\x1a\nFakeGCMPNGData"),
			},
		},
	}

	serialized, err := original.serialize(passphrase)
	require.NoError(t, err)
	assert.True(t, bytes.HasPrefix(serialized, []byte("OTSGCM2")))

	var restored Secret
	err = restored.read(serialized, passphrase)
	require.NoError(t, err)

	assert.Equal(t, original.Secret, restored.Secret)
	require.Len(t, restored.Attachments, 2)
	assert.Equal(t, original.Attachments[0].Name, restored.Attachments[0].Name)
	assert.Equal(t, original.Attachments[0].Content, restored.Attachments[0].Content)
	assert.Equal(t, original.Attachments[1].Name, restored.Attachments[1].Name)
	assert.Equal(t, original.Attachments[1].Content, restored.Attachments[1].Content)
}

func TestCryptoEdgeCasesAndAADTampers(t *testing.T) {
	// Encrypt wrapper round-trip and empty plaintext behavior
	enc, err := Encrypt("WrapPass!1", []byte("wrapped"))
	require.NoError(t, err)
	dec, err := Decrypt("WrapPass!1", enc)
	require.NoError(t, err)
	assert.Equal(t, []byte("wrapped"), dec)

	emptyNil, err := EncryptGCM("Pass", nil)
	require.NoError(t, err)
	assert.Nil(t, emptyNil)
	emptySlice, err := EncryptGCM("Pass", []byte(""))
	require.NoError(t, err)
	assert.Nil(t, emptySlice)

	// Minimum OTSGCM2 length boundary: 35-byte header + 16-byte tag = 51 bytes (0-byte ciphertext); 50 fails
	_, err = DecryptGCM("Pass", append([]byte("OTSGCM2"), make([]byte, 43)...))
	require.ErrorIs(t, err, ErrInvalidCiphertext)
	// Exact 51 bytes fails with ErrGCMAuthenticationFailed rather than ErrInvalidCiphertext
	_, err = DecryptGCM("Pass", append([]byte("OTSGCM2"), make([]byte, 44)...))
	require.ErrorIs(t, err, ErrGCMAuthenticationFailed)

	// Tampering magic header (byte 0..6 -> invalid prefix) or nonce (byte 25 -> AAD/tag fail)
	tamperMagic := bytes.Clone(enc)
	tamperMagic[0] ^= 0x01
	_, err = DecryptGCM("WrapPass!1", tamperMagic)
	require.ErrorIs(t, err, ErrInvalidCiphertext)

	tamperNonce := bytes.Clone(enc)
	tamperNonce[25] ^= 0x01
	_, err = DecryptGCM("WrapPass!1", tamperNonce)
	require.ErrorIs(t, err, ErrGCMAuthenticationFailed)
}
