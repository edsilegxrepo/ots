package client

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
)

const (
	gcmHeaderMagic = "OTSGCM2"
	gcmHKDFInfo    = "ots-gcm-v2"

	gcmSaltSize   = 16
	gcmNonceSize  = 12
	gcmTagSize    = 16
	gcmHeaderSize = len(gcmHeaderMagic) + gcmSaltSize + gcmNonceSize
	aesKeySize    = 32
)

var (
	// ErrInvalidCiphertext is returned when the payload fails magic header or structural validation.
	ErrInvalidCiphertext = errors.New("invalid ciphertext format or magic header")
	// ErrDecryptionFailed is returned when decryption fails due to an invalid key or payload.
	ErrDecryptionFailed = errors.New("decryption failed: invalid key or payload")
	// ErrGCMAuthenticationFailed is returned when the GCM authentication tag fails verification.
	ErrGCMAuthenticationFailed = errors.New("authentication tag mismatch: payload has been tampered with")
)

// Encrypt encrypts plaintext using AES-256-GCM with 1-pass HKDF-SHA256 and authenticated header AAD.
// It returns raw binary bytes formatted as OTSGCM2 (7B) || Salt (16B) || Nonce (12B) || Ciphertext+Tag.
func Encrypt(passphrase string, plaintext []byte) ([]byte, error) {
	return EncryptGCM(passphrase, plaintext)
}

// Decrypt decrypts a raw binary OTSGCM2 payload.
func Decrypt(passphrase string, data []byte) ([]byte, error) {
	return DecryptGCM(passphrase, data)
}

// EncryptGCM encrypts plaintext using AES-256-GCM with HKDF-SHA256 key derivation and AAD header binding.
func EncryptGCM(passphrase string, plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, nil
	}

	raw := make([]byte, gcmHeaderSize, gcmHeaderSize+len(plaintext)+gcmTagSize)
	copy(raw[:len(gcmHeaderMagic)], gcmHeaderMagic)

	salt := raw[len(gcmHeaderMagic) : len(gcmHeaderMagic)+gcmSaltSize]
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generating salt: %w", err)
	}

	nonce := raw[len(gcmHeaderMagic)+gcmSaltSize : gcmHeaderSize]
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generating nonce: %w", err)
	}

	key, err := deriveGCMKey(passphrase, salt)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("creating AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("creating GCM mode: %w", err)
	}

	return gcm.Seal(raw, nonce, plaintext, raw[:gcmHeaderSize]), nil
}

// DecryptGCM decrypts a raw binary OTSGCM2 payload and verifies both ciphertext and 35-byte header AAD.
func DecryptGCM(passphrase string, data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}

	if len(data) < gcmHeaderSize+gcmTagSize || !bytes.HasPrefix(data, []byte(gcmHeaderMagic)) {
		return nil, ErrInvalidCiphertext
	}

	header := data[:gcmHeaderSize]
	salt := data[len(gcmHeaderMagic) : len(gcmHeaderMagic)+gcmSaltSize]
	nonce := data[len(gcmHeaderMagic)+gcmSaltSize : gcmHeaderSize]
	ciphertext := data[gcmHeaderSize:]

	key, err := deriveGCMKey(passphrase, salt)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("creating AES cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("creating GCM mode: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return nil, ErrGCMAuthenticationFailed
	}

	return plaintext, nil
}

func deriveGCMKey(passphrase string, salt []byte) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, []byte(passphrase), salt, gcmHKDFInfo, aesKeySize)
	if err != nil {
		return nil, fmt.Errorf("deriving HKDF key: %w", err)
	}
	return key, nil
}

func zeroBytes(b []byte) {
	clear(b)
}
