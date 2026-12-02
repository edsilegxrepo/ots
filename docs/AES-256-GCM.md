# AES-256-GCM Cryptographic Specification (`OTSGCM2`) (AES-256-GCM.md)

Target Release: v1.50.x (`OTSGCM2` implemented across [crypto.go](../pkg/client/crypto.go) & [crypto.ts](../src/crypto.ts))  
Status: **Implemented (Zero-Legacy High-Performance Profile)**

This document details the security specification, cryptographic parameters, and binary wire format for OTS **AES-256-GCM (AEAD)** (`OTSGCM2`) with **1-pass HKDF-SHA256** and authenticated header AAD.

---

## Executive Summary

OTS encrypts every secret payload client-side using **AES-256-GCM** (`OTSGCM2`) across the Go SDK ([pkg/client/crypto.go](../pkg/client/crypto.go)), Vue 3 SPA ([src/crypto.ts](../src/crypto.ts)), and CLI (`cmd/ots-cli`). Legacy OpenSSL `Salted__` AES-256-CBC and MD5 fallback parsers were removed in Phase 6 (`v1.50.x`) to eliminate downgrade exposure and double-pass decryption overhead.

### Security & Performance Gains
1. **Built-in 128-bit Authentication Tag + Header AAD:** Both the ciphertext and the full 35-byte header (`"OTSGCM2" || 16B Salt || 12B Nonce`) are authenticated via GCM `AdditionalData`. Any single-bit mutation causes instant `ErrGCMAuthenticationFailed` rejection before plaintext processing.
2. **1-Pass HKDF-SHA256 on High-Entropy CSPRNG Keys:** Uses standard HKDF-SHA256 (`info = "ots-gcm-v2"`) over OTS's CSPRNG key material, delivering sub-millisecond hardware-accelerated WebCrypto and Go `crypto/hkdf` performance instead of 300k PBKDF2 iterations per ephemeral secret.
3. **Padding Oracle & Legacy Immunity:** Stream-style AEAD with zero CBC/MD5/PKCS#7 fallback surface.
4. **Zero-Base64 Raw Ciphertext Output:** `Encrypt` / `encBytes` emit raw binary `"OTSGCM2"` frames for direct `application/octet-stream` transport.

---

## 1. Cryptographic Specification & Parameters

| Parameter | Specification | Details & Security Bounds |
| :--- | :--- | :--- |
| Cipher Engine | AES-256-GCM | Authenticated Encryption with Associated Data (AEAD) |
| Key Size | 256 bits (32 bytes) | Cryptographically secure key size |
| Authentication Tag | 128 bits (16 bytes) | Full 16-byte GCM authentication tag |
| Authenticated Data (AAD) | 35-byte header | `raw[0:35]` (`"OTSGCM2" || Salt || Nonce`) |
| Nonce (IV) Size | 96 bits (12 bytes) | NIST SP 800-38D recommended GCM nonce length |
| Key Derivation (KDF) | HKDF-SHA256 | 1-pass HKDF (`info = "ots-gcm-v2"`, stdlib `crypto/hkdf` & WebCrypto `HKDF`) |
| Salt Length | 128 bits (16 bytes) | CSPRNG random salt per payload |
| Version Header | `OTSGCM2` (7 bytes) | Magic byte prefix for authenticated AEAD binary frames |

---

## 2. Binary Payload Format

The versioned AES-256-GCM payload structure is self-contained:

```
+------------------+------------------+------------------+-----------------------------------------+
| Header (7 bytes) | Salt (16 bytes)  | Nonce (12 bytes) | Ciphertext + 16-byte Auth Tag (var len) |
|     OTSGCM2      |    HKDF Salt     |    GCM Nonce     |      AES-256-GCM AEAD (AAD = header)    |
+------------------+------------------+------------------+-----------------------------------------+
```

### Total Overhead Breakdown
- Header: 7 bytes (`OTSGCM2`)
- Salt: 16 bytes
- Nonce: 12 bytes
- Auth Tag: 16 bytes
- Total Binary Overhead: Exactly 51 bytes.

---

## 3. Zero-Legacy Cipher Architecture

In Phase 6 (`v1.50.x`), all legacy `OTSGCM1` (PBKDF2 300k), OpenSSL `Salted__` AES-256-CBC, and MD5 key-derivation paths were removed so client-side encryption uses a single high-performance AEAD format across Go and WebCrypto:

```
Incoming Encrypted Payload
       |
       +---> Starts with "OTSGCM2" (7 bytes) and len >= 51?
                |-- YES: Derive 256-bit key via 1-pass HKDF-SHA256 (info = "ots-gcm-v2")
                |        Verify 16-byte GCM tag over ciphertext + 35-byte header AAD (raw[0:35])
                |-- NO:  Reject immediately with ErrInvalidCiphertext
```

---

## 4. Go Implementation (`pkg/client/crypto.go`)

```go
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
	gcmHeaderSize = len(gcmHeaderMagic) + gcmSaltSize + gcmNonceSize // 35 bytes
	aesKeySize    = 32
)

var (
	ErrInvalidCiphertext       = errors.New("invalid ciphertext format or magic header")
	ErrGCMAuthenticationFailed = errors.New("authentication tag mismatch: payload has been tampered with")
)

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

	key, err := hkdf.Key(sha256.New, []byte(passphrase), salt, gcmHKDFInfo, aesKeySize)
	if err != nil {
		return nil, fmt.Errorf("deriving HKDF key: %w", err)
	}
	defer clear(key)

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

	key, err := hkdf.Key(sha256.New, []byte(passphrase), salt, gcmHKDFInfo, aesKeySize)
	if err != nil {
		return nil, fmt.Errorf("deriving HKDF key: %w", err)
	}
	defer clear(key)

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
```

---

## 5. WebCrypto TypeScript Implementation (`src/crypto.ts`)

```typescript
const gcmBanner = new TextEncoder().encode("OTSGCM2");
const hkdfInfo = new TextEncoder().encode("ots-gcm-v2");
const gcmSaltSize = 16;
const gcmNonceSize = 12;
const gcmTagSize = 16;
const gcmHeaderSize = gcmBanner.byteLength + gcmSaltSize + gcmNonceSize; // 35 bytes

async function deriveAESGCMKey(
  passphrase: string,
  salt: Uint8Array<ArrayBuffer>,
  usage: "encrypt" | "decrypt",
): Promise<CryptoKey> {
  const baseKey = await window.crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "HKDF",
    false,
    ["deriveKey"],
  );
  return window.crypto.subtle.deriveKey(
    { hash: "SHA-256", info: hkdfInfo, name: "HKDF", salt },
    baseKey,
    { length: 256, name: "AES-GCM" },
    false,
    [usage],
  );
}

async function encBytes(plainData: Uint8Array | string, passphrase: string): Promise<Uint8Array> {
  const plainBytes = typeof plainData === "string"
    ? new TextEncoder().encode(plainData)
    : plainData;

  const outHeader = new Uint8Array(gcmHeaderSize);
  outHeader.set(gcmBanner, 0);

  const salt = outHeader.subarray(gcmBanner.byteLength, gcmBanner.byteLength + gcmSaltSize);
  const nonce = outHeader.subarray(gcmBanner.byteLength + gcmSaltSize, gcmHeaderSize);
  window.crypto.getRandomValues(salt);
  window.crypto.getRandomValues(nonce);

  const aesKey = await deriveAESGCMKey(passphrase, new Uint8Array(salt), "encrypt");
  const encrypted = await window.crypto.subtle.encrypt(
    { additionalData: outHeader, iv: new Uint8Array(nonce), name: "AES-GCM" },
    aesKey,
    new Uint8Array(plainBytes),
  );

  const cipherBytes = new Uint8Array(encrypted);
  const result = new Uint8Array(gcmHeaderSize + cipherBytes.byteLength);
  result.set(outHeader, 0);
  result.set(cipherBytes, gcmHeaderSize);
  return result;
}

async function decBytes(data: Uint8Array, passphrase: string): Promise<Uint8Array> {
  if (data.byteLength < gcmHeaderSize + gcmTagSize || !hasPrefix(data, gcmBanner)) {
    throw new Error("Invalid OTSGCM2 payload header or size");
  }

  const header = data.slice(0, gcmHeaderSize);
  const salt = data.slice(gcmBanner.byteLength, gcmBanner.byteLength + gcmSaltSize);
  const nonce = data.slice(gcmBanner.byteLength + gcmSaltSize, gcmHeaderSize);
  const ciphertext = data.slice(gcmHeaderSize);

  const aesKey = await deriveAESGCMKey(passphrase, salt, "decrypt");
  const decrypted = await window.crypto.subtle.decrypt(
    { additionalData: header, iv: nonce, name: "AES-GCM" },
    aesKey,
    ciphertext,
  );
  return new Uint8Array(decrypted);
}
```

---

## 6. Implementation Status Checklist

### Phase 1: Go Crypto Subsystem (`pkg/client/crypto.go`)
- [x] Implemented `OTSGCM2` (`EncryptGCM` / `DecryptGCM` via `crypto/hkdf` SHA-256 + 35-byte header AAD).
- [x] Removed `OTSGCM1`, OpenSSL `Salted__` CBC, and legacy MD5 key derivation (`pkg/client/crypto.go`, `pkg/client/crypto_test.go`).
- [x] Verified header AAD tampering rejection, wrong passphrase rejection, and `OTSGCM2` round-trips in `pkg/client/crypto_test.go`.

### Phase 2: Web Client SPA Integration (`src/crypto.ts` & `src/ots-meta.js`)
- [x] Implemented WebCrypto `encBytes` and `decBytes` using `HKDF` SHA-256 + `AES-GCM` with `additionalData: header`.
- [x] Switched SPA creation and retrieval paths (`src/components/create.vue`, `src/components/secret-display.vue`) directly to binary `Uint8Array` / `ArrayBuffer` transport.

### Phase 3: Cross-Platform Verification
- [x] Verified Go <-> TypeScript byte-level cross-interoperability in `tests/ui/unit/components-and-crypto.test.ts` and Playwright E2E tests.