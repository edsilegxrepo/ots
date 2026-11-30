> OTS uses two different formats to store secrets under the hood. Both of them can be read and written by the frontend implementation (`src/ots-meta.js`, `src/crypto.ts`) as well as by `ots-cli` / `pkg/client`.

## Simple Format

Modern OTS clients encrypt payloads using **AES-256-GCM** (`OTSGCM1` self-contained format: `7B "OTSGCM1" header || 16B salt || 12B nonce || ciphertext || 16B GCM tag`, PBKDF2-HMAC-SHA256 with 300,000 iterations), while maintaining backward compatibility for decrypting legacy **OpenSSL `Salted__` AES-256-CBC** (PBKDF2-HMAC-SHA512) payloads. This format is used when no file attachments or sender context notes require `OTSMeta` wrapping.

> Note: The OpenSSL `enc` CLI does not support AEAD modes (`-aes-256-gcm`); use `ots-cli` for native `OTSGCM1` creation/decryption, or `openssl enc -aes-256-cbc -pbkdf2 -md sha512 -iter 300000` only for legacy CBC payloads.

```console
# Legacy OpenSSL AES-256-CBC example (supported on decrypt for backward compatibility):
# openssl enc -aes-256-cbc -pbkdf2 -md sha512 -iter 300000 -pass pass:12345678 -a -A <<<"I'm a secret"
U2FsdGVkX19G3GuIw3LGM0PVQmavPU/LnWvJhcLeYvs=

# Submit via curl API
# curl -H 'Content-Type: application/json' -d '{"secret": "..."}' http://127.0.0.1:3000/api/create
{"success":true,"expires_at":"2026-12-31T23:59:59Z","reads_remaining":1,"secret_id":"bbd53ec5-8ee9-4df5-a630-9561313a348a"}

# Or create & fetch natively with AES-256-GCM via ots-cli:
# ots-cli create "I'm a secret"
http://127.0.0.1:3000/#bbd53ec5-8ee9-4df5-a630-9561313a348a%7C12345678901234567890

# ots-cli fetch "http://127.0.0.1:3000/#bbd53ec5-8ee9-4df5-a630-9561313a348a%7C12345678901234567890"
I'm a secret
```

## OTSMeta Format

The OTSMeta format wraps optional sender context metadata (`message`, `messageFormat`, `v`) and base64-encoded file `attachments` alongside the `secret`. When both `attachments` and `message` are empty, clients omit `OTSMeta` and store the plain string directly.

```json
{
  "message": "Optional context note (<= 200 chars)",
  "messageFormat": "text",
  "secret": "I'm a secret",
  "attachments": [
    {
      "name": "file.txt",
      "type": "text/plain",
      "data": "SSdtIGZpbGUgY29udGVudAo="
    }
  ],
  "v": 1
}
```

This structure is prefixed with the Banner `OTSMeta` and encrypted with AES-256-GCM before being shared:

```console
# Create & fetch natively with attachments via ots-cli:
# ots-cli create -f file.txt -n "I'm a secret"
http://127.0.0.1:3000/#6a6be08c-97d7-4970-a202-5bb6964460d8%7CwNUURZ0LRrQAhaczdZfj

# ots-cli fetch "http://127.0.0.1:3000/#6a6be08c-97d7-4970-a202-5bb6964460d8%7CwNUURZ0LRrQAhaczdZfj"
I'm a secret
```

Of course it's also possible to share a simple secret in OTSMeta format but the recommended way would be to omit the OTSMeta wrapping:
```
OTSMeta{"secret":"I'm a secret"}
```

When programmatically reading secrets you therefore need to check whether the secret starts with `OTSMeta` and decode the remaining as a JSON document and if it does not just use all the content as the secret.
