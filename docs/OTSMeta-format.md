> OTS uses two binary formats under the hood (`OTSGCM2` cipher frames + optional `OTSM2` binary envelopes), implemented consistently across the Vue 3 SPA ([src/crypto.ts](../src/crypto.ts), [src/ots-meta.js](../src/ots-meta.js)) and Go SDK/CLI ([pkg/client/crypto.go](../pkg/client/crypto.go), [pkg/client/otsMeta.go](../pkg/client/otsMeta.go)).

## Simple Format (`OTSGCM2`)

Clients encrypt payloads using **AES-256-GCM** (`OTSGCM2` binary frame: `7B "OTSGCM2" magic || 16B salt || 12B nonce || ciphertext || 16B GCM tag`) with **1-pass HKDF-SHA256** (`info = "ots-gcm-v2"`) and the 35-byte header authenticated via GCM **AAD**. When no file attachments or sender context notes are attached, the plaintext inside `OTSGCM2` is stored directly as raw UTF-8 bytes without container overhead.

```console
# Binary transport creation via curl (for pre-encrypted OTSGCM2 binary payloads):
# curl -X POST -H 'Content-Type: application/octet-stream' --data-binary @payload.bin http://127.0.0.1:3000/api/create/raw
{"success":true,"expires_at":"2026-12-31T23:59:59Z","reads_remaining":1,"secret_id":"bbd53ec5-8ee9-4df5-a630-9561313a348a"}

# Create & fetch natively with OTSGCM2 binary streaming via ots-cli:
# ots-cli create "I'm a secret"
http://127.0.0.1:3000/#bbd53ec5-8ee9-4df5-a630-9561313a348a%7C12345678901234567890

# ots-cli fetch "http://127.0.0.1:3000/#bbd53ec5-8ee9-4df5-a630-9561313a348a%7C12345678901234567890"
I'm a secret
```

## OTSM2 Binary Envelope Format

When sender context metadata (`message`, `messageFormat`) or binary file `attachments` are present (or if the secret body starts with `OTSM2\x02`), clients wrap the plaintext into a compact contiguous length-prefixed **`OTSM2`** binary frame inside the `OTSGCM2` payload (zero JSON serialization and zero Base64 attachment encoding):

```text
+---------------+-------------+-------------+-------------+-------------+------------+------------+
| Magic (6 B)   | MsgFmt (1 B)| MsgLen (2 B)| Message     | SecLen (4 B)| Secret     | Files (2B) |
| "OTSM2\x02"   | 0..3 enum   | uint16 BE   | UTF-8 bytes | uint32 BE   | UTF-8 bytes| uint16 BE  |
+---------------+-------------+-------------+-------------+-------------+------------+------------+

Each file entry (repeated `Files` times):
  [NameLen uint16 BE][Name UTF-8] || [TypeLen uint16 BE][MIME Type UTF-8] || [DataLen uint32 BE][Raw File Bytes]
```

Where `MsgFmt` maps to `0: "text"`, `1: "md"`, `2: "html"`, `3: "json"`.

```console
# Create & fetch natively with zero-Base64 attachments via ots-cli:
# ots-cli create -f file.txt -n "I'm a secret"
http://127.0.0.1:3000/#6a6be08c-97d7-4970-a202-5bb6964460d8%7CwNUURZ0LRrQAhaczdZfj

# ots-cli fetch "http://127.0.0.1:3000/#6a6be08c-97d7-4970-a202-5bb6964460d8%7CwNUURZ0LRrQAhaczdZfj"
I'm a secret
```
