# Base64 Optimization Architecture & Implementation Notes (BASE64OPT.md)

Target Release: v1.50.x  
Implementation Status (`v1.50.x` Phase 6): **Implemented (Zero-Base64 End-to-End Binary Pipeline)**  
- *Backend Storage:* `Storage` `[]byte` normalization (`sqlite` WAL+BLOB, `badger` ZSTD, `memory`), `io.Closer` cleanup, and compact 5-byte binary storage framing (`storage.EncodeBinaryEntry` / `DecodeBinaryEntry`) in Redis (Lua byte unpacking, zero `cjson`) & Memcached (zero JSON/Base64 wrapping).
- *Wire & Payload Envelope:* Both the Vue 3 SPA and Go SDK/CLI serialize file/note payloads via compact length-prefixed **`OTSM2`** binary envelopes (zero Base64 attachment encoding), encrypt via raw binary **`OTSGCM2`**, and stream directly over **`POST /api/create/raw`** (with `?reads=` & `expires_at`) and **`GET /api/get/{id}` (`Accept: application/octet-stream`)**.*

This document provides the exhaustive, production-grade technical specification for Base64 handling, network payload efficiency, zero-allocation memory pooling, database storage normalization, and high-capacity streaming across OTS (One-Time Secrets).

---

## Executive Summary

Phase 6 (`v1.50.x`) eliminates Base64 inflation on native OTS paths (Vue 3 SPA, `pkg/client` Go SDK, `ots-cli`, and backend storage engines) while keeping thin REST compatibility edges (`POST /api/create` and default `GET /api/get/{id}` JSON) for `curl`, Ansible, and OpenAPI callers.

Across the native pipeline, OTS achieves:
1. 33.3% storage footprint reduction across all 5 storage backends (Redis, Memcached, SQLite BLOB, BadgerDB, In-Memory RAM) via raw `[]byte` payloads and 5-byte binary framing.
2. Zero Base64 attachment inflation (eliminating both double-Base64 +77.7% JSON overhead and single outer Base64 +33.3% wire inflation) via `OTSM2` binary envelopes.
3. Unpadded URL-safe Base64 or compact key fragments without legacy `base64-js` polyfill weight.
4. Pre-sized raw body allocation (`readRawBodyBounded`) and pooled gzip compression (`gzipWriterPool`) on HTTP handlers.
5. Zero encoding overhead on all native secret creations and fetches via `POST /api/create/raw` (`?reads=` + `expires_at`) and `GET /api/get/{id}` (`Accept: application/octet-stream`).

---

## 1. Pillar 1: Database Storage Layer Normalization (`[]byte` / BLOB + 5-Byte Framing)

### Technical Overview
Native binary requests via `POST /api/create/raw` pass raw encrypted bytes directly into `storage.Storage` as `[]byte`. Compatibility JSON/form requests on `POST /api/create` store UTF-8 text bytes cleanly without wrapping every stored entry in Base64 or JSON metadata.

### Go Storage Interface Method Signatures (`pkg/storage/storage.go`)
```go
type Storage interface {
	Count() (int64, error)
	Create(payload []byte, expireIn time.Duration, reads int) (string, error)
	ReadAndDestroy(id string) (payload []byte, readsRemaining int, err error)
	Purge(id string) (payload []byte, err error)
}
```

### Storage Engine Concrete Implementation Blueprints

#### 1. SQLite Relational Engine (pkg/storage/sqlite/sqlite.go)
- Schema DDL:
```sql
CREATE TABLE IF NOT EXISTS secrets (
    id TEXT PRIMARY KEY,
    payload BLOB NOT NULL,
    expires_at INTEGER NOT NULL,
    reads_remaining INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_secrets_expires ON secrets(expires_at);
```
- Optimization PRAGMAs:
```sql
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA busy_timeout=5000;
PRAGMA temp_store=MEMORY;
PRAGMA cache_size=-64000; -- 64MB Page Cache RAM
```
- Insert Query: INSERT INTO secrets (id, payload, expires_at, reads_remaining) VALUES (?, ?, ?, ?)
- Scan Target: var payload []byte

#### 2. BadgerDB LSM Engine (pkg/storage/badger/badger.go)
- Initialization Options (ZSTD Block Compression):
```go
opts := badger.DefaultOptions(dbPath).WithCompression(options.ZSTD)
db, err := badger.Open(opts)
```
- Write Transaction:
```go
err := db.Update(func(txn *badger.Txn) error {
    entry := badger.NewEntry([]byte(id), payload).WithTTL(expireIn)
    return txn.SetEntry(entry)
})
```

#### 3. Redis Key-Value Store (`pkg/storage/redis/redis.go`)
- Uses a single string key holding `storage.EncodeBinaryEntry(reads, payload)` (`[0x02][uint32 BE reads] + raw payload`) so `luaReadAndDestroy` unpacks `reads_remaining` and slices raw bytes without Hashes or `cjson`:
```lua
local key = KEYS[1]
local data = redis.call("GET", key)
if not data then return nil end

if #data >= 5 and string.byte(data, 1) == 2 then
    local b1, b2, b3, b4 = string.byte(data, 2, 5)
    local reads_remaining = ((b1 * 256 + b2) * 256 + b3) * 256 + b4 - 1
    local payload = string.sub(data, 6)
    if reads_remaining <= 0 then
        redis.call("DEL", key)
        reads_remaining = 0
    else
        local updated = string.char(2,
            math.floor(reads_remaining / 16777216) % 256,
            math.floor(reads_remaining / 65536) % 256,
            math.floor(reads_remaining / 256) % 256,
            reads_remaining % 256) .. payload
        local pttl = redis.call("PTTL", key)
        if pttl > 0 then
            redis.call("SET", key, updated, "PX", pttl)
        else
            redis.call("SET", key, updated)
        end
    end
    return { payload, reads_remaining }
end
```

#### 4. Memcached CAS Engine (`pkg/storage/memcached/memcached.go`)
- Packs the same 5-byte binary prefix with `storage.EncodeBinaryEntry` and updates multi-read entries via Compare-And-Swap (`CAS`):
```go
data := storage.EncodeBinaryEntry(reads, payload)
err := s.client.Set(&memcache.Item{
	Expiration: expiration,
	Key:        id,
	Value:      data,
})
```

---

## 2. Pillar 2: Binary Attachment Envelope (`OTSM2`, 0% Base64 Inflation)

### Eliminating Double- and Single-Base64 Attachment Overhead
In earlier releases, binary attachments were Base64-encoded inside JSON metadata and then outer-encoded again (`+77.7%` total overhead, later reduced to `+33.3%`). Phase 6 replaces JSON attachment containers entirely on native clients with the compact length-prefixed **`OTSM2`** binary frame (`pkg/client/otsMeta.go` & `src/ots-meta.js`):

- Unframed shortcut: plain secrets without sender notes or file attachments (and not prefixed with `OTSM2\x02`) are stored and transmitted as raw UTF-8 bytes directly (`0` bytes envelope overhead).
- Framed envelope: `6B "OTSM2\x02" || 1B format (0=text,1=md,2=html,3=json) || 2B msgLen || msg || 4B secretLen || secret || 2B fileCount || [2B nameLen || name || 2B typeLen || type || 4B dataLen || rawBytes]...`

```go
type SecretAttachment struct {
	Name    string
	Type    string
	Content []byte // Packed as raw binary bytes inside OTSM2 frames (0% Base64 inflation)
}
```

---

## 3. Pillar 3: Zero-Base64 Native Wire Pipeline (`src/crypto.ts` & `pkg/client/crypto.go`)

- All native SPA (`create.vue`, `secret-display.vue`) and Go SDK/CLI (`pkg/client/client.go`) operations work directly on `Uint8Array` / `[]byte` using `OTSGCM2` (`7B "OTSGCM2" || 16B Salt || 12B Nonce || Ciphertext+16B Tag`).
- The legacy `base64-js` frontend dependency was removed entirely (`package.json`), leaving standard UTF-8 / `TextEncoder` + binary `Uint8Array` / `ArrayBuffer` handling.
- Thin REST compatibility edges remain on `POST /api/create` and default JSON `GET /api/get/{id}` (`Accept: application/json`) so `curl`, Ansible, and OpenAPI JSON clients continue working cleanly without client SDK code.

---

## 4. Pillar 4: Pre-Sized Body Reads & Gzip Buffer Pooling (`api.go` & `helpers.go`)

- Raw binary uploads bypass intermediate multi-allocation growth when `Content-Length` is known and bounded via `readRawBodyBounded(body, contentLength, maxBytes)` (`api.go`), allocating the exact target slice once before `io.Copy`.
- Outbound HTTP response compression reuses `*gzip.Writer` buffers via `gzipWriterPool` (`sync.Pool` in `helpers.go`) to minimize GC pressure under high concurrency.

---

## 5. Pillar 5: Direct Binary HTTP Streaming (`POST /api/create/raw` & `Accept: application/octet-stream`)

### Endpoint Overview (`api.go`)
All native uploads (SPA + Go SDK + `ots-cli`) stream `OTSGCM2` bytes over `POST /api/create/raw` with `Content-Type: application/octet-stream`, supporting optional `?reads=N` and `?expire=S`, returning HTTP `201 Created` with `secret_id`, `expires_at`, and `reads_remaining` (`413` on size overflow):

```go
func (a *APIServer) handleCreateRaw(res http.ResponseWriter, r *http.Request) {
	// Validates rate limits, ?reads=N (via validateRequestedReads), ?expire=S,
	// enforces maxSecretSize via http.MaxBytesReader, and reads with readRawBodyBounded.
	id, err := a.reserveAndCreate(payloadBytes, time.Duration(expiry)*time.Second, requestedReads)
	// Returns JSON { success: true, secret_id: id, expires_at, reads_remaining }
}
```

On retrieval, native clients send `GET /api/get/{id}` with `Accept: application/octet-stream`, receiving raw ciphertext bytes directly with `X-Reads-Remaining` in response headers.

---

## Performance & Efficiency Matrix

| Metric | Legacy Pre-Phase-6 Setup | Current Phase 6 Architecture | Net Gain / Technical Benefit |
| :--- | :--- | :--- | :--- |
| Database Storage Footprint | Base64 ASCII / JSON metadata wrapper | Raw `[]byte` / BLOB + 5-byte binary frame | 33.3% Storage Savings |
| Attachment Payload Size | Double Base64 (+77.7%) / Single (+33.3%) | Raw `OTSM2` binary bytes inside `OTSGCM2` | 0% Base64 Inflation |
| Frontend Dependencies | `base64-js` + base64 loops | Native WebCrypto `Uint8Array` / `ArrayBuffer` | Zero external Base64 polyfill |
| HTTP Body & Response Buffers | Base64 string decode allocations | `readRawBodyBounded` + `gzipWriterPool` (`sync.Pool`) | Minimal GC Allocation Churn |
| Native Secret Transport | Base64 JSON string | `POST /api/create/raw` + `Accept: application/octet-stream` | 0% Wire Encoding Overhead |

---

## Implementation Checklist

### Phase 1: Storage Layer `[]byte` & Binary Framing
- [x] Normalized `pkg/storage/storage.go` interface method signatures to `[]byte` + `Purge` + `EncodeBinaryEntry` / `DecodeBinaryEntry`.
- [x] Implemented `pkg/storage/memory/memory.go` in-memory `[]byte` store.
- [x] Updated `pkg/storage/sqlite/sqlite.go` schema to `BLOB` and SQL queries.
- [x] Updated `pkg/storage/badger/badger.go` ZSTD-compressed entries.
- [x] Updated `pkg/storage/redis/redis.go` single-key 5-byte binary framing & `luaReadAndDestroy` byte unpacking.
- [x] Updated `pkg/storage/memcached/memcached.go` 5-byte binary framing & CAS read-and-destroy.

### Phase 2: Binary HTTP Streaming & Thin Compatibility Edges (`api.go`)
- [x] Implemented `POST /api/create/raw` (`?reads=`, `?expire=`, `expires_at`, `reads_remaining`) using `readRawBodyBounded`.
- [x] Implemented `GET /api/get/{id}` `Accept: application/octet-stream` binary response with `X-Reads-Remaining` while preserving JSON edges for `curl`/Ansible/OpenAPI.

### Phase 3: Client, CLI & SPA Zero-Base64 Binary Pipeline
- [x] Implemented `OTSGCM2` (`pkg/client/crypto.go`, `src/crypto.ts`) and `OTSM2` binary envelopes (`pkg/client/otsMeta.go`, `src/ots-meta.js`).
- [x] Switched `pkg/client/client.go`, `src/components/create.vue`, and `src/components/secret-display.vue` to default binary transport and removed `base64-js` & `--raw`.

### Phase 4: Verification
- [x] Verified Go (`-race` + `e2e`), Vitest (`tests/ui/unit`), and Playwright (`tests/ui/e2e`) suites across all storage backends and cross-interoperability vectors.
