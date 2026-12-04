# OTS (One-Time Secrets) Comprehensive Code Review & Remediation Plan

**Review Date:** 2026-11-28  
**Scope:** Full repository audit — Core Go server (`main.go`, `api.go`, `helpers.go`, `ratelimit.go`, `storage.go`, `tplFuncs.go`), `pkg/*` (`auth`, `client`, `customization`, `metrics`, `storage/*`, `tplfunc`), `cmd/ots-cli`, Vue 3 SPA (`src/*`, `frontend/index.html`), CI/build scripts (`Makefile`, `ci/*`, `tools/*`), tests, and deployment/API documentation.  
**Mode:** Analysis & Planning Only (No code modifications applied).

---

## 1. Executive Summary & Verification Baseline

An end-to-end inspection and diagnostic run across the codebase revealed **critical correctness, security, concurrency, and build-health defects** alongside significant opportunities for modularity, cross-platform optimization, DRY consolidation, and diagnostic exit-code standardization.

### Observed Tooling & Test Baseline

| Check / Suite | Command | Outcome | Key Observation |
| :--- | :--- | :--- | :--- |
| Root Go Tests (no race) | `go test ./...` | **PASS** (7.48s root) | Passes without race detector, but `redis_test.go` mocks `EVAL` in Go and masks broken Lua syntax. |
| Root Go Tests (race) | `go test -race ./...` | **FAIL** | `TestProductionMaxAttachmentBoundaryE2E` (`api_test.go:523`) failed with `context deadline exceeded` (default `client.RequestTimeout = 5s` too low for 53.5 MiB upload under `-race`). |
| `cmd/ots-cli` Tests | `go test -race .` | **PASS** (6.89s) | Passes, but `write-attachment_test.go:76` asserts `filepath.Base('..\\outside.txt')` (masking Windows/Linux path-traversal asymmetry). |
| `pkg/client` Tests | `go test -race .` | **PASS** (36.36s) | Slow due to 300,000-iteration PBKDF2 loops. |
| `pkg/customization` Tests | `go test -race .` | **FAIL** | `TestCustomizeDefaultMaxSecretSizeCalculation` (`customize_test.go:47`) fails: `Elements should be the same type` (`int` vs `int64`). |
| `pkg/tplfunc` Tests & Vet | `go test -race .` / `go vet .` | **FAIL (Compile)** | `tplfunc_test.go:79:38`: `cannot use out (variable of string type "html/template".JS) as string value in argument to assert.JSONEq`. |
| `golangci-lint` (Root) | `golangci-lint run ./...` | **FAIL (104 issues)** | `canonicalheader` (1), `decorder` (7), `errcheck` (7), `funcorder` (8), `gocognit` (2), `gosec` (7), `noctx` (24), `revive` (24), `testifylint` (4), `wrapcheck` (20). |
| `golangci-lint` (`cmd/ots-cli`) | `golangci-lint run .` | **FAIL (65 issues)** | `forbidigo` (38), `gci` (9), `gocognit` (1), `gocyclo` (1), `gosec` (7), `modernize` (2), `revive` (2), `testifylint` (3), `wrapcheck` (2). |
| `golangci-lint` (`pkg/client`) | `golangci-lint run .` | **FAIL (50 issues)** | `gosec` (11 incl. G125, G501/G401 MD5, G115), `testifylint` (23), `revive` (7), `wrapcheck` (2), `modernize` (2), etc. |
| `golangci-lint` (`pkg/customization`) | `golangci-lint run .` | **FAIL (10 issues)** | `gocognit` (47 in `ExpandAcceptedFileTypes`), `gosec` (3), `nilnil` (1), `revive` (2), `wrapcheck` (2), `funcorder` (1). |
| Vitest UI Unit Tests | `pnpm test:ui` | **PASS** (4 tests) | Only 1 unit test file (`src/components/message-modal.test.ts`) exists across all 12 Vue components. |
| ESLint (`src`) | `npx eslint src` | **FAIL (Crash)** | `Error: typescript-eslint does not support TS 7.0` (`package.json` pins `typescript: ~7.0.2`, incompatible with `@typescript-eslint/eslint-plugin: 8.67.0`). |
| TypeScript Check | `npx tsc --noEmit` | **NOT CONFIGURED** | No `tsconfig.json` exists despite `@vue/tsconfig` in `devDependencies`. |
| Oxlint (`src`) | `npx oxlint src` | **FAIL (1 err, 1 warn)** | Fails parsing Go template syntax in `src/langs/langs.tpl.js` (`.oxlintignore` only works if run with config/root); unused `e` in `src/crypto.ts:27`. |

---

## 2. Critical & High-Severity Findings

### 2.1 Security Vulnerabilities

1. **Authentication Bypass on Empty Password Hash (`pkg/auth/local.go:111`) — CRITICAL**
   - In `LocalAuthenticator.AuthenticateBasic`:
     ```go
     if u.Hash != "" && !VerifyPassword(password, u.Hash) {
         return nil, ErrInvalidCredentials
     }
     ```
   - Any user record in `users.yaml` with an empty `hash` (e.g., a `forwardauth`-provisioned user via `ots-cli user add --provider forwardauth`, or a corrupted/manually edited entry) **accepts ANY password** via HTTP Basic Auth and returns a valid `UserIdentity` with `Provider: "local"`.
   - Furthermore, `UserRecord.Provider` is never checked against the active authenticator (`forwardauth` vs `local`), allowing cross-provider impersonation if `users.yaml` contains mixed providers.

2. **Rate Limiter Bypass via Default Trusted Proxies (`ratelimit.go:131-159`) — CRITICAL**
   - `getClientIP` sets `isTrusted := len(cust.TrustedProxies) == 0` for "backward compatibility". When `trustedProxies` is unconfigured (the default), **any direct internet client can spoof `X-Forwarded-For` or `X-Real-IP` with an arbitrary/random string on every request** to completely bypass `ipRateLimiter` and bloat rate-limiter shard map memory with unbounded arbitrary keys.
   - Even when `trustedProxies` IS configured, `getClientIP` reads `parts[0]` (the leftmost, client-controlled value in `X-Forwarded-For`) instead of walking right-to-left past trusted proxies to find the first untrusted hop.

3. **Unbounded Request Body OOM DoS in `POST /api/create` (`api.go:145-171`) — HIGH**
   - `handleCreate` never wraps `r.Body` with `http.MaxBytesReader`. Line 148 checks `err.(*http.MaxBytesError)`, which is **dead code** because no `MaxBytesReader` is installed on `/api/create` (only `handleCreateRaw` sets it). An attacker can stream gigabytes of JSON to exhaust server RAM before `len(secret) > MaxSecretSize` (line 208) is ever reached.
   - Conversely, in `handleCreateRaw` (line 271), `http.MaxBytesError` is swallowed into `"raw payload missing or unreadable"` (`400 Bad Request` / `secret_missing`) instead of returning `413 Request Entity Too Large` / `secret_size`, making line 277 (`int64(len(payloadBytes)) > cust.MaxSecretSize`) unreachable.

4. **Frontend XSS / HTML Injection Sinks (`src/components/create.vue`, `src/components/message-modal.vue`, `src/app.vue`) — HIGH**
   - `create.vue:46`: `<div v-html="customize.customBannerHTML" />` renders unsanitized HTML without `DOMPurify` (risk if `customize.yml` is compromised or dynamically supplied).
   - `message-modal.vue:195,251,307,363`: Renders `fullLinkTemplate`, `dualLinkTemplate`, `dualKeyTemplate`, and `combinedChatTemplate` via `v-html` while interpolating `this.shortUrl`, `this.secretUrl`, and `this.securePassword` directly into HTML (`<a href="${this.secretUrl}">`, `<code>${this.securePassword}</code>`) without HTML-escaping or `DOMPurify`. Crafted URL paths/queries or keys containing `"><img src=x onerror=...>` execute JS in the preview pane.
   - `app.vue:20`: `<div v-html="error" />` renders error strings as raw HTML; `app.vue:51`: `<a :href="link.url">` does not validate URL schemes (allowing `javascript:` links in `footerLinks`).

5. **Backend File Extension Validation is Completely Bypassed (`api.go:193-206`, `422-451`) — HIGH**
   - `api.go` calls `extractOTSAttachedFilenames(secret)` which looks for unencrypted `"OTS1" + base64(JSON)`. However, both the Vue frontend (`src/ots-meta.js`) and the Go SDK (`pkg/client/otsMeta.go`) serialize attachments with the `"OTSMeta"` prefix **inside the AES-256-GCM/CBC ciphertext**, making server-side inspection of `OTS1` impossible and leaving the check dead code.
   - Additionally, `api.go:194` calls `customization.ExpandAcceptedFileTypes(cust.AcceptedFileTypes, nil)` per request instead of reusing pre-computed `cust.ResolvedAcceptedExtensions`, ignoring custom `fileGroupsPath` definitions entirely.
   - Note architectural constraint: Under true zero-knowledge E2E encryption, the server *cannot* inspect encrypted attachment filenames; either the server explicitly documents this as a client-enforced policy (with optional unencrypted manifest metadata) or removes the misleading dead server check.

6. **Path Traversal & Zip Slip on Attachment Downloads (`cmd/ots-cli/cmd_fetch.go:33-34,103`, `src/components/secret-display.vue:357,373`) — HIGH**
   - `assembleDownloadFileName` uses `filepath.Base(filename)`. On Linux/macOS, `filepath.Base("..\\..\\evil.sh")` does **not** strip Windows backslashes (`\`), leaving `..\..\evil.sh` intact and writing outside `--file-dir`.
   - `write-attachment_test.go:76` masks this bug by asserting `wantBase: filepath.Base("..\\outside.txt")` instead of `"outside.txt"`.
   - In the browser SPA, `secret-display.vue` `downloadBundle()` passes sender-controlled `f.name` directly to `zip.file(item.name, item.bytes, ...)` without stripping `/`, `\`, or `..` path components (Zip Slip entry creation inside the generated bundle).

7. **Argon2id Parameter DoS & Unbounded Inputs (`pkg/auth/local.go:257-296`) — MEDIUM**
   - `VerifyPassword` parses `m`, `t`, `p` from the hash string via `fmt.Sscanf` without bounding `memory`, `iterations`, or `parallelism`. A malformed or malicious `users.yaml` hash with `m=4294967295` or `0` can OOM or panic `argon2.IDKey`.

8. **Legacy Weak Cryptography & Insecure Fallback (`pkg/client/crypto.go:239-273`, `src/crypto.ts`) — MEDIUM**
   - `DecryptOpenSSL` in Go automatically falls back to `openSSLMD5KDF` (single-pass MD5 `EVP_BytesToKey`, flagged by `gosec G501/G401`) on any failed PBKDF2-SHA512 CBC decryption, doubling wrong-password CPU cost (running 300k PBKDF2 iterations + MD5) and retaining unauthenticated CBC + MD5 attack surface without an opt-in legacy flag (meanwhile browser `src/crypto.ts` omits MD5 fallback altogether).
   - `EncryptOpenSSL` does not zero derived key/IV material (`zeroBytes`), unlike `EncryptGCM`.
   - `EncryptGCM` and `EncryptOpenSSL` return `nil, nil` when `len(plaintext) == 0` instead of encrypting empty input or returning an error.
   - `client.genPass()` (`pkg/client/client.go:343-364`) suffers from modulo bias (`256 % 62 = 8`), overrepresenting digits `0-7` by ~25%. (Meanwhile `cmd/ots-cli/cmd_user.go:84` correctly uses `crypto/rand` + `math/big`, creating unnecessary duplication.)

9. **Non-Cryptographic UUID Fallback & Secret Logging Risk (`helpers.go:239`, `pkg/storage/storage.go:33`, `cmd/ots-cli/cmd_user.go:175`) — MEDIUM**
   - `GenerateUUID()` falls back to predictable `time.Now().UnixNano()` if `crypto/rand` fails instead of failing closed.
   - `ots-cli user add` prints plaintext generated passwords to stdout even when `--create-ots-link` is requested, and `ots-cli burn` (`cmd_burn.go:29,44`) logs the full `#id|key` URL via `logrus` and prints decrypted secret plaintext to stdout.

---

### 2.2 Broken Core Functionality & Logic Bugs

1. **Redis Storage Backend Lua Script Syntax & Encoding Bugs (`pkg/storage/redis/redis.go:35-63, 142-182`) — CRITICAL**
   - `luaReadAndDestroy` is missing **two `end` keywords** (one closing `if string.sub(data, 1, 1) == "{" then`, and one closing `if reads_remaining <= 0 then ... else ...`), causing Redis `EVAL`/`SCRIPT LOAD` to fail with a Lua compilation syntax error against any real Redis/Valkey server.
   - Even if fixed, `redisPayload.Payload` (`[]byte`) is JSON-marshaled by Go as a **Base64 string** (`{"p":"..."}`), and Lua returns `secretObj.p` directly **without Base64-decoding it**, returning corrupted Base64-wrapped bytes from `ReadAndDestroy`.
   - `redis_test.go` simulates `EVAL` in Go (`mockRedisServer.handleConn`), completely hiding both bugs.
   - `Purge(id)` performs non-atomic `GET` followed by `DEL` (ignoring `DEL` error), creating a race window where concurrent `Purge`/`ReadAndDestroy` calls both receive the payload.
   - `factory.CreateStorageEngine` (`pkg/storage/factory/factory.go:53-54`) calls `redis.New()` without passing `storageURL`, forcing `REDIS_URL` env var usage even when a `redis://...` URI is provided.

2. **Vue 3 `v-model` Broken on `GrowArea` (`src/components/growarea.vue:25,85-115` vs `src/components/create.vue:59`) — CRITICAL**
   - `create.vue` binds `<grow-area id="createSecretData" v-model="secret" ... />`.
   - In Vue 3, `v-model` passes `modelValue` and listens to `update:modelValue`. `growarea.vue` still uses Vue 2's `value` prop and `input` emit (`emits: ["input", "pasteFile"]`). Typing into the secret textarea never updates `create.vue`'s `secret` data property, leaving `canCreate` false and the Create button disabled (unless attachments are added, in which case `secret` text is silently lost!).

3. **`ots-cli burn` Does Not Actually Burn Multi-Read Secrets (`cmd/ots-cli/cmd_burn.go:36`) — CRITICAL**
   - `burnRunE` calls `client.Fetch(secretURL)` (`/api/get/{id}`) instead of `client.Burn(secretURL)` (`/api/burn/{id}`).
   - For multi-read secrets (`reads > 1`), `ots-cli burn` only decrements `readsRemaining` by 1 instead of destroying the secret.
   - `burnCmd` also calls `constructHTTPClient(cmd)` (`cmd_burn.go:32`) which reads `--user` and `--header` flags that are **never registered** on `burnCmd`.

4. **`ots-cli fetch` Swallows Errors & Breaks Granular Exit Codes (`cmd/ots-cli/cmd_fetch.go:81`) — CRITICAL**
   - `if err != nil { return fmt.Errorf("fetching secret") }` drops `%w` and the underlying `err` completely. As a result, `cmd/ots-cli/main.go` can never match `404`, `decrypt`, `timeout`, or `connection` and always exits with `ExitGeneralError (1)`.

5. **Cumulative Storage Cap (`storageBytes`) Drift, Leak, Negative Underflow & TOCTOU (`api.go:54,214-232,283-299,330-332,364-366`) — HIGH**
   - **Memory/Quota Leak on Expiration:** When secrets expire in storage via TTL (`memory`, `redis`, `memcached`, `sqlite`, `badger`), `api.storageBytes` is never decremented. Over time `storageBytes` climbs monotonically until all creates fail with `507 Insufficient Storage` even when storage is empty.
   - **Cold-Start Desync & Negative Underflow:** On server restart with persistent storage (`sqlite`, `badger`, `redis`), `storageBytes` initializes to `0`. Reading/purging pre-restart secrets subtracts from `0`, driving `storageBytes` negative and effectively raising `maxAttachmentSizeTotal`.
   - **TOCTOU Race:** Concurrent requests check `currentBytes := a.storageBytes.Load()` and later call `a.storageBytes.Add(n)`, allowing parallel bursts to exceed `MaxAttachmentSizeTotal`.

6. **Memcached Final-Read Race Condition & >30-Day TTL Bug (`pkg/storage/memcached/memcached.go:113-116,154-198`) — HIGH**
   - On `entry.ReadsRemaining <= 0`, `ReadAndDestroy` calls `_ = s.client.Delete(id)` and ignores errors. Two concurrent readers of a 1-read secret can both `Get` the item and both return the secret! (Must inspect `Delete` error for `memcache.ErrCacheMiss` or perform CAS state transition before returning.)
   - `ttlSeconds := int32(expireIn.Seconds())`: Memcached protocol interprets expiration values `> 2592000` (30 days) as absolute **Unix timestamps**. Passing e.g. 60 days causes Memcached to treat it as a 1970 timestamp and expire the secret immediately.

7. **SQLite & BadgerDB URI Path Parsing Bugs on Windows & Relative Paths (`pkg/storage/sqlite/sqlite.go:46-55`, `pkg/storage/badger/badger.go:56-67`) — HIGH**
   - `sqlite:///C:/data/ots.db` parses `u.Path` as `/C:/data/ots.db`, which `filepath.Clean` turns into `\C:\data\ots.db` (invalid on Windows).
   - `sqlite://./ots.db` parses `u.Host = "."` and `u.Path = "/ots.db"`, writing to `/ots.db` (filesystem root!) instead of `./ots.db`.

8. **SQLite Connection Pool / Locking & Transaction Contention (`pkg/storage/sqlite/sqlite.go:67-82,163-215`) — HIGH**
   - `SetMaxOpenConns(10)` combined with connection-level `_, _ = db.Exec("PRAGMA ...")` only configures **one** pooled connection with `busy_timeout`, `synchronous=NORMAL`, `temp_store=MEMORY`, `cache_size`, and `mmap_size`; the other 9 connections retain SQLite defaults (`busy_timeout=0`, `synchronous=FULL`).
   - `BeginTx(ctx, nil)` starts a `DEFERRED` transaction; upgrading a `SELECT` snapshot to `DELETE`/`UPDATE` under concurrency triggers immediate `SQLITE_BUSY` errors bypassing `busy_timeout`.
   - Timestamp comparison inconsistency: `Count()` checks `expires_at >= now`, `ReadAndDestroy()` checks `expires_at <= now`, and `startExpirationTicker()` checks `expires_at < now`. Meanwhile, `Purge()` in `sqlite.go:218`, `badger.go:230`, and `memory.go:63` skips expiration checks altogether, returning expired unpruned payloads.

9. **BadgerDB Counter Bugs & Transaction Conflict Handling (`pkg/storage/badger/badger.go:113,188,198,230-267`) — MEDIUM**
   - `Purge` never decrements `s.countTracker`, causing `Count()` to drift upward.
   - `s.countTracker.Add(-1)` is invoked *inside* `s.db.Update(...)` before transaction commit succeeds.
   - `RunValueLogGC(0.5)` is called once per 5 minutes instead of looping until `ErrNoRewrite` as BadgerDB requires.
   - `countTracker` is ephemeral and resets to `0` on restart even when disk-backed BadgerDB contains active secrets.

10. **Frontend Loading Spinners Stuck Forever & History Prematurely Mutated (`src/components/create.vue:755-798`, `src/components/secret-display.vue:406-465`) — HIGH**
    - `create.vue`: `createRunning = true` is never reset to `false` on HTTP non-201 responses, network failures, or encryption rejections (missing `.catch()`/`.finally()`).
    - `secret-display.vue`: `secretLoading = true` is never reset on 404, non-200, missing key, decryption error, or network error—leaving the "Reveal" button permanently disabled on wrong dual-channel passphrase entry!
    - `secret-display.vue:409`: `window.history.replaceState` strips `#secretId|key` from the browser URL *before* the fetch/decryption succeeds, preventing retry on transient network failure.
    - `secret-display.vue:440-455`: `secretLoading = false` executes before async `file.arrayBuffer()` promises settle.

11. **`ci/translate/translation.go:64` Always Returns Non-Nil Error — MEDIUM**
    - `return strings.ReplaceAll(string(j), "'", "\\'"), fmt.Errorf("marshalling JSON: %w", err)` unconditionally calls `fmt.Errorf` even when `err == nil`, breaking template rendering in `ci/translate`.

12. **`pkg/customization/customize.go:91-94` Skips Defaults on Missing File — MEDIUM**
    - When `filename` does not exist (`fs.ErrNotExist`), `Load()` warns and returns `cust, nil` **without calling `cust.ApplyFixes()`**, leaving `MaxSecretSize = 0`, `RateLimitCreate = 0` (disabling rate limiting!), `AppTitle = ""`, and `DisableSearchIndex = nil`.

13. **`pkg/client/client.go:384` `Burn()` Overwrites Subpath Base URLs — MEDIUM**
    - `u.Path = "/api/burn/" + secretID` wipes out any base path prefix (unlike `Create` and `Fetch`, which use `u.JoinPath(".", "api", ...)`), and fails to escape `secretID` or clear `u.RawQuery`.

14. **`src/components/secret-display.vue:366` SHA-256 Subarray Hashing Bug — MEDIUM**
    - `this.computeSHA256(item.bytes.buffer)` hashes the entire underlying `ArrayBuffer` instead of the `Uint8Array` view (`item.bytes`), which corrupts `SHA256SUMS` if `byteOffset > 0` or `byteLength < buffer.byteLength`.

15. **Client/Frontend Semantic Mismatch on `maxAttachmentSizeTotal` (`pkg/client/sanity.go:54`, `src/components/create.vue:493`) — MEDIUM**
    - Both the Go client SDK and Vue UI treat `maxAttachmentSizeTotal` (which the server enforces as the **global instance storage quota**) as a **per-secret file size limit**, while `maxSecretSize` is hidden (`json:"-"`).

16. **Additional API, Storage, Auth, Metrics, CLI & Frontend Edge-Case Defects — MEDIUM/LOW**
    - **`.woff2` Blocked in `FROM scratch` Containers (`main.go:386`):** `assetDelivery` relies on `mime.TypeByExtension`, which returns `""` for `.woff2` inside minimal `FROM scratch` images without `/etc/mime.types`; paired with `X-Content-Type-Options: nosniff`, browsers reject FontAwesome fonts.
    - **`/metrics` Unauthorized Returns `404` & No Startup `OverlayFSPath` Check (`main.go:201-203,309-313`):** `MatcherFunc` lets disallowed IPs fall through to `assetDelivery` (`404 Not Found`) instead of returning `403 Forbidden` (contradicting `ARCHITECTURE.md`); `cust.OverlayFSPath` is mounted without validating at startup that the directory exists and is readable.
    - **`api.go` Edge Cases & Fake Health Stubs (`api.go:97,99`):** `/api/healthz` unconditionally returns `200 OK` and `/api/isWritable` unconditionally returns `204 No Content` without probing the configured storage backend; `handleCreateRaw` ignores `DisableExpiryOverride` and `reads`; form-urlencoded `handleCreate` silently ignores invalid `reads`; `jsonResponse` calls `WriteHeader` before `json.Encode`; `handleBurn` returns `200` on `ErrSecretNotFound` (diverging from `docs/openapi.yaml` `404`).
    - **`pkg/storage/factory`, `pkg/customization`, `pkg/metrics` & `pkg/auth`:** `factory.CreateStorageEngine` (`factory.go:39-48`) only bypasses `url.Parse` for `sqlite:`/`badger:`, breaking comma-separated `memcached://` hosts or `redis://` URLs with unescaped characters; `metrics.New()` (`metrics.go:41-78`) registers onto global `prometheus.DefaultRegisterer` (panicking if called twice in tests) and uses value receivers on `Collector`; negative `MaxSecretSize`/`RateLimitCreate` values are accepted unvalidated and proxy/subnet entries aren't trimmed; `IsProtectedEndpoint` checks exact strings (missing `/api/burn/{id}` if `/api/burn` is configured) and leaves `/api/isWritable` public so unauthenticated UI users see the create form and fail on submit; `LocalAuthenticator` (`local.go:99-101`) silently discards `os.Stat` and `loadUsersLocked()` reload errors.
    - **CLI Missing Auth/Flag Wiring & Input Bugs:** `--user` and `--header` are registered only on `createCmd`, leaving `fetchCmd`, `burnCmd` (`cmd_burn.go:32` calls `constructHTTPClient` with unregistered flags), and `infoCmd` unable to authenticate; `fetchCmd` lacks a `--key` flag for 2-phase CLI decryption (`FetchWithKey`); `createCmd` lacks `--raw` to use `CreateRawWithOpts`; `cmd_create.go` applies `strings.TrimSpace` to STDIN/`--secret-from` (corrupting whitespace-sensitive secrets) and hits `bufio.NewScanner`'s 64 KB limit on interactive input; `cmd_user.go` defaults `--users-file` to `"testfiles/users.yaml"` and skips `--provider` validation.
    - **Frontend Minor Bugs:** `frontend/index.html:56` interpolates `{{ .Version }}` directly inside `<script>` instead of `mustToJson`; `create.vue:834-851` `isAcceptedBy` turns MIME wildcards like `image/*` into `.image/` when `resolvedAcceptedExtensions` is absent; `create.vue:692-706` treats transient `/api/isWritable` network errors as `canWrite = false` ("creation disabled"); `create.vue:173` hard-caps multi-read buttons at 5 (`Math.min(4, maxSecretReads - 1)`); `secret-display.vue:32,287,308` & `display-url.vue:153` re-render the unrevealed view if `secret === ""` with 0 files, swallow `/api/burn` failures without UI error feedback, and omit a `window.crypto.subtle` availability check in `computeSHA256`; `display-url.vue:192` calls `this.$refs.secretUrl.focus()` in `setTimeout` without null-checking unmount; `navbar.vue:121` calls `window.getTheme()` unguarded.

---

## 3. Concurrency, Performance & Resource Utilization Findings

1. **Global Exclusive Lock Serializing Argon2id Hashing (`pkg/auth/local.go:97-126`) — HIGH**
   - `AuthenticateBasic` acquires `la.lock.Lock()` (an exclusive write lock) and holds it across `VerifyPassword` (Argon2id with 64 MiB memory, 3 iterations). All concurrent authenticated requests serialize globally, turning login latency into a complete throughput bottleneck and self-DoS vector.
   - **Fix:** Check `os.Stat` / reload under lock if needed, copy the matching `UserRecord`, release the lock (`RUnlock`) *before* executing `VerifyPassword`.

2. **Background Goroutine & Ticker Leaks (`main.go:252`, `ratelimit.go:50`, `pkg/storage/memory/memory.go:33`) — MEDIUM**
   - `main.go` metrics ticker, `ipRateLimiter` cleanup ticker, and `memory` storage pruner spawn infinite goroutines with no `context.Context` or `Close()` / `Stop()` lifecycle.
   - `main.go` never closes `logFile` (`main.go:184`) or the `storage.Storage` backend (`sqlite`, `badger`, `redis`, `memory`) on shutdown (`server.Shutdown`). In `main.go:284`, `os.Exit(ExitNetworkError)` skips all defers.

3. **Unbounded `http.Server` Timeouts & Missing Limits (`main.go:243-247`) — MEDIUM**
   - `http.Server` only sets `ReadHeaderTimeout: time.Second` (very aggressive for high-latency TLS handshakes) while leaving `ReadTimeout`, `WriteTimeout`, `IdleTimeout`, and `MaxHeaderBytes` unset.

4. **Per-Request Allocations & Missing Caching (`helpers.go`, `api.go`, `src/components/secret-display.vue`) — MEDIUM**
   - `requestInSubnetList` (`helpers.go:40-50`) calls `net.ParseCIDR` on every `/metrics` request instead of pre-parsing at startup.
   - `gzipMiddleware` (`helpers.go:126-146`) allocates a fresh `gzip.NewWriter` per request (no `sync.Pool`), ignores `q=0` quality values in `Accept-Encoding`, lacks `Vary: Accept-Encoding`, compresses already-compressed `.woff2` fonts and tiny payloads, and fails to forward `http.Flusher` / `Unwrap() http.ResponseWriter`.
   - `ipRateLimiter.Allow` (`ratelimit.go:73`) allocates a new `[]time.Time` slice on every single request instead of pruning in-place or using a ring buffer.
   - `assetDelivery` (`main.go:369`) emits no `Cache-Control` or `ETag` headers for hashed/static assets (`app.js`, `app.css`, `.woff2`), forcing repeated transfers.
   - `secret-display.vue:236` calls `DOMPurify.addHook(...)` inside a `computed` property, leaking/stacking duplicate hooks on every reactive recomputation.
   - `secret-display.vue:442,488` leaks `URL.createObjectURL` blobs for attached files (`files`) and `secretContentBlobURL` on component unmount and secret burn.
   - `src/i18n.ts:5-7` parses `document.cookie` naively (`decodeURIComponent` without `try/catch`, `split("=")` truncating `=` in values).
   - `src/app.vue:144` calls `decodeURIComponent(window.location.hash)` without `try/catch`, crashing on malformed `%` sequences.

5. **Non-Deterministic CSP Header (`helpers.go:181-187`) — LOW**
   - `CSP.String()` iterates a `map[string][]string`, producing randomized directive ordering across responses.

6. **Cross-Platform (Windows & Linux) Gaps:**
   - **Windows file-locking & permissions:** `os.WriteFile(..., 0o600)` on `users.yaml` (`pkg/auth/local.go:185`) and attachments (`cmd/ots-cli/cmd_fetch.go:123`) does not restrict Windows NTFS ACLs. SQLite/BadgerDB handles remain open if `Close()` isn't wired into `main.go` shutdown.
   - **Windows path normalization:** Broken in `sqlite.New`, `badger.New`, and `ots-cli` `assembleDownloadFileName` (backslash vs slash handling).
   - **Fixed temp filenames:** `checkDirWritable` (`cmd/ots-cli/cmd_fetch.go:56`) uses `.ots-cli.tmp` (concurrent race), and `storeAttachment` (`cmd_fetch.go:110-123`) has a `Stat`-then-`WriteFile` TOCTOU race instead of `O_CREATE|O_EXCL`.
   - **OS-specific optimizations missing:**
     - Linux: `SO_REUSEPORT` / `TCP_NODELAY` / `KeepAliveConfig` tuning, `os.Root` (`Go 1.24+`) for safe overlay/download directory confinement, `fsync` on atomic directory renames.
     - Windows: `go-sqlite` file-handle release via `store.Close()` on `SIGINT`/`Ctrl+Break`, NTFS `O_EXCL` atomic creation, proper Windows drive-letter URI handling in `sqlite://` and `badger://`.
     - `ci/packager.sh:22` produces `.tgz` instead of `.zip` for Windows when `tar` is present in MSYS2/Linux build hosts.

---

## 4. Code Quality, Modularity, DRY, Dead Code & Dependencies

### 4.1 Dead Code, Unused Exports & Unimplemented Stubs

| Item | Location | Status / Issue |
| :--- | :--- | :--- |
| `DecodeBase64Pooled` & `byteBufferPool` | `helpers.go:203-234` | Never called anywhere outside unit tests (`helpers_test.go`, `base64opt_test.go`). |
| `HTPasswdConfig` & `"htpasswd"` | `pkg/auth/identity.go:63-81` | Config struct & docs exist, zero implementation. |
| `RBACEvaluator.IsFeatureAllowed` | `pkg/auth/rbac.go:61-80` | Resolved in Phase 9A — enforced via `EvaluateFeature` in `api.go` (`create`, `create_raw`, `attachments`). |
| `auth.GetUserIdentity` | `pkg/auth/middleware.go:104-109` | Implemented and never read by `api.go` (no audit attribution). |
| `client.CreateRawWithOpts` | `pkg/client/client.go:183-251` | Never used by `cmd/ots-cli`; ignores `opts.Reads`. |
| `client.Logger` | `pkg/client/client.go:53,71` | Global logger initialized and never logged to inside `pkg/client`. |
| `apiServer` type alias & `newAPI` | `api.go:57-59, 87-89` | Redundant legacy aliases kept alongside `APIServer` / `NewAPI`. |
| `maxBytesError` check in `handleCreate` | `api.go:148-154` | Unreachable dead code (no `MaxBytesReader` on `handleCreate`). |
| `len(payloadBytes) > MaxSecretSize` in `handleCreateRaw` | `api.go:277-281` | Unreachable dead code (`MaxBytesReader` already caps read at `maxReadSize`). |
| `extractOTSAttachedFilenames` (`OTS1`) | `api.go:428-451` | Dead security check; clients send encrypted `OTSMeta`, not plaintext `OTS1`. |
| `fixTooltip` in `qr-button.vue` | `src/components/qr-button.vue:89-96` | Defined method never called anywhere. |
| `src/ots-meta.js` vs `pkg/client/otsMeta.go` | Both files | `ots-meta.js` supports `message` & `messageFormat`, `otsMeta.go` lacks them. |

### 4.2 DRY Violations & Modularity Risks

1. **Duplicate UUID & Base64 & Password Generators:**
   - `GenerateUUID()` exists identically in `helpers.go:237` and `pkg/storage/storage.go:31`.
   - Base64 flexible decoding exists in `helpers.go:211`, `pkg/auth/local.go:227`, and `pkg/client/crypto.go:300`.
   - Password generation exists in `pkg/client/client.go:343` (biased), `cmd/ots-cli/cmd_user.go:84` (unbiased), `src/components/create.vue:609`, and `src/components/create.vue:721` (duplicated within the same component!).
2. **Duplicate URI Path Parsing:** `sqlite.New` and `badger.New` duplicate broken URI-to-filesystem-path parsing.
3. **Duplicate Storage-Cap & Rate-Limit Boilerplate:** `api.go` duplicates rate-limit checks, expiry parsing, and storage-cap checks across `handleCreate` (`gocognit = 48`) and `handleCreateRaw`.
4. **Duplicate Modal/Tab HTML Templates:** `src/components/message-modal.vue` (726 lines) repeats nearly identical tab markup and HTML/Markdown/JSON/Text builders 4 times.
5. **Global Mutable State:**
   - Server (`main.go`): package-level `cfg`, `cust`, `assets`, `indexTpl` make concurrent/parallel testing unsafe and couple HTTP handlers to process-wide globals.
   - Client SDK (`pkg/client`): package-level mutable `HTTPClient`, `RequestTimeout`, `PasswordLength`, `UserAgent`, `Logger` prevent safe concurrent per-call configuration; add `*WithContext` functions (matching upstream `da2eea3`) first, and only introduce an explicit `Client` struct if independent concurrent configurations are actually required.
   - Vue (`navbar.vue:117`): accesses `(this.$parent as any)?.customize` instead of props or `provide`/`inject`.
6. **Multi-Module Drift:** Root `go.mod`, `pkg/client/go.mod`, `pkg/customization/go.mod`, `pkg/tplfunc/go.mod`, `cmd/ots-cli/go.mod`, and `ci/translate/go.mod` are 6 separate Go modules without a `go.work` file. While root `go.mod` was updated via `go get -u ./...` (`golang.org/x/crypto v0.59.0`, `go-redis/v9 v9.24.1`, `prometheus/client_golang v1.25.0`, `sirupsen/logrus v1.10.2`), the 5 submodules remain behind on older versions (`x/crypto v0.54.0`/`v0.55.0`, `logrus v1.9.4`, `x/sys v0.47.0`, and stale local pseudo-version pins alongside mismatched `go` / `toolchain` directives). ([modules_update.sh](file:///e:/data/devel/build/code/public/ots/tools/modules_update.sh) provides automated topological sync across all modules.)

### 4.3 Deprecated, Unmaintained, or Problematic Libraries & APIs

- **`github.com/gorilla/mux v1.8.1`**: Minimal/maintenance mode; Go 1.22+ `net/http.ServeMux` natively supports method and path-parameter routing (`GET /api/get/{id}`), eliminating an external dependency.
- **`github.com/sirupsen/logrus`** (`v1.10.2` in root, `v1.9.4` in submodules): Officially in maintenance mode; Go stdlib `log/slog` provides zero-dependency structured text/JSON/NDJSON logging.
- **`github.com/mitchellh/hashstructure/v2`** (`ci/translate`): Archived/unmaintained repository.
- **`document.execCommand('copy')`** (`src/components/message-modal.vue:671`): Deprecated Web API fallback.
- **`X-Xss-Protection: 1; mode=block`** (`main.go:425`): Deprecated header (also fails `golangci-lint canonicalheader`); modern best practice is omitting it or setting `0` alongside strict CSP.
- **NPM Tooling Mismatch (`package.json`):** `typescript ~7.0.2` breaks `@typescript-eslint/* 8.67.0`; missing `tsconfig.json`; `eslint` fails completely.
- **Unimplemented/Drifted Docs:** `docs/AUDIT.md` specifies `pkg/audit` (`--log`, `--log-buffer-size`, `Storage.Type()`), which does not exist in code; `docs/openapi.yaml` lists HTTP `200` for `/create` (code returns `201`), `404` for `/burn/{id}` (code returns `200`), `reads` as query param (code reads JSON/form body), and `error: rate_limit_exceeded` (code returns random UUID). `docs/Dockerfile` copies `/src/ots/ots` instead of `testfiles/bin/ots`; `docs/k8s_example.yml` sets `memory: 32Mi` limit despite 115 MiB max secret size.
- **Systemd & Packaging Template Drift (`tools/ots.service`, `tools/ots.sysconfig`, `tools/ots-config.yaml`):** `ots.service` uses `/usr/sbin/ots` (vs. `build.json` `/usr/bin`), hardcodes `Wants=redis.service`, and passes brittle `${OTS_*}` CLI flags instead of letting `main.go` read native env vars directly; `ots.sysconfig` omits most `main.go` env vars (`CUSTOMIZE`, `LISTEN`, `LOG_FORMAT`, `LOG_REQUESTS`, `LOG_FILE_PATH`, `ENABLE_TLS`, `CERT_FILE`, `KEY_FILE`, `IAM_CONFIG`); `ots-config.yaml` documents only 12 of 24 `Customize` fields (omitting `appIconDark`, `customBannerHTML`, `disableDefaultExpiry`, `disableSearchIndex`, `disableReusabilityOverride`, `maxSecretReads`, `fileGroupsPath`, `maxSecretSize`, `metricsAllowedSubnets`, `rateLimitCreate`, `trustedProxies`, `footerLinks`) and carries stale notes claiming sizes aren't server-checked.

---

## 5. Granular Exit Code Architecture

Currently, exit codes are incomplete (`main.go` mixes `ExitConfigError`/`ExitStorageError`/`ExitNetworkError` with `logrus.Fatalf` returning `1`; `cmd/ots-cli` relies on brittle string matching over `err.Error()` and drops errors in `cmd_fetch.go`).

### Proposed Standardized Exit Code Table (Lean & Actionable)

| Code | Constant | Server (`ots`) Meaning | CLI (`ots-cli`) Meaning |
| :---: | :--- | :--- | :--- |
| `0` | `ExitSuccess` | Clean shutdown / `--version` | Operation completed cleanly |
| `1` | `ExitGeneralError` | Unexpected internal error | Unclassified runtime error |
| `2` | `ExitInvalidArgs` / `ExitConfigError` | Invalid CLI flags, YAML, or template error | Invalid CLI arguments, flags, or malformed URL |
| `3` | `ExitNetworkError` | Listener bind failure, TLS/HTTP serve failure | DNS, TCP dial, TLS handshake, or request timeout |
| `4` | `ExitStorageError` / `ExitSecretNotFound` | Storage backend init/health failure | `404` Secret not found, expired, or already burned |
| `5` | `ExitAuthError` / `ExitDecryptionFailed` | IAM config, users file, or auth init failure | `401`/`403` auth failure, wrong key, or GCM tag mismatch |
| `6` | `ExitFileIOError` | Log file open/write or TLS cert read failure | Local file I/O error (`--file-dir`, `--secret-from`, `users.yaml`) |
| `7` | `ExitQuotaOrRateLimit` | *(N/A)* | `429` Rate limit exceeded, `413` payload too large, or `507` storage full |

**Implementation Rule:** `pkg/client` and `pkg/auth` return **typed sentinel errors** (`ErrInvalidURL`, `ErrNetwork`, `ErrSecretNotFound`, `ErrUnauthorized`, `ErrForbidden`, `ErrRateLimited`, `ErrPayloadTooLarge`, `ErrStorageFull`, `ErrDecryptionFailed`) wrapped with `%w`, and `cmd/ots-cli` maps them cleanly via `errors.Is` / `errors.As` to exit codes `2..7` instead of `strings.Contains(err.Error(), ...)` (`ExitDecryptionFailed` / `ExitAuthError` share exit `5` on the CLI).

---

## 6. Prioritized Remediation & Phased Implementation Plan

### 6.1 Anti-Over-Engineering & YAGNI Guardrails

Both the existing codebase (6 separate Go modules, 5 storage engines, dead `sync.Pool` base64 helpers, unimplemented IAM/Audit stubs) and some `docs/*.md` roadmaps already suffer from over-engineering. To ensure remediation **reduces** complexity rather than adding it:
1. **Delete Before Abstracting:** Remove dead code (`DecodeBase64Pooled`, `OTS1` check, `HTPasswdConfig`, legacy aliases) instead of building wrappers around it.
2. **Boring, Local Fixes Over Frameworks:** Use a simple `Server` struct instead of a DI framework, defer `gorilla/mux` / `logrus` replacement until Phase 5 (optional), and avoid adding `fsnotify` watchers, custom Badger WAL streaming, or `pkg/audit` subsystems unless explicitly requested.
3. **Pragmatic Cross-Platform Fixes:** Fix real OS bugs (Windows SQLite/Badger URI parsing, `.woff2` `mime.AddExtensionType` for `FROM scratch`, `O_EXCL` atomic file writes, `os.OpenRoot` directory confinement, `Store.Close()` on shutdown) without speculative kernel/socket tuning (`SO_REUSEPORT`).
4. **Simple Storage Quota Accounting:** Prefer periodic/query-accurate byte tracking or atomic reservation paired with periodic reconciliation over complex cross-backend expiration callback frameworks.

### 6.2 Mandatory Go `1.27.x` Baseline & Latest-Dependency Policy

All 6 Go modules and container/CI build environments **require Go `1.27.x`** as the minimum toolchain without hard-pinning patch toolchains (use `go 1.27` without a restrictive `toolchain` lock and `golang:1.27-alpine` in Dockerfiles), and frontend dependencies in `package.json` should use unpinned caret (`^`) ranges at latest releases (relying on `pnpm-lock.yaml` for lockfile integrity rather than static pins). Both workflows are automated by [modules_update.sh](file:///e:/data/devel/build/code/public/ots/tools/modules_update.sh) (`--all | --go | --js`, `--dry-run`, `--verify`; also delegated to by `tools/ots_builder.sh --update-deps`). Remediation leverages these Go standard-library features across Phases 1–4:

| Go Stdlib Capability | Security / Performance / Simplicity Benefit | Target Scope & Phase |
| :--- | :--- | :--- |
| **`os.OpenRoot` / `os.Root`** | Kernel-enforced directory & symlink confinement (`..` escapes, symlinks escaping root, Windows `NUL`/`COM1` device names) | `--file-dir` in `cmd_fetch.go` (**Phase 1.6**); `OverlayFSPath` in `main.go` (**Phase 3.1**) |
| **`http.NewCrossOriginProtection()`** | Built-in stateless CSRF defense (`Sec-Fetch-Site` + `Origin` vs. `Host`) for mutating POST routes with zero allocations or tokens | Mutating `/api/create`, `/api/burn/{id}` in `main.go` / `api.go` (**Phase 3.1**) |
| **`crypto/pbkdf2` (`pbkdf2.Key`)** | Moves PBKDF2 key derivation into stdlib crypto, trimming third-party crypto dependency surface in `pkg/client` | `pkg/client/crypto.go` (**Phase 3.2**) |
| **`strings.SplitSeq`** | Zero-allocation iterator replacing slice-allocating `strings.Split` on hot request paths | `X-Forwarded-For` (`ratelimit.go`), `Accept-Encoding` (`helpers.go`), subnet/list parsing (**Phase 3.1**) |
| **`sync.WaitGroup.Go`** | Eliminates `Add(1)`/`Done()` tracking mistakes in lifecycle shutdown and concurrency stress harnesses | Background workers (`main.go`, **Phase 2.4**) & concurrency tests (**Phase 4.2**) |
| **`testing/synctest` & `t.Context()`** | Deterministic virtual-time concurrency & expiration testing without flaky `time.Sleep` waits under `-race` | `memory_test.go`, `ratelimit_test.go` (**Phase 4.2**) |

### Priority Classification
- **P0 (Critical / Immediate):** Security vulnerabilities, data-loss/corruption bugs, broken core flows, and broken builds/tests.
- **P1 (High):** Concurrency/locking bottlenecks, resource/memory leaks, cross-platform Windows/Linux path & OS fixes, exit-code reliability.
- **P2 (Medium):** Architecture/modularity refactoring, DRY consolidation, deprecated dependency replacement, caching/performance tuning.
- **P3 (Low):** Documentation alignment, frontend/Go test coverage expansion, lint cleanup (`golangci-lint`, `eslint`, `tsc`).

---

### Phased Implementation Plan & Checklist

#### Phase 1: P0 Security Fixes & Broken Core Flows
*Goal: Eliminate auth bypass, XSS, DoS, broken Redis/Vue/CLI core paths, and restore failing compilation/tests.*

- [x] **1.1 Auth Hardening (`pkg/auth/local.go`, `pkg/auth/middleware.go`, `pkg/auth/rbac.go`, `main.go`)**
  - [x] Reject authentication in `AuthenticateBasic` whenever `u.Hash == ""` or `u.Provider != "local"` (fail closed).
  - [x] Enforce strict provider matching between active connector (`forwardauth` vs `local`) and `UserRecord.Provider`.
  - [x] Fix `RBACEvaluator.IsProtectedEndpoint` prefix/segment matching so `/api/burn/{id}` and `/api/isWritable` respect configured RBAC rules accurately.
  - [x] Bound Argon2id `memory`, `iterations`, and `parallelism` in `VerifyPassword` to safe min/max limits to prevent OOM/CPU DoS.
  - [x] Replace `logrus.Fatalf` in `main.go:327,331,339` with proper error returns mapped to `ExitAuthError` (`5`) / `ExitConfigError` (`2`).
- [x] **1.2 Rate Limiter & Proxy Spoofing Fix (`ratelimit.go`, `pkg/customization/customize.go`)**
  - [x] Default `isTrusted` to `false` when `trustedProxies` is empty (add explicit opt-in flag only if needed, never trust `X-Forwarded-For` from the open internet by default).
  - [x] Parse `X-Forwarded-For` right-to-left, stripping only trusted proxy hops, and validate parsed result with `net.ParseIP` before inserting into rate-limiter maps.
- [x] **1.3 Request Size, Body Limits & Binary Payload Integrity (`api.go`)**
  - [x] Wrap `r.Body` with `http.MaxBytesReader(res, r.Body, maxBodySize)` in `handleCreate` so `http.MaxBytesError` is enforced before JSON/form decoding.
  - [x] Return `http.StatusRequestEntityTooLarge` (`413`) with `errorReasonSecretSize` when `http.MaxBytesError` triggers in both `handleCreate` and `handleCreateRaw`.
  - [x] Fix raw binary corruption between `handleCreateRaw` and `handleRead` (`api.go:338` encodes raw `[]byte` via `Secret: string(payloadBytes)` inside JSON, silently replacing non-UTF-8 bytes with `\uFFFD`).
- [x] **1.4 Redis Backend Fix (`pkg/storage/redis/redis.go`, `pkg/storage/redis/redis_test.go`)**
  - [x] Fix syntax in `luaReadAndDestroy` (add missing `end` statements).
  - [x] Store raw payload bytes directly or decode Base64 consistently between Go and Redis Lua so `ReadAndDestroy` returns exact uncorrupted bytes.
  - [x] Make `Purge(id)` atomic via a Lua `GETDEL`-equivalent script (`GET` + `DEL` inside Redis single-threaded execution).
  - [x] Pass `storageURL` from `factory.CreateStorageEngine` to `redis.New(storageURL)` with `REDIS_URL` fallback, and add `Ping()` verification on startup.
- [x] **1.5 Frontend Critical Bugs & XSS (`src/components/growarea.vue`, `create.vue`, `message-modal.vue`, `app.vue`)**
  - [x] Migrate `growarea.vue` to Vue 3 `v-model` (`modelValue` prop + `update:modelValue` emit) and update `secret-display.vue` `:model-value="secret"` accordingly.
  - [x] Sanitize `customize.customBannerHTML` in `create.vue` via `DOMPurify.sanitize`.
  - [x] Escape HTML / sanitize templates in `message-modal.vue` before `v-html` preview rendering, and validate URL schemes (`http:`/`https:`) in `app.vue` `footerLinks`.
  - [x] Replace `v-html="error"` in `app.vue` with safe text binding (`{{ error }}`) or sanitized HTML.
  - [x] Sanitize sender-supplied attachment filenames (`f.name`) in `secret-display.vue` `downloadBundle()` (strip `/`, `\`, `..` segments) before calling `zip.file(...)` to block Zip Slip archives.
- [x] **1.6 CLI Critical Fixes (`cmd/ots-cli/cmd_fetch.go`, `cmd_burn.go`)**
  - [x] Fix `cmd_fetch.go:81` to wrap and return the actual error (`fmt.Errorf("fetching secret: %w", err)`).
  - [x] Fix `assembleDownloadFileName` and `storeAttachment` to strip **both** `/` and `\` regardless of host OS, reject `..` / drive prefixes, and confine writes inside `--file-dir` via `os.OpenRoot` + `O_CREATE|O_EXCL|O_WRONLY` (`0o600`).
  - [x] Update `cmd_burn.go` to call `client.Burn(secretURL)` (with fallback option only if explicitly requested), redact URL `#key` fragments from `logrus` logs, and register `--user` / `--header` flags via shared flag helper.
  - [x] Suppress plaintext generated password stdout output in `cmd_user.go` when `--create-ots-link` is used (print only the OTS link).
- [x] **1.7 Fix Broken Existing Build/Tests (`pkg/tplfunc`, `pkg/customization`, `ci/translate`)**
  - [x] Fix `pkg/tplfunc/tplfunc_test.go:79` (`string(out)` in `assert.JSONEq`).
  - [x] Fix `pkg/customization/customize_test.go:47` (`int64(defaultMaxSecretSize)`).
  - [x] Unblock `ci/translate/translation.go:64` immediately (`if err != nil { return "", fmt.Errorf(...) } return ..., nil`) so `ci/translate` compiles/runs cleanly before Phase 3.4 removes `ToJSON()`.
- [x] **1.8 Go `1.27.x` Mandatory Toolchain & Module Synchronization (All 6 Modules)**
  - [x] Run [modules_update.sh](file:///e:/data/devel/build/code/public/ots/tools/modules_update.sh) (`bash ./tools/modules_update.sh --go` — sets `go 1.27` with `-toolchain=none` and executes `go get -u ./... && go mod tidy && go mod verify` plus `govulncheck` in topological order across all 6 Go modules: `pkg/customization`, `pkg/tplfunc`, `pkg/client`, `cmd/ots-cli`, `ci/translate`, and root), pulling latest security/dependency releases without stale pseudo-version or indirect pins.
  - [x] Update [Dockerfile](file:///e:/data/devel/build/code/public/ots/docs/Dockerfile) builder base image from `golang:1.26.5-alpine` to `golang:1.27-alpine` (matching the unpinned `go 1.27` directive in all 6 `go.mod` files).
  - [x] Cherry-pick upstream P1 fixes from `Luzifer/ots` post-`v1.21.9`: `2d6729f` (rejection-sampled `genPass` eliminating modulo bias) and `da2eea3` (context-aware `pkg/client` functions `CreateWithContext`, `FetchWithContext`, `SanityCheckWithContext`).
  - [x] Run `bash ./tools/modules_update.sh --go --verify` (`go vet ./...` and `go test ./...` across all 6 modules) once Phase 1.7 unblocks `pkg/tplfunc` and `pkg/customization`.

---

#### Phase 2: P1 Concurrency, Data Integrity, Resource Leaks & Cross-Platform Hardening
*Goal: Eliminate race conditions, memory/goroutine leaks, storage-cap drift, and Windows/Linux operational hazards.*

- [x] **2.1 Eliminate Lock Contention in Local Auth (`pkg/auth/local.go`)**
  - [x] Refactor `AuthenticateBasic` to reload/read user record under `RWMutex`, copy the `UserRecord`, release the lock, and execute Argon2id `VerifyPassword` lock-free.
  - [x] Add cross-platform file locking or reload retry for concurrent `users.yaml` updates.
- [x] **2.2 Fix `storageBytes` Drift, Underflow & TOCTOU (`api.go`, `pkg/storage/*`)**
  - [x] Replace ad-hoc `storageBytes` arithmetic in `api.go` with reservation/release semantics (`reserveStorage(n)` atomically using CAS loop before `store.Create`, rolling back on failure) and periodic/backend-accurate byte accounting (or expiration callback / SQL `SUM(LENGTH(payload))` / Badger/Memory byte tracking) so TTL expirations and restarts never drift or underflow below `0`.
- [x] **2.3 Harden Storage Backends & Lifecycle (`pkg/storage/*`, `main.go`)**
  - [x] Extend `storage.Storage` (or require `io.Closer`) with `Close() error` and invoke it during graceful shutdown in `main.go`, alongside closing `logFile`.
  - [x] **Memcached:** Check `s.client.Delete(id)` error (`ErrCacheMiss`) on final read to close the concurrent double-read race; convert TTLs `> 30 days` (`2592000s`) into Unix timestamps per Memcached protocol spec.
  - [x] **SQLite:** Fix URI path parsing (`file:` / Windows drive letters / relative paths); pass `PRAGMA`s and `_txlock=immediate` in the DSN so every pooled connection inherits them (or use `SetMaxOpenConns(1)` for writes); align `Count`/`ReadAndDestroy`/`Purge`/ticker expiration comparisons (`<= now` uniformly).
  - [x] **BadgerDB:** Fix URI path parsing; move `countTracker` updates *outside* `db.Update` closures (after commit succeeds); decrement `countTracker` on `Purge`; loop `RunValueLogGC(0.5)` until `ErrNoRewrite`; initialize `countTracker` from DB key scan at startup; retry on `ErrConflict`.
  - [x] **Memory:** Add `Close()` stopping `storePruneTimer`, filter expired entries in `Count()`, and enforce expiration checks in `Purge()`.
  - [x] **Expiration in `Purge()`, Storage Health & Factory (`sqlite`, `badger`, `api.go`, `factory.go`):** Ensure `Purge()` skips expired records cleanly; wire `/api/healthz` and `/api/isWritable` to real storage readiness/ping checks rather than static no-ops; handle multi-host `memcached://` and special-character `redis://` URIs in `factory.CreateStorageEngine`.
- [x] **2.4 Graceful Server Lifecycle & Goroutine Cleanup (`main.go`, `ratelimit.go`)**
  - [x] Pass shutdown `context.Context` to metrics ticker and `ipRateLimiter.Close()`, and track background goroutines cleanly via `sync.WaitGroup.Go` so tickers terminate cleanly.
  - [x] Configure `http.Server` timeouts (`ReadHeaderTimeout: 5s`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`, `MaxHeaderBytes`) appropriately for large attachment uploads.
  - [x] Ensure `ListenAndServe` errors trigger clean resource teardown before exiting (no bare `os.Exit` in goroutine skipping cleanup).
- [x] **2.5 Frontend State, Blob Memory & SHA-256 Fixes (`src/components/*`, `src/i18n.ts`, `src/app.vue`)**
  - [x] Ensure `createRunning` (`create.vue`) and `secretLoading` (`secret-display.vue`) always reset in `.finally()` / error paths.
  - [x] Delay `history.replaceState` in `secret-display.vue` until after fetch/decryption succeeds (or keep `#secretId` intact on wrong dual-channel passphrase), and cache `fetchedCiphertext` in component memory so a mistyped key in 2-phase mode can be retried locally without losing the already-burned secret.
  - [x] Use `Promise.all` when reading attachment `arrayBuffer()`s before clearing `secretLoading`.
  - [x] Revoke all `blobURL`s in `secret-display.vue` on `unmounted()` and `confirmBurnSecret()`, distinguish `secret === null` from empty secret reveal state, surface UI errors on failed `confirmBurnSecret()` (`secret-display.vue`, `display-url.vue`), and guard `window.crypto.subtle` availability in `computeSHA256()`.
  - [x] Fix `computeSHA256(item.bytes)` (pass `Uint8Array`, not `.buffer`).
  - [x] Move `DOMPurify.addHook` to module initialization (register once) instead of inside `computed` `renderedFormattedMessage`, and HTML-escape plain text before Markdown regex transforms.
  - [x] Wrap `decodeURIComponent` in `try/catch` in `src/app.vue` and `src/i18n.ts`; fix cookie `=` splitting in `src/i18n.ts`.
- [x] **2.6 Granular Exit Codes & Typed Client Errors (`pkg/client`, `cmd/ots-cli`, `main.go`)**
  - [x] Define typed sentinel errors in `pkg/client` (`ErrInvalidURL`, `ErrNetwork`, `ErrSecretNotFound`, `ErrUnauthorized`, `ErrForbidden`, `ErrRateLimited`, `ErrPayloadTooLarge`, `ErrStorageFull`, `ErrDecryptionFailed`, etc.).
  - [x] Map `errors.Is` / `errors.As` in `cmd/ots-cli/main.go` to the standardized exit code table (`0..7`), eliminating `strings.Contains` heuristics.
  - [x] Align `main.go` exit codes (`ExitConfigError`, `ExitStorageError`, `ExitNetworkError`, `ExitAuthError`, `ExitFileIOError`) and eliminate `template.Must` / `logrus.Fatalf` panics/exit-1s.
- [x] **2.7 Cross-Platform OS Fixes & Container Hardening (Windows & Linux)**
  - [x] Shared `parseStorageURIPath` helper handling `file://`, Windows drive letters (`C:\...`, `/C:/...`), and relative `./` paths cleanly.
  - [x] Register `.woff2` (`font/woff2`) via `mime.AddExtensionType` at startup so `FROM scratch` containers serve fonts cleanly under `X-Content-Type-Options: nosniff`.
  - [x] Use `os.CreateTemp` in `checkDirWritable` (`cmd_fetch.go`) and `O_CREATE|O_EXCL` for attachment writes.
  - [x] Return explicit `403 Forbidden` when `/metrics` subnet check fails, and validate/trim `Customize` fields (`MaxSecretSize >= 0`, `RateLimitCreate >= 0`, `TrustedProxies`, `MetricsAllowedSubnets`).
  - [x] Windows/Linux packaging: ensure clean DB handle close on shutdown and configure `ci/packager.sh` to emit `.zip` for `windows/*` targets.

---

#### Phase 3: P2 Simplification, DRY Consolidation & Maintainability
*Goal: Remove dead code/over-engineering, eliminate duplication, and fix remaining edge-case inconsistencies.*

- [x] **3.1 Server Simplification & Cleanup (`main.go`, `api.go`, `helpers.go`, `ratelimit.go`, `pkg/metrics`, `pkg/auth`)**
  - [x] Encapsulate package globals (`cfg`, `cust`, `assets`, `indexTpl`) into a simple `Server` struct for clean testing without a DI framework.
  - [x] Extract shared `enforceRateLimit`, `checkStorageQuota`, and `parseExpiryOverride` helpers; enforce `DisableExpiryOverride` in `handleCreateRaw`; validate invalid `reads` in form-urlencoded `handleCreate`; keep `handleBurn` idempotent `200 OK` (and align `docs/openapi.yaml` to `200` in Phase 4.1); serialize JSON into a buffer before `WriteHeader` in `jsonResponse`.
  - [x] Validate `cust.OverlayFSPath` at startup and serve overlays through `os.OpenRoot(cust.OverlayFSPath).FS()` for symlink-safe directory confinement; log or surface reload errors in `LocalAuthenticator` instead of discarding `_ = la.loadUsersLocked()`; switch `pkg/metrics.New()` to an injectable/isolated `prometheus.Registry` with pointer receivers on `Collector`.
  - [x] **Prune & Deduplicate:** Remove unused `DecodeBase64Pooled`/`byteBufferPool`, `extractOTSAttachedFilenames` (`OTS1`), `apiServer`/`newAPI` aliases, and unused `HTPasswdConfig` / `IsFeatureAllowed` stubs (or wire `IsFeatureAllowed` only if desired); deduplicate `GenerateUUID()` across `helpers.go` and `pkg/storage/storage.go` and fail closed on `crypto/rand` error instead of falling back to `time.Now().UnixNano()`.
  - [x] Wrap HTTP routes with Go's stdlib `http.NewCrossOriginProtection()` for CSRF protection on browser state-changing endpoints; pre-compile `MetricsAllowedSubnets` into `[]*net.IPNet` at startup; sort directives in `CSP.String()` for deterministic headers.
  - [x] Add `Vary: Accept-Encoding` and `sync.Pool` for `*gzip.Writer` in `gzipMiddleware` (skipping `.woff2` / already-compressed assets), `Cache-Control` on static assets in `assetDelivery`, zero-alloc `strings.SplitSeq` in hot header/IP/subnet parsers (`ratelimit.go`, `helpers.go`), and in-place timestamp filtering in `ipRateLimiter.Allow`.
- [x] **3.2 Client SDK & CLI Alignment (`pkg/client`, `cmd/ots-cli`)**
  - [x] Deduplicate `CreateWithOpts` and `CreateRawWithOpts` via a shared request helper; ensure `/api/create/raw` rejects `Reads > 1` or handles it consistently.
  - [x] Move `--user` and `--header` flags to `rootCmd.PersistentFlags()` so `fetch`, `burn`, and `info` authenticate cleanly; add `--key` on `cmd_fetch.go` for 2-phase decryption and `--raw` on `cmd_create.go` (or remove unused `CreateRawWithOpts`).
  - [x] Fix `Burn()` to use `u.JoinPath(".", "api", "burn", url.PathEscape(secretID))` and clear `RawQuery`.
  - [x] Fix `genPass()` modulo bias using the same unbiased `crypto/rand` helper shared with `cmd/ots-cli`.
  - [x] Expose `maxSecretSize` in `/api/settings` so `SanityCheck` and Vue `create.vue` enforce accurate per-secret limits.
  - [x] Sync `OTSMeta` Go struct (`pkg/client/otsMeta.go`) with JS (`src/ots-meta.js`) for `message`/`messageFormat`; fix `cmd_create.go` (`--no-trim` / preserve secret whitespace, larger scanner buffer) and `cmd_user.go` (`--users-file` default & `--provider` validation).
  - [x] Switch `pkg/client/crypto.go` PBKDF2 derivation to stdlib `crypto/pbkdf2` (`pbkdf2.Key`), make `openSSLMD5KDF` opt-in (`AllowLegacyMD5`), and zero key/IV byte slices (`EncryptOpenSSL`, `DecryptOpenSSL`, `DecryptGCM`).
- [x] **3.3 Frontend Cleanup & Enterprise UI/UX Polish (`src/components/*`, `src/app.vue`, `src/style.scss`, `frontend/index.html`)**
  - [x] Pass `customize` via props/`provide` instead of `(this.$parent as any)` in `navbar.vue`, guard `window.getTheme?.()`, cap corporate `<img :src="appIcon">` dimensions (`max-height: 28px`), and add an optional language selector if multiple locales are compiled.
  - [x] Deduplicate `generateCustomPassphrase` in `create.vue`, fix `isAcceptedBy` MIME wildcard fallback (`image/*`) alongside `resolvedAcceptedExtensions`, distinguish transient `/api/isWritable` network errors from permission denial, allow `maxSecretReads > 5` selection cleanly, and use `mustToJson` for `window.version` in `frontend/index.html:56`.
  - [x] Apply lean enterprise UI ergonomics (`create.vue`, `display-url.vue`, `secret-display.vue`, `app.vue`, `style.scss`): center vault container (`max-width: 860px`), replace full-width crypto callout/extension pill flood with concise single-line summary + collapsible list, add drag-and-drop file dropzone + quota indicator + optional input-masking toggle in `create.vue`, switch post-create `display-url.vue` to a 2-tab delivery view (Split-Channel vs Single Link) with separated Burn footer action, mask `#decryptionKeyInput` (`type="password"` toggle + `@keyup.enter`) in `secret-display.vue`, and fix dark/light contrast tokens (`bg-body-tertiary text-body`, removing hardcoded `bg-dark` / `text-dark`).
  - [x] Guard `this.$refs.secretUrl?.focus()` in `display-url.vue:192`; simplify `message-modal.vue` tabs using a data-driven array and add Tier A `mailto:` delivery action; remove dead `fixTooltip` in `qr-button.vue`.
- [x] **3.4 Workspace Alignment & Frontend Tooling**
  - [x] Add a root `go.work` file (or evaluate consolidating internal `pkg/*` modules) to keep the 6 Go modules permanently synchronized.
  - [x] Apply upstream `Luzifer/ots` `cae98e7` (`ci/translate` switching to `pkg/tplfunc` — superseding/deleting `translation.ToJSON()` fixed in Phase 1.7 — and omitting `<100%` translations) and run [modules_update.sh](file:///e:/data/devel/build/code/public/ots/tools/modules_update.sh) (`bash ./tools/modules_update.sh --js --verify`: unpinned `^` caret ranges + `pnpm up --latest` in `package.json`: `vue`, `vue-router`, `vue-i18n`, `@vitejs/plugin-vue`, `@vue/test-utils`, `vue-eslint-parser`, `eslint-plugin-vue`, `@playwright/test`, `bootstrap`, `dompurify`, `jszip`, `eslint`/`@typescript-eslint`/`vitest`/`jsdom`), resolve `@typescript-eslint`'s `typescript <6.1.0` constraint cleanly (either `^6.0` range or `oxlint`/`vue-tsc`), add `tsconfig.json`, configure `.oxlintignore`, and rebuild `frontend/app.js`.

---

#### Phase 4: P3 Documentation Alignment, Linter Compliance & Test Coverage
*Goal: Bring docs, linters, and automated tests to production-grade parity.*

- [x] **4.1 Documentation & Deployment Fixes**
  - [x] Align `docs/openapi.yaml` with actual endpoints (`201` on `/create`, `200` on `/burn/{id}`, `reads` in body, `err_id` UUID error schema).
  - [x] Reconcile `docs/AUDIT.md`, `docs/AUTH.md`, `docs/LOGIN_FORM_LOCALAUTH.md`, `docs/BASE64OPT.md`, `docs/OTSMeta-format.md`, and `docs/IMPROVEMENTS.md` to clearly distinguish implemented behavior from proposed/deferred roadmaps and remove broken CLI/code snippets.
  - [x] Fix `docs/Dockerfile` builder image (`golang:1.27-alpine`) and binary copy path (`testfiles/bin/ots`), and update `docs/k8s_example.yml` container memory limit (`>= 256Mi` for default secret sizes).
  - [x] Review & align deployment templates ([ots.service](file:///e:/data/devel/build/code/public/ots/tools/ots.service), [ots.sysconfig](file:///e:/data/devel/build/code/public/ots/tools/ots.sysconfig), [ots-config.yaml](file:///e:/data/devel/build/code/public/ots/tools/ots-config.yaml)):
    - Update `tools/ots.service` (`/usr/bin/ots`, use native `main.go` env vars rather than fragile `${OTS_*}` CLI expansion, make `redis.service` optional, harden systemd directives + document `ReadWritePaths` for logs/SQLite/Badger).
    - Expand `tools/ots.sysconfig` as the complete environment reference (`LISTEN`, `STORAGE_TYPE`, `CUSTOMIZE`, `IAM_CONFIG`, `SECRET_EXPIRY`, `LOG_LEVEL`, `LOG_FORMAT`, `LOG_REQUESTS`, `LOG_FILE_PATH`, `ENABLE_TLS`, `CERT_FILE`, `KEY_FILE`, `REDIS_URL`, `REDIS_KEY`, plus `ots-cli` vars `OTS_INSTANCE` / `OTS_CLIENT_TIMEOUT`).
    - Expand `tools/ots-config.yaml` to document all 24 `Customize` fields (`appIconDark`, `customBannerHTML`, `disableDefaultExpiry`, `disableSearchIndex`, `disableReusabilityOverride`, `maxSecretReads`, `fileGroupsPath`, `maxSecretSize`, `metricsAllowedSubnets`, `rateLimitCreate`, `trustedProxies`, `footerLinks`) and correct stale server-enforcement comments.
- [x] **4.2 Test Coverage & E2E Suite Overhaul**
  - [x] **Full-Router & Subprocess CLI E2E (`production_e2e_test.go`, `cmd/ots-cli/cli_e2e_test.go`):** Run real `setupHTTPHandler()` + compiled `ots` and `ots-cli` binaries against each other (instead of raw `mux.NewRouter()` stubs or direct `client.*` calls) to test rate limiting (`429`), default XFF anti-spoofing, `POST /api/create` `413` `MaxBytesReader`, `/metrics` `403`, `.woff2`/`nosniff`/`CSP`/`Referrer-Policy`/`CrossOriginProtection` headers, raw non-UTF-8 `\x00`/`\xff` binary payloads, form-urlencoded creation, CLI exit codes `0..7`, `--user`/`--header`/`--key`/`--file-dir`/`--secret-from`/STDIN, `user add --create-ots-link`, and real `ots-cli burn` on multi-read secrets.
  - [x] **Auth & Security Regression E2E (`pkg/auth`, `production_e2e_test.go`, `cmd/ots-cli`):** Test empty-hash Basic Auth rejection, cross-provider (`forwardauth` vs `local`) rejection, untrusted-source `ForwardAuth` spoofing rejection, disabled users, `/api/burn/{id}` & `/api/isWritable` RBAC enforcement, full Traefik -> Authelia -> OTS proxy chain (utilizing Docker inside WSL via `wsl.exe` on Windows and native Docker on Linux using `tests/docker-compose.authelia.yml`), and fix `write-attachment_test.go` to assert `"outside.txt"` for Windows backslash paths on Linux too.
  - [x] **All 5 Backends & Concurrency Stress (`-race` + `testing/synctest`):** Expand `TestAllFiveStorageBackendsLiveE2E` to test all 5 stores (disk-backed SQLite/Badger across restarts + real Redis/Valkey Lua via `miniredis`/container + Memcached), add `-race` / `testing/synctest` / `t.Context()` / `sync.WaitGroup.Go` concurrency stress tests (`Memory`, `ipRateLimiter`, `Memcached` final-read & >30d TTL, `SQLite`, `BadgerDB`, `LocalAuthenticator` parallel logins, `APIServer.storageBytes` TTL reclamation), and fix `TestProductionMaxAttachmentBoundaryE2E` timeout / `RequestTimeout` default.
  - [x] **Frontend Unit & Full Browser E2E (`src/*.test.ts`, `tests/playwright.config.ts`, `tests/ui/e2e/`):** Add Vitest unit tests for `create.vue`, `secret-display.vue`, `growarea.vue` (`v-model`), `display-url.vue`, `crypto.ts`, and `ots-meta.js`. Rebuild `frontend/app.js` cleanly before Playwright (`reuseExistingServer: !process.env.CI`) and expand browser E2E to cover: 1-phase & 2-phase (including wrong-key retry + cached ciphertext), file attachments + `JSZip`/`SHA256SUMS` bundle + Zip Slip sanitization, formatted sender notes + DOM XSS sanitization, multi-read & burn flows, expiry/passphrase/themes/errors/`401` auth UX, and **CLI ↔ Browser cross-decryption**.
- [x] **4.3 Zero-Warning Lint & Type-Check Gate**
  - [x] Resolve all remaining `golangci-lint` issues across root, `cmd/ots-cli`, `pkg/client`, `pkg/customization`, `pkg/tplfunc`, and `ci/translate`.
  - [x] Gate CI on `go test -race ./...`, `golangci-lint`, `tsc --noEmit`, `eslint src`, `oxlint`, `vitest`, and `playwright`.

---

#### Phase 5: Optional Stdlib Modernization (`net/http.ServeMux` & `log/slog`)
*Goal: Eliminate the last two maintenance-mode Go dependencies once Phases 1–4 tests and CI gates are green (note: minor breaking change to exported `APIServer.Register` and `client.Logger` signatures).*

- [x] **5.1 Migrate HTTP Routing to Stdlib `net/http.ServeMux` (`main.go`, `api.go`, root `*_test.go`)**
  - [x] Replace `mux.NewRouter()` and `APIServer.Register(r *mux.Router)` with `http.NewServeMux()` method+path patterns (`"GET /api/get/{id}"`, `"POST /api/create/raw"`, `r.PathValue("id")`).
  - [x] Replace `/metrics` `mux.MatcherFunc` with explicit middleware returning `403 Forbidden` cleanly and route static fallback cleanly without method-matching collisions.
  - [x] Remove `github.com/gorilla/mux` from root `go.mod` / `go.sum`.
- [x] **5.2 Migrate Logging to Stdlib `log/slog` (All 6 Go Modules)**
  - [x] Replace `sirupsen/logrus` with `log/slog` (`TextHandler` / `JSONHandler` matching `--log-format` & `--log-level`) across server, `pkg/*`, `cmd/ots-cli`, and `ci/translate`, passing injected `*slog.Logger` (and `slog.DiscardHandler` in quiet CLI/tests) instead of global logger state.
  - [x] Remove `github.com/sirupsen/logrus` from all `go.mod` / `go.sum` files and verify `go test -race ./...` + `golangci-lint` across every module.

#### Phases 6–9: Section 7 Remediation Roadmap *(High-Performance, Zero-Legacy)*
*Goal: Eliminate legacy crypto/encoding bottlenecks for maximum throughput and memory efficiency, preserve SQLite/Badger for single-node & Active-Standby HA, and deliver Section 7 enterprise audit, login, and HA capabilities.*

- [x] **Phase 6 — High-Speed Binary Wire Protocol, Crypto & Storage (`v1.50.x`)**
  - [x] **6.1 `OTSGCM2` Crypto & Zero-Legacy Pruning (`pkg/client/crypto.go`, `src/crypto.ts`):** Replace PBKDF2-300k with 1-pass **HKDF-SHA256** (`info: "ots-gcm-v2"`), bind the 35-byte `"OTSGCM2" || salt || nonce` header via AES-GCM **AAD**, return raw binary bytes (zero Base64), and remove legacy OpenSSL `Salted__` CBC + MD5 code (`AllowLegacyMD5`).
  - [x] **6.2 Zero-Base64 `OTSM2` Binary Envelope (`pkg/client/otsMeta.go`, `src/ots-meta.js`):** Replace JSON+Base64 attachment serialization with a contiguous pre-sized length-prefixed binary container (`OTSM2`) shared across Go and JS; switch `RawURLEncoding` session/secret keys where applicable.
  - [x] **6.3 Pure Binary HTTP & Storage Framing (`api.go`, `pkg/client/client.go`, `src/components/{create,secret-display}.vue`, `pkg/storage/{redis,memcached}`):** Route SPA and Go CLI/SDK creates and reads (`Accept: application/octet-stream`) directly through binary HTTP (`/api/create/raw` supporting `reads` & returning `expires_at`), replace JSON+Base64 storage wrappers in Redis (Lua binary unpack, zero `cjson`) and Memcached with a compact 5-byte binary header, and keep JSON `/api/create` + `/api/get/{id}` text fallback clean.
  - [x] **6.4 Remaining Spec Sync & UI Polish (`docs/`, `create.vue`):** Update `AES-256-GCM.md`, `BASE64OPT.md`, `OTSMeta-format.md`, and `UI.md`; render segmented expiry pills when `expiryChoices.length <= 5` (`<select>` fallback otherwise); keep pre-reveal countdown intentionally omitted (no ID/TTL probe oracle).
  - [x] **6.5 Prune Client Base64/JSON Shims & Redundant Binary Flags (`pkg/client/`, `cmd/ots-cli/`, `src/`, `package.json`):** Keep REST JSON/form endpoints (`POST /api/create`, `GET /api/get/{id}` JSON) on `api.go` for `curl`/Ansible/OpenAPI compatibility while removing client Base64/JSON fallbacks (`decodeBase64Flexible`, `FetchWithKeyContext` JSON branch, `src/crypto.ts` `enc`/`dec`, `src/ots-meta.js` `serialize()`), uninstalling `base64-js`, and removing `CreateRawWithOpts*` and the redundant `--raw` CLI flag.
- [x] **Phase 7 — Non-Blocking Enterprise NDJSON Audit Pipeline (`AUDIT.md`, `pkg/audit`)**
  - [x] Add `Storage.Type() string` across all 5 backends and implement async buffered `pkg/audit` writer (`--log`, `--log-buffer-size`, `OTS_AUDIT_LOG`) integrated with server `log/slog` lifecycle and graceful shutdown drain.
  - [x] Export `ots_audit_events_dropped_total` Prometheus counter, support optional `--audit-fail-closed`, and emit `secret_created` (`201`), `secret_accessed`, `secret_burned`, `secret_burn_failed`, `auth_success`, `auth_failure`, and `authz_denied` (`403`).
- [x] **Phase 8 — Local Auth Login UI, Opaque Session Store & CLI Hardening (`LOGIN_FORM_LOCALAUTH.md`, `AUTH.md`)**
  - [x] Implement `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/logout` with stateful CSPRNG opaque `SessionStore` (in-memory TTL + Redis `SET` backend), `HttpOnly; SameSite=Lax` cookies with `Secure` gated on TLS/`X-Forwarded-Proto`, `CrossOriginProtection` CSRF safety, dual IP+username rate limiting, and non-breaking `/api/settings` additive fields while keeping HTTP Basic Auth working for CLI.
  - [x] Add `login-modal.vue`, reactive session state, and `create.vue` lock overlay; add `ots-cli user hash-password` (`golang.org/x/term`), file locking on `SaveUsers`, and keep reliable `mtime` reload (instead of `fsnotify`).
- [x] **Phase 9 — Enterprise IAM Federation & Production HA (`AUTH.md`, `IMPROVEMENTS.md`)**
  - [x] **9A:** `OIDC` (PKCE + Bearer JWKS) connector + `tools/ots_builder.sh --with-authelia`, dual-tier per-user rate limits (`--user-rate-limit` / `policy.userRateLimit`), and `IsFeatureAllowed` / `EvaluateFeature` enforcement.
  - [x] **9B:** Preserved `sqlite://` and `badger://` cleanly for single-node and **Active-Standby HA** (replicated RWO block volume failover with SQLite WAL `PRAGMA wal_checkpoint(TRUNCATE)` and BadgerDB `Sync()` on `Close()` + `Ping()` readiness); added **Redis Sentinel** (`redis+sentinel://`, `REDIS_MASTER_NAME`/`REDIS_SENTINEL_ADDRS`) and **Redis Cluster** (`redis+cluster://`, `ForEachMaster` `Count()`) with `redis.UniversalClient` across secret storage, `RedisSessionStore`, and `redisOIDCTxStore` for **Active-Active Multi-Node HA** (omitting `s3://`, LiteFS FUSE, and Badger WAL streaming).
  - [x] **9C:** Outbound HMAC-SHA256 audit webhooks (`pkg/notify/webhook.go`), HMAC-signed Read Receipts (`pkg/notify/receipts.go`, `/api/receipt/status`), strictly **Dual-Channel (`#secret_id` only)** TLS-enforced SMTP notifications (`pkg/notify/smtp.go`, `/api/notify/email`), and RBAC-gated `/admin` Web UI, `/api/admin/*` API (`api_admin.go`, `storage.HashPurger`), and `ots-cli admin` commands (`stats`, `audit`, `purge`, `users`).

---

## 7. Documentation Audit (`docs/*.md`) — Implementation State & Design/Engineering Critique

A cross-audit of all specifications in `docs/*.md` against the actual codebase shows significant **specification-to-code drift**, unimplemented blueprints marked or framed as approved specs, and several design/engineering flaws in the documents themselves.

### 7.1 Implementation State Matrix (`docs/*.md` vs. `v1.50.8+` Codebase)

| Document | Claimed Status / Target | Actual Code State | Implemented | Pending / Design Target (Phase 9) |
| :--- | :--- | :--- | :--- | :--- |
| [AES-256-GCM.md](AES-256-GCM.md) | Implemented Spec | **100% Implemented (Phase 6)** | Zero-legacy `OTSGCM2` (1-pass HKDF-SHA256 + 35B header AAD) in `pkg/client/crypto.go` & `src/crypto.ts`; removed `Salted__`/CBC/MD5/`OTSGCM1`. | Completed. |
| [BASE64OPT.md](BASE64OPT.md) | Implemented Spec | **100% Implemented (Phase 6)** | `Storage` `[]byte`, SQLite BLOB+WAL, Badger ZSTD, binary `OTSM2\x02`, pure binary `/api/create/raw` + `handleRead`, shared 5-byte binary framing on Redis & Memcached. | Completed. |
| [AUTH.md](AUTH.md) | Architecture Spec v1.1.0 | **Local, ForwardAuth & OIDC Done (Phase 9A)** | Two-file `iam.yaml` + `users.yaml`, `ForwardAuth`, `LocalAuthenticator` (`mtime`+size reload, `SaveUsers`/`UpdateUsers` file lock, dummy-hash timing guard), `OIDC` PKCE (`/api/auth/oidc/{login,callback}`, Redis HA `OIDCTxStore`, clamped session TTL) + Bearer JWKS, `SessionStore` cookies + Basic Auth + dual login backoff + `CrossOriginProtection`, `RBACEvaluator` (`EvaluateFeature` + `featurePolicies` + `MaxSizeBytes`), dual-tier per-user create rate limit (`userRateLimit`), `ots-cli user add/list/disable/delete/hash-password`. | `LDAP` connector (optional future phase). |
| [LOGIN_FORM_LOCALAUTH.md](LOGIN_FORM_LOCALAUTH.md) | Implemented Spec v1.1.0 | **100% Implemented (Phase 8)** | `/api/auth/{login,me,logout}`, opaque `SessionStore` (Memory + Redis `SET`), dynamic `Secure` `HttpOnly; SameSite=Lax` cookies, CSRF, dual IP+account backoff, additive `/api/settings`, `login-modal.vue`, lock overlay. | Completed (HTTP Basic Auth kept for CLI). |
| [AUDIT.md](AUDIT.md) | Implemented Spec v1.1.0 | **100% Implemented (Phase 7 + 9C)** | `pkg/audit`, `Storage.Type()` across 5 backends, async NDJSON writer + shutdown drain, `ots_audit_events_dropped_total`, `--audit-fail-closed` + rollback, lifecycle/login/logout schemas plus `notification_sent` and `admin_action` events & webhook fanout. | Completed. |
| [UI.md](UI.md) | Implemented Spec | **100% Implemented (Phase 6.4)** | GitHub link, CSPRNG key + Gen Pass + strength meter, copy feedback, Zip+SHA256+`.txt`, Burn modal, QR, `Ctrl+Enter`, Copy Rich HTML, Raw toggle, segmented expiry pills (`<= 5` choices), `growarea` & `message-modal` XSS fixed. | Completed (pre-reveal countdown intentionally excluded). |
| [OTSMeta-format.md](OTSMeta-format.md) | Format Reference | **100% Synced (`OTSM2` / `OTSGCM2`, Phase 6)** | `OTSM2\x02` binary container & `OTSGCM2` AEAD header specification synced across Go SDK, CLI, and TypeScript WebCrypto. | Completed. |
| [IMPROVEMENTS.md](IMPROVEMENTS.md) | Phases 1–5 Roadmap | **Phases 1–5 / 9A–9C Completed** | File groups, `robots.txt`, UI polish, expiry UI, rate limiter, storage caps, dual-channel, >64MB crypto, `trustedProxies`, sharded limiter, exit codes, `--with-authelia`, Redis Sentinel/Cluster HA, Active-Standby SQLite/Badger failover, HMAC webhooks, Read Receipts, key-free Dual-Channel SMTP, and RBAC `/admin` API/UI/`ots-cli admin`. | `s3://`, LiteFS FUSE, and Badger WAL streaming intentionally omitted. |
| [History.md](History.md) | Upstream Changelog | **Historical** | Covers upstream `0.1.0`–`1.21.9`. | Keep upstream-only; fork releases tracked in [CHANGELOG.md](../CHANGELOG.md). |

---

### 7.2 Critical Design & Engineering Review of `docs/*.md`

1. **Cryptographic & Protocol Errors (`AES-256-GCM.md`, `OTSMeta-format.md`, `BASE64OPT.md`)**
   - **False OpenSSL CLI Commands (`OTSMeta-format.md:9,57`):** Documents `openssl enc -aes-256-gcm -pbkdf2 ...` to decrypt OTS payloads. In reality, OpenSSL `enc` explicitly rejects AEAD ciphers (`enc: AEAD ciphers not supported`), and OTS's `OTSGCM1` binary layout is incompatible with OpenSSL's `Salted__` format.
   - **PBKDF2 on High-Entropy CSPRNG Keys vs. User Passphrases (`AES-256-GCM.md`):** Running 300,000 PBKDF2 iterations is critical for low-entropy human passphrases, yet adds unnecessary latency on 190.5-bit CSPRNG machine keys (especially noticeable in `pkg/client` tests and mobile browsers), while failing to authenticate the `OTSGCM1` header via GCM AAD (`gcm.Seal(..., header)`).
   - **MD5 Fallback Risk (`AES-256-GCM.md:71-72`):** Defaulting unrecognized cipher headers to a legacy MD5 KDF CBC parser introduces silent downgrade exposure and doubles CPU cost on invalid keys.
   - **Broken Blueprints in `BASE64OPT.md`:**
     - Line 92 (`redis.go` blueprint) invokes `GET` (string key) followed by `HINCRBY` (hash key) on the same `KEYS[1]`, which fails in Redis with `WRONGTYPE`.
     - Line 164 (`base64UrlEncode` JS blueprint) uses `btoa(String.fromCharCode(...new Uint8Array(buffer)))`, which crashes with `RangeError: Maximum call stack size exceeded` on files `> ~64 KB` — directly contradicting the >64 MiB optimization in `IMPROVEMENTS.md`.
     - Lines 249-276 (`handleCreateRaw` blueprint) return `"id"` and `"secret_url"` (breaking the API contract's `"secret_id"`), and `api.go` returns raw `[]byte` inside a JSON `string`, which corrupts arbitrary binary payloads that are not valid UTF-8.

2. **Authentication & Session Design Flaws (`AUTH.md`, `LOGIN_FORM_LOCALAUTH.md`)** *(Resolved in Phases 8–9A)*
   - **Internal Spec Contradictions (`AUTH.md`):** Section 3 introduces a Two-File Architecture (`iam.yaml` + `users.yaml`), but Section 4 still specifies `localUsers:` inside `iam.yaml`, Section 7 uses `--iam-file` on `list/disable/delete` while `add` uses `--users-file`, and Section 3B contains broken YAML/Markdown code fences (lines 170-193) and duplicate `## 9.` section numbering.
   - **Stateless vs. Stateful Session Omission (`LOGIN_FORM_LOCALAUTH.md`):** Specifies `POST /api/auth/login` + `POST /api/auth/logout` with `ots_session` cookies, but never defines server-side session storage (in-memory vs. Redis for HA revocation) or CSRF tokens for `application/x-www-form-urlencoded` `/api/create`. Requiring `Secure` unconditionally on `Set-Cookie` breaks local `http://127.0.0.1:3000` setups unless gated on TLS/`X-Forwarded-Proto`.
   - **Rate-Limit Bypass in Login Spec (`LOGIN_FORM_LOCALAUTH.md:189`):** Limiting `/api/auth/login` solely by IP ("5 attempts per 15 minutes") enables distributed/IPv6 brute force and NAT lockouts; requires per-account + IP rate limiting/backoff.
   - **API Schema Divergence (`LOGIN_FORM_LOCALAUTH.md:79-86`):** Proposes changing `/api/settings` fields (`maxAttachmentSizeBytes`, `defaultExpirySeconds`) incompatibly with `customization.Customize`.

3. **Compliance & Audit Pipeline Risks (`AUDIT.md`)**
   - **Silent Event Drops (`AUDIT.md:175`):** Dropping audit events silently when the 10,000-event buffer fills—without an exported Prometheus drop counter (`ots_audit_events_dropped_total`), stderr alert, or configurable `fail_closed` mode—undermines SOC 2 / HIPAA / PCI-DSS non-repudiation guarantees.
   - **Missing Shutdown Drain & Lifecycle Events:** Omits graceful channel drain on `SIGTERM`/`SIGINT` and lacks event schemas for `secret_burned` (`/api/burn/{id}`), `auth_success`, and `authz_denied` (HTTP `403`).
   - **Minor Defects:** Broken closing Markdown fence at line 208; Sample Event 1 states `status_code: 200` on `POST /api/create` (actual code returns `201`).

4. **Architectural Contradictions in Roadmap (`IMPROVEMENTS.md` Phases 4–5)**
   - **Zero-Knowledge Breach in Phase 4 "Full Link Mode" SMTP (`IMPROVEMENTS.md:233`):** Relaying the full `#URL_FRAGMENT` decryption key through OTS's backend SMTP pipeline violates zero-knowledge security (exposing keys in backend RAM, mail relay queues, bounce emails, and SMTP logs). Only Dual-Channel mode (server emails `#secret_id` only) preserves zero-knowledge guarantees.
   - **LiteFS / SQLite Cross-Platform Contradiction (`IMPROVEMENTS.md:371-375`):** Claims LiteFS requires *no C dependencies* and uses `mattn/go-sqlite3` (which requires CGO/C) while operating via **Linux FUSE**, making it incompatible with Windows and unprivileged `scratch` containers (`CAP_SYS_ADMIN` / `/dev/fuse`). The actual repo uses pure-Go `modernc.org/sqlite`.
   - **Unrealistic BadgerDB HA Spec (`IMPROVEMENTS.md:353-365`):** Proposes custom HTTP/2 gRPC WAL entry streaming + Redlock leases for BadgerDB without an existing embedded replication library; for multi-node HA, deprecating local embedded stores in cluster mode in favor of Redis Sentinel/Cluster is dramatically safer and simpler.
   - **Code Signature Drift (`IMPROVEMENTS.md:405-411`):** Library usage example (`factory.NewStorage`, `store.Create(ctx, ...)`) does not match the codebase (`factory.CreateStorageEngine`, `Storage.Create(payload, expireIn, reads)`).

---

## 8. Upstream (`Luzifer/ots`) Commits Since `v1.21.9` (2026-07-25)

Inspection of `Luzifer/ots` (227 commits across releases `v1.22.0`, `v1.23.0`, `v1.23.1`, and `v1.24.0`) originally flagged several upstream fixes and dependency bumps. After completing Phases 1–9C (`v1.60.2`), all **P1 security/SDK fixes and toolchain bumps are implemented**, leaving only minor optional cleanup/localization items:

| Priority | Upstream Commit | Summary | Current Status in This Repo |
| :---: | :--- | :--- | :--- |
| **P1** *(Done)* | `2d6729f` | `fix(sec): modulo bias in client password generator (#266)` | **Implemented.** [pkg/client/client.go](../pkg/client/client.go#L285-L305) implements `GeneratePassword` via unbiased `crypto/rand.Int` rejection sampling (`genPass()` delegates directly). |
| **P1** *(Done)* | `da2eea3` | `feat: add context-aware functions to client package` | **Implemented.** `pkg/client` exports `CreateWithContext`, `CreateWithOptsContext`, `FetchWithContext`, `FetchWithKeyContext`, `BurnWithContext`, and `SanityCheckWithContext` alongside `RequestTimeout = 30s` (`OTS_CLIENT_TIMEOUT`). |
| **P1** *(Done)* | `062d144`, `fe0671e`, `0983d98`, `2d423be` | Security module & toolchain updates (`x/crypto v0.59.0`, Go `1.27.4`, `x/sys v0.48.0`, Node transitive fixes) | **Implemented.** All 6 `go.mod` modules declare `go 1.27` (verified on `go1.27.4`); root `go.mod` and `cmd/ots-cli/go.mod` run `golang.org/x/crypto v0.59.0` and `golang.org/x/sys v0.50.0`, and `package.json` JS packages were upgraded cleanly. |
| **P2** *(Done)* | `0a0558e` | `chore: resolve linter error for non-canonical header` | **Resolved.** Deprecated `X-XSS-Protection` / `X-Xss-Protection` was omitted from `securityHeadersMiddleware` (`main.go`), and `golangci-lint` (`canonicalheader`) passes across all 6 modules. |
| **P2** *(Done)* | `cae98e7` | `feat(i18n): omit incomplete translations from application` | **Implemented.** `ci/translate/translation.go` removed `ToJSON()`, `ci/translate/main.go` (`buildCompleteRenderTF`) omits `<100%` translations, and [src/langs/langs.tpl.js](../src/langs/langs.tpl.js) emits direct JS object literals via `mustToJson` without `JSON.parse('...')`. |
| **P3** *(Done)* | `74cd7b3`, `21241bf`, `7b2da44`, `9cc8cbb`, `ebd9ca7`, `bc363db` | Dependency bumps (`go-redis v9.24.0`, `client_golang v1.25.0`, `vue v3.5.46`, `bootstrap v5.3.9`, `vue-i18n v11.4.23`, `vue-router v5.5.1`) | **Adopted & Scripted.** Self-contained inside `tools/ots_builder.sh --update-deps` (`--update-deps-only`): all 6 Go modules updated (`go get -u -t ./...`, `go-redis v9.24.1`, `client_golang v1.25.0`, `gopher-lua v1.1.2`, `go.yaml.in/yaml/v3 v3.0.6`); `package.json` runs `vue ^3.5.46`, `bootstrap ^5.3.9`, `dompurify ^3.5.1`, `vue-i18n ^11.4.25`, `vue-router ^5.6.1`, `vite ^8.4.1`, `@vue/test-utils ^2.6.0` with 0 `pnpm audit` advisories (only `typescript ^6.0.0` held `<6.1.0` for `@typescript-eslint`). |
| **P3** *(Optional)* | `28a2705`, `42597d0`, `081e7b3`, `49980de` | Hindi (`hi`) translation + Dutch/French/Swedish translation completions | **Optional.** `hi` is not in [i18n.yaml](../i18n.yaml), and non-English locales keep English fallback strings on Phase 3–9C fork keys (Phase 8–9C admin/auth UI labels are also hardcoded in English). |

---

## 9. Secure Secret Delivery Hardening & Phased Remediation Plan (`Phase 9D`)

Core Section 9 architecture and controls are already implemented across Phases 3.3 and 9C: 1-phase `#id|key` links remain strictly client-side, 2-phase Split-Channel delivery separates `#secret_id` from the decryption key ([display-url.vue](../src/components/display-url.vue#L90-L170)), ciphertext is cached in [`fetchedCiphertext`](../src/components/secret-display.vue#L331) on explicit click-only retrieval, `Referrer-Policy: no-referrer` is enforced globally ([main.go](../main.go#L604)), modal templates are HTML/URL-sanitized ([message-modal.vue](../src/components/message-modal.vue#L246-L481)), and Channel-1-only server SMTP is shipped in [`handleNotifyEmail`](../api_notify.go#L40-L92) / [`SMTPMailer`](../pkg/notify/smtp.go#L130-L210) (where upstream `smtp.username`/`password` auth is already optional).

Only the remaining unimplemented gaps below require remediation:

### 9.1 Remaining Gaps

| ID | Area | Current Gap / Defect | Target Files |
| :--- | :--- | :--- | :--- |
| **G1** | **Invalid-Key Feedback** | Failed client decryption inside [`requestSecret`](../src/components/secret-display.vue#L517-L558) emits generic `$t('alert-something-went-wrong')` ([L553-L555](../src/components/secret-display.vue#L553-L555)) instead of telling the recipient the decryption key is invalid while retaining `fetchedCiphertext`. | [secret-display.vue](../src/components/secret-display.vue), `src/langs/` |
| **G2** | **1-Phase Bad `#key` Recovery** | If a truncated or corrupted 1-phase `#id|key` link fails `decryptAndDisplay`, [`v-if="!securePassword"`](../src/components/secret-display.vue#L51-L52) keeps `#decryptionKeyInput` hidden even though `fetchedCiphertext` is cached and the server read was consumed, blocking manual recovery. | [secret-display.vue](../src/components/secret-display.vue#L51-L77) |
| **G3** | **`unmounted()` Memory Hygiene** | [`unmounted()`](../src/components/secret-display.vue#L588-L590) revokes blob URLs but does not zero or clear `fetchedCiphertext`, `inputPassword`, `secret`, `senderNote`, or `files`. | [secret-display.vue](../src/components/secret-display.vue#L588-L590) |
| **G4** | **`mailto:` Channel Separation** | [message-modal.vue](../src/components/message-modal.vue#L183-L189) renders `Open Email Client` (`mailto:`) on **all four** tabs (`full-link`, `dual-link`, `dual-key`, `dual-combined`) rather than restricting it to `full-link` and `dual-link` (Channel 1), encouraging key reuse over email. | [message-modal.vue](../src/components/message-modal.vue#L183-L189) |
| **G5** | **`mailto:` Truncation vs. Clipboard Fallback** | [`mailtoHref`](../src/components/message-modal.vue#L503-L520) slices encoded text at `1,800` chars appending `"[Truncated — use Copy button]"`, risking a clipped `secretUrl`/`shortUrl` inside a launched draft instead of cancelling `mailto:` and copying the full template to clipboard with an inline notice. | [message-modal.vue](../src/components/message-modal.vue#L503-L520) |
| **G6** | **SMTP Base URL Pinning Warning** | When `smtp.enabled` is true and `smtp.externalBaseUrl` is empty, [`SendDualChannelEmail`](../pkg/notify/smtp.go#L183-L190) silently falls back to `Request.Host` via [`resolveRequestOriginURL`](../api_notify.go#L295-L308) without emitting a startup configuration warning. | [pkg/notify/smtp.go](../pkg/notify/smtp.go#L130-L168), server startup wiring |
| **G7** | **Server-Side Channel UI Discoverability & Guided Delivery** | [`deliveryTab`](../src/components/display-url.vue#L314) defaults to `'single'` even when Server SMTP is active, hiding the Channel-1 email form ([L131-L168](../src/components/display-url.vue#L131-L168)); post-send feedback clears the address without guiding the sender to **Step 2 (share Decryption Key separately)**; and [message-modal.vue](../src/components/message-modal.vue) does not expose Server SMTP on its `Dual Link (Channel 1)` tab. | [display-url.vue](../src/components/display-url.vue), [message-modal.vue](../src/components/message-modal.vue) |
| **G8** | **Auth Blockers for Subnet-Relay SMTP** | Three assumptions block auth-free corporate subnet-relay deployments: (1) [`handleNotifyEmail`](../api_notify.go#L42-L46), [`IsProtectedEndpoint`](../pkg/auth/rbac.go#L122), and [display-url.vue](../src/components/display-url.vue#L133) hard-require OTS user login (`authRequired`/IAM) even when OTS runs authless behind a corporate subnet/VPN; (2) [`enforceEmailRateLimit`](../api_notify.go#L163-L177) has no client-IP fallback when `identity == nil`; (3) [`dialSMTPClient`](../pkg/notify/smtp.go#L289-L299) rejects port-25 subnet relays without `STARTTLS` even when no SMTP credentials (`smtp.username`) are used, and SMTP is only wired inside [`setupIAMHandler`](../main.go#L716) (`--iam-config`). | [api_notify.go](../api_notify.go), [api.go](../api.go), [pkg/auth/rbac.go](../pkg/auth/rbac.go), [pkg/notify/smtp.go](../pkg/notify/smtp.go), [pkg/auth/identity.go](../pkg/auth/identity.go), [main.go](../main.go), [display-url.vue](../src/components/display-url.vue) |
| **G9** | **SMTP Relay Connection Diagnostics** | Neither `/admin` ([admin.vue](../src/components/admin.vue)) nor server startup validates SMTP relay reachability, `STARTTLS`/cert trust, or optional `AUTH` until a user sends an email and hits `502 Bad Gateway`. | [pkg/notify/smtp.go](../pkg/notify/smtp.go), [api_admin.go](../api_admin.go), [admin.vue](../src/components/admin.vue), [main.go](../main.go) |
| **G10** | **SMTP RBAC & Anti-Abuse Guardrails** | [`handleNotifyEmail`](../api_notify.go#L40-L92) does not enforce `featurePolicies.smtp` (`RBACEvaluator.EvaluateFeature` + per-user `allowedUsers`), accepts unverified/arbitrary `secret_id` strings unrelated to an actual `/api/create*` request, lacks a per-recipient rate cap, and does not mandate `allowedRecipientDomains` when unauthenticated SMTP is enabled. | [api_notify.go](../api_notify.go), [api.go](../api.go), [pkg/auth/identity.go](../pkg/auth/identity.go), [pkg/auth/rbac.go](../pkg/auth/rbac.go), [pkg/auth/middleware.go](../pkg/auth/middleware.go), [pkg/notify/receipts.go](../pkg/notify/receipts.go) |

### 9.2 Phased Implementation Plan (`Phase 9D`)

- [x] **Phase 9D-1 — Decryption Retry UX & Memory Hygiene (`G1`, `G2`, `G3`)**
  - [x] Distinguish decryption errors from HTTP/network errors in [`requestSecret`](../src/components/secret-display.vue#L531-L577): when `fetchedCiphertext !== null` and `decryptAndDisplay` fails, emit a dedicated i18n error key (`alert-invalid-decryption-key`: `"Invalid decryption key — please check the key and try again."`) and keep `fetchedCiphertext` cached for local retry.
  - [x] Add a manual-key fallback flag (`forceManualKeyEntry`) set when decryption fails with a URL-fragment `securePassword`, reveal `#decryptionKeyInput` when `(!securePassword || forceManualKeyEntry)`, and prefer the newly entered `inputPassword` on retry.
  - [x] Add `clearSensitiveState()` invoked on burn and in [`unmounted()`](../src/components/secret-display.vue#L614-L616) to zero (`fill(0)`) and null `fetchedCiphertext`, clear `inputPassword`, `secret`, `senderNote`, and `files`, and revoke blob URLs.
  - [x] Extend [components-and-crypto.test.ts](../tests/ui/unit/components-and-crypto.test.ts#L194-L324) and [ui-browser.spec.ts](../tests/ui/e2e/ui-browser.spec.ts#L117-L144) to assert the invalid-key alert, 1-phase bad-fragment manual recovery, and unmount buffer zeroing.

- [x] **Phase 9D-2 — Subnet-Relay SMTP, Anti-Abuse RBAC, `notify_token` & Diagnostics Backend (`G6`, `G8`, `G9` API, `G10`)**
  - [x] **SMTP Feature RBAC ([identity.go](../pkg/auth/identity.go#L35-L40), [rbac.go](../pkg/auth/rbac.go#L45-L73), [middleware.go](../pkg/auth/middleware.go#L233-L245), [api.go](../api.go), [api_notify.go](../api_notify.go#L46-L135)):** Extend `FeaturePolicy` with optional `allowedUsers` alongside `allowedGroups`; enforce `featurePolicies["smtp"]` inside `handleNotifyEmail` (`403` + `authz_denied` audit when denied) and surface user-level `canSendEmail` via `/api/auth/me` and `/api/auth/login`.
  - [x] **Authless / Subnet-Relay Caller Policy & Open-Relay Guard ([api_notify.go](../api_notify.go), [api.go](../api.go), [rbac.go](../pkg/auth/rbac.go#L122-L135)):** Allow `/api/notify/email` without OTS user login when IAM auth is disabled (or `smtp.allowUnauthenticated: true` with RBAC bypass in `IsProtectedEndpoint`), exposing `smtpAllowUnauthenticated` in `/api/settings` (`settingsResponse`); require non-empty `allowedRecipientDomains` whenever unauthenticated email is active (unless explicitly overridden via `smtp.allowOpenRecipients: true`, logging a prominent warning). Attribute unauthenticated audit/sender metadata cleanly (`"An OTS user"`).
  - [x] **Anti-Spam Rate Limits & Creation-Bound `notify_token` ([api_notify.go](../api_notify.go#L163-L260), [api.go](../api.go), [receipts.go](../pkg/notify/receipts.go#L122-L195), [admin_notify_e2e_test.go](../admin_notify_e2e_test.go)):** Apply `enforceEmailRateLimit` by authenticated identity *or* client IP fallback (`"ip:" + getClientIP(r)`) plus a per-recipient cooldown/cap; issue a dedicated short-lived HMAC-signed `notify_token` (with separate scope/key from `receipt_token`, active even when Read Receipts are disabled) from `completeCreate` (`/api/create` & `/api/create/raw`, capped per secret) and enforce it on `POST /api/notify/email` (updating `admin_notify_e2e_test.go` accordingly).
  - [x] **Upstream Relay TLS & Standalone Config ([smtp.go](../pkg/notify/smtp.go#L293-L435), [main.go](../main.go)):** Allow subnet-based relaying when `smtp.username == ""` (NO AUTH: use `ImplicitTLS` if set, otherwise upgrade via opportunistic `STARTTLS` if advertised and allow plaintext port-25 relay when `STARTTLS` is absent, unless `smtp.requireTls: true` overrides); when `smtp.username != ""` (AUTH configured), **strictly require `STARTTLS` or `ImplicitTLS`** so credentials never cross plaintext. Allow configuring SMTP standalone via flags/env vars even without `--iam-config`.
  - [x] **Relay Diagnostics Backend & Origin Warning (`G6`, `G9`):** Add `SMTPMailer.TestConnection(ctx, optionalRecipient)` (handshake probe `Dial -> EHLO -> STARTTLS/ImplicitTLS -> AUTH -> NOOP -> QUIT`, plus optional `allowedRecipientDomains`-validated test email for `RCPT TO` subnet ACL checks); expose admin-only `POST /api/admin/smtp/test` (`requireAdmin` + `admin_action` audit in [api_admin.go](../api_admin.go#L145-L196)); run a non-fatal startup `slog` handshake check when SMTP is enabled; and warn explicitly at startup when `smtp.enabled` is true without `smtp.externalBaseUrl`.

- [x] **Phase 9D-3 — Guided Server-Side Channel Delivery & Admin Diagnostics UI (`G7`, UI side of `G8`/`G9`/`G10`)**
  - [x] Update [src/auth.ts](../src/auth.ts#L12-L188) and [src/notify.ts](../src/notify.ts) to track `smtpAllowUnauthenticated` (from `/api/settings`) and `canSendEmail` (from `/api/auth/me` & `/api/auth/login`) and gate Server-Side Channel UI via `canUseServerEmail(authState)`.
  - [x] Pass creation-issued `notifyToken` from [create.vue](../src/components/create.vue#L1000-L1008) through Vue Router `route.query` prop mapping in [src/router.ts](../src/router.ts#L31-L39) into [display-url.vue](../src/components/display-url.vue) and [message-modal.vue](../src/components/message-modal.vue).
  - [x] When Server SMTP is available, default `deliveryTab` to `'split'` with an `Email Ready` badge on **Split-Channel Delivery** in [display-url.vue](../src/components/display-url.vue#L46-L73). Structure **Split-Channel Delivery** as **Step 1 — Send Channel-1 Short Link** (Server Email *or* Copy Short Link) and **Step 2 — Share Decryption Key Separately**; after [`sendDualChannelServerEmail`](../src/components/display-url.vue) succeeds, retain confirmation showing the emailed recipient and highlight `#otsSplitStep2Prompt`.
  - [x] Expose **Send Channel-1 Email via OTS** inside the `Dual Link` (`Channel 1`) tab of [message-modal.vue](../src/components/message-modal.vue#L162-L200) via [src/notify.ts](../src/notify.ts) shared helper, and add a **Test SMTP Connection** action inside [admin.vue](../src/components/admin.vue#L121-L167) calling `POST /api/admin/smtp/test`.
  - [x] Extend [components-and-crypto.test.ts](../tests/ui/unit/components-and-crypto.test.ts#L823-L1095) and [ui-browser.spec.ts](../tests/ui/e2e/ui-browser.spec.ts) to cover authless + RBAC-gated SMTP UI visibility, `router.ts` `notifyToken` wiring, default `'split'` selection, Step-1-to-Step-2 flow, sending strictly `secret_id` (no key) from both views, and admin SMTP probe feedback.

- [x] **Phase 9D-4 — Safe `mailto:` Guardrails, Clipboard Fallback & Verification Gate (`G4`, `G5`)**
  - [x] Gate `Open Email Client` (clarified as best-effort desktop mail shortcut) in [message-modal.vue](../src/components/message-modal.vue#L209-L257) so it only renders on `full-link` and `dual-link` tabs; on `dual-key` and `dual-combined`, display `#otsMailtoChannelGuardNotice` reinforcing separate-channel delivery instead of an email launcher.
  - [x] Replace silent `1,800`-char string slicing in [`mailtoMeta`](../src/components/message-modal.vue#L581-L593) with a length preflight check (`href.length > 1800`) that switches to a clipboard fallback button + `#otsMailtoFallbackAlert` notice copying the full untruncated plain text.
  - [x] Update both [src/components/message-modal.test.ts](../src/components/message-modal.test.ts) and [security-helpers.test.ts](../tests/ui/unit/security-helpers.test.ts#L85-L89) to verify per-tab `mailto:` visibility (`full-link`/`dual-link` only) and clipboard fallback + notice behavior for oversized URLs/templates.
  - [x] **Full Verification Gate:** Verified `go test -race ./...` (root + `cmd/ots-cli`), `go test -tags=e2e -race -run "TestPhase9"`, `eslint src`, `pnpm test:ui` (28/28), Vite/esbuild `node ci/build.mjs`, and Playwright Chromium E2E `pnpm test:ui:e2e` (8/8).

---

## 10. Enterprise UI/UX Polish (Lean Bootstrap 5 Ergonomics)

Rather than introducing Tailwind, Vuetify, or heavy UI frameworks (which conflict with the embedded SRI + CSP nonce bundle), existing **Bootstrap 5 + SCSS + Vue 3** components can achieve a clean corporate vault look via targeted refinements mapped to **Phase 3.3**:

1. **Focused Layout & Restraint ([app.vue](file:///e:/data/devel/build/code/public/ots/src/app.vue), [style.scss](file:///e:/data/devel/build/code/public/ots/src/style.scss)):** Constrain the primary workspace (`max-width: 860px`) instead of full 1320px container width; fix dark/light mode contrast regressions in [secret-display.vue](file:///e:/data/devel/build/code/public/ots/src/components/secret-display.vue#L72-L93) (`bg-dark`/`text-dark` -> theme-aware `bg-body-tertiary text-body`); cap custom navbar logo dimensions ([navbar.vue](file:///e:/data/devel/build/code/public/ots/src/components/navbar.vue#L13-L17), `max-height: 28px`) and optionally allow one CSS brand accent override (`--ots-accent-color`) via `customize.yaml`.
2. **Reduced Visual Noise on Create ([create.vue](file:///e:/data/devel/build/code/public/ots/src/components/create.vue)):** Replace the tall crypto marketing banner ([create.vue](file:///e:/data/devel/build/code/public/ots/src/components/create.vue#L69-L83)) with a single-line zero-knowledge summary; collapse large allowed-extension badge lists ([create.vue](file:///e:/data/devel/build/code/public/ots/src/components/create.vue#L103-L112)) behind a clean expand toggle; add a compact drag-and-drop attachment zone + quota indicator, an optional **Mask input** toggle for screen-share safety, and a navbar locale selector when multi-language bundles are enabled.
3. **Guided Delivery & Anti-Mistake Safeguards ([display-url.vue](file:///e:/data/devel/build/code/public/ots/src/components/display-url.vue), [secret-display.vue](file:///e:/data/devel/build/code/public/ots/src/components/secret-display.vue)):** Present post-creation sharing as a clear **2-tab share card** (**Split-Channel Recommended for Email** with `mailto:` support vs. **Single Link for Chat**); move the destructive **Burn** button out of the main copy/QR input group into a separated footer action; on receipt, mask `#decryptionKeyInput` (`type="password"` with reveal toggle + `@keyup.enter`), clearly warn before single-use reveal, and pair with Section 9 cached-ciphertext retry + Phase 9D-1 inline invalid-key error reporting.

---

## 11. E2E Test Suite Audit & Coverage Gaps

Inspection of the current E2E suites ([production_e2e_test.go](file:///e:/data/devel/build/code/public/ots/production_e2e_test.go), [api_test.go](file:///e:/data/devel/build/code/public/ots/api_test.go), [cli_e2e_test.go](file:///e:/data/devel/build/code/public/ots/cmd/ots-cli/cli_e2e_test.go), [ui-browser.spec.ts](file:///e:/data/devel/build/code/public/ots/tests/ui/e2e/ui-browser.spec.ts), and [playwright.config.ts](file:///e:/data/devel/build/code/public/ots/tests/playwright.config.ts)) shows **false-green coverage** where critical layers are bypassed or mocked:

| Area | Current State & Blind Spots | Target Remediation (**Phase 4.2** + Regression Checks in **Phases 1–2**) |
| :--- | :--- | :--- |
| **Server Routing & Middleware** | `production_e2e_test.go` / `api_test.go` wire `mux.NewRouter()` + `api.Register` manually instead of [setupHTTPHandler](file:///e:/data/devel/build/code/public/ots/main.go#L304), skipping `securityHeadersMiddleware`, `gzipMiddleware`, `ipRateLimiter`, `/metrics`, `.woff2` delivery, and real binary startup. | Exercise full `setupHTTPHandler()` + compiled `ots` subprocess tests covering `429` rate limits, XFF anti-spoofing, `413` `MaxBytesReader`, `/metrics` `403`, `.woff2` `nosniff`, `CSP`, `Referrer-Policy`, and `CrossOriginProtection`. |
| **CLI (`ots-cli`) E2E** | [cli_e2e_test.go](file:///e:/data/devel/build/code/public/ots/cmd/ots-cli/cli_e2e_test.go) mocks HTTP endpoints and calls `client.Burn()` / in-memory structs directly instead of compiling and invoking `ots-cli` commands (`burnRunE` calling `client.Fetch` slipped through undetected). | Run subprocess tests against compiled `ots` + `ots-cli` binaries validating exit codes `0..7`, `--user`/`--header`/`--key`/`--file-dir`/`--secret-from`/STDIN, `burn` on multi-read secrets, `user add --create-ots-link`, and cross-OS path-traversal rejection. |
| **Storage Backends & Expiry** | `TestAllFiveStorageBackendsLiveE2E` tests only 3 in-memory engines (omitting Redis and Memcached); TTL expiration, restart persistence, and raw non-UTF-8 `\x00`/`\xff` binary payloads are untested E2E. | Test all 5 backends (disk-backed SQLite/Badger across restarts + real Redis/Valkey Lua + Memcached) plus TTL expiry/quota reclamation and raw binary round-trips. |
| **Auth & Security Policy** | Tests happy-path `ForwardAuth` / `LocalAuth` `401`/`403`, plus synthetic `"OTS1"` extension payloads that real clients never emit; `TestAutheliaContainerLiveE2E` queries Authelia on `9091` (skipped when stopped) and injects `Remote-*` headers manually instead of proxying through Traefik; omits untrusted-IP spoofing, empty-hash bypass, provider mismatch, disabled accounts, and `/api/burn/{id}` RBAC. | Add targeted E2E security regressions for empty-hash rejection, provider mismatch, untrusted-proxy header rejection, RBAC endpoint matching, disabled users, and end-to-end Traefik+Authelia proxying (leveraging Authelia SSO in WSL Docker on Windows / native Docker on Linux). |
| **Browser UI & Interop** | Only 1 happy-path Playwright test ([ui-browser.spec.ts](file:///e:/data/devel/build/code/public/ots/tests/ui/e2e/ui-browser.spec.ts)), running with `reuseExistingServer: true` without rebuilding `frontend/app.js`. Zero E2E coverage for attachments, 2-phase key retry, XSS, Zip Slip, burn, themes, or CLI ↔ Browser interop. | Rebuild `frontend/app.js` before Playwright and expand browser E2E across 1-phase/2-phase + wrong-key retry, attachments/`JSZip`/`SHA256SUMS` + Zip Slip sanitization, notes + XSS escaping, multi-read/burn/auth `401`, and CLI ↔ Browser cross-decryption. |

---

## 12. Next Steps

Please review the findings, documentation audit, upstream commit recommendations, secure delivery design, UI/UX ergonomics, E2E coverage plan, and phased implementation plan above. Once you approve the plan (or specify which phases/priorities to adjust), implementation can proceed phase-by-phase starting with **Phase 1 (P0)**.
