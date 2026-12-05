# OTS (One-Time Secrets) Change Log

All notable changes to **OTS (One-Time Secrets)** will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v1.60.8] - 2026-12-01

### Added
- **Self-Contained WSL2 Container-Backed E2E Suite & Linux Verification (`pkg/e2eprep/`, `tools/e2eprep/`, `tools/e2e-compose.yml`, `tools/run_container_e2e.sh`, `container_e2e_test.go`):**
  - Implemented pure-Go `e2eprep` generator and readiness waiter creating ephemeral Root CA/leaf TLS certificates, RFC 3526 2048-bit DH parameters, `0400` `secretprotector` master key + `v1:gcm:` ciphertexts, sanitized ephemeral `DOCKER_CONFIG` when host credential helpers are unavailable in WSL2, OpenLDAP LDIF (`groupOfUniqueNames` + `uniqueMember` with `memberOf`), Authelia OIDC/ForwardAuth configs, and Redis Sentinel/Cluster configs inside `/tmp/${COMPOSE_PROJECT_NAME}` on ephemeral `127.0.0.1` ports.
  - Orchestrated [tools/e2e-compose.yml](tools/e2e-compose.yml) and [tools/run_container_e2e.sh](tools/run_container_e2e.sh) to execute 7 single-container Compose profiles sequentially (`redis-std`, `redis-ha`, `redis-cluster`, `memcached`, `ldap`, `authelia`, `mailpit`), validating real-protocol `//go:build container_e2e -race` tests (Redis standalone stores/Lua purger, Sentinel `WAIT` + `SENTINEL FAILOVER`, 3-shard Cluster purger/count, Memcached concurrent CAS + >30d TTL + admin purge, OpenLDAP LDAPS/`StartTLS` failover + `ResultCode 49` + `/api/auth/login`, Authelia OIDC `v1:gcm:` PKCE/JWKS Bearer + ForwardAuth, Mailpit `STARTTLS` + `v1:gcm:` SMTP + receipt delivery), un-skipped Linux `cmd/ots-cli` symlink protection, and full Linux `-tags=e2e -race ./...`, tearing down all containers, networks, volumes, and `/tmp/ots-e2e-*` staging directories on exit while preserving cached images.
  - Updated [TESTING.md](TESTING.md), [README.md](README.md), and [docs/TODO.md](docs/TODO.md) for Phase D completion.

### Fixed
- **Redis Sentinel `REDIS_SENTINEL_PASSWORD` & Pre-Resolved Env Overrides (`pkg/storage/redis/options.go`):** Removed premature `os.Getenv("REDIS_SENTINEL_PASSWORD")` pre-fill in `parseMultiHostURI` and fixed an early return in `applyStandaloneEnvOverrides` so pre-resolved credentials (`v1:gcm:` decryption) and `REDIS_DB`/`REDIS_TLS` overrides apply cleanly together.
- **Linux Symlink Collision, Whitespace Audit Path & Race Fixes (`cmd/ots-cli/cmd_fetch.go`, `pkg/audit/logger.go`, `secret_protection_e2e_test.go`, `pkg/auth/review_coverage_test.go`, `pkg/auth/multi_connector_test.go`, `pkg/e2eprep/e2eprep_test.go`):** Inspected `root.Lstat(candidate)` on `fs.ErrExist` in `storeAttachment` to refuse symlink collisions, trimmed `Config.LogPath` in `audit.New` so blank paths fail closed on Linux, synchronized subprocess capture buffers, deterministic audit failure/flush synchronization under `-race`, and separated non-parallel `t.Setenv` sub-tests in `pkg/e2eprep`.

## [v1.60.7] - 2026-12-01

### Added
- **Native Multi-Server LDAPS / `StartTLS` Connector (`pkg/auth/`, `pkg/secsecrets/`, `main.go`, `api_admin.go`, `cmd/ots-cli/`, `src/components/admin.vue`):**
  - Implemented `pkg/auth/ldap.go` (`NewLDAPAuthenticator`, `AuthenticateCredentials`, `ExtractLDAPGroupCNs`, `Close`) enforcing `ldaps://` (TLS >= 1.2) or mandatory pre-Bind `StartTLS` (with `dialTimeoutSeconds`/`requestTimeoutSeconds` and `ctx` deadline clamping, rejecting cleartext `ldap://` and malformed `userFilter` at startup), pre-dial whitespace/`MaxPasswordBytes` guards, RFC 4515 filter escaping, ephemeral user Bind connections, RFC 4514 `memberOf` CN extraction plus post-auth Active Directory `LDAP_MATCHING_RULE_IN_CHAIN` (`1.2.840.113556.1.4.1941`) nested group queries (with optional `groupBaseDn`), sequential multi-DC transport failover aborting immediately without retries on `ResultCode 49` (both service Bind and user Bind) and `SizeLimitExceeded`, and `secsecrets.FieldTarget.BytesValue` `v1:gcm:` `bindPassword` / `LDAP_BIND_PASSWORD` decryption directly into scrubbable `BindPasswordBytes` zeroed on init and `Close()`.
  - Enabled `"ldap"` across `AuthMiddleware` (`enableLDAP`, `authenticatePassword` login & Basic Auth dispatch, canonical `users.yaml` username alignment, accurate disabled/`500` `EventAuthFailure` `auth_provider` attribution, `refreshSessionIdentity`, `ActiveConnectors`), startup secret scrubbing in `main.go`, `POST /api/admin/users`, `ots-cli user add --provider ldap`, `ots-cli admin users upsert`, and the `/admin` Users provider selector in `src/components/admin.vue` (disabling and clearing the password field for non-`local` providers).
  - Added comprehensive unit, 4-connector middleware (`pkg/auth/multi_connector_test.go`), server startup secret-zeroization (`phase_c_server_test.go`), CLI unit & live LDAPS subprocess (`ldap_multi_e2e_test.go`), Vitest, and Playwright Chromium coverage alongside OpenAPI and documentation updates (`docs/AUTH.md`, `docs/openapi.yaml`, `frontend/api.html`, `docs/UI.md`, `docs/LOGIN_FORM_LOCALAUTH.md`, `docs/AUDIT.md`, `README.md`, `SECURITY.md`, `ARCHITECTURE.md`, `docs/TODO.md`).

## [v1.60.6] - 2026-12-01

### Added
- **Mandatory User Pre-Enrollment & Concurrent Multi-Auth (`pkg/auth/`, `api_admin.go`, `api.go`, `main.go`, `cmd/ots-cli/`, `src/`):**
  - Enforced mandatory `users.yaml` pre-enrollment across all IAM connectors (`local`, `oidc`, `forwardauth`), failing closed on startup when `iam.enabled: true` lacks `iam.usersFilePath` or a non-nil `LocalAuthenticator` directory, rejecting unregistered external users unconditionally, and preserving attempted OIDC usernames on `EventAuthFailure` audit records.
  - Enforced strict 1-to-1 per-user `provider` binding, optional `loginRequest.provider` validation, `MaxPasswordBytes` fast rejection on oversized Basic Auth passwords, and empty `hash` invariant for non-`local` accounts (`ErrNonLocalUserHash` on `users.yaml` reload, `400 Bad Request` on `POST /api/admin/users` non-local passwords, `--provider oidc`, username validation, and non-`local` `--password-stdin` guard in `ots-cli user add`).
  - Enabled concurrent multi-connector dispatch (`connector: "multi"` or `""` activating enabled `local`, `oidc`, and `forwardauth` connectors together), deterministic credential priority (`Bearer` → `ots_session` → trusted-proxy `ForwardAuth` → `Basic`, allowing direct Basic/Bearer callers without `ErrUntrustedProxy`), separate `loginLimiter` / `oidcStartLimiter` lifecycle cleanup in `Close()`, and unified cross-provider `ots_session` validation with live revocation on user disable, delete, provider change, or OIDC fallback directory group changes.
  - Exposed `authProviders` in `/api/settings` alongside `authProvider`, updated `src/auth.ts` (`hasAuthProvider`), `src/components/create.vue`, and `src/components/navbar.vue` to render concurrent Local/OIDC overlays, handle OIDC `401` expiry in multi-auth mode, and hide `#otsLogoutBtn` for ForwardAuth sessions.
  - Added Phase B unit, CLI, server, Go E2E (`multi_auth_e2e_test.go`), Vitest (`tests/ui/unit/multi-auth.test.ts`), and Playwright Chromium coverage and updated OpenAPI/docs ([docs/openapi.yaml](docs/openapi.yaml), [docs/AUTH.md](docs/AUTH.md), [docs/LOGIN_FORM_LOCALAUTH.md](docs/LOGIN_FORM_LOCALAUTH.md), [docs/UI.md](docs/UI.md), [docs/AUDIT.md](docs/AUDIT.md), [README.md](README.md), [SECURITY.md](SECURITY.md), [docs/TODO.md](docs/TODO.md)).

---

## [v1.60.5] - 2026-12-01

### Added
- **Local Secret Protection at Rest (`pkg/secsecrets`, `main.go`, `pkg/auth/identity.go`, `pkg/storage/redis`, `pkg/storage/factory`):**
  - Integrated `github.com/edsilegxrepo/secretprotector` (`v0.0.6` / `pkg/libsecsecrets` AES-256-GCM `v1:gcm:`) with `--master-key-file` / `SECRETPROTECTOR_KEY_FILE`, `SECRETPROTECTOR_MASTER_KEY`, fallback `iam.masterKeyFile`, and strict `--require-encrypted-secrets` / `SECRETPROTECTOR_STRICT` / `iam.requireEncryptedSecrets` enforcement.
  - Added `pkg/secsecrets` to unwrap `iam.connectors.oidc.clientSecret`, `iam.notifications.smtp.password`, `--smtp-password` / `SMTP_PASSWORD`, `iam.notifications.smtp.notifySigningSecret`, `iam.notifications.readReceipts.signingSecret`, `iam.notifications.webhooks[].secret`, `REDIS_PASSWORD`, and `REDIS_SENTINEL_PASSWORD` cleanly in memory at startup prior to storage and HTTP initialization (`ExitAuthError = 5` on failure), scrubbing keys and transient plaintext byte slices with `ZeroBuffer` and never writing plaintext back into `os.Environ` or `--help` defaults.
  - Added `redis.NewWithCredentials` / `factory.CreateStorageEngineWithRedisCredentials` (`Credentials.PreResolved`), rejected `v1:gcm:` and unsupported `v<N>:<alg>:` ciphertexts inside `REDIS_URL` (`secsecrets.ErrEncryptedRedisURL`, including Base64 `/` userinfo parsing), and blocked unencrypted `REDIS_URL` credentials in strict mode.
  - Added comprehensive unit and real `cmd/secretprotector` → `ots` E2E interoperability suites (`pkg/secsecrets/secsecrets_test.go`, `pkg/storage/redis/redis_test.go`, `secret_protection_test.go`, `secret_protection_e2e_test.go`) and updated [README.md](README.md), [SECURITY.md](SECURITY.md), [ARCHITECTURE.md](ARCHITECTURE.md), [docs/AUTH.md](docs/AUTH.md), [docs/TODO.md](docs/TODO.md), and [tools/ots.sysconfig](tools/ots.sysconfig).

---

## [v1.60.4] - 2026-12-01

### Added
- **Subnet-Relay SMTP, Standalone Config & Relay Diagnostics (`pkg/notify/smtp.go`, `api_admin.go`, `api.go`, `main.go`, `src/components/admin.vue`):**
  - Enabled credential-free subnet-relay SMTP (`smtp.username == ""`: `ImplicitTLS`, opportunistic `STARTTLS`, or port-25 plaintext fallback unless `smtp.requireTls: true`) while strictly requiring `STARTTLS` or `ImplicitTLS` whenever SMTP `AUTH` credentials are configured (`TestSMTPSubnetRelayAndAuthTLSPolicy`).
  - Added standalone `--smtp-*` / `SMTP_*` CLI flags and environment configuration via `mergeNotificationsConfig` (no `--iam-config` required), a non-fatal startup SMTP probe (`launchStartupSMTPProbe`), startup warning when `smtp.externalBaseUrl` is unset (`logSMTPConfigWarnings`), and `SMTPMailer.TestConnection` backed by admin-only `POST /api/admin/smtp/test` (`handleAdminSMTPTest`) and the `/admin` **Test SMTP Connection** UI action (`#otsAdminTestSMTPBtn`).
- **SMTP Feature RBAC & Creation-Bound `notify_token` Anti-Abuse (`pkg/auth/`, `pkg/notify/receipts.go`, `api_notify.go`, `api.go`):**
  - Extended `FeaturePolicy` with per-user `AllowedUsers`, enforced `featurePolicies["smtp"]` inside `handleNotifyEmail` (`403` + `authz_denied`), supported `IsAdmin` via `featurePolicies["admin"].AllowedUsers`, and exposed `canSendEmail` and `smtpAllowUnauthenticated` in `/api/auth/me`, `/api/auth/login`, and `/api/settings`.
  - Enabled authless / subnet-relay callers (`smtp.allowUnauthenticated: true` / IAM-disabled mode) protected by mandatory `allowedRecipientDomains` (unless explicitly overridden via `smtp.allowOpenRecipients`), IP-fallback + RFC 5322 address-normalized recipient rate limits, per-secret quota caps (`MaxNotificationsPerSecret` with bounded `maxNotifyTrackTTL` / eviction), and dedicated HMAC-SHA256 creation-bound `notify_token` signing/verification (`SignScoped` / `VerifyScoped` isolated from `"receipt"` tokens).
- **Guided Channel Delivery UI & Decryption Recovery (`src/components/`, `src/notify.ts`, `src/auth.ts`, `src/router.ts`, `i18n.yaml`):**
  - Exposed shared `canUseServerEmail` / `sendChannelOneServerEmail` helpers (`src/notify.ts`), propagated `notifyToken` from secret creation via router query props, defaulted `display-url.vue` to **Split-Channel Delivery** (`'split'`) with an `Email Ready` badge and Step 1 → Step 2 confirmation (`#otsSplitStep2Prompt`), and added Server Email support on the `Dual Link` (`Channel 1`) tab of `message-modal.vue`.
  - Added `alert-invalid-decryption-key` across all locales, 1-phase bad-fragment manual recovery (`forceManualKeyEntry`) on cached `fetchedCiphertext`, full buffer-zeroing `clearSensitiveState()` (on burn, `unmounted()`, and in-place route prop changes) in `secret-display.vue`, per-tab `mailto:` channel guardrails (`full-link`/`dual-link` only with `#otsMailtoChannelGuardNotice`), and full-text clipboard fallback (`#otsMailtoFallbackAlert`) for `mailto:` URLs over `1,800` characters.

### Changed
- **Cross-Phase 9 Audit & Concurrency Hardening (`pkg/auth/`, `pkg/audit/types.go`, `pkg/storage/badger/badger.go`, `api.go`, `api_admin.go`):**
  - Fixed unauthorized authenticated-caller pass-through on `/api/notify/*` in `AuthMiddleware.Handler`, normalized `isAuthSessionRoute` paths, enforced `email_verified` when `usernameClaim: "email"`, added `/admin/smtp/test` normalization to `SanitizeAuditPath`, moved admin purge `releaseStorage` under `byteSyncMu.RLock()`, wrapped BadgerDB `Sync()` + `Close()` inside `closeOnce.Do`, checked `enforceCreateFeaturePolicy` before consuming rate limits, and added form-urlencoded `receipt` creation parity.
  - Synchronized [docs/REVIEW.md](docs/REVIEW.md) Section 9 (`G1`–`G10`, Phases `9D-1`–`9D-4` complete) and verified `golangci-lint` (`0 issues` across root, `--build-tags=e2e`, and `cmd/ots-cli`), `go test -race` across all packages + `cmd/ots-cli`, `TestPhase9*` E2E (`10/10`), `eslint src` (`0` errors), Vitest (`29/29`), `node ci/build.mjs`, and Playwright Chromium E2E (`8/8`).

---

## [v1.60.2] - 2026-11-30

### Added
- **Outbound HMAC-SHA256 Audit Webhooks (`pkg/notify/webhook.go`, `pkg/audit/types.go`, `pkg/metrics/metrics.go`, `pkg/auth/middleware.go`):**
  - Implemented async `WebhookDispatcher` supporting `json`, `slack`, and `teams` payload formats, event-type filtering, bounded retries on `5xx`, disabled HTTP redirects (rejecting `3xx`/`4xx` responses), HTTPS/loopback endpoint validation, and HMAC-SHA256 signing headers (`X-Ots-Event`, `X-Ots-Delivery`, `X-Ots-Signature-256`).
  - Added `EventNotificationSent` and `EventAdminAction` audit event types, `SanitizeAuditPath` normalization for `/api/admin/*` (`/admin/users/{username}` scrubbing), `/api/notify/email`, and `/api/receipt/status`, `WithAuditObserver` auth-event webhook forwarding, and Prometheus counters (`ots_webhooks_dispatched_total`, `ots_webhooks_dropped_total`, `ots_notifications_sent_total`).
- **Read Receipts & Strictly Dual-Channel Server SMTP (`pkg/notify/receipts.go`, `pkg/notify/smtp.go`, `api_notify.go`, `api.go`):**
  - Added HMAC-SHA256 `ReceiptTokenSigner` (rejecting non-positive/expired claims), `NewReceiptStoreForStorage` (`memoryReceiptStore` capped at `100000` records and HA Redis `WATCH` + `TxPipelined` storage isolated under `<REDIS_KEY>.receipt:` / `io.ots.receipt:`), public `GET /api/receipt/status` (supporting `token` or `X-Ots-Receipt-Token`), `?receipt=true` creation wiring, and optional creator email notifications (`emailOnReveal`).
  - Implemented TLS-enforced (`STARTTLS` / `ImplicitTLS` + `net.Conn` deadlines) `SMTPMailer` and authenticated `POST /api/notify/email` strictly emitting key-free Channel 1 links (`<base>#<secret_id>`), rejecting key/fragment smuggling (`validateChannelOneSecretID`, `ErrInvalidBaseURL`), enforcing `AllowedRecipientDomains`, per-user email rate limits, CR/LF header sanitization, and HTML-escaped Go templates.
- **RBAC-Gated Admin Ops Console, REST API & CLI Parity (`api_admin.go`, `pkg/storage/storage.go`, `pkg/auth/rbac.go`, `cmd/ots-cli/cmd_admin.go`, `src/components/admin.vue`):**
  - Added fail-closed `RBACEvaluator.IsAdmin` (`policy.adminGroups` or `featurePolicies["admin"]`), `storage.HashPurger.PurgeByHash` (constant-time `MatchesIDHash`) across `memory`, `sqlite`, `badger`, and cluster `ForEachMaster` mutex-guarded `redis`, and protected `/api/admin/{stats,users,users/{username},audit,purge}` endpoints.
  - Added `ots-cli admin {stats,audit,purge,users list,users upsert,users delete}` supporting `--follow` bounded FIFO deduplication (`auditFollowCache`), `signal.NotifyContext` clean signal cancellation, `--timeout`/`OTS_INSTANCE`, and mapped CLI exit codes; built the Vue 3 `/admin` Ops Console (`Stats`, `Users`, `Audit Log`, `Emergency Purge`), `/api/settings` capability flags, Read Receipt toggle in `src/components/create.vue`, and Dual-Channel SMTP / receipt status UI in `src/components/display-url.vue`.

### Changed
- **Lifecycle, Security & Contract Hardening (`main.go`, `pkg/audit/logger.go`, `pkg/auth/`, `api_admin.go`, `api_notify.go`):**
  - Added `audit.EnsureEventDefaults` so webhooks share deterministic `EventID`s only after successful audit emission, ordered `api.Close()` before `auditLog.Close()`, enabled global `Referrer-Policy: no-referrer`, included `isAdmin` in `POST /api/auth/login` responses, authorized `IsAdmin` accounts in `RBACEvaluator.IsAuthorized`, restricted cookie-provider resolution (`local`), hardened trusted-proxy origin derivation (`IsHTTPSRequest`), and added `checkAuditReady` + input validation across admin user mutations and `/api/admin/purge`.
- **Documentation & Full Verification (`docs/`, `admin_notify_e2e_test.go`, `pkg/notify/notify_test.go`, `cmd/ots-cli/admin_cmd_test.go`, `tests/ui/`):**
  - Synchronized [docs/REVIEW.md](docs/REVIEW.md), [docs/IMPROVEMENTS.md](docs/IMPROVEMENTS.md), [docs/AUTH.md](docs/AUTH.md), [docs/AUDIT.md](docs/AUDIT.md), and [docs/openapi.yaml](docs/openapi.yaml) and regenerated `frontend/app.js`, `frontend/app.css`, and `frontend/api.html`; verified Redocly OpenAPI lint (`0 errors`), `eslint src --max-warnings 0`, `npx tsc --noEmit`, Vitest (`25 passed`), sequential `golangci-lint` (`0 issues` across all 6 Go modules), `go test -race -tags=e2e -count=1 ./...` across all Go test suites, and Playwright Chromium E2E (`7 passed`).

---

## [v1.60.1] - 2026-11-29

### Added
- **Active-Active Redis Sentinel & Cluster HA (`pkg/storage/redis/options.go`, `pkg/storage/redis/redis.go`, `pkg/storage/factory/factory.go`):**
  - Upgraded the Redis storage engine from `*redis.Client` to `redis.UniversalClient` supporting Sentinel (`redis+sentinel://`, `rediss+sentinel://`, `redis-sentinel://`, `rediss-sentinel://`), Cluster (`redis+cluster://`, `rediss+cluster://`, `redis-cluster://`, `rediss-cluster://`), multi-host `redis://` / `rediss://` URIs, `?addr=` parameters, anchored `tcp://` prefix normalization (`normalizeRedisSchemePrefix`), and bare storage-type env fallback (`isBareRedisType`, `REDIS_URL`, `REDIS_MASTER_NAME`, `REDIS_SENTINEL_ADDRS`, `REDIS_CLUSTER_ADDRS`, `REDIS_USERNAME`, `REDIS_PASSWORD`, `REDIS_SENTINEL_USERNAME`, `REDIS_SENTINEL_PASSWORD`, `REDIS_DB`, `REDIS_TLS`, `REDIS_TLS_SKIP_VERIFY`).
  - Rejected `route_by_latency` and `route_randomly` options so session/secret reads remain strongly consistent on primary masters, added `ForEachMaster` `Count()` scanning and Cluster `Ping()` shard readiness validation across every primary, bounded Redis operations with explicit context timeouts (`redisPingTimeout`, `redisOpTimeout`, `redisCountTimeout`), and cached `REDIS_KEY` at initialization (`RedisKeyPrefix()`).
- **Shared HA Auth State Across Clustered Nodes (`pkg/auth/session.go`, `pkg/auth/oidc.go`):**
  - Upgraded `RedisSessionStore` and `redisOIDCTxStore` (`NewSessionStoreForStorage`, `NewOIDCTxStoreForStorage`) to accept `redis.UniversalClient` across Standalone, Sentinel, and Cluster topologies, adding `resolveAuthRedisPrefix` so non-default `REDIS_KEY` namespaces isolate keys as `<REDIS_KEY>.session:` and `<REDIS_KEY>.oidc_tx:` without matching secret `Count()` scans (`<prefix>:*`).

### Changed
- **Active-Standby RWO Volume Failover Hardening (`pkg/storage/sqlite/sqlite.go`, `pkg/storage/badger/badger.go`):**
  - Enforced deterministic `PRAGMA wal_checkpoint(TRUNCATE);` verification inside SQLite `Close()` (`closeOnce.Do` + `checkpointWALTruncate`) for clean RWO volume handoff, and switched BadgerDB `Count()` (alongside `initCount()` and `startGCTicker()`) to live key-only (`PrefetchValues: false`) scans so native TTL expirations stay accurate across standbys (`s3://` intentionally omitted to preserve single-step atomic `ReadAndDestroy`).
- **E2E Suite Reorganization, Documentation & Full Verification (`oidc_rbac_e2e_test.go`, `ha_failover_e2e_test.go`, `docs/`, `tools/ots.sysconfig`):**
  - Renamed `phase9a_e2e_test.go` to [oidc_rbac_e2e_test.go](oidc_rbac_e2e_test.go) and added [ha_failover_e2e_test.go](ha_failover_e2e_test.go) (`TestPhase9BActiveActiveRedisClusterMultiNodeE2E` across independent Cluster-backed nodes and `TestPhase9BActiveStandbySQLiteAndBadgerFailoverE2E` verifying SQLite `-wal` truncation and BadgerDB RWO lock exclusivity), alongside expanded unit coverage in `pkg/storage/factory/factory_test.go`, `pkg/storage/redis/redis_test.go`, and `pkg/auth/oidc_test.go`.
  - Synchronized [docs/IMPROVEMENTS.md](docs/IMPROVEMENTS.md), [docs/REVIEW.md](docs/REVIEW.md), [docs/AUTH.md](docs/AUTH.md), [docs/k8s_example.yml](docs/k8s_example.yml), and [tools/ots.sysconfig](tools/ots.sysconfig); verified `golangci-lint` (`0 issues` across all 6 Go modules), `go test -race -tags=e2e -count=1 ./...` across all Go test suites, and `ci/translate` build cleanly.

---

## [v1.60.0] - 2026-11-28

### Added
- **Enterprise OIDC Federation (`pkg/auth/oidc.go`, `pkg/auth/middleware.go`, `pkg/auth/session.go`, `pkg/auth/identity.go`, `main.go`):**
  - Implemented OAuth2 Authorization Code + PKCE (`S256`) and `nonce` browser authentication (`GET /api/auth/oidc/login`, `GET /api/auth/oidc/callback`, `CompleteCallbackWithTTL`) alongside headless `Authorization: Bearer <jwt>` JWKS verification (`AuthenticateBearer`, `WWW-Authenticate: Bearer`) using `github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2`.
  - Added single-use `OIDCTxStore` (`memoryOIDCTxStore` bounded at `oidcMaxPendingTx = 10000` and HA Redis `redisOIDCTxStore` via `NewOIDCTxStoreForStorage`), `email_verified` gating for both `email` claims and `username` fallback, `redirectUrl` host validation (`resolveOIDCRedirectURL`, `errOIDCRedirectURL`), `?error=...` transaction consumption, redirect-blocked outbound HTTP client, and session TTL clamping via `CreateWithTTL`.
  - Extended `/api/auth/me` with `authorized` and `429` rate-limit responses, and updated frontend auth controls (`src/components/create.vue`, `src/components/navbar.vue`, `src/app.vue`) with `#otsAuthOIDCCard`, `redirect: 'manual'` opaque-redirect `401` recovery, `#otsForbiddenRetryBtn`, OIDC session-expiry feedback, and `authState.checked` navbar flash suppression.
- **Granular RBAC `FeaturePolicy` & Dual-Tier Per-User Rate Limiting (`pkg/auth/rbac.go`, `api.go`, `ratelimit.go`, `main.go`):**
  - Wired `RBACEvaluator.EvaluateFeature`, `IsFeatureAllowed`, and `HasFeaturePolicy` into secret creation (`POST /api/create`, `POST /api/create/raw`) supporting `create`, `create_raw`, and `attachments` policies, `create_raw` inheritance from `create`, and pre-read `r.ContentLength` rejection.
  - Enforced authenticated per-user sliding-window creation quotas (`policy.userRateLimit`, `policy.userRateWindowSeconds`, `--user-rate-limit`, `ConfigureUserRateLimiter`) keyed by `provider + username` prior to `ipRateLimiter` (preserving shared NAT IP budgets), with bounded shard keys (`defaultMaxLimiterKeysPerShard = 512`) and dynamic `Retry-After` responses (`AllowWithRetryAfter`).
- **Live Authelia ForwardAuth Validation (`tools/ots_builder.sh`):**
  - Added `--with-authelia [<path>]` live ForwardAuth validation with ephemeral Argon2 credential generation, Windows `cygpath -m` normalization, unified `EXIT` cleanup (`cleanup_validation`), `curl -fsS` readiness polling, and case-insensitive `awk` header validation.

### Changed
- **Hardening, Documentation & Full Verification (`pkg/audit/types.go`, `docs/`, `pkg/auth/oidc_test.go`, `phase9a_e2e_test.go`, `tests/ui/`):**
  - Hardened `SanitizeAuditPath` with `path.Clean` (`/api//burn/{id}` redaction) and updated `IAMConfigFileWrapper` (`IAM *IAMConfig` pointer) so `iam.enabled: false` overrides cleanly.
  - Synchronized [docs/AUTH.md](docs/AUTH.md), [docs/openapi.yaml](docs/openapi.yaml) (`frontend/api.html`), and [docs/REVIEW.md](docs/REVIEW.md); verified `eslint src --max-warnings 0`, `npx tsc --noEmit`, Vitest (`23 passed`), Vite build (`node ci/build.mjs`), sequential `golangci-lint` (`0 issues` across all 6 Go modules), `go test -race -tags=e2e -count=1 ./...` across all Go test suites, `bash -n tools/ots_builder.sh`, and Playwright Chromium E2E (`7 passed`).

---

## [v1.50.9] - 2026-11-27

### Added
- **Stateful Opaque Session Store & Auth API (`pkg/auth/session.go`, `pkg/auth/ratelimit.go`, `pkg/auth/middleware.go`, `api.go`, `main.go`):**
  - Added SHA-256-hashed 32-byte CSPRNG opaque session stores (`SessionStore`, `MemorySessionStore`, `RedisSessionStore`, and `NewSessionStoreForStorage` wired via `Storage.RedisClient()`) with `DefaultSessionTTL = 8h`, re-verifying active local users and groups on every request (`ResolveActiveIdentity`) so disabled or deleted accounts lose access immediately while preserving tokens across transient YAML parse errors.
  - Added `POST /api/auth/login` (`HandleLogin`), `POST /api/auth/logout` (`HandleLogout`), `GET /api/auth/me` (`HandleMe`), and additive `authRequired` / `authProvider` fields on `GET /api/settings`, issuing `HttpOnly; SameSite=Lax` `ots_session` cookies with dynamic `Secure` gating for TLS / trusted `X-Forwarded-Proto: https`, session rotation on re-login, audit rollback on fail-closed login/logout errors, and sanitized `/auth/*` audit paths (`pkg/audit/types.go`).
  - Added bounded dual sliding-window brute-force rate limiting (`loginRateLimiter`: 15 failed attempts / 15m per trusted client IP via `WithClientIPResolver` and 5 / 15m per username, `ErrTooManyAttempts` -> `429` + `Retry-After`) across both form login and HTTP Basic Auth, plus `http.NewCrossOriginProtection()` CSRF middleware ordering in `main.go`.
- **Vue 3 Local Auth Login Modal & Access-Aware UI (`src/auth.ts`, `src/components/login-modal.vue`, `src/components/navbar.vue`, `src/components/create.vue`, `src/app.vue`):**
  - Added deduplicated session bootstrapping (`initAuthSession`), navbar Sign In / signed-in user badge / Sign Out controls, Bootstrap 5 `AppLoginModal` with show/hide password and Escape dismissal, loading skeleton gating (`#otsLoadingCard`) to eliminate initial unauthenticated form flashes, distinct lock (`#otsAuthLockCard`), ForwardAuth (`#otsAuthForwardCard`), and RBAC `403` (`#otsAuthForbiddenCard`) overlays, and draft clearing on sign-out.
- **Argon2id Hardening, Cross-Process Locking & `ots-cli user hash-password` (`pkg/auth/local.go`, `pkg/auth/lock_*.go`, `cmd/ots-cli/cmd_user.go`):**
  - Added `AuthenticateCredentials` password length capping (`maxPasswordBytes = 1024`) and dummy Argon2id timing equalization, deleted-file cache clearing in `reloadIfNeeded`, cross-process `<usersFilePath>.lock` locking (`flock` / `LockFileEx`) for atomic `SaveUsers` / `UpdateUsers`, and `ots-cli user hash-password` with hidden terminal prompts (`golang.org/x/term`), `--password-stdin`, and whitespace-preserving input.

### Changed
- **Documentation, OpenAPI & Full Verification (`docs/`, `pkg/auth/auth_test.go`, `cmd/ots-cli/user_cmd_test.go`, `production_e2e_test.go`, `tests/ui/`):**
  - Updated [docs/AUTH.md](docs/AUTH.md), [docs/LOGIN_FORM_LOCALAUTH.md](docs/LOGIN_FORM_LOCALAUTH.md), [docs/openapi.yaml](docs/openapi.yaml), and [docs/REVIEW.md](docs/REVIEW.md) (Phase 8 marked complete); verified `eslint src --max-warnings 0`, `npx tsc --noEmit`, Vitest (`20 passed`), sequential `golangci-lint` (`0 issues` across all 6 Go modules), `go test -race -tags=e2e -count=1 ./...` across all Go modules, and Playwright Chromium E2E (`7 passed`, including live `--iam-config` cookie flow).

---

## [v1.50.8] - 2026-11-26

### Added
- **Non-Blocking Enterprise NDJSON Audit Pipeline (`pkg/audit/`, `main.go`, `api.go`, `pkg/auth/middleware.go`, `pkg/metrics/`, `pkg/storage/`):**
  - Implemented buffered asynchronous NDJSON audit logging in `pkg/audit` (`New`, `NewWithWriter`, `BufferSize`, `Emit`, `EnsureAvailable`, `FailClosed`, `Close`) with `DefaultBufferSize = 10000`, graceful shutdown queue drain + sync, empty `"groups":[]` JSON serialization via `Actor.MarshalJSON`, SHA-256 secret correlation (`HashResourceID` + `PrefixSecretID`), and sanitized API paths (`SanitizeAuditPath`) without ever logging plaintext secrets, raw secret IDs, or encryption keys.
  - Added `--log` (`OTS_AUDIT_LOG`), `--log-buffer-size` (`OTS_LOG_BUFFER_SIZE`), and `--audit-fail-closed` (`OTS_AUDIT_FAIL_CLOSED`) configuration in `main.go`, documented them in `tools/ots.sysconfig` and `docs/AUDIT.md`, and marked Phase 7 complete in `docs/REVIEW.md`.
  - Added `Storage.Type() string` across all five storage backends (`memory`, `sqlite`, `badger`, `redis`, `memcached`), wired IAM audit events (`auth_success`, `auth_failure`, `authz_denied`) and pre-flight `503` checks in `pkg/auth/middleware.go` (`WithAuditLogger`), wired secret lifecycle events (`secret_created`, `secret_accessed`, `secret_burned`, `secret_burn_failed`) and atomic create rollback (`completeCreate` / `rollbackCreatedSecret`) in `api.go`, and added the `ots_audit_events_dropped_total` metric in `pkg/metrics/`.
  - Added unit tests ([audit_test.go](pkg/audit/audit_test.go), [metrics_test.go](pkg/metrics/metrics_test.go)) and E2E suites ([production_e2e_test.go](production_e2e_test.go): `TestPhase7AuditPipelineE2E`, `TestPhase7FailClosedHTTPAndRollbackE2E`, `TestPhase7AuditBinaryFlagsAndGracefulDrainE2E`) verified with `golangci-lint` (`0 issues` across all 6 Go modules) and `go test -race -count=1 ./...`.

---

## [v1.50.7] - 2026-11-25

### Changed
- **Zero-Legacy `OTSGCM2` Cryptography (`pkg/client/crypto.go`, `src/crypto.ts`):**
  - Replaced PBKDF2-300k and `OTSGCM1` with 1-pass **HKDF-SHA256** (`info: "ots-gcm-v2"`) using stdlib `crypto/hkdf` and WebCrypto `HKDF`, binding the 35-byte `"OTSGCM2" || salt || nonce` header via AES-GCM **AAD** and returning raw binary ciphertext bytes cleanly (`pkg/client` race suite runtime dropped from `45.196s` to `1.136s`).
  - Removed legacy OpenSSL `Salted__` AES-256-CBC, MD5 (`AllowLegacyMD5`), PKCS#7, and Base64 decode shims across Go and TypeScript.
- **Zero-Base64 `OTSM2` Container & Pure Binary HTTP/Storage (`pkg/client/`, `src/`, `api.go`, `pkg/storage/`, `cmd/ots-cli/`):**
  - Replaced JSON+Base64 `OTSMeta` attachments with a contiguous pre-sized length-prefixed binary container (`OTSM2\x02`) in [otsMeta.go](pkg/client/otsMeta.go) and [ots-meta.js](src/ots-meta.js).
  - Updated `POST /api/create/raw` (`?reads=`, `expires_at`, `Content-Length` pre-sized reading) and routed both the Vue 3 SPA and Go SDK/CLI exclusively over binary `application/octet-stream` transport (`CreateWithOpts`, `FetchWithKeyContext`, `requestSecret`), while keeping REST JSON/form `/api/create` and `/api/get/{id}` endpoints on `api.go` for `curl`/Ansible/OpenAPI callers.
  - Replaced Redis (`cjson`) and Memcached JSON+Base64 payload wrappers with a shared 5-byte binary storage header (`storage.EncodeBinaryEntry` / `DecodeBinaryEntry`) and raw Lua byte slicing.
  - Removed `base64-js` (`package.json`), redundant `CreateRawWithOpts*` / `--raw` CLI flag (`cmd_create.go`), added conditional segmented expiry pills (`<= 5` choices) in `src/components/create.vue`, synced specs (`docs/AES-256-GCM.md`, `docs/BASE64OPT.md`, `docs/OTSMeta-format.md`, `docs/UI.md`), and updated `docs/REVIEW.md` with the Phases 6–9 roadmap.

---

## [v1.50.6] - 2026-11-24

### Changed
- **Stdlib `net/http.ServeMux` Routing (`api.go`, `main.go`, root `*_test.go`):**
  - Replaced `github.com/gorilla/mux` with Go 1.22+ `net/http.ServeMux` method-and-path routing (`"GET /get/{id}"`, `"POST /create/raw"`, `"POST /burn/{id}"`, `"GET /settings"`, `r.PathValue("id")`, and `APIServer.MountAPI` / `APIServer.Register(r *http.ServeMux)`).
  - Updated `(s *Server) handler()` to mount `/api/`, `"GET /metrics"` (with subnet `403 Forbidden` enforcement), `"GET /robots.txt"`, `"GET /{$}"`, and `"/"` static asset fallback (`assetDelivery` returning `405` + `Allow: GET, HEAD` without `ServeMux` pattern collisions), and migrated routing unit/E2E tests to `http.NewServeMux()` and `req.SetPathValue`.
- **Stdlib `log/slog` Migration & Dependency Removal (All 6 Go Modules):**
  - Replaced `github.com/sirupsen/logrus` with stdlib `log/slog` (`TextHandler` / `JSONHandler` matching `--log-format`, `--log-level`, and `--log-file-path`) via injected `*slog.Logger` (`slog.DiscardHandler` default in quiet library/CLI/test contexts) across the root server (`main.go`, `api.go`, `helpers.go`), shared packages (`pkg/auth.NewAuthMiddlewareWithLogger`, `pkg/customization.LoadWithLogger` / `ApplyFixesWithLogger`, `pkg/client.Logger`), `cmd/ots-cli`, and `ci/translate`.
  - Pruned `github.com/gorilla/mux` and `github.com/sirupsen/logrus` from all six `go.mod` / `go.sum` files and verified `golangci-lint` (`0 issues`), `go test -race -count=1 ./...` (`-tags=e2e` on root), Vitest (`17/17`), and Playwright E2E (`5/5`).

---

## [v1.50.5] - 2026-11-23

### Added
- **Full-Router, CLI Subprocess, & Storage Concurrency E2E Coverage (`production_e2e_test.go`, `cmd/ots-cli/cli_e2e_test.go`, `main_test.go`, `pkg/storage/`):**
  - Expanded `production_e2e_test.go` with full `setupHTTPHandler()` E2E coverage (`TestFullRouterSecurityAndEdgeCasesE2E`, `TestAuthSecurityRegressionFullRouterE2E`) testing CSP/nonce/`nosniff`/`DENY`/`no-referrer` headers, `.woff2` MIME, `/metrics` `403`, `Sec-Fetch-Site: cross-site` CSRF blocking, default XFF anti-spoofing with `429` rate limiting, `413` `MaxBytesReader`, raw non-UTF-8 `base64`/`application/octet-stream` retrieval, form-urlencoded `reads` validation, and local/ForwardAuth RBAC/spoofing regressions.
  - Expanded `TestAllFiveStorageBackendsLiveE2E` against live HTTP endpoints for Memory, real Redis/Valkey Lua execution via `github.com/alicebob/miniredis/v2` (`TestRedisRealLuaWithMiniredis`), loopback Memcached, disk SQLite restart, and disk BadgerDB restart, plus `testing/synctest` and `-race` concurrency tests in `pkg/storage/{memory,sqlite,badger}` and `ipRateLimiter`.
  - Added compiled binary subprocess E2E (`TestSubprocessOTSServerAndCLIE2E` in `cmd/ots-cli/cli_e2e_test.go`) covering CLI exit codes `0..7`, `--user`, `--header`, `--key`, `--file-dir`, `--secret-from`, STDIN/`--no-trim`, `--raw`, `user add --create-ots-link`, and multi-read `burn`; fixed `FetchWithKeyContext` (`pkg/client/client.go`) to return `ErrInvalidURL` on empty fragment secret IDs and kept `Secret.serialize` (`pkg/client/otsMeta.go`) side-effect-free.
  - Added `race_enabled_test.go` / `race_disabled_test.go` build-tagged attachment sizing in root and `pkg/client` to eliminate multi-GB `-race` OOMs while keeping full boundary sizes in standard test runs.
- **Frontend Unit & Playwright Browser E2E Suites (`tests/ui/unit/components-and-crypto.test.ts`, `tests/ui/e2e/`):**
  - Added Vitest coverage for `crypto.ts` (`enc`/`dec` `OTSGCM1`), `OTSMeta`, `GrowArea`, `AppDisplayURL`, `AppSecretDisplay` (two-phase wrong-key cached retry and `JSZip`/`SHA256SUMS`/Zip Slip sanitization), and `AppCreate` (`customBannerHTML` DOMPurify sanitization).
  - Updated `tests/playwright.config.ts` (`go run . -customize tests/ui/e2e/customize.e2e.yaml`, `reuseExistingServer: !process.env.CI`), added `tests/ui/e2e/customize.e2e.yaml`, and expanded `tests/ui/e2e/ui-browser.spec.ts` to 5 specs including attachment ZIP inspection, multi-read burn, `401` UX, and bidirectional Playwright Chromium ↔ `ots-cli` cross-decryption.

### Changed
- **Documentation & Deployment Alignment (`docs/`, `tools/`, `Makefile`):**
  - Reconciled `docs/openapi.yaml` with `201`/`200` status codes, `reads` body parameter, and `err_id` schema (updating `redocly build-docs` in `Makefile`), and aligned `docs/AUDIT.md`, `docs/AUTH.md`, `docs/LOGIN_FORM_LOCALAUTH.md`, `docs/BASE64OPT.md`, `docs/OTSMeta-format.md`, and `docs/IMPROVEMENTS.md` with implemented behavior.
  - Aligned `docs/Dockerfile` (`golang:1.27-alpine`, binary path), `docs/k8s_example.yml` (`>= 256Mi` memory limits), `tools/ots.service`, `tools/ots.sysconfig`, and `tools/ots-config.yaml` (full 24-field `Customize` reference and systemd hardening).
- **Zero-Warning Lint & Type-Check Gate (All 6 Go Modules, `tsc`, `oxlint`, `eslint`, `Makefile`):**
  - Resolved all `golangci-lint` findings (`.`, `pkg/client`, `pkg/customization`, `pkg/tplfunc`, `ci/translate`, `cmd/ots-cli`, plus `--build-tags=e2e`), unified `gci` config on `prefix(github.com/edsilegxrepo/ots)`, added `src/env.d.ts` and `.oxlintrc.json`, configured `eslint.config.mjs` (`vue/comment-directive` + `camelcase: ["error", { properties: "never" }]` + targeted trusted `vue/no-v-html` annotations) for `eslint src --max-warnings 0`, and added a unified `make lint` target.

---

## [v1.50.4] - 2026-11-22

### Changed
- **Server Consolidation, CSRF Protection & Middleware Performance (`main.go`, `api.go`, `helpers.go`, `ratelimit.go`, `pkg/metrics/`, `pkg/auth/`, `pkg/storage/`):**
  - Encapsulated server runtime state into `Server` in `main.go`, confined `cust.OverlayFSPath` through `os.OpenRoot`, pre-compiled `MetricsAllowedSubnets` (`parseCIDRs`), added Go stdlib `http.NewCrossOriginProtection()` CSRF middleware, sorted `CSP.String()` directives, and added `Cache-Control: public, max-age=86400` on static assets.
  - Extracted shared `enforceRateLimit` and `parseValidatedExpiry` helpers in `api.go`, enforced `DisableExpiryOverride` and `reads == 1` validation on `/api/create/raw`, validated form-urlencoded `reads` in `/api/create`, and refactored `pkg/metrics` to isolated per-collector Prometheus registries (`NewWithRegistry`) with pointer receivers.
  - Pooled `*gzip.Writer` in `gzipMiddleware` (`Vary: Accept-Encoding`, skipping `.woff2` and precompressed asset formats), switched `ipRateLimiter.Allow` / `cleanup` to in-place slice filtering and `getClientIP` to zero-allocation right-to-left `X-Forwarded-For` scanning, deduplicated `GenerateUUID()` into `pkg/storage` (panicking fail-closed on `crypto/rand` failure), and pruned dead code (`DecodeBase64Pooled`/`byteBufferPool`, `extractOTSAttachedFilenames`, `apiServer`/`newAPI`, `HTPasswdConfig`, `IsFeatureAllowed`).
- **Client SDK, Crypto Modernization & CLI Flag Alignment (`pkg/client/`, `pkg/customization/`, `cmd/ots-cli/`):**
  - Migrated `pkg/client/crypto.go` PBKDF2 key derivation to stdlib `crypto/pbkdf2`, gated legacy OpenSSL `openSSLMD5KDF` decryption behind opt-in `AllowLegacyMD5`, and zeroed derived key/IV/padded slices cleanly.
  - Exposed `maxSecretSize` in `/api/settings` (`pkg/customization`), enforced `ErrSecretTooLarge` in `SanityCheck`, synced Go `Secret` (`OTSMeta`) with `src/ots-meta.js` (`Message`, `MessageFormat`, `Version`), enforced `Reads <= 1` (`ErrInvalidInput`) on raw creation, and fixed `BurnWithContext` to use `u.JoinPath(".", "api", "burn", url.PathEscape(secretID))` with `RawQuery` cleared.
  - Promoted `--user` and `--header` to `rootCmd.PersistentFlags()`, added `--key` on `fetch` and `--raw` / `--no-trim` (plus 10 MiB interactive scanner buffer) on `create`, enabled authenticated requests in `info`, deduplicated password generation across `cmd/ots-cli` onto `client.GeneratePassword`, changed `--users-file` default to `/etc/ots/users.yaml`, and enforced strict `--provider` validation in `user add`.
- **Frontend Cleanup, Enterprise UI/UX & Tooling (`src/`, `frontend/index.html`, `ci/translate/`, `package.json`, `tsconfig.json`):**
  - Updated `navbar.vue` to receive `customize` via props, guard `window.getTheme?.()`, constrain `appIcon` height (`28px`), and expose a locale switcher when multiple locales are active; added `mustToJson` for `window.version` in `frontend/index.html`; deduplicated `generatePassphrase` in `src/helpers.ts`; removed dead `fixTooltip` in `qr-button.vue`; fixed MIME wildcard fallback (`image/*`), `/api/isWritable` connectivity error handling, and `maxSecretReads > 5` support in `create.vue`.
  - Applied enterprise UI polish: centered `860px` container (`ots-vault-container`), concise `AES-256-GCM` badge, drag-and-drop file dropzone with quota display and collapsible extension list, secret input masking toggle, 2-tab Single Link / Split-Channel delivery view with separated Burn footer in `display-url.vue`, masked `#decryptionKeyInput` toggle + Enter submit and theme-adaptive contrast tokens (`bg-body-tertiary text-body`) in `secret-display.vue`, and data-driven tabs + `mailto:` action in `message-modal.vue`.
  - Removed obsolete `ToJSON()` in `ci/translate/translation.go`, omitted incomplete (`<100%`) translations during `ci/translate` JS rendering, initialized root `go.work`, added `tsconfig.json` (`^6.0.0` TypeScript for `@typescript-eslint`), ran `tools/modules_update.sh --js --verify`, and rebuilt embedded `frontend/app.js`.

---

## [v1.50.3] - 2026-11-21

### Fixed
- **Lock-Free Local Auth Verification & Concurrent Reloads (`pkg/auth/local.go`):**
  - Refactored `AuthenticateBasic` to reload on file mtime change, copy matching `UserRecord` (and cloned `Groups`) under `RLock`, and run Argon2id `VerifyPassword` completely lock-free, eliminating global login contention.
  - Replaced fixed `.tmp` filename in `SaveUsers` with `os.CreateTemp`, explicit `0o600` permissions, and bounded retry backoff on transient Windows/POSIX rename and reload races.
- **`storageBytes` Quota Drift, Underflow & TOCTOU (`api.go`, `pkg/storage/`):**
  - Introduced atomic CAS `reserveStorage` / `releaseStorage` (clamped at `0`) via shared `reserveAndCreate`, plus optional `ByteSizeProvider` (`StorageBytes()`) across `memory`, `sqlite`, and `badger` for cold-start sync and automatic TTL expiration reclamation.
- **Storage Backend Hardening, Readiness Checks & Factory (`pkg/storage/`, `api.go`):**
  - Added cross-platform `ParseStorageURIPath` (`file://`, relative `./`, `/C:/...`, `C:\...`), multi-host `memcached://` and special-char `redis://` URI routing in `factory.CreateStorageEngine`, and wired `/api/healthz` and `/api/isWritable` to real `PingChecker` checks (`503` on failure).
  - Hardened Memcached (`Delete` `ErrCacheMiss` final-read race check, `> 30` day Unix TTL conversion, `Close`/`Ping`), SQLite (pooled DSN PRAGMAs + `_txlock=immediate`, uniform `<= now` expiration across ticker/`Count`/`ReadAndDestroy`/`Purge`), BadgerDB (startup `initCount()`, `ErrConflict` retry loop, post-commit `countTracker`, `Purge` expiration check/decrement, `RunValueLogGC` drain loop), and Memory (`Close()`, expired `Count()`/`Purge()` checks).
- **Graceful Server Lifecycle & Goroutine Cleanup (`main.go`, `ratelimit.go`):**
  - Added `ipRateLimiter.Close()` and `APIServer.Close()`, refactored `main()` into `run() int` with `signal.NotifyContext` and `sync.WaitGroup.Go` cleanly stopping background tickers and closing storage engines (`io.Closer`) and `logFile` on exit/errors, and configured full `http.Server` timeouts (`ReadHeaderTimeout: 5s`, `ReadTimeout: 2m`, `WriteTimeout: 2m`, `IdleTimeout: 120s`, `MaxHeaderBytes: 1 MiB`).
- **Frontend State, Blob Revocation & WebCrypto Guards (`src/`):**
  - Ensured `createRunning`/`secretLoading` resets in `.finally()`, cached `fetchedCiphertext` and deferred `history.replaceState` for local dual-channel key retries, loaded attachment buffers via `Promise.all`, revoked blob URLs in `unmounted()`/`confirmBurnSecret()`, surfaced failed burn errors, guarded `window.crypto.subtle` and passed `Uint8Array` to `computeSHA256`, registered `DOMPurify.addHook` once at module init with Markdown HTML escaping, and guarded `decodeURIComponent` / `=` cookie parsing.

### Added
- **Typed Client Errors & Granular Exit Codes (`pkg/client/errors.go`, `cmd/ots-cli/main.go`, `main.go`):**
  - Added typed sentinel errors (`ErrInvalidURL`, `ErrNetwork`, `ErrSecretNotFound`, `ErrUnauthorized`, `ErrForbidden`, `ErrRateLimited`, `ErrPayloadTooLarge`, `ErrStorageFull`) and `HTTPStatusError`, mapped `errors.Is` cleanly to CLI exit codes `0..7`, and routed server log-file I/O errors to `ExitFileIOError`.
- **Cross-Platform OS & Container Hardening (`main.go`, `pkg/customization/`, `cmd_fetch.go`, `ci/packager.sh`):**
  - Registered `.woff2` (`font/woff2`) MIME type for `FROM scratch` containers, switched `checkDirWritable` to `os.CreateTemp`, returned explicit `403 Forbidden` on unauthorized `/metrics` requests, clamped/trimmed `Customize` limits and `MetricsAllowedSubnets`, and updated `ci/packager.sh` to emit `.zip` archives for `windows/*` builds.

---

## [v1.50.2] - 2026-11-20

### Security
- **Auth & RBAC Hardening (`pkg/auth/`, `main.go`):**
  - Enforced fail-closed checks in `AuthenticateBasic` rejecting empty password hashes and non-`local` provider accounts, and enforced strict connector isolation (`local` vs `forwardauth`).
  - Bounded Argon2id `memory`, `iterations`, `parallelism`, salt, and hash decode parameters in `VerifyPassword` to prevent OOM/CPU DoS.
  - Updated `RBACEvaluator.IsProtectedEndpoint` to use segment-prefix matching so `/api/burn/{id}` and `/api/isWritable` enforce RBAC rules accurately.
  - Replaced fatal startup exits in `main.go` `setupHTTPHandler` with structured error returns mapped to dedicated exit codes (`ExitAuthError`, `ExitConfigError`, `ExitFileIOError`).
- **Rate Limiter Proxy Spoofing Fix (`ratelimit.go`, `pkg/customization/`):**
  - Disabled implicit proxy header trust when `trustedProxies` is empty, trimmed `TrustedProxies` entries, clamped negative customization limits, and implemented right-to-left `X-Forwarded-For` traversal with `net.ParseIP` validation on `X-Real-IP` / parsed client IPs.
- **Request Body Size Enforcement & Binary Payload Integrity (`api.go`):**
  - Enforced `http.MaxBytesReader` limits with HTTP `413` (`errorReasonSecretSize`) responses on both `handleCreate` and `handleCreateRaw`.
  - Eliminated silent UTF-8 replacement corruption (`\uFFFD`) on non-UTF-8 raw binary secrets by encoding `SecretEncoding: "base64"` in JSON responses and supporting raw `Accept: application/octet-stream` retrieval.
- **Frontend XSS, Safe URLs & Zip Slip Mitigations (`src/`, `tests/ui/unit/security-helpers.test.ts`):**
  - Replaced `v-html="error"` in `src/app.vue` with safe text binding (`safeError`), filtered `footerLinks` with strict URL scheme checks (`http:`, `https:`, relative `/`), sanitized `customBannerHTML` in `src/components/create.vue` and HTML previews in `src/components/message-modal.vue` via `DOMPurify.sanitize` + `escapeHTML`, and sanitized attachment filenames in `src/components/secret-display.vue` `downloadBundle()` to block Zip Slip traversal and `SHA256SUMS` collisions.
- **CLI Redaction & Path Confinement (`cmd/ots-cli/`):**
  - Redacted `#id|key` URL fragments in `burn` logs, removed plaintext password STDOUT output when `--create-ots-link` is used in `user add`, and confined attachment writes inside `--file-dir` across both `/` and `\` separators via `os.OpenRoot` with `O_CREATE|O_EXCL|O_WRONLY` (`0o600`).

### Fixed
- **Redis Storage Lua & Atomic Purge (`pkg/storage/redis/`, `pkg/storage/factory/`):**
  - Fixed missing `end` statements in `luaReadAndDestroy`, preserved sub-second `PTTL` expiry (`PX`) and exact binary/Base64 payload decoding, implemented atomic `luaPurge`, wired `storageURL` from `factory.CreateStorageEngine` into `redis.New(storageURL)` with `REDIS_URL` fallback, and added startup `Ping()` verification.
- **Frontend Vue 3 `v-model` Reactivity (`src/components/growarea.vue`, `src/components/secret-display.vue`):**
  - Migrated `GrowArea` from legacy `value`/`input` to Vue 3 `modelValue`/`update:modelValue`.
- **CLI `burn` & `fetch` Core Flows (`cmd/ots-cli/cmd_burn.go`, `cmd/ots-cli/cmd_fetch.go`, `cmd/ots-cli/cmd_create.go`):**
  - Switched `burnRunE` from `client.Fetch` to `client.Burn`, exposed shared `--user`/`--header` flags on `burn` and `fetch`, and preserved underlying error wrapping in `fetchRunE`.
- **Test & Translation Build Unblocks (`pkg/tplfunc/`, `pkg/customization/`, `ci/translate/`):**
  - Resolved broken compilation/assertions in `tplfunc_test.go`, `customize_test.go`, and `ci/translate/translation.go`, and increased default `pkg/client.RequestTimeout` from `5s` to `30s` with context-aware `E2E` timeouts.

### Changed
- **Go `1.27` Toolchain & Unbiased Client PRNG (`go.mod`, `docs/Dockerfile`, `pkg/client/`):**
  - Synchronized all 6 Go modules (`pkg/customization`, `pkg/tplfunc`, `pkg/client`, `cmd/ots-cli`, `ci/translate`, and root) to `go 1.27` (`-toolchain=none`) with updated dependencies verified clean by `govulncheck ./...`, updated `docs/Dockerfile` builder to `golang:1.27-alpine`, and implemented unbiased `crypto/rand.Int` password generation plus `*WithContext` client SDK APIs.

---

## [v1.50.1] - 2026-08-12

### Added
- **Master E2E Integration & UI Testing Suite (`tests/`, `src/components/message-modal.test.ts`):**
  - Added Authelia OIDC/ForwardAuth integration test configuration suite in `tests/config/authelia/` and `tests/docker-compose.authelia.yml`.
  - Added Playwright browser E2E test suite setup (`tests/playwright.config.ts`, `tests/ui/chromium-resolver.ts`, `tests/ui/e2e/ui-browser.spec.ts`).
  - Added Vitest Vue UI component test setup (`tests/vitest.config.mts`, `src/components/message-modal.test.ts`).
- **CLI Management & Timeout Enhancements (`cmd/ots-cli/`):**
  - Expanded `ots-cli` with user management commands (`user add`, `user list`, `user disable`, `user delete`).
  - Added `OTS_CLIENT_TIMEOUT` environment variable support and `-t` / `--timeout` override flags for CLI secret retrieval.

### Changed
- Unified compilation outputs (`ots`, `ots-cli`, `translate`) to `testfiles/bin/`.
- Hardened Windows MSYS2 build execution in `Makefile` and `ci/packager.sh`.
- Standardized `.gitignore` using standard template with dedicated `# Repo Specific` rules.

### Refactored
- Reorganized system documentation, Dockerfile, and Compose manifests into `docs/`.
- Verified all 65 translation keys across 16 languages against English authority (`i18n.yaml`).

### Removed
- Purged obsolete CI workflows (`.github/workflows/`), `.forgejo/`, `.dockerignore`, `.git_changerelease.yaml`, and dead scripts.

---

## [v1.50.0] - 2026-08-08

### Added
- **Milestone 1: Authenticated Encryption (AES-256-GCM AEAD & Security Hardening):**
  - **AES-256-GCM AEAD Mode (`pkg/client/crypto.go`, `src/ots-meta.js`):** Migrated payload encryption from AES-256-CBC to AES-256-GCM with built-in 128-bit (16-byte) authentication tag integrity verification and NIST SP 800-38D 96-bit (12-byte) nonces, eliminating padding oracle timing attacks and ciphertext tampering.
  - **PBKDF2-HMAC-SHA256 Key Derivation:** Standardized on PBKDF2-HMAC-SHA256 with 300,000 iterations and 16-byte random salt per payload.
  - **`OTSGCM1` Version Protocol & Dual-Cipher Router:** Introduced magic string prefix `OTSGCM1` (7 bytes) for payload auto-routing, preserving 100% backward compatibility for pre-v1.50.0 legacy OpenSSL CBC secrets (`Salted__`).

- **Milestone 2: Database Storage Normalization (`[]byte` / `BLOB` Normalization):**
  - **33.3% Storage Footprint Savings:** Refactored `storage.Storage` interface and all 5 backend engines (Redis, Memcached, SQLite, BadgerDB, In-Memory) to persist raw binary `[]byte` buffers instead of ASCII Base64 strings.
  - **SQLite BLOB Schema & Performance PRAGMAs (`pkg/storage/sqlite`):** Updated table schema to `payload BLOB NOT NULL`, added `PRAGMA temp_store=MEMORY;` and `PRAGMA cache_size=-64000;` (64 MB page cache) for high-concurrency throughput.
  - **BadgerDB ZSTD Block Compression (`pkg/storage/badger`):** Enabled ZSTD compression (`options.WithCompression(options.ZSTD)`) for embedded LSM value log storage.
  - **Redis & Memcached Binary Bytes (`pkg/storage/redis`, `pkg/storage/memcached`):** Updated Redis `rdb.Set` / atomic LUA scripts and Memcached CAS items to store raw byte arrays.

- **Milestone 3: Payload Efficiency & High-Capacity Binary Streaming:**
  - **Single-Encoding Attachment Pipeline (`pkg/client/otsMeta.go`, `src/ots-meta.js`):** Eliminated double-Base64 encoding on file attachments by keeping attachment bytes raw inside internal `OTSMeta` structs prior to payload encryption (~25% wire size reduction).
  - **Unpadded URL-Safe Base64 (`RawURLEncoding`):** Standardized on RFC 4648 §5 Base64URL (`-`, `_`, no `=` padding) across Go SDK and JS Web SPA, eliminating URL-escaping issues in browser fragments and query parameters.
  - **Zero-Allocation Buffer Pooling (`helpers.go`):** Implemented `sync.Pool` buffer recycling for Base64 decoding, eliminating GC heap allocation churn under high API load.
  - **Direct Binary Streaming (`POST /api/create/raw`):** Added `application/octet-stream` endpoint for files exceeding 10 MB, bypassing JSON and Base64 entirely for 0% encoding overhead.

- **Milestone 4: UI UX Refinements & Testing Quality Strategy (80%+ Coverage Goal):**
  - **HTML Sender Note Rendering (`src/components/secret-display.vue`):** Updated HTML message display to render rich formatted HTML only by default, providing an aligned `[ Show Code ]` toggle button to view sanitized HTML source code on demand.
  - **Master Production Live E2E Integration Suite (`production_e2e_test.go`):** Implemented master live E2E integration suite validating 9 real-life production scenarios (Client SDK lifecycle, dual-channel split keys, premature secret burning, multi-read reusability counters, file extension security filters, raw streaming, storage caps, custom expiry overrides, and 20 parallel worker goroutines under high concurrency).
  - **ForwardAuth IAM Proxy Protection E2E:** Added live reverse proxy header authentication E2E testing for Authelia / Traefik / Nginx (`X-Forwarded-User`, `X-Forwarded-Groups`).
  - **Storage Engine Matrix E2E Verification:** Verified secret creation, attachment delivery, and one-time destruction across all 5 pluggable backends (Memory, SQLite, BadgerDB, Redis, Memcached).
  - **Complete Removal of External Domain Dependencies:** Removed 100% of external `ots.fyi` domain references across CLI defaults, openapi specs, and SDK documentation, standardizing on local server endpoints (`http://127.0.0.1:3000/`).
  - **Clean Test Artifact Guarantee:** Standardized 100% of test temporary directory objects on Go's `t.TempDir()`, preventing repository pollution.

---

## [v1.43.0] - 2026-08-07

### Added
- **Expanded CLI Utility Commands (`cmd/ots-cli`):**
  - **Flexible Secret Note Creation (`cmd_create.go`):** Added support for passing secret note content via positional arguments (`ots-cli create "my secret note"`), `-n` / `--note` flags, interactive terminal prompts when STDIN is a TTY, and seamless combination with file attachments (`-f`).
  - **Server Settings & Info Query (`cmd_info.go`):** Introduced `ots-cli info [instance]` (aliased as `settings` and `status`) to query OTS server limits, maximum payload caps, and allowed file extension rules (`GET /api/settings`) with optional `--json` formatting.
  - **Instant Secret Destruction (`cmd_burn.go`):** Introduced `ots-cli burn <url>` (aliased as `destroy` and `expire`) to fetch and permanently burn a secret on demand.
  - **Password Generation Subcommand (`cmd_genpass.go`):** Introduced `ots-cli genpass [--length N]` (aliased as `generate-password` and `passwd`) to generate cryptographically secure random passwords via `crypto/rand`.
- **Redis Storage Unit Testing (`pkg/storage/redis/redis_test.go`):**
  - Added unit test suite validating `REDIS_URL` connection URL parsing, error handling for missing/invalid URIs, and custom key prefix namespace formatting (`REDIS_KEY`).

### Refactored & Changed
- **Workspace Module Rename (`github.com/edsilegxrepo/ots`):**
  - Updated module declarations, `replace` directives, and internal package imports across root, `pkg/client`, `pkg/customization`, `pkg/tplfunc`, `ci/translate`, and `cmd/ots-cli` from `github.com/Luzifer/ots` to `github.com/edsilegxrepo/ots`.
- **Complete Purge of Third-Party Luzifer Dependencies (`pkg/client`, `main.go`, `helpers.go`, `ci/translate`):**
  - **Native OpenSSL Cryptography (`pkg/client/crypto.go`):** Replaced `github.com/Luzifer/go-openssl/v4` with a pure Go 1.26+ implementation utilizing `crypto/cipher`, `crypto/aes`, `crypto/sha512`, `crypto/rand`, and `golang.org/x/crypto/pbkdf2`. Features constant-time PKCS7 unpadding via `crypto/subtle.ConstantTimeByteEq` to prevent padding oracle timing attacks, Base64 auto-decoding, and legacy OpenSSL MD5 KDF fallback for 100% backward compatibility.
  - **Native Layered Filesystem (`helpers.go`):** Replaced `github.com/Luzifer/go_helpers/file` (`FSStack`) with a pure Go `fsStack` layered filesystem implementing `io/fs.ReadFileFS`.
  - **Native HTTP Middlewares (`helpers.go`):** Replaced `github.com/Luzifer/go_helpers/http` with pure Go `gzipMiddleware` (hardened to suppress `Content-Encoding: gzip` on `204 No Content` / `304 Not Modified` responses), `httpLoggerMiddleware`, and `CSP` security header builder.
  - **Native CLI & Server Flag Parsing (`main.go`, `ci/translate/main.go`):** Replaced `github.com/Luzifer/rconfig/v2` with Go standard `flag` package parsing and environment variable fallbacks (`LISTEN`, `CUSTOMIZE`, `SECRET_EXPIRY`, `STORAGE_TYPE`, `ENABLE_TLS`, `IAM_CONFIG`).

### Documentation & Testing
- Reconciled `README.md`, `ARCHITECTURE.md`, and `TESTING.md` against standard library code changes, new module paths, and expanded CLI live E2E test suite (`TestCLICreateNoteViaPositionalArgumentAndNoteFlag`, `TestCLINewCommands`, `TestCLIBurnAndInfoE2EAgainstLiveServer`).

---

## [v1.42.0] - 2026-08-07

### Security & Validation
- **API-Level Extension Filtering (`api.go`, `api_test.go`):**
  - Enforced server-side file extension validation directly in `POST /api/create` handler, eliminating security risks from unauthenticated API requests attempting to bypass Vue frontend validation.
  - Automatically decodes unencrypted `"OTS1"` metadata containers to inspect attached filenames, cross-referencing against configured `cust.AcceptedFileTypes` and group aliases (`@images`, `@office`, `@security`).
  - Immediately rejects invalid file uploads with HTTP `400 Bad Request` and `{"success": false, "error": "file_extension_not_allowed"}`.

### Added
- **Pluggable Storage Backends (`pkg/storage/factory`, `pkg/storage/memcached`, `pkg/storage/sqlite`, `pkg/storage/badger`):**
  - **Unified Storage Factory (`pkg/storage/factory`):** Introduced connection URI engine supporting `memory://`, `redis://`, `memcached://`, `sqlite://`, and `badger://`.
  - **Memcached Distributed Engine (`pkg/storage/memcached`):** Integrated 100% pure Go `github.com/bradfitz/gomemcache` driver with Compare-And-Set (CAS) atomic read-and-destroy semantics.
  - **SQLite Relational Engine (`pkg/storage/sqlite`):** Integrated 100% CGO-free `modernc.org/sqlite` pure Go driver (`sqlite:///path/to/ots.db` or `sqlite://:memory:`) with WAL journal mode, busy timeouts, and background expiration cleanup ticker.
  - **BadgerDB LSM Engine (`pkg/storage/badger`):** Integrated 100% CGO-free `github.com/dgraph-io/badger/v4` high-performance log-structured merge-tree database (`badger:///path/to/db`) utilizing native entry TTL expiration (`WithTTL`) and ACID value log garbage collection.
- **UI Supported Extensions Badge Display (`src/components/create.vue`):**
  - Rendered monospaced extension badges (`.png`, `.jpg`, `.pdf`, `.zip`, etc.) under `Attach Files:` next to `Maximum size`, automatically resolving pre-expanded group aliases (`@images`, `@office`, `@security`) with multi-line flex wrapping.

---

## [v1.41.0] - 2026-08-06

### Added
- **Sender Context Message Subsystem (`src/ots-meta.js`, `src/components/create.vue`, `src/components/secret-display.vue`):**
  - **Zero-Knowledge Encapsulation (`src/ots-meta.js`):** Extended `OTSMeta` serialization format to encapsulate optional context messages (up to 200 characters) and format specifiers (`text`, `md`, `html`, `json`), keeping all note content encrypted client-side via WebCrypto AES-256-GCM before server posting while preserving backward compatibility for legacy secret payloads.
  - **Sender Modal & Format Selector (`src/components/create.vue`):** Added `[ + Add a Message ]` / `[ ✓ Message Attached ]` header action button opening a format selector modal (`Plain Text`, `Markdown`, `HTML`, `JSON`), live character counter with visual warning thresholds (`0 / 200`), and interactive `[ 🪄 Sample Template ]` starter templates.
  - **Unmodified Template Auto-Discard (`src/components/create.vue`):** Added automatic detection in `saveMessageModal` to discard unedited default starter templates or empty note inputs upon saving, preventing accidental template attachment.
  - **In-Modal Clear Note (`src/components/create.vue`):** `[ Clear Note ]` resets textarea input content while remaining active inside the modal dialog.
  - **Recipient Display Container (`src/components/secret-display.vue`):** Added `[ ✉️ Message Received ]` header badge and `Sender Context Note` display card featuring format pill badge, monospaced text rendering, parsed Markdown/HTML container, and dedicated `[ Copy note to clipboard ]` button.
  - **ZIP Bundle Integration (`src/components/secret-display.vue`):** Updated `downloadBundle()` to automatically package context notes (`note.txt`, `note.md`, `note.html`, or `note.json`) inside generated `.zip` bundle archives alongside `secret.txt`, attachments, and `SHA256SUMS`.

### Security
- **Dual-Sided DOMPurify XSS Protection (`src/components/create.vue` & `src/components/secret-display.vue`):**
  - Integrated `dompurify` (v3.4.13) security library on both sender creation (`saveMessageModal`) and recipient rendering (`secret-display.vue`) for complete defense-in-depth against Stored XSS attacks.
  - Enforced strict zero-active-content policy: automatically purges `<script>`, `<iframe>`, `<object>`, `<embed>`, `<style>`, `<form>`, `<svg>`, inline event handlers (`onload=`, `onerror=`, `onclick=`), style expressions, and dangerous URI schemes (`javascript:`, `data:`, `vbscript:`).

---

## [v1.40.0] - 2026-08-01

### Added
- **Authentication & Authorization Subsystem (`pkg/auth`):**
  - **ForwardAuth Reverse Proxy Connector (`pkg/auth/forwardauth.go`):** Implemented session header trust for Authelia, Authentik, OAuth2-Proxy, Pomerium, and Okta with anti-spoofing CIDR/IP validation (`trustedProxies`).
  - **Local Argon2id Authenticator (`pkg/auth/local.go`):** Implemented OWASP-compliant Argon2id password hashing (`m=64MB, t=3, p=4`), base64 fallback decoding, atomic `.tmp` user file saving, `DeleteUser()` functionality, and automatic hot-reloading on disk changes (`users.yaml`).
  - **Group-Based RBAC Policy Evaluator (`pkg/auth/rbac.go`):** Implemented group membership authorization (`allowedGroups`) on protected endpoints like `POST /api/create` with `path.Clean()` trailing slash traversal normalization.
  - **HTTP Auth Middleware (`pkg/auth/middleware.go`):** Added authentication middleware returning standardized `401 Unauthorized` and `403 Forbidden` JSON error responses (`Content-Type: application/json; charset=utf-8`).
  - **Identity Configuration Unmarshaler (`pkg/auth/identity.go`):** Added `LoadIAMConfig` supporting both top-level `iam:` YAML wrapper blocks and root schema structures (`iam.yaml`).
- **Administrative CLI User Management Command Suite (`cmd/ots-cli/cmd_user.go`):**
  - Added `ots-cli user add`, `list`, `disable`, and `delete` commands with onboarding credential template generation.
- **Orchestration Suite Enhancements (`tools/ots_builder.sh`):**
  - Added `--with-redis [<path>]` supporting optional binary path parameters, automatic `$PATH` prepending, `$REDIS_HOME` environment inspection, and clean exit aborts on missing binaries.
  - Added background Redis server lifecycle orchestration (`start_redis_server`, `stop_redis_server`) for live API validation (`--validate`) on port `63799`.
  - Added `-h` / `--help` CLI flag displaying interactive usage menu (`show_usage`).

---

## [v1.31.0] - 2026-07-31

### Added
- **Enterprise Delivery Message Generator & Modal (`src/components/message-modal.vue` & `src/components/display-url.vue`):**
  - Added high-contrast `[Generate Message]` button (`btn btn-success btn-sm text-white shadow-sm fw-semibold`) on the right side of the *"Secret created"* card banner header.
  - Added 4 enterprise delivery template tabs (**Full Link**, **Dual Link Part 1**, **Dual Key Part 2**, **Combined Chat**).
  - Added an interactive **Format Switcher** supporting **Plain Text (ASCII Box)**, **HTML (Rich Email Box)**, **Markdown (Slack/Teams)**, and **JSON (API/Webhooks)** with 1-click copy buttons.
  - Unit test `TestEnterpriseMessageTemplatesRendering` added in `api_test.go` verifying zero emojis and ASCII box-drawing border integrity.
- **Structured File Logging & NDJSON Support (`main.go`):**
  - Added `--log-file-path` flag to redirect log output to a dedicated log file path.
  - Added `--log-format` flag supporting `text`, `json`, and `ndjson` (Newline Delimited JSON) structured logging formats.
  - Added unit tests `TestLogFormatNDJSON` and `TestLogFilePathWriting` in `main_test.go`.
- **Security Extension Groups & Merging (`pkg/customization/file_groups.go`):**
  - Added `@security-files` and `@security` extension aliases (`.pem, .crt, .key, .cer, .pfx, .asc, .jks, .p12, .der, .csr, .crl`).
  - Updated `ExpandAcceptedFileTypes` to append/merge custom JSON group extension definitions with built-in default groups.
  - Added unit test `TestExpandAcceptedFileTypes` in `file_groups_test.go`.

---

## [v1.30.0] - 2026-07-30

### Added
- **Group-Based File Extension Management Subsystem (`pkg/customization/file_groups.go`):**
  - Replaced browser/OS-dependent `file.type` MIME detection with deterministic extension group aliases (`@images`, `@office`, `@archives`, `@packages`, `@binaries`, `@code`, `@video`, `@audio`).
  - Added support for loading custom group mappings from external JSON files (`fileGroupsPath`) and compound extension matching (e.g. `.tar.gz`).
- **Dual-Channel Secret Delivery & Decryption (Issue #208):**
  - Implemented `client.SplitSecretURL(unifiedURL)` and `client.FetchWithKey(baseURL, key)` in `pkg/client` allowing separate channel transmission of Base Secret URLs (`#secret_id`) and Decryption Keys.
- **Search Engine Privacy & Indexing Protection (Issue #221):**
  - Added configurable `disableSearchIndex` setting (defaults to `true`), delivering `Disallow: /` on `/robots.txt` and `X-Robots-Tag: noindex` HTTP response headers.
- **Cumulative Storage Cap Enforcement (Issue #234):**
  - Enforced `maxAttachmentSizeTotal` cumulative instance attachment storage limit checks on `/api/create`, returning HTTP 507 Insufficient Storage when total active secret storage is exhausted.
- **Live Server E2E & CLI Integration Test Suite (`cmd/ots-cli/cli_e2e_test.go` & `api_test.go`):**
  - Added live local HTTP server E2E test cases validating 10MB binary attachment transfer, group alias extension filtering, sliding-window IP rate limiting, and dual-channel URL splitting against an active Gorilla Mux router instance.
- **System Documentation (`PRODUCT.md`, `ARCHITECTURE.md`, `TESTING.md`, `IMPROVEMENTS.md`):**
  - Published operational guides, security assessment reports, Mermaid architecture diagrams, test specification tables, and CLI flags inventory using relative Markdown links.

### Changed
- **Pointer Receivers in `api.go` (`govet` `copylocks` Fix):**
  - Converted `apiServer` method receivers from value pass `(a apiServer)` to pointer receivers `(a *apiServer)` to prevent copying atomic/mutex primitives by value.
- **Context Propagation in Tests:**
  - Converted 20+ `httptest.NewRequest(...)` calls to `httptest.NewRequestWithContext(context.Background(), ...)` to satisfy `noctx` static analysis rules.

### Security
- **Static Analysis & Vulnerability Remediation:**
  - Fixed 27 GolangCI Meta-Linter warnings across `errcheck`, `noctx`, `testifylint`, `gofumpt`, and `strings` imports.
  - Added explicit justification comments and `<!-- nosemgrep -->` directives for trusted `i18n.yaml` and `customize.yaml` HTML rendering in Vue components.
  - Scoped `IFS=,` array joins to local subshells in shell automation scripts (`ci/docker-gen-tagnames.sh`).
  - Audited dependencies: 0 secrets (TruffleHog), 0 security issues (Gosec), 0 NPM vulnerabilities (`package-lock.json` synchronized), 0 module vulnerabilities (GoVulnCheck).

---

> **Historical Reference & Attribution:** This repository serves as an independent enterprise edition of OTS, built upon and referencing [https://github.com/Luzifer/ots](https://github.com/Luzifer/ots) as a historical reference foundation prior to undergoing complete architecture, security, and component modernization.

For historical release records prior to v1.30.0, see [History.md](docs/History.md).
