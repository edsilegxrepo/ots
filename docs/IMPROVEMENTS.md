# OTS (One-Time Secrets) Enhancement & Integration Plan

This document outlines the selected GitHub issues and repository improvements planned for implementation in **OTS**.

---

## Roadmap Overview

| Phase | Category | Issue / Feature | Key Focus |
|---|---|---|---|
| **Phase 1** | **File Handling** | **Group-Based Extension Management** *(Priority)* | Extension groups (`@images`, `@archives`, `@office`, `@packages`, `@binaries`, etc.), OS/browser-independent validation via JSON config |
| **Phase 1** | **Privacy** | Issue #221 (`robots.txt`) | Disable search engine indexing by default with optional configuration |
| **Phase 1** | **UX Polish** | Issue #196 (Misc UI Improvements) | QR code tooltips, modal popup for "How it works", custom UI text |
| **Phase 1** | **UX / Config** | Issues #153 & #183 (Expiry UI) | Display explicit default expiry duration and support `disableDefaultExpiry` |
| **Phase 2** | **Security / Ops**| **Server-Side API Protection** *(Single Binary)* | Rate limiting per IP, server-side payload & extension validation in Go |
| **Phase 2** | **Security / Ops**| Issue #234 (Storage Cap) | Configurable total attachment disk usage limit for DoS prevention |
| **Phase 2** | **Security** | Issue #208 (Dual-Channel Delivery)| Split secret URL and decryption key for separate channel transmission |
| **Phase 3** | **Auth / Testing**| **Authelia ForwardAuth Live Suite** | Live test integration of Authelia daemon on port 9091 via `--with-authelia [<path>]` |
| **Phase 4** | **UX / Delivery / Expiry**| **Direct Secret Delivery & Expiration Management** *(Priority)* | Direct recipient email delivery (Full & Dual-Channel split links), background pre-expiration reminder worker, Read Receipts, and 4-role RBAC |
| **Phase 5** | **Architecture / HA**| **Multi-Node Resilient Model** *(Final Phase)* | Stateless compute nodes behind load balancer, Redis Cluster/Sentinel distributed state, Redlock leader election, & cluster rate limiting |



---

## Detailed Phase Specifications

### Phase 1: Quick Wins, UX Polish & Extension Improvements

#### 1. Group-Based File Extension & Management System *(TOP PRIORITY)*
- **Problem with Current System:**
  - **Browser/OS Dependency Flaw:** Relying on `file.type` (MIME types returned by `File.type` in JavaScript) is flaky because MIME types depend on local OS registry entries across Windows, Linux, macOS, iOS, and Android.
  - **Unfriendly Config:** Administrators must manually type out dozens of individual file extensions or unstandardized MIME strings.
  - **Case/Format Sensitivity:** Extension checks fail for upper case (`.PDF`), numeric extensions (`.7z`, `.mp4`), or formats missing leading dots (`png`).

- **New Architectural Solution:**
  - **JSON Config File for File Groups (`file_groups.json`):**
    Pre-define standard extension groups that can be enabled by group aliases in `customize.yaml` or extended via external JSON:
    - `@archives`: `.zip`, `.7z`, `.rar`, `.tar`, `.gz`, `.tgz`, `.bz2`, `.xz`, `.iso`, `.cab`, `.zst`
    - `@images`: `.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`, `.svg`, `.bmp`, `.ico`, `.tiff`, `.heic`
    - `@video`: `.mp4`, `.mkv`, `.avi`, `.mov`, `.wmv`, `.webm`, `.flv`, `.m4v`, `.3gp`
    - `@audio`: `.mp3`, `.wav`, `.ogg`, `.flac`, `.aac`, `.m4a`, `.wma`, `.opus`
    - `@office` / `@documents`: `.pdf`, `.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx`, `.odt`, `.ods`, `.odp`, `.txt`, `.rtf`, `.csv`
    - `@packages`: `.deb`, `.rpm`, `.apk`, `.msi`, `.pkg`, `.appimage`, `.dmg`, `.flatpakref`, `.snap`, `.ipa`
    - `@binaries`: `.exe`, `.bin`, `.dll`, `.so`, `.dylib`, `.elf`, `.dat`
    - `@code`: `.json`, `.xml`, `.yaml`, `.yml`, `.py`, `.js`, `.ts`, `.go`, `.sh`, `.ps1`, `.html`, `.css`, `.sql`
  - **OS-Independent Filename Extension Validation:**
    - Parse extensions directly from the filename (e.g. `my_file.TAR.GZ` -> `.tar.gz`, `package.rpm` -> `.rpm`, `document.PDF` -> `.pdf`).
    - Eliminate reliance on browser/OS MIME detection (`file.type`).
  - **HTML `<input accept="...">` Integration:**
    - Expand group aliases (`@images, @office, @packages, .zip`) on the server into a clean HTML `accept` attribute string containing normalized file extensions (e.g. `.png,.jpg,.jpeg,.pdf,.docx,.deb,.rpm,.apk,.zip`).
  - **Unified Go & Vue Validator:**
    - Shared group resolution logic between Go backend (`pkg/client/sanity.go`, `pkg/customization`) and Vue frontend (`src/components/create.vue`).

---

#### 2. Issue #221: Search Engine Indexing Control (`robots.txt`)
- **Problem:** Search engines index public OTS instances, potentially exposing instance URLs and metadata.
- **Solution:**
  - Serve a default `robots.txt` disallowing all indexing (`User-agent: * \n Disallow: /`).
  - Add configuration setting `disableSearchIndex` in `customize.yaml` (defaulting to `true`).

---

#### 3. Issue #196: Miscellaneous UI Improvements
- **Problem:**
  - QR code mouseover tooltip is blank.
  - Clicking "How does this work" disrupts current user input.
- **Solution:**
  - Set QR code tooltip to `"QR Code for secret URL"`.
  - Convert "How does this work" into a modal popup overlay.
  - Add optional custom message field near secret creation dialog.

---

#### 4. Issues #153 & #183: Expiry Choices UI & Customization
- **Problem:**
  - "Default" expiry option doesn't show the actual time duration.
  - Instances with custom `expiryChoices` cannot hide the default dropdown entry.
- **Solution:**
  - Display duration text next to "Default" option (e.g., `Default (7 days)`).
  - Add `disableDefaultExpiry` config option to suppress default dropdown entry when custom choices exist.

---

### Phase 2: Security, Single-Binary API Protection & Abuse Prevention

#### 5. Native Single-Binary API Protection
- **Context:** OTS runs as a single Go binary serving both the frontend SPA and `/api/*` endpoints from the same origin.
- **Key Enhancements:**
  - **Server-Side Extension Enforcement in `api.go`:** Inspect secret payloads in `/api/create` on the server to enforce allowed extension groups even if requests bypass the Vue UI.
  - **In-Memory Rate Limiting:** Add an IP-based token bucket middleware in Go for `/api/create` (e.g. max 10 creations/min per IP) to block automated brute-force / spam creation.

---

#### 6. Issue #234: Total Attachment Disk Usage Cap
- **Problem:** Spammers/malicious actors can fill server disk storage with large attachments.
- **Solution:**
  - Introduce `max-total-attachment-size` / `maxAttachmentSizeTotal` setting.
  - Reject new file attachment uploads once cumulative storage reaches the defined limit.

---

#### 7. Issue #208: Separated Decryption Key / Dual-Channel Delivery
- **Problem:** Sharing full secret URLs in a single communication channel poses security risks.
- **Solution:**
  - Allow secret links to omit the decryption key fragment.
  - Prompt the recipient for the decryption passphrase/key when opened, allowing separate delivery via secondary channels (SMS, Signal, Slack).

---

#### 8. Major Enhancement: High-Capacity Attachment Support (>64MB Memory Optimization)
- **Problem:** Historical 64MB frontend attachment limits were caused by V8 call-stack overflows when unpacking large binary arrays (`[...uint8Array]`) and monolithic string memory allocations in `btoa()`.
- **Solution:**
  - Replaced array-spreading call-stack operations in `src/crypto.ts` with TypedArray direct zero-copy `set()` buffer operations.
  - Enabled memory-efficient chunked base64 processing via `base64-js`.
  - Configurable server-side storage and secret size limits (`maxSecretSize` and `maxAttachmentSizeTotal`) allowing administrators to safely host larger attachments (256MB, 512MB, 1GB+).

---

## 📌 Implementation Checklist

- [x] **1. Group-Based File Extension Management (`file_groups.json` & OS-independent validation)**
- [x] **2. Search Engine Indexing (#221)**
- [x] **3. UI Improvements (#196)**
- [x] **4. Expiry UI Polish (#153, #183)**
- [x] **5. Single-Binary Server-Side API Protection & Rate Limiting**
- [x] **6. Total Attachment Storage Cap (#234)**
- [x] **7. Dual-Channel Key Separation (#208)**
- [x] **8. High-Capacity Attachment Support (>64MB Memory Optimization)**
- [x] **9. Trusted Reverse Proxy IP Extraction & Anti-Spoofing Guardrails**
- [x] **10. Sharded Mutex Sliding Window Rate Limiting (High Concurrency)**
- [x] **11. Granular Diagnostic Exit Codes & Cross-Platform Graceful Shutdown**
- [x] **12. Error Sanitization & Code Quality / Metric Typo Remediations**
- [x] **13. Non-TLS Listener Security Hardening (Loopback Binding)**

---

## Phase 3: Comprehensive Code Review, Security & Performance Remediations

### 1. Trusted Reverse Proxy IP Extraction & Anti-Spoofing (`ratelimit.go`, `pkg/customization/customize.go`)
- **Finding:** Previously, `getClientIP` trusted `X-Forwarded-For` and `X-Real-IP` headers unconditionally. An unauthenticated attacker could bypass rate limits by sending arbitrary `X-Forwarded-For` IP headers. Furthermore, evaluating CIDRs per request incurred repeated parsing overhead.
- **Remediation:** Added `trustedProxies` configuration field (`TrustedProxies []string`). Pre-parses trusted proxy CIDRs (`ResolvedTrustedCIDRs`) and exact IPs (`ResolvedTrustedIPs`) during initialization (`ApplyFixes()`) so request checking executes with zero runtime parsing overhead. Retains backwards compatibility when unconfigured.

### 2. Sharded Mutex Sliding Window Rate Limiter (`ratelimit.go`)
- **Finding:** `ipRateLimiter` held a single global `sync.Mutex` lock across all request IP lookups and cleanup routines, introducing heavy lock contention under parallel request spikes.
- **Remediation:** Refactored `ipRateLimiter` into 32 mutex-sharded buckets. Replaced interface/struct hashing with a zero-allocation inline FNV-1a integer hash (`uint32` shift-multiplier loop) on IP bytes. Pre-allocated slice capacities during window filtering to eliminate GC allocation overhead.

### 3. Granular Diagnostic Exit Codes & Graceful Shutdown (`main.go`)
- **Finding:** `main.go` invoked `logrus.Fatal()`, calling `os.Exit(1)` indiscriminately for configuration, storage, or network failures. Additionally, process termination aborted active HTTP connections immediately without graceful drain.
- **Remediation:**
  - Defined explicit diagnostic exit codes:
    - `ExitSuccess = 0`
    - `ExitConfigError = 2` (Configuration parsing or template loading failures)
    - `ExitStorageError = 3` (Backend storage initialization failure)
    - `ExitNetworkError = 4` (HTTP/HTTPS server listen or bind failure)
  - Synchronously validated TLS configuration prior to spawning server listeners.
  - Implemented cross-platform signal handling (`SIGINT`, `SIGTERM`) with `server.Shutdown(ctx)` (10s timeout window).

### 4. High-Frequency Metric Scan Optimization & Error Leak Fix (`api.go`, `main.go`)
- **Finding:**
  - Request handlers (`handleCreate`, `handleRead`) spawned unthrottled goroutines calling `updateStoredSecretsCount`, causing Redis full key scan spikes under heavy traffic.
  - Template execution failures written to `http.Error` leaked template internal errors to HTTP clients.
- **Remediation:**
  - Removed unthrottled goroutine spawns inside HTTP request handlers, delegating counts strictly to the background ticker in `main.go`.
  - Sanitized template error responses to generic `Internal Server Error` while logging internal trace details via `logrus`.

### 5. Non-TLS Listener Security Hardening (`main.go`)
- **Finding:** Running unencrypted HTTP on open/wildcard interfaces (`0.0.0.0` or `:3000`) without TLS exposes plain HTTP traffic over public networks, while blindly overriding explicit operator `--listen 0.0.0.0` flags would break Docker/Kubernetes container ingress networking.
- **Remediation:** Hardened `initApp()` with smart conflict resolution:
  - If `--listen` is left at default (`:3000`) and TLS is disabled, OTS automatically hardens the address binding to **loopback (`127.0.0.1:3000`)**.
  - If an operator explicitly specifies a custom `--listen` override (e.g. `--listen 0.0.0.0:3000` for container ingress), OTS honors the explicit setting to prevent breaking container networking while issuing a prominent security warning log (`TLS is disabled while listening on a wildcard interface`).

### 6. Metric Typo & Package Minimization (`pkg/metrics/metrics.go`, `api.go`)
- **Finding:** Misspelled metric name constant `meticsSecretsReadErrors` in `pkg/metrics/metrics.go`.
- **Remediation:** Corrected metric name to `metricsSecretsReadErrors`. Consolidated API constructor functions.

---

## Phase 3 Integration Roadmap

### 7. Authelia ForwardAuth Live Test Orchestration (`tools/ots_builder.sh`)
- **Planned Specification:**
  - **CLI Flag:** Add `--with-authelia [<path>]` flag supporting optional binary location.
  - **Binary Resolution (`resolve_authelia`):** Resolve `authelia` / `authelia.exe` via explicit argument, `$PATH`, or `$AUTHELIA_HOME`.
  - **Automated Lifecycle (`start_authelia_server` / `stop_authelia_server`):** Launch Authelia on test port `9091` with test configuration (`testfiles/config/authelia/`).
  - **Live ForwardAuth E2E Validation:** Verify OTS server running `connector: forwardauth` validates proxy session headers (`Remote-User`, `Remote-Groups`, `Remote-Email`) and enforces `allowedGroups` RBAC policies against live Authelia responses.

---

## Phase 4 Enterprise Enhancements & Feature Backlog

| Feature | Category | Impact / Value |
| :--- | :--- | :--- |
| **1. Read Receipts** | UX / Alerts | **High**: Sender gets an optional email (authenticated OIDC) or webhook/status token ping when the recipient reveals/burns the secret. |
| **2. Outbound Event Webhooks** | SIEM / Incident Alerting | **High**: Pushes real-time JSON event payloads (`secret.created`, `secret.accessed`, `secret.expired`) to Slack/Teams channels or SIEM endpoints. |
| **3. AWS S3 Storage Backend (`s3://`)** | Infrastructure | **Medium**: Adds an `s3://` blob storage driver in `pkg/storage` to host large binary attachments in AWS S3 or MinIO. |
| **4. Redis Sentinel & Cluster Support** | High Availability | **Medium**: Extends `pkg/storage/redis` to support `redis-sentinel://` and `redis-cluster://` DSNs for enterprise multi-node Redis clusters. |
| **5. Recipient Email & Reminders** | UX / Lifecycle | **High**: Automated initial secret email delivery and pre-expiration reminder worker using built-in message templates. |
| **6. 4-Role Enterprise RBAC & Autopopulation** | Security / Auth | **High**: Introduces `sender-only`, `recipient-only`, `sender-recipient`, and `admin` roles with recipient directory autocomplete. |
| **7. Strict Admin Subsystem** | Management / Ops | **High**: Embedded `/admin` Web UI dashboard, `/api/admin/*` REST API, and `ots-cli admin` commands under strict Admin RBAC. |


---

### 8. Architectural Design Considerations for Read Receipts & Dual-Mode Security

To implement Read Receipts and Email Delivery securely in both **Authenticated** and **Anonymous** modes without introducing open-relay spam vulnerabilities:

| Operational Mode | Secret Creation Auth | Read Receipt Mechanism | Recipient Delivery & Expiration Reminders | Anti-Spam & Abuse Guardrail |
| :--- | :--- | :--- | :--- | :--- |
| **Authenticated Mode** | ForwardAuth / OIDC (`Remote-User`, `Remote-Email`) | Automated SMTP email dispatched directly to creator's verified `UserIdentity.Email`. | Full Link or Dual-Channel SMTP email + background worker reminders. | Inherent protection (tied to verified enterprise accounts). |
| **Anonymous Mode** | Unauthenticated public access | HMAC-SHA256 Signed Receipt Status Link (`http://ots.local/receipt#<token>`). | Full Link or Dual-Channel SMTP email + background worker reminders. | Sliding-window IP rate limit (max 3/15min) + Altcha Proof-of-Work. |

#### A. Authenticated Mode (OIDC / ForwardAuth)
- **Identity Verification:** OTS extracts verified caller identity (`Remote-User`, `Remote-Email`) from trusted proxy headers (`pkg/auth/forwardauth.go`).
- **Sender Read Receipts:** Upon secret retrieval and destruction (`GET /api/get/{id}`), OTS dispatches an automated Read Receipt email directly to `UserIdentity.Email`.
- **Anti-Spam Guarantee:** Zero risk of email spam or relay abuse because outbound emails are tied strictly to authenticated, verified enterprise user accounts.

#### B. Anonymous Mode (Unauthenticated Senders)
- **Rate-Limited Recipient Email Delivery:** Anonymous secret creation with `recipient_email` is protected by sliding-window token-bucket IP rate limiting (e.g., max 3 recipient emails per 15 minutes per IP) plus optional Proof-of-Work (`altcha`) verification.
- **Anonymous Receipt Status Tokens:** To prevent attackers from using OTS as a double-ended email reflector, unauthenticated senders receive a private **HMAC-SHA256 Signed Receipt Token Link** (`http://ots.local/receipt#<token>`). The sender uses this status link to check real-time status (Unread vs. Revealed timestamp and IP) without exposing outbound email vectors.


---

### 9. Architectural Design Considerations for Recipient Email Delivery & Expiration Reminders

To automate secret communication and pre-expiration notifications for recipients while preserving zero-knowledge security:

- **Zero-Knowledge Decryption Key Isolation:**
  - **Dual-Channel Mode (Maximum Security):** Outbound recipient emails generated by OTS contain ONLY the Short Link (`http://ots.local/#<secret_id>`). The Decryption Key is NEVER sent over email by OTS; the sender transmits the key over an independent secondary channel (SMS, Signal, Slack). If the recipient's inbox is compromised, the attacker cannot decrypt the secret.
  - **Full Link Mode:** The client-side UI formats the template containing the `#URL_FRAGMENT` key before submission. The server relays the email via SMTP without ever persisting or logging the decryption key to disk or database.
- **Automated Direct Dispatch (Eliminating Manual Copy-Paste):**
  - Replaces manual clipboard copying from `src/components/message-modal.vue` with direct automated SMTP email and MS Teams / Slack webhook dispatch options directly from the UI and API.
- **Initial Recipient Delivery Email:**
  - Uses existing template formats (`src/components/message-modal.vue` - Full Link, Dual-Channel Split Key, Text/HTML/Markdown) to immediately email the recipient: *"Alice shared a secure secret with you (Expires in 24 hours)."*
- **Periodic Pre-Expiration Reminder Worker:**
  - A background ticker in `main.go` monitors unread secrets containing a `recipient_email`. If a secret remains unread as expiry approaches (e.g., 2 hours remaining), OTS dispatches an automated reminder email using the template engine.
- **Atomic Worker Cancellation & Read Receipt Trigger:**
  - The instant the recipient clicks "Reveal Secret" (`GET /api/get/{id}`), OTS atomically cancels all pending reminder jobs in storage and dispatches the final Read Receipt.
- **Dynamic In-Browser Warning Banners (`src/components/secret-display.vue`):**
  - Displays yellow/red alert banners on the recipient landing page when remaining TTL is under 1 hour prior to reveal.


---

### 10. Enterprise Role-Based Access Control (RBAC) & Autopopulated Directory Lookup

To support fine-grained enterprise authorization and seamless user experience when both sender and recipient are authenticated:

#### A. The 4 Functional Enterprise Roles
- **`sender-only` (Creator Role):**
  - **Permissions:** Permitted to create secrets (`POST /api/create`), format delivery templates, and receive Read Receipts. Cannot access admin metrics or system management.
- **`recipient-only` (Consumer Role):**
  - **Permissions:** Permitted to redeem secrets assigned to them (`GET /api/get/{id}`) and receive expiration reminders. Restricted from creating new secrets on the instance (`POST /api/create`).
- **`sender-recipient` (Standard User Role):**
  - **Permissions:** Full access to both create secrets and redeem secrets assigned to them.
- **`admin` (System Administrator Role):**
  - **Permissions:** Full system access, user directory management (`ots-cli user`), instance configuration (`customize.yaml`), NDJSON audit reporting (`docs/AUDIT.md`), and Prometheus metrics (`/metrics`).

#### B. Authenticated Information Autopopulation & Directory Lookup
- **Sender Autopopulation:** When an authenticated user opens OTS, `UserIdentity.Username` and `UserIdentity.Email` are automatically injected into the secret creation form from OIDC / ForwardAuth headers (`Remote-User`, `Remote-Email`).
- **Recipient Directory Autocomplete:** Senders can search and select recipients from an authenticated user directory (users possessing `recipient-only` or `sender-recipient` roles), automatically populating `recipient_email` without manual typing.

#### C. Explicit Identity Provider Binding & Anti-Spoofing Rules
- **Explicit Provider Field:** `UserIdentity.Provider` ([identity.go](../pkg/auth/identity.go#L15)) and `UserRecord.Provider` ([identity.go](../pkg/auth/identity.go#L22)) strictly record the originating auth provider (`"forwardauth"`, `"local"`, `"htpasswd"`).
- **Strict Provider Verification:** When authenticating a caller, OTS verifies that `UserIdentity.Provider` matches `UserRecord.Provider`. A user registered as `provider: "local"` cannot bypass Argon2id verification via proxy header injection, and a user registered as `provider: "forwardauth"` cannot attempt HTTP Basic Auth.
- **Apache/Nginx HTPasswd Compatibility:** When `connector: "htpasswd"` is active, OTS reads standard Apache/Nginx `htpasswd` files supporting **bcrypt (`$2y$` / `$2a$`)**, **APR1-MD5 (`$apr1$`)**, and **SHA-1 (`{SHA}`)** formats for drop-in proxy compatibility.
- **Audit Provenance:** All NDJSON audit logs explicitly record `actor.auth_provider` (`"forwardauth"`, `"local"`, `"htpasswd"`) on every authenticated request for compliance auditing.


---

### 11. Strict Admin Subsystem (Web UI Dashboard, REST API, & CLI Parity)

To give system administrators full operational visibility and management capabilities under strict `admin` role RBAC:

#### A. Strict Admin RBAC Guardrails
- **Enforcement:** All Admin API routes (`/api/admin/*`) and Admin Web UI views require the caller to possess the `admin` role (`UserIdentity.Groups` matching configured admin groups or local admin token).
- **Access Control:** Any request from `sender-only`, `recipient-only`, `sender-recipient`, or unauthenticated clients returns `403 Forbidden` and emits an `auth_failure` audit log event ([AUDIT.md](AUDIT.md)).

#### B. Embedded Admin Web UI Dashboard (`/admin` SPA Route)
- **Real-Time Instance Telemetry:** Visual dashboard displaying active storage usage bytes vs. `maxAttachmentSizeTotal`, total stored secrets count, storage backend status (`memory`, `sqlite`, `badger`, `redis`, `memcached`), and system uptime.
- **Visual User Directory Management:** Web UI interface to provision, list, edit groups, disable, or delete accounts in `users.yaml`.
- **Live NDJSON Audit Log Viewer:** Searchable/filterable stream of system audit events (`secret_created`, `secret_accessed`, `secret_expired`, `auth_failure`) with SHA-256 key hashing to maintain zero-knowledge payload privacy.
- **Emergency Storage Management:** Allows administrators to inspect instance capacity usage and perform emergency secret purges by ID hash (`redis_key_hash`).

#### C. Dedicated Admin REST API Endpoints (`/api/admin/*`)
- `GET /api/admin/stats`: Instance telemetry, capacity metrics, and rate limiter status.
- `GET /api/admin/users`: Query user directory records.
- `POST /api/admin/users`: Provision or update user account.
- `DELETE /api/admin/users/{username}`: Disable or remove user account.
- `GET /api/admin/audit`: Stream or filter NDJSON audit events.
- `POST /api/admin/purge`: Trigger emergency secret purge by ID hash.

#### D. Granular CLI Parity (`cmd/ots-cli admin`)
- **CLI Commands:**
  - `ots-cli admin stats --instance http://ots.local --token <admin_token>`: View server metrics from terminal.
  - `ots-cli admin audit --follow`: Live stream system audit events directly in terminal output.
  - `ots-cli admin purge --hash <redis_key_hash>`: Emergency purge secret by ID hash from CLI.

---

## Phase 5 Specifications: Multi-Node Resilient High-Availability Architecture

Phase 5 defines the final architectural evolution of OTS into a horizontally scalable, multi-node resilient cluster.

### 12. Multi-Node Resilient Architecture & Cluster State Management

#### A. Stateless Compute Nodes & Load Balancer Topology
- **Stateless HTTP Nodes:** OTS Go binary instances run in stateless mode behind an HTTPS load balancer (Nginx, Traefik, Caddy, or AWS ALB) performing round-robin or least-connections traffic distribution.
- **Health Check Integration:** Load balancers monitor `/api/healthz` (service health) and `/api/isWritable` (storage backend write availability) for automatic failover and zero-downtime rolling upgrades.

#### B. Distributed Storage Tier (Redis Cluster / Sentinel & S3 Blob Store)
- **High-Availability Key-Value Store:** Stored secret metadata and encrypted payloads use Redis Cluster (`redis-cluster://`) or Redis Sentinel (`redis-sentinel://`) with Lua script atomic $O(1)$ read-and-destroy execution.
- **S3 Attachment Offloading:** Large binary file attachments are offloaded to S3-compatible object storage (`s3://` / MinIO) with atomic presigned URL generation, keeping memory and local disk usage minimal.

#### C. Distributed Leader Election & Worker Synchronization (Redlock Algorithm)
- **Leader Election for Background Tasks:** Background expiration tickers and pre-expiration reminder workers use Redis distributed locks (Redlock algorithm / `SET key node_id NX PX 30000`) so that exactly **one** cluster node executes ticker routines at any given interval.
- **Failover Worker Takeover:** If the leader node terminates or drops offline, the Redis lock expires automatically and a standby node assumes worker leadership without double-sending notifications or missing expiration cycles.

#### D. Distributed Cluster Rate Limiting & Audit Streaming
- **Shared IP Rate Limiting:** Token-bucket IP rate limiting evaluates across the Redis cluster using Redis atomic increment keys (`ratelimit:<client_ip>`), enforcing instance creation limits uniformly across all parallel compute nodes.
- **Centralized NDJSON Audit Log Streaming:** System audit events from all compute nodes stream via syslog or vector sidecars to a central SIEM platform (Splunk / Elastic) adhering to [AUDIT.md](AUDIT.md).

#### E. One-Writer / Multi-Reader (Primary / Replica) Routing Dynamics
- **The One-Time Secret Paradigm:** In traditional databases, `GET` queries are read-only. In OTS, secret retrieval (`GET /api/get/{id}`) executes an **Atomic State Mutation (Read & Destroy)** to purge the secret from storage immediately upon initial access.
- **Primary-Writer Routing:** Both secret creation (`POST /api/create`) and secret destruction (`GET /api/get/{id}`) route to the Primary Writer instance (or Primary Redis Shard) to prevent replication lag race conditions or double-read vulnerabilities.
- **Replica Offloading:** Secondary Read Replicas safely handle non-mutating queries (`GET /api/settings`, `GET /metrics`, `GET /api/admin/stats`, `/healthz`, `/isWritable`).
- **Database Engine HA Compatibility Matrix:**
  - **Redis (`redis://`):** Primary/Replica with Sentinel failover or Redis Cluster shard routing.
  - **SQLite (`sqlite://`):** Single-writer WAL mode locally, or LiteFS/rqlite primary-replica streaming replication.
  - **BadgerDB (`badger://`):** Primary writer node with active-standby failover.
  - **Memcached (`memcached://`):** Distributed consistent hashing cluster.

#### F. Network Shared Storage (NFS/SMB) Advisory for Embedded Storage
- **SQLite over NFS/SMB (HIGH RISK OF CORRUPTION):**
  - Official SQLite documentation strongly advises against placing SQLite database files on NFS or SMB network shares for concurrent multi-node access.
  - **Why?** SQLite WAL (Write-Ahead Logging) mode relies on shared memory (`mmap` on `-shm` files) and POSIX byte-range file locking (`fcntl`), which do NOT sync reliably over NFS/SMB network protocols. Running SQLite over NFS under parallel node access leads to **database corruption (`database disk image is malformed`)**.
  - **Correct Multi-Node SQLite HA:** Host SQLite on local NVMe/SSD block storage on each node and use replication tools like **LiteFS** or **rqlite** (Raft consensus) to stream write transactions over gRPC/HTTP rather than mounting raw database files over NFS.
- **BadgerDB over NFS/SMB (HIGH RISK OF LOCK/MMAP FAILURE):**
  - BadgerDB is an LSM key-value store requiring exclusive directory locks (`LOCK` file) and memory-mapped SSTable I/O (`mmap`).
  - Running BadgerDB on NFS/SMB causes severe I/O latency, lock contention failures, and potential database corruption.
  - **Correct Multi-Node BadgerDB HA:** Keep BadgerDB on local block storage (NVMe / EBS) on the Primary instance with active-standby failover.

#### G. Co-located Binary High-Availability Architecture (Local Storage + Node Replication)
- **The Co-location Principle:** Both SQLite (`sqlite://`) and BadgerDB (`badger://`) achieve high availability by staying **co-located on local NVMe/SSD storage** alongside the `ots` Go server binary on each compute node.
- **Co-located SQLite HA (LiteFS / rqlite / dqlite):**
  - **Local Disk Performance:** Each `ots` binary instance reads/writes directly to local disk (`/var/lib/ots/ots.db`), eliminating network storage latency.
  - **Network Transaction Streaming:** Co-located replication daemons (LiteFS FUSE background process or embedded Raft consensus in rqlite/dqlite) stream Write-Ahead Log (WAL) frame diffs over gRPC to standby OTS nodes.
  - **Automatic Primary Promotion:** If Primary Node 1 fails, Raft consensus promotes Standby Node 2 to Primary in milliseconds.
- **Co-located BadgerDB HA (Local SSTables + Active/Standby Sync):**
  - Each node hosts BadgerDB on local block storage (`/var/lib/ots/badger`).
  - Primary OTS node accepts write mutations and streams state updates to standby nodes.

#### H. Master DB HA Mechanism Specification Matrix

The exact, designated database HA mechanism for each supported storage backend in OTS is defined as follows:

| Storage Backend | Precise Designated DB HA Mechanism | Replication Protocol | Primary / Replica Routing | Failover RTO |
| :--- | :--- | :--- | :--- | :--- |
| **Redis (`redis://`)** | **Redis Sentinel Failover / Redis Cluster Shards** | Async master-replica replication | `go-redis/v9.NewFailoverClient` routes writes & atomic Lua deletes to Primary Master. | < 2 seconds |
| **SQLite (`sqlite://`)** | **LiteFS / rqlite / dqlite** | gRPC / Raft consensus streaming of WAL page diffs | Co-located local disk I/O on Primary with gRPC WAL sync to standby nodes. | < 1 second |
| **BadgerDB (`badger://`)** | **Active-Standby WAL Sync with Redlock Primary Lease** | HTTP/2 gRPC WAL entry streaming | Primary node holds Redlock lease (`badger:primary:lease`); Standby nodes pull WAL stream. | < 3 seconds |
| **Memcached (`memcached://`)** | **Consistent Hashing Ring with CAS Atomic Lock** | Ketama consistent hashing | Multi-host DSN (`memcached://h1:11211,h2:11211`); keys partitioned across nodes. | N/A (Node Eviction) |
| **Memory (`memory://`)** | **Single-Node Ephemeral (Auto-upgrades to Redis HA)** | Single-process memory | Single node; multi-node deployment requires upgrading to `redis://`. | N/A |

#### I. Production Provenance of LiteFS & Enterprise SQLite Alternatives
- **Official SQLite HA Recommendation for OTS: LiteFS (Top Choice):**
  - **Why LiteFS is Recommended over `rqlite` & `dqlite`:**
    1. **Directly Usable via Go Imports (Single Binary Architecture):** Because LiteFS is 100% written in Go (`github.com/superfly/litefs`), OTS can directly import LiteFS packages into `pkg/storage/sqlite`, embedding the HA replication engine into the **single `ots` Go binary** without requiring external sidecar daemons.
    2. **Zero SQL Refactoring:** Operates transparently with standard `database/sql` and `mattn/go-sqlite3` drivers.
    3. **Transparent Write Proxying:** Automatically forwards `ReadAndDestroy` atomic write transactions from standby nodes to the Primary leader over HTTP/gRPC.
    4. **No Complex C Dependencies:** Pure Go codebase, avoiding C shared libraries (`libdqlite`, `libraft`).

- **LiteFS Production Maturity:**
  - Created by Ben Johnson (author of BoltDB) and maintained by **Fly.io**.
  - Operates at global production scale powering thousands of distributed SQLite databases across Fly.io infrastructure worldwide since 2022.
- **Enterprise SQLite HA Alternatives (`rqlite` & `dqlite`):**
  - **`rqlite` (Philip O'Toole):** Production-proven distributed SQLite using Raft consensus algorithm. Used in production since 2016 across cloud sidecars, Kubernetes clusters, and edge infrastructure.
  - **`dqlite` (Canonical / Ubuntu):** Distributed C-Raft SQLite engine used in production by Canonical to power **LXD** container orchestration daemons worldwide.

---

## 13. OTS Go Library (`pkg/`) & SDK Architecture

OTS is architected as a modular, reusable **Go Library (`pkg/`)** in addition to the `ots` server binary and `ots-cli` command-line tool.

### A. Exported Go Library Packages (`pkg/`)
- **`pkg/storage` & `pkg/storage/factory`:** Storage driver abstraction (`Storage` interface) supporting `memory`, `sqlite`, `badger`, `redis`, and `memcached`. External Go applications can import `pkg/storage` to embed atomic read-and-destroy secret storage directly.
- **`pkg/auth` & `pkg/auth/rbac`:** Identity normalizer (`UserIdentity`), authentication connectors (`forwardauth`, `local`, `htpasswd`), and RBAC policy engine.
- **`pkg/client`:** Client-side validation, sanity rules, and payload verification reusable in custom Go CLI tools or SDKs.
- **`pkg/metrics`:** Prometheus metrics registry (`metricsSecretsCreatedTotal`, `metricsSecretsReadTotal`).

### B. Library Usage Example
```go
import (
    "context"
    "github.com/ots/pkg/storage/factory"
)

func Example() {
    // Initialize storage engine as a Go library
    store, _ := factory.NewStorage("redis://localhost:6379/0")
    
    // Create secret
    id, _ := store.Create(context.Background(), []byte("encrypted_data"), 86400)
    
    // Atomically read and destroy secret
    data, _ := store.ReadAndDestroy(context.Background(), id)
}
```





