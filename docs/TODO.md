# OTS Backlog & Technical Specifications

**Baseline:** `v1.60.4` (`main` @ `b6012e1`)
**Constraint:** All build, test, and secret-protection workflows must remain self-contained locally and/or via WSL2 (zero GitHub Actions or external cloud CI/secret manager dependencies).

---

## 1. Local Secret Protection at Rest (`github.com/edsilegxrepo/secretprotector`) — **Prerequisite / High Value**

### 1.1 Scope & Motivation
Several OTS configuration fields in `iam.yaml` and environment variables hold long-lived credentials or HMAC keys at rest (`bindPassword`, `oidc.clientSecret`, `smtp.password`, `notifySigningSecret`, `signingSecret`, `webhooks[].secret`, Redis auth passwords). Requiring or supporting `github.com/edsilegxrepo/secretprotector` (`pkg/libsecsecrets`) ensures **zero plaintext credentials** on disk or in version control using stdlib-only **AES-256-GCM** (`v1:gcm:` ciphertext format, zero 3rd-party dependencies).

> **Note:** User passwords in `users.yaml` remain salted **Argon2id** hashes ([pkg/auth/local.go](../pkg/auth/local.go)) — one-way verifiers do not need reversible encryption.

### 1.2 Protected Fields Inventory
All locally stored secrets across OTS configuration must transparently support (and optionally require) `v1:gcm:` encrypted values decrypted at startup in memory:

| Subsystem | Config / Env Target | Source Location |
| :--- | :--- | :--- |
| **LDAPS Connector (Section 2)** | `iam.connectors.ldap.bindPassword` / `LDAP_BIND_PASSWORD` | [identity.go](../pkg/auth/identity.go), [main.go](../main.go) |
| **OIDC Connector** | `iam.connectors.oidc.clientSecret` | [identity.go](../pkg/auth/identity.go#L119) |
| **SMTP Relay** | `iam.notifications.smtp.password` / `SMTP_PASSWORD` | [identity.go](../pkg/auth/identity.go#L68), [main.go](../main.go) |
| **Notification Signing** | `iam.notifications.smtp.notifySigningSecret` | [identity.go](../pkg/auth/identity.go#L80) |
| **Read Receipt Signing** | `iam.notifications.readReceipts.signingSecret` | [identity.go](../pkg/auth/identity.go#L88) |
| **Audit Webhooks** | `iam.notifications.webhooks[].secret` | [identity.go](../pkg/auth/identity.go#L56) |
| **Redis HA Auth (Standalone & IAM)** | `REDIS_PASSWORD`, `REDIS_SENTINEL_PASSWORD` | [options.go](../pkg/storage/redis/options.go#L229) |

### 1.3 Cryptographic & Key Resolution Design (`pkg/libsecsecrets`)
1. **Execution Ordering & Precedence (IAM + Non-IAM Standalone Parity):**
   - Master-key resolution and secret unwrapping **must** run in early startup after flag parsing ([initApp](../main.go#L256)) and optional `iam.yaml` loading (`cfg.IAMConfigFile`), strictly **before** `getStorageByType` ([main.go#L376](../main.go#L376)) and `setupHTTPHandler` ([main.go#L422](../main.go#L422)), so `iam.masterKeyFile` / `iam.requireEncryptedSecrets` cover `REDIS_PASSWORD`, `REDIS_SENTINEL_PASSWORD`, `--smtp-password` / `SMTP_PASSWORD` ([main.go#L90,L213](../main.go#L90)), and IAM secrets uniformly.
   - **Never write decrypted plaintext back to process environment variables (`os.Setenv`)** — pass unwrapped `[]byte`/credentials directly into Redis client options, SMTP config builders, and auth/notify constructors, then scrub temporary slices cleanly.
   - Reject `v1:gcm:` ciphertexts embedded inside `REDIS_URL` userinfo/query strings (require externalized `REDIS_PASSWORD` / `REDIS_SENTINEL_PASSWORD` env vars so URL parsing never splits Base64 characters ambiguously or logs secret fragments).
2. **Master Key Resolution (`libsecsecrets.ResolveKey`):**
   - Resolve the 32-byte master key (64-char hex, 32-char Base64URL raw text, or exact 32 raw bytes) cleanly via:
     - `--master-key-file` CLI flag / `SECRETPROTECTOR_KEY_FILE` env var / `iam.masterKeyFile` path (distinct from TLS `--key-file` at [main.go#L83](../main.go#L83)), or
     - `SECRETPROTECTOR_MASTER_KEY` environment variable (via env var name `libsecsecrets.DefaultKeyEnv`; pass `env = ""` when an explicit key file overrides the ambient env var, matching `cmd/secretprotector` precedence).
   - Enforce all built-in `libsecsecrets` OS security guards:
     - **Linux / WSL2:** Regular file only (`IsRegular`), owner UID == process EUID, zero special bits, permissions `0400` or `0600` (`ErrInsecurePermissions`), bounded `<= 4096` bytes.
     - **Windows:** Resolve symlinks/junctions cleanly and block `Public`, `Temp`, and `tmp` paths (`ErrInsecureLocation`).
   - Immediately wipe the resolved `masterKey` byte slice after startup resolution using `defer libsecsecrets.ZeroBuffer(masterKey)`.
3. **Encrypted Value Unwrapping (`libsecsecrets.IsEncrypted` + `DecryptBytes`):**
   - Implement one shared helper (e.g. `resolveProtectedSecret(ctx, val, masterKey) ([]byte, error)` or AAD-bound `DecryptBytesWithAAD` if keyed by field path) covering every secret field above.
   - If `libsecsecrets.IsEncrypted(val)` (`v1:gcm:...`), master key resolution **must** succeed and GCM authentication **must** verify; any failure aborts startup cleanly (`ExitAuthError` / `ExitConfigError`) without falling back or logging secrets.
   - Add an opt-in strict mode (`--require-encrypted-secrets` / `SECRETPROTECTOR_STRICT=true` / `iam.requireEncryptedSecrets: true`) that rejects any non-empty plaintext secret lacking the `v1:gcm:` prefix at startup (recommended for production/LDAPS deployments).
4. **Zero Memory Exposure & Logging Hygiene:**
   - Decrypt into `[]byte` using `libsecsecrets.DecryptBytes`, pass or initialize downstream signers/clients cleanly, and scrub temporary byte slices with `libsecsecrets.ZeroBuffer` immediately after use.
   - Never print decrypted values in `--help`, startup `slog`, HTTP `/api/admin/*`, or audit logs.

### 1.4 Verification Plan
- **Unit Tests:**
  - Verify `v1:gcm:` round-trip decryption for every protected field in Section 1.2 (`bindPassword`, `clientSecret`, `smtp.password`, `notifySigningSecret`, `signingSecret`, `webhooks[].secret`, `REDIS_PASSWORD`).
  - Verify fail-closed errors on missing master key (`ErrNoKeySource`), tampered GCM tag, insecure key file permissions (`0644` in WSL2/Unix → `ErrInsecurePermissions`), Windows temp-dir key placement (`ErrInsecureLocation`), and non-empty plaintext rejection under `requireEncryptedSecrets: true`.
- **CLI Interop E2E:** Encrypt a test credential with `cmd/secretprotector` (`-generate-raw`, `-encrypt -`) using a `0400`/`0600` key file in WSL2/Linux or a non-`Temp` local directory on Windows (since Windows `%TEMP%` triggers `ErrInsecureLocation`), boot `ots` with `--master-key-file` / `SECRETPROTECTOR_KEY_FILE`, and verify authenticated operations succeed end-to-end.

---

## 2. Native Multi-Server LDAPS Connector & Per-User Multi-Auth (`pkg/auth`) — **High Value**

### 2.1 Value & Mandatory Pre-Enrolled Per-User Multi-Auth (`local` + `ldap` + `oidc` + `forwardauth`)
Eliminates external ForwardAuth proxies for direct Active Directory / OpenLDAP authentication **and removes the current single-connector restriction** in [middleware.go](../pkg/auth/middleware.go#L702-L750) (`initConnector`, `ActiveConnector`, `HandleLogin` [L164](../pkg/auth/middleware.go#L164), `HandleOIDCCallback` [L251](../pkg/auth/middleware.go#L251), `HandleOIDCLogin` [L316](../pkg/auth/middleware.go#L316), `resolveProtectedIdentity` [L835-L853](../pkg/auth/middleware.go#L835-L853)) so multiple authentication connectors run simultaneously on the same OTS instance — **with mandatory prior CLI/directory enrollment and strict 1-to-1 per-user auth-method binding**:
- **Example Deployment (`users.yaml`):**
  - `user1` (`provider: "local"`): provisioned via `ots-cli user add --provider local`; can authenticate **only** via local Argon2id credentials (never LDAPS, OIDC, or ForwardAuth).
  - `user2` (`provider: "ldap"`): provisioned via `ots-cli user add --provider ldap`; can authenticate **only** via LDAPS / `StartTLS` (no local password hash in `users.yaml`; rejected by local, OIDC, and ForwardAuth).
  - `user3` (`provider: "oidc"`): provisioned via `ots-cli user add --provider oidc`; can authenticate **only** via OIDC PKCE / Bearer JWT (rejected by local, LDAPS, and ForwardAuth — cannot bypass SSO/MFA).
  - `user4` (`provider: "forwardauth"`): provisioned via `ots-cli user add --provider forwardauth`; can authenticate **only** via trusted-proxy ForwardAuth headers.
- **Unconditional Pre-Enrollment & Anti-Fallback Rules (Always Enforced):**
  - **Every** user authenticating via any connector **must** already exist in `users.yaml` (enrolled via `ots-cli user add` or admin `/api/admin/users` upsert) with `disabled: false`. There is **no** unlisted external user fallback (`unknown` users are unconditionally rejected with `401`/`403` + fail-closed `EventAuthFailure`, even if valid in AD/OIDC/Authelia).
  - Keep `am.localAuth` loaded whenever `iam.enabled: true` (removing `am.localAuth = nil` clearing in [middleware.go](../pkg/auth/middleware.go#L724-L750)).
  - Empty `UserRecord.Provider` continues defaulting to `"local"` for backward compatibility; `loadUsersLocked` ([local.go](../pkg/auth/local.go)) must enforce that non-`local` accounts (`"ldap"`, `"oidc"`, `"forwardauth"`) store an empty `hash: ""` (rejecting any tampered record containing a non-empty hash on load/reload).
- **Credential-Type Dispatch Matrix (Zero Fallback Guessing & Direct vs Proxy Safety):**
  - Replace the single `am.loginLimiter` switch ([middleware.go#L109-L114](../pkg/auth/middleware.go#L109-L114)) with independent `loginLimiter` (password/Basic) and `oidcStartLimiter` (`oidc_login`) instances so concurrent connectors never share or skip rate limits, and close both cleanly in `AuthMiddleware.Close()` ([middleware.go#L137-L155](../pkg/auth/middleware.go#L137-L155)).
  - Gate `HandleLogin` (`L164`), `HandleOIDCLogin` (`L316`), and `HandleOIDCCallback` (`L251`) on their enabled authenticator handles rather than `ActiveConnector() != ...`.
  - In `resolveProtectedIdentity` (`L835-L853`), inspect the caller's presented credentials cleanly (`Bearer` JWT → `ots_session` cookie → trusted-proxy `ForwardAuth` → `Basic` auth) so direct CLI `Basic`/`Bearer` callers are **not** rejected by `ErrUntrustedProxy` when `forwardauth` is enabled alongside other connectors (reject with `ErrUntrustedProxy` only when `ForwardAuth` headers arrive from an untrusted IP or no other credential succeeded).
  1. **OIDC (`Authorization: Bearer <jwt>` or `/api/auth/oidc/callback`):** Enabled when `connectors.oidc.enabled: true`. After OIDC signature/claim verification extracts `username`, look up `users.yaml` **before** issuing `ots_session` or authorizing the request: reject immediately if absent, `disabled: true`, or `provider != "oidc"`.
  2. **Trusted Proxy Headers (`ForwardAuth`):** Enabled when `connectors.forwardauth.enabled: true` and caller IP matches `trustedProxies`. Look up `Remote-User` in `users.yaml` before accepting identity: reject immediately if absent, `disabled: true`, or `provider != "forwardauth"`.
  3. **Username + Password (`POST /api/auth/login` or `Authorization: Basic ...`):** Look up `username` in `users.yaml` **first** to resolve its single allowed provider before touching any backend:
     - Absent or `disabled: true` → reject immediately (after constant-time Argon2id dummy verification to prevent username enumeration).
     - `provider: "local"` → verify **strictly** with `LocalAuthenticator` (never try LDAPS on wrong password).
     - `provider: "ldap"` → verify **strictly** with `LDAPAuthenticator`.
     - `provider: "oidc"` / `"forwardauth"` → reject password/Basic login immediately (with constant-time dummy Argon2id work).
     - Optional UI/API `provider` hint matches only if equal to the user's bound `provider`.
  4. **Browser Session Cookie (`ots_session`):** Validated against `SessionStore` (Memory or Redis HA). Update `authenticateSessionCookie` ([middleware.go#L528-L557](../pkg/auth/middleware.go#L528-L557)), `authenticateOIDCSessionCookie` ([L507-L526](../pkg/auth/middleware.go#L507-L526)), and `ResolveActiveIdentity` ([local.go#L174-L190](../pkg/auth/local.go#L174-L190)) to check `users.yaml` across **all** providers (`local`, `ldap`, `oidc`) so disabling, deleting, or re-binding a user revokes active sessions immediately.

### 2.2 Multi-Auth & Provisioning CLI Configuration Schema ([pkg/auth/identity.go](../pkg/auth/identity.go), [cmd_user.go](../cmd/ots-cli/cmd_user.go))
- Preserve backward compatibility for single `connector: "local" | "forwardauth" | "oidc" | "ldap"`, while allowing **multi-connector mode** when `connector` is omitted/`""` or `"multi"` — initializing every block under `connectors:` with `enabled: true` concurrently.
- Require `usersFilePath` in [main.go](../main.go#L786-L799) (`resolveLocalAuthenticator`) and a non-nil `localAuth` in `NewAuthMiddlewareWithLogger` ([middleware.go](../pkg/auth/middleware.go#L95)) whenever `iam.enabled: true` (fail closed at startup if `usersFilePath` is missing or unreadable for non-`ENOENT` errors). Implementing this updates legacy nil-`localAuth` / passwordless OIDC & ForwardAuth fixtures ([pkg/auth/auth_test.go](../pkg/auth/auth_test.go), [pkg/auth/oidc_test.go](../pkg/auth/oidc_test.go), [pkg/auth/review_coverage_test.go](../pkg/auth/review_coverage_test.go), [ha_failover_e2e_test.go#L67-L84](../ha_failover_e2e_test.go#L67-L84), [oidc_rbac_e2e_test.go](../oidc_rbac_e2e_test.go), [production_e2e_test.go#L350,L792,L1103,L1164](../production_e2e_test.go#L350), and [tools/ots_builder.sh#L1228-L1245](../tools/ots_builder.sh#L1228-L1245)), which **must** be updated in the same PR to enroll their test users cleanly in `users.yaml`.
- Extend `ots-cli user add --provider` ([cmd_user.go#L110-L112](../cmd/ots-cli/cmd_user.go#L110-L112), currently `"local"`/`"forwardauth"` only) with `"oidc"` and `"ldap"`, and extend `cmd_admin.go#L112` (`--provider` help), `parseAdminUserUpsert` ([api_admin.go#L437-L458](../api_admin.go#L437-L458), which already accepts `"oidc"` — add `"ldap"` and reject non-empty `password` for non-`"local"` accounts), and [admin.vue#L188-L200](../src/components/admin.vue#L188-L200) (already has `"oidc"` — add `<option value="ldap">`).
- Add `LDAP LDAPConfig` under `IAMConnectors`:

```yaml
iam:
  enabled: true
  connector: ""                       # Empty / "multi" activates all connectors below with enabled: true
  requireEncryptedSecrets: true       # Reject any non-empty plaintext secret lacking v1:gcm: prefix
  masterKeyFile: "/etc/ots/secretprotector.key"
  usersFilePath: "/etc/ots/users.yaml" # Mandatory allowlist & per-user provider binding for ALL connectors
  protectedEndpoints: ["/api/create", "/api/create/raw", "/api/burn", "/api/isWritable", "/api/admin"]
  connectors:
    local:
      enabled: true                   # Authenticates users with provider: "local" (e.g. user1)
    oidc:
      enabled: true                   # Authenticates users with provider: "oidc" (e.g. user3)
      issuer: "https://idp.example.com/oauth2/default"
      clientId: "ots-web-client"
      clientSecret: "v1:gcm:..."
      redirectUrl: "https://ots.example.com/api/auth/oidc/callback"
    ldap:
      enabled: true                   # Authenticates users with provider: "ldap" (e.g. user2)
      urls:
        - "ldaps://dc1.corp.example:636"
        - "ldaps://dc2.corp.example:636"
      startTls: false                 # Plain ldap:// URIs are REJECTED at startup unless startTls: true is set
      allowInsecureTls: false         # Default false: strict PKIX verification via system root CAs or caFile
      caFile: "/etc/ots/ldap-ca.pem"  # Optional enterprise AD/LDAP root CA PEM bundle
      bindDn: "cn=ots-svc,ou=ServiceAccounts,dc=corp,dc=example"
      bindPassword: "v1:gcm:..."      # Protected via github.com/edsilegxrepo/secretprotector (or LDAP_BIND_PASSWORD)
      userBaseDn: "ou=Users,dc=corp,dc=example"
      userFilter: "(sAMAccountName=%s)" # Escaped via RFC 4515 before search
      usernameAttribute: "sAMAccountName"
      emailAttribute: "mail"
      groupAttribute: "memberOf"      # Extracts CNs from DNs (e.g. "CN=OTS-Creators,OU=Groups,..." -> "OTS-Creators")
      nestedGroupSearch: false        # Optional AD nested group resolution (LDAP_MATCHING_RULE_IN_CHAIN 1.2.840.113556.1.4.1941)
      dialTimeoutSeconds: 5
      requestTimeoutSeconds: 10
```

```yaml
# Example /etc/ots/users.yaml with strict per-user provider binding:
users:
  - username: "user1"
    provider: "local"
    hash: "$argon2id$v=19$m=65536,t=3,p=4$..."
    groups: ["OTS-Creators"]
    disabled: false
  - username: "user2"
    provider: "ldap"
    groups: ["OTS-Admins"]            # Or resolved dynamically from LDAPS memberOf + local emergency disabled switch
    disabled: false
  - username: "user3"
    provider: "oidc"
    groups: ["OTS-Creators"]
    disabled: false
```

- Annotate `BindPassword` with `//#nosec:G117` and decrypt at startup via **Section 1 (`pkg/libsecsecrets`)** + `LDAP_BIND_PASSWORD` env override in [main.go](../main.go).

### 2.3 Strict LDAPS / StartTLS, Injection & Failover Requirements
1. **LDAPS Mandatory (Plain LDAP Explicitly Unsupported & Rejected):**
   - `ldaps://` uses TLS (`MinVersion: tls.VersionTLS12`) from initial TCP handshake, verifying server certificates/SANs against system CAs or `caFile` (only relaxed if `allowInsecureTls: true` is explicitly configured with a startup `WARN`).
   - `ldap://` URIs are **rejected at startup config validation** unless `startTls: true` is explicitly enabled **and** the `StartTLS` TLS upgrade succeeds prior to any `Bind` (cleartext fallback is never permitted; unencrypted binds fail closed).
   - Unknown URI schemes or empty `urls` when `ldap.enabled: true` fail startup with `ExitConfigError` / `ExitAuthError`.
2. **Injection & Anonymous-Bind Guards (RFC 4515 / RFC 4514):**
   - Reject empty `username`, empty `password`, or `len(password) > MaxPasswordBytes` ([pkg/auth/local.go#L43](../pkg/auth/local.go#L43)) immediately before dialing LDAP (prevents unauthenticated/anonymous LDAP bind bypasses).
   - Escape usernames using RFC 4515 (`ldap.EscapeFilter`) prior to substituting `%s` in `userFilter`.
   - Enforce **unique identity resolution**: `Search` must return `len(entries) == 1`; reject `0` or `> 1` matches with `ErrInvalidCredentials` (`401`).
   - Parse `groupAttribute` (`memberOf`) DNs cleanly with an RFC 4514 DN parser rather than fragile string splitting (handling escaped commas in CNs safely).
3. **Multi-DC Failover & Connection Hygiene:**
   - Dial `urls` in order with strict per-endpoint `dialTimeoutSeconds` and `requestTimeoutSeconds` context deadlines; automatically fail over to the next URI on transport/dial errors (**never** retry `LDAP Result 49 Invalid Credentials` across remaining DCs, avoiding AD account lockouts).
   - Close ephemeral user-bind connections immediately via `defer conn.Close()` (never return a user-bound connection to a service pool).
4. **API, UI Multi-Provider Discovery & Admin Integration:**
   - Extend `settingsResponse` in [api.go](../api.go#L117-L124) with `authProviders: []string` alongside backward-compatible `authProvider` (`ActiveConnectors()` + `ActiveConnector()` on `AuthMiddleware`), and update [src/auth.ts](../src/auth.ts), [src/components/create.vue](../src/components/create.vue), and [src/components/navbar.vue#L154-L180](../src/components/navbar.vue#L154-L180) so password login (`local` / `ldap`) and `oidc` SSO controls (`#otsAuthOIDCCard`, `#otsLoginBtn`, `#otsOIDCLoginBtn`, `#otsLogoutBtn`) render concurrently when multiple connectors are enabled.
   - Wire `am.localAuth != nil || am.oidcAuth != nil || am.ldapAuth != nil` in [middleware.go](../pkg/auth/middleware.go#L106) and check `ActiveConnectors()` in `configureAPIAuth` ([main.go](../main.go#L617-L622)) so `POST /api/auth/login` issues `ots_session` cookies (`WithSessionStore`) for `local`, `ldap`, and `oidc`, backed by shared IP+account `loginRateLimiter` brute-force protection.
   - Emit fail-closed `EventAuthSuccess` / `EventAuthFailure` audit events recording the user's bound `auth_provider` (`"local"`, `"ldap"`, `"oidc"`, `"forwardauth"`).
   - In `/admin` ([src/components/admin.vue](../src/components/admin.vue)), [api_admin.go](../api_admin.go), [cmd_admin.go](../cmd/ots-cli/cmd_admin.go), and [cmd_user.go](../cmd/ots-cli/cmd_user.go), support selecting `"ldap"` when provisioning `users.yaml` records (ensuring no local password hash is saved for `"ldap"`/`"oidc"`/`"forwardauth"`).

### 2.4 Verification Plan (`pkg/auth/ldap_test.go`, `pkg/auth/multi_connector_test.go` + E2E)
- Spin up a local TLS/LDAPS + `StartTLS` Go test server alongside `LocalAuthenticator`, `OIDCAuthenticator`, and `ForwardAuthAuthenticator`:
  - **Mandatory Pre-Enrollment & Per-User Binding (`user1`/`user2`/`user3`/`unknown`):**
    - Provision `user1` (`local`), `user2` (`ldap`), `user3` (`oidc`), and `user4` (`forwardauth`) via `ots-cli user add --provider ...` (verifying `"ldap"` and `"oidc"` support alongside `"local"` and `"forwardauth"`, with empty `hash` for non-local users).
    - `user1` (`provider: "local"`) succeeds via local login/Basic Auth, and is **rejected** by LDAPS, OIDC JWT/callback, and ForwardAuth even if matching accounts exist in AD/IdP.
    - `user2` (`provider: "ldap"`) succeeds via LDAPS, and is **rejected** by local, OIDC, and ForwardAuth; setting `disabled: true` in `users.yaml` blocks LDAPS and revokes active `ots_session` cookies immediately.
    - `user3` (`provider: "oidc"`) succeeds via OIDC PKCE/Bearer JWT, and is **rejected** by local password login, LDAPS bind, and ForwardAuth.
    - `user4` (`provider: "forwardauth"`) succeeds via trusted-proxy headers, and is **rejected** by local, LDAPS, and OIDC.
    - Unlisted user (`unknown`) is **unconditionally rejected** across all 4 connectors (even with valid AD password, valid OIDC JWT, or valid ForwardAuth header!).
  - **Strict Transport Enforcement:** Plaintext `ldap://` with `startTls: false` fails startup validation; `ldap://` with `startTls: true` upgrades to TLS before `Bind`; untrusted LDAPS cert rejected when `allowInsecureTls: false`.
  - **Failover & Security:** Primary LDAPS node down fails over to secondary LDAPS URI; invalid password (`ResultCode 49`) fails immediately without retrying remaining DCs; empty password rejected before dial; RFC 4515 injection (`admin)(|(uid=*))`) fails safely; `bindPassword` decrypted strictly from `v1:gcm:` via `libsecsecrets` and scrubbed with `ZeroBuffer`.
  - **Full Stack:** Interactive browser `ots_session` cookie login (`user1` & `user2`) alongside `#otsAuthOIDCCard` (`user3`), `/api/settings` `authProviders: ["local","ldap","oidc"]`, and `ots-cli -u user1:...` / `-u user2:...` end-to-end.

---

## 3. Realistic Container-Backed E2E Stack via WSL2 (`docker compose`) & Local Hygiene

Keeping unit and fast hermetic tests (`miniredis`, `loopbackMemcached`, mock OIDC/SMTP) under the default `e2e` build tag guarantees instant local runs (<30s), while a dedicated WSL2 Docker suite (**`//go:build container_e2e`**) validates real protocol, wire-format, TLS, and failover behavior against real service containers (`docker` 29.x verified available inside WSL2).

### 3.1 Self-Contained Pre-Test Container Lifecycle (`e2e_prep` → `go test` → `e2e_cleanup`)
Every E2E test (both hermetic `-tags=e2e` and WSL2 `-tags=container_e2e`) must make **zero assumptions** about host state, running services, free fixed ports, pre-installed helper CLIs (`openssl`, `jq`, `ldapsearch`, `redis-cli`), `/etc/ots`, `~/.ots`, or pre-existing files, and must **clean up all created test objects (containers, networks, volumes, temp files/keys) while keeping cached container images**:

1. **`e2e_prep()` (runs before `go test`):**
   - Assigns a unique isolated project ID (`COMPOSE_PROJECT_NAME="ots-e2e-$$-$(date +%s)"`, forbidding hardcoded `container_name:` entries in compose) and installs `trap e2e_cleanup EXIT INT TERM` immediately so cleanup always runs even on failure or `Ctrl+C`.
   - Verifies WSL2 container engine readiness (`docker info`) and creates an isolated ephemeral temp staging directory (`/tmp/${COMPOSE_PROJECT_NAME}` with `0700` for `secrets/` + `docker-config/` and `0755` mount subdirs so non-root containers can read certs/configs).
   - Uses a tiny repo Go helper (pure Go stdlib + `github.com/edsilegxrepo/secretprotector/pkg/libsecsecrets` — **zero** reliance on `openssl`, `jq`, `ldapwhoami`, `redis-cli`, or pre-built binaries on the host) to dynamically generate inside `/tmp/${COMPOSE_PROJECT_NAME}`:
     - Ephemeral Root CA + leaf TLS certificates (SANs `127.0.0.1`, `localhost`, service DNS names) for OpenLDAP LDAPS/`StartTLS`, Authelia OIDC/HTTPS, Mailpit `STARTTLS`, and Redis TLS.
     - Ephemeral `0400` `secretprotector` master key file + encrypted `v1:gcm:` credentials (`bindPassword`, `oidc.clientSecret`, `smtp.password`, `REDIS_PASSWORD`, `REDIS_SENTINEL_PASSWORD`).
     - OpenLDAP bootstrap LDIF (`ou=Users` → `user2`, `ou=Groups` → `OTS-Admins`/`OTS-Creators`, `memberOf` overlay, read-only service `cn=ots-svc,...`).
     - Ephemeral Authelia `configuration.yml` + `users_database.yml` (`user3` OIDC, `user4` ForwardAuth) and Redis primary/replica/Sentinel/Cluster configs.
   - Binds every container port strictly to **`127.0.0.1:0` (ephemeral OS-assigned host ports)** inside a unique project bridge network so pre-existing host services on `:389`/`:636`/`:6379`/`:11211`/`:8025` never conflict.
   - Starts each profile sequentially (`docker compose --profile <name> ... up -d` — strictly 1 container active at a time), resolves assigned host ports via `docker compose port`, polls protocol readiness from Go (`Dial`/TLS/LDAPS bind, Redis `PING` + Sentinel master + Cluster `cluster_state:ok`, Memcached `version`, Authelia `/api/health`, Mailpit `/api/v1/info`), and injects dynamic `OTS_E2E_*` endpoints into an isolated test subshell.
2. **Test Execution:**
   - Runs `go test -v -count=1 -tags=container_e2e -race -run "^(<TestName>)\$" .` per profile and `cd cmd/ots-cli && go test -v -count=1 -race .` (`SymlinkOpenRootProtection` un-skipped in WSL2) followed by `go test -count=1 -tags=e2e -race ./...`, with every Go test writing state strictly inside `t.TempDir()`.
   - Supports `--keep` (paired with `--profile <name>`) only when explicitly requested by a developer for live debugging; default runs always clean up automatically (`container_e2e` Go tests fail fast with instructions to run `./tools/run_container_e2e.sh` if `OTS_E2E_*` is absent).
3. **`e2e_cleanup()` (`EXIT` trap — Keep Images, Destroy Test Objects):**
   - Runs `docker compose down -v --remove-orphans` **without `--rmi`** so **all** ephemeral test containers, bridge networks, and anonymous/named volumes are deleted while container images remain cached locally for fast subsequent runs.
   - Deletes `/tmp/${COMPOSE_PROJECT_NAME}` (all generated keys, certs, LDIFs, and configs) and verifies zero `ots-e2e-*` containers/networks/volumes remain.

### 3.2 Real Service Container Matrix (`127.0.0.1` Ports)

| Service | Container Role | Protocols / Scenarios Verified Live |
| :--- | :--- | :--- |
| **Redis HA (`redis`)** | Standalone + Primary/Replica Sentinel (`redis+sentinel://`) + Multi-Shard Cluster (`redis+cluster://`) | Real Lua `EVALSHA` single-read destruction, Sentinel master promotion, cross-shard `CLUSTER SLOTS`, `REDIS_PASSWORD` / `REDIS_SENTINEL_PASSWORD` (`secretprotector` `v1:gcm:`), `SessionStore`, `OIDCTxStore`, `ReceiptStore`, and `PurgeByHash` |
| **Memcached (`memcached`)** | Dual-instance `memcached://host1,host2` | Real binary storage, CAS multi-read contention, >30-day TTL flags, and `Purge` (`secret_id` 200 vs hash 501) |
| **OpenLDAP (`openldap`)** | Single `openldap` container serving LDAPS (`636`) & `StartTLS` (`389`) with pre-seeded `user2` + `memberOf` groups | Real LDAPS PKIX `caFile` verification, unreachable-endpoint failover, `ResultCode 49` non-retry, RFC 4515 filter escaping, cleartext `ldap://` rejection, `SecretProtector` `bindPassword`, and full `/api/auth/login` flow |
| **Authelia (`authelia`)** | Real OIDC Provider + ForwardAuth reverse-proxy decision endpoint | `user3` OIDC PKCE flow + JWKS Bearer JWT validation alongside `user4` `Remote-User` / `Remote-Groups` ForwardAuth enforcement (`users.yaml` pre-enrolled & bound) |
| **Mailpit (`mailpit`)** | Real SMTP relay (`1025` with `STARTTLS` + `AUTH` / subnet-relay mode) + REST inbox (`8025`) | Channel-1 email delivery (`#secret_id` only, verifying zero decryption key leaked in email body/headers), `EmailOnReveal`, and `/api/admin/smtp/test` |

### 3.3 Windows ↔ WSL2 Invocation Notes
- `E:\data\devel\build\code\public\ots` maps directly to `/mnt/e/data/devel/build/code/public/ots` (`automount` with `options = "metadata"`, user `builder`). On cold WSL distro boot with `systemd=true`, retry or pass `--cd /mnt/e/data/devel/build/code/public/ots` after distro warm-up so path translation succeeds cleanly.
- From Windows `pwsh`, the full realistic container E2E suite can run in one command via `wsl --cd /mnt/e/data/devel/build/code/public/ots ./tools/run_container_e2e.sh` (executing `e2e_prep` → `go test -tags=container_e2e -race ./...` → `ots-cli` symlink test → `e2e_cleanup`).

---

## 4. Phased Implementation Plan & Dependency Order

Execute sequentially in 4 mergeable phases so code, tests (unit + E2E), and documentation stay green and accurate at every checkpoint:

- [x] **Phase A — `SecretProtector` At-Rest Foundation (Section 1)**
  - **Depends on:** None (`github.com/edsilegxrepo/secretprotector` added to root [go.mod](../go.mod)).
  - **Changes:** Add master-key flags/env (`--master-key-file`, `SECRETPROTECTOR_KEY_FILE`, `SECRETPROTECTOR_MASTER_KEY`, `--require-encrypted-secrets`) and unified `v1:gcm:` unwrapping in early `startAndServe` after `initApp` ([main.go#L256,L372](../main.go#L372)) before `getStorageByType` and `setupHTTPHandler`, covering Redis env vars (without writing plaintext back into `os.Setenv`), standalone/IAM SMTP, OIDC `clientSecret`, signing secrets, and webhook secrets; block `v1:gcm:` inside `REDIS_URL` userinfo/query strings; zeroize buffers cleanly.
  - **Tests (Unit + E2E):**
    - *Unit:* Verify `v1:gcm:` decryption across all Section 1.2 targets and negative guards (`ErrNoKeySource`, tampered GCM tag, `0644` `ErrInsecurePermissions` in WSL2/Linux, `%TEMP%` `ErrInsecureLocation` on Windows, `requireEncryptedSecrets` plaintext rejection, `REDIS_URL` inline ciphertext rejection).
    - *E2E:* End-to-end `cmd/secretprotector` (`-generate-raw`, `-encrypt -`) -> `ots --master-key-file` / `SECRETPROTECTOR_KEY_FILE` authenticated runtime flow + full existing `go test -count=1 -tags=e2e -race ./...` and `cmd/ots-cli` regression suites.
  - **Docs Review & Update:** Audit and update [README.md](../README.md) (flags & env vars), [SECURITY.md](../SECURITY.md) (at-rest secret protection & `ZeroBuffer` hygiene), [docs/AUTH.md](AUTH.md) (`iam.masterKeyFile` / `requireEncryptedSecrets`), [ARCHITECTURE.md](../ARCHITECTURE.md), and [CHANGELOG.md](../CHANGELOG.md); check off Phase A in [TODO.md](TODO.md).
  - **Gate:** `golangci-lint` (6 modules) + all Phase A unit & E2E suites green + updated docs consistent with code.

- [x] **Phase B — Mandatory Pre-Enrollment & Multi-Auth Core ([middleware.go](../pkg/auth/middleware.go), [local.go](../pkg/auth/local.go), CLI & UI)**
  - **Depends on:** Phase A.
  - **Changes:** Require `usersFilePath` (`resolveLocalAuthenticator`, [main.go#L786-L799](../main.go#L786-L799)) and non-nil `localAuth` in `NewAuthMiddlewareWithLogger` whenever `iam.enabled: true`; enforce `hash == ""` on non-`local` accounts in `loadUsersLocked` and `parseAdminUserUpsert` ([api_admin.go#L442-L458](../api_admin.go#L442-L458)); remove `am.localAuth = nil` clearing; split `loginLimiter` vs `oidcStartLimiter` (and close both in `Close()`); gate `HandleLogin`/`HandleOIDCLogin`/`HandleOIDCCallback` on active handles; update `authenticateSessionCookie`/`authenticateOIDCSessionCookie`/`ResolveActiveIdentity` for cross-provider revocation; update `configureAPIAuth` ([main.go#L617-L622](../main.go#L617-L622)) to inspect `ActiveConnectors()`; order `resolveProtectedIdentity` (`Bearer` → `ots_session` → trusted-proxy `ForwardAuth` → `Basic`); add `"oidc"` to `ots-cli user add --provider` ([cmd_user.go#L110-L112](../cmd/ots-cli/cmd_user.go#L110-L112)); expose `authProviders` in `/api/settings` & [auth.ts](../src/auth.ts) / [create.vue](../src/components/create.vue) / [navbar.vue](../src/components/navbar.vue#L154-L180); update existing OIDC/ForwardAuth E2E & auth unit fixtures ([pkg/auth/auth_test.go](../pkg/auth/auth_test.go), [pkg/auth/oidc_test.go](../pkg/auth/oidc_test.go), [pkg/auth/review_coverage_test.go](../pkg/auth/review_coverage_test.go), [ha_failover_e2e_test.go#L67-L84](../ha_failover_e2e_test.go#L67-L84), [oidc_rbac_e2e_test.go](../oidc_rbac_e2e_test.go), [production_e2e_test.go#L350,L792,L1103,L1164](../production_e2e_test.go#L350), [ots_builder.sh#L1228-L1245](../tools/ots_builder.sh#L1228-L1245)) to enroll test users cleanly.
  - **Tests (Unit + E2E):**
    - *Unit:* `users.yaml` pre-enrollment enforcement, non-`local` empty-`hash` rejection on load & `/api/admin/users`, independent `loginLimiter`/`oidcStartLimiter` enforcement & cleanup, `resolveProtectedIdentity` credential priority, and cross-provider session revocation on disable/delete/rebind (`pkg/auth`, `cmd/ots-cli`, Vitest).
    - *E2E:* Multi-auth cross-provider isolation matrix (`user1`=`local`, `user3`=`oidc`, `user4`=`forwardauth`, `unknown`=unconditionally denied) across REST API, `ots-cli`, and Playwright Chromium concurrent UI (`#otsLoginBtn` + `#otsAuthOIDCCard`/`#otsOIDCLoginBtn`), plus full `-tags=e2e -race ./...` green.
  - **Docs Review & Update:** Audit and update [docs/AUTH.md](AUTH.md) (mandatory `users.yaml` pre-enrollment, 1-to-1 per-user provider binding, multi-connector dispatch & rate limiters), [docs/LOGIN_FORM_LOCALAUTH.md](LOGIN_FORM_LOCALAUTH.md), [docs/UI.md](UI.md) (`authProviders` login/navbar behavior), [docs/AUDIT.md](AUDIT.md) (`auth_provider` event fields), [README.md](../README.md) (`ots-cli user add --provider oidc`), [SECURITY.md](../SECURITY.md), and [CHANGELOG.md](../CHANGELOG.md); check off Phase B in [TODO.md](TODO.md).
  - **Gate:** `golangci-lint` (6 modules) + ESLint + all Phase B unit & E2E suites green + updated docs consistent with code.

- [x] **Phase C — Native Multi-Server LDAPS Connector (Section 2)**
  - **Depends on:** Phase A (`bindPassword` via `secretprotector`) + Phase B (per-user provider binding & multi-auth dispatcher).
  - **Changes:** Implement [pkg/auth/ldap.go](../pkg/auth/ldap.go) (`LDAPAuthenticator`) enforcing `ldaps://` / mandatory `StartTLS` (rejecting cleartext LDAP), RFC 4515 filter escaping, `MaxPasswordBytes` guard, RFC 4514 `memberOf` parsing, multi-DC failover without `ResultCode 49` retries, and zeroized `v1:gcm:` `bindPassword`; wire `"ldap"` across `AuthMiddleware`, [main.go](../main.go), `ots-cli user add`, [cmd_admin.go#L112](../cmd/ots-cli/cmd_admin.go#L112), [api_admin.go#L437-L440](../api_admin.go#L437-L440), and [admin.vue#L188-L200](../src/components/admin.vue#L188-L200).
  - **Tests (Unit + E2E):**
    - *Unit:* [pkg/auth/ldap_test.go](../pkg/auth/ldap_test.go) & CLI/admin tests covering `ldaps://` & `StartTLS` validation, cleartext `ldap://` startup rejection, RFC 4515 filter escaping, `MaxPasswordBytes`, RFC 4514 `memberOf` CN parsing, DC failover without `ResultCode 49` retry, `v1:gcm:` `bindPassword` zeroization, and `"ldap"` provisioning in `ots-cli`/`api_admin.go`/Vitest.
    - *E2E:* Local TLS/LDAPS + `StartTLS` concurrent 4-provider E2E (`user1`=`local`, `user2`=`ldap`, `user3`=`oidc`, `user4`=`forwardauth`, `unknown`=denied) across API, `ots-cli -u user2:...`, `/admin` UI, and Playwright Chromium (`#otsAuthOIDCCard` + `ots_session`), plus full `-tags=e2e -race ./...` green.
  - **Docs Review & Update:** Audit and update [docs/AUTH.md](AUTH.md) (`iam.connectors.ldap` config reference, mandatory LDAPS/`StartTLS`, `LDAP_BIND_PASSWORD`, AD nested groups, multi-DC failover), [README.md](../README.md) (`ots-cli` `"ldap"` provisioning), [SECURITY.md](../SECURITY.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [docs/UI.md](UI.md) (`/admin` `"ldap"` selector), and [CHANGELOG.md](../CHANGELOG.md); check off Phase C in [TODO.md](TODO.md).
  - **Gate:** `golangci-lint` (6 modules) + ESLint + full Go `-race` + all Phase C unit & E2E suites (`cmd/ots-cli`, Vitest, Playwright Chromium) green + updated docs consistent with code.

- [x] **Phase D — WSL2 Container-Backed `container_e2e` Suite & Linux Symlink Verification (Section 3)**
  - **Depends on:** Phase C.
  - **Changes:** Add [tools/e2e-compose.yml](../tools/e2e-compose.yml) (no fixed `container_name`, `127.0.0.1:0` ephemeral ports), a pure-Go `e2eprep` generator/waiter, and [tools/run_container_e2e.sh](../tools/run_container_e2e.sh) implementing `e2e_prep()` (zero host CLI assumptions, ephemeral CA certs, `0400` `secretprotector` key & `v1:gcm:` secrets, OpenLDAP LDIF, Authelia configs, Redis HA/Sentinel/Cluster init, Go readiness checks) and `EXIT`-trapped `e2e_cleanup()` (`down -v --remove-orphans` keeping cached images + temp dir removal) prior to running `//go:build container_e2e` specs + `cmd/ots-cli` symlink test in WSL2.
  - **Tests (Unit + E2E):**
    - *Unit:* `e2eprep` unit tests validating ephemeral CA/leaf TLS generation, `0400` `secretprotector` key & `v1:gcm:` secret generation, LDIF/Authelia/Redis config rendering, and port/readiness logic without external host CLIs.
    - *E2E:* Full WSL2 run (`wsl --cd /mnt/e/data/devel/build/code/public/ots ./tools/run_container_e2e.sh`) executing real-container `//go:build container_e2e -race` specs (Redis HA/Sentinel/Cluster, Memcached, dual OpenLDAP LDAPS/`StartTLS`, Authelia OIDC+ForwardAuth, Mailpit `STARTTLS`) + `cmd/ots-cli` `SymlinkOpenRootProtection` + hermetic `-tags=e2e -race` regression suite, with zero leftover `ots-e2e-*` containers/networks/volumes/temp files (cached images preserved).
  - **Docs Review & Update:** Audit and update [TESTING.md](../TESTING.md) (`container_e2e` suite, `./tools/run_container_e2e.sh`, `e2e_prep`/`e2e_cleanup`, WSL2 workflow & `cmd/ots-cli` Linux symlink coverage), [README.md](../README.md) (testing instructions), and [CHANGELOG.md](../CHANGELOG.md); mark all phases done in [TODO.md](TODO.md).
  - **Gate:** `golangci-lint` (6 modules) + Phase D unit tests + clean-environment WSL2 `run_container_e2e.sh` E2E run + zero-leak cleanup check green + updated docs match implementation.
