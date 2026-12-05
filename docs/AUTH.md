# OTS Authentication & Authorization Architecture Specification (AUTH.md)

**Document Version:** 1.1.0  
**Target Audience:** Senior Software Architects, Security Engineers, Enterprise Platform Administrators  
**Status:** Implemented (`v1.60.x` / Phases B & C — Local, Native Multi-Server LDAPS/`StartTLS`, OIDC PKCE+JWKS, and ForwardAuth Proxy with fail-closed `users.yaml` pre-enrollment across all connectors, strict 1-to-1 per-user `provider` binding, non-`local` empty `hash` enforcement, concurrent `connector: "multi"` / `""` dispatch, `authProviders` discovery in `/api/settings`, independent login & OIDC PKCE rate limiters, cross-provider `ots_session` revocation on disable/delete/rebind, `ots-cli user add --provider local|ldap|oidc|forwardauth`.)  
**System:** OTS (One-Time Secret Engine)  

---

## 1. Architectural Vision & Security Foundations

The OTS Authentication Subsystem decouples **Identity Verification (Authentication & Authorization)** from **Secret Cryptography (Encryption)**.

```
+-----------------------------------------------------------------------------------+
|                            DECOUPLING PRINCIPLE                                    |
|                                                                                   |
|  1. WHO IS CREATING THE SECRET?  ==>  Authentication & Authorization (AUTH.md)   |
|     Verified via Local UI Session / Basic (users.yaml), OIDC PKCE / Bearer JWT,   |
|     or trusted ForwardAuth Proxy (Authelia, Authentik, OAuth2-Proxy, Pomerium).   |
|                                                                                   |
|  2. WHAT IS INSIDE THE SECRET?   ==>  Zero-Knowledge Encryption (Client-Side)     |
|     Encrypted in browser via AES-256-GCM before transport. Key in URL hash (#).   |
+-----------------------------------------------------------------------------------+
```

### Core Security Guarantees
1. **Zero-Knowledge Isolation:** Authentication verifies caller identity on protected endpoints (`POST /api/create`, `POST /api/create/raw`). The backend server never receives, parses, or decrypts secret payloads or decryption keys.
2. **Endpoint-Specific Authorization:** Secret creation endpoints are protected by the Authentication Pipeline. Secret redemption endpoints (`GET /secret`, `GET /api/get/:id`) remain public and anonymous to preserve frictionless one-time secret burning.
3. **Dual Client Parity:** Native support for both **headless CLI/API clients** (`ots-cli`, `curl`, automated CI scripts) via HTTP Basic, OIDC `Bearer` JWTs, or ForwardAuth Proxy headers, and **interactive web browsers** via the Vue 3 Login Modal (`ots_session` opaque cookie), OIDC PKCE SSO, or ForwardAuth reverse proxies (Authelia, Authentik, Okta, Pomerium).

---

## 2. System Architecture & Component Interactions

```mermaid
flowchart TD
    subgraph Clients["Request Sources"]
        Browser["Web UI (Browser)"]
        Headless["CLI / Script / curl"]
    end

    subgraph AuthPipeline["OTS Auth Pipeline (pkg/auth)"]
        Middleware["Auth Middleware"]
        Evaluator["Active Connector Selector"]

        LocalAuth["Local Engine\n(users.yaml / Argon2id)"]
        LDAPAuth["LDAPS / StartTLS Connector\n(pkg/auth/ldap.go)"]
        ForwardAuth["ForwardAuth Proxy\n(Authelia / Authentik / Okta)"]
        OIDCAuth["OIDC Provider\n(PKCE + Bearer JWKS)"]
    end

    subgraph RBAC["Policy Engine (pkg/auth/rbac)"]
        Normalizer["Identity Normalizer\n(UserIdentity.Groups)"]
        PolicyCheck["RBAC Policy Evaluator\n(allowedGroups + featurePolicies)"]
    end

    subgraph API["OTS Core API Handler"]
        CreateAPI["POST /api/create | /api/create/raw\n(Protected Endpoint)"]
        PublicAPI["GET /api/get/:id\n(Public Anonymous Endpoint)"]
    end

    Browser -->|ForwardAuth Proxy, OIDC Callback, or ots_session Cookie| Middleware
    Headless -->|Header: Basic Auth, Bearer JWT, or Proxy Header| Middleware

    Middleware --> Evaluator
    Evaluator --> LocalAuth
    Evaluator --> LDAPAuth
    Evaluator --> ForwardAuth
    Evaluator --> OIDCAuth

    LocalAuth --> Normalizer
    LDAPAuth --> Normalizer
    ForwardAuth --> Normalizer
    OIDCAuth --> Normalizer

    Normalizer --> PolicyCheck
    PolicyCheck -->|Authorized| CreateAPI
    PolicyCheck -->|Unauthorized| Deny[403 Forbidden]

    Browser -->|Public Direct Read| PublicAPI
    Headless -->|Public Direct Read| PublicAPI
```

---

## 3. Two-File Separation: System Policy (`iam.yaml`) vs User Directory (`users.yaml`)

OTS enforces a strict **Two-File Architecture** for Identity & Access Management:

1. **`iam.yaml` (System Policy & Connector Configuration):**
   * Configures protected endpoints (`/api/create`, `/api/create/raw`, `/api/burn`, `/api/isWritable`), global and per-feature authorization rules (`allowedGroups`, `featurePolicies`), per-user rate limits (`userRateLimit`, `userRateWindowSeconds`), and active identity connectors (`connector: "local"|"ldap"|"forwardauth"|"oidc"|"multi"` or omitted `""` activating every `connectors.<x>.enabled: true`).
   * **Requires** `usersFilePath: "/etc/ots/users.yaml"` whenever `iam.enabled: true` (startup fails closed with `ExitAuthError = 5` if missing or unreadable).

2. **`users.yaml` (Mandatory User Directory & Provider Bindings):**
   * Enforces **mandatory pre-enrollment across ALL connectors** (`local`, `ldap`, `oidc`, `forwardauth`): every authenticating user must exist in `users.yaml` with `disabled: false` and a matching 1-to-1 `provider`. Unknown users fail closed (`401`).
   * Non-`local` accounts (`oidc`, `forwardauth`, `ldap`) MUST have an empty `hash: ""`; loading a tampered YAML or calling `POST /api/admin/users` with a non-empty password on a non-`local` user is rejected.
   * For external connectors (`oidc`, `forwardauth`), runtime email and groups come from verified claims/headers and fall back to `users.yaml` only when external claims/headers omit them.
   * Managed dynamically by `ots-cli user` commands, `/api/admin/users`, or CI/CD provisioning scripts.

---

### A. System Policy Reference: `iam.yaml`
```yaml
# -----------------------------------------------------------------------------
# OTS Enterprise Identity & Access Management Configuration (iam.yaml)
# -----------------------------------------------------------------------------
iam:
  enabled: true
  masterKeyFile: "/etc/ots/secretprotector.key" # Fallback key file if SECRETPROTECTOR_MASTER_KEY and --master-key-file/SECRETPROTECTOR_KEY_FILE are unset
  requireEncryptedSecrets: false              # Set true to reject non-empty plaintext credentials lacking v1:gcm: prefix
  
  # Endpoints requiring authentication
  protectedEndpoints:
    - "/api/create"
    - "/api/create/raw"
    - "/api/isWritable"

  # Path to User Directory File
  usersFilePath: "/etc/ots/users.yaml"

  # Global & Feature Authorization Policy
  policy:
    defaultPolicy: "deny"
    allowedGroups:
      - "OTS-Creators"
      - "Security-Team"
      - "DevOps"
    adminGroups:               # Required for /admin UI, /api/admin/* REST API & ots-cli admin
      - "OTS-Admins"
    userRateLimit: 30          # Optional authenticated per-user quota (0 disables)
    userRateWindowSeconds: 60  # Window duration for userRateLimit (default: 60s)
    featurePolicies:           # Optional capability-specific RBAC overrides
      create:
        allowedGroups: ["OTS-Creators", "DevOps"]
      create_raw:
        allowedGroups: ["OTS-Creators"]
      attachments:
        allowedGroups: ["OTS-Creators"]
        maxSizeBytes: 10485760

  # Active Authentication Connector Selection
  # Implemented: "local", "ldap", "forwardauth", "oidc", "multi" (or "" to activate all enabled connectors)
  connector: "local"
```

---

### B. User Directory Reference: `users.yaml`
```yaml
# -----------------------------------------------------------------------------
# OTS User Directory & Role Mappings (users.yaml)
# Managed via ots-cli user commands or automated provisioning scripts
# -----------------------------------------------------------------------------
users:
  # 1. Local Account (Must include hashed password)
  - username: "bob"
    provider: "local"
    hash: "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$W2g+6J50/K..."
    email: "bob@example.com"
    groups:
      - "OTS-Creators"
      - "DevOps"
    disabled: false
    createdAt: "2026-07-31T15:40:00Z"

  # 2. Federated Account Override (ForwardAuth Proxy - No password hash needed)
  - username: "alice@example.com"
    provider: "forwardauth"
    email: "alice@example.com"
    groups:
      - "Admins"
      - "Security-Team"
    disabled: false
    createdAt: "2026-07-31T15:42:00Z"
```

### Section 3C: Connector Blocks (Inside `iam.yaml`)
```yaml
  # Connector Configurations (When connector is "multi" or "", every block with enabled: true runs concurrently)
  connectors:
    # 1. Local Structured Accounts (Argon2id via users.yaml)
    local:
      enabled: true

    # 2. Authelia / ForwardAuth Proxy (Enabled when active connector is "forwardauth", "multi", or "")
    forwardauth:
      enabled: true
      userHeader: "Remote-User"
      emailHeader: "Remote-Email"
      groupsHeader: "Remote-Groups"
      headerDelimiter: ","
      trustedProxies:
        - "127.0.0.1"
        - "10.0.0.0/8"

    # 3. Enterprise OIDC Federation (Enabled when active connector is "oidc", "multi", or "")
    oidc:
      enabled: true
      issuer: "https://idp.example.com/oauth2/default"
      clientId: "ots-web-client"
      clientSecret: "v1:gcm:..." # Plaintext or SecretProtector AES-256-GCM ciphertext (leave empty for public PKCE clients)
      # Strongly recommended in production behind reverse proxies so callback URL derivation
      # never depends on incoming Host / X-Forwarded-Host headers.
      redirectUrl: "https://ots.example.com/api/auth/oidc/callback"
      scopes: ["openid", "profile", "email", "groups"]
      usernameClaim: "preferred_username"
      emailClaim: "email"
      groupsClaim: "groups"
      audience: "" # Optional expected aud claim for Bearer JWT validation
      httpTimeoutSeconds: 10

    # 4. Native Multi-Server LDAPS / StartTLS (Enabled when active connector is "ldap", "multi", or "")
    ldap:
      enabled: true
      urls:
        - "ldaps://dc1.corp.example:636"
        - "ldaps://dc2.corp.example:636"
      startTls: false                # Set true only with ldap:// (cleartext ldap:// without startTls: true fails startup)
      allowInsecureTls: false        # Leave false in production; set caFile instead
      caFile: "/etc/ots/ldap-ca.pem" # Optional PEM CA bundle for enterprise CAs
      bindDn: "cn=ots-svc,ou=Service,dc=corp,dc=example"
      bindPassword: "v1:gcm:..."     # Encrypted via secretprotector (or LDAP_BIND_PASSWORD env override)
      userBaseDn: "ou=Users,dc=corp,dc=example"
      groupBaseDn: ""                # Optional AD group search base (defaults to userBaseDn)
      userFilter: "(uid=%s)"         # Required "%s" placeholder, automatically RFC 4515 escaped
      usernameAttribute: "uid"
      emailAttribute: "mail"
      groupAttribute: "memberOf"
      nestedGroupSearch: false       # Enable AD LDAP_MATCHING_RULE_IN_CHAIN (1.2.840.113556.1.4.1941)
      dialTimeoutSeconds: 5
      requestTimeoutSeconds: 10
```

---

## 4. Local Identity Subsystem & Argon2id Hashing

For local authentication without external identity providers, OTS manages accounts in a dedicated `users.yaml` directory file (referenced by `usersFilePath` in `iam.yaml`) using OWASP-compliant **Argon2id** password hashing.

### `users.yaml` Local Users Definition
```yaml
users:
  - username: "svcotsfdw08"
    provider: "local"
    hash: "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$W2g+6J50/K..."
    email: "svcotsfdw08@example.com"
    groups: ["OTS-Creators", "DevOps"]
    disabled: false
    createdAt: "2026-07-31T15:30:00Z"
```

### Argon2id Parameters
* **Algorithm:** Argon2id (`v=19`)
* **Memory (m):** 64 MiB (`65536` KiB)
* **Iterations (t):** 3
* **Parallelism (p):** 4
* **Salt Length:** 16 random bytes (`crypto/rand`)
* **Key Length:** 32 bytes

---

## 5. Authentication Provider Specifications

### A. Local Provider (`pkg/auth/local.go`) *(Implemented)*
* **Supported Formats:** Argon2id (`$argon2id$`, OWASP `m=65536, t=3, p=4`, bounded parameters in `VerifyPassword`).
* **Hot-Reloading:** Checks `users.yaml` `mtime` via `os.Stat` on read and reloads atomically under `sync.RWMutex` without server downtime (`fsnotify` deferred).

### B. Multi-Server LDAPS Connector (`pkg/auth/ldap.go`) *(Implemented — Phase C)*
* **Mandatory Encrypted Transport:** Accepts `ldaps://` (TLS >= 1.2) or `ldap://` paired with `startTls: true` (`StartTLS` executed strictly prior to service/user Bind). Cleartext `ldap://` without `startTls: true` fails startup (`ExitAuthError = 5`).
* **RFC 4515 & Size Guards:** Rejects whitespace-only usernames, empty passwords, and passwords > `MaxPasswordBytes` (1024 bytes) before opening network sockets; escapes every `%s` username substitution with `ldap.EscapeFilter` and validates filter syntax at startup.
* **Service Bind Secret Protection:** Reads `iam.connectors.ldap.bindPassword` or `LDAP_BIND_PASSWORD` (supporting `v1:gcm:` AES-256-GCM decryption via `secsecrets.FieldTarget.BytesValue` directly into `BindPasswordBytes` without heap `string` copies), and zeroes retained credential byte slices on init and `Close()`.
* **Ephemeral User Verification & Group Extraction:** Performs an optional service Bind + unique user search (`SizeLimit = 2`, `NoSuchObject`/`SizeLimitExceeded` or `!= 1` match fails closed without retry), authenticates the user on an isolated connection closed via `defer conn.Close()`, extracts Common Names (`CN`) from RFC 4514 `memberOf` DNs (including escaped commas), and runs optional Active Directory `1.2.840.113556.1.4.1941` queries strictly post user Bind when `nestedGroupSearch: true`.
* **Multi-DC Failover Without Lockout Amplification:** Fails over sequentially across `urls` only on transport/dial/transient backend errors — `LDAPResultInvalidCredentials` (`ResultCode 49`) on either service Bind or user Bind aborts immediately without retrying secondary Domain Controllers.

### C. Okta / Enterprise OIDC Provider (`pkg/auth/oidc.go`) *(Implemented — Phase 9A)*
* **Interactive Web Users:** Standard OAuth2 Authorization Code Flow with PKCE `S256` & `nonce` (`/api/auth/oidc/login` → IdP → `/api/auth/oidc/callback` → CSPRNG opaque `ots_session` cookie).
* **Headless API / CLI Clients:** Validates `Authorization: Bearer <oidc_jwt>` against the discovered JWKS endpoint via `github.com/coreos/go-oidc/v3`.

### D. Authelia / ForwardAuth Provider (`pkg/auth/forwardauth.go`) *(Implemented)*
* **Header Extraction:** Extracts identity from `Remote-User`, `Remote-Email`, and `Remote-Groups`.
* **Spoofing Guard:** **MUST** validate that `r.RemoteAddr` matches `trustedProxies`. If an untrusted IP sends `Remote-User`, headers are stripped and request is rejected.

---

## 6. Identity Normalization & RBAC Policy Engine

Every authentication provider normalizes its output into a single Go struct:

```go
type UserIdentity struct {
    Username            string    `json:"username"`
    Email               string    `json:"email,omitempty"`
    Groups              []string  `json:"groups"`   // Normalized authorization groups
    GroupsFromDirectory bool      `json:"groupsFromDirectory,omitempty"`
    Provider            string    `json:"provider"` // "forwardauth", "ldap", "local", "oidc"
    AuthTime            time.Time `json:"authTime"`
}
```

### Group Normalization Matrix

| Authenticator | Native Credential / Token Source | Normalized `UserIdentity.Groups` |
| :--- | :--- | :--- |
| **Local (`users.yaml`)** | `groups:` YAML field | `["DevOps", "OTS-Creators"]` |
| **LDAP / Active Directory** | `memberOf` CN extraction (+ AD nested OID) blended with `users.yaml` directory roles | `["OTS-Creators", "Security"]` |
| **Okta / Enterprise OIDC** | JWT Claim (`"groups": [...]`) | `["OTS-Creators", "DevOps"]` |
| **Authelia (ForwardAuth)** | `Remote-Groups` HTTP header | `["devops", "security"]` |

---

## 7. Administrative CLI Provisioning Tooling (`cmd/ots-cli`)

Administrators manage enrolled `users.yaml` accounts across `local`, `ldap`, `oidc`, and `forwardauth` providers via the `ots-cli user` command suite.

### Command Suite Reference

#### 1. Provision a New Local Account / Role Mapping
```bash
# Default Workflow: Auto-Generates 32-character cryptographically secure password
ots-cli user add \
  --username bob \
  --email bob@example.com \
  --groups "OTS-Creators,DevOps" \
  --users-file /etc/ots/users.yaml

# Output:
# =========================================================================
#  SUCCESS: User 'bob' provisioned in /etc/ots/users.yaml
# =========================================================================
#  Generated Password:  k9X2mQ7vL4nP1rT8wY5zB3dF6hJ9kL2m
# -------------------------------------------------------------------------
#  ONBOARDING MESSAGE TEMPLATE:
#  Hello bob,
#  Your OTS account has been created.
#  Username: bob
#  Password: k9X2mQ7vL4nP1rT8wY5zB3dF6hJ9kL2m
# -------------------------------------------------------------------------

# Auto-Generate a One-Time Secret Link containing the onboarding message (--create-ots-link)
# OTS encrypts the onboarding payload locally and prints the link to stdout.
# OTS NEVER sends emails or contacts external networks. The admin maintains 100% control of link distribution.
ots-cli user add \
  --username bob \
  --email bob@example.com \
  --groups "OTS-Creators" \
  -u admin:secretpass \
  --create-ots-link

# Output:
# =========================================================================
#  SUCCESS: User 'bob' provisioned in /etc/ots/users.yaml
# =========================================================================
# -------------------------------------------------------------------------
#  Single-Use OTS Secret Link Generated (Expires on First Read):
#  https://ots.example.com/#8f2a1b9c-4d3e-4f5a...|M7xK9pQ2v...
# -------------------------------------------------------------------------

# Explicit Password Override via STDIN (for automation/scripts)
echo "CustomSecretPass123!" | ots-cli user add \
  --username bob \
  --password-stdin \
  --groups "OTS-Creators"

# Pre-provision Explicit Group Mappings for Federated Accounts (No password generated)
ots-cli user add \
  --username alice@example.com \
  --provider forwardauth \
  --groups "Admins,Security-Team" \
  --users-file /etc/ots/users.yaml
```
* **Auto-Generated Secure Password (Default):** Generates a 32-character high-entropy alphanumeric string (`[A-Za-z0-9]`) using Go's `crypto/rand`. Computes the Argon2id hash for `users.yaml`.
* **Onboarding Template:** Displays a formatted text template ready to copy/paste into OTS or secure messaging.
* **One-Time Secret Link Auto-Generation (`--create-ots-link`):** Encrypts the onboarding message client-side and creates a burn-after-read OTS link immediately, allowing the admin to share a single-use URL with the new user!

#### 2. Standalone Argon2id Password Hashing (GitOps / Terraform)
```bash
# Interactive TTY prompt (input masked)
ots-cli user hash-password
# Enter Password:
# Confirm Password:
# $argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$W2g+6J50/K...

# Non-interactive STDIN (automation / pipelines)
printf '%s\n' "$OTS_PASSWORD" | ots-cli user hash-password --password-stdin

# Non-local federated enrollment (no password or hash permitted)
ots-cli user add \
  --username carol \
  --provider forwardauth \
  --groups "OTS-Creators" \
  --users-file /etc/ots/users.yaml

ots-cli user add \
  --username oidc-alice \
  --provider oidc \
  --groups "OTS-Creators" \
  --users-file /etc/ots/users.yaml

ots-cli user add \
  --username user2 \
  --provider ldap \
  --groups "OTS-Creators" \
  --users-file /etc/ots/users.yaml
```

#### 3. List Provisioned Accounts
```bash
ots-cli user list --users-file /etc/ots/users.yaml
```

#### 4. Disable or Delete Account
```bash
ots-cli user disable --username alice --users-file /etc/ots/users.yaml
ots-cli user delete --username alice --users-file /etc/ots/users.yaml
```

---

## 8. Enterprise Integration Patterns (Authelia, Authentik, Okta, Pomerium, OAuth2-Proxy)

### A. Architectural Principle: Generic ForwardAuth Header Trust

The OTS Authentication Subsystem implements **Generic ForwardAuth Header Trust** via `pkg/auth/forwardauth`. This architectural decision delegates authentication complexity (SAML 2.0, OpenID Connect, WebAuthn Passkeys, YubiKey Hardware 2FA, Active Directory LDAP sync, and Risk-Based Adaptive MFA) to enterprise reverse proxy gateways.

```
+-----------------------------------------------------------------------------------+
|                        ENTERPRISE FORWARDAUTH PIPELINE                            |
|                                                                                   |
|  [Web Client / Script]                                                            |
|          |                                                                        |
|          v                                                                        |
|  [Reverse Proxy Gateway]  <--->  [Identity Provider (IdP)]                        |
|  (Authelia, Authentik,           (Okta, Azure AD, Keycloak,                       |
|   OAuth2-Proxy, Pomerium)         Active Directory / LDAP)                        |
|          |                                                                        |
|          | Inject Authenticated HTTP Headers:                                     |
|          |   Remote-User: alice@company.com                                       |
|          |   Remote-Groups: Okta-DevOps,Okta-SecOps                               |
|          v                                                                        |
|  [OTS Engine (pkg/auth/forwardauth)]                                              |
|  (Validates trustedProxies IP boundary & enforces iam.yaml RBAC policies)         |
+-----------------------------------------------------------------------------------+
```

### B. Okta + Authelia / OAuth2-Proxy Integration Pattern

Organizations utilizing **Okta** alongside **Authelia** or **`oauth2-proxy`** achieve 100% zero-code enterprise integration:

1. **LDAP & Active Directory Group Sync:** Okta syncs corporate LDAP/AD groups (e.g. `cn=DevOps,ou=Groups,dc=company,dc=com`) into Okta.
2. **OIDC Group Claims Mapping:** Okta includes user group memberships in the OIDC ID Token `groups` claim array (`["Okta-DevOps", "Okta-SecOps"]`).
3. **Proxy Header Injection:** Authelia or `oauth2-proxy` validates the Okta token and injects clean header strings:
   * `Remote-User: alice@company.com`
   * `Remote-Groups: Okta-DevOps,Okta-SecOps`
4. **Zero LDAP Protocol Overhead:** OTS requires **zero direct LDAP queries**, **zero LDAP bind passwords**, and **zero LDAP firewall rules**. It reads `Remote-Groups` headers directly.

### C. End-to-End Group & Role Mapping Reference (`iam.yaml`)

Incoming Authelia/Okta group headers map directly to **OTS Feature Roles & Access Policies** in `iam.yaml`:

```yaml
iam:
  enabled: true
  connector: "forwardauth"

  # ForwardAuth Header Extraction Rules
  connectors:
    forwardauth:
      enabled: true
      userHeader: "Remote-User"        # Supports: X-Auth-Request-User, X-authentik-username
      emailHeader: "Remote-Email"      # Supports: X-Auth-Request-Email
      groupsHeader: "Remote-Groups"    # Supports: X-Auth-Request-Groups, X-authentik-groups
      headerDelimiter: ","
      trustedProxies:
        - "127.0.0.1"
        - "10.0.0.0/8"

  # Granular RBAC Role Mapping Matrix
  policy:
    defaultPolicy: "deny"

    # Base Role: Groups authorized to create One-Time Secrets
    allowedGroups:
      - "Okta-DevOps"
      - "Okta-SecOps"
      - "Engineering"
```

---

## 9. Security Threat Model & Mitigation Matrix

| Threat / Vector | Risk Level | Mitigation Strategy |
| :--- | :--- | :--- |
| **Header Spoofing (`Remote-User`)** | High | `pkg/auth/forwardauth` rejects headers unless client IP matches `trustedProxies`. |
| **Plaintext Credentials in Config / Env** | High | `pkg/secsecrets` (`github.com/edsilegxrepo/secretprotector`) decrypts `v1:gcm:` secrets in memory with OS permission/location guards, `ZeroBuffer` scrubbing, and strict `--require-encrypted-secrets` mode. |
| **Plaintext Password Leaks in CLI** | High | `ots-cli user add` reads passwords via `--password-stdin` or generates a CSPRNG password; never accepts passwords via CLI flags. |
| **Password Hash Brute-Forcing** | High | Uses OWASP-recommended **Argon2id** (`m=64MB, t=3, p=4`). |
| **Session Hijacking / CSRF** | High | CSPRNG opaque session cookies (`HttpOnly; SameSite=Lax`, `Secure` dynamically gated on TLS / trusted `X-Forwarded-Proto`) paired with Go stdlib `http.NewCrossOriginProtection()`. |
| **Timing Attacks on Authentication** | Low | Uses constant-time string comparisons (`subtle.ConstantTimeCompare`) for Basic Auth and password checks. |

---

## 10. Comprehensive Architectural & Edge Cases Audit

### A. Zero-Knowledge Cryptographic Boundary Audit
* **Audit Finding:** Does authentication compromise zero-knowledge cryptography?
* **Verdict: SAFE.** Authentication verifies *who* is creating the secret (`POST /api/create` / `/api/create/raw`). The encrypted payload remains AES-256-GCM (`OTSGCM2`) encrypted client-side. The decryption key lives in the URL fragment `#secret_id|key` and is never sent to the server.
* **Redemption Exemption:** `GET /secret` and `GET /api/get/{id}` bypass `AuthMiddleware` entirely so recipients can burn secrets anonymously without requiring credentials.

### B. Multi-Connector & Mandatory Pre-Enrollment Safeguards
* **Fail-Closed Pre-Enrollment:** Whenever `iam.enabled: true`, `setupHTTPHandler()` requires `iam.usersFilePath` and `NewAuthMiddlewareWithLogger()` requires a non-nil `LocalAuthenticator` directory. External LDAP, OIDC, and ForwardAuth identities not present in `users.yaml`—or bound to a different `provider`—are rejected with `401 Unauthorized`.
* **Non-Local Empty Hash Invariant:** Disk reload (`loadUsersLocked`), `POST /api/admin/users`, and `ots-cli user add --provider ldap|oidc|forwardauth` reject or forbid password hashes on non-`local` accounts.
* **Trusted Proxy Boundary:** Startup returns `ExitAuthError = 5` whenever `forwardauth` is enabled with empty `trustedProxies`. Under concurrent multi-auth (`connector: "multi"`), `resolveProtectedIdentity` evaluates credentials deterministically: `Authorization: Bearer` (fail-closed if invalid) → `ots_session` cookie (re-validated live against `users.yaml` for disable/delete/provider rebind) → trusted-proxy `ForwardAuth` headers → HTTP `Basic` Auth, allowing direct CLI/API Basic & Bearer calls without triggering `ErrUntrustedProxy`.
* **Independent Rate Limiters:** `loginLimiter` (`POST /api/auth/login`) and `oidcStartLimiter` (`GET /api/auth/oidc/login`) enforce separate sliding windows and are both drained on `AuthMiddleware.Close()`.

### C. Concurrency & File System Reload (`users.yaml`)
* **Audit Finding:** What happens if `ots-cli user add` modifies `users.yaml` while OTS server is serving HTTP requests?
* **Verdict: GUARDED.**
  1. `ots-cli user add` writes to a temporary file before performing an atomic file replace (`os.Rename`).
  2. The server checks `os.Stat` `mtime` under `sync.RWMutex` and reloads `users.yaml` cleanly without dropping active HTTP connections.

### D. Dual-Tier Per-User + Per-IP Rate Limiting *(Implemented — Phase 9A)*
* **Audit Finding:** How does rate limiting currently apply?
* **Verdict: GUARDED (NODE-LOCAL DUAL-TIER ENFORCED).** Secret creation (`/api/create` and `/api/create/raw`) enforces both authenticated per-user quotas keyed by `provider + username` (`policy.userRateLimit` / `--user-rate-limit`) and client-IP sliding-window quotas (`ipRateLimiter` via `RATE_LIMIT_CREATE`), returning `429 Too Many Requests` with `Retry-After`. Evaluating the user quota before the IP quota ensures throttled authenticated callers do not exhaust shared NAT IP budgets for colleagues.
* **Multi-Node HA Note:** Interactive sessions (`RedisSessionStore`) and OIDC PKCE state (`redisOIDCTxStore`) automatically share Redis Standalone, Sentinel, or Cluster storage (`redis.UniversalClient`) across active-active nodes (honoring `REDIS_KEY` tenant isolation), whereas `ipRateLimiter`, `userRateLimiter`, `loginLimiter`, and `oidcStartLimiter` enforce sliding-window limits independently per server instance.

### E. CLI `--create-ots-link` Authentication
* **Audit Finding:** How does `ots-cli user add --create-ots-link` authenticate to an auth-protected `/api/create/raw`?
* **Verdict: RESOLVED.** `ots-cli user add` honors persistent `-u / --user` (Basic Auth) and `-H / --header` flags on the root CLI command when creating onboarding OTS links.

---

## 11. Operational Modes: Unauthenticated vs Protected Secret Creation

OTS supports two operational modes for secret creation (`POST /api/create` & `POST /api/create/raw`). Both modes preserve **Zero-Knowledge Encryption** (payloads are encrypted client-side before transport; the server never receives plain text or keys).

```
+-----------------------------------------------------------------------------------------+
|                                    OTS ROUTING LAYER                                    |
|                                                                                         |
|  [ PUBLIC ANONYMOUS ENDPOINTS ]                   [ PROTECTED CREATION ENDPOINT ]       |
|  GET /api/get/:id  (Secret Redemption)            POST /api/create(|/raw) (Creation)    |
|  GET /api/settings (Capability Discovery)         Mode 1: Unauthenticated               |
|  GET /api/healthz  (Liveness Check)               Mode 2: Authenticated & Authorized    |
+-----------------------------------------------------------------------------------------+
```

### Mode 1: Allow Unauthenticated Secret Creation (Public / Open Mode)

* **Use Case**: Publicly accessible instances, open internal team networks, or environments where frictionless secret creation is desired without onboarding users into an identity directory.
* **API Protection Policy**:
  * `iam.enabled: false` (or `defaultPolicy: "allow"` with `/api/create` excluded from `protectedEndpoints`).
  * `POST /api/create` / `POST /api/create/raw` accept anonymous HTTP requests.
  * Secondary defenses remain active: IP rate limiting (`ipRateLimiter`), client/server size limits, and CORS/CSRF policies.
* **UI (Browser Web App) Perspective**:
  * In local/anonymous deployments, `/api/isWritable` reports write availability cleanly (`204` or `503` on backend failure).
  * Visitor opens the web app, inputs secret data, and clicks **"Create Secret"** without login prompts when public.
* **CLI / API Perspective**:
  * `ots-cli create` or `curl -X POST https://ots.example.com/api/create -d '...'` works directly without credentials.

### Mode 2: No Unauthenticated Access to Create Secrets (Enterprise / Protected Mode)

* **Use Case**: Corporate infrastructure, Zero-Trust network architectures, compliance-regulated environments (SOC2, HIPAA, ISO 27001), or internal IT portals where secret creation must be strictly tied to verified employee identities.
* **API Protection Policy**:
  * `iam.enabled: true` with `protectedEndpoints: ["/api/create", "/api/create/raw", "/api/isWritable"]`.
  * Requests require valid credentials (Local Argon2id Basic Auth / session cookie, ForwardAuth proxy headers, or OIDC PKCE session / Bearer JWT).
  * **Public Exemption**: Secret redemption endpoints (`GET /secret`, `GET /api/get/{id}`, `/api/healthz`, `/api/settings`) **remain 100% public & anonymous** so recipients can burn secrets without needing an account.
  * **Rejection**: Unauthenticated requests to protected endpoints receive `401 Unauthorized` (`WWW-Authenticate: Bearer realm="..."` for OIDC-only callers or `forwardauth` when `oidc` is enabled without `local` or `ldap`, and `WWW-Authenticate: Basic realm="..."` otherwise) with sanitized JSON error responses.
* **UI (Browser Web App) Perspective**:
  * **ForwardAuth / OIDC SSO**: Reverse proxy (Authelia, Authentik) or built-in OIDC PKCE flow (`/api/auth/oidc/login`) authenticates browser sessions (`ots_session` opaque cookie), and `create.vue` displays an SSO card/notice if an SSO session is required or lapses (`401`).
  * **Local Auth Login Modal & Session (`LOGIN_FORM_LOCALAUTH.md`)**: `create.vue` presents the `#otsAuthLockCard` overlay and Vue 3 Login Modal (`POST /api/auth/login`), establishing an `ots_session` opaque cookie for secret creation while `/api/get/{id}` stays public.
* **CLI / API Perspective**:
  * `ots-cli` accepts `-u / --user user:pass` (Basic Auth) and `-H / --header "Name: Value"` persistent flags across subcommands.
  * `curl -u "user:pass" -X POST https://ots.example.com/api/create ...` submits Basic Auth.
  * Unauthenticated requests are cleanly rejected with `401 Unauthorized`.

### Operational Modes Matrix

| Dimension | Mode 1: Allow Unauthenticated Creation | Mode 2: Protected Creation Only |
| :--- | :--- | :--- |
| **Creation Endpoints (`/api/create`, `/api/create/raw`)** | Public (Rate-limited & sanitized) | Authenticated & Authorized (RBAC) |
| **Redemption Endpoint (`GET /api/get/:id`)** | Public Anonymous | Public Anonymous (Preserves Burn) |
| **Read Receipt Status (`GET /api/receipt/status`)** | Public Signed Token | Public Signed Token (`HMAC-SHA256`) |
| **Admin Ops & SMTP Email (`/api/admin/*`, `/api/notify/email`)** | Requires Admin/User Identity | Strict Admin RBAC (`policy.adminGroups`) / Auth Required |
| **UI Integration** | Immediate form access | ForwardAuth SSO, OIDC PKCE, Local Login Modal, & `/admin` |
| **CLI Integration** | `ots-cli create` (no auth flags) | `ots-cli create -u user:pass ...` & `ots-cli admin {stats,audit,purge,users}` |
| **HTTP Failure Response** | `429 Too Many Requests` (if rate-limited) | `401 Unauthorized` / `403 Forbidden` |

