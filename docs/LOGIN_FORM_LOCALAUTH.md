# OTS Local Auth Login Form & Session Subsystem Specification (LOGIN_FORM_LOCALAUTH.md)

**Document Version:** 1.1.0  
**Target Audience:** Frontend Engineers, Backend Architects, Security Engineers  
**Status:** Implemented (`v1.50.8+` / Phases 8, B & C — Local/LDAP/Multi-Auth Login UI, stateful CSPRNG `SessionStore` for in-memory & Redis, dynamic `Secure` `HttpOnly; SameSite=Lax` cookies, dual IP+account rate limiting, `CrossOriginProtection` CSRF safety, `/api/settings` `authProviders` discovery, and optional `provider` binding hint alongside HTTP Basic Auth).  
**System:** OTS (One-Time Secret Engine)  

---

## 1. Architectural Vision & User Experience Goals

When OTS is configured in **Enterprise Protected Mode** with **Local Authentication** (`connector: "local"` in `iam.yaml`), secret creation (`POST /api/create`) requires user identification against the local user directory (`users.yaml`). 

To eliminate reliance on browser-native HTTP Basic Auth popups, OTS incorporates a native **Vue 3 Login Form & Session Subsystem**.

```
+-----------------------------------------------------------------------------------+
|                     LOCAL AUTHENTICATION FLOW & UI DECOUPLING                     |
|                                                                                   |
|  1. WHO IS CREATING THE SECRET?                                                   |
|     Authenticated via Native Vue 3 Login Form (users.yaml / Argon2id).            |
|     Establishes HttpOnly, SameSite=Lax Opaque Session Cookie (ots_session).       |
|                                                                                   |
|  2. WHAT IS INSIDE THE SECRET?                                                    |
|     Zero-Knowledge Encryption preserved. AES-256-GCM client-side encryption key     |
|     remains strictly in the browser #URL fragment hash.                           |
|                                                                                   |
|  3. WHO CAN BURN / READ THE SECRET?                                               |
|     100% Anonymous Public Access. GET /secret & GET /api/get/:id bypass auth      |
|     completely so secret recipients never need an account to burn secrets.        |
+-----------------------------------------------------------------------------------+
```

---

## 2. Sequence Diagram & Authentication Pipeline

```mermaid
sequenceDiagram
    autonumber
    actor User as Browser User
    participant App as Vue 3 SPA
    participant API as OTS Backend API
    participant Auth as pkg/auth (Local Argon2id)

    User->>App: Opens OTS Web App
    App->>API: GET /api/settings
    API-->>App: { "authRequired": true, "authProvider": "local", "authProviders": ["local"] }
    
    App->>API: GET /api/auth/me
    API-->>App: 401 Unauthorized (No active session)
    
    App->>User: Displays Login Modal / Card
    User->>App: Inputs Username & Password
    App->>API: POST /api/auth/login { "username": "bob", "password": "..." }
    
    API->>Auth: Verify Argon2id Hash in users.yaml
    Auth-->>API: Authentication Success (UserIdentity)
    
    API-->>App: 200 OK (Set-Cookie: ots_session=...; HttpOnly; SameSite=Lax)
    App->>User: Unlocks Secret Creation Form & Updates Navbar (User badge "bob" + Sign Out)
    
    User->>App: Fills Secret Payload & Clicks "Create Secret"
    App->>App: Client-Side AES-256-GCM Encryption
    App->>API: POST /api/create/raw (Includes Session Cookie)
    API-->>App: 201 Created { "secret_id": "a1b2c3d4..." }
```

---

## 3. Backend REST API Endpoint Specification

### Endpoint 1: Query Auth Status (`GET /api/settings`)
Exposes customization settings alongside non-breaking additive IAM status metadata (`authRequired`, `authProvider`, `authProviders`) while preserving all `customization.Customize` keys verbatim:

* **Request**: `GET /api/settings`
* **Response `200 OK`**:
```json
{
  "appTitle": "OTS - One Time Secrets",
  "acceptedFileTypes": "",
  "disableFileAttachment": false,
  "maxAttachmentSizeTotal": 0,
  "maxSecretSize": 121168782,
  "authRequired": true,
  "authProvider": "local",
  "authProviders": ["local"]
}
```
*(In concurrent multi-auth mode, `authProvider` reports `"multi"` and `authProviders` lists all enabled connectors, e.g. `["local", "ldap", "oidc", "forwardauth"]`.)*

---

### Endpoint 2: Authenticate User (`POST /api/auth/login`)
Authenticates password credentials against `users.yaml` (`local` Argon2id) or `LDAPS` / `StartTLS` (`ldap`).

* **Request**: `POST /api/auth/login`
* **Headers**: `Content-Type: application/json`
* **Body**:
```json
{
  "username": "bob",
  "password": "UserSecurePassword123!",
  "provider": "local"
}
```
*(Optional `provider` hint, when supplied, must match the user's enrolled `provider` binding in `users.yaml`.)*
* **Response `200 OK`**:
```json
{
  "status": "success",
  "message": "Authenticated successfully",
  "user": {
    "username": "bob",
    "email": "bob@example.com",
    "groups": ["OTS-Creators", "DevOps"],
    "provider": "local",
    "isAdmin": false,
    "canSendEmail": true
  }
}
```
* **Set-Cookie Header**:
  `ots_session=<session_token>; Path=/; HttpOnly; SameSite=Lax; Max-Age=28800` *(adds `Secure` dynamically when TLS or a trusted reverse proxy sends `X-Forwarded-Proto: https`)*

* **Response `401 Unauthorized`** (Invalid Credentials) / **`429 Too Many Requests`** (Dual IP+Account Backoff):
```json
{
  "error": "Invalid username or password"
}
```

---

### Endpoint 3: Check Current Session (`GET /api/auth/me`)
Returns current authenticated session user details.

* **Request**: `GET /api/auth/me`
* **Response `200 OK`**:
```json
{
  "authenticated": true,
  "authorized": true,
  "isAdmin": false,
  "canSendEmail": true,
  "username": "bob",
  "email": "bob@example.com",
  "groups": ["OTS-Creators", "DevOps"],
  "provider": "local"
}
```
* **Response `401 Unauthorized`**:
```json
{
  "authenticated": false
}
```

---

### Endpoint 4: Logout User (`POST /api/auth/logout`)
Terminates active user session and clears authentication cookies.

* **Request**: `POST /api/auth/logout`
* **Response `200 OK`**:
```json
{
  "status": "success",
  "message": "Logged out successfully"
}
```
* **Set-Cookie Header**:
  `ots_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0` *(adds `Secure` dynamically when TLS or trusted `X-Forwarded-Proto: https`)*

---

## 4. Frontend Vue 3 Component Architecture

### Components Overview
1. **`src/components/login-modal.vue`**:
   - Bootstrap 5 modal dialog overlay (`#otsLoginModal`) with Escape/backdrop dismiss.
   - Clean forms with username, password, show/hide password toggle, and loading spinners.
   - Inline error banners for invalid credentials, rate limits (`429`), or network timeouts.

2. **`src/components/navbar.vue` Integration**:
   - Displays user identity status on the top right navigation bar.
   - Unauthenticated: Renders **Sign In** (`#otsLoginBtn` when `"local"`/`"ldap"` active) and **Sign In SSO** (`#otsOIDCLoginBtn` when `"oidc"` active) concurrently if multiple providers are enabled via `hasAuthProvider(...)`.
   - Authenticated: Displays user badge (`bob`) with up to 2 role pills (`DevOps`) and a **"Sign Out"** button (`#otsLogoutBtn`, automatically hidden when the active session's `provider === "forwardauth"`).

3. **`src/components/create.vue` Guard**:
   - Waits for `authState.checked` + `/api/isWritable` before rendering the form (avoiding lock/form flicker on initial load).
   - Evaluates `hasAuthProvider('local' | 'ldap' | 'oidc' | 'forwardauth')` independently so `#otsAuthLockCard` (Local/LDAP Login Modal trigger) and `#otsAuthOIDCCard` (SSO redirect) render side-by-side in concurrent multi-auth mode (`#otsAuthForwardCard` appears only in proxy-only ForwardAuth 401 state), plus `#otsAuthForbiddenCard` on `403` RBAC denial.
   - All `ots_session` cookies (`local`, `ldap`, and `oidc`) are re-checked live against `users.yaml` (`ResolveActiveIdentity` + provider match) on `/api/auth/me` and protected routes, revoking immediately when a user is disabled, deleted, or rebound to another provider.
   - If a `POST /api/create/raw` request encounters `401 Unauthorized` or `403 Forbidden`, wipes/locks cleanly and opens `login-modal.vue` (or emits SSO expiry / renders `#otsAuthForbiddenCard` on `403`).

---

## 5. Security & Threat Mitigation Matrix

| Threat Vector | Risk Level | Mitigation Strategy |
| :--- | :--- | :--- |
| **Credential Brute-Forcing** | High | Dual sliding-window rate limiting on `POST /api/auth/login` (5 failed attempts/15m per account AND 15 failed attempts/15m per IP, returning HTTP `429` with `Retry-After` before Argon2id hashing). |
| **Password Hash Re-Hashing** | High | Verifies passwords using OWASP-compliant **Argon2id** (`m=64MB, t=3, p=4`) with constant-time string comparison (`subtle.ConstantTimeCompare`). |
| **Session Hijacking / XSS** | High | CSPRNG 256-bit opaque tokens stored hashed (SHA-256) in stateful `SessionStore` (Memory TTL or Redis `SET`), issued via `HttpOnly`, `SameSite=Lax`, dynamically `Secure` HTTP cookies (inaccessible to JavaScript `document.cookie`), and invalidated immediately if disabled/deleted. |
| **CSRF Attacks** | Medium | `SameSite=Lax` cookie enforcement paired with Go stdlib `http.NewCrossOriginProtection()` (`Sec-Fetch-Site` / `Origin`) prevents cross-site request forgery. |
| **Zero-Knowledge Compromise** | Critical | Server authentication strictly controls access to `POST /api/create`. Decryption keys (`#` fragment) remain client-side only and are never exposed to auth endpoints. |
