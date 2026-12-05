# Security Policy

We are committed to ensuring the security of our application, and addressing security issues with a high priority.

## Configuration Secrets at Rest (`secretprotector`)

OTS supports encrypting local server credentials and HMAC signing keys at rest with AES-256-GCM (`v1:gcm:` prefix via `github.com/edsilegxrepo/secretprotector/pkg/libsecsecrets`) across `iam.yaml`, CLI flags, and Redis/SMTP/LDAP environment variables (`iam.connectors.ldap.bindPassword`, `LDAP_BIND_PASSWORD`, `iam.connectors.oidc.clientSecret`, `iam.notifications.smtp.password`, `--smtp-password` / `SMTP_PASSWORD`, `iam.notifications.smtp.notifySigningSecret`, `iam.notifications.readReceipts.signingSecret`, `iam.notifications.webhooks[].secret`, `REDIS_PASSWORD`, `REDIS_SENTINEL_PASSWORD`).

- **Key Resolution & OS Guards:** Supply a 32-byte master key via `--master-key-file` / `SECRETPROTECTOR_KEY_FILE` (overrides `SECRETPROTECTOR_MASTER_KEY`), `SECRETPROTECTOR_MASTER_KEY`, or fallback `iam.masterKeyFile`. On Linux/WSL2, key files must be owner-owned regular files with `0400` or `0600` permissions; on Windows, shared `Public` and `Temp`/`%TEMP%` directories are rejected.
- **Strict Enforcement:** Enable `--require-encrypted-secrets` (`SECRETPROTECTOR_STRICT=true` or `iam.requireEncryptedSecrets: true`) to fail closed on any non-empty plaintext secret at startup (including inline plaintext passwords inside `REDIS_URL`). `v1:gcm:` ciphertexts embedded directly inside `REDIS_URL` strings are unconditionally rejected.
- **Memory & Log Hygiene:** Decrypted credentials are never written back to process environment variables, `--help` defaults, or logs, and temporary key/plaintext buffers are scrubbed with `ZeroBuffer`.

## Mandatory User Pre-Enrollment & Multi-Auth Isolation

- **Fail-Closed Directory Requirement:** When IAM is enabled (`iam.enabled: true`), `iam.usersFilePath` must point to a valid `users.yaml` directory (startup fails with `ExitAuthError = 5` otherwise). Unregistered users fail closed across all connectors (`local`, `ldap`, `oidc`, `forwardauth`), eliminating unvetted auto-provisioning from trusted proxies, LDAP directories, or IdP logins.
- **1-to-1 Provider Binding & Empty Non-Local Hashes:** Each enrolled account is bound to a single `provider` (`local`, `ldap`, `oidc`, or `forwardauth`). Accounts configured with `local` cannot log in through `ldap`, `oidc`, or `forwardauth`, and non-`local` records are prohibited from storing password hashes (`ErrNonLocalUserHash` on YAML load and `400 Bad Request` via `POST /api/admin/users`).
- **Mandatory Encrypted LDAP Transport:** `pkg/auth/ldap.go` enforces `ldaps://` (TLS >= 1.2) or mandatory pre-Bind `StartTLS`, rejects cleartext `ldap://` URIs at startup, escapes RFC 4515 filters, guards whitespace-only/oversized (`> MaxPasswordBytes`) credentials before dialing, decrypts `v1:gcm:` `LDAP_BIND_PASSWORD` / `bindPassword` straight into `BindPasswordBytes` via `secsecrets.FieldTarget.BytesValue` (zeroed on init and `Close()`), and aborts without retrying secondary DCs on `ResultCode 49`.
- **Immediate Session Revocation:** Interactive `ots_session` cookies are re-verified against live `users.yaml` state on every protected check and `/api/auth/me`, immediately invalidating active sessions when an account is disabled, deleted, or reassigned to a different `provider`.

## Supported Versions

We recommend always using the latest commit from the `main` branch, as we currently do not have a formal versioning scheme with designated security support.

## Reporting a Vulnerability

If you discover a security vulnerability, please report via the following methods:

1.  **Email** to `mis@criticalsys.net`. We will respond to your report within 48 hours.
2.  **GitHub Private Vulnerability Reporting**: If this feature is enabled for the repository, please use it to submit your report. This is the most secure and preferred method.
3.  **Create a Confidential Issue**: If private vulnerability reporting is not available, please create an issue on our GitHub repository. Please provide a clear and descriptive title, such as "Security Vulnerability: [Brief Description]", and include as much detail as possible in the issue description. If you have the option to make the issue confidential, please do so.

Please include the following information in your report:
- A clear description of the vulnerability.
- Steps to reproduce the vulnerability.
- The version of the application you are using.
- The potential impact of the vulnerability.
- Any suggested mitigations or fixes, if you have them.

We appreciate your efforts to responsibly disclose your findings, and we will make every effort to acknowledge your contributions.
We will make our best effort to respond to your report promptly, acknowledge the issue, and keep you updated on our progress toward a fix.
We kindly ask that you do not disclose the vulnerability publicly until we have had a chance to address it.

Please do not report security vulnerabilities through public GitHub issues nor PR.

Thank you for helping to keep our project secure.
