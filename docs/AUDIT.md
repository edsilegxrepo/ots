# OTS Enterprise NDJSON Audit Logging Specification (AUDIT.md)

**Document Version:** 1.1.0  
**Target Audience:** Security Engineers, Compliance Officers, System Administrators, SIEM Operators  
**Status:** Implemented (`v1.60.x` Phases 7, B & C — `pkg/audit`, `Storage.Type()`, async NDJSON writer with graceful shutdown drain, `ots_audit_events_dropped_total` counter, `--audit-fail-closed` flag, provider-bound `actor.auth_provider` across `local`/`ldap`/`oidc`/`forwardauth`, and full lifecycle/auth/admin events).  
**System:** OTS (One-Time Secret Engine)  

---

## 1. Architectural Vision & Compliance Objectives

The OTS Audit Logging Subsystem provides an append-only, high-throughput, structured **NDJSON (Newline Delimited JSON)** event pipeline. Designed for enterprise compliance standards (SOC 2, ISO 27001, HIPAA, PCI-DSS), the subsystem records critical lifecycle events—such as secret creation, access, burn failures, and authentication attempts—without compromising zero-knowledge payload privacy.

```
+-----------------------------------------------------------------------------------+
|                        ZERO-KNOWLEDGE AUDIT GUARANTEE                             |
|                                                                                   |
|  1. WHAT IS AUDITED?                                                             |
|     Actor Identity (User, IP, Groups), Action Type, Timestamp, HTTP Status,       |
|     Storage Backend, Payload Size, and SHA-256 Hashed Resource Identifiers.      |
|                                                                                   |
|  2. WHAT IS NEVER AUDITED?                                                        |
|     - Secret Payloads (Encrypted Base64 Blobs)                                   |
|     - Client-Side AES-256-GCM Decryption Keys (#URL Fragment Hash)                |
|     - Raw Redis Key IDs / Raw Secret IDs (Hashed to prevent Early-Burn DoS)       |
+-----------------------------------------------------------------------------------+
```

### Core Architectural Principles
1. **Non-Blocking Asynchronous Pipeline:** Audit log writes use a buffered Go channel to guarantee zero latency impact on HTTP request handlers.
2. **Early-Burn Prevention (Resource Hashing):** Raw `secret_id` and Redis key strings are transformed into SHA-256 hashes (`redis_key_hash`) before logging. This permits log correlation while preventing log consumers from executing unauthorized early burns.
3. **Structured SIEM Parity:** Every record is emitted as a single-line NDJSON object for seamless ingestion by Splunk, Elastic/Kibana, Datadog, AWS CloudWatch, and IBM QRadar.

---

## 2. System Architecture & Component Interaction

```mermaid
flowchart TD
    subgraph Clients["Request Sources"]
        Browser["Web UI (Browser)"]
        Headless["CLI / API Client"]
    end

    subgraph Server["OTS Core HTTP Engine"]
        Middleware["Auth & IP Middleware"]
        APIHandler["API Request Handler\n(POST /api/create, GET /api/get/:id)"]
    end

    subgraph AuditSubsystem["pkg/audit Subsystem"]
        Hasher["SHA-256 Key Hasher\n(Raw ID -> Hash)"]
        Channel["Buffered Audit Event Channel\n(Capacity: 10,000)"]
        FileWriter["Append-Only NDJSON Writer\n(--log /var/log/ots/audit.ndjson)"]
    end

    subgraph Storage["Storage Engine"]
        Redis["Redis / Memory Storage"]
    end

    Browser -->|HTTP Request| Middleware
    Headless -->|HTTP Request| Middleware

    Middleware --> APIHandler
    APIHandler --> Storage

    Middleware -->|Actor Metadata| Hasher
    APIHandler -->|Resource Event| Hasher

    Hasher -->|Audit Record| Channel
    Channel -->|Async Flush| FileWriter
    FileWriter -->|NDJSON File| SIEM["SIEM Platform\n(Splunk / Elastic / Datadog)"]
```

---

## 3. Configuration & CLI Interface

Audit logging is configured via command-line flags or environment variables.

### Flag Reference (`main.go`)

```bash
# Enable non-blocking NDJSON Audit Logging to file
ots --log /var/log/ots/audit.ndjson --log-buffer-size 10000

# Strict fail-closed mode + Environment Variable Alternative
export OTS_AUDIT_LOG="/var/log/ots/audit.ndjson"
export OTS_LOG_BUFFER_SIZE="10000"
export OTS_AUDIT_FAIL_CLOSED="true"
ots
```

### Configuration Parameters

| Parameter | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--log <path>` | `OTS_AUDIT_LOG` | `""` (Disabled) | Path to append-only NDJSON audit log file (`0640`). |
| `--log-buffer-size` | `OTS_LOG_BUFFER_SIZE` | `10000` | Asynchronous channel event buffer capacity. |
| `--audit-fail-closed` | `OTS_AUDIT_FAIL_CLOSED` | `false` | Reject create/read/burn/auth requests (`503`) if the audit queue is full or disk writes fail. |

---

## 4. Formal NDJSON Event Schema Specification

Every audit event is emitted on a single line as a JSON object matching the schema below:

```json
{
  "timestamp": "2026-08-11T21:45:00.123Z",
  "event_id": "evt_9f8a2b3c4d5e",
  "event_type": "secret_created",
  "actor": {
    "ip": "192.168.1.50",
    "user": "bob@example.com",
    "groups": ["DevOps", "OTS-Creators"],
    "auth_provider": "local",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
  },
  "resource": {
    "secret_id_prefix": "a1b2...",
    "redis_key_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "storage_backend": "redis",
    "payload_size_bytes": 1024,
    "expiry_seconds": 86400
  },
  "access": {
    "type": "create",
    "http_method": "POST",
    "path": "/api/create",
    "status_code": 201,
    "duration_ms": 12.4
  }
}
```

---

## 5. Event Types & Sample Records

### Event 1: Secret Created (`secret_created`)
Emitted when a secret is successfully encrypted and stored via `POST /api/create` or `POST /api/create/raw`.

```json
{"timestamp":"2026-08-11T21:45:00.123Z","event_id":"evt_8f1a2b3c","event_type":"secret_created","actor":{"ip":"10.0.1.42","user":"alice@example.com","groups":["DevOps"],"auth_provider":"forwardauth","user_agent":"ots-cli/1.50.1"},"resource":{"secret_id_prefix":"4f8a...","redis_key_hash":"a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e","storage_backend":"redis","payload_size_bytes":2048,"expiry_seconds":3600,"reads_remaining":1},"access":{"type":"create","http_method":"POST","path":"/api/create","status_code":201,"duration_ms":8.1}}
```

### Event 2: Secret Accessed & Burned (`secret_accessed`)
Emitted when a secret is retrieved via `GET /api/get/{id}` (raw `secret_id` in `access.path` is sanitized to `/api/get/{id}` while `resource.redis_key_hash` retains SHA-256 correlation):

```json
{"timestamp":"2026-08-11T21:46:12.456Z","event_id":"evt_9c2d3e4f","event_type":"secret_accessed","actor":{"ip":"198.51.100.14","user":"anonymous","groups":[],"auth_provider":"anonymous","user_agent":"Mozilla/5.0"},"resource":{"secret_id_prefix":"4f8a...","redis_key_hash":"a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e","storage_backend":"redis","payload_size_bytes":2048,"reads_remaining":0},"access":{"type":"read_and_burn","http_method":"GET","path":"/api/get/{id}","status_code":200,"duration_ms":5.3}}
```

### Event 3: Explicit Burn (`secret_burned`) & Failure / 404 (`secret_burn_failed`)
Emitted on `POST /api/burn/{id}` (`secret_burned`) and on missing/error lookups (`secret_burn_failed`, HTTP `404`/`500`):

```json
{"timestamp":"2026-08-11T21:47:05.890Z","event_id":"evt_1a2b3c4d","event_type":"secret_burn_failed","actor":{"ip":"198.51.100.14","user":"anonymous","groups":[],"auth_provider":"anonymous","user_agent":"Mozilla/5.0"},"resource":{"secret_id_prefix":"4f8a...","redis_key_hash":"a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e","storage_backend":"redis"},"access":{"type":"read_attempt","http_method":"GET","path":"/api/get/{id}","status_code":404,"duration_ms":2.1}}
```

### Event 4: Authentication & Authorization (`auth_success`, `auth_failure`, `authz_denied`)
Emitted by `pkg/auth.AuthMiddleware` on protected endpoints: `auth_success` (`200`), `auth_failure` (`401`), and `authz_denied` (`403` RBAC group mismatch). Under both single-connector and concurrent `multi` authentication (`local`, `ldap`, `oidc`, `forwardauth`), `actor.auth_provider` records the specific resolved connector (or `"anonymous"` for unauthenticated public endpoints) for every audit event:

```json
{"timestamp":"2026-08-11T21:48:00.012Z","event_id":"evt_7e8f9a0b","event_type":"auth_failure","actor":{"ip":"203.0.113.88","user":"unknown","groups":[],"auth_provider":"local","user_agent":"curl/7.68.0"},"resource":{},"access":{"type":"login","http_method":"POST","path":"/api/auth/login","status_code":401,"duration_ms":1.4}}
```

### Event 5: Dual-Channel Notification & Admin Actions (`notification_sent`, `admin_action`)
Emitted when an authenticated caller dispatches a key-free Dual-Channel email (`POST /api/notify/email`) or Read Receipt alert (`EventNotificationSent`), or when an administrator executes privileged operations under `/api/admin/{smtp/test,users,purge}` (`EventAdminAction`). All audit events also drive non-blocking HMAC-SHA256 webhook dispatchers (`pkg/notify`).

---

## 6. Threat Model & Security Mitigations

| Threat Vector | Risk Level | Mitigation Strategy |
| :--- | :--- | :--- |
| **Early-Burn DoS Attack** | High | Log `redis_key_hash` (SHA-256) and sanitized route patterns (`/api/get/{id}`, `/api/burn/{id}`) instead of raw secret IDs. |
| **Log Performance Degradation** | Medium | Asynchronous non-blocking channel (`capacity: 10,000`), drains queued events cleanly on shutdown, meters drops via `ots_audit_events_dropped_total` Prometheus counter, and supports `--audit-fail-closed`. |
| **Log File Tampering** | Medium | Append-only file mode (`O_APPEND`, `0640` permissions) owned by the `ots` daemon user. |
| **Credential/Secret Leaks** | Critical | Server never possesses decryption key (`#` fragment) or Basic Auth secrets; audit serializer excludes payloads. |

---

## 7. SIEM Integration & Ingestion Guidelines

### Splunk (`props.conf`)
```ini
[ots:audit:ndjson]
SHOULD_LINEMERGE = false
TIME_PREFIX = "timestamp":"
TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%3N%Z
INDEXED_EXTRACTIONS = json
KV_MODE = none
```

### Elastic Vector / Logstash Pipeline
```ruby
input {
  file {
    path => "/var/log/ots/audit.ndjson"
    codec => "json"
    type => "ots_audit"
  }
}
filter {
  date {
    match => [ "timestamp", "ISO8601" ]
    target => "@timestamp"
  }
}
```

---

## 8. Multi-Backend Storage Parity Guarantees

The audit logging subsystem operates uniformly across all 5 OTS storage engine backends (`memory`, `sqlite`, `badger`, `redis`, `memcached`):

1. **Storage-Agnostic Controller Hooking:** Audit events are dispatched at the API controller layer (`api.go`) after storage operations complete, guaranteeing 100% feature parity regardless of active backend driver.
2. **Dynamic Backend Identification:** Each storage provider exposes its identifier via `Type() string` (`"memory"`, `"sqlite"`, `"badger"`, `"redis"`, `"memcached"`), populating `resource.storage_backend` in NDJSON records.
3. **Normalized Error Contract:** All backends map missing or expired keys to `storage.ErrSecretNotFound`, producing uniform `secret_burn_failed` / HTTP 404 audit entries.

