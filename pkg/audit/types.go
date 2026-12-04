// Package audit provides an asynchronous, non-blocking enterprise NDJSON audit logging pipeline.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"strings"
)

const (
	// EventSecretCreated is emitted when a secret is stored via /api/create or /api/create/raw.
	EventSecretCreated = "secret_created"
	// EventSecretAccessed is emitted when a secret is retrieved via /api/get/{id}.
	EventSecretAccessed = "secret_accessed"
	// EventSecretBurned is emitted when a secret is explicitly purged via /api/burn/{id}.
	EventSecretBurned = "secret_burned"
	// EventSecretBurnFailed is emitted when retrieving or burning a secret fails (e.g. 404 or backend error).
	EventSecretBurnFailed = "secret_burn_failed"
	// EventAuthSuccess is emitted when a protected endpoint authenticates and authorizes a caller.
	EventAuthSuccess = "auth_success"
	// EventAuthFailure is emitted when authentication fails on a protected endpoint (HTTP 401).
	EventAuthFailure = "auth_failure"
	// EventAuthzDenied is emitted when an authenticated user lacks required RBAC permissions (HTTP 403).
	EventAuthzDenied = "authz_denied"
	// EventNotificationSent is emitted when a server-side Dual-Channel notification or read receipt is dispatched.
	EventNotificationSent = "notification_sent"
	// EventAdminAction is emitted when a privileged administrator executes an /api/admin operation.
	EventAdminAction = "admin_action"

	secretIDPrefixLen = 4
)

type (
	// Actor captures the sanitized identity and network source of an audited request.
	Actor struct {
		IP           string   `json:"ip"`
		User         string   `json:"user"`
		Groups       []string `json:"groups"`
		AuthProvider string   `json:"auth_provider"`
		UserAgent    string   `json:"user_agent,omitempty"`
	}

	// Resource captures hashed/non-sensitive metadata about the targeted secret.
	Resource struct {
		SecretIDPrefix   string `json:"secret_id_prefix,omitempty"`
		RedisKeyHash     string `json:"redis_key_hash,omitempty"`
		StorageBackend   string `json:"storage_backend,omitempty"`
		PayloadSizeBytes int64  `json:"payload_size_bytes,omitempty"`
		ExpirySeconds    int64  `json:"expiry_seconds,omitempty"`
		ReadsRemaining   *int   `json:"reads_remaining,omitempty"`
	}

	// Access describes the HTTP operation and latency outcome for the audited event.
	Access struct {
		Type       string  `json:"type"`
		HTTPMethod string  `json:"http_method"`
		Path       string  `json:"path"`
		StatusCode int     `json:"status_code"`
		DurationMS float64 `json:"duration_ms"`
	}

	// Event is a single structured NDJSON compliance audit record.
	Event struct {
		Timestamp string   `json:"timestamp"`
		EventID   string   `json:"event_id"`
		EventType string   `json:"event_type"`
		Actor     Actor    `json:"actor"`
		Resource  Resource `json:"resource"`
		Access    Access   `json:"access"`
	}
)

// MarshalJSON ensures nil Actor.Groups serializes as an empty JSON array ([]) rather than null.
func (a Actor) MarshalJSON() ([]byte, error) {
	type actorAlias Actor
	if a.Groups != nil {
		b, err := json.Marshal(actorAlias(a))
		if err != nil {
			return nil, fmt.Errorf("marshaling audit actor: %w", err)
		}
		return b, nil
	}
	b, err := json.Marshal(struct {
		IP           string          `json:"ip"`
		User         string          `json:"user"`
		Groups       json.RawMessage `json:"groups"`
		AuthProvider string          `json:"auth_provider"`
		UserAgent    string          `json:"user_agent,omitempty"`
	}{
		IP:           a.IP,
		User:         a.User,
		Groups:       json.RawMessage("[]"),
		AuthProvider: a.AuthProvider,
		UserAgent:    a.UserAgent,
	})
	if err != nil {
		return nil, fmt.Errorf("marshaling audit actor: %w", err)
	}
	return b, nil
}

// HashResourceID returns the lowercase SHA-256 hex digest of a secret ID so logs never expose raw secret IDs.
func HashResourceID(secretID string) string {
	if secretID == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(secretID))
	return hex.EncodeToString(sum[:])
}

// PrefixSecretID returns a redacted short prefix ("xxxx...") suitable for operator log correlation.
func PrefixSecretID(secretID string) string {
	if len(secretID) < secretIDPrefixLen {
		return ""
	}
	return secretID[:secretIDPrefixLen] + "..."
}

// SanitizeAuditPath strips raw secret IDs and normalizes http.StripPrefix("/api") routes for SIEM consistency.
func SanitizeAuditPath(reqPath string) string {
	trimmed := strings.TrimSpace(reqPath)
	if trimmed == "" {
		return ""
	}
	clean := path.Clean(trimmed)
	switch {
	case strings.HasPrefix(clean, "/api/get/"), strings.HasPrefix(clean, "/get/"):
		return "/api/get/{id}"
	case strings.HasPrefix(clean, "/api/burn/"), strings.HasPrefix(clean, "/burn/"):
		return "/api/burn/{id}"
	case strings.HasPrefix(clean, "/api/admin/users/"):
		return "/api/admin/users/{username}"
	case strings.HasPrefix(clean, "/admin/users/"):
		return "/api/admin/users/{username}"
	case clean == "/create", clean == "/create/raw", clean == "/isWritable", clean == "/settings", clean == "/healthz",
		clean == "/auth/login", clean == "/auth/logout", clean == "/auth/me", clean == "/auth/oidc/login", clean == "/auth/oidc/callback",
		clean == "/notify/email", clean == "/receipt/status",
		clean == "/admin/stats", clean == "/admin/users", clean == "/admin/audit", clean == "/admin/purge", clean == "/admin/smtp/test":
		return "/api" + clean
	default:
		return clean
	}
}
