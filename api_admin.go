package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/edsilegxrepo/ots/pkg/audit"
	"github.com/edsilegxrepo/ots/pkg/auth"
	"github.com/edsilegxrepo/ots/pkg/notify"
	"github.com/edsilegxrepo/ots/pkg/storage"
)

const (
	defaultAdminAuditLimit = 50
	maxAdminAuditLimit     = 500
	maxAuditTailReadBytes  = 2 * 1024 * 1024 // 2 MiB capped tail scan for responsive ops queries
	maxAdminBodyBytes      = 16 * 1024
	sha256HexLength        = 64
	auditScanInitBuf       = 16 * 1024
	auditScanMaxToken      = 512 * 1024
)

type (
	adminUserUpsertRequest struct {
		Username string   `json:"username"`
		Provider string   `json:"provider"`
		Password string   `json:"password,omitempty"` //#nosec:G117 // Admin provisioning input
		Email    *string  `json:"email,omitempty"`
		Groups   []string `json:"groups"`
		Disabled *bool    `json:"disabled,omitempty"`
	}

	adminPurgeRequest struct {
		SecretID     string `json:"secret_id,omitempty"` //#nosec:G117 // Emergency purge target ID
		RedisKeyHash string `json:"redis_key_hash,omitempty"`
	}

	adminSMTPTestRequest struct {
		RecipientEmail string `json:"recipient_email,omitempty"`
	}
)

var (
	errPasswordRequiredForNewUser = errors.New("password is required when creating or switching to a local user")
	errPurgeUnsupported           = errors.New("storage backend does not support purge by hash")
)

// handleAdminAudit returns the most recent sanitized NDJSON audit entries (reverse chronological, bounded tail scan).
func (a *APIServer) handleAdminAudit(res http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(res, r); !ok {
		return
	}
	if a.auditLogPath == "" {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "NDJSON audit log path is not configured (--log)"})
		return
	}

	limit := defaultAdminAuditLimit
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed <= 0 {
			a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "invalid limit parameter"})
			return
		}
		limit = min(parsed, maxAdminAuditLimit)
	}
	evFilter := strings.TrimSpace(r.URL.Query().Get("event_type"))
	userFilter := strings.TrimSpace(r.URL.Query().Get("user"))

	events, err := readRecentAuditEvents(a.auditLogPath, limit, evFilter, userFilter)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			a.jsonResponse(res, http.StatusOK, map[string]any{"events": json.RawMessage("[]"), "count": 0})
			return
		}
		a.errorResponse(res, http.StatusInternalServerError, err, "reading audit log tail")
		return
	}
	a.jsonResponse(res, http.StatusOK, map[string]any{
		"events": events,
		"count":  len(events),
	})
}

// handleAdminPurge executes an emergency secret purge by secret_id or SHA-256 redis_key_hash.
func (a *APIServer) handleAdminPurge(res http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if _, ok := a.requireAdmin(res, r); !ok {
		return
	}
	if !a.checkAuditReady(res) {
		return
	}

	secretID, keyHash, ok := a.parseAdminPurgeTarget(res, r)
	if !ok {
		return
	}

	payload, purgeErr := a.executeAdminPurge(res, secretID, keyHash)
	if purgeErr != nil {
		if errors.Is(purgeErr, errPurgeUnsupported) {
			return
		}
		if errors.Is(purgeErr, storage.ErrSecretNotFound) {
			a.jsonResponse(res, http.StatusNotFound, map[string]string{"error": "Secret not found or already destroyed"})
			return
		}
		a.errorResponse(res, http.StatusInternalServerError, purgeErr, "executing emergency admin purge")
		return
	}

	targetHash := keyHash
	if secretID != "" {
		targetHash = audit.HashResourceID(secretID)
	}
	a.recordSecretReceiptBurn(r.Context(), targetHash)

	zero := 0
	if !a.emitAuditResourceEvent(res, r, audit.EventAdminAction, audit.PrefixSecretID(secretID), targetHash, int64(len(payload)), 0, &zero, "admin_purge", http.StatusOK, start) {
		return
	}
	a.jsonResponse(res, http.StatusOK, map[string]any{
		"success":        true,
		"purged":         true,
		"redis_key_hash": targetHash,
	})
}

// handleAdminSMTPTest verifies upstream SMTP relay reachability, TLS/STARTTLS, optional AUTH, and optionally dispatches a diagnostic test email.
func (a *APIServer) handleAdminSMTPTest(res http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if _, ok := a.requireAdmin(res, r); !ok {
		return
	}
	if !a.checkAuditReady(res) {
		return
	}

	a.notifyMu.RLock()
	mailer := a.smtpMailer
	a.notifyMu.RUnlock()
	if mailer == nil {
		a.jsonResponse(res, http.StatusServiceUnavailable, map[string]string{"error": "Server SMTP notifications are not enabled"})
		return
	}

	var req adminSMTPTestRequest
	if r.Body != nil {
		err := json.NewDecoder(io.LimitReader(r.Body, maxAdminBodyBytes)).Decode(&req)
		if err != nil && !errors.Is(err, io.EOF) {
			a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "Invalid SMTP test request payload"})
			return
		}
	}

	result, err := mailer.TestConnection(r.Context(), req.RecipientEmail)
	if err != nil {
		switch {
		case errors.Is(err, notify.ErrInvalidRecipient):
			a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": err.Error()})
		default:
			a.errorResponse(res, http.StatusBadGateway, err, "probing SMTP relay connectivity")
		}
		return
	}

	if result.TestEmailSent {
		a.collector.CountNotificationSent()
	}
	if !a.emitSecretAudit(res, r, audit.EventAdminAction, "", 0, 0, nil, "admin_smtp_test", http.StatusOK, start) {
		return
	}
	a.jsonResponse(res, http.StatusOK, map[string]any{
		"success":         true,
		"host":            result.Host,
		"port":            result.Port,
		"tls_mode":        result.TLSMode,
		"authenticated":   result.Authenticated,
		"test_email_sent": result.TestEmailSent,
	})
}

// handleAdminStats reports live instance telemetry, storage capacity, and rate-limiter metrics.
func (a *APIServer) handleAdminStats(res http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(res, r); !ok {
		return
	}

	storedCount := int64(-1)
	if a.store != nil {
		if n, err := a.store.Count(); err == nil {
			storedCount = n
		}
	}
	storageHealthy := a.checkStorageReady() == nil
	liveBytes := a.storageBytes.Load()
	if bp, ok := a.store.(storage.ByteSizeProvider); ok {
		if measured, err := bp.StorageBytes(); err == nil {
			liveBytes = measured
		}
	}

	a.notifyMu.RLock()
	webhooksCount := 0
	if a.webhooks != nil {
		webhooksCount = 1
	}
	smtpEnabled := a.smtpMailer != nil
	receiptsEnabled := a.receiptStore != nil
	a.notifyMu.RUnlock()

	backend := ""
	if a.store != nil {
		backend = a.store.Type()
	}

	a.jsonResponse(res, http.StatusOK, map[string]any{
		"version":                   version,
		"storage_backend":           backend,
		"storage_healthy":           storageHealthy,
		"stored_secrets_count":      storedCount,
		"storage_bytes":             liveBytes,
		"max_attachment_size_total": cust.MaxAttachmentSizeTotal,
		"max_secret_size":           cust.MaxSecretSize,
		"rate_limit_create":         cust.RateLimitCreate,
		"uptime_seconds":            int64(time.Since(a.startedAt).Seconds()),
		"webhooks_enabled":          webhooksCount > 0,
		"smtp_enabled":              smtpEnabled,
		"receipts_enabled":          receiptsEnabled,
		"audit_enabled":             a.audit != nil,
		"audit_log_configured":      a.auditLogPath != "",
	})
}

// handleAdminUsersDelete removes a local/forwardauth/oidc user record from users.yaml under lock.
func (a *APIServer) handleAdminUsersDelete(res http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if _, ok := a.requireAdmin(res, r); !ok {
		return
	}
	if a.adminUsers == nil {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "Local user directory (usersFilePath) is not configured"})
		return
	}
	if !a.checkAuditReady(res) {
		return
	}

	username := strings.TrimSpace(r.PathValue("username"))
	if username == "" {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "username path parameter is required"})
		return
	}
	if err := a.adminUsers.DeleteUser(username); err != nil {
		if errors.Is(err, auth.ErrUserNotFound) {
			a.jsonResponse(res, http.StatusNotFound, map[string]string{"error": "User not found"})
			return
		}
		a.errorResponse(res, http.StatusInternalServerError, err, "deleting admin user")
		return
	}

	if !a.emitSecretAudit(res, r, audit.EventAdminAction, "", 0, 0, nil, "admin_user_delete", http.StatusOK, start) {
		return
	}
	a.jsonResponse(res, http.StatusOK, map[string]any{"success": true, "deleted": username})
}

// handleAdminUsersList returns all user records in users.yaml with Argon2id hashes scrubbed.
func (a *APIServer) handleAdminUsersList(res http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(res, r); !ok {
		return
	}
	if a.adminUsers == nil {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "Local user directory (usersFilePath) is not configured"})
		return
	}
	if err := a.adminUsers.LoadUsers(); err != nil && !errors.Is(err, os.ErrNotExist) {
		a.errorResponse(res, http.StatusInternalServerError, err, "loading local user directory")
		return
	}
	records := a.adminUsers.ListUsers()
	sanitized := make([]auth.UserRecord, 0, len(records))
	for _, rec := range records {
		rec.Hash = ""
		sanitized = append(sanitized, rec)
	}
	a.jsonResponse(res, http.StatusOK, map[string]any{"users": sanitized, "count": len(sanitized)})
}

// handleAdminUsersUpsert creates or updates a user entry in users.yaml with Argon2id password hashing.
func (a *APIServer) handleAdminUsersUpsert(res http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if _, ok := a.requireAdmin(res, r); !ok {
		return
	}
	if a.adminUsers == nil {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "Local user directory (usersFilePath) is not configured"})
		return
	}
	if !a.checkAuditReady(res) {
		return
	}

	req, newHash, ok := a.parseAdminUserUpsert(res, r)
	if !ok {
		return
	}

	saved, err := a.applyAdminUserUpsert(req, newHash)
	if err != nil {
		if errors.Is(err, errPasswordRequiredForNewUser) {
			a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		a.errorResponse(res, http.StatusInternalServerError, err, "updating user directory")
		return
	}

	saved.Hash = ""
	if !a.emitSecretAudit(res, r, audit.EventAdminAction, "", 0, 0, nil, "admin_user_upsert", http.StatusOK, start) {
		return
	}
	a.jsonResponse(res, http.StatusOK, map[string]any{"success": true, "user": saved})
}

func (a *APIServer) applyAdminUserUpsert(req adminUserUpsertRequest, newHash string) (auth.UserRecord, error) {
	var saved auth.UserRecord
	err := a.adminUsers.UpdateUsers(func(dir auth.UserDirectory) (auth.UserDirectory, error) {
		rec, exists := findExistingUser(dir.Users, req.Username)
		if !exists {
			rec = auth.UserRecord{Username: req.Username, CreatedAt: time.Now().UTC()}
		}
		if req.Provider == "local" && newHash == "" && (!exists || rec.Hash == "") {
			return dir, errPasswordRequiredForNewUser
		}
		rec.Provider = req.Provider
		if req.Provider != "local" {
			rec.Hash = ""
		} else if newHash != "" {
			rec.Hash = newHash
		}
		if req.Email != nil {
			rec.Email = strings.TrimSpace(*req.Email)
		}
		if req.Groups != nil || !exists {
			rec.Groups = slices.Clone(req.Groups)
		}
		if req.Disabled != nil {
			rec.Disabled = *req.Disabled
		}
		saved = rec
		return auth.UpsertUser(dir, rec), nil
	})
	if err != nil {
		return auth.UserRecord{}, fmt.Errorf("applying user directory update: %w", err)
	}
	return saved, nil
}

func (a *APIServer) executeAdminPurge(res http.ResponseWriter, secretID, keyHash string) ([]byte, error) {
	a.byteSyncMu.RLock()
	defer a.byteSyncMu.RUnlock()

	if secretID != "" {
		payload, err := a.store.Purge(secretID)
		if err != nil {
			return nil, fmt.Errorf("purging secret by id: %w", err)
		}
		if len(payload) > 0 {
			a.releaseStorage(int64(len(payload)))
		}
		return payload, nil
	}
	hp, ok := a.store.(storage.HashPurger)
	if !ok {
		a.jsonResponse(res, http.StatusNotImplemented, map[string]string{"error": "Active storage backend does not support purge by redis_key_hash"})
		return nil, errPurgeUnsupported
	}
	payload, err := hp.PurgeByHash(keyHash)
	if err != nil {
		return nil, fmt.Errorf("purging secret by hash: %w", err)
	}
	if len(payload) > 0 {
		a.releaseStorage(int64(len(payload)))
	}
	return payload, nil
}

func (a *APIServer) parseAdminPurgeTarget(res http.ResponseWriter, r *http.Request) (secretID, keyHash string, ok bool) {
	var req adminPurgeRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxAdminBodyBytes)).Decode(&req); err != nil {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "Invalid purge payload"})
		return "", "", false
	}

	secretID = strings.TrimSpace(req.SecretID)
	keyHash = strings.ToLower(strings.TrimSpace(req.RedisKeyHash))
	if (secretID == "" && keyHash == "") || (secretID != "" && keyHash != "") {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "Specify exactly one of secret_id or redis_key_hash"})
		return "", "", false
	}
	if keyHash != "" && !isValidSHA256Hex(keyHash) {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "redis_key_hash must be a 64-character lowercase SHA-256 hex digest"})
		return "", "", false
	}
	return secretID, keyHash, true
}

func (a *APIServer) parseAdminUserUpsert(res http.ResponseWriter, r *http.Request) (adminUserUpsertRequest, string, bool) {
	var req adminUserUpsertRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxAdminBodyBytes)).Decode(&req); err != nil {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "Invalid user payload"})
		return req, "", false
	}
	req.Username = strings.TrimSpace(req.Username)
	if !isValidAdminUsername(req.Username) {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "username must be non-empty without colons, whitespace, or control characters"})
		return req, "", false
	}
	req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
	if req.Provider == "" {
		req.Provider = "local"
	}
	if req.Provider != "local" && req.Provider != "forwardauth" && req.Provider != "oidc" && req.Provider != "ldap" {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "provider must be 'local', 'forwardauth', 'oidc', or 'ldap'"})
		return req, "", false
	}

	var newHash string
	if req.Password != "" {
		if req.Provider != "local" {
			a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "password is only permitted for local provider accounts"})
			return req, "", false
		}
		if strings.TrimSpace(req.Password) == "" {
			a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "password must not be whitespace-only"})
			return req, "", false
		}
		if len(req.Password) > auth.MaxPasswordBytes {
			a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("password exceeds maximum %d bytes", auth.MaxPasswordBytes)})
			return req, "", false
		}
		hashed, hashErr := auth.HashPassword(req.Password)
		if hashErr != nil {
			a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": hashErr.Error()})
			return req, "", false
		}
		newHash = hashed
	}
	return req, newHash, true
}

func (a *APIServer) requireAdmin(res http.ResponseWriter, r *http.Request) (*auth.UserIdentity, bool) {
	start := time.Now()
	if a.authMW == nil || !a.authMW.Enabled() {
		a.jsonResponse(res, http.StatusForbidden, map[string]string{"error": "Admin API requires enabled IAM authentication with adminGroups"})
		return nil, false
	}
	identity := auth.GetUserIdentity(r)
	if identity == nil {
		_ = a.emitSecretAudit(nil, r, audit.EventAuthFailure, "", 0, 0, nil, "admin_access", http.StatusUnauthorized, start)
		a.jsonResponse(res, http.StatusUnauthorized, map[string]string{"error": "Authentication required"})
		return nil, false
	}
	if !a.authMW.RBAC().IsAdmin(identity) {
		_ = a.emitSecretAudit(nil, r, audit.EventAuthzDenied, "", 0, 0, nil, "admin_access", http.StatusForbidden, start)
		a.jsonResponse(res, http.StatusForbidden, map[string]string{"error": "Forbidden: admin role required"})
		return nil, false
	}
	return identity, true
}

func isValidAdminUsername(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if r == ':' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func isValidSHA256Hex(raw string) bool {
	if len(raw) != sha256HexLength {
		return false
	}
	_, err := hex.DecodeString(raw)
	return err == nil
}

func findExistingUser(users []auth.UserRecord, username string) (auth.UserRecord, bool) {
	for _, u := range users {
		if strings.EqualFold(u.Username, username) {
			return u, true
		}
	}
	return auth.UserRecord{}, false
}

func readRecentAuditEvents(logPath string, limit int, evFilter, userFilter string) ([]audit.Event, error) {
	// #nosec G304 -- Operator-configured --log NDJSON audit file path
	f, err := os.Open(logPath)
	if err != nil {
		return nil, fmt.Errorf("opening audit log %q: %w", logPath, err)
	}
	defer func() { _ = f.Close() }()

	if info, statErr := f.Stat(); statErr == nil && info.Size() > maxAuditTailReadBytes {
		if _, seekErr := f.Seek(info.Size()-maxAuditTailReadBytes, io.SeekStart); seekErr == nil {
			// Discard partial first line when seeking mid-file.
			r := bufio.NewReader(f)
			_, _ = r.ReadBytes('\n')
			return scanAuditReader(r, limit, evFilter, userFilter)
		}
	}
	return scanAuditReader(f, limit, evFilter, userFilter)
}

func scanAuditReader(r io.Reader, limit int, evFilter, userFilter string) ([]audit.Event, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, auditScanInitBuf), auditScanMaxToken)
	matched := make([]audit.Event, 0, limit)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if evFilter != "" && !strings.EqualFold(ev.EventType, evFilter) {
			continue
		}
		if userFilter != "" && !strings.EqualFold(ev.Actor.User, userFilter) {
			continue
		}
		matched = append(matched, ev)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scanning audit log records: %w", err)
	}
	slices.Reverse(matched)
	if len(matched) > limit {
		matched = matched[:limit]
	}
	return matched, nil
}
