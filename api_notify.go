package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/edsilegxrepo/ots/pkg/audit"
	"github.com/edsilegxrepo/ots/pkg/auth"
	"github.com/edsilegxrepo/ots/pkg/notify"
)

const (
	maxNotifyBodyBytes     = 4096
	maxNotifySecretIDLen   = 128
	notifyPurpose          = "notify"
	receiptEmailTimeout    = 10 * time.Second
	defaultReceiptTokenTTL = 24 * time.Hour
	maxNotifyTrackTTL      = 31 * 24 * time.Hour
)

type notifyEmailRequest struct {
	RecipientEmail string     `json:"recipient_email"`
	SecretID       string     `json:"secret_id"` //#nosec:G117 // Key-free secret UUID only
	NotifyToken    string     `json:"notify_token,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
}

// SetSMTPMailer injects an SMTPMailer (useful for custom transport or tests).
func (a *APIServer) SetSMTPMailer(m *notify.SMTPMailer) {
	a.notifyMu.Lock()
	a.smtpMailer = m
	if m != nil && a.notifySigner == nil {
		if signer, err := notify.NewReceiptTokenSigner(""); err == nil {
			a.notifySigner = signer
		}
	}
	a.notifyMu.Unlock()
}

// handleNotifyEmail sends strictly the key-free Dual-Channel (#secret_id) link via server SMTP for permitted callers.
func (a *APIServer) handleNotifyEmail(res http.ResponseWriter, r *http.Request) {
	start := time.Now()
	identity, mailer, signer, ok := a.authorizeAndLoadNotifyDeps(res, r, start)
	if !ok {
		return
	}
	if !a.enforceEmailRateLimit(res, r, identity) || !a.checkAuditReady(res) {
		return
	}

	req, trimmedSecretID, expectedHash, ok := a.decodeAndValidateNotifyRequest(res, r, signer)
	if !ok {
		return
	}
	if !a.enforceRecipientRateLimit(res, req.RecipientEmail) {
		return
	}
	if !a.reserveSecretNotifyQuota(expectedHash, req.ExpiresAt) {
		a.jsonResponse(res, http.StatusTooManyRequests, map[string]string{"error": "Maximum notification email limit reached for this secret"})
		return
	}

	var senderName, senderEmail string
	if identity != nil {
		senderName = identity.Username
		senderEmail = identity.Email
	}
	if err := mailer.SendDualChannelEmail(r.Context(), notify.DualChannelEmailRequest{
		RecipientEmail: req.RecipientEmail,
		SecretID:       trimmedSecretID,
		SenderName:     senderName,
		SenderEmail:    senderEmail,
		RequestBaseURL: a.resolveRequestOriginURL(r),
		ExpiresAt:      req.ExpiresAt,
	}); err != nil {
		a.releaseSecretNotifyQuota(expectedHash)
		a.respondNotifySendError(res, err)
		return
	}

	a.collector.CountNotificationSent()
	if !a.emitSecretAudit(res, r, audit.EventNotificationSent, trimmedSecretID, 0, 0, nil, "dual_channel_email", http.StatusOK, start) {
		return
	}
	a.jsonResponse(res, http.StatusOK, map[string]any{
		"success": true,
		"message": "Dual-Channel short link notification dispatched",
	})
}

func (a *APIServer) authorizeAndLoadNotifyDeps(
	res http.ResponseWriter,
	r *http.Request,
	start time.Time,
) (*auth.UserIdentity, *notify.SMTPMailer, *notify.ReceiptTokenSigner, bool) {
	identity := auth.GetUserIdentity(r)
	if identity == nil || identity.Username == "" {
		if !a.allowsUnauthenticatedNotify() {
			a.jsonResponse(res, http.StatusUnauthorized, map[string]string{"error": "Authentication required for server email delivery"})
			return nil, nil, nil, false
		}
	} else if a.authMW != nil && a.authMW.RBAC() != nil && !a.authMW.RBAC().IsFeatureAllowed(identity, "smtp") {
		_ = a.emitSecretAudit(nil, r, audit.EventAuthzDenied, "", 0, 0, nil, "dual_channel_email", http.StatusForbidden, start)
		a.jsonResponse(res, http.StatusForbidden, map[string]string{"error": "Forbidden: SMTP email delivery is restricted by RBAC policy"})
		return nil, nil, nil, false
	}

	a.notifyMu.RLock()
	mailer := a.smtpMailer
	signer := a.notifySigner
	a.notifyMu.RUnlock()
	if mailer == nil {
		a.jsonResponse(res, http.StatusServiceUnavailable, map[string]string{"error": "Server SMTP notifications are not enabled"})
		return nil, nil, nil, false
	}
	if signer == nil {
		a.jsonResponse(res, http.StatusServiceUnavailable, map[string]string{"error": "Notification token signer is not initialized"})
		return nil, nil, nil, false
	}
	return identity, mailer, signer, true
}

func (a *APIServer) decodeAndValidateNotifyRequest(
	res http.ResponseWriter,
	r *http.Request,
	signer *notify.ReceiptTokenSigner,
) (req notifyEmailRequest, trimmedSecretID, expectedHash string, ok bool) {
	if err := json.NewDecoder(io.LimitReader(r.Body, maxNotifyBodyBytes)).Decode(&req); err != nil {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "Invalid notification request payload"})
		return notifyEmailRequest{}, "", "", false
	}

	trimmedSecretID = strings.TrimSpace(req.SecretID)
	if trimmedSecretID == "" || len(trimmedSecretID) > maxNotifySecretIDLen || strings.ContainsAny(trimmedSecretID, "|#?/&\\ \t\r\n:") {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": notify.ErrInvalidSecretID.Error()})
		return notifyEmailRequest{}, "", "", false
	}

	expectedHash = audit.HashResourceID(trimmedSecretID)
	tokenHash, tokenOK := signer.VerifyScoped(req.NotifyToken, notifyPurpose)
	if !tokenOK || tokenHash == "" || tokenHash != expectedHash {
		a.jsonResponse(res, http.StatusForbidden, map[string]string{"error": "Invalid, missing, or expired notification token for this secret"})
		return notifyEmailRequest{}, "", "", false
	}
	return req, trimmedSecretID, expectedHash, true
}

func (a *APIServer) respondNotifySendError(res http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, notify.ErrInvalidSecretID), errors.Is(err, notify.ErrInvalidRecipient), errors.Is(err, notify.ErrInvalidBaseURL):
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": err.Error()})
	default:
		a.errorResponse(res, http.StatusBadGateway, err, "sending Dual-Channel notification email")
	}
}

// handleReceiptStatus verifies an HMAC-signed receipt token and returns live secret status without leaking PII or secrets.
func (a *APIServer) handleReceiptStatus(res http.ResponseWriter, r *http.Request) {
	a.notifyMu.RLock()
	store := a.receiptStore
	signer := a.receiptSigner
	a.notifyMu.RUnlock()
	if store == nil || signer == nil {
		a.jsonResponse(res, http.StatusNotFound, map[string]string{"error": "Read receipts are not enabled"})
		return
	}

	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if token == "" {
		token = strings.TrimSpace(r.Header.Get("X-Ots-Receipt-Token"))
	}
	secretHash, ok := signer.Verify(token)
	if !ok {
		a.jsonResponse(res, http.StatusUnauthorized, map[string]string{"error": "Invalid or expired receipt token"})
		return
	}

	rec, found, err := store.Get(secretHash)
	if err != nil {
		a.errorResponse(res, http.StatusInternalServerError, err, "loading read receipt record")
		return
	}
	if !found {
		a.jsonResponse(res, http.StatusNotFound, map[string]string{"error": "Receipt record not found or expired"})
		return
	}

	a.jsonResponse(res, http.StatusOK, map[string]any{
		"status":           rec.Status,
		"secret_id_prefix": rec.SecretIDPrefix,
		"reads_remaining":  rec.ReadsRemaining,
		"created_at":       rec.CreatedAt,
		"accessed_at":      rec.AccessedAt,
		"burned_at":        rec.BurnedAt,
		"expires_at":       rec.ExpiresAt,
	})
}

func (a *APIServer) dispatchReceiptEmailAsync(ctx context.Context, rec notify.ReceiptRecord) {
	a.notifyMu.RLock()
	mailer := a.smtpMailer
	emailOnReveal := a.receiptEmailReveal
	a.notifyMu.RUnlock()
	if !emailOnReveal || mailer == nil || strings.TrimSpace(rec.CreatorEmail) == "" {
		return
	}
	detached := context.WithoutCancel(ctx)
	a.bgWG.Go(func() {
		sendCtx, cancel := context.WithTimeout(detached, receiptEmailTimeout)
		defer cancel()
		err := mailer.SendReadReceiptEmail(sendCtx, notify.ReadReceiptEmailRequest{
			RecipientEmail: rec.CreatorEmail,
			SecretIDPrefix: rec.SecretIDPrefix,
			Status:         rec.Status,
			ReadsRemaining: rec.ReadsRemaining,
			OccurredAt:     time.Now().UTC(),
		})
		if err != nil {
			ensureLogger(a.logger).Warn("sending read receipt email", "secret_id_prefix", rec.SecretIDPrefix, "error", err)
			return
		}
		a.collector.CountNotificationSent()
	})
}

func (a *APIServer) allowsUnauthenticatedNotify() bool {
	if a.authMW == nil || !a.authMW.Enabled() {
		return true
	}
	a.notifyMu.RLock()
	allow := a.smtpAllowUnauth
	a.notifyMu.RUnlock()
	return allow
}

func (a *APIServer) issueNotifyToken(secretID string, expiresAt *time.Time) string {
	a.notifyMu.RLock()
	signer := a.notifySigner
	a.notifyMu.RUnlock()
	if signer == nil || strings.TrimSpace(secretID) == "" {
		return ""
	}
	exp := time.Now().UTC().Add(defaultReceiptTokenTTL)
	if expiresAt != nil && !expiresAt.IsZero() {
		exp = *expiresAt
	}
	tok, err := signer.SignScoped(audit.HashResourceID(secretID), notifyPurpose, exp)
	if err != nil {
		ensureLogger(a.logger).Warn("signing notification token", "error", err)
		return ""
	}
	return tok
}

func (a *APIServer) enforceEmailRateLimit(res http.ResponseWriter, r *http.Request, identity *auth.UserIdentity) bool {
	a.rateMu.RLock()
	limiter := a.emailLimiter
	a.rateMu.RUnlock()
	if limiter == nil {
		return true
	}
	key := "ip:" + getClientIP(r)
	if identity != nil && identity.Username != "" {
		key = "email:" + strings.ToLower(identity.Provider) + ":" + strings.ToLower(identity.Username)
	}
	if allowed, retryAfter := limiter.AllowWithRetryAfter(key); !allowed {
		res.Header().Set("Retry-After", strconv.Itoa(max(1, int(retryAfter.Seconds()))))
		a.jsonResponse(res, http.StatusTooManyRequests, map[string]string{"error": "Email notification rate limit exceeded"})
		return false
	}
	return true
}

func (a *APIServer) enforceRecipientRateLimit(res http.ResponseWriter, recipientEmail string) bool {
	a.rateMu.RLock()
	limiter := a.recipientLimiter
	a.rateMu.RUnlock()
	trimmed := strings.TrimSpace(recipientEmail)
	if limiter == nil || trimmed == "" {
		return true
	}
	normalized := strings.ToLower(trimmed)
	if parsed, err := mail.ParseAddress(trimmed); err == nil && parsed.Address != "" {
		normalized = strings.ToLower(strings.TrimSpace(parsed.Address))
	}
	if allowed, retryAfter := limiter.AllowWithRetryAfter("rcpt:" + normalized); !allowed {
		res.Header().Set("Retry-After", strconv.Itoa(max(1, int(retryAfter.Seconds()))))
		a.jsonResponse(res, http.StatusTooManyRequests, map[string]string{"error": "Recipient notification cooldown exceeded"})
		return false
	}
	return true
}

func (a *APIServer) reserveSecretNotifyQuota(secretHash string, expiresAt *time.Time) bool {
	a.notifyMu.RLock()
	limit := a.maxNotifyPerSecret
	a.notifyMu.RUnlock()
	if limit <= 0 {
		limit = defaultMaxNotifyPerSecret
	}

	now := time.Now().UTC()
	exp := now.Add(defaultReceiptTokenTTL)
	maxExp := now.Add(maxNotifyTrackTTL)
	if expiresAt != nil && expiresAt.After(now) {
		exp = *expiresAt
		if exp.After(maxExp) {
			exp = maxExp
		}
	}

	a.secretNotifyMu.Lock()
	defer a.secretNotifyMu.Unlock()
	if a.secretNotifyCounts == nil {
		a.secretNotifyCounts = make(map[string]secretNotifyState)
	}
	if _, exists := a.secretNotifyCounts[secretHash]; !exists && len(a.secretNotifyCounts) >= maxTrackedNotifySecrets {
		evictSecretNotifyOverflowLocked(a.secretNotifyCounts, now)
	}
	st := a.secretNotifyCounts[secretHash]
	if !st.expiresAt.IsZero() && now.After(st.expiresAt) {
		st = secretNotifyState{}
	}
	if st.count >= limit {
		return false
	}
	st.count++
	st.expiresAt = exp
	a.secretNotifyCounts[secretHash] = st
	return true
}

func evictSecretNotifyOverflowLocked(counts map[string]secretNotifyState, now time.Time) {
	var oldestKey string
	var oldestExp time.Time
	for k, st := range counts {
		if now.After(st.expiresAt) {
			delete(counts, k)
			continue
		}
		if oldestKey == "" || st.expiresAt.Before(oldestExp) {
			oldestKey = k
			oldestExp = st.expiresAt
		}
	}
	if len(counts) >= maxTrackedNotifySecrets && oldestKey != "" {
		delete(counts, oldestKey)
	}
}

func (a *APIServer) releaseSecretNotifyQuota(secretHash string) {
	a.secretNotifyMu.Lock()
	defer a.secretNotifyMu.Unlock()
	if st, ok := a.secretNotifyCounts[secretHash]; ok && st.count > 0 {
		st.count--
		if st.count == 0 {
			delete(a.secretNotifyCounts, secretHash)
		} else {
			a.secretNotifyCounts[secretHash] = st
		}
	}
}

func (a *APIServer) hasWebhookDispatcher() bool {
	a.notifyMu.RLock()
	has := a.webhooks != nil
	a.notifyMu.RUnlock()
	return has
}

func (a *APIServer) initReceiptSubsystem(cfg auth.ReadReceiptConfig) (notify.ReceiptStore, *notify.ReceiptTokenSigner, error) {
	if !cfg.Enabled {
		return nil, nil, nil
	}
	signer, err := notify.NewReceiptTokenSigner(cfg.SigningSecret)
	if err != nil {
		return nil, nil, fmt.Errorf("configuring read receipt signer: %w", err)
	}
	store := notify.NewReceiptStoreForStorage(a.store)
	if strings.TrimSpace(cfg.SigningSecret) == "" && a.store != nil && a.store.Type() == "redis" {
		ensureLogger(a.logger).Warn("notifications.readReceipts.signingSecret is unset on Redis storage; multi-node active-active pods will reject receipt tokens signed by peer pods")
	}
	return store, signer, nil
}

func (a *APIServer) maybeRegisterReceipt(r *http.Request, secretID string, requestedReads int, expirySec int64, expiresAt *time.Time) string {
	wantsReceipt := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("receipt")), "true") ||
		r.Header.Get("X-Ots-Internal-Receipt") == "true"
	if !wantsReceipt {
		return ""
	}

	a.notifyMu.RLock()
	store := a.receiptStore
	signer := a.receiptSigner
	a.notifyMu.RUnlock()
	if store == nil || signer == nil {
		return ""
	}

	var creatorEmail, creatorUser string
	if ident := auth.GetUserIdentity(r); ident != nil {
		creatorEmail = ident.Email
		creatorUser = ident.Username
	}
	hash := audit.HashResourceID(secretID)
	var ttl time.Duration
	if expirySec > 0 {
		ttl = time.Duration(expirySec) * time.Second
	}
	rec := notify.ReceiptRecord{
		SecretHash:     hash,
		SecretIDPrefix: audit.PrefixSecretID(secretID),
		CreatorEmail:   creatorEmail,
		CreatorUser:    creatorUser,
		Status:         notify.ReceiptStatusUnread,
		ReadsRemaining: requestedReads,
		CreatedAt:      time.Now().UTC(),
		ExpiresAt:      expiresAt,
	}
	if err := store.Save(rec, ttl); err != nil {
		ensureLogger(a.logger).Warn("saving read receipt watch", "secret_id_prefix", rec.SecretIDPrefix, "error", err)
		return ""
	}
	exp := time.Now().UTC().Add(defaultReceiptTokenTTL)
	if expiresAt != nil && !expiresAt.IsZero() {
		exp = *expiresAt
	}
	tok, err := signer.Sign(hash, exp)
	if err != nil {
		ensureLogger(a.logger).Warn("signing receipt status token", "error", err)
		return ""
	}
	return tok
}

func (a *APIServer) publishWebhookEvent(ev audit.Event) {
	a.notifyMu.RLock()
	dispatcher := a.webhooks
	a.notifyMu.RUnlock()
	if dispatcher != nil {
		dispatcher.Publish(ev)
	}
}

func (a *APIServer) recordSecretReceiptAccess(ctx context.Context, secretHash string, readsRemaining int) {
	a.notifyMu.RLock()
	store := a.receiptStore
	a.notifyMu.RUnlock()
	if store == nil || secretHash == "" {
		return
	}
	rec, found, err := store.RecordAccess(secretHash, readsRemaining, time.Now().UTC())
	if err != nil {
		ensureLogger(a.logger).Warn("updating read receipt on access", "error", err)
		return
	}
	if found && readsRemaining <= 0 {
		a.dispatchReceiptEmailAsync(ctx, rec)
	}
}

func (a *APIServer) recordSecretReceiptBurn(ctx context.Context, secretHash string) {
	a.notifyMu.RLock()
	store := a.receiptStore
	a.notifyMu.RUnlock()
	if store == nil || secretHash == "" {
		return
	}
	rec, found, err := store.RecordBurn(secretHash, time.Now().UTC())
	if err != nil {
		ensureLogger(a.logger).Warn("updating read receipt on burn", "error", err)
		return
	}
	if found {
		a.dispatchReceiptEmailAsync(ctx, rec)
	}
}

func (a *APIServer) resolveRequestOriginURL(r *http.Request) string {
	if r == nil || r.Host == "" || strings.ContainsAny(r.Host, " \t\r\n/@\\?#") {
		return ""
	}
	u, err := url.Parse("http://" + r.Host)
	if err != nil || u.User != nil || u.Path != "" || u.Host != r.Host {
		return ""
	}
	scheme := "http"
	if r.TLS != nil || (a != nil && a.authMW != nil && a.authMW.IsHTTPSRequest(r)) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}
