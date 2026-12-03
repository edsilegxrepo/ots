package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	receiptEmailTimeout    = 10 * time.Second
	defaultReceiptTokenTTL = 24 * time.Hour
)

type notifyEmailRequest struct {
	RecipientEmail string     `json:"recipient_email"`
	SecretID       string     `json:"secret_id"` //#nosec:G117 // Key-free secret UUID only
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
}

// SetSMTPMailer injects an SMTPMailer (useful for custom transport or tests).
func (a *APIServer) SetSMTPMailer(m *notify.SMTPMailer) {
	a.notifyMu.Lock()
	a.smtpMailer = m
	a.notifyMu.Unlock()
}

// handleNotifyEmail sends strictly the key-free Dual-Channel (#secret_id) link via server SMTP for authenticated callers.
func (a *APIServer) handleNotifyEmail(res http.ResponseWriter, r *http.Request) {
	start := time.Now()
	identity := auth.GetUserIdentity(r)
	if identity == nil || identity.Username == "" {
		a.jsonResponse(res, http.StatusUnauthorized, map[string]string{"error": "Authentication required for server email delivery"})
		return
	}

	a.notifyMu.RLock()
	mailer := a.smtpMailer
	a.notifyMu.RUnlock()
	if mailer == nil {
		a.jsonResponse(res, http.StatusServiceUnavailable, map[string]string{"error": "Server SMTP notifications are not enabled"})
		return
	}

	if !a.enforceEmailRateLimit(res, identity) || !a.checkAuditReady(res) {
		return
	}

	var req notifyEmailRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxNotifyBodyBytes)).Decode(&req); err != nil {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "Invalid notification request payload"})
		return
	}

	err := mailer.SendDualChannelEmail(r.Context(), notify.DualChannelEmailRequest{
		RecipientEmail: req.RecipientEmail,
		SecretID:       req.SecretID,
		SenderName:     identity.Username,
		SenderEmail:    identity.Email,
		RequestBaseURL: a.resolveRequestOriginURL(r),
		ExpiresAt:      req.ExpiresAt,
	})
	if err != nil {
		switch {
		case errors.Is(err, notify.ErrInvalidSecretID), errors.Is(err, notify.ErrInvalidRecipient), errors.Is(err, notify.ErrInvalidBaseURL):
			a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": err.Error()})
		default:
			a.errorResponse(res, http.StatusBadGateway, err, "sending Dual-Channel notification email")
		}
		return
	}

	a.collector.CountNotificationSent()
	if !a.emitSecretAudit(res, r, audit.EventNotificationSent, req.SecretID, 0, 0, nil, "dual_channel_email", http.StatusOK, start) {
		return
	}
	a.jsonResponse(res, http.StatusOK, map[string]any{
		"success": true,
		"message": "Dual-Channel short link notification dispatched",
	})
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

func (a *APIServer) enforceEmailRateLimit(res http.ResponseWriter, identity *auth.UserIdentity) bool {
	a.rateMu.RLock()
	limiter := a.emailLimiter
	a.rateMu.RUnlock()
	if limiter == nil || identity == nil {
		return true
	}
	key := "email:" + strings.ToLower(identity.Provider) + ":" + strings.ToLower(identity.Username)
	if allowed, retryAfter := limiter.AllowWithRetryAfter(key); !allowed {
		res.Header().Set("Retry-After", strconv.Itoa(max(1, int(retryAfter.Seconds()))))
		a.jsonResponse(res, http.StatusTooManyRequests, map[string]string{"error": "Email notification rate limit exceeded"})
		return false
	}
	return true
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
