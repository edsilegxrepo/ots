// The OTS Server API Component
//
// Objectives:
// - Provides HTTP API endpoints for encrypted zero-knowledge one-time secret creation and one-time retrieval.
// - Enforces rate limiting per client IP, individual payload size limits, and total instance storage caps.
// - Provides dynamic server customization parameters to frontend and CLI clients via /api/settings.
//
// Core Components:
// - APIServer: The core REST controller encapsulating storage backend, IP rate limiter, and Prometheus collector.
// - handleCreate: Validates payload boundaries, rate limits, storage caps, and persists encrypted blobs.
// - handleRead: One-time atomic secret fetch & burn logic.
// - handleSettings: Exposes customization parameters (e.g. accepted file extensions, expiry choices).
//
// Data Flow:
// 1. Client POST /api/create -> IP Rate Limiter check -> MaxBytesReader / Storage Cap check -> Store.Create() -> Returns secret_id.
// 2. Client GET /api/get/{id} -> Store.ReadAndDestroy() -> Returns encrypted blob & deletes secret permanently -> Decrements storage bytes.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/edsilegxrepo/ots/pkg/audit"
	"github.com/edsilegxrepo/ots/pkg/auth"
	"github.com/edsilegxrepo/ots/pkg/customization"
	"github.com/edsilegxrepo/ots/pkg/metrics"
	"github.com/edsilegxrepo/ots/pkg/notify"
	"github.com/edsilegxrepo/ots/pkg/storage"
)

const (
	errorReasonInvalidExpiry  = "invalid_expiry"
	errorReasonInvalidJSON    = "invalid_json"
	errorReasonSecretMissing  = "secret_missing"
	errorReasonSecretNotFound = "secret_not_found"
	errorReasonSecretSize     = "secret_size"
	errorReasonStorageError   = "storage_error"

	defaultMaxSecretBytes     int64   = 64 * 1024 * 1024
	defaultEmailRateLimit             = 10
	defaultRecipientRateLimit         = 5
	defaultMaxNotifyPerSecret         = 3
	maxTrackedNotifySecrets           = 50000
	envelopeOverheadBytes     int64   = 1 << 20 // 1 MiB for JSON/form keys & framing
	maxExpirySeconds                  = int64(1<<63-1) / int64(time.Second)
	microsPerMillis           float64 = 1000.0
)

// APIServer encapsulates storage backends, rate limiting engines, atomic storage tracking, and Prometheus metrics.
type APIServer struct {
	adminUsers         *auth.LocalAuthenticator
	audit              *audit.Logger
	auditLogPath       string
	authMW             *auth.AuthMiddleware
	bgWG               sync.WaitGroup
	byteSyncMu         sync.RWMutex
	collector          *metrics.Collector
	emailLimiter       *ipRateLimiter
	logger             *slog.Logger
	maxNotifyPerSecret int
	notifyMu           sync.RWMutex
	notifySigner       *notify.ReceiptTokenSigner
	rateMu             sync.RWMutex
	rateLimiter        *ipRateLimiter
	receiptEmailReveal bool
	receiptSigner      *notify.ReceiptTokenSigner
	receiptStore       notify.ReceiptStore
	recipientLimiter   *ipRateLimiter
	secretNotifyMu     sync.Mutex
	secretNotifyCounts map[string]secretNotifyState
	smtpAllowUnauth    bool
	smtpMailer         *notify.SMTPMailer
	startedAt          time.Time
	store              storage.Storage
	storageBytes       atomic.Int64
	userRateLimiter    *ipRateLimiter
	webhooks           *notify.WebhookDispatcher
}

type secretNotifyState struct {
	count     int
	expiresAt time.Time
}

// apiResponse standardizes JSON responses returned by the API.
type apiResponse struct {
	Success        bool       `json:"success"`
	Error          string     `json:"error,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	NotifyToken    string     `json:"notify_token,omitempty"`
	ReceiptToken   string     `json:"receipt_token,omitempty"`
	ReadsRemaining int        `json:"reads_remaining,omitempty"`
	Secret         string     `json:"secret,omitempty"` //#nosec:G117 // This application works with secrets
	SecretEncoding string     `json:"secret_encoding,omitempty"`
	SecretID       string     `json:"secret_id,omitempty"`
}

// apiRequest models incoming JSON secret submission payloads.
type apiRequest struct {
	Reads   int    `json:"reads,omitempty"`
	Receipt bool   `json:"receipt,omitempty"`
	Secret  string `json:"secret"` //#nosec:G117 // This application works with secrets
}

type settingsResponse struct {
	customization.Customize
	AuthRequired             bool     `json:"authRequired"`
	AuthProvider             string   `json:"authProvider,omitempty"`
	AuthProviders            []string `json:"authProviders,omitempty"`
	SMTPNotificationsEnabled bool     `json:"smtpNotificationsEnabled,omitempty"`
	SMTPAllowUnauthenticated bool     `json:"smtpAllowUnauthenticated,omitempty"`
	ReceiptsEnabled          bool     `json:"receiptsEnabled,omitempty"`
}

// errStorageLimitReached is returned internally when instance storage quota is exceeded.
var errStorageLimitReached = errors.New("total instance attachment storage limit reached")

// NewAPI initializes an APIServer instance with rate limiting, storage, and metric collection capabilities.
func NewAPI(s storage.Storage, c *metrics.Collector) *APIServer {
	return NewAPIWithLogger(s, c, nil)
}

// NewAPIWithLogger initializes an APIServer instance with the provided structured logger.
func NewAPIWithLogger(s storage.Storage, c *metrics.Collector, logger *slog.Logger) *APIServer {
	a := &APIServer{
		collector:   c,
		logger:      ensureLogger(logger),
		rateLimiter: newIPRateLimiter(cust.RateLimitCreate, time.Minute),
		startedAt:   time.Now().UTC(),
		store:       s,
	}
	a.reconcileStorageBytes()
	return a
}

// Close releases background API server resources such as rate limiter, notification dispatchers, and auth session cleanup tickers.
func (a *APIServer) Close() error {
	a.bgWG.Wait()
	if a.rateLimiter != nil {
		a.rateLimiter.Close()
	}
	a.rateMu.Lock()
	if a.userRateLimiter != nil {
		a.userRateLimiter.Close()
		a.userRateLimiter = nil
	}
	if a.emailLimiter != nil {
		a.emailLimiter.Close()
		a.emailLimiter = nil
	}
	if a.recipientLimiter != nil {
		a.recipientLimiter.Close()
		a.recipientLimiter = nil
	}
	a.rateMu.Unlock()

	a.notifyMu.Lock()
	webhooks := a.webhooks
	receiptStore := a.receiptStore
	a.webhooks = nil
	a.receiptStore = nil
	a.smtpMailer = nil
	a.receiptSigner = nil
	a.notifySigner = nil
	a.smtpAllowUnauth = false
	a.notifyMu.Unlock()

	if webhooks != nil {
		_ = webhooks.Close()
	}
	if receiptStore != nil {
		_ = receiptStore.Close()
	}
	if a.authMW != nil {
		return a.authMW.Close() //nolint:wrapcheck // Already wrapped by AuthMiddleware.Close
	}
	return nil
}

// ConfigureNotifications initializes Phase 9C webhooks, TLS-enforced/subnet-relay Dual-Channel SMTP, and Read Receipt tracking.
func (a *APIServer) ConfigureNotifications(cfg auth.NotificationsConfig) error {
	iamEnabled := a.authMW != nil && a.authMW.Enabled()
	return a.ConfigureNotificationsWithAuth(cfg, iamEnabled)
}

// ConfigureNotificationsWithAuth initializes notifications with explicit IAM enforcement context.
func (a *APIServer) ConfigureNotificationsWithAuth(cfg auth.NotificationsConfig, iamEnabled bool) error {
	dispatcher, err := notify.NewWebhookDispatcher(buildWebhookEndpoints(cfg.Webhooks), notify.WebhookOptions{
		Logger:       a.logger,
		OnDispatched: a.collector.CountWebhookDispatched,
		OnDropped:    a.collector.CountWebhookDropped,
	})
	if err != nil {
		return fmt.Errorf("configuring webhooks: %w", err)
	}

	mailer, notifySigner, effectiveAllowUnauth, err := a.initNotificationSMTP(cfg, iamEnabled)
	if err != nil {
		if dispatcher != nil {
			_ = dispatcher.Close()
		}
		return err
	}

	receiptStore, receiptSigner, err := a.initReceiptSubsystem(cfg.ReadReceipts)
	if err != nil {
		if dispatcher != nil {
			_ = dispatcher.Close()
		}
		return err
	}

	emailDefaultLimit, rcptDefaultLimit := 0, 0
	if mailer != nil {
		emailDefaultLimit = defaultEmailRateLimit
		rcptDefaultLimit = defaultRecipientRateLimit
	}
	a.swapNotificationLimiters(cfg.SMTP, emailDefaultLimit, rcptDefaultLimit)

	maxPerSecret := max(cfg.SMTP.MaxNotificationsPerSecret, 0)
	if maxPerSecret == 0 {
		maxPerSecret = defaultMaxNotifyPerSecret
	}

	a.notifyMu.Lock()
	prevWebhooks := a.webhooks
	prevReceipts := a.receiptStore
	a.webhooks = dispatcher
	a.smtpMailer = mailer
	a.notifySigner = notifySigner
	a.smtpAllowUnauth = effectiveAllowUnauth
	a.maxNotifyPerSecret = maxPerSecret
	a.receiptStore = receiptStore
	a.receiptSigner = receiptSigner
	a.receiptEmailReveal = cfg.ReadReceipts.EmailOnReveal
	a.notifyMu.Unlock()

	if prevWebhooks != nil {
		_ = prevWebhooks.Close()
	}
	if prevReceipts != nil {
		_ = prevReceipts.Close()
	}
	return nil
}

// ConfigureUserRateLimiter sets or clears the per-authenticated-user sliding-window creation limiter.
func (a *APIServer) ConfigureUserRateLimiter(limit int, window time.Duration) {
	if window <= 0 {
		window = time.Minute
	}
	var nextLimiter *ipRateLimiter
	if limit > 0 {
		nextLimiter = newIPRateLimiter(limit, window)
	}
	a.rateMu.Lock()
	prev := a.userRateLimiter
	a.userRateLimiter = nextLimiter
	a.rateMu.Unlock()
	if prev != nil {
		prev.Close()
	}
}

// MountAPI attaches all API endpoints under /api/ on r.
func (a *APIServer) MountAPI(r *http.ServeMux) {
	sub := http.NewServeMux()
	a.Register(sub)
	r.Handle("/api/", http.StripPrefix("/api", sub))
}

// Register attaches API endpoints (/create, /create/raw, /get/{id}, /burn/{id}, /auth/*, /notify/email, /receipt/status, /admin/*, /settings, /isWritable, /healthz) to r.
func (a *APIServer) Register(r *http.ServeMux) {
	r.HandleFunc("/create", a.handleCreate)
	r.HandleFunc("POST /create/raw", a.handleCreateRaw)
	r.HandleFunc("GET /get/{id}", a.handleRead)
	r.HandleFunc("POST /burn/{id}", a.handleBurn)
	r.HandleFunc("POST /auth/login", a.handleAuthLogin)
	r.HandleFunc("GET /auth/me", a.handleAuthMe)
	r.HandleFunc("POST /auth/logout", a.handleAuthLogout)
	r.HandleFunc("GET /auth/oidc/login", a.handleAuthOIDCLogin)
	r.HandleFunc("GET /auth/oidc/callback", a.handleAuthOIDCCallback)
	r.HandleFunc("POST /notify/email", a.handleNotifyEmail)
	r.HandleFunc("GET /receipt/status", a.handleReceiptStatus)
	r.HandleFunc("GET /admin/stats", a.handleAdminStats)
	r.HandleFunc("GET /admin/users", a.handleAdminUsersList)
	r.HandleFunc("POST /admin/users", a.handleAdminUsersUpsert)
	r.HandleFunc("DELETE /admin/users/{username}", a.handleAdminUsersDelete)
	r.HandleFunc("GET /admin/audit", a.handleAdminAudit)
	r.HandleFunc("POST /admin/purge", a.handleAdminPurge)
	r.HandleFunc("POST /admin/smtp/test", a.handleAdminSMTPTest)
	r.HandleFunc("/isWritable", a.handleIsWritable)
	r.HandleFunc("GET /settings", a.handleSettings)
	r.HandleFunc("/healthz", a.handleHealthz)
}

// SetAdminUserDirectory wires LocalAuthenticator for admin user CRUD operations.
func (a *APIServer) SetAdminUserDirectory(la *auth.LocalAuthenticator) {
	a.adminUsers = la
}

// SetAuditLogPath sets the filesystem path of the NDJSON audit log inspected by GET /api/admin/audit.
func (a *APIServer) SetAuditLogPath(path string) {
	a.auditLogPath = strings.TrimSpace(path)
}

// SetAuditLogger attaches an optional async NDJSON audit logger to the API server.
func (a *APIServer) SetAuditLogger(l *audit.Logger) {
	a.audit = l
}

// SetAuthMiddleware attaches optional IAM session and authentication handlers to the API server.
func (a *APIServer) SetAuthMiddleware(am *auth.AuthMiddleware) {
	if a.authMW != nil && a.authMW != am {
		_ = a.authMW.Close()
	}
	a.authMW = am
}

func (a *APIServer) checkAuditReady(res http.ResponseWriter) bool {
	if a.audit == nil {
		return true
	}
	if err := a.audit.EnsureAvailable(); err != nil {
		a.errorResponse(res, http.StatusServiceUnavailable, err, "audit pipeline unavailable (fail-closed)")
		return false
	}
	return true
}

func (a *APIServer) checkStorageReady() error {
	if pc, ok := a.store.(storage.PingChecker); ok {
		if err := pc.Ping(); err != nil {
			return fmt.Errorf("storage ping: %w", err)
		}
	}
	return nil
}

func (a *APIServer) completeCreate(res http.ResponseWriter, r *http.Request, id string, payloadSize, expiry int64, requestedReads int, accessType string, start time.Time) {
	var expiresAt *time.Time
	if expiry > 0 {
		t := time.Now().UTC().Add(time.Duration(expiry) * time.Second)
		expiresAt = &t
	}

	reads := requestedReads
	if !a.emitSecretAudit(res, r, audit.EventSecretCreated, id, payloadSize, expiry, &reads, accessType, http.StatusCreated, start) {
		a.rollbackCreatedSecret(id, payloadSize)
		return
	}

	receiptToken := a.maybeRegisterReceipt(r, id, requestedReads, expiry, expiresAt)
	notifyToken := a.issueNotifyToken(id, expiresAt)
	a.collector.CountSecretCreated()
	a.jsonResponse(res, http.StatusCreated, apiResponse{
		ExpiresAt:      expiresAt,
		NotifyToken:    notifyToken,
		ReceiptToken:   receiptToken,
		ReadsRemaining: requestedReads,
		Success:        true,
		SecretID:       id,
	})
}

func (a *APIServer) decodeCreatePayload(res http.ResponseWriter, r *http.Request) (secret string, requestedReads int, ok bool) {
	requestedReads = 1
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		tmp := apiRequest{}
		if err := json.NewDecoder(r.Body).Decode(&tmp); err != nil {
			if _, isMaxBytes := errors.AsType[*http.MaxBytesError](err); isMaxBytes {
				a.collector.CountSecretCreateError(errorReasonSecretSize)
				a.errorResponse(res, http.StatusRequestEntityTooLarge, err, "request body exceeds maximum allowed size")
				return "", 0, false
			}
			a.collector.CountSecretCreateError(errorReasonInvalidJSON)
			a.errorResponse(res, http.StatusBadRequest, err, "decoding request body")
			return "", 0, false
		}
		if tmp.Reads < 0 {
			a.collector.CountSecretCreateError(errorReasonInvalidJSON)
			a.errorResponse(res, http.StatusBadRequest, errors.New("invalid reads parameter"), "")
			return "", 0, false
		}
		if tmp.Reads > 1 {
			requestedReads = tmp.Reads
		}
		if tmp.Receipt {
			r.Header.Set("X-Ots-Internal-Receipt", "true")
		}
		return tmp.Secret, requestedReads, true
	}

	if err := r.ParseForm(); err != nil {
		if _, isMaxBytes := errors.AsType[*http.MaxBytesError](err); isMaxBytes {
			a.collector.CountSecretCreateError(errorReasonSecretSize)
			a.errorResponse(res, http.StatusRequestEntityTooLarge, err, "request body exceeds maximum allowed size")
			return "", 0, false
		}
		a.collector.CountSecretCreateError(errorReasonInvalidJSON)
		a.errorResponse(res, http.StatusBadRequest, err, "parsing form request body")
		return "", 0, false
	}

	secret = r.FormValue("secret")
	if readsStr := r.FormValue("reads"); readsStr != "" {
		parsed, parseErr := strconv.Atoi(readsStr)
		if parseErr != nil || parsed < 1 {
			a.collector.CountSecretCreateError(errorReasonInvalidJSON)
			a.errorResponse(res, http.StatusBadRequest, errors.New("invalid reads parameter"), "")
			return "", 0, false
		}
		requestedReads = parsed
	}
	if receiptVal := strings.TrimSpace(r.FormValue("receipt")); strings.EqualFold(receiptVal, "true") || receiptVal == "1" {
		r.Header.Set("X-Ots-Internal-Receipt", "true")
	}
	return secret, requestedReads, true
}

func (a *APIServer) emitAuditResourceEvent(
	res http.ResponseWriter,
	r *http.Request,
	evType string,
	secretPrefix string,
	keyHash string,
	payloadSize int64,
	expirySec int64,
	readsRemaining *int,
	accessType string,
	statusCode int,
	start time.Time,
) bool {
	if a.audit == nil && !a.hasWebhookDispatcher() {
		return true
	}
	actor := audit.Actor{
		IP:           getClientIP(r),
		User:         "anonymous",
		AuthProvider: "anonymous",
		UserAgent:    r.UserAgent(),
	}
	if identity := auth.GetUserIdentity(r); identity != nil {
		actor.User = identity.Username
		if identity.Groups != nil {
			actor.Groups = identity.Groups
		}
		if identity.Provider != "" {
			actor.AuthProvider = identity.Provider
		}
	}
	backend := ""
	if a.store != nil {
		backend = a.store.Type()
	}
	ev := audit.Event{
		Timestamp: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		EventType: evType,
		Actor:     actor,
		Resource: audit.Resource{
			SecretIDPrefix:   secretPrefix,
			RedisKeyHash:     keyHash,
			StorageBackend:   backend,
			PayloadSizeBytes: payloadSize,
			ExpirySeconds:    expirySec,
			ReadsRemaining:   readsRemaining,
		},
		Access: audit.Access{
			Type:       accessType,
			HTTPMethod: r.Method,
			Path:       audit.SanitizeAuditPath(r.URL.Path),
			StatusCode: statusCode,
			DurationMS: float64(time.Since(start).Microseconds()) / microsPerMillis,
		},
	}
	audit.EnsureEventDefaults(&ev)
	if a.audit != nil {
		if err := a.audit.Emit(ev); err != nil {
			if res != nil {
				a.errorResponse(res, http.StatusServiceUnavailable, err, "audit event emission failed (fail-closed)")
			}
			return false
		}
	}
	a.publishWebhookEvent(ev)
	return true
}

func (a *APIServer) emitSecretAudit(
	res http.ResponseWriter,
	r *http.Request,
	evType string,
	secretID string,
	payloadSize int64,
	expirySec int64,
	readsRemaining *int,
	accessType string,
	statusCode int,
	start time.Time,
) bool {
	return a.emitAuditResourceEvent(
		res, r, evType,
		audit.PrefixSecretID(secretID), audit.HashResourceID(secretID),
		payloadSize, expirySec, readsRemaining,
		accessType, statusCode, start,
	)
}

func (a *APIServer) enforceCreateFeaturePolicy(res http.ResponseWriter, r *http.Request, feature string, payloadSize int64, start time.Time) bool {
	if a.authMW == nil || !a.authMW.Enabled() {
		return true
	}
	rbac := a.authMW.RBAC()
	if rbac == nil {
		return true
	}

	maxPolicyBytes, allowed := resolveCreateFeatureLimit(rbac, auth.GetUserIdentity(r), feature)
	if !allowed {
		a.rejectFeaturePolicyDenied(res, r, payloadSize, start)
		return false
	}

	if maxPolicyBytes > 0 {
		limit := maxPolicyBytes
		checkSize := payloadSize
		if payloadSize < 0 && r.ContentLength > 0 {
			checkSize = r.ContentLength
			if feature == "create" {
				limit += envelopeOverheadBytes
			}
		}
		if checkSize > limit {
			a.rejectFeaturePolicyDenied(res, r, checkSize, start)
			return false
		}
	}
	return true
}

func (a *APIServer) enforceRateLimit(res http.ResponseWriter, r *http.Request) bool {
	if identity := auth.GetUserIdentity(r); identity != nil && identity.Username != "" {
		a.rateMu.RLock()
		userLimiter := a.userRateLimiter
		a.rateMu.RUnlock()
		if userLimiter != nil {
			userKey := "user:" + strings.ToLower(identity.Provider) + ":" + strings.ToLower(identity.Username)
			if allowed, retryAfter := userLimiter.AllowWithRetryAfter(userKey); !allowed {
				a.collector.CountSecretCreateError("rate_limit_exceeded")
				res.Header().Set("Retry-After", strconv.Itoa(max(1, int(retryAfter.Seconds()))))
				a.errorResponse(res, http.StatusTooManyRequests, errors.New("per-user rate limit exceeded"), "per-user rate limit exceeded")
				return false
			}
		}
	}

	clientIP := getClientIP(r)
	if allowed, retryAfter := a.rateLimiter.AllowWithRetryAfter(clientIP); !allowed {
		a.collector.CountSecretCreateError("rate_limit_exceeded")
		res.Header().Set("Retry-After", strconv.Itoa(max(1, int(retryAfter.Seconds()))))
		a.errorResponse(res, http.StatusTooManyRequests, errors.New("rate limit exceeded"), "rate limit exceeded")
		return false
	}
	return true
}

// errorResponse logs the internal error details with a tracking UUID and returns a sanitized JSON error.
func (a *APIServer) errorResponse(res http.ResponseWriter, status int, err error, desc string) {
	errID := storage.GenerateUUID()

	if desc != "" {
		// No description: Nothing interesting for the server log
		cleanDesc := strings.NewReplacer("\r", "", "\n", "").Replace(desc)
		ensureLogger(a.logger).Error(cleanDesc, "err_id", errID, "error", err)
	}

	a.jsonResponse(res, status, apiResponse{
		Error: errID,
	})
}

func (a *APIServer) handleAuthLogin(res http.ResponseWriter, r *http.Request) {
	if a.authMW == nil {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "password authentication is not enabled"})
		return
	}
	a.authMW.HandleLogin(res, r)
}

func (a *APIServer) handleAuthLogout(res http.ResponseWriter, r *http.Request) {
	if a.authMW == nil {
		a.jsonResponse(res, http.StatusOK, map[string]string{
			"status":  "success",
			"message": "Logged out successfully",
		})
		return
	}
	a.authMW.HandleLogout(res, r)
}

func (a *APIServer) handleAuthMe(res http.ResponseWriter, r *http.Request) {
	if a.authMW == nil {
		a.jsonResponse(res, http.StatusUnauthorized, map[string]any{"authenticated": false})
		return
	}
	a.authMW.HandleMe(res, r)
}

func (a *APIServer) handleAuthOIDCCallback(res http.ResponseWriter, r *http.Request) {
	if a.authMW == nil {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "OIDC authentication is not enabled"})
		return
	}
	a.authMW.HandleOIDCCallback(res, r)
}

func (a *APIServer) handleAuthOIDCLogin(res http.ResponseWriter, r *http.Request) {
	if a.authMW == nil {
		a.jsonResponse(res, http.StatusBadRequest, map[string]string{"error": "OIDC authentication is not enabled"})
		return
	}
	a.authMW.HandleOIDCLogin(res, r)
}

// handleBurn immediately destroys a stored secret by secret ID (early manual receiver burn).
func (a *APIServer) handleBurn(res http.ResponseWriter, r *http.Request) {
	start := time.Now()
	id := r.PathValue("id")
	if id == "" {
		a.errorResponse(res, http.StatusBadRequest, errors.New("id missing"), "")
		return
	}
	if !a.checkAuditReady(res) {
		return
	}

	a.byteSyncMu.RLock()
	payloadBytes, err := a.store.Purge(id)
	if err != nil {
		a.byteSyncMu.RUnlock()
		if errors.Is(err, storage.ErrSecretNotFound) {
			zero := 0
			if !a.emitSecretAudit(res, r, audit.EventSecretBurned, id, 0, 0, &zero, "burn", http.StatusOK, start) {
				return
			}
			a.jsonResponse(res, http.StatusOK, apiResponse{
				ReadsRemaining: 0,
				Success:        true,
			})
			return
		}
		_ = a.emitSecretAudit(nil, r, audit.EventSecretBurnFailed, id, 0, 0, nil, "burn", http.StatusInternalServerError, start)
		a.errorResponse(res, http.StatusInternalServerError, err, "purging secret")
		return
	}

	if len(payloadBytes) > 0 {
		a.releaseStorage(int64(len(payloadBytes)))
	}
	a.byteSyncMu.RUnlock()

	a.recordSecretReceiptBurn(r.Context(), audit.HashResourceID(id))

	zero := 0
	if !a.emitSecretAudit(res, r, audit.EventSecretBurned, id, int64(len(payloadBytes)), 0, &zero, "burn", http.StatusOK, start) {
		return
	}
	a.jsonResponse(res, http.StatusOK, apiResponse{
		ReadsRemaining: 0,
		Success:        true,
	})
}

// handleCreate processes incoming secret creation requests (JSON or form-urlencoded), enforcing rate limits,
// storage caps, maximum secret payload boundaries, and expiration lifetimes.
func (a *APIServer) handleCreate(res http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if !a.enforceCreateFeaturePolicy(res, r, "create", -1, start) {
		return
	}
	if !a.enforceRateLimit(res, r) || !a.checkAuditReady(res) {
		return
	}

	expiry, ok := a.parseValidatedExpiry(res, r)
	if !ok {
		return
	}

	maxSecretBytes := defaultMaxSecretBytes
	if cust.MaxSecretSize > 0 {
		maxSecretBytes = cust.MaxSecretSize
	}
	// Cap raw request body tightly to prevent unbounded JSON/form memory exhaustion while allowing envelope overhead.
	r.Body = http.MaxBytesReader(res, r.Body, maxSecretBytes+envelopeOverheadBytes)

	secret, requestedReads, ok := a.decodeCreatePayload(res, r)
	if !ok {
		return
	}

	if !a.validateCreateConstraints(res, secret, requestedReads) {
		return
	}

	payloadBytes := []byte(secret)
	if !a.enforceCreateFeaturePolicy(res, r, "create", int64(len(payloadBytes)), start) {
		return
	}

	id, err := a.reserveAndCreate(payloadBytes, time.Duration(expiry)*time.Second, requestedReads)
	if err != nil {
		if errors.Is(err, errStorageLimitReached) {
			a.collector.CountSecretCreateError(errorReasonSecretSize)
			a.errorResponse(res, http.StatusInsufficientStorage, err, "storage limit reached")
			return
		}
		a.collector.CountSecretCreateError(errorReasonStorageError)
		a.errorResponse(res, http.StatusInternalServerError, err, "creating secret")
		return
	}

	a.completeCreate(res, r, id, int64(len(payloadBytes)), expiry, requestedReads, "create", start)
}

// handleCreateRaw processes raw binary payload submissions (application/octet-stream) directly into storage.
func (a *APIServer) handleCreateRaw(res http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if !a.enforceCreateFeaturePolicy(res, r, "create_raw", -1, start) {
		return
	}
	if !a.enforceRateLimit(res, r) || !a.checkAuditReady(res) {
		return
	}

	requestedReads, expiry, ok := a.parseCreateRawParams(res, r)
	if !ok {
		return
	}

	maxReadSize := defaultMaxSecretBytes // Default 64MB hard limit
	if cust.MaxSecretSize > 0 {
		maxReadSize = cust.MaxSecretSize
	}

	r.Body = http.MaxBytesReader(res, r.Body, maxReadSize)
	payloadBytes, err := readRawBodyBounded(r.Body, r.ContentLength, maxReadSize)
	if err != nil {
		if _, isMaxBytes := errors.AsType[*http.MaxBytesError](err); isMaxBytes {
			a.collector.CountSecretCreateError(errorReasonSecretSize)
			a.errorResponse(res, http.StatusRequestEntityTooLarge, err, "raw payload exceeds maximum allowed size")
			return
		}
		a.collector.CountSecretCreateError(errorReasonSecretMissing)
		a.errorResponse(res, http.StatusBadRequest, err, "reading raw payload")
		return
	}
	if len(payloadBytes) == 0 {
		a.collector.CountSecretCreateError(errorReasonSecretMissing)
		a.errorResponse(res, http.StatusBadRequest, errors.New("raw payload missing or empty"), "")
		return
	}
	if !a.enforceCreateFeaturePolicy(res, r, "create_raw", int64(len(payloadBytes)), start) {
		return
	}

	id, err := a.reserveAndCreate(payloadBytes, time.Duration(expiry)*time.Second, requestedReads)
	if err != nil {
		a.handleCreateStorageError(res, err, "creating raw secret")
		return
	}

	a.completeCreate(res, r, id, int64(len(payloadBytes)), expiry, requestedReads, "create_raw", start)
}

func (a *APIServer) handleCreateStorageError(res http.ResponseWriter, err error, desc string) {
	if errors.Is(err, errStorageLimitReached) {
		a.collector.CountSecretCreateError(errorReasonSecretSize)
		a.errorResponse(res, http.StatusInsufficientStorage, err, "storage limit reached")
		return
	}
	a.collector.CountSecretCreateError(errorReasonStorageError)
	a.errorResponse(res, http.StatusInternalServerError, err, desc)
}

func (a *APIServer) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	if err := a.checkStorageReady(); err != nil {
		a.errorResponse(w, http.StatusServiceUnavailable, err, "storage health check failed")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (a *APIServer) handleIsWritable(w http.ResponseWriter, _ *http.Request) {
	if err := a.checkStorageReady(); err != nil {
		a.errorResponse(w, http.StatusServiceUnavailable, err, "storage writability check failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleRead retrieves and atomically destroys a stored secret by secret ID (one-time read).
func (a *APIServer) handleRead(res http.ResponseWriter, r *http.Request) {
	start := time.Now()
	id := r.PathValue("id")
	if id == "" {
		a.errorResponse(res, http.StatusBadRequest, errors.New("id missing"), "")
		return
	}
	if !a.checkAuditReady(res) {
		return
	}

	a.byteSyncMu.RLock()
	payloadBytes, readsRemaining, err := a.store.ReadAndDestroy(id)
	if err != nil {
		a.byteSyncMu.RUnlock()
		status := http.StatusInternalServerError
		if errors.Is(err, storage.ErrSecretNotFound) {
			a.collector.CountSecretReadError(errorReasonSecretNotFound)
			status = http.StatusNotFound
		} else {
			a.collector.CountSecretReadError(errorReasonStorageError)
		}
		_ = a.emitSecretAudit(nil, r, audit.EventSecretBurnFailed, id, 0, 0, nil, "read_attempt", status, start)
		a.errorResponse(res, status, err, "reading & destroying secret")
		return
	}

	if readsRemaining <= 0 {
		a.releaseStorage(int64(len(payloadBytes)))
	}
	a.byteSyncMu.RUnlock()

	a.collector.CountSecretRead()
	a.recordSecretReceiptAccess(r.Context(), audit.HashResourceID(id), readsRemaining)
	reads := readsRemaining
	if !a.emitSecretAudit(res, r, audit.EventSecretAccessed, id, int64(len(payloadBytes)), 0, &reads, "read_and_burn", http.StatusOK, start) {
		return
	}

	// Allow loss-free binary retrieval via Accept: application/octet-stream, and encode non-UTF-8
	// binary blobs safely via Base64 in JSON responses to prevent \uFFFD replacement corruption.
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Accept")), "application/octet-stream") {
		res.Header().Set("Content-Type", "application/octet-stream")
		res.Header().Set("X-Content-Type-Options", "nosniff")
		res.Header().Set("Cache-Control", "no-store, max-age=0")
		res.Header().Set("X-Reads-Remaining", strconv.Itoa(readsRemaining))
		res.WriteHeader(http.StatusOK)
		// nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter
		if _, writeErr := res.Write(payloadBytes); writeErr != nil { //#nosec G705 -- Binary download with Content-Type: application/octet-stream and nosniff
			ensureLogger(a.logger).Error("writing raw binary secret response", "error", writeErr)
		}
		return
	}

	resp := apiResponse{
		ReadsRemaining: readsRemaining,
		Success:        true,
	}
	if utf8.Valid(payloadBytes) {
		resp.Secret = string(payloadBytes)
	} else {
		resp.Secret = base64.StdEncoding.EncodeToString(payloadBytes)
		resp.SecretEncoding = "base64"
	}

	a.jsonResponse(res, http.StatusOK, resp)
}

// handleSettings serves instance customization parameters and additive IAM auth metadata to clients.
func (a *APIServer) handleSettings(w http.ResponseWriter, _ *http.Request) {
	a.notifyMu.RLock()
	smtpEnabled := a.smtpMailer != nil
	smtpAllowUnauth := a.smtpAllowUnauth
	receiptsEnabled := a.receiptStore != nil
	a.notifyMu.RUnlock()

	authEnabled := a.authMW != nil && a.authMW.Enabled()
	resp := settingsResponse{
		Customize:                cust,
		SMTPNotificationsEnabled: smtpEnabled,
		SMTPAllowUnauthenticated: smtpEnabled && (!authEnabled || smtpAllowUnauth),
		ReceiptsEnabled:          receiptsEnabled,
	}
	if authEnabled {
		resp.AuthRequired = true
		resp.AuthProvider = a.authMW.ActiveConnector()
		resp.AuthProviders = a.authMW.ActiveConnectors()
	}
	a.jsonResponse(w, http.StatusOK, resp)
}

func (a *APIServer) initNotificationSMTP(cfg auth.NotificationsConfig, iamEnabled bool) (*notify.SMTPMailer, *notify.ReceiptTokenSigner, bool, error) {
	effectiveAllowUnauth := !iamEnabled || cfg.SMTP.AllowUnauthenticated
	mailer, err := notify.NewSMTPMailer(notify.SMTPConfig{
		Enabled:                 cfg.SMTP.Enabled,
		Host:                    cfg.SMTP.Host,
		Port:                    cfg.SMTP.Port,
		Username:                cfg.SMTP.Username,
		Password:                cfg.SMTP.Password,
		From:                    cfg.SMTP.From,
		ExternalBaseURL:         cfg.SMTP.ExternalBaseURL,
		AllowedRecipientDomains: cfg.SMTP.AllowedRecipientDomains,
		AllowUnauthenticated:    effectiveAllowUnauth,
		AllowOpenRecipients:     cfg.SMTP.AllowOpenRecipients,
		RequireTLS:              cfg.SMTP.RequireTLS,
		ImplicitTLS:             cfg.SMTP.ImplicitTLS,
		AllowInsecureTLS:        cfg.SMTP.AllowInsecureTLS,
	})
	if err != nil {
		return nil, nil, false, fmt.Errorf("configuring SMTP mailer: %w", err)
	}
	if mailer == nil {
		return nil, nil, effectiveAllowUnauth, nil
	}

	notifySecret := strings.TrimSpace(cfg.SMTP.NotifySigningSecret)
	if notifySecret == "" {
		notifySecret = strings.TrimSpace(cfg.ReadReceipts.SigningSecret)
	}
	notifySigner, err := notify.NewReceiptTokenSigner(notifySecret)
	if err != nil {
		return nil, nil, false, fmt.Errorf("configuring notification token signer: %w", err)
	}
	smtpForWarnings := cfg.SMTP
	smtpForWarnings.AllowUnauthenticated = effectiveAllowUnauth
	a.logSMTPConfigWarnings(smtpForWarnings, notifySecret)
	return mailer, notifySigner, effectiveAllowUnauth, nil
}

// jsonResponse helper writes JSON encoded responses with no-store cache headers.
func (a *APIServer) jsonResponse(res http.ResponseWriter, status int, response any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(response); err != nil {
		ensureLogger(a.logger).Error("encoding JSON response", "error", err)
		http.Error(res, `{"error":"could not encode response"}`, http.StatusInternalServerError)
		return
	}

	res.Header().Set("Content-Type", "application/json")
	res.Header().Set("Cache-Control", "no-store, max-age=0")
	res.WriteHeader(status)
	if _, err := buf.WriteTo(res); err != nil {
		ensureLogger(a.logger).Error("writing JSON response", "error", err)
	}
}

func (a *APIServer) logSMTPConfigWarnings(smtpCfg auth.SMTPConfig, notifySecret string) {
	if notifySecret == "" && a.store != nil && a.store.Type() == "redis" {
		ensureLogger(a.logger).Warn("notifications.smtp.notifySigningSecret is unset on Redis storage; multi-node active-active pods will reject notify tokens signed by peer pods")
	}
	if strings.TrimSpace(smtpCfg.ExternalBaseURL) == "" {
		ensureLogger(a.logger).Warn("notifications.smtp.externalBaseUrl is unset; short links fall back to request Host headers — set externalBaseUrl in production")
	}
	if smtpCfg.AllowOpenRecipients && smtpCfg.AllowUnauthenticated {
		ensureLogger(a.logger).Warn("notifications.smtp.allowOpenRecipients is enabled without OTS caller authentication; restrict allowedRecipientDomains or enable IAM to prevent relay abuse")
	}
}

func (a *APIServer) parseCreateRawParams(res http.ResponseWriter, r *http.Request) (requestedReads int, expiry int64, ok bool) {
	requestedReads = 1
	if rawReads := r.URL.Query().Get("reads"); rawReads != "" {
		readsVal, err := strconv.Atoi(rawReads)
		if err != nil || readsVal < 1 {
			a.collector.CountSecretCreateError("invalid_reads")
			a.errorResponse(res, http.StatusBadRequest, errors.New("invalid requested reads count"), "")
			return 0, 0, false
		}
		requestedReads = readsVal
	}
	if !a.validateRequestedReads(res, requestedReads) {
		return 0, 0, false
	}
	expiry, ok = a.parseValidatedExpiry(res, r)
	if !ok {
		return 0, 0, false
	}
	return requestedReads, expiry, true
}

// parseExpiryOverride evaluates optional custom secret expiry request query parameters against server limits.
func (*APIServer) parseExpiryOverride(r *http.Request, expiry int64) (int64, error) {
	expiryValues, ok := r.URL.Query()["expire"]
	if !ok {
		return expiry, nil
	}

	ev, err := strconv.ParseInt(expiryValues[0], 10, 64)
	if err != nil {
		return 0, errors.New("invalid expiry")
	}

	if ev < 0 {
		return 0, errors.New("expiry must be greater than or equal to zero")
	}

	if ev > maxExpirySeconds {
		return 0, errors.New("expiry exceeds maximum duration")
	}

	if ev == 0 && cfg.SecretExpiry > 0 {
		return cfg.SecretExpiry, nil
	}

	if ev < expiry || cfg.SecretExpiry == 0 {
		return ev, nil
	}

	return expiry, nil
}

func (a *APIServer) parseValidatedExpiry(res http.ResponseWriter, r *http.Request) (int64, bool) {
	if cust.DisableExpiryOverride && r.URL.Query().Has("expire") {
		a.collector.CountSecretCreateError(errorReasonInvalidExpiry)
		a.errorResponse(res, http.StatusBadRequest, errors.New("custom expiry is disabled on this instance"), "")
		return 0, false
	}
	expiry, err := a.parseExpiryOverride(r, cfg.SecretExpiry)
	if err != nil {
		a.collector.CountSecretCreateError(errorReasonInvalidExpiry)
		a.errorResponse(res, http.StatusBadRequest, err, "parsing secret expiry")
		return 0, false
	}
	if cust.DisableExpiryOverride && expiry != cfg.SecretExpiry {
		a.collector.CountSecretCreateError(errorReasonInvalidExpiry)
		a.errorResponse(res, http.StatusBadRequest, errors.New("custom expiry is disabled on this instance"), "")
		return 0, false
	}
	return expiry, true
}

// reconcileStorageBytes resynchronizes storageBytes from backends that track live byte usage.
func (a *APIServer) reconcileStorageBytes() {
	bp, ok := a.store.(storage.ByteSizeProvider)
	if !ok {
		return
	}
	a.byteSyncMu.Lock()
	defer a.byteSyncMu.Unlock()

	if liveBytes, err := bp.StorageBytes(); err == nil {
		a.storageBytes.Store(max(0, liveBytes))
	}
}

func (a *APIServer) rejectFeaturePolicyDenied(res http.ResponseWriter, r *http.Request, payloadSize int64, start time.Time) {
	a.collector.CountSecretCreateError("authz_denied")
	if !a.emitSecretAudit(res, r, audit.EventAuthzDenied, "", max(0, payloadSize), 0, nil, "feature_policy", http.StatusForbidden, start) {
		return
	}
	a.jsonResponse(res, http.StatusForbidden, map[string]string{"error": "Forbidden: feature policy denied"})
}

// releaseStorage atomically releases n bytes while clamping at zero to prevent underflow.
func (a *APIServer) releaseStorage(n int64) {
	if n <= 0 {
		return
	}
	for {
		cur := a.storageBytes.Load()
		next := max(0, cur-n)
		if a.storageBytes.CompareAndSwap(cur, next) {
			return
		}
	}
}

// reserveAndCreate atomically reserves storage quota, creates the secret, and rolls back on failure.
func (a *APIServer) reserveAndCreate(payload []byte, expireIn time.Duration, reads int) (string, error) {
	n := int64(len(payload))
	a.byteSyncMu.RLock()
	reserved := a.reserveStorage(n)
	if !reserved && cust.MaxAttachmentSizeTotal > 0 {
		a.byteSyncMu.RUnlock()
		a.reconcileStorageBytes()
		a.byteSyncMu.RLock()
		reserved = a.reserveStorage(n)
	}
	if !reserved {
		a.byteSyncMu.RUnlock()
		return "", errStorageLimitReached
	}

	id, err := a.store.Create(payload, expireIn, reads)
	if err != nil {
		a.releaseStorage(n)
		a.byteSyncMu.RUnlock()
		return "", fmt.Errorf("storing secret: %w", err)
	}
	a.byteSyncMu.RUnlock()
	return id, nil
}

// reserveStorage atomically reserves n bytes against MaxAttachmentSizeTotal via CAS.
func (a *APIServer) reserveStorage(n int64) bool {
	limit := cust.MaxAttachmentSizeTotal
	for {
		cur := a.storageBytes.Load()
		next := cur + n
		if limit > 0 && next > limit {
			return false
		}
		if a.storageBytes.CompareAndSwap(cur, next) {
			return true
		}
	}
}

// rollbackCreatedSecret removes a freshly stored secret and releases reserved bytes when mandatory auditing fails.
func (a *APIServer) rollbackCreatedSecret(id string, payloadSize int64) {
	a.byteSyncMu.RLock()
	defer a.byteSyncMu.RUnlock()

	if _, err := a.store.Purge(id); err != nil {
		ensureLogger(a.logger).Error("rolling back created secret after audit failure", "secret_id_prefix", audit.PrefixSecretID(id), "error", err)
	}
	a.releaseStorage(payloadSize)
}

func (a *APIServer) swapNotificationLimiters(smtpCfg auth.SMTPConfig, emailDefaultLimit, rcptDefaultLimit int) {
	nextEmailLimiter := buildWindowLimiter(smtpCfg.UserEmailRateLimit, smtpCfg.UserEmailWindowSeconds, emailDefaultLimit)
	nextRcptLimiter := buildWindowLimiter(smtpCfg.RecipientRateLimit, smtpCfg.RecipientWindowSeconds, rcptDefaultLimit)

	a.rateMu.Lock()
	prevEmailLimiter := a.emailLimiter
	prevRcptLimiter := a.recipientLimiter
	a.emailLimiter = nextEmailLimiter
	a.recipientLimiter = nextRcptLimiter
	a.rateMu.Unlock()
	if prevEmailLimiter != nil {
		prevEmailLimiter.Close()
	}
	if prevRcptLimiter != nil {
		prevRcptLimiter.Close()
	}
}

func (a *APIServer) validateCreateConstraints(res http.ResponseWriter, secret string, requestedReads int) bool {
	if !a.validateRequestedReads(res, requestedReads) {
		return false
	}

	if secret == "" {
		a.collector.CountSecretCreateError(errorReasonSecretMissing)
		a.errorResponse(res, http.StatusBadRequest, errors.New("secret missing"), "")
		return false
	}

	if cust.MaxSecretSize > 0 && len(secret) > int(cust.MaxSecretSize) {
		a.collector.CountSecretCreateError(errorReasonSecretSize)
		a.errorResponse(res, http.StatusBadRequest, errors.New("secret size exceeds maximum"), "")
		return false
	}

	return true
}

func (a *APIServer) validateRequestedReads(res http.ResponseWriter, requestedReads int) bool {
	if requestedReads <= 1 {
		return true
	}
	if cust.MaxSecretReads == 0 || cust.DisableReusabilityOverride {
		a.collector.CountSecretCreateError(errorReasonInvalidJSON)
		a.errorResponse(res, http.StatusBadRequest, errors.New("secret reusability is disabled on this instance"), "")
		return false
	}
	if requestedReads > cust.MaxSecretReads {
		a.collector.CountSecretCreateError(errorReasonInvalidJSON)
		a.errorResponse(res, http.StatusBadRequest, errors.New("requested reads exceed maximum allowed by server"), "")
		return false
	}
	return true
}

func buildWebhookEndpoints(hooks []auth.WebhookConfig) []notify.WebhookEndpoint {
	eps := make([]notify.WebhookEndpoint, 0, len(hooks))
	for _, w := range hooks {
		eps = append(eps, notify.WebhookEndpoint{
			Name:              w.Name,
			URL:               w.URL,
			Secret:            w.Secret,
			Events:            w.Events,
			Format:            w.Format,
			AllowInsecureHTTP: w.AllowInsecureHTTP,
		})
	}
	return eps
}

func buildWindowLimiter(limit, windowSec, fallbackLimit int) *ipRateLimiter {
	if limit <= 0 {
		limit = fallbackLimit
	}
	if limit <= 0 {
		return nil
	}
	window := time.Hour
	if windowSec > 0 {
		window = time.Duration(windowSec) * time.Second
	}
	return newIPRateLimiter(limit, window)
}

func readRawBodyBounded(body io.Reader, contentLength, maxBytes int64) ([]byte, error) {
	if contentLength > 0 && contentLength <= maxBytes {
		buf := bytes.NewBuffer(make([]byte, 0, contentLength))
		if _, err := io.Copy(buf, body); err != nil {
			return nil, fmt.Errorf("reading bounded raw body: %w", err)
		}
		return buf.Bytes(), nil
	}
	data, err := io.ReadAll(body)
	if err != nil {
		return nil, fmt.Errorf("reading raw body: %w", err)
	}
	return data, nil
}

func resolveCreateFeatureLimit(rbac *auth.RBACEvaluator, identity *auth.UserIdentity, feature string) (int64, bool) {
	dec := rbac.EvaluateFeature(identity, feature)
	if !dec.Allowed {
		return 0, false
	}
	maxBytes := dec.MaxSizeBytes
	if feature != "create_raw" {
		return maxBytes, true
	}

	createDec := rbac.EvaluateFeature(identity, "create")
	if !createDec.Allowed {
		return 0, false
	}
	if maxBytes <= 0 {
		maxBytes = createDec.MaxSizeBytes
	}
	if rbac.HasFeaturePolicy("attachments") {
		attachDec := rbac.EvaluateFeature(identity, "attachments")
		if !attachDec.Allowed {
			return 0, false
		}
		if attachDec.MaxSizeBytes > 0 && (maxBytes <= 0 || attachDec.MaxSizeBytes < maxBytes) {
			maxBytes = attachDec.MaxSizeBytes
		}
	}
	return maxBytes, true
}
