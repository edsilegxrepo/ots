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

	"github.com/edsilegxrepo/ots/pkg/metrics"
	"github.com/edsilegxrepo/ots/pkg/storage"
)

const (
	errorReasonInvalidExpiry  = "invalid_expiry"
	errorReasonInvalidJSON    = "invalid_json"
	errorReasonSecretMissing  = "secret_missing"
	errorReasonSecretNotFound = "secret_not_found"
	errorReasonSecretSize     = "secret_size"
	errorReasonStorageError   = "storage_error"

	defaultMaxSecretBytes int64 = 64 * 1024 * 1024
	envelopeOverheadBytes int64 = 1 << 20 // 1 MiB for JSON/form keys & framing
	maxExpirySeconds            = int64(1<<63-1) / int64(time.Second)
)

// APIServer encapsulates storage backends, rate limiting engines, atomic storage tracking, and Prometheus metrics.
type APIServer struct {
	byteSyncMu   sync.RWMutex
	collector    *metrics.Collector
	logger       *slog.Logger
	rateLimiter  *ipRateLimiter
	store        storage.Storage
	storageBytes atomic.Int64
}

// apiResponse standardizes JSON responses returned by the API.
type apiResponse struct {
	Success        bool       `json:"success"`
	Error          string     `json:"error,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	ReadsRemaining int        `json:"reads_remaining,omitempty"`
	Secret         string     `json:"secret,omitempty"` //#nosec:G117 // This application works with secrets
	SecretEncoding string     `json:"secret_encoding,omitempty"`
	SecretID       string     `json:"secret_id,omitempty"`
}

// apiRequest models incoming JSON secret submission payloads.
type apiRequest struct {
	Reads  int    `json:"reads,omitempty"`
	Secret string `json:"secret"` //#nosec:G117 // This application works with secrets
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
		store:       s,
	}
	a.reconcileStorageBytes()
	return a
}

// Close releases background API server resources such as the IP rate limiter ticker.
func (a *APIServer) Close() error {
	if a.rateLimiter != nil {
		a.rateLimiter.Close()
	}
	return nil
}

// MountAPI attaches all API endpoints under /api/ on r.
func (a *APIServer) MountAPI(r *http.ServeMux) {
	sub := http.NewServeMux()
	a.Register(sub)
	r.Handle("/api/", http.StripPrefix("/api", sub))
}

// Register attaches API endpoints (/create, /create/raw, /get/{id}, /burn/{id}, /settings, /isWritable, /healthz) to r.
func (a *APIServer) Register(r *http.ServeMux) {
	r.HandleFunc("/create", a.handleCreate)
	r.HandleFunc("POST /create/raw", a.handleCreateRaw)
	r.HandleFunc("GET /get/{id}", a.handleRead)
	r.HandleFunc("POST /burn/{id}", a.handleBurn)
	r.HandleFunc("/isWritable", a.handleIsWritable)
	r.HandleFunc("GET /settings", a.handleSettings)
	r.HandleFunc("/healthz", a.handleHealthz)
}

func (a *APIServer) checkStorageReady() error {
	if pc, ok := a.store.(storage.PingChecker); ok {
		if err := pc.Ping(); err != nil {
			return fmt.Errorf("storage ping: %w", err)
		}
	}
	return nil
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
	return secret, requestedReads, true
}

func (a *APIServer) enforceRateLimit(res http.ResponseWriter, r *http.Request) bool {
	clientIP := getClientIP(r)
	if !a.rateLimiter.Allow(clientIP) {
		a.collector.CountSecretCreateError("rate_limit_exceeded")
		a.errorResponse(res, http.StatusTooManyRequests, errors.New("rate limit exceeded"), "rate limit exceeded for "+clientIP)
		return false
	}
	return true
}

// errorResponse logs the internal error details with a tracking UUID and returns a sanitized JSON error.
func (a *APIServer) errorResponse(res http.ResponseWriter, status int, err error, desc string) {
	errID := storage.GenerateUUID()

	if desc != "" {
		// No description: Nothing interesting for the server log
		ensureLogger(a.logger).Error(desc, "err_id", errID, "error", err)
	}

	a.jsonResponse(res, status, apiResponse{
		Error: errID,
	})
}

// handleBurn immediately destroys a stored secret by secret ID (early manual receiver burn).
func (a *APIServer) handleBurn(res http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		a.errorResponse(res, http.StatusBadRequest, errors.New("id missing"), "")
		return
	}

	a.byteSyncMu.RLock()
	payloadBytes, err := a.store.Purge(id)
	if err != nil {
		a.byteSyncMu.RUnlock()
		if errors.Is(err, storage.ErrSecretNotFound) {
			a.jsonResponse(res, http.StatusOK, apiResponse{
				ReadsRemaining: 0,
				Success:        true,
			})
			return
		}
		a.errorResponse(res, http.StatusInternalServerError, err, "purging secret")
		return
	}

	if len(payloadBytes) > 0 {
		a.releaseStorage(int64(len(payloadBytes)))
	}
	a.byteSyncMu.RUnlock()

	a.jsonResponse(res, http.StatusOK, apiResponse{
		ReadsRemaining: 0,
		Success:        true,
	})
}

// handleCreate processes incoming secret creation requests (JSON or form-urlencoded), enforcing rate limits,
// storage caps, maximum secret payload boundaries, and expiration lifetimes.
func (a *APIServer) handleCreate(res http.ResponseWriter, r *http.Request) {
	if !a.enforceRateLimit(res, r) {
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

	var expiresAt *time.Time
	if expiry > 0 {
		t := time.Now().UTC().Add(time.Duration(expiry) * time.Second)
		expiresAt = &t
	}

	a.collector.CountSecretCreated()
	a.jsonResponse(res, http.StatusCreated, apiResponse{
		ExpiresAt:      expiresAt,
		ReadsRemaining: requestedReads,
		Success:        true,
		SecretID:       id,
	})
}

// handleCreateRaw processes raw binary payload submissions (application/octet-stream) directly into storage.
func (a *APIServer) handleCreateRaw(res http.ResponseWriter, r *http.Request) {
	if !a.enforceRateLimit(res, r) {
		return
	}

	requestedReads := 1
	if rawReads := r.URL.Query().Get("reads"); rawReads != "" {
		readsVal, err := strconv.Atoi(rawReads)
		if err != nil || readsVal < 1 {
			a.collector.CountSecretCreateError("invalid_reads")
			a.errorResponse(res, http.StatusBadRequest, errors.New("invalid requested reads count"), "")
			return
		}
		requestedReads = readsVal
	}
	if !a.validateRequestedReads(res, requestedReads) {
		return
	}

	expiry, ok := a.parseValidatedExpiry(res, r)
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

	id, err := a.reserveAndCreate(payloadBytes, time.Duration(expiry)*time.Second, requestedReads)
	if err != nil {
		if errors.Is(err, errStorageLimitReached) {
			a.collector.CountSecretCreateError(errorReasonSecretSize)
			a.errorResponse(res, http.StatusInsufficientStorage, err, "storage limit reached")
			return
		}
		a.collector.CountSecretCreateError(errorReasonStorageError)
		a.errorResponse(res, http.StatusInternalServerError, err, "creating raw secret")
		return
	}

	var expiresAt *time.Time
	if expiry > 0 {
		t := time.Now().UTC().Add(time.Duration(expiry) * time.Second)
		expiresAt = &t
	}

	a.collector.CountSecretCreated()

	a.jsonResponse(res, http.StatusCreated, apiResponse{
		ExpiresAt:      expiresAt,
		ReadsRemaining: requestedReads,
		Success:        true,
		SecretID:       id,
	})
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
	id := r.PathValue("id")
	if id == "" {
		a.errorResponse(res, http.StatusBadRequest, errors.New("id missing"), "")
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
		a.errorResponse(res, status, err, "reading & destroying secret")
		return
	}

	if readsRemaining <= 0 {
		a.releaseStorage(int64(len(payloadBytes)))
	}
	a.byteSyncMu.RUnlock()

	a.collector.CountSecretRead()

	// Allow loss-free binary retrieval via Accept: application/octet-stream, and encode non-UTF-8
	// binary blobs safely via Base64 in JSON responses to prevent \uFFFD replacement corruption.
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Accept")), "application/octet-stream") {
		res.Header().Set("Content-Type", "application/octet-stream")
		res.Header().Set("Cache-Control", "no-store, max-age=0")
		res.Header().Set("X-Reads-Remaining", strconv.Itoa(readsRemaining))
		res.WriteHeader(http.StatusOK)
		if _, writeErr := res.Write(payloadBytes); writeErr != nil {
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

// handleSettings serves instance customization parameters to frontend and CLI clients.
func (a *APIServer) handleSettings(w http.ResponseWriter, _ *http.Request) {
	a.jsonResponse(w, http.StatusOK, cust)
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
