package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	redis "github.com/redis/go-redis/v9"
	"golang.org/x/oauth2"
)

const (
	oidcTxCookieName = "ots_oidc_tx"

	oidcDefaultEmailClaim    = "email"
	oidcDefaultGroupsClaim   = "groups"
	oidcDefaultHTTPTimeout   = 10 * time.Second
	oidcDefaultUsernameClaim = "preferred_username"
	oidcMaxPendingTx         = 10000
	oidcRedisTxPrefix        = "io.ots.oidc_tx:" //#nosec:G101 // Redis key prefix, not a credential
	oidcTxBytes              = 24
	oidcTxCleanupPeriod      = 2 * time.Minute
	oidcTxTTL                = 10 * time.Minute
)

type (
	// OIDCTxStore persists short-lived OIDC PKCE state/nonce/verifier transactions across redirects.
	OIDCTxStore interface {
		// Save stores tx under txID for ttl duration.
		Save(txID string, tx oidcTransaction, ttl time.Duration) error
		// Consume retrieves and removes tx for txID atomically (one-time use).
		Consume(txID string) (oidcTransaction, bool, error)
		// Close releases background resources cleanly.
		Close() error
	}

	// OIDCAuthenticator verifies OIDC Authorization Code + PKCE flows and Bearer JWTs.
	OIDCAuthenticator struct {
		config         OIDCConfig
		httpClient     *http.Client
		provider       *oidc.Provider
		verifier       *oidc.IDTokenVerifier
		bearerVerifier *oidc.IDTokenVerifier
		oauth2Cfg      oauth2.Config
		txMu           sync.RWMutex
		txStore        OIDCTxStore
	}

	memoryOIDCTxStore struct {
		mu        sync.Mutex
		tx        map[string]oidcTransaction
		stopChan  chan struct{}
		closeOnce sync.Once
		wg        sync.WaitGroup
	}

	redisOIDCTxStore struct {
		client redis.UniversalClient
		prefix string
	}

	oidcTransaction struct {
		State       string    `json:"state"`
		Nonce       string    `json:"nonce"`
		Verifier    string    `json:"verifier"`
		RedirectURL string    `json:"redirect_url"`
		ExpiresAt   time.Time `json:"expires_at"`
	}
)

var errOIDCRedirectURL = errors.New("OIDC redirectUrl cannot be resolved")

// NewOIDCAuthenticator discovers provider metadata via OIDC discovery and initializes PKCE & Bearer verifiers.
func NewOIDCAuthenticator(ctx context.Context, cfg OIDCConfig) (*OIDCAuthenticator, error) {
	if ctx == nil {
		return nil, errors.New("OIDC authenticator requires non-nil context")
	}
	cfg.Issuer = strings.TrimSpace(cfg.Issuer)
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	cfg.RedirectURL = strings.TrimSpace(cfg.RedirectURL)
	cfg.Audience = strings.TrimSpace(cfg.Audience)

	if cfg.Issuer == "" {
		return nil, errors.New("OIDC connector requires an issuer URL")
	}
	if cfg.ClientID == "" {
		return nil, errors.New("OIDC connector requires a clientId")
	}
	if cfg.UsernameClaim == "" {
		cfg.UsernameClaim = oidcDefaultUsernameClaim
	}
	if cfg.EmailClaim == "" {
		cfg.EmailClaim = oidcDefaultEmailClaim
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = oidcDefaultGroupsClaim
	}

	timeout := oidcDefaultHTTPTimeout
	if cfg.HTTPTimeoutSeconds > 0 {
		timeout = time.Duration(cfg.HTTPTimeoutSeconds) * time.Second
	}
	httpClient := &http.Client{
		Timeout: timeout,
		// Disallow following redirects during discovery/JWKS/token exchange to avoid credential forwarding.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	initCtx, cancel := context.WithTimeout(oidc.ClientContext(ctx, httpClient), timeout)
	defer cancel()

	provider, err := oidc.NewProvider(initCtx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("discovering OIDC provider %q: %w", cfg.Issuer, err)
	}

	scopes := normalizeOIDCScopes(cfg.Scopes)
	verifier := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID})
	bearerVerifier := verifier
	if cfg.Audience != "" && cfg.Audience != cfg.ClientID {
		bearerVerifier = provider.Verifier(&oidc.Config{ClientID: cfg.Audience})
	}

	return &OIDCAuthenticator{
		config:         cfg,
		httpClient:     httpClient,
		provider:       provider,
		verifier:       verifier,
		bearerVerifier: bearerVerifier,
		oauth2Cfg: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  cfg.RedirectURL,
			Scopes:       scopes,
		},
		txStore: newMemoryOIDCTxStore(),
	}, nil
}

// NewOIDCTxStoreForStorage returns a Redis-backed OIDC transaction store when storage exposes Redis, else in-memory.
func NewOIDCTxStoreForStorage(store any) OIDCTxStore {
	prefix := resolveAuthRedisPrefix(store, oidcRedisTxPrefix, "oidc_tx")
	if c, ok := store.(redis.UniversalClient); ok && c != nil {
		return &redisOIDCTxStore{client: c, prefix: prefix}
	}
	if rp, ok := store.(redisClientProvider); ok && rp.RedisClient() != nil {
		return &redisOIDCTxStore{client: rp.RedisClient(), prefix: prefix}
	}
	return newMemoryOIDCTxStore()
}

// AuthenticateBearer validates an Authorization: Bearer JWT against the configured OIDC provider JWKS.
func (a *OIDCAuthenticator) AuthenticateBearer(r *http.Request) (*UserIdentity, error) {
	if a == nil || a.bearerVerifier == nil || r == nil {
		return nil, ErrInvalidCredentials
	}
	rawToken, ok := parseBearerToken(r.Header.Get("Authorization"))
	if !ok {
		return nil, ErrInvalidCredentials
	}

	idToken, err := a.bearerVerifier.Verify(a.withClientCtx(r.Context()), rawToken)
	if err != nil {
		return nil, fmt.Errorf("%w: verifying OIDC bearer token: %v", ErrInvalidCredentials, err)
	}

	return a.identityFromIDToken(idToken)
}

// BeginAuth starts a PKCE authorization code transaction and returns the opaque transaction ID and redirect URL.
func (a *OIDCAuthenticator) BeginAuth(fallbackRedirectURL string) (txID, authURL string, err error) {
	if a == nil {
		return "", "", errors.New("OIDC authenticator not initialized")
	}

	redirectURL := strings.TrimSpace(a.config.RedirectURL)
	if redirectURL == "" {
		redirectURL = strings.TrimSpace(fallbackRedirectURL)
	}
	if redirectURL == "" {
		return "", "", errOIDCRedirectURL
	}

	txID, err = randomOIDCToken(oidcTxBytes)
	if err != nil {
		return "", "", fmt.Errorf("generating OIDC tx id: %w", err)
	}
	state, err := randomOIDCToken(oidcTxBytes)
	if err != nil {
		return "", "", fmt.Errorf("generating OIDC state: %w", err)
	}
	nonce, err := randomOIDCToken(oidcTxBytes)
	if err != nil {
		return "", "", fmt.Errorf("generating OIDC nonce: %w", err)
	}
	pkceVerifier := oauth2.GenerateVerifier()

	tx := oidcTransaction{
		State:       state,
		Nonce:       nonce,
		Verifier:    pkceVerifier,
		RedirectURL: redirectURL,
		ExpiresAt:   time.Now().UTC().Add(oidcTxTTL),
	}
	if err := a.currentTxStore().Save(txID, tx, oidcTxTTL); err != nil {
		return "", "", fmt.Errorf("saving OIDC transaction: %w", err)
	}

	oauthCfg := a.oauth2Cfg
	oauthCfg.RedirectURL = redirectURL
	authURL = oauthCfg.AuthCodeURL(
		state,
		oauth2.S256ChallengeOption(pkceVerifier),
		oidc.Nonce(nonce),
	)
	return txID, authURL, nil
}

// Close halts background transaction store resources cleanly.
func (a *OIDCAuthenticator) Close() error {
	if a == nil {
		return nil
	}
	a.txMu.Lock()
	store := a.txStore
	a.txStore = nil
	a.txMu.Unlock()
	if store != nil {
		if err := store.Close(); err != nil {
			return fmt.Errorf("closing OIDC transaction store: %w", err)
		}
	}
	return nil
}

// CompleteCallback verifies state, exchanges the code with PKCE verifier, verifies the ID Token + nonce, and extracts identity.
func (a *OIDCAuthenticator) CompleteCallback(r *http.Request, txCookieValue string) (*UserIdentity, error) {
	identity, _, err := a.CompleteCallbackWithTTL(r, txCookieValue)
	return identity, err
}

// CompleteCallbackWithTTL validates the OIDC callback and also returns the ID token's remaining lifetime for session clamping.
func (a *OIDCAuthenticator) CompleteCallbackWithTTL(r *http.Request, txCookieValue string) (*UserIdentity, time.Duration, error) {
	if a == nil || a.verifier == nil || r == nil {
		return nil, 0, ErrInvalidCredentials
	}
	tx, code, err := a.consumeOIDCTx(r, txCookieValue)
	if err != nil {
		return nil, 0, err
	}

	idToken, err := a.exchangeAndVerifyIDToken(r.Context(), code, tx)
	if err != nil {
		return nil, 0, err
	}

	identity, err := a.identityFromIDToken(idToken)
	if err != nil {
		return nil, 0, err
	}

	var remaining time.Duration
	if !idToken.Expiry.IsZero() {
		if d := time.Until(idToken.Expiry); d > 0 {
			remaining = d
		}
	}
	return identity, remaining, nil
}

// SetTxStore replaces the active OIDC transaction store (closing any previously owned store).
func (a *OIDCAuthenticator) SetTxStore(store OIDCTxStore) {
	if a == nil || store == nil {
		return
	}
	a.txMu.Lock()
	prev := a.txStore
	a.txStore = store
	a.txMu.Unlock()
	if prev != nil && prev != store {
		_ = prev.Close()
	}
}

func (a *OIDCAuthenticator) consumeOIDCTx(r *http.Request, txCookieValue string) (oidcTransaction, string, error) {
	q := r.URL.Query()
	if idpErr := strings.TrimSpace(q.Get("error")); idpErr != "" {
		if txCookieValue != "" {
			_, _, _ = a.currentTxStore().Consume(txCookieValue)
		}
		return oidcTransaction{}, "", fmt.Errorf("%w: OIDC provider error %q", ErrInvalidCredentials, idpErr)
	}

	code := strings.TrimSpace(q.Get("code"))
	state := strings.TrimSpace(q.Get("state"))
	if code == "" || state == "" || txCookieValue == "" {
		return oidcTransaction{}, "", ErrInvalidCredentials
	}

	tx, ok, err := a.currentTxStore().Consume(txCookieValue)
	if err != nil {
		return oidcTransaction{}, "", fmt.Errorf("%w: consuming OIDC transaction: %v", ErrInvalidCredentials, err)
	}
	if !ok || time.Now().UTC().After(tx.ExpiresAt) || subtle.ConstantTimeCompare([]byte(state), []byte(tx.State)) != 1 {
		return oidcTransaction{}, "", ErrInvalidCredentials
	}
	return tx, code, nil
}

func (a *OIDCAuthenticator) currentTxStore() OIDCTxStore {
	a.txMu.RLock()
	store := a.txStore
	a.txMu.RUnlock()
	if store != nil {
		return store
	}
	fallback := newMemoryOIDCTxStore()
	a.SetTxStore(fallback)
	return fallback
}

func (a *OIDCAuthenticator) exchangeAndVerifyIDToken(reqCtx context.Context, code string, tx oidcTransaction) (*oidc.IDToken, error) {
	oauthCfg := a.oauth2Cfg
	oauthCfg.RedirectURL = tx.RedirectURL
	ctx := a.withClientCtx(reqCtx)
	token, err := oauthCfg.Exchange(ctx, code, oauth2.VerifierOption(tx.Verifier))
	if err != nil {
		return nil, fmt.Errorf("%w: exchanging OIDC authorization code: %v", ErrInvalidCredentials, err)
	}

	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, fmt.Errorf("%w: OIDC token response missing id_token", ErrInvalidCredentials)
	}

	idToken, err := a.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("%w: verifying OIDC id_token: %v", ErrInvalidCredentials, err)
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(tx.Nonce)) != 1 {
		return nil, fmt.Errorf("%w: OIDC nonce mismatch", ErrInvalidCredentials)
	}
	return idToken, nil
}

func (a *OIDCAuthenticator) identityFromIDToken(idToken *oidc.IDToken) (*UserIdentity, error) {
	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("%w: parsing OIDC ID token claims: %v", ErrInvalidCredentials, err)
	}

	username := firstStringClaim(claims, a.config.UsernameClaim)
	if username != "" && strings.EqualFold(a.config.UsernameClaim, oidcDefaultEmailClaim) {
		if rawEV, hasEV := claims["email_verified"]; hasEV && !claimBool(rawEV) {
			username = ""
		}
	}
	if username == "" && claimBool(claims["email_verified"]) {
		username = firstStringClaim(claims, oidcDefaultEmailClaim)
	}
	if username == "" {
		username = firstStringClaim(claims, "sub")
	}
	if username == "" {
		username = strings.TrimSpace(idToken.Subject)
	}
	if username == "" {
		return nil, fmt.Errorf("%w: OIDC token missing subject/username claim", ErrInvalidCredentials)
	}

	email := ""
	if rawEV, hasEV := claims["email_verified"]; !hasEV || claimBool(rawEV) {
		email = firstStringClaim(claims, a.config.EmailClaim)
	}
	groups := extractGroupsClaim(claims[a.config.GroupsClaim])

	return &UserIdentity{
		Username: username,
		Email:    email,
		Groups:   groups,
		Provider: "oidc",
		AuthTime: time.Now(),
	}, nil
}

func (a *OIDCAuthenticator) withClientCtx(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return oidc.ClientContext(ctx, a.httpClient)
}

func newMemoryOIDCTxStore() *memoryOIDCTxStore {
	s := &memoryOIDCTxStore{
		tx:       make(map[string]oidcTransaction),
		stopChan: make(chan struct{}),
	}
	s.wg.Go(s.cleanupLoop)
	return s
}

func (m *memoryOIDCTxStore) Close() error {
	if m == nil {
		return nil
	}
	m.closeOnce.Do(func() {
		close(m.stopChan)
		m.wg.Wait()
	})
	return nil
}

func (m *memoryOIDCTxStore) Consume(txID string) (oidcTransaction, bool, error) {
	if txID == "" {
		return oidcTransaction{}, false, nil
	}
	m.mu.Lock()
	tx, ok := m.tx[txID]
	if ok {
		delete(m.tx, txID)
	}
	m.mu.Unlock()
	return tx, ok, nil
}

func (m *memoryOIDCTxStore) Save(txID string, tx oidcTransaction, _ time.Duration) error {
	now := time.Now().UTC()
	m.mu.Lock()
	if len(m.tx) >= oidcMaxPendingTx {
		m.purgeExpiredLocked(now)
	}
	if len(m.tx) >= oidcMaxPendingTx {
		m.evictOldestLocked()
	}
	m.tx[txID] = tx
	m.mu.Unlock()
	return nil
}

func (m *memoryOIDCTxStore) cleanupLoop() {
	ticker := time.NewTicker(oidcTxCleanupPeriod)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopChan:
			return
		case <-ticker.C:
			m.mu.Lock()
			m.purgeExpiredLocked(time.Now().UTC())
			m.mu.Unlock()
		}
	}
}

func (m *memoryOIDCTxStore) evictOldestLocked() {
	var oldestKey string
	var oldestExp time.Time
	for k, v := range m.tx {
		if oldestKey == "" || v.ExpiresAt.Before(oldestExp) {
			oldestKey = k
			oldestExp = v.ExpiresAt
		}
	}
	if oldestKey != "" {
		delete(m.tx, oldestKey)
	}
}

func (m *memoryOIDCTxStore) purgeExpiredLocked(now time.Time) {
	for k, tx := range m.tx {
		if now.After(tx.ExpiresAt) {
			delete(m.tx, k)
		}
	}
}

func (*redisOIDCTxStore) Close() error { return nil }

func (r *redisOIDCTxStore) Consume(txID string) (oidcTransaction, bool, error) {
	keyHash := hashSessionToken(txID)
	if keyHash == "" {
		return oidcTransaction{}, false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), redisSessionOpTimout)
	defer cancel()
	raw, err := r.client.GetDel(ctx, r.keyPrefix()+keyHash).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return oidcTransaction{}, false, nil
		}
		return oidcTransaction{}, false, fmt.Errorf("consuming redis OIDC transaction: %w", err)
	}
	var tx oidcTransaction
	if err := json.Unmarshal(raw, &tx); err != nil {
		return oidcTransaction{}, false, nil
	}
	return tx, true, nil
}

func (r *redisOIDCTxStore) Save(txID string, tx oidcTransaction, ttl time.Duration) error {
	keyHash := hashSessionToken(txID)
	if keyHash == "" {
		return errors.New("empty OIDC transaction id")
	}
	if ttl <= 0 {
		ttl = oidcTxTTL
	}
	raw, err := json.Marshal(tx)
	if err != nil {
		return fmt.Errorf("marshaling redis OIDC transaction: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), redisSessionOpTimout)
	defer cancel()
	if err := r.client.Set(ctx, r.keyPrefix()+keyHash, raw, ttl).Err(); err != nil {
		return fmt.Errorf("saving redis OIDC transaction: %w", err)
	}
	return nil
}

func (r *redisOIDCTxStore) keyPrefix() string {
	if r.prefix != "" {
		return r.prefix
	}
	return oidcRedisTxPrefix
}

func claimBool(raw any) bool {
	b, ok := raw.(bool)
	return ok && b
}

func cleanNonEmptyStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, item := range in {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func extractGroupsClaim(raw any) []string {
	switch v := raw.(type) {
	case []string:
		return cleanNonEmptyStrings(v)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		}
		return out
	case string:
		var parts []string
		if strings.Contains(v, ",") {
			parts = strings.Split(v, ",")
		} else {
			parts = strings.Fields(v)
		}
		return cleanNonEmptyStrings(parts)
	default:
		return nil
	}
}

func firstStringClaim(claims map[string]any, keys ...string) string {
	for _, k := range keys {
		if k == "" {
			continue
		}
		if raw, ok := claims[k]; ok {
			if s, ok := raw.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					return trimmed
				}
			}
		}
	}
	return ""
}

func normalizeOIDCScopes(configured []string) []string {
	out := []string{oidc.ScopeOpenID}
	defaults := configured
	if len(defaults) == 0 {
		defaults = []string{"profile", "email", "groups"}
	}
	for _, s := range defaults {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || slices.Contains(out, trimmed) {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

func parseBearerToken(authHeader string) (string, bool) {
	scheme, token, ok := strings.Cut(strings.TrimSpace(authHeader), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", false
	}
	return token, true
}

func randomOIDCToken(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("reading entropy: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
