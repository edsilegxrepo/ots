package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/edsilegxrepo/ots/pkg/audit"
	"github.com/edsilegxrepo/ots/pkg/secsecrets"
)

// UserIdentityContextKey is the request context key used to retrieve authenticated UserIdentity.
const UserIdentityContextKey = contextKey("user_identity")

const (
	auditMicrosPerMillis   = 1000.0
	bearerSchemePrefixLen  = len("bearer ")
	defaultOIDCStartLimit  = 30
	defaultOIDCStartWindow = time.Minute
	maxLoginBodyBytes      = 4096
	providerForwardAuth    = "forwardauth"
	providerLDAP           = "ldap"
	providerLocal          = "local"
	providerMulti          = "multi"
	providerOIDC           = "oidc"
)

type (
	contextKey string

	// AuthMiddleware wraps HTTP handlers to enforce ForwardAuth / Local / LDAP / OIDC authentication and RBAC policies.
	//
	//nolint:revive // AuthMiddleware is explicit and descriptive for callers
	AuthMiddleware struct {
		config            IAMConfig
		forwardAuth       *ForwardAuthAuthenticator
		localAuth         *LocalAuthenticator
		localEnabled      bool
		ldapAuth          *LDAPAuthenticator
		oidcAuth          *OIDCAuthenticator
		sessionStore      SessionStore
		loginLimiter      *loginRateLimiter
		oidcStartLimiter  *loginRateLimiter
		logger            *slog.Logger
		rbac              *RBACEvaluator
		audit             *audit.Logger
		auditObserver     func(audit.Event)
		clientIP          func(*http.Request) string
		tlsEnabled        bool
		trustedProxyCheck func(*http.Request) bool
	}

	loginRequest struct {
		Username string `json:"username"`
		Password string `json:"password"` //#nosec:G117 // Login request payload password field
		Provider string `json:"provider,omitempty"`
	}

	ttlSessionStore interface {
		CreateWithTTL(identity *UserIdentity, ttl time.Duration) (string, error)
	}

	userIdentityJSON struct {
		Username     string          `json:"username"`
		Email        string          `json:"email,omitempty"`
		Groups       json.RawMessage `json:"groups"`
		Provider     string          `json:"provider"`
		IsAdmin      bool            `json:"isAdmin"`
		CanSendEmail bool            `json:"canSendEmail"`
	}

	authResolution struct {
		identity      *UserIdentity
		providerLabel string
		retryAfter    time.Duration
		authErr       error
	}
)

// ErrTooManyAttempts is returned when login or Basic Auth brute-force backoff limits trigger.
var ErrTooManyAttempts = errors.New("too many authentication attempts")

// NewAuthMiddleware initializes authentication middleware based on IAMConfig using a discard logger.
func NewAuthMiddleware(cfg IAMConfig, localAuth *LocalAuthenticator) (*AuthMiddleware, error) {
	return NewAuthMiddlewareWithLogger(cfg, localAuth, nil)
}

// NewAuthMiddlewareWithLogger initializes authentication middleware with the supplied slog logger.
func NewAuthMiddlewareWithLogger(cfg IAMConfig, localAuth *LocalAuthenticator, logger *slog.Logger) (*AuthMiddleware, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Enabled && localAuth == nil {
		return nil, errors.New("IAM authentication requires a non-nil LocalAuthenticator for mandatory user pre-enrollment")
	}
	am := &AuthMiddleware{
		config:    cfg,
		localAuth: localAuth,
		logger:    logger,
		rbac:      NewRBACEvaluator(cfg.Policy, cfg.ProtectedEndpoints),
	}
	am.rbac.SetAllowUnauthenticatedNotify(cfg.Notifications.SMTP.AllowUnauthenticated)

	if err := am.initConnector(cfg); err != nil {
		return nil, err
	}
	// Clear any raw LDAP bindPassword string or byte buffer copies once LDAPAuthenticator holds its own copy.
	am.config.Connectors.LDAP.BindPassword = ""
	secsecrets.ZeroBuffer(am.config.Connectors.LDAP.BindPasswordBytes)
	am.config.Connectors.LDAP.BindPasswordBytes = nil
	if !cfg.Enabled {
		return am, nil
	}

	if am.localEnabled || am.ldapAuth != nil || am.oidcAuth != nil {
		am.sessionStore = NewMemorySessionStore(DefaultSessionTTL)
	}
	if am.localEnabled || am.ldapAuth != nil {
		am.loginLimiter = newLoginRateLimiter(defaultLoginIPLimit, defaultLoginAccountLimit, defaultLoginWindow)
	}
	if am.oidcAuth != nil {
		am.oidcStartLimiter = newLoginRateLimiter(defaultOIDCStartLimit, defaultLoginAccountLimit, defaultOIDCStartWindow)
	}

	return am, nil
}

// ActiveConnector returns the resolved single connector ("local", "ldap", "forwardauth", "oidc"),
// "multi" when multiple connectors run concurrently, or "" when disabled.
func (am *AuthMiddleware) ActiveConnector() string {
	active := am.ActiveConnectors()
	switch len(active) {
	case 0:
		if am == nil || !am.config.Enabled {
			return ""
		}
		return strings.ToLower(strings.TrimSpace(am.config.Connector))
	case 1:
		return active[0]
	default:
		return providerMulti
	}
}

// ActiveConnectors returns the deterministically ordered slice of enabled IAM connectors.
func (am *AuthMiddleware) ActiveConnectors() []string {
	if am == nil || !am.config.Enabled {
		return nil
	}
	var active []string
	if am.localEnabled {
		active = append(active, providerLocal)
	}
	if am.ldapAuth != nil {
		active = append(active, providerLDAP)
	}
	if am.oidcAuth != nil {
		active = append(active, providerOIDC)
	}
	if am.forwardAuth != nil {
		active = append(active, providerForwardAuth)
	}
	return active
}

// Close releases session store, OIDC transactions, and login rate-limiter background resources.
func (am *AuthMiddleware) Close() error {
	if am == nil {
		return nil
	}
	if am.loginLimiter != nil {
		am.loginLimiter.Close()
	}
	if am.oidcStartLimiter != nil {
		am.oidcStartLimiter.Close()
	}
	var errs []error
	if am.ldapAuth != nil {
		if err := am.ldapAuth.Close(); err != nil {
			errs = append(errs, fmt.Errorf("closing LDAP authenticator: %w", err))
		}
	}
	if am.oidcAuth != nil {
		if err := am.oidcAuth.Close(); err != nil {
			errs = append(errs, fmt.Errorf("closing OIDC authenticator: %w", err))
		}
	}
	if am.sessionStore != nil {
		if err := am.sessionStore.Close(); err != nil {
			errs = append(errs, fmt.Errorf("closing auth session store: %w", err))
		}
	}
	return errors.Join(errs...)
}

// Enabled reports whether IAM authentication enforcement is active.
func (am *AuthMiddleware) Enabled() bool {
	return am != nil && am.config.Enabled
}

// HandleLogin validates password credentials against pre-enrolled local/LDAP users, applies IP+account backoff, and sets ots_session.
func (am *AuthMiddleware) HandleLogin(w http.ResponseWriter, r *http.Request) {
	if !am.Enabled() || (!am.localEnabled && am.ldapAuth == nil) || am.localAuth == nil || am.sessionStore == nil || am.loginLimiter == nil {
		am.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Password authentication is not enabled"})
		return
	}

	start := time.Now()
	req, clientIP, ok := am.decodeLoginRequest(w, r, start)
	if !ok {
		return
	}

	if blocked, retryAfter := am.loginLimiter.IsBlocked(clientIP, req.Username); blocked {
		am.respondTooManyAttempts(w, r, req.Username, resolvePasswordAttemptProvider(am, req.Username, req.Provider), "login", retryAfter, start)
		return
	}

	identity, boundProvider, authErr := am.authenticatePassword(r.Context(), req.Username, req.Password, req.Provider)
	if authErr != nil || identity == nil {
		if boundProvider == "" {
			boundProvider = defaultPasswordProviderLabel(am)
		}
		am.handleLoginFailure(w, r, req.Username, boundProvider, clientIP, authErr, start)
		return
	}

	am.issueLoginSession(w, r, identity, req.Username, start)
}

// HandleLogout revokes any server-side session token and clears the session cookie cleanly.
func (am *AuthMiddleware) HandleLogout(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if am != nil && am.sessionStore != nil {
		if cookie, err := r.Cookie(SessionCookieName); err == nil && cookie.Value != "" {
			if ident, getErr := am.sessionStore.Get(cookie.Value); getErr == nil && ident != nil {
				if !am.emitLogoutAudit(w, r, audit.Actor{
					User:         ident.Username,
					Groups:       ident.Groups,
					AuthProvider: ident.Provider,
				}, http.StatusOK, start) {
					return
				}
			}
			if delErr := am.sessionStore.Delete(cookie.Value); delErr != nil {
				ensureLogger(am.logger).Warn("revoking session token on logout", "error", delErr)
			}
		}
	}
	am.setSessionCookie(w, r, "", -1, time.Unix(0, 0).UTC())
	am.writeJSON(w, http.StatusOK, map[string]string{
		"status":  "success",
		"message": "Logged out successfully",
	})
}

// HandleMe reports current authentication status and active identity claims without triggering Basic Auth popups.
func (am *AuthMiddleware) HandleMe(w http.ResponseWriter, r *http.Request) {
	if am == nil || !am.Enabled() {
		am.writeJSON(w, http.StatusUnauthorized, map[string]any{"authenticated": false})
		return
	}

	start := time.Now()
	res := am.resolveProtectedIdentity(r)
	if errors.Is(res.authErr, ErrTooManyAttempts) {
		userAttempt, _, _ := r.BasicAuth()
		am.respondTooManyAttempts(w, r, userAttempt, res.providerLabel, "auth_me", res.retryAfter, start)
		return
	}
	if res.identity == nil {
		am.writeJSON(w, http.StatusUnauthorized, map[string]any{"authenticated": false})
		return
	}

	isAdmin := am.rbac.IsAdmin(res.identity)
	canSendEmail := am.rbac.IsFeatureAllowed(res.identity, "smtp")
	wire := toIdentityJSON(res.identity, isAdmin, canSendEmail)
	am.writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"authorized":    am.rbac.IsAuthorized(res.identity),
		"canSendEmail":  wire.CanSendEmail,
		"isAdmin":       isAdmin,
		"username":      wire.Username,
		"email":         wire.Email,
		"groups":        wire.Groups,
		"provider":      wire.Provider,
	})
}

// HandleOIDCCallback completes OIDC PKCE exchange, validates ID token + nonce + pre-enrollment, issues an opaque session cookie, and redirects to /.
func (am *AuthMiddleware) HandleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !am.Enabled() || am.oidcAuth == nil || am.sessionStore == nil {
		am.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "OIDC authentication is not enabled"})
		return
	}

	start := time.Now()
	txVal := readAndClearOIDCTxCookie(w, r, am.isSecureRequest(r))

	identity, tokenTTL, err := completeOIDCCallbackIdentity(am, r, txVal)
	if err != nil || identity == nil {
		respondOIDCCallbackFailure(am, w, r, identity, err, start)
		return
	}

	if prev, cookieErr := r.Cookie(SessionCookieName); cookieErr == nil && prev.Value != "" {
		_ = am.sessionStore.Delete(prev.Value)
	}

	sessionTTL := clampOIDCSessionTTL(tokenTTL)
	token, err := am.createSessionToken(identity, sessionTTL)
	if err != nil {
		ensureLogger(am.logger).Error("creating OIDC auth session token", "error", err)
		am.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Could not create session"})
		return
	}

	if !am.emitAuditRecord(w, r, audit.EventAuthSuccess, "oidc_login", audit.Actor{
		User:         identity.Username,
		Groups:       identity.Groups,
		AuthProvider: identity.Provider,
	}, http.StatusFound, start) {
		_ = am.sessionStore.Delete(token)
		return
	}

	am.setSessionCookie(w, r, token, max(1, int(sessionTTL.Seconds())), time.Time{})
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	http.Redirect(w, r, "/", http.StatusFound)
}

func readAndClearOIDCTxCookie(w http.ResponseWriter, r *http.Request, secure bool) string {
	txVal := ""
	if c, err := r.Cookie(oidcTxCookieName); err == nil {
		txVal = c.Value
	}
	// nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure
	http.SetCookie(w, &http.Cookie{ //#nosec:G124 -- Secure gated dynamically on TLS / trusted X-Forwarded-Proto
		Name:     oidcTxCookieName,
		Value:    "",
		Path:     "/api/auth/oidc",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	})
	return txVal
}

func clampOIDCSessionTTL(tokenTTL time.Duration) time.Duration {
	if tokenTTL > 0 && tokenTTL < DefaultSessionTTL {
		return tokenTTL
	}
	return DefaultSessionTTL
}

func completeOIDCCallbackIdentity(am *AuthMiddleware, r *http.Request, txVal string) (*UserIdentity, time.Duration, error) {
	identity, tokenTTL, err := am.oidcAuth.CompleteCallbackWithTTL(r, txVal)
	if err != nil || identity == nil {
		return identity, tokenTTL, err
	}
	enrolled, err := am.authorizeEnrolledExternalIdentity(identity, providerOIDC)
	if err != nil {
		return identity, tokenTTL, err
	}
	return enrolled, tokenTTL, nil
}

func respondOIDCCallbackFailure(am *AuthMiddleware, w http.ResponseWriter, r *http.Request, identity *UserIdentity, err error, start time.Time) {
	userLabel := "unknown"
	if identity != nil && identity.Username != "" {
		userLabel = identity.Username
	}
	ensureLogger(am.logger).Warn("OIDC callback authentication failed", "username", userLabel, "error", err)
	if !am.emitAuditRecord(w, r, audit.EventAuthFailure, "oidc_login", audit.Actor{
		User:         userLabel,
		AuthProvider: providerOIDC,
	}, http.StatusUnauthorized, start) {
		return
	}
	am.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "OIDC authentication failed"})
}

// HandleOIDCLogin initiates an OAuth2 Authorization Code + PKCE redirect to the configured OIDC provider.
func (am *AuthMiddleware) HandleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	if !am.Enabled() || am.oidcAuth == nil || am.sessionStore == nil || am.oidcStartLimiter == nil {
		am.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "OIDC authentication is not enabled"})
		return
	}

	start := time.Now()
	clientIP := am.resolveClientIP(r)
	if blocked, retryAfter := am.oidcStartLimiter.IsBlocked(clientIP, ""); blocked {
		am.respondTooManyAttempts(w, r, "unknown", providerOIDC, "oidc_login", retryAfter, start)
		return
	}
	am.oidcStartLimiter.RecordFailure(clientIP, "")

	txID, authURL, err := am.oidcAuth.BeginAuth(am.resolveOIDCRedirectURL(r))
	if err != nil {
		switch {
		case errors.Is(err, errOIDCRedirectURL):
			am.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Could not safely resolve OIDC callback redirect URL"})
		default:
			ensureLogger(am.logger).Error("starting OIDC PKCE transaction", "error", err)
			am.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Could not initiate OIDC login"})
		}
		return
	}

	parsedAuthURL, parseErr := url.Parse(authURL)
	if parseErr != nil || (parsedAuthURL.Scheme != "https" && parsedAuthURL.Scheme != "http") || parsedAuthURL.Host == "" {
		ensureLogger(am.logger).Error("generated invalid OIDC authorization URL")
		am.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Could not initiate OIDC login"})
		return
	}

	// nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure
	http.SetCookie(w, &http.Cookie{ //#nosec:G124 -- Secure gated dynamically on TLS / trusted X-Forwarded-Proto
		Name:     oidcTxCookieName,
		Value:    txID,
		Path:     "/api/auth/oidc",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   am.isSecureRequest(r),
		MaxAge:   int(oidcTxTTL.Seconds()),
	})
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	http.Redirect(w, r, authURL, http.StatusFound) //#nosec G710 -- Redirects only to OIDC provider authorization endpoint; callback validated via isValidRedirectHost
}

// Handler returns the HTTP middleware handler enforcing authentication and RBAC on protected endpoints.
func (am *AuthMiddleware) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !am.config.Enabled || isAuthSessionRoute(r.URL.Path) || !am.rbac.IsProtectedEndpoint(r.URL.Path) {
			if am.config.Enabled && strings.HasPrefix(cleanPath(r.URL.Path), "/api/notify/") {
				if res := am.resolveProtectedIdentity(r); res.identity != nil {
					r = r.WithContext(context.WithValue(r.Context(), UserIdentityContextKey, res.identity))
				}
			}
			next.ServeHTTP(w, r)
			return
		}

		start := time.Now()
		res := am.resolveProtectedIdentity(r)

		logger := ensureLogger(am.logger)
		if errors.Is(res.authErr, ErrTooManyAttempts) {
			userAttempt, _, _ := r.BasicAuth()
			am.respondTooManyAttempts(w, r, userAttempt, res.providerLabel, "auth_check", res.retryAfter, start)
			return
		}
		if res.identity == nil {
			am.handleUnauthenticated(w, r, logger, res.providerLabel, res.authErr, start)
			return
		}
		identity := res.identity

		// Evaluate RBAC authorization policy
		if !am.rbac.IsAuthorized(identity) {
			logger.Warn("Authorization denied: user groups do not match allowedGroups policy",
				"username", identity.Username,
				"groups", identity.Groups,
				"path", r.URL.Path,
			)
			if !am.emitAuthAudit(w, r, audit.EventAuthzDenied, audit.Actor{
				User:         identity.Username,
				Groups:       identity.Groups,
				AuthProvider: identity.Provider,
			}, http.StatusForbidden, start) {
				return
			}

			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"Forbidden: insufficient permissions"}`))
			return
		}

		if !am.emitAuthAudit(w, r, audit.EventAuthSuccess, audit.Actor{
			User:         identity.Username,
			Groups:       identity.Groups,
			AuthProvider: identity.Provider,
		}, http.StatusOK, start) {
			return
		}

		ctx := context.WithValue(r.Context(), UserIdentityContextKey, identity)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// IsHTTPSRequest reports whether r arrived over TLS or via a trusted HTTPS proxy.
func (am *AuthMiddleware) IsHTTPSRequest(r *http.Request) bool {
	return am.isSecureRequest(r)
}

// RBAC returns the middleware's RBACEvaluator (nil-safe when IAM is unconfigured).
func (am *AuthMiddleware) RBAC() *RBACEvaluator {
	if am == nil {
		return nil
	}
	return am.rbac
}

// WithAuditLogger attaches an optional async NDJSON audit logger and client IP resolver.
func (am *AuthMiddleware) WithAuditLogger(l *audit.Logger, clientIPFn func(*http.Request) string) *AuthMiddleware {
	am.audit = l
	if clientIPFn != nil {
		am.clientIP = clientIPFn
	}
	return am
}

// WithAuditObserver registers a non-blocking callback invoked whenever an auth/RBAC audit event is generated.
func (am *AuthMiddleware) WithAuditObserver(fn func(audit.Event)) *AuthMiddleware {
	am.auditObserver = fn
	return am
}

// WithClientIPResolver configures the trusted-proxy-aware client IP resolver for rate limiting and cookies.
func (am *AuthMiddleware) WithClientIPResolver(clientIPFn func(*http.Request) string) *AuthMiddleware {
	am.clientIP = clientIPFn
	return am
}

// WithCookieSecurity configures TLS and trusted-proxy detection for gating the Secure cookie flag.
func (am *AuthMiddleware) WithCookieSecurity(tlsEnabled bool, trustedProxyFn func(*http.Request) bool) *AuthMiddleware {
	am.tlsEnabled = tlsEnabled
	am.trustedProxyCheck = trustedProxyFn
	return am
}

// WithOIDCTxStore replaces the OIDC transaction store (used for multi-node HA Redis sharing).
func (am *AuthMiddleware) WithOIDCTxStore(store OIDCTxStore) *AuthMiddleware {
	if am != nil && am.oidcAuth != nil && store != nil {
		am.oidcAuth.SetTxStore(store)
	}
	return am
}

// WithSessionStore replaces the session store (closing any previously auto-initialized store cleanly).
func (am *AuthMiddleware) WithSessionStore(store SessionStore) *AuthMiddleware {
	if am.sessionStore != nil && am.sessionStore != store {
		_ = am.sessionStore.Close()
	}
	am.sessionStore = store
	return am
}

func (am *AuthMiddleware) authenticateLocalBasic(r *http.Request) (*UserIdentity, string, time.Duration, error) {
	username, password, ok := r.BasicAuth()
	if !ok || username == "" || am.loginLimiter == nil {
		return nil, defaultPasswordProviderLabel(am), 0, ErrInvalidCredentials
	}

	clientIP := am.resolveClientIP(r)
	if blocked, retryAfter := am.loginLimiter.IsBlocked(clientIP, username); blocked {
		return nil, resolvePasswordAttemptProvider(am, username, ""), retryAfter, ErrTooManyAttempts
	}

	identity, boundProvider, err := am.authenticatePassword(r.Context(), username, password, "")
	if boundProvider == "" {
		boundProvider = defaultPasswordProviderLabel(am)
	}
	if err != nil {
		if isExpectedAuthFailure(err) {
			am.loginLimiter.RecordFailure(clientIP, username)
		}
		return nil, boundProvider, 0, err
	}

	am.loginLimiter.ClearAccount(username)
	return identity, boundProvider, 0, nil
}

func defaultPasswordProviderLabel(am *AuthMiddleware) string {
	if !am.localEnabled && am.ldapAuth != nil {
		return providerLDAP
	}
	return providerLocal
}

func resolvePasswordAttemptProvider(am *AuthMiddleware, username, hintProvider string) string {
	hint := strings.ToLower(strings.TrimSpace(hintProvider))
	if hint == providerLocal || hint == providerLDAP {
		return hint
	}
	if am != nil && am.localAuth != nil && strings.TrimSpace(username) != "" {
		if rec, found, err := am.localAuth.LookupUserRecord(username); err == nil && found {
			if bound := NormalizeProvider(rec.Provider); bound != "" {
				return bound
			}
		}
	}
	return defaultPasswordProviderLabel(am)
}

func (am *AuthMiddleware) authenticatePassword(ctx context.Context, username, password, hintProvider string) (*UserIdentity, string, error) {
	fallbackProvider := resolvePasswordAttemptProvider(am, "", hintProvider)
	if len(password) > maxPasswordBytes {
		return nil, fallbackProvider, ErrInvalidCredentials
	}
	if am.localAuth == nil || strings.TrimSpace(username) == "" || password == "" {
		EqualizePasswordTiming(password)
		return nil, fallbackProvider, ErrInvalidCredentials
	}

	rec, found, err := am.localAuth.LookupUserRecord(username)
	if err != nil {
		return nil, fallbackProvider, err
	}
	if !found {
		EqualizePasswordTiming(password)
		return nil, fallbackProvider, ErrUserNotFound
	}
	bound := NormalizeProvider(rec.Provider)
	if rec.Disabled {
		EqualizePasswordTiming(password)
		return nil, bound, ErrUserDisabled
	}

	hint := strings.ToLower(strings.TrimSpace(hintProvider))
	if hint != "" && hint != bound {
		EqualizePasswordTiming(password)
		return nil, bound, ErrInvalidCredentials
	}

	return am.dispatchBoundPasswordAuth(ctx, username, password, bound, rec)
}

func (am *AuthMiddleware) authenticateSessionCookie(r *http.Request) *UserIdentity {
	if am.sessionStore == nil || am.localAuth == nil {
		return nil
	}
	cookie, err := r.Cookie(SessionCookieName)
	if err != nil || cookie.Value == "" {
		return nil
	}
	identity := lookupSessionIdentity(am, cookie.Value)
	if identity == nil {
		return nil
	}

	sessionProvider := NormalizeProvider(identity.Provider)
	resolved := resolveActiveSessionRecord(am, cookie.Value, identity.Username)
	if resolved == nil {
		return nil
	}
	if !isSessionProviderValid(am, sessionProvider, resolved.Provider) {
		_ = am.sessionStore.Delete(cookie.Value)
		return nil
	}
	return refreshSessionIdentity(identity, resolved, sessionProvider)
}

func lookupSessionIdentity(am *AuthMiddleware, token string) *UserIdentity {
	identity, err := am.sessionStore.Get(token)
	if err != nil || identity == nil {
		if err != nil && !errors.Is(err, ErrSessionNotFound) {
			ensureLogger(am.logger).Warn("session store lookup failed", "error", err)
		}
		return nil
	}
	return identity
}

func resolveActiveSessionRecord(am *AuthMiddleware, token, username string) *UserIdentity {
	// Enforce active connector and live users.yaml enrollment + provider binding so
	// disabled, deleted, or rebound accounts lose session access immediately.
	resolved, err := am.localAuth.ResolveActiveIdentity(username)
	if err != nil {
		if isExpectedAuthFailure(err) {
			_ = am.sessionStore.Delete(token)
		} else {
			ensureLogger(am.logger).Warn("resolving active user identity for session", "username", username, "error", err)
		}
		return nil
	}
	return resolved
}

func isSessionProviderValid(am *AuthMiddleware, sessionProvider, recordProvider string) bool {
	connectorEnabled := (sessionProvider == providerLocal && am.localEnabled) ||
		(sessionProvider == providerLDAP && am.ldapAuth != nil) ||
		(sessionProvider == providerOIDC && am.oidcAuth != nil)
	return connectorEnabled && strings.EqualFold(recordProvider, sessionProvider)
}

func refreshSessionIdentity(identity, resolved *UserIdentity, sessionProvider string) *UserIdentity {
	if sessionProvider != providerOIDC && sessionProvider != providerLDAP {
		return resolved
	}
	refreshed := *identity
	if refreshed.Email == "" {
		refreshed.Email = resolved.Email
	}
	if identity.GroupsFromDirectory {
		refreshed.Groups = slices.Clone(resolved.Groups)
	} else if len(refreshed.Groups) == 0 && len(resolved.Groups) > 0 {
		refreshed.Groups = slices.Clone(resolved.Groups)
		refreshed.GroupsFromDirectory = true
	}
	return &refreshed
}

func (am *AuthMiddleware) authorizeEnrolledExternalIdentity(identity *UserIdentity, expectedProvider string) (*UserIdentity, error) {
	if identity == nil || am.localAuth == nil {
		return nil, ErrInvalidCredentials
	}
	rec, err := am.localAuth.LookupActiveUser(identity.Username)
	if err != nil {
		return nil, err
	}
	if NormalizeProvider(rec.Provider) != expectedProvider {
		return nil, ErrInvalidCredentials
	}

	return enrichEnrolledExternalIdentity(identity, rec, expectedProvider), nil
}

func enrichEnrolledExternalIdentity(identity *UserIdentity, rec UserRecord, expectedProvider string) *UserIdentity {
	enrolled := *identity
	if rec.Username != "" {
		enrolled.Username = rec.Username
	}
	enrolled.Provider = expectedProvider
	if enrolled.Email == "" {
		enrolled.Email = rec.Email
	}
	if len(enrolled.Groups) == 0 {
		enrolled.GroupsFromDirectory = true
		if len(rec.Groups) > 0 {
			enrolled.Groups = slices.Clone(rec.Groups)
		}
	}
	return &enrolled
}

func (am *AuthMiddleware) createSessionToken(identity *UserIdentity, ttl time.Duration) (string, error) {
	if ttlStore, ok := am.sessionStore.(ttlSessionStore); ok {
		token, err := ttlStore.CreateWithTTL(identity, ttl)
		if err != nil {
			return "", fmt.Errorf("creating timed session token: %w", err)
		}
		return token, nil
	}
	token, err := am.sessionStore.Create(identity)
	if err != nil {
		return "", fmt.Errorf("creating session token: %w", err)
	}
	return token, nil
}

func (am *AuthMiddleware) decodeLoginRequest(w http.ResponseWriter, r *http.Request, start time.Time) (loginRequest, string, bool) {
	var req loginRequest
	decErr := json.NewDecoder(io.LimitReader(r.Body, maxLoginBodyBytes)).Decode(&req)
	req.Username = strings.TrimSpace(req.Username)
	clientIP := am.resolveClientIP(r)

	if decErr == nil && req.Username != "" && req.Password != "" {
		return req, clientIP, true
	}

	userLabel := req.Username
	if userLabel == "" {
		userLabel = "unknown"
	}
	if !am.emitLoginAudit(w, r, audit.EventAuthFailure, audit.Actor{
		User:         userLabel,
		AuthProvider: resolvePasswordAttemptProvider(am, req.Username, req.Provider),
	}, http.StatusUnauthorized, start) {
		return req, clientIP, false
	}
	am.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Invalid username or password"})
	return req, clientIP, false
}

func (am *AuthMiddleware) defaultProviderLabel() string {
	switch {
	case am.localEnabled:
		return providerLocal
	case am.ldapAuth != nil:
		return providerLDAP
	case am.oidcAuth != nil:
		return providerOIDC
	case am.forwardAuth != nil:
		return providerForwardAuth
	default:
		return "unknown"
	}
}

func (am *AuthMiddleware) dispatchBoundPasswordAuth(ctx context.Context, username, password, bound string, rec UserRecord) (*UserIdentity, string, error) {
	switch bound {
	case providerLocal:
		if am.localEnabled {
			id, credErr := am.localAuth.AuthenticateCredentials(username, password)
			return id, providerLocal, credErr
		}
	case providerLDAP:
		if am.ldapAuth != nil {
			id, credErr := am.ldapAuth.AuthenticateCredentials(ctx, username, password)
			if credErr != nil || id == nil {
				return id, providerLDAP, credErr
			}
			if id.Username != "" && !strings.EqualFold(id.Username, rec.Username) {
				return nil, providerLDAP, ErrInvalidCredentials
			}
			return enrichEnrolledExternalIdentity(id, rec, providerLDAP), providerLDAP, nil
		}
	}

	EqualizePasswordTiming(password)
	return nil, bound, ErrInvalidCredentials
}

func (am *AuthMiddleware) emitAuditRecord(
	w http.ResponseWriter,
	r *http.Request,
	evType string,
	accessType string,
	actor audit.Actor,
	status int,
	start time.Time,
) bool {
	if am.audit == nil && am.auditObserver == nil {
		return true
	}
	actor.IP = am.resolveClientIP(r)
	actor.UserAgent = r.UserAgent()
	ev := audit.Event{
		Timestamp: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		EventType: evType,
		Actor:     actor,
		Access: audit.Access{
			Type:       accessType,
			HTTPMethod: r.Method,
			Path:       audit.SanitizeAuditPath(r.URL.Path),
			StatusCode: status,
			DurationMS: float64(time.Since(start).Microseconds()) / auditMicrosPerMillis,
		},
	}
	audit.EnsureEventDefaults(&ev)
	if am.audit != nil {
		if err := am.audit.Emit(ev); err != nil {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"Audit subsystem unavailable"}`))
			return false
		}
	}
	if am.auditObserver != nil {
		am.auditObserver(ev)
	}
	return true
}

func (am *AuthMiddleware) emitAuthAudit(w http.ResponseWriter, r *http.Request, evType string, actor audit.Actor, status int, start time.Time) bool {
	return am.emitAuditRecord(w, r, evType, "auth_check", actor, status, start)
}

func (am *AuthMiddleware) emitLoginAudit(w http.ResponseWriter, r *http.Request, evType string, actor audit.Actor, status int, start time.Time) bool {
	return am.emitAuditRecord(w, r, evType, "login", actor, status, start)
}

func (am *AuthMiddleware) emitLogoutAudit(w http.ResponseWriter, r *http.Request, actor audit.Actor, status int, start time.Time) bool {
	return am.emitAuditRecord(w, r, audit.EventAuthSuccess, "logout", actor, status, start)
}

func (am *AuthMiddleware) enableForwardAuth(cfg ForwardAuthConfig) error {
	fa, err := NewForwardAuthAuthenticator(cfg)
	if err != nil {
		return err
	}
	am.forwardAuth = fa
	return nil
}

func (am *AuthMiddleware) enableLDAP(cfg LDAPConfig) error {
	la, err := NewLDAPAuthenticator(cfg, am.logger)
	if err != nil {
		return err
	}
	am.ldapAuth = la
	return nil
}

func (am *AuthMiddleware) enableOIDC(cfg OIDCConfig) error {
	oa, err := NewOIDCAuthenticator(context.Background(), cfg)
	if err != nil {
		return err
	}
	am.oidcAuth = oa
	return nil
}

func (am *AuthMiddleware) handleLoginFailure(w http.ResponseWriter, r *http.Request, username, providerLabel, clientIP string, authErr error, start time.Time) {
	if isExpectedAuthFailure(authErr) {
		am.loginLimiter.RecordFailure(clientIP, username)
		if !am.emitLoginAudit(w, r, audit.EventAuthFailure, audit.Actor{
			User:         username,
			AuthProvider: providerLabel,
		}, http.StatusUnauthorized, start) {
			return
		}
		am.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Invalid username or password"})
		return
	}

	ensureLogger(am.logger).Error("authenticating user credentials", "username", username, "provider", providerLabel, "error", authErr)
	if !am.emitLoginAudit(w, r, audit.EventAuthFailure, audit.Actor{
		User:         username,
		AuthProvider: providerLabel,
	}, http.StatusInternalServerError, start) {
		return
	}
	am.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Authentication service temporarily unavailable"})
}

func (am *AuthMiddleware) handleUnauthenticated(
	w http.ResponseWriter,
	r *http.Request,
	logger *slog.Logger,
	providerLabel string,
	authErr error,
	start time.Time,
) {
	logger.Warn("Authentication failed on protected endpoint",
		"path", r.URL.Path,
		"remoteAddr", r.RemoteAddr,
		"error", authErr,
	)
	userAttempt := "unknown"
	if u, _, ok := r.BasicAuth(); ok && u != "" {
		userAttempt = u
	}
	if !am.emitAuthAudit(w, r, audit.EventAuthFailure, audit.Actor{
		User:         userAttempt,
		AuthProvider: providerLabel,
	}, http.StatusUnauthorized, start) {
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if providerLabel == providerOIDC || (providerLabel == providerForwardAuth && am.oidcAuth != nil && !am.localEnabled && am.ldapAuth == nil) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="OTS Authentication Required"`)
	} else {
		w.Header().Set("WWW-Authenticate", `Basic realm="OTS Authentication Required"`)
	}
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"Authentication required"}`))
}

func (am *AuthMiddleware) initConnector(cfg IAMConfig) error {
	connector := strings.ToLower(strings.TrimSpace(cfg.Connector))
	if !cfg.Enabled {
		if cfg.Connectors.ForwardAuth.Enabled || connector == providerForwardAuth {
			return am.enableForwardAuth(cfg.Connectors.ForwardAuth)
		}
		return nil
	}

	switch connector {
	case providerLocal:
		am.localEnabled = true
		return nil
	case providerLDAP:
		return am.enableLDAP(cfg.Connectors.LDAP)
	case providerForwardAuth:
		return am.enableForwardAuth(cfg.Connectors.ForwardAuth)
	case providerOIDC:
		return am.enableOIDC(cfg.Connectors.OIDC)
	case "", providerMulti:
		return am.initMultiConnectors(cfg, connector)
	default:
		return fmt.Errorf("unsupported IAM connector %q", cfg.Connector)
	}
}

func (am *AuthMiddleware) initMultiConnectors(cfg IAMConfig, connector string) error {
	wantForward := cfg.Connectors.ForwardAuth.Enabled
	wantOIDC := cfg.Connectors.OIDC.Enabled
	wantLDAP := cfg.Connectors.LDAP.Enabled
	wantLocal := cfg.Connectors.Local.Enabled || (!wantForward && !wantOIDC && !wantLDAP && connector == "")

	if !wantLocal && !wantForward && !wantOIDC && !wantLDAP {
		return errors.New("multi-auth requires at least one enabled connector under iam.connectors")
	}

	am.localEnabled = wantLocal
	if wantLDAP {
		if err := am.enableLDAP(cfg.Connectors.LDAP); err != nil {
			return err
		}
	}
	if wantForward {
		if err := am.enableForwardAuth(cfg.Connectors.ForwardAuth); err != nil {
			return err
		}
	}
	if wantOIDC {
		if err := am.enableOIDC(cfg.Connectors.OIDC); err != nil {
			return err
		}
	}
	return nil
}

func (am *AuthMiddleware) isSecureRequest(r *http.Request) bool {
	if am != nil && am.tlsEnabled {
		return true
	}
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if am != nil && am.trustedProxyCheck != nil && am.trustedProxyCheck(r) {
		proto := firstCommaToken(r.Header.Get("X-Forwarded-Proto"))
		return strings.EqualFold(proto, "https")
	}
	return false
}

func (am *AuthMiddleware) issueLoginSession(w http.ResponseWriter, r *http.Request, identity *UserIdentity, rawUsername string, start time.Time) {
	if prev, cookieErr := r.Cookie(SessionCookieName); cookieErr == nil && prev.Value != "" {
		_ = am.sessionStore.Delete(prev.Value)
	}

	token, err := am.sessionStore.Create(identity)
	if err != nil {
		ensureLogger(am.logger).Error("creating auth session token", "error", err)
		am.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Could not create session"})
		return
	}

	if !am.emitLoginAudit(w, r, audit.EventAuthSuccess, audit.Actor{
		User:         identity.Username,
		Groups:       identity.Groups,
		AuthProvider: identity.Provider,
	}, http.StatusOK, start) {
		_ = am.sessionStore.Delete(token)
		return
	}

	am.loginLimiter.ClearAccount(rawUsername)
	am.setSessionCookie(w, r, token, int(DefaultSessionTTL.Seconds()), time.Time{})
	am.writeJSON(w, http.StatusOK, map[string]any{
		"status":  "success",
		"message": "Authenticated successfully",
		"user":    toIdentityJSON(identity, am.rbac.IsAdmin(identity), am.rbac.IsFeatureAllowed(identity, "smtp")),
	})
}

func (am *AuthMiddleware) resolveClientIP(r *http.Request) string {
	if am != nil && am.clientIP != nil {
		return am.clientIP(r)
	}
	if r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func (am *AuthMiddleware) resolveForwardAuthIdentity(r *http.Request) (authResolution, bool) {
	if am.forwardAuth == nil || !am.forwardAuth.IsTrustedProxy(r.RemoteAddr) {
		return authResolution{}, false
	}
	id, err := am.forwardAuth.Authenticate(r)
	if err == nil {
		id, err = am.authorizeEnrolledExternalIdentity(id, providerForwardAuth)
		return authResolution{identity: id, providerLabel: providerForwardAuth, authErr: err}, true
	}
	if errors.Is(err, ErrMissingUser) && (am.localEnabled || am.ldapAuth != nil) && hasBasicAuthorization(r) {
		return authResolution{}, false
	}
	return authResolution{providerLabel: providerForwardAuth, authErr: err}, true
}

func (am *AuthMiddleware) resolveOIDCRedirectURL(r *http.Request) string {
	if r == nil {
		return ""
	}
	host := r.Host
	if am != nil && am.trustedProxyCheck != nil && am.trustedProxyCheck(r) {
		if xfHost := firstCommaToken(r.Header.Get("X-Forwarded-Host")); xfHost != "" {
			host = xfHost
		}
	}
	if !isValidRedirectHost(host) {
		return ""
	}
	scheme := "http"
	if am.isSecureRequest(r) {
		scheme = "https"
	}
	return scheme + "://" + host + "/api/auth/oidc/callback"
}

func (am *AuthMiddleware) resolveProtectedIdentity(r *http.Request) authResolution {
	if am.oidcAuth != nil && hasBearerAuthorization(r) {
		id, err := am.oidcAuth.AuthenticateBearer(r)
		if err == nil {
			id, err = am.authorizeEnrolledExternalIdentity(id, providerOIDC)
		}
		return authResolution{identity: id, providerLabel: providerOIDC, authErr: err}
	}

	if am.sessionStore != nil {
		if identity := am.authenticateSessionCookie(r); identity != nil {
			return authResolution{identity: identity, providerLabel: identity.Provider}
		}
	}

	if res, handled := am.resolveForwardAuthIdentity(r); handled {
		return res
	}

	if (am.localEnabled || am.ldapAuth != nil) && hasBasicAuthorization(r) {
		id, label, retryAfter, err := am.authenticateLocalBasic(r)
		return authResolution{identity: id, providerLabel: label, retryAfter: retryAfter, authErr: err}
	}

	if am.forwardAuth != nil {
		return authResolution{providerLabel: providerForwardAuth, authErr: ErrUntrustedProxy}
	}
	return authResolution{providerLabel: am.defaultProviderLabel(), authErr: ErrInvalidCredentials}
}

func (am *AuthMiddleware) respondTooManyAttempts(w http.ResponseWriter, r *http.Request, username, providerLabel, accessType string, retryAfter time.Duration, start time.Time) {
	if username == "" {
		username = "unknown"
	}
	if !am.emitAuditRecord(w, r, audit.EventAuthFailure, accessType, audit.Actor{
		User:         username,
		AuthProvider: providerLabel,
	}, http.StatusTooManyRequests, start) {
		return
	}
	seconds := max(1, int(retryAfter.Seconds()))
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	am.writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Too many login attempts; please try again later"})
}

func (am *AuthMiddleware) setSessionCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int, expires time.Time) {
	// nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure
	c := &http.Cookie{ //#nosec:G124 -- Secure gated dynamically on TLS / trusted X-Forwarded-Proto for HTTP localhost compatibility
		Name:     SessionCookieName,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   am.isSecureRequest(r),
		MaxAge:   maxAge,
	}
	if !expires.IsZero() {
		c.Expires = expires
	}
	http.SetCookie(w, c)
}

func (am *AuthMiddleware) writeJSON(w http.ResponseWriter, status int, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		ensureLogger(am.logger).Error("encoding auth JSON payload", "error", err)
		http.Error(w, `{"error":"internal serialization error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.WriteHeader(status)
	// nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter
	if _, err := w.Write(raw); err != nil {
		ensureLogger(am.logger).Error("writing auth JSON response", "error", err)
	}
}

// GetUserIdentity retrieves authenticated UserIdentity from request context.
func GetUserIdentity(r *http.Request) *UserIdentity {
	if identity, ok := r.Context().Value(UserIdentityContextKey).(*UserIdentity); ok {
		return identity
	}
	return nil
}

func ensureLogger(l *slog.Logger) *slog.Logger {
	if l != nil {
		return l
	}
	return slog.New(slog.DiscardHandler)
}

func firstCommaToken(v string) string {
	token, _, _ := strings.Cut(v, ",")
	return strings.TrimSpace(token)
}

func hasBasicAuthorization(r *http.Request) bool {
	if r == nil {
		return false
	}
	_, _, ok := r.BasicAuth()
	return ok
}

func hasBearerAuthorization(r *http.Request) bool {
	if r == nil {
		return false
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	return len(authz) > bearerSchemePrefixLen && strings.EqualFold(authz[:bearerSchemePrefixLen], "bearer ")
}

func isAuthSessionRoute(path string) bool {
	switch cleanPath(path) {
	case "/api/auth/login", "/api/auth/logout", "/api/auth/me",
		"/api/auth/oidc/login", "/api/auth/oidc/callback",
		"/auth/login", "/auth/logout", "/auth/me",
		"/auth/oidc/login", "/auth/oidc/callback":
		return true
	default:
		return false
	}
}

func isExpectedAuthFailure(err error) bool {
	return errors.Is(err, ErrInvalidCredentials) || errors.Is(err, ErrUserDisabled) || errors.Is(err, ErrUserNotFound)
}

func isValidRedirectHost(host string) bool {
	if host == "" || strings.ContainsAny(host, " \t\r\n/@\\?#") {
		return false
	}
	u, err := url.Parse("http://" + host)
	return err == nil && u.User == nil && u.Path == "" && u.Host == host
}

func toIdentityJSON(ident *UserIdentity, isAdmin, canSendEmail bool) userIdentityJSON {
	groupsJSON := json.RawMessage("[]")
	if len(ident.Groups) > 0 {
		if encoded, err := json.Marshal(ident.Groups); err == nil {
			groupsJSON = encoded
		}
	}
	return userIdentityJSON{
		Username:     ident.Username,
		Email:        ident.Email,
		Groups:       groupsJSON,
		Provider:     ident.Provider,
		IsAdmin:      isAdmin,
		CanSendEmail: canSendEmail,
	}
}
