package auth

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/edsilegxrepo/ots/pkg/audit"
)

// UserIdentityContextKey is the request context key used to retrieve authenticated UserIdentity.
const UserIdentityContextKey = contextKey("user_identity")

const auditMicrosPerMillis = 1000.0

type contextKey string

// AuthMiddleware wraps HTTP handlers to enforce ForwardAuth / Local Basic authentication and RBAC policies.
//
//nolint:revive // AuthMiddleware is explicit and descriptive for callers
type AuthMiddleware struct {
	config      IAMConfig
	forwardAuth *ForwardAuthAuthenticator
	localAuth   *LocalAuthenticator
	logger      *slog.Logger
	rbac        *RBACEvaluator
	audit       *audit.Logger
	clientIP    func(*http.Request) string
}

// NewAuthMiddleware initializes authentication middleware based on IAMConfig using a discard logger.
func NewAuthMiddleware(cfg IAMConfig, localAuth *LocalAuthenticator) (*AuthMiddleware, error) {
	return NewAuthMiddlewareWithLogger(cfg, localAuth, nil)
}

// NewAuthMiddlewareWithLogger initializes authentication middleware with the supplied slog logger.
func NewAuthMiddlewareWithLogger(cfg IAMConfig, localAuth *LocalAuthenticator, logger *slog.Logger) (*AuthMiddleware, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	am := &AuthMiddleware{
		config:    cfg,
		localAuth: localAuth,
		logger:    logger,
		rbac:      NewRBACEvaluator(cfg.Policy, cfg.ProtectedEndpoints),
	}

	connector := strings.ToLower(strings.TrimSpace(cfg.Connector))
	if !cfg.Enabled {
		if cfg.Connectors.ForwardAuth.Enabled || connector == "forwardauth" {
			fa, err := NewForwardAuthAuthenticator(cfg.Connectors.ForwardAuth)
			if err != nil {
				return nil, err
			}
			am.forwardAuth = fa
		}
		return am, nil
	}

	switch connector {
	case "", "forwardauth":
		if cfg.Connectors.ForwardAuth.Enabled || connector == "forwardauth" {
			fa, err := NewForwardAuthAuthenticator(cfg.Connectors.ForwardAuth)
			if err != nil {
				return nil, err
			}
			am.forwardAuth = fa
			am.localAuth = nil // Strict provider matching: never fall back across connectors
		} else if am.localAuth == nil {
			return nil, fmt.Errorf("IAM enabled without an active forwardauth or local authenticator")
		}
	case "local":
		if am.localAuth == nil {
			return nil, fmt.Errorf("IAM connector 'local' requires a configured LocalAuthenticator")
		}
		am.forwardAuth = nil
	default:
		return nil, fmt.Errorf("unsupported IAM connector %q", cfg.Connector)
	}

	return am, nil
}

// Handler returns HTTP middleware handler.
func (am *AuthMiddleware) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !am.config.Enabled {
			next.ServeHTTP(w, r)
			return
		}

		if !am.rbac.IsProtectedEndpoint(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}

		start := time.Now()
		var identity *UserIdentity
		var authErr error

		connector := strings.ToLower(strings.TrimSpace(am.config.Connector))
		providerLabel := connector
		switch {
		case (connector == "forwardauth" || connector == "") && am.forwardAuth != nil:
			providerLabel = "forwardauth"
			identity, authErr = am.forwardAuth.Authenticate(r)
		case (connector == "local" || connector == "") && am.localAuth != nil:
			providerLabel = "local"
			identity, authErr = am.localAuth.AuthenticateBasic(r)
		}
		if providerLabel == "" {
			providerLabel = "unknown"
		}

		logger := am.logger
		if logger == nil {
			logger = slog.New(slog.DiscardHandler)
		}

		if identity == nil {
			am.handleUnauthenticated(w, r, logger, providerLabel, authErr, start)
			return
		}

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

// WithAuditLogger attaches an optional async NDJSON audit logger and client IP resolver.
func (am *AuthMiddleware) WithAuditLogger(l *audit.Logger, clientIPFn func(*http.Request) string) *AuthMiddleware {
	am.audit = l
	am.clientIP = clientIPFn
	return am
}

func (am *AuthMiddleware) emitAuthAudit(
	w http.ResponseWriter,
	r *http.Request,
	evType string,
	actor audit.Actor,
	status int,
	start time.Time,
) bool {
	if am.audit == nil {
		return true
	}
	clientIP := r.RemoteAddr
	if am.clientIP != nil {
		clientIP = am.clientIP(r)
	}
	actor.IP = clientIP
	actor.UserAgent = r.UserAgent()
	err := am.audit.Emit(audit.Event{
		EventType: evType,
		Actor:     actor,
		Access: audit.Access{
			Type:       "auth_check",
			HTTPMethod: r.Method,
			Path:       audit.SanitizeAuditPath(r.URL.Path),
			StatusCode: status,
			DurationMS: float64(time.Since(start).Microseconds()) / auditMicrosPerMillis,
		},
	})
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"Audit subsystem unavailable"}`))
		return false
	}
	return true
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
	w.Header().Set("WWW-Authenticate", `Basic realm="OTS Authentication Required"`)
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"Authentication required"}`))
}

// GetUserIdentity retrieves authenticated UserIdentity from request context.
func GetUserIdentity(r *http.Request) *UserIdentity {
	if identity, ok := r.Context().Value(UserIdentityContextKey).(*UserIdentity); ok {
		return identity
	}
	return nil
}
