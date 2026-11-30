package auth

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
)

// UserIdentityContextKey is the request context key used to retrieve authenticated UserIdentity.
const UserIdentityContextKey = contextKey("user_identity")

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

		var identity *UserIdentity
		var authErr error

		connector := strings.ToLower(strings.TrimSpace(am.config.Connector))
		switch {
		case (connector == "forwardauth" || connector == "") && am.forwardAuth != nil:
			identity, authErr = am.forwardAuth.Authenticate(r)
		case (connector == "local" || connector == "") && am.localAuth != nil:
			identity, authErr = am.localAuth.AuthenticateBasic(r)
		}

		logger := am.logger
		if logger == nil {
			logger = slog.New(slog.DiscardHandler)
		}

		if identity == nil {
			logger.Warn("Authentication failed on protected endpoint",
				"path", r.URL.Path,
				"remoteAddr", r.RemoteAddr,
				"error", authErr,
			)

			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("WWW-Authenticate", `Basic realm="OTS Authentication Required"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"Authentication required"}`))
			return
		}

		// Evaluate RBAC authorization policy
		if !am.rbac.IsAuthorized(identity) {
			logger.Warn("Authorization denied: user groups do not match allowedGroups policy",
				"username", identity.Username,
				"groups", identity.Groups,
				"path", r.URL.Path,
			)

			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"Forbidden: insufficient permissions"}`))
			return
		}

		ctx := context.WithValue(r.Context(), UserIdentityContextKey, identity)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// GetUserIdentity retrieves authenticated UserIdentity from request context.
func GetUserIdentity(r *http.Request) *UserIdentity {
	if identity, ok := r.Context().Value(UserIdentityContextKey).(*UserIdentity); ok {
		return identity
	}
	return nil
}
