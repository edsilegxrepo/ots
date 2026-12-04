package auth

import (
	"path"
	"strings"
)

type (
	// FeatureDecision captures whether a capability is permitted and any feature-specific max payload size (0 = inherited).
	FeatureDecision struct {
		Allowed      bool
		MaxSizeBytes int64
	}

	// RBACEvaluator handles group-based authorization checks against IAMPolicy.
	RBACEvaluator struct {
		policy                     IAMPolicy
		protectedEndpoints         map[string]bool
		allowUnauthenticatedNotify bool
	}
)

// NewRBACEvaluator creates a new RBAC policy evaluator.
func NewRBACEvaluator(policy IAMPolicy, protectedEndpoints []string) *RBACEvaluator {
	peMap := make(map[string]bool)
	for _, ep := range protectedEndpoints {
		c := cleanPath(ep)
		if c != "" {
			peMap[c] = true
		}
	}

	return &RBACEvaluator{
		policy:             policy,
		protectedEndpoints: peMap,
	}
}

// EvaluateFeature evaluates per-feature group restrictions and max payload constraints for user.
func (r *RBACEvaluator) EvaluateFeature(user *UserIdentity, feature string) FeatureDecision {
	if r == nil {
		return FeatureDecision{Allowed: true}
	}
	if !r.hasBaselineAccess(user) {
		return FeatureDecision{Allowed: false}
	}

	fp, defined := r.lookupFeaturePolicy(feature)
	if !defined {
		return FeatureDecision{Allowed: true}
	}

	if len(fp.AllowedGroups) == 0 && len(fp.AllowedUsers) == 0 {
		return FeatureDecision{
			Allowed:      true,
			MaxSizeBytes: fp.MaxSizeBytes,
		}
	}
	if user == nil || (!userHasAnyGroup(user.Groups, fp.AllowedGroups) && !userInAllowedUsers(user.Username, fp.AllowedUsers)) {
		return FeatureDecision{Allowed: false}
	}
	return FeatureDecision{
		Allowed:      true,
		MaxSizeBytes: fp.MaxSizeBytes,
	}
}

// HasFeaturePolicy reports whether iam.yaml explicitly declares a policy for feature.
func (r *RBACEvaluator) HasFeaturePolicy(feature string) bool {
	if r == nil {
		return false
	}
	_, ok := r.lookupFeaturePolicy(feature)
	return ok
}

// IsAdmin reports whether user holds explicit administrative privileges via policy.AdminGroups
// or featurePolicies["admin"] (AllowedGroups / AllowedUsers). Fails closed when neither is configured.
func (r *RBACEvaluator) IsAdmin(user *UserIdentity) bool {
	if r == nil || user == nil {
		return false
	}
	if len(r.policy.AdminGroups) > 0 {
		return userHasAnyGroup(user.Groups, r.policy.AdminGroups)
	}
	if fp, defined := r.lookupFeaturePolicy("admin"); defined && (len(fp.AllowedGroups) > 0 || len(fp.AllowedUsers) > 0) {
		return userHasAnyGroup(user.Groups, fp.AllowedGroups) || userInAllowedUsers(user.Username, fp.AllowedUsers)
	}
	return false
}

// IsAuthorized checks if the identity is permitted under IAMPolicy.AllowedGroups or admin privileges.
func (r *RBACEvaluator) IsAuthorized(user *UserIdentity) bool {
	if user == nil {
		return false
	}
	if r.IsAdmin(user) {
		return true
	}

	if len(r.policy.AllowedGroups) == 0 {
		// If no allowedGroups specified, default to allow if authenticated
		return r.policy.DefaultPolicy != "deny"
	}

	return userHasAnyGroup(user.Groups, r.policy.AllowedGroups)
}

// IsFeatureAllowed returns true if user is permitted to invoke the named feature policy.
func (r *RBACEvaluator) IsFeatureAllowed(user *UserIdentity, feature string) bool {
	return r.EvaluateFeature(user, feature).Allowed
}

// IsProtectedEndpoint returns true if the requested HTTP path requires authentication.
func (r *RBACEvaluator) IsProtectedEndpoint(reqPath string) bool {
	reqPath = cleanPath(reqPath)

	if isPublicEndpoint(reqPath) {
		return false
	}

	// Admin ops always enforce authentication when IAM is enabled; outbound notifications enforce auth unless explicitly bypassed.
	if reqPath == "/api/admin" || strings.HasPrefix(reqPath, "/api/admin/") {
		return true
	}
	if reqPath == "/api/notify" || strings.HasPrefix(reqPath, "/api/notify/") {
		return !r.allowUnauthenticatedNotify
	}

	// Match configured endpoints by exact path or segment prefix (e.g. /api/burn protects /api/burn/{id}),
	// allowing /api/isWritable to be protected when explicitly configured in protectedEndpoints.
	for ep := range r.protectedEndpoints {
		if reqPath == ep || (ep != "/" && strings.HasPrefix(reqPath, ep+"/")) {
			return true
		}
	}

	// Unlisted /api/isWritable stays public for UI compatibility when not configured in protectedEndpoints.
	if reqPath == "/api/isWritable" {
		return false
	}

	// Default protection for secret creation
	return reqPath == "/api/create" || strings.HasPrefix(reqPath, "/api/create/")
}

// SetAllowUnauthenticatedNotify controls whether /api/notify/* bypasses mandatory authentication middleware.
func (r *RBACEvaluator) SetAllowUnauthenticatedNotify(allow bool) {
	if r != nil {
		r.allowUnauthenticatedNotify = allow
	}
}

func isPublicEndpoint(reqPath string) bool {
	return reqPath == "/secret" ||
		strings.HasPrefix(reqPath, "/api/get/") ||
		reqPath == "/api/healthz" ||
		reqPath == "/api/settings" ||
		reqPath == "/api/receipt/status"
}

func (r *RBACEvaluator) hasBaselineAccess(user *UserIdentity) bool {
	if user == nil {
		return len(r.policy.AllowedGroups) == 0 && r.policy.DefaultPolicy != "deny"
	}
	return r.IsAuthorized(user)
}

func (r *RBACEvaluator) lookupFeaturePolicy(feature string) (FeaturePolicy, bool) {
	if len(r.policy.FeaturePolicies) == 0 {
		return FeaturePolicy{}, false
	}
	target := strings.TrimSpace(feature)
	if target == "" {
		return FeaturePolicy{}, false
	}
	if fp, ok := r.policy.FeaturePolicies[target]; ok {
		return fp, true
	}
	for k, fp := range r.policy.FeaturePolicies {
		if strings.EqualFold(strings.TrimSpace(k), target) {
			return fp, true
		}
	}
	return FeaturePolicy{}, false
}

func cleanPath(p string) string {
	c := path.Clean(strings.TrimSpace(p))
	if c == "." {
		return "/"
	}
	return c
}

func userHasAnyGroup(userGroups, allowedGroups []string) bool {
	return matchNormalizedEntry(userGroups, allowedGroups)
}

func userInAllowedUsers(username string, allowedUsers []string) bool {
	if strings.TrimSpace(username) == "" {
		return false
	}
	return matchNormalizedEntry([]string{username}, allowedUsers)
}

func matchNormalizedEntry(candidates, allowed []string) bool {
	for _, candidate := range candidates {
		trimmedCandidate := strings.TrimSpace(candidate)
		if trimmedCandidate == "" {
			continue
		}
		for _, entry := range allowed {
			if trimmedAllowed := strings.TrimSpace(entry); trimmedAllowed != "" && strings.EqualFold(trimmedCandidate, trimmedAllowed) {
				return true
			}
		}
	}
	return false
}
