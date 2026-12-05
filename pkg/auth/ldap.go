package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/edsilegxrepo/ots/pkg/secsecrets"
)

const (
	defaultLDAPDialTimeoutSec    = 5
	defaultLDAPEmailAttr         = "mail"
	defaultLDAPGroupAttr         = "memberOf"
	defaultLDAPRequestTimeoutSec = 10
	defaultLDAPUserFilter        = "(uid=%s)"
	defaultLDAPUsernameAttr      = "uid"
	ldapMatchingRuleInChainOID   = "1.2.840.113556.1.4.1941"
)

type (
	// LDAPAuthenticator authenticates users against one or more AD/OpenLDAP servers
	// over LDAPS or mandatory StartTLS with failover and RFC 4515/4514 safety guards.
	LDAPAuthenticator struct {
		mu             sync.RWMutex
		cfg            LDAPConfig
		endpoints      []ldapEndpoint
		rootCAs        *x509.CertPool
		bindPassword   []byte
		dialTimeout    time.Duration
		requestTimeout time.Duration
		logger         *slog.Logger
	}

	ldapEndpoint struct {
		rawURL string
		scheme string
		host   string
	}
)

var (
	errLDAPAuthDenied        = errors.New("ldap authentication denied")
	errLDAPServiceBindDenied = errors.New("ldap service bind rejected")
	errLDAPConfig            = errors.New("invalid ldap configuration")
)

// NewLDAPAuthenticator validates LDAPS / StartTLS configuration, loads optional CA bundles,
// and copies bind credentials into a scrubbable byte buffer.
func NewLDAPAuthenticator(cfg LDAPConfig, logger *slog.Logger) (*LDAPAuthenticator, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	endpoints, err := parseAndValidateLDAPURLs(cfg)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(cfg.UserBaseDN) == "" {
		return nil, fmt.Errorf("%w: userBaseDn is required", errLDAPConfig)
	}

	userFilter := strings.TrimSpace(cfg.UserFilter)
	if userFilter == "" {
		userFilter = defaultLDAPUserFilter
	}
	if !strings.Contains(userFilter, "%s") {
		return nil, fmt.Errorf("%w: userFilter %q must contain %%s placeholder", errLDAPConfig, userFilter)
	}
	if _, compileErr := ldap.CompileFilter(strings.ReplaceAll(userFilter, "%s", "otsprobe")); compileErr != nil {
		return nil, fmt.Errorf("%w: invalid userFilter %q: %w", errLDAPConfig, userFilter, compileErr)
	}

	rootCAs, err := loadLDAPRootCAs(strings.TrimSpace(cfg.CAFile))
	if err != nil {
		return nil, err
	}
	if cfg.AllowInsecureTLS {
		logger.Warn("LDAP allowInsecureTls is enabled; server TLS certificates will not be verified")
	}

	var bindPW []byte
	if len(cfg.BindPasswordBytes) > 0 {
		bindPW = slices.Clone(cfg.BindPasswordBytes)
		secsecrets.ZeroBuffer(cfg.BindPasswordBytes)
	} else if cfg.BindPassword != "" {
		bindPW = []byte(cfg.BindPassword)
	}
	if strings.TrimSpace(cfg.BindDN) != "" && len(bindPW) == 0 {
		secsecrets.ZeroBuffer(bindPW)
		return nil, fmt.Errorf("%w: bindPassword is required when bindDn is configured", errLDAPConfig)
	}
	cfg.BindPassword = ""

	la := &LDAPAuthenticator{
		cfg:            normalizeLDAPConfig(cfg, userFilter),
		endpoints:      endpoints,
		rootCAs:        rootCAs,
		bindPassword:   bindPW,
		dialTimeout:    timeoutSeconds(cfg.DialTimeoutSeconds, defaultLDAPDialTimeoutSec),
		requestTimeout: timeoutSeconds(cfg.RequestTimeoutSeconds, defaultLDAPRequestTimeoutSec),
		logger:         logger,
	}
	return la, nil
}

// AuthenticateCredentials searches for the user with RFC 4515 filter escaping, verifies
// the user's password via an ephemeral Bind connection, and extracts RFC 4514 group CNs.
func (la *LDAPAuthenticator) AuthenticateCredentials(ctx context.Context, username, password string) (*UserIdentity, error) {
	if strings.TrimSpace(username) == "" || password == "" || len(password) > maxPasswordBytes {
		return nil, ErrInvalidCredentials
	}

	la.mu.RLock()
	bindPW := slices.Clone(la.bindPassword)
	endpoints := slices.Clone(la.endpoints)
	cfg := la.cfg
	rootCAs := la.rootCAs
	dialTimeout := la.dialTimeout
	reqTimeout := la.requestTimeout
	logger := la.logger
	la.mu.RUnlock()
	defer secsecrets.ZeroBuffer(bindPW)

	var lastErr error
	for _, ep := range endpoints {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("ldap authentication canceled: %w", ctx.Err())
		}
		identity, authErr := authenticateOnEndpoint(ctx, ep, cfg, rootCAs, dialTimeout, reqTimeout, bindPW, username, password, logger)
		if authErr == nil && identity != nil {
			return identity, nil
		}
		if errors.Is(authErr, errLDAPAuthDenied) {
			return nil, ErrInvalidCredentials
		}
		if errors.Is(authErr, errLDAPServiceBindDenied) {
			return nil, authErr
		}
		lastErr = authErr
		logger.Warn("LDAP endpoint transport failure; failing over if another endpoint exists",
			"ldap_url", ep.rawURL,
			"error", authErr,
		)
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrInvalidCredentials
}

// Close scrubs retained bind credentials from memory cleanly.
func (la *LDAPAuthenticator) Close() error {
	if la == nil {
		return nil
	}
	la.mu.Lock()
	defer la.mu.Unlock()
	secsecrets.ZeroBuffer(la.bindPassword)
	la.bindPassword = nil
	return nil
}

// ExtractLDAPGroupCNs parses RFC 4514 DN strings (e.g. "CN=OTS-Creators,OU=Groups,DC=example,DC=com")
// and extracts deduplicated group CN values cleanly.
func ExtractLDAPGroupCNs(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	groups := make([]string, 0, len(values))
	for _, raw := range values {
		name := extractSingleGroupCN(raw)
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		groups = append(groups, name)
	}
	return groups
}

func extractSingleGroupCN(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	dn, err := ldap.ParseDN(trimmed)
	if err != nil {
		if !strings.Contains(trimmed, "=") {
			return trimmed
		}
		return ""
	}
	for _, rdn := range dn.RDNs {
		for _, attr := range rdn.Attributes {
			if strings.EqualFold(attr.Type, "CN") && strings.TrimSpace(attr.Value) != "" {
				return strings.TrimSpace(attr.Value)
			}
		}
	}
	return ""
}

func authenticateOnEndpoint(
	ctx context.Context,
	ep ldapEndpoint,
	cfg LDAPConfig,
	rootCAs *x509.CertPool,
	dialTimeout time.Duration,
	reqTimeout time.Duration,
	bindPW []byte,
	username string,
	password string,
	logger *slog.Logger,
) (*UserIdentity, error) {
	conn, effectiveReqTimeout, err := dialLDAPEndpoint(ctx, ep, cfg, rootCAs, dialTimeout, reqTimeout)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	conn.SetTimeout(effectiveReqTimeout)

	if strings.TrimSpace(cfg.BindDN) != "" {
		if err := conn.Bind(cfg.BindDN, string(bindPW)); err != nil {
			if isLDAPCredentialError(err) {
				return nil, fmt.Errorf("%w: %w", errLDAPServiceBindDenied, err)
			}
			return nil, fmt.Errorf("ldap service bind on %s: %w", ep.rawURL, err)
		}
	}

	entry, err := searchUniqueLDAPUser(conn, cfg, username)
	if err != nil {
		return nil, err
	}

	if err := conn.Bind(entry.DN, password); err != nil {
		if isLDAPCredentialError(err) {
			return nil, fmt.Errorf("%w: user bind rejected: %w", errLDAPAuthDenied, err)
		}
		return nil, fmt.Errorf("ldap user bind on %s: %w", ep.rawURL, err)
	}

	// Execute expensive nested group resolution strictly AFTER verifying the user's password.
	var nestedGroups []string
	if cfg.NestedGroupSearch {
		nestedGroups = fetchNestedLDAPGroups(conn, cfg, entry.DN, logger)
	}

	return buildLDAPIdentity(cfg, entry, username, nestedGroups), nil
}

func buildLDAPIdentity(cfg LDAPConfig, entry *ldap.Entry, fallbackUsername string, nestedGroups []string) *UserIdentity {
	username := strings.TrimSpace(entry.GetAttributeValue(cfg.UsernameAttribute))
	if username == "" {
		username = fallbackUsername
	}
	email := strings.TrimSpace(entry.GetAttributeValue(cfg.EmailAttribute))

	directCNs := ExtractLDAPGroupCNs(entry.GetAttributeValues(cfg.GroupAttribute))
	allGroups := mergeUniqueGroups(directCNs, nestedGroups)

	return &UserIdentity{
		Username: username,
		Email:    email,
		Groups:   allGroups,
		Provider: providerLDAP,
		AuthTime: time.Now().UTC(),
	}
}

func dialLDAPEndpoint(
	ctx context.Context,
	ep ldapEndpoint,
	cfg LDAPConfig,
	rootCAs *x509.CertPool,
	dialTimeout time.Duration,
	reqTimeout time.Duration,
) (*ldap.Conn, time.Duration, error) {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         ep.host,
		RootCAs:            rootCAs,
		InsecureSkipVerify: cfg.AllowInsecureTLS, //#nosec G402 -- Controlled by explicit allowInsecureTls config
	}
	dialer := &net.Dialer{Timeout: dialTimeout}
	effectiveReqTimeout := reqTimeout
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, 0, fmt.Errorf("ldap request deadline exceeded: %w", context.DeadlineExceeded)
		}
		if remaining < dialer.Timeout {
			dialer.Timeout = remaining
		}
		if remaining < effectiveReqTimeout {
			effectiveReqTimeout = remaining
		}
	}

	if ep.scheme == "ldaps" {
		conn, err := ldap.DialURL(ep.rawURL, ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tlsCfg))
		if err != nil {
			return nil, 0, fmt.Errorf("dialing ldaps %s: %w", ep.rawURL, err)
		}
		return conn, effectiveReqTimeout, nil
	}

	if !cfg.StartTLS {
		return nil, 0, fmt.Errorf("%w: cleartext ldap:// forbidden", errLDAPConfig)
	}
	conn, err := ldap.DialURL(ep.rawURL, ldap.DialWithDialer(dialer))
	if err != nil {
		return nil, 0, fmt.Errorf("dialing ldap %s: %w", ep.rawURL, err)
	}
	conn.SetTimeout(effectiveReqTimeout)
	if err := conn.StartTLS(tlsCfg); err != nil {
		_ = conn.Close()
		return nil, 0, fmt.Errorf("upgrading ldap %s via StartTLS: %w", ep.rawURL, err)
	}
	return conn, effectiveReqTimeout, nil
}

func fetchNestedLDAPGroups(conn *ldap.Conn, cfg LDAPConfig, userDN string, logger *slog.Logger) []string {
	filter := fmt.Sprintf("(&(objectClass=group)(member:%s:=%s))", ldapMatchingRuleInChainOID, ldap.EscapeFilter(userDN))
	req := ldap.NewSearchRequest(
		defaultIfBlank(cfg.GroupBaseDN, cfg.UserBaseDN),
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		cfg.RequestTimeoutSeconds,
		false,
		filter,
		[]string{"cn"},
		nil,
	)
	res, err := conn.Search(req)
	if err != nil {
		if logger != nil {
			logger.Warn("LDAP nested group lookup failed; using direct memberOf groups only", "error", err)
		}
		return nil
	}
	if res == nil {
		return nil
	}
	groups := make([]string, 0, len(res.Entries))
	for _, e := range res.Entries {
		if cn := strings.TrimSpace(e.GetAttributeValue("cn")); cn != "" {
			groups = append(groups, cn)
		}
	}
	return groups
}

func isLDAPCredentialError(err error) bool {
	return ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) ||
		ldap.IsErrorWithCode(err, ldap.LDAPResultInappropriateAuthentication) ||
		ldap.IsErrorWithCode(err, ldap.LDAPResultConstraintViolation)
}

func loadLDAPRootCAs(caFile string) (*x509.CertPool, error) {
	if caFile == "" {
		return nil, nil //nolint:nilnil // nil RootCAs uses the host OS system trust store
	}
	pemBytes, err := os.ReadFile(caFile) //#nosec G304 -- Operator-configured caFile path from iam.yaml
	if err != nil {
		return nil, fmt.Errorf("reading ldap caFile %q: %w", caFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("%w: no valid PEM certificates found in caFile %q", errLDAPConfig, caFile)
	}
	return pool, nil
}

func mergeUniqueGroups(primary, extra []string) []string {
	seen := make(map[string]struct{}, len(primary)+len(extra))
	out := make([]string, 0, len(primary)+len(extra))
	for _, g := range append(slices.Clone(primary), extra...) {
		clean := strings.TrimSpace(g)
		if clean == "" {
			continue
		}
		key := strings.ToLower(clean)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, clean)
	}
	return out
}

func normalizeLDAPConfig(cfg LDAPConfig, userFilter string) LDAPConfig {
	cfg.BindDN = strings.TrimSpace(cfg.BindDN)
	cfg.UserBaseDN = strings.TrimSpace(cfg.UserBaseDN)
	cfg.UserFilter = userFilter
	cfg.UsernameAttribute = defaultIfBlank(cfg.UsernameAttribute, defaultLDAPUsernameAttr)
	cfg.EmailAttribute = defaultIfBlank(cfg.EmailAttribute, defaultLDAPEmailAttr)
	cfg.GroupAttribute = defaultIfBlank(cfg.GroupAttribute, defaultLDAPGroupAttr)
	if cfg.DialTimeoutSeconds <= 0 {
		cfg.DialTimeoutSeconds = defaultLDAPDialTimeoutSec
	}
	if cfg.RequestTimeoutSeconds <= 0 {
		cfg.RequestTimeoutSeconds = defaultLDAPRequestTimeoutSec
	}
	return cfg
}

func defaultIfBlank(val, fallback string) string {
	if trimmed := strings.TrimSpace(val); trimmed != "" {
		return trimmed
	}
	return fallback
}

func parseAndValidateLDAPURLs(cfg LDAPConfig) ([]ldapEndpoint, error) {
	if len(cfg.URLs) == 0 {
		return nil, fmt.Errorf("%w: at least one ldap url is required", errLDAPConfig)
	}
	endpoints := make([]ldapEndpoint, 0, len(cfg.URLs))
	for _, raw := range cfg.URLs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil, fmt.Errorf("%w: empty entry in ldap urls", errLDAPConfig)
		}
		u, err := url.Parse(trimmed)
		if err != nil {
			return nil, fmt.Errorf("%w: parsing ldap url %q: %w", errLDAPConfig, trimmed, err)
		}
		scheme := strings.ToLower(u.Scheme)
		host := u.Hostname()
		if host == "" {
			return nil, fmt.Errorf("%w: ldap url %q missing hostname", errLDAPConfig, trimmed)
		}
		switch scheme {
		case "ldaps":
		case "ldap":
			if !cfg.StartTLS {
				return nil, fmt.Errorf("%w: cleartext ldap:// URI %q rejected; use ldaps:// or enable startTls: true", errLDAPConfig, trimmed)
			}
		default:
			return nil, fmt.Errorf("%w: unsupported ldap url scheme %q (expected ldaps or ldap with startTls)", errLDAPConfig, scheme)
		}
		endpoints = append(endpoints, ldapEndpoint{
			rawURL: trimmed,
			scheme: scheme,
			host:   host,
		})
	}
	return endpoints, nil
}

func searchUniqueLDAPUser(conn *ldap.Conn, cfg LDAPConfig, username string) (*ldap.Entry, error) {
	escaped := ldap.EscapeFilter(username)
	filter := strings.ReplaceAll(cfg.UserFilter, "%s", escaped)
	req := ldap.NewSearchRequest(
		cfg.UserBaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		2,
		cfg.RequestTimeoutSeconds,
		false,
		filter,
		[]string{cfg.UsernameAttribute, cfg.EmailAttribute, cfg.GroupAttribute},
		nil,
	)
	res, err := conn.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) ||
			ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return nil, fmt.Errorf("%w: unique user search failed: %w", errLDAPAuthDenied, err)
		}
		return nil, fmt.Errorf("ldap user search failed: %w", err)
	}
	if res == nil || len(res.Entries) != 1 || strings.TrimSpace(res.Entries[0].DN) == "" {
		return nil, fmt.Errorf("%w: user search matched %d entries", errLDAPAuthDenied, lenEntries(res))
	}
	return res.Entries[0], nil
}

func lenEntries(res *ldap.SearchResult) int {
	if res == nil {
		return 0
	}
	return len(res.Entries)
}

func timeoutSeconds(val, fallback int) time.Duration {
	if val <= 0 {
		return time.Duration(fallback) * time.Second
	}
	return time.Duration(val) * time.Second
}
