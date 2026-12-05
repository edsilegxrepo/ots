package redis

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	redis "github.com/redis/go-redis/v9"

	"github.com/edsilegxrepo/ots/pkg/secsecrets"
)

const (
	defaultRedisPort    = "6379"
	defaultSentinelPort = "26379"
	tcpSchemePrefixLen  = len("tcp://")
)

const (
	redisModeStandalone redisMode = iota
	redisModeSentinel
	redisModeCluster
)

type (
	redisMode uint8

	// Credentials supplies optional pre-resolved Redis passwords and SecretProtector policy options.
	Credentials struct {
		Password            string //#nosec:G117 // Runtime Redis password
		HasPassword         bool
		SentinelPassword    string //#nosec:G117 // Runtime Redis Sentinel password
		HasSentinelPassword bool
		PreResolved         bool
		SecSecrets          secsecrets.Options
	}

	redisParsedConfig struct {
		mode             redisMode
		addrs            []string
		username         string
		password         string
		db               int
		masterName       string
		sentinelUsername string
		sentinelPassword string
		tlsEnabled       bool
		tlsSkipVerify    bool
		tlsConfig        *tls.Config
		dialTimeout      time.Duration
		readTimeout      time.Duration
		writeTimeout     time.Duration
		poolSize         int
		maxRetries       int
		maxRedirects     int
	}
)

func newUniversalRedisClientWithCredentials(rawURL string, creds Credentials) (redis.UniversalClient, error) {
	cfg, standaloneOpt, err := resolveRedisConfigWithCredentials(rawURL, creds)
	if err != nil {
		return nil, err
	}

	switch cfg.mode {
	case redisModeSentinel:
		return redis.NewFailoverClient(&redis.FailoverOptions{
			MasterName:       cfg.masterName,
			SentinelAddrs:    cfg.addrs,
			SentinelUsername: cfg.sentinelUsername,
			SentinelPassword: cfg.sentinelPassword,
			Username:         cfg.username,
			Password:         cfg.password,
			DB:               cfg.db,
			TLSConfig:        cfg.tlsConfig,
			DialTimeout:      cfg.dialTimeout,
			ReadTimeout:      cfg.readTimeout,
			WriteTimeout:     cfg.writeTimeout,
			PoolSize:         cfg.poolSize,
			MaxRetries:       cfg.maxRetries,
		}), nil
	case redisModeCluster:
		return redis.NewClusterClient(&redis.ClusterOptions{
			Addrs:        cfg.addrs,
			Username:     cfg.username,
			Password:     cfg.password,
			TLSConfig:    cfg.tlsConfig,
			DialTimeout:  cfg.dialTimeout,
			ReadTimeout:  cfg.readTimeout,
			WriteTimeout: cfg.writeTimeout,
			PoolSize:     cfg.poolSize,
			MaxRetries:   cfg.maxRetries,
			MaxRedirects: cfg.maxRedirects,
		}), nil
	default:
		if standaloneOpt != nil {
			return redis.NewClient(standaloneOpt), nil
		}
		addr, _ := defaultHostPort("", defaultRedisPort)
		if len(cfg.addrs) > 0 {
			addr = cfg.addrs[0]
		}
		return redis.NewClient(&redis.Options{
			Addr:      addr,
			Username:  cfg.username,
			Password:  cfg.password,
			DB:        cfg.db,
			TLSConfig: cfg.tlsConfig,
		}), nil
	}
}

func resolveRedisConfigWithCredentials(rawURL string, creds Credentials) (redisParsedConfig, *redis.Options, error) {
	raw := strings.TrimSpace(rawURL)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("REDIS_URL"))
	}
	if raw == "" {
		return resolveRedisFromEnv(creds)
	}

	normalized := normalizeRedisSchemePrefix(raw)
	scheme, rest, hasScheme := strings.Cut(normalized, "://")
	if !hasScheme {
		return redisParsedConfig{}, nil, fmt.Errorf("parsing REDIS_URL: missing scheme in %q", raw)
	}
	scheme = strings.ToLower(strings.TrimSpace(scheme))

	switch scheme {
	case "redis+sentinel", "rediss+sentinel", "redis-sentinel", "rediss-sentinel":
		cfg, err := parseMultiHostURI(scheme, rest, redisModeSentinel, creds)
		return cfg, nil, err
	case "redis+cluster", "rediss+cluster", "redis-cluster", "rediss-cluster":
		cfg, err := parseMultiHostURI(scheme, rest, redisModeCluster, creds)
		return cfg, nil, err
	case "redis", "rediss":
		return resolveStandardRedisURI(scheme, normalized, rest, creds)
	default:
		if _, err := redis.ParseURL(normalized); err != nil {
			return redisParsedConfig{}, nil, fmt.Errorf("parsing REDIS_URL: %w", err)
		}
		return redisParsedConfig{}, nil, fmt.Errorf("parsing REDIS_URL: unsupported scheme %q", scheme)
	}
}

func resolveRedisConfig(rawURL string) (redisParsedConfig, *redis.Options, error) {
	return resolveRedisConfigWithCredentials(rawURL, Credentials{})
}

func normalizeRedisSchemePrefix(raw string) string {
	if len(raw) >= tcpSchemePrefixLen && strings.EqualFold(raw[:tcpSchemePrefixLen], "tcp://") {
		return "redis://" + raw[tcpSchemePrefixLen:]
	}
	return raw
}

func resolveRedisFromEnv(creds Credentials) (redisParsedConfig, *redis.Options, error) {
	masterName := strings.TrimSpace(os.Getenv("REDIS_MASTER_NAME"))
	sentinelAddrs, err := splitNonEmptyAddrs(os.Getenv("REDIS_SENTINEL_ADDRS"), defaultSentinelPort)
	if err != nil {
		return redisParsedConfig{}, nil, fmt.Errorf("parsing REDIS_SENTINEL_ADDRS: %w", err)
	}
	clusterAddrs, err := splitNonEmptyAddrs(os.Getenv("REDIS_CLUSTER_ADDRS"), defaultRedisPort)
	if err != nil {
		return redisParsedConfig{}, nil, fmt.Errorf("parsing REDIS_CLUSTER_ADDRS: %w", err)
	}

	tlsEnabled := parseEnvBool("REDIS_TLS")
	tlsSkipVerify := parseEnvBool("REDIS_TLS_SKIP_VERIFY")

	switch {
	case masterName != "" || len(sentinelAddrs) > 0:
		if masterName == "" {
			return redisParsedConfig{}, nil, errors.New("redis sentinel requires REDIS_MASTER_NAME")
		}
		if len(sentinelAddrs) == 0 {
			return redisParsedConfig{}, nil, errors.New("redis sentinel requires REDIS_SENTINEL_ADDRS")
		}
		db, dbErr := parseEnvInt("REDIS_DB")
		if dbErr != nil {
			return redisParsedConfig{}, nil, dbErr
		}
		cfg, envErr := applyEnvOverrides(redisParsedConfig{
			mode:          redisModeSentinel,
			addrs:         sentinelAddrs,
			masterName:    masterName,
			db:            db,
			tlsEnabled:    tlsEnabled,
			tlsSkipVerify: tlsSkipVerify,
		}, creds)
		if envErr != nil {
			return redisParsedConfig{}, nil, envErr
		}
		return cfg, nil, nil
	case len(clusterAddrs) > 0:
		cfg, envErr := applyEnvOverrides(redisParsedConfig{
			mode:          redisModeCluster,
			addrs:         clusterAddrs,
			tlsEnabled:    tlsEnabled,
			tlsSkipVerify: tlsSkipVerify,
		}, creds)
		if envErr != nil {
			return redisParsedConfig{}, nil, envErr
		}
		return cfg, nil, nil
	default:
		return redisParsedConfig{}, nil, errors.New("REDIS_URL environment variable not set")
	}
}

func resolveStandardRedisURI(scheme, normalized, rest string, creds Credentials) (redisParsedConfig, *redis.Options, error) {
	authority, _, q, err := splitURIAuthorityAndQuery(rest)
	if err != nil {
		return redisParsedConfig{}, nil, fmt.Errorf("parsing REDIS_URL: %w", err)
	}
	userinfoRaw, hostsPart := splitUserinfoAndHosts(authority)
	_, urlPassword := parseUserinfo(userinfoRaw)
	if err := validateRedisURLNoCiphertext(urlPassword, q); err != nil {
		return redisParsedConfig{}, nil, err
	}

	mode, isMultiHost, err := detectMultiHostMode(hostsPart, q)
	if err != nil {
		return redisParsedConfig{}, nil, err
	}
	if isMultiHost {
		cfg, parseErr := parseMultiHostURI(scheme, rest, mode, creds)
		return cfg, nil, parseErr
	}

	opt, err := redis.ParseURL(normalized)
	if err != nil {
		return redisParsedConfig{}, nil, fmt.Errorf("parsing REDIS_URL: %w", err)
	}
	if err := applyStandaloneEnvOverrides(opt, creds); err != nil {
		return redisParsedConfig{}, nil, err
	}
	return redisParsedConfig{mode: redisModeStandalone}, opt, nil
}

func detectMultiHostMode(hostsPart string, q url.Values) (redisMode, bool, error) {
	hasQueryMaster := q.Get("master") != "" || q.Get("master_name") != ""
	masterInQueryOrEnv := hasQueryMaster || strings.TrimSpace(os.Getenv("REDIS_MASTER_NAME")) != ""
	clusterFlag := parseQueryBool(q, "cluster")
	if clusterFlag && hasQueryMaster {
		return 0, false, errors.New("parsing REDIS_URL: cannot combine cluster=true with Sentinel master")
	}
	isMultiHost := strings.Contains(hostsPart, ",") || len(q["addr"]) > 0 || masterInQueryOrEnv || clusterFlag
	if !isMultiHost {
		return 0, false, nil
	}
	if masterInQueryOrEnv && !clusterFlag {
		return redisModeSentinel, true, nil
	}
	return redisModeCluster, true, nil
}

func applyStandaloneEnvOverrides(opt *redis.Options, creds Credentials) error {
	if opt.Username == "" {
		opt.Username = strings.TrimSpace(os.Getenv("REDIS_USERNAME"))
	}
	var passOverride *string
	if creds.HasPassword {
		if creds.PreResolved {
			if opt.Password == "" {
				opt.Password = creds.Password
				return nil
			}
		} else {
			passOverride = &creds.Password
		}
	}
	if err := resolveRedisPasswordSlot(&opt.Password, passOverride, "REDIS_URL password", "REDIS_PASSWORD", creds.SecSecrets); err != nil {
		return err
	}
	if opt.DB == 0 && strings.TrimSpace(os.Getenv("REDIS_DB")) != "" {
		db, err := parseEnvInt("REDIS_DB")
		if err != nil {
			return err
		}
		opt.DB = db
	}
	if parseEnvBool("REDIS_TLS") && opt.TLSConfig == nil {
		opt.TLSConfig = buildRedisTLSConfig(parseEnvBool("REDIS_TLS_SKIP_VERIFY"))
	} else if opt.TLSConfig != nil && parseEnvBool("REDIS_TLS_SKIP_VERIFY") {
		opt.TLSConfig.InsecureSkipVerify = true //#nosec:G402 -- Explicit operator override via REDIS_TLS_SKIP_VERIFY=true
	}
	return nil
}

func parseMultiHostURI(scheme, rest string, mode redisMode, creds Credentials) (redisParsedConfig, error) {
	authority, pathStr, q, err := splitURIAuthorityAndQuery(rest)
	if err != nil {
		return redisParsedConfig{}, fmt.Errorf("parsing REDIS_URL: %w", err)
	}
	userinfoRaw, hostsRaw := splitUserinfoAndHosts(authority)
	username, password := parseUserinfo(userinfoRaw)
	if err := validateRedisURLNoCiphertext(password, q); err != nil {
		return redisParsedConfig{}, err
	}

	defaultPort := defaultRedisPort
	if mode == redisModeSentinel {
		defaultPort = defaultSentinelPort
	}
	addrs, err := parseMultiHostAddrs(hostsRaw, q["addr"], defaultPort)
	if err != nil {
		return redisParsedConfig{}, err
	}

	db, err := resolveDBNumber(pathStr, q)
	if err != nil {
		return redisParsedConfig{}, err
	}
	if mode == redisModeCluster && db != 0 {
		return redisParsedConfig{}, errors.New("parsing REDIS_URL: redis cluster only supports logical DB 0")
	}

	cfg := redisParsedConfig{
		mode:             mode,
		addrs:            addrs,
		username:         username,
		password:         password,
		db:               db,
		masterName:       firstNonEmptyTrimmed(q.Get("master"), q.Get("master_name"), os.Getenv("REDIS_MASTER_NAME")),
		sentinelUsername: firstNonEmptyTrimmed(q.Get("sentinel_username"), os.Getenv("REDIS_SENTINEL_USERNAME")),
		sentinelPassword: firstNonEmptyRaw(q.Get("sentinel_password"), os.Getenv("REDIS_SENTINEL_PASSWORD")),
		tlsEnabled:       strings.HasPrefix(scheme, "rediss") || parseQueryBool(q, "tls") || parseEnvBool("REDIS_TLS"),
		tlsSkipVerify:    parseQueryBool(q, "skip_verify") || parseEnvBool("REDIS_TLS_SKIP_VERIFY"),
	}
	if err := applyMultiHostQueryOptions(&cfg, q); err != nil {
		return redisParsedConfig{}, err
	}

	cfg, err = applyEnvOverrides(cfg, creds)
	if err != nil {
		return redisParsedConfig{}, err
	}
	if cfg.mode == redisModeSentinel && cfg.masterName == "" {
		return redisParsedConfig{}, errors.New("parsing REDIS_URL: redis sentinel requires ?master=<name> or REDIS_MASTER_NAME")
	}
	return cfg, nil
}

func parseMultiHostAddrs(hostsRaw string, addrParams []string, defaultPort string) ([]string, error) {
	addrs, err := splitNonEmptyAddrs(hostsRaw, defaultPort)
	if err != nil {
		return nil, fmt.Errorf("parsing REDIS_URL: %w", err)
	}
	for _, extraAddr := range addrParams {
		extraParsed, extraErr := splitNonEmptyAddrs(extraAddr, defaultPort)
		if extraErr != nil {
			return nil, fmt.Errorf("parsing REDIS_URL addr param: %w", extraErr)
		}
		addrs = append(addrs, extraParsed...)
	}
	if len(addrs) == 0 {
		return nil, errors.New("parsing REDIS_URL: missing redis host address")
	}
	return addrs, nil
}

func applyMultiHostQueryOptions(cfg *redisParsedConfig, q url.Values) error {
	for k := range q {
		if err := applySingleMultiHostQueryParam(cfg, k, q); err != nil {
			return err
		}
	}
	return nil
}

func applySingleMultiHostQueryParam(cfg *redisParsedConfig, k string, q url.Values) error {
	switch k {
	case "master", "master_name", "sentinel_username", "sentinel_password", "addr", "db", "tls", "skip_verify":
		return nil
	case "cluster":
		if cfg.mode == redisModeSentinel && parseQueryBool(q, "cluster") {
			return errors.New("parsing REDIS_URL: cannot combine Sentinel master with cluster=true")
		}
		return nil
	case "route_by_latency", "route_randomly":
		return fmt.Errorf("parsing REDIS_URL: %s is disallowed because OTS sessions require strongly consistent primary reads", k)
	case "dial_timeout", "read_timeout", "write_timeout":
		return applyMultiHostDurationParam(cfg, k, q.Get(k))
	case "pool_size", "max_retries", "max_redirects":
		return applyMultiHostIntParam(cfg, k, q.Get(k))
	default:
		return fmt.Errorf("parsing REDIS_URL: unexpected query option %q", k)
	}
}

func applyMultiHostDurationParam(cfg *redisParsedConfig, key, raw string) error {
	d, err := parsePositiveDurationParam(key, raw)
	if err != nil {
		return err
	}
	switch key {
	case "dial_timeout":
		cfg.dialTimeout = d
	case "read_timeout":
		cfg.readTimeout = d
	case "write_timeout":
		cfg.writeTimeout = d
	}
	return nil
}

func applyMultiHostIntParam(cfg *redisParsedConfig, key, raw string) error {
	if key == "max_redirects" && cfg.mode != redisModeCluster {
		return errors.New("parsing REDIS_URL: max_redirects is only supported in cluster mode")
	}
	v, err := parseNonNegativeIntParam(key, raw)
	if err != nil {
		return err
	}
	switch key {
	case "pool_size":
		cfg.poolSize = v
	case "max_retries":
		cfg.maxRetries = v
	case "max_redirects":
		cfg.maxRedirects = v
	}
	return nil
}

func applyEnvOverrides(cfg redisParsedConfig, creds Credentials) (redisParsedConfig, error) {
	if cfg.username == "" {
		cfg.username = strings.TrimSpace(os.Getenv("REDIS_USERNAME"))
	}
	if cfg.sentinelUsername == "" {
		cfg.sentinelUsername = strings.TrimSpace(os.Getenv("REDIS_SENTINEL_USERNAME"))
	}
	if err := applyMultiHostCredentialSlot(&cfg.password, creds.HasPassword, creds.Password, creds.PreResolved, "REDIS_URL password", "REDIS_PASSWORD", creds.SecSecrets); err != nil {
		return redisParsedConfig{}, err
	}
	if err := applyMultiHostCredentialSlot(&cfg.sentinelPassword, creds.HasSentinelPassword, creds.SentinelPassword, creds.PreResolved, "REDIS_URL sentinel_password", "REDIS_SENTINEL_PASSWORD", creds.SecSecrets); err != nil {
		return redisParsedConfig{}, err
	}
	if (cfg.tlsEnabled || cfg.tlsSkipVerify) && cfg.tlsConfig == nil {
		cfg.tlsConfig = buildRedisTLSConfig(cfg.tlsSkipVerify)
	}
	return cfg, nil
}

func applyMultiHostCredentialSlot(dst *string, hasVal bool, val string, preResolved bool, urlField, envName string, secOpts secsecrets.Options) error { //nolint:revive // Distinguishes empty override vs unset env fallback without copying Credentials twice
	if *dst == "" && hasVal && preResolved {
		*dst = val
		return nil
	}
	var override *string
	if hasVal {
		override = &val
	}
	return resolveRedisPasswordSlot(dst, override, urlField, envName, secOpts)
}

func resolveRedisPasswordSlot(dst, override *string, urlField, envName string, secOpts secsecrets.Options) error {
	if *dst != "" {
		if secOpts.RequireEncrypted && !secsecrets.IsCiphertext(*dst) {
			return fmt.Errorf("%s: %w", urlField, secsecrets.ErrPlaintextSecret)
		}
		return nil
	}
	if override != nil {
		*dst = *override
	} else {
		*dst = os.Getenv(envName)
	}
	if err := secsecrets.ResolveFields(context.Background(), secOpts, []secsecrets.FieldTarget{
		{Name: envName, Value: dst},
	}); err != nil {
		return fmt.Errorf("resolving %s: %w", envName, err)
	}
	return nil
}

func validateRedisURLNoCiphertext(password string, q url.Values) error {
	if secsecrets.IsCiphertext(password) ||
		secsecrets.IsCiphertext(q.Get("password")) ||
		secsecrets.IsCiphertext(q.Get("sentinel_password")) {
		return secsecrets.ErrEncryptedRedisURL
	}
	return nil
}

func splitURIAuthorityAndQuery(rest string) (authority, pathStr string, q url.Values, err error) {
	beforeFrag, _, _ := strings.Cut(rest, "#")
	beforeQ, queryRaw, hasQ := strings.Cut(beforeFrag, "?")
	q = url.Values{}
	if hasQ {
		q, err = url.ParseQuery(queryRaw)
		if err != nil {
			return "", "", nil, fmt.Errorf("parsing query string: %w", err)
		}
	}
	// If userinfo contains '/', split after the last '@' first so standard Base64 ciphertexts
	// inside userinfo aren't mistaken for the path delimiter.
	if atIdx := strings.LastIndex(beforeQ, "@"); atIdx >= 0 {
		hostAndPath := beforeQ[atIdx+1:]
		hosts, p, _ := strings.Cut(hostAndPath, "/")
		return beforeQ[:atIdx+1] + hosts, p, q, nil
	}
	authority, pathStr, _ = strings.Cut(beforeQ, "/")
	return authority, pathStr, q, nil
}

func splitUserinfoAndHosts(authority string) (userinfoRaw, hostsRaw string) {
	if userinfo, hosts, ok := strings.CutLast(authority, "@"); ok {
		return userinfo, hosts
	}
	return "", authority
}

func parseUserinfo(raw string) (username, password string) {
	if raw == "" {
		return "", ""
	}
	u, p, hasPass := strings.Cut(raw, ":")
	if decoded, err := url.PathUnescape(u); err == nil {
		username = decoded
	} else {
		username = u
	}
	if hasPass {
		if decoded, err := url.PathUnescape(p); err == nil {
			password = decoded
		} else {
			password = p
		}
	}
	return username, password
}

func resolveDBNumber(pathStr string, q url.Values) (int, error) {
	dbRaw := strings.TrimSpace(q.Get("db"))
	if dbRaw == "" {
		dbRaw = strings.Trim(pathStr, "/")
	}
	if dbRaw == "" {
		return 0, nil
	}
	db, err := strconv.Atoi(dbRaw)
	if err != nil || db < 0 {
		return 0, fmt.Errorf("parsing REDIS_URL: invalid db index %q", dbRaw)
	}
	return db, nil
}

func splitNonEmptyAddrs(raw, defaultPort string) ([]string, error) {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		addr, err := defaultHostPort(trimmed, defaultPort)
		if err != nil {
			return nil, err
		}
		out = append(out, addr)
	}
	return out, nil
}

func defaultHostPort(addr, defaultPort string) (string, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return net.JoinHostPort("127.0.0.1", defaultPort), nil
	}
	if host, port, err := net.SplitHostPort(trimmed); err == nil {
		if host == "" || port == "" {
			return "", fmt.Errorf("invalid host:port address %q", addr)
		}
		return net.JoinHostPort(host, port), nil
	}
	if strings.HasPrefix(trimmed, "[") || strings.HasSuffix(trimmed, "]") {
		if !strings.HasPrefix(trimmed, "[") || !strings.HasSuffix(trimmed, "]") {
			return "", fmt.Errorf("malformed bracketed IPv6 address %q", addr)
		}
		host := trimmed[1 : len(trimmed)-1]
		if net.ParseIP(host) == nil {
			return "", fmt.Errorf("invalid bracketed host %q", addr)
		}
		return net.JoinHostPort(host, defaultPort), nil
	}
	if strings.Contains(trimmed, ":") {
		if net.ParseIP(trimmed) == nil {
			return "", fmt.Errorf("invalid host:port address %q", addr)
		}
		return net.JoinHostPort(trimmed, defaultPort), nil
	}
	return net.JoinHostPort(trimmed, defaultPort), nil
}

func parsePositiveDurationParam(key, raw string) (time.Duration, error) {
	v := strings.TrimSpace(raw)
	if secs, err := strconv.Atoi(v); err == nil {
		if secs <= 0 {
			return 0, fmt.Errorf("parsing REDIS_URL: invalid %s %q", key, raw)
		}
		return time.Duration(secs) * time.Second, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("parsing REDIS_URL: invalid %s %q", key, raw)
	}
	return d, nil
}

func parseNonNegativeIntParam(key, raw string) (int, error) {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v < 0 {
		return 0, fmt.Errorf("parsing REDIS_URL: invalid %s %q", key, raw)
	}
	return v, nil
}

func parseQueryBool(q url.Values, key string) bool {
	val := strings.TrimSpace(q.Get(key))
	if val == "" {
		return false
	}
	b, err := strconv.ParseBool(val)
	return err == nil && b
}

func parseEnvBool(key string) bool {
	b, err := strconv.ParseBool(strings.TrimSpace(os.Getenv(key)))
	return err == nil && b
}

func parseEnvInt(key string) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return 0, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid %s value %q", key, raw)
	}
	return v, nil
}

func firstNonEmptyTrimmed(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func firstNonEmptyRaw(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func buildRedisTLSConfig(skipVerify bool) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: skipVerify, //#nosec:G402 -- Explicit operator override via ?skip_verify=true or REDIS_TLS_SKIP_VERIFY=true
	}
}
