package e2eprep

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bradfitz/gomemcache/memcache"
	"github.com/go-ldap/ldap/v3"
	"github.com/redis/go-redis/v9"
)

const (
	waitPollInterval    = 500 * time.Millisecond
	waitTotalTimeout    = 90 * time.Second
	totalHashSlots      = 16384
	ldapSearchSizeLimit = 2
	ldapSearchTimeLimit = 5
)

type readinessProbe struct {
	name string
	fn   func(context.Context) error
}

// WaitReady resolves dynamic host ports from docker compose, initializes Redis Cluster slots
// via RESP commands without redis-cli, and polls every container protocol cleanly from Go.
func WaitReady(ctx context.Context, m *Manifest, composeFile, project string) (*Endpoints, error) {
	return WaitReadyProfile(ctx, m, composeFile, project, "all")
}

// WaitReadyProfile resolves ports and probes protocol readiness only for the given compose profile
// ("all", "redis-std", "redis-ha", "redis-cluster", "memcached", "ldap", "authelia", "mailpit").
func WaitReadyProfile(ctx context.Context, m *Manifest, composeFile, project, profile string) (*Endpoints, error) {
	if profile == "" {
		profile = "all"
	}
	if !isSupportedProfile(profile) {
		return nil, fmt.Errorf("unsupported e2e profile %q", profile)
	}

	waitCtx, cancel := context.WithTimeout(ctx, waitTotalTimeout)
	defer cancel()

	ep, err := resolveProfileEndpoints(waitCtx, m, composeFile, project, profile)
	if err != nil {
		return nil, err
	}

	caPool, err := loadCAPool(m.CAFile)
	if err != nil {
		return nil, err
	}

	for _, step := range buildProfileProbes(profile, ep, m, caPool) {
		if err := retryUntilReady(waitCtx, step.name, step.fn); err != nil {
			return nil, err
		}
	}

	raw, err := json.MarshalIndent(ep, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshaling endpoints: %w", err)
	}
	if err := os.WriteFile(filepath.Join(m.Dir, "endpoints.json"), raw, fileModePrivate); err != nil {
		return nil, fmt.Errorf("writing endpoints.json: %w", err)
	}
	return ep, nil
}

func isSupportedProfile(profile string) bool {
	switch profile {
	case "all", "redis-std", "redis-ha", "redis-cluster", "memcached", "ldap", "authelia", "mailpit":
		return true
	default:
		return false
	}
}

func buildProfileProbes(profile string, ep *Endpoints, m *Manifest, caPool *x509.CertPool) []readinessProbe {
	include := func(target string) bool { return profile == "all" || profile == target }
	var probes []readinessProbe
	if include("redis-std") {
		probes = append(probes, readinessProbe{"redis-standalone", func(c context.Context) error {
			return waitRedisPing(c, ep.RedisStandaloneAddr, m.RedisPasswordPlain)
		}})
	}
	if include("redis-ha") {
		probes = append(probes, readinessProbe{"redis-sentinel", func(c context.Context) error {
			return waitRedisSentinel(c, ep.RedisSentinelAddr, m.RedisPasswordPlain)
		}})
	}
	if include("redis-cluster") {
		probes = append(probes, readinessProbe{"redis-cluster", func(c context.Context) error {
			return initAndWaitRedisCluster(c, ep.RedisClusterAddrs, m.RedisPasswordPlain)
		}})
	}
	if include("memcached") {
		probes = append(probes, readinessProbe{"memcached", func(c context.Context) error {
			return waitMemcached(c, ep.MemcachedAddrs)
		}})
	}
	if include("ldap") {
		probes = append(probes,
			readinessProbe{"openldap", func(c context.Context) error {
				return waitOpenLDAP(c, ep.LDAPPrimaryLDAPS, ep.LDAPPrimaryStartTLS, caPool, m)
			}},
		)
	}
	if include("authelia") {
		probes = append(probes, readinessProbe{"authelia", func(c context.Context) error {
			return waitHTTPSHealth(c, ep.AutheliaURL+"/api/health", caPool)
		}})
	}
	if include("mailpit") {
		probes = append(probes, readinessProbe{"mailpit", func(c context.Context) error {
			return waitMailpit(c, ep.MailpitHTTPURL+"/api/v1/info", ep.MailpitSMTPAddr)
		}})
	}
	return probes
}

func resolveProfileEndpoints(ctx context.Context, m *Manifest, composeFile, project, profile string) (*Endpoints, error) {
	ep := &Endpoints{}
	resolvers := []struct {
		profile string
		fn      func() error
	}{
		{"redis-std", func() error { return resolveRedisStdEndpoint(ctx, m, composeFile, project, ep) }},
		{"redis-ha", func() error { assignRedisHAEndpoints(m, ep); return nil }},
		{"redis-cluster", func() error { assignRedisClusterEndpoints(m, ep); return nil }},
		{"memcached", func() error { return resolveMemcachedEndpoints(ctx, m, composeFile, project, ep) }},
		{"ldap", func() error { return resolveLDAPEndpoints(ctx, m, composeFile, project, ep) }},
		{"authelia", func() error { ep.AutheliaURL = m.AutheliaBaseURL; return nil }},
		{"mailpit", func() error { return resolveMailpitEndpoints(ctx, m, composeFile, project, ep) }},
	}
	for _, r := range resolvers {
		if profile == "all" || profile == r.profile {
			if err := r.fn(); err != nil {
				return nil, err
			}
		}
	}
	return ep, nil
}

func resolveRedisStdEndpoint(ctx context.Context, m *Manifest, composeFile, project string, ep *Endpoints) error {
	addr, err := resolveComposePort(ctx, m.OTSE2EEnvFile, composeFile, project, "redis-standalone", portRedis)
	if err != nil {
		return err
	}
	ep.RedisStandaloneAddr = addr
	return nil
}

func assignRedisHAEndpoints(m *Manifest, ep *Endpoints) {
	ep.RedisMasterAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(m.RedisMasterPort))
	ep.RedisReplicaAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(m.RedisReplicaPort))
	ep.RedisSentinelAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(m.RedisSentinelPort))
}

func assignRedisClusterEndpoints(m *Manifest, ep *Endpoints) {
	ep.RedisClusterAddrs = []string{
		net.JoinHostPort("127.0.0.1", strconv.Itoa(m.RedisClusterPorts[0])),
		net.JoinHostPort("127.0.0.1", strconv.Itoa(m.RedisClusterPorts[1])),
		net.JoinHostPort("127.0.0.1", strconv.Itoa(m.RedisClusterPorts[2])),
	}
}

func resolveMemcachedEndpoints(ctx context.Context, m *Manifest, composeFile, project string, ep *Endpoints) error {
	mem1, err := resolveComposePort(ctx, m.OTSE2EEnvFile, composeFile, project, "memcached", portMemcached)
	if err != nil {
		return err
	}
	mem2, err := resolveComposePort(ctx, m.OTSE2EEnvFile, composeFile, project, "memcached", portMemcached+1)
	if err != nil {
		return err
	}
	ep.MemcachedAddrs = []string{mem1, mem2}
	return nil
}

func resolveLDAPEndpoints(ctx context.Context, m *Manifest, composeFile, project string, ep *Endpoints) error {
	ldapTLS, err := resolveComposePort(ctx, m.OTSE2EEnvFile, composeFile, project, "openldap", portLDAPS)
	if err != nil {
		return err
	}
	ldapPlain, err := resolveComposePort(ctx, m.OTSE2EEnvFile, composeFile, project, "openldap", portLDAP)
	if err != nil {
		return err
	}
	ep.LDAPPrimaryLDAPS = "ldaps://" + ldapTLS
	ep.LDAPPrimaryStartTLS = "ldap://" + ldapPlain
	ep.LDAPSecondLDAPS = "ldaps://" + ldapTLS
	ep.LDAPSecondStartTLS = "ldap://" + ldapPlain
	return nil
}

func resolveMailpitEndpoints(ctx context.Context, m *Manifest, composeFile, project string, ep *Endpoints) error {
	mailSMTP, err := resolveComposePort(ctx, m.OTSE2EEnvFile, composeFile, project, "mailpit", portMailpitSMTP)
	if err != nil {
		return err
	}
	mailHTTP, err := resolveComposePort(ctx, m.OTSE2EEnvFile, composeFile, project, "mailpit", portMailpitHTTP)
	if err != nil {
		return err
	}
	ep.MailpitSMTPAddr = mailSMTP
	ep.MailpitHTTPURL = "http://" + mailHTTP
	return nil
}

func resolveComposePort(ctx context.Context, envFile, composeFile, project, service string, containerPort int) (string, error) {
	args := []string{
		"compose", "--env-file", envFile, "-f", composeFile, "-p", project,
		"port", service, strconv.Itoa(containerPort),
	}
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() //#nosec G204 -- Controlled local compose command
	if err != nil {
		return "", fmt.Errorf("docker compose port %s %d: %w (%s)", service, containerPort, err, strings.TrimSpace(string(out)))
	}
	line := strings.TrimSpace(strings.Split(strings.TrimSpace(string(out)), "\n")[0])
	if _, _, splitErr := net.SplitHostPort(line); splitErr != nil {
		return "", fmt.Errorf("invalid compose port output %q for %s:%d: %w", line, service, containerPort, splitErr)
	}
	return line, nil
}

func retryUntilReady(ctx context.Context, name string, probe func(context.Context) error) error {
	var lastErr error
	ticker := time.NewTicker(waitPollInterval)
	defer ticker.Stop()

	for {
		lastErr = probe(ctx)
		if lastErr == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("readiness check %s timed out (%v): %w", name, ctx.Err(), lastErr)
		case <-ticker.C:
		}
	}
}

func loadCAPool(caFile string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(filepath.Clean(caFile)) //#nosec G304 -- Path generated by e2eprep
	if err != nil {
		return nil, fmt.Errorf("reading CA file %s: %w", caFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no valid CA certificates in %s", caFile)
	}
	return pool, nil
}

func waitRedisPing(ctx context.Context, addr, pass string) error {
	cli := redis.NewClient(&redis.Options{Addr: addr, Password: pass})
	defer func() { _ = cli.Close() }()
	if err := cli.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("redis ping %s: %w", addr, err)
	}
	return nil
}

func waitRedisSentinel(ctx context.Context, sentinelAddr, pass string) error {
	sc := redis.NewSentinelClient(&redis.Options{Addr: sentinelAddr, Password: pass})
	defer func() { _ = sc.Close() }()
	addrSlice, err := sc.GetMasterAddrByName(ctx, "ots-master").Result()
	if err != nil || len(addrSlice) < 2 {
		return fmt.Errorf("sentinel get-master-addr-by-name: %w", err)
	}
	replicas, rErr := sc.Replicas(ctx, "ots-master").Result()
	if rErr != nil {
		return fmt.Errorf("sentinel replicas ots-master: %w", rErr)
	}
	if len(replicas) == 0 {
		return fmt.Errorf("sentinel has not discovered replica yet for ots-master")
	}
	return waitRedisPing(ctx, net.JoinHostPort(addrSlice[0], addrSlice[1]), pass)
}

func initAndWaitRedisCluster(ctx context.Context, addrs []string, pass string) error {
	clients := make([]*redis.Client, 0, len(addrs))
	for _, a := range addrs {
		c := redis.NewClient(&redis.Options{Addr: a, Password: pass})
		clients = append(clients, c)
		if err := c.Ping(ctx).Err(); err != nil {
			closeRedisClients(clients)
			return fmt.Errorf("redis cluster ping %s: %w", a, err)
		}
	}
	defer closeRedisClients(clients)

	info, err := clients[0].ClusterInfo(ctx).Result()
	if err != nil {
		return fmt.Errorf("redis cluster info: %w", err)
	}
	if !strings.Contains(info, "cluster_state:ok") {
		if err := assignClusterSlots(ctx, clients, addrs); err != nil {
			return err
		}
		info, err = clients[0].ClusterInfo(ctx).Result()
		if err != nil || !strings.Contains(info, "cluster_state:ok") {
			return fmt.Errorf("cluster not ok yet (%s): %w", info, err)
		}
	}
	return nil
}

func assignClusterSlots(ctx context.Context, clients []*redis.Client, addrs []string) error {
	for i := 1; i < len(addrs); i++ {
		host, portStr, splitErr := net.SplitHostPort(addrs[i])
		if splitErr != nil {
			return fmt.Errorf("parsing cluster addr %q: %w", addrs[i], splitErr)
		}
		if err := clients[0].ClusterMeet(ctx, host, portStr).Err(); err != nil {
			return fmt.Errorf("cluster meet %s: %w", addrs[i], err)
		}
	}
	perNode := totalHashSlots / len(clients)
	for idx, c := range clients {
		myID, err := c.ClusterMyID(ctx).Result()
		if err == nil && nodeOwnsAnySlot(ctx, c, myID) {
			continue
		}
		startSlot := idx * perNode
		endSlot := (idx+1)*perNode - 1
		if idx == len(clients)-1 {
			endSlot = totalHashSlots - 1
		}
		slots := make([]int, 0, endSlot-startSlot+1)
		for s := startSlot; s <= endSlot; s++ {
			slots = append(slots, s)
		}
		if err := c.ClusterAddSlots(ctx, slots...).Err(); err != nil && !strings.Contains(err.Error(), "already busy") {
			return fmt.Errorf("cluster addslots node %d: %w", idx, err)
		}
	}
	return nil
}

func nodeOwnsAnySlot(ctx context.Context, c *redis.Client, myID string) bool {
	if myID == "" {
		return false
	}
	shards, err := c.ClusterShards(ctx).Result()
	if err != nil {
		return false
	}
	for _, sh := range shards {
		if len(sh.Slots) == 0 {
			continue
		}
		for _, n := range sh.Nodes {
			if n.ID == myID {
				return true
			}
		}
	}
	return false
}

func closeRedisClients(clients []*redis.Client) {
	for _, c := range clients {
		_ = c.Close()
	}
}

func waitMemcached(_ context.Context, addrs []string) error {
	mc := memcache.New(addrs...)
	mc.Timeout = 2 * time.Second
	if err := mc.Ping(); err != nil {
		return fmt.Errorf("memcached ping %v: %w", addrs, err)
	}
	return nil
}

func waitOpenLDAP(_ context.Context, ldapsURL, startTLSURL string, caPool *x509.CertPool, m *Manifest) error {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "127.0.0.1", RootCAs: caPool}

	connTLS, err := ldap.DialURL(ldapsURL, ldap.DialWithTLSConfig(tlsCfg))
	if err != nil {
		return fmt.Errorf("ldaps dial %s: %w", ldapsURL, err)
	}
	if err := connTLS.Bind(m.LDAPBindDN, m.LDAPBindPasswordPlain); err != nil {
		_ = connTLS.Close()
		return fmt.Errorf("ldaps bind %s: %w", ldapsURL, err)
	}
	res, searchErr := connTLS.Search(ldap.NewSearchRequest(
		m.LDAPBaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		ldapSearchSizeLimit, ldapSearchTimeLimit, false,
		"(uid=user2)",
		[]string{"uid", "memberOf"},
		nil,
	))
	_ = connTLS.Close()
	if searchErr != nil {
		return fmt.Errorf("ldaps search user2 on %s: %w", ldapsURL, searchErr)
	}
	entries := 0
	if res != nil {
		entries = len(res.Entries)
	}
	if res == nil || entries != 1 || len(res.Entries[0].GetAttributeValues("memberOf")) == 0 {
		return fmt.Errorf("ldaps bootstrap user2/memberOf not ready on %s (entries=%d)", ldapsURL, entries)
	}

	connST, err := ldap.DialURL(startTLSURL)
	if err != nil {
		return fmt.Errorf("ldap starttls dial %s: %w", startTLSURL, err)
	}
	defer func() { _ = connST.Close() }()
	if err := connST.StartTLS(tlsCfg); err != nil {
		return fmt.Errorf("ldap starttls upgrade %s: %w", startTLSURL, err)
	}
	if err := connST.Bind(m.LDAPBindDN, m.LDAPBindPasswordPlain); err != nil {
		return fmt.Errorf("ldap starttls bind %s: %w", startTLSURL, err)
	}
	return nil
}

func waitHTTPSHealth(ctx context.Context, urlStr string, caPool *x509.CertPool) error {
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: caPool},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return fmt.Errorf("creating health request %s: %w", urlStr, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("querying health %s: %w", urlStr, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d from %s", resp.StatusCode, urlStr)
	}
	return nil
}

func waitMailpit(ctx context.Context, httpURL, smtpAddr string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, httpURL, nil)
	if err != nil {
		return fmt.Errorf("creating mailpit request %s: %w", httpURL, err)
	}
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("querying mailpit %s: %w", httpURL, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("mailpit HTTP status %d", resp.StatusCode)
	}
	conn, dialErr := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", smtpAddr)
	if dialErr != nil {
		return fmt.Errorf("dialing mailpit smtp %s: %w", smtpAddr, dialErr)
	}
	if err := conn.Close(); err != nil {
		return fmt.Errorf("closing mailpit probe conn: %w", err)
	}
	return nil
}
