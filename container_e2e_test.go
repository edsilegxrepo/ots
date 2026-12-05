//go:build container_e2e

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/edsilegxrepo/ots/pkg/audit"
	"github.com/edsilegxrepo/ots/pkg/auth"
	"github.com/edsilegxrepo/ots/pkg/e2eprep"
	"github.com/edsilegxrepo/ots/pkg/notify"
	"github.com/edsilegxrepo/ots/pkg/storage"
	"github.com/edsilegxrepo/ots/pkg/storage/factory"
	"github.com/edsilegxrepo/ots/pkg/storage/memcached"
	"github.com/edsilegxrepo/ots/pkg/storage/memory"
	redisstore "github.com/edsilegxrepo/ots/pkg/storage/redis"
)

const (
	clusterSampleSecrets = 12
	casRaceWorkers       = 4
	minMailpitEmails     = 3
)

func mustNewReq(t *testing.T, method, target string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, target, body)
	require.NoError(t, err)
	return req
}

func mustReadBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return string(raw)
}

func resolveContainerRedisCreds(t *testing.T, m *e2eprep.Manifest, storageType string) redisstore.Credentials {
	t.Helper()
	prevCfg := cfg
	t.Cleanup(func() { cfg = prevCfg })
	cfg = serverConfig{
		MasterKeyFile: m.MasterKeyFile,
		StorageType:   storageType,
	}
	t.Setenv("REDIS_PASSWORD", m.RedisPasswordEnc)
	t.Setenv("REDIS_SENTINEL_PASSWORD", m.RedisPasswordEnc)

	resolved, exitCode, err := resolveStartupSecrets(cfg)
	require.NoError(t, err)
	require.Equal(t, ExitSuccess, exitCode)
	assert.Equal(t, m.RedisPasswordPlain, resolved.redisCreds.Password)
	assert.Equal(t, m.RedisPasswordPlain, resolved.redisCreds.SentinelPassword)
	assert.Equal(t, m.RedisPasswordEnc, os.Getenv("REDIS_PASSWORD"))
	return resolved.redisCreds
}

func TestContainerRedisStandaloneE2E(t *testing.T) {
	m, ep := e2eprep.RequireContainerE2EEnv(t)
	storageURL := "redis://" + ep.RedisStandaloneAddr + "/0"
	creds := resolveContainerRedisCreds(t, m, storageURL)

	stdStore, err := factory.CreateStorageEngineWithRedisCredentials(storageURL, creds)
	require.NoError(t, err)
	t.Cleanup(func() {
		if closer, ok := stdStore.(io.Closer); ok {
			_ = closer.Close()
		}
	})

	id, err := stdStore.Create([]byte("redis-std-payload"), time.Minute, 1)
	require.NoError(t, err)
	cnt, cErr := stdStore.Count()
	require.NoError(t, cErr)
	assert.Equal(t, int64(1), cnt)

	got, left, err := stdStore.ReadAndDestroy(id)
	require.NoError(t, err)
	assert.Zero(t, left)
	assert.Equal(t, []byte("redis-std-payload"), got)
	_, _, err = stdStore.ReadAndDestroy(id)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	sessStore := auth.NewSessionStoreForStorage(stdStore, time.Minute)
	defer func() { _ = sessStore.Close() }()
	tok, err := sessStore.Create(&auth.UserIdentity{Username: "user2", Provider: "ldap"})
	require.NoError(t, err)
	loadedID, getErr := sessStore.Get(tok)
	require.NoError(t, getErr)
	assert.Equal(t, "user2", loadedID.Username)
	require.NoError(t, sessStore.Delete(tok))

	verifyRedisOIDCTxStoreRoundTrip(t, stdStore)

	rcptStore := notify.NewReceiptStoreForStorage(stdStore)
	defer func() { _ = rcptStore.Close() }()
	require.NoError(t, rcptStore.Save(notify.ReceiptRecord{
		SecretHash:     "hash-std",
		SecretIDPrefix: "prefix",
		Status:         notify.ReceiptStatusUnread,
	}, time.Minute))
	_, ok, rErr := rcptStore.Get("hash-std")
	require.NoError(t, rErr)
	assert.True(t, ok)

	hashTarget, err := stdStore.Create([]byte("purge-by-hash-me"), time.Minute, 1)
	require.NoError(t, err)
	hp, isHP := stdStore.(storage.HashPurger)
	require.True(t, isHP)
	purgedBytes, hErr := hp.PurgeByHash(audit.HashResourceID(hashTarget))
	require.NoError(t, hErr)
	assert.Equal(t, []byte("purge-by-hash-me"), purgedBytes)
	_, _, err = stdStore.ReadAndDestroy(hashTarget)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)
}

func verifyRedisOIDCTxStoreRoundTrip(t *testing.T, store storage.Storage) {
	t.Helper()
	var discSrv *httptest.Server
	discSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q}`,
				discSrv.URL, discSrv.URL+"/auth", discSrv.URL+"/token", discSrv.URL+"/jwks")
		case "/token":
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		case "/jwks":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"keys":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(discSrv.Close)

	oa, err := auth.NewOIDCAuthenticator(t.Context(), auth.OIDCConfig{
		Enabled:     true,
		Issuer:      discSrv.URL,
		ClientID:    "redis-tx-probe",
		RedirectURL: "http://127.0.0.1/cb",
	})
	require.NoError(t, err)
	txStore := auth.NewOIDCTxStoreForStorage(store)
	require.NotNil(t, txStore)
	oa.SetTxStore(txStore)
	defer func() { _ = oa.Close() }()

	txID, authURL, err := oa.BeginAuth("http://127.0.0.1/cb")
	require.NoError(t, err)
	parsedAuth, err := url.Parse(authURL)
	require.NoError(t, err)
	state := parsedAuth.Query().Get("state")

	cbURL := "http://127.0.0.1/cb?code=fake-code&state=" + url.QueryEscape(state)
	_, firstErr := oa.CompleteCallback(mustNewReq(t, http.MethodGet, cbURL, nil), txID)
	require.Error(t, firstErr)
	assert.Contains(t, firstErr.Error(), "exchanging OIDC authorization code")

	// Second consume with identical txID proves atomic GETDEL removed the transaction from real Redis.
	_, replayErr := oa.CompleteCallback(mustNewReq(t, http.MethodGet, cbURL, nil), txID)
	require.ErrorIs(t, replayErr, auth.ErrInvalidCredentials)
	assert.NotContains(t, replayErr.Error(), "exchanging OIDC authorization code")
}

func TestContainerRedisSentinelHAE2E(t *testing.T) {
	m, ep := e2eprep.RequireContainerE2EEnv(t)
	storageURL := "redis+sentinel://" + ep.RedisSentinelAddr + "/0?master=ots-master"
	creds := resolveContainerRedisCreds(t, m, storageURL)

	sentStore, err := factory.CreateStorageEngineWithRedisCredentials(storageURL, creds)
	require.NoError(t, err)
	t.Cleanup(func() {
		if closer, ok := sentStore.(io.Closer); ok {
			_ = closer.Close()
		}
	})

	sid, err := sentStore.Create([]byte("sentinel-pre-failover"), time.Minute, 1)
	require.NoError(t, err)

	rawMaster := redis.NewClient(&redis.Options{Addr: ep.RedisMasterAddr, Password: creds.Password})
	defer func() { _ = rawMaster.Close() }()
	acked, waitErr := rawMaster.Wait(t.Context(), 1, 5*time.Second).Result()
	require.NoError(t, waitErr)
	require.GreaterOrEqual(t, acked, int64(1))

	sc := redis.NewSentinelClient(&redis.Options{Addr: ep.RedisSentinelAddr, Password: creds.SentinelPassword})
	defer func() { _ = sc.Close() }()
	rawSent := redis.NewClient(&redis.Options{Addr: ep.RedisSentinelAddr, Password: creds.SentinelPassword})
	defer func() { _ = rawSent.Close() }()
	require.NoError(t, rawSent.Do(t.Context(), "SENTINEL", "FAILOVER", "ots-master").Err())
	require.Eventually(t, func() bool {
		addr, qErr := sc.GetMasterAddrByName(t.Context(), "ots-master").Result()
		return qErr == nil && len(addr) == 2 && net.JoinHostPort(addr[0], addr[1]) == ep.RedisReplicaAddr
	}, 20*time.Second, 250*time.Millisecond)

	sGot, sLeft, err := sentStore.ReadAndDestroy(sid)
	require.NoError(t, err)
	assert.Zero(t, sLeft)
	assert.Equal(t, []byte("sentinel-pre-failover"), sGot)
}

func TestContainerRedisClusterE2E(t *testing.T) {
	m, ep := e2eprep.RequireContainerE2EEnv(t)
	storageURL := "redis+cluster://" + strings.Join(ep.RedisClusterAddrs, ",")
	creds := resolveContainerRedisCreds(t, m, storageURL)

	clusterStore, err := factory.CreateStorageEngineWithRedisCredentials(storageURL, creds)
	require.NoError(t, err)
	t.Cleanup(func() {
		if closer, ok := clusterStore.(io.Closer); ok {
			_ = closer.Close()
		}
	})

	ids := make([]string, 0, clusterSampleSecrets)
	for range clusterSampleSecrets {
		cid, cErr := clusterStore.Create([]byte("cluster-shard-blob"), time.Minute, 1)
		require.NoError(t, cErr)
		ids = append(ids, cid)
	}

	cnt, err := clusterStore.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(clusterSampleSecrets), cnt)

	hp, isHP := clusterStore.(storage.HashPurger)
	require.True(t, isHP)
	purged, err := hp.PurgeByHash(audit.HashResourceID(ids[0]))
	require.NoError(t, err)
	assert.Equal(t, []byte("cluster-shard-blob"), purged)

	for _, cid := range ids[1:] {
		cg, rem, rErr := clusterStore.ReadAndDestroy(cid)
		require.NoError(t, rErr)
		assert.Zero(t, rem)
		assert.Equal(t, []byte("cluster-shard-blob"), cg)
	}
	cntAfter, err := clusterStore.Count()
	require.NoError(t, err)
	assert.Zero(t, cntAfter)
}

func TestContainerDualMemcachedE2E(t *testing.T) {
	_, ep := e2eprep.RequireContainerE2EEnv(t)

	mcStore, err := memcached.New("memcached://" + strings.Join(ep.MemcachedAddrs, ","))
	require.NoError(t, err)
	t.Cleanup(func() { _ = mcStore.Close() })
	require.NoError(t, mcStore.Ping())

	// Concurrent CAS multi-read contention & >30-day TTL flags
	const casTTL = 31 * 24 * time.Hour
	id, err := mcStore.Create([]byte("mc-multi"), casTTL, 2)
	require.NoError(t, err)

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		wins    int
		notFnd  int
		payload [][]byte
	)
	for range casRaceWorkers {
		wg.Go(func() {
			p, _, rErr := mcStore.ReadAndDestroy(id)
			mu.Lock()
			defer mu.Unlock()
			switch rErr {
			case nil:
				wins++
				payload = append(payload, p)
			case storage.ErrSecretNotFound:
				notFnd++
			default:
				assert.NoError(t, rErr)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, 2, wins)
	assert.Equal(t, casRaceWorkers-2, notFnd)
	for _, p := range payload {
		assert.Equal(t, []byte("mc-multi"), p)
	}

	// Purge by secret_id succeeds via IAM admin API (200), whereas hash-only purge returns 501.
	usersPath := filepath.Join(t.TempDir(), "users.yaml")
	la, err := auth.NewLocalAuthenticator(usersPath)
	require.NoError(t, err)
	require.NoError(t, la.AddUser(auth.UserRecord{Username: "mc-admin", Provider: "forwardauth", Groups: []string{"OTS-Admins"}}))
	require.NoError(t, la.SaveUsers())
	am, err := auth.NewAuthMiddleware(auth.IAMConfig{
		Enabled:            true,
		Connector:          "forwardauth",
		UsersFilePath:      usersPath,
		ProtectedEndpoints: []string{"/api/admin"},
		Policy: auth.IAMPolicy{
			DefaultPolicy: "deny",
			AllowedGroups: []string{"OTS-Creators", "OTS-Admins"},
			AdminGroups:   []string{"OTS-Admins"},
		},
		Connectors: auth.IAMConnectors{
			ForwardAuth: auth.ForwardAuthConfig{Enabled: true, TrustedProxies: []string{"127.0.0.1"}},
		},
	}, la)
	require.NoError(t, err)
	t.Cleanup(func() { _ = am.Close() })

	api := NewAPI(mcStore, testCollector)
	api.SetAuthMiddleware(am)
	srv := httptest.NewServer(am.Handler(http.HandlerFunc(api.handleAdminPurge)))
	t.Cleanup(srv.Close)

	pid, err := mcStore.Create([]byte("mc-purge"), time.Minute, 1)
	require.NoError(t, err)
	reqID := mustNewReq(t, http.MethodPost, srv.URL+"/api/admin/purge", bytes.NewBufferString(`{"secret_id":`+strconv.Quote(pid)+`}`))
	reqID.Header.Set("Content-Type", "application/json")
	reqID.Header.Set("Remote-User", "mc-admin")
	reqID.Header.Set("Remote-Groups", "OTS-Admins")
	respID, err := http.DefaultClient.Do(reqID)
	require.NoError(t, err)
	_ = respID.Body.Close()
	assert.Equal(t, http.StatusOK, respID.StatusCode)

	_, _, goneErr := mcStore.ReadAndDestroy(pid)
	require.ErrorIs(t, goneErr, storage.ErrSecretNotFound)

	reqHash := mustNewReq(t, http.MethodPost, srv.URL+"/api/admin/purge", bytes.NewBufferString(`{"redis_key_hash":"`+strings.Repeat("a", 64)+`"}`))
	reqHash.Header.Set("Content-Type", "application/json")
	reqHash.Header.Set("Remote-User", "mc-admin")
	reqHash.Header.Set("Remote-Groups", "OTS-Admins")
	respHash, err := http.DefaultClient.Do(reqHash)
	require.NoError(t, err)
	_ = respHash.Body.Close()
	assert.Equal(t, http.StatusNotImplemented, respHash.StatusCode)
}

func TestContainerDualOpenLDAPLDAPSAndStartTLSE2E(t *testing.T) {
	m, ep := e2eprep.RequireContainerE2EEnv(t)

	iamPath := filepath.Join(t.TempDir(), "iam-ldap.yaml")
	usersPath := filepath.Join(t.TempDir(), "users.yaml")
	iamRaw := fmt.Sprintf("enabled: true\nconnector: ldap\nusersFilePath: %q\nprotectedEndpoints: [\"/api/create/raw\"]\npolicy:\n  defaultPolicy: deny\n  allowedGroups: [\"OTS-Creators\"]\nconnectors:\n  ldap:\n    enabled: true\n    urls: [%q]\n    caFile: %q\n    bindDn: %q\n    bindPassword: %q\n    userBaseDn: %q\n    userFilter: \"(uid=%%s)\"\n",
		usersPath, ep.LDAPPrimaryLDAPS, m.CAFile, m.LDAPBindDN, m.LDAPBindPasswordEnc, m.LDAPBaseDN)
	require.NoError(t, os.WriteFile(iamPath, []byte(iamRaw), 0o600))

	laLocal, err := auth.NewLocalAuthenticator(usersPath)
	require.NoError(t, err)
	require.NoError(t, laLocal.AddUser(auth.UserRecord{Username: "user2", Provider: "ldap", Groups: []string{"OTS-Creators"}}))
	require.NoError(t, laLocal.SaveUsers())

	prevCfg := cfg
	t.Cleanup(func() { cfg = prevCfg })
	cfg = serverConfig{MasterKeyFile: m.MasterKeyFile, IAMConfigFile: iamPath}
	resolved, exitCode, err := resolveStartupSecrets(cfg)
	require.NoError(t, err)
	require.Equal(t, ExitSuccess, exitCode)
	require.NotNil(t, resolved.iamCfg)
	assert.Empty(t, resolved.iamCfg.Connectors.LDAP.BindPassword)
	assert.Equal(t, []byte(m.LDAPBindPasswordPlain), resolved.iamCfg.Connectors.LDAP.BindPasswordBytes)

	deadLn, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	deadURL := "ldaps://" + deadLn.Addr().String()
	_ = deadLn.Close()

	// 1. Real LDAPS failover from unreachable dead node to OpenLDAP LDAPS with CA verification & encrypted BindPassword.
	var logBuf bytes.Buffer
	ldapLogger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	laLDAPS, err := auth.NewLDAPAuthenticator(auth.LDAPConfig{
		Enabled:           true,
		URLs:              []string{deadURL, ep.LDAPPrimaryLDAPS},
		CAFile:            m.CAFile,
		BindDN:            m.LDAPBindDN,
		BindPasswordBytes: slices.Clone(resolved.iamCfg.Connectors.LDAP.BindPasswordBytes),
		UserBaseDN:        m.LDAPBaseDN,
		UserFilter:        "(uid=%s)",
	}, ldapLogger)
	require.NoError(t, err)
	defer func() { _ = laLDAPS.Close() }()

	id, err := laLDAPS.AuthenticateCredentials(t.Context(), "user2", m.LDAPUserPassword)
	require.NoError(t, err)
	assert.Equal(t, "user2", id.Username)
	assert.Contains(t, id.Groups, "OTS-Admins")
	assert.Contains(t, id.Groups, "OTS-Creators")

	// ResultCode 49 on first endpoint aborts immediately without failing over to deadURL.
	var noRetryLogs bytes.Buffer
	laNoRetry, err := auth.NewLDAPAuthenticator(auth.LDAPConfig{
		Enabled:           true,
		URLs:              []string{ep.LDAPPrimaryLDAPS, deadURL},
		CAFile:            m.CAFile,
		BindDN:            m.LDAPBindDN,
		BindPasswordBytes: slices.Clone(resolved.iamCfg.Connectors.LDAP.BindPasswordBytes),
		UserBaseDN:        m.LDAPBaseDN,
		UserFilter:        "(uid=%s)",
	}, slog.New(slog.NewTextHandler(&noRetryLogs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	require.NoError(t, err)
	defer func() { _ = laNoRetry.Close() }()
	_, badErr := laNoRetry.AuthenticateCredentials(t.Context(), "user2", "WrongPass!")
	require.ErrorIs(t, badErr, auth.ErrInvalidCredentials)
	assert.NotContains(t, noRetryLogs.String(), deadURL)

	_, injErr := laLDAPS.AuthenticateCredentials(t.Context(), "user2)(|(uid=*))", m.LDAPUserPassword)
	require.ErrorIs(t, injErr, auth.ErrInvalidCredentials)

	// 2. Real StartTLS on OpenLDAP port 389 & cleartext ldap:// rejection
	laStartTLS, err := auth.NewLDAPAuthenticator(auth.LDAPConfig{
		Enabled:           true,
		URLs:              []string{ep.LDAPPrimaryStartTLS},
		StartTLS:          true,
		CAFile:            m.CAFile,
		BindDN:            m.LDAPBindDN,
		BindPasswordBytes: slices.Clone(resolved.iamCfg.Connectors.LDAP.BindPasswordBytes),
		UserBaseDN:        m.LDAPBaseDN,
		UserFilter:        "(uid=%s)",
	}, nil)
	require.NoError(t, err)
	defer func() { _ = laStartTLS.Close() }()

	idST, err := laStartTLS.AuthenticateCredentials(t.Context(), "user2", m.LDAPUserPassword)
	require.NoError(t, err)
	assert.Contains(t, idST.Groups, "OTS-Creators")

	_, plainErr := auth.NewLDAPAuthenticator(auth.LDAPConfig{
		Enabled:    true,
		URLs:       []string{ep.LDAPPrimaryStartTLS},
		StartTLS:   false,
		UserBaseDN: m.LDAPBaseDN,
	}, nil)
	require.Error(t, plainErr)

	verifyLDAPHTTPLoginFlow(t, m, resolved.iamCfg, laLocal)
}

func verifyLDAPHTTPLoginFlow(t *testing.T, m *e2eprep.Manifest, iamCfg *auth.IAMConfig, laLocal *auth.LocalAuthenticator) {
	t.Helper()
	am, err := auth.NewAuthMiddleware(*iamCfg, laLocal)
	require.NoError(t, err)
	t.Cleanup(func() { _ = am.Close() })
	api := NewAPI(memory.New(), testCollector)
	api.SetAuthMiddleware(am)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auth/login", am.HandleLogin)
	mux.Handle("POST /api/create/raw", am.Handler(http.HandlerFunc(api.handleCreateRaw)))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar}
	loginReq := mustNewReq(t, http.MethodPost, srv.URL+"/api/auth/login",
		bytes.NewBufferString(fmt.Sprintf(`{"username":"user2","password":%s}`, strconv.Quote(m.LDAPUserPassword))))
	loginReq.Header.Set("Content-Type", "application/json")
	loginResp, err := cli.Do(loginReq)
	require.NoError(t, err)
	_ = loginResp.Body.Close()
	require.Equal(t, http.StatusOK, loginResp.StatusCode)

	createReq := mustNewReq(t, http.MethodPost, srv.URL+"/api/create/raw", strings.NewReader("ldap-http-ok"))
	createReq.Header.Set("Origin", srv.URL)
	createResp, err := cli.Do(createReq)
	require.NoError(t, err)
	_ = createResp.Body.Close()
	assert.Equal(t, http.StatusCreated, createResp.StatusCode)
}

func prepareAutheliaIAMMiddleware(t *testing.T, m *e2eprep.Manifest, ep *e2eprep.Endpoints) *auth.AuthMiddleware {
	t.Helper()
	usersPath := filepath.Join(t.TempDir(), "users.yaml")
	la, err := auth.NewLocalAuthenticator(usersPath)
	require.NoError(t, err)
	require.NoError(t, la.AddUser(auth.UserRecord{Username: "user3", Provider: "oidc", Groups: []string{"OTS-Creators"}}))
	require.NoError(t, la.AddUser(auth.UserRecord{Username: "user4", Provider: "forwardauth", Groups: []string{"OTS-Creators"}}))
	require.NoError(t, la.SaveUsers())

	iamPath := filepath.Join(t.TempDir(), "iam-oidc.yaml")
	iamRaw := fmt.Sprintf("enabled: true\nconnector: multi\nusersFilePath: %q\nprotectedEndpoints: [\"/api/create\", \"/api/create/raw\"]\npolicy:\n  defaultPolicy: deny\n  allowedGroups: [\"OTS-Creators\"]\nconnectors:\n  oidc:\n    enabled: true\n    issuer: %q\n    clientId: %q\n    clientSecret: %q\n    redirectUrl: %q\n    scopes: [\"openid\", \"profile\", \"email\", \"groups\"]\n  forwardauth:\n    enabled: true\n    trustedProxies: [\"127.0.0.1\"]\n",
		usersPath, ep.AutheliaURL, m.OIDCClientID, m.OIDCClientSecretEnc, m.OTSCallbackURL)
	require.NoError(t, os.WriteFile(iamPath, []byte(iamRaw), 0o600))

	prevCfg := cfg
	t.Cleanup(func() { cfg = prevCfg })
	cfg = serverConfig{MasterKeyFile: m.MasterKeyFile, IAMConfigFile: iamPath}
	resolved, exitCode, err := resolveStartupSecrets(cfg)
	require.NoError(t, err)
	require.Equal(t, ExitSuccess, exitCode)
	require.NotNil(t, resolved.iamCfg)
	assert.Equal(t, m.OIDCClientSecretPlain, resolved.iamCfg.Connectors.OIDC.ClientSecret)

	am, err := auth.NewAuthMiddleware(*resolved.iamCfg, la)
	require.NoError(t, err)
	t.Cleanup(func() { _ = am.Close() })
	return am
}

func TestContainerAutheliaOIDCAndForwardAuthE2E(t *testing.T) {
	m, ep := e2eprep.RequireContainerE2EEnv(t)
	am := prepareAutheliaIAMMiddleware(t, m, ep)

	api := NewAPI(memory.New(), testCollector)
	api.SetAuthMiddleware(am)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/auth/oidc/login", am.HandleOIDCLogin)
	mux.HandleFunc("GET /api/auth/oidc/callback", am.HandleOIDCCallback)
	mux.Handle("POST /api/create/raw", am.Handler(http.HandlerFunc(api.handleCreateRaw)))

	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(m.OTSCallbackPort)))
	require.NoError(t, err)
	srv := httptest.NewUnstartedServer(mux)
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)

	// 1. Authenticate user3 in Authelia -> OIDC PKCE callback -> ots_session -> create secret
	jar, _ := cookiejar.New(nil)
	httpCli := &http.Client{
		Jar: jar,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	loginReq := mustNewReq(t, http.MethodPost, ep.AutheliaURL+"/api/firstfactor",
		bytes.NewBufferString(`{"username":"user3","password":`+strconv.Quote(m.OIDCUserPassword)+`}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginResp, err := httpCli.Do(loginReq)
	require.NoError(t, err)
	_ = loginResp.Body.Close()
	require.Equal(t, http.StatusOK, loginResp.StatusCode)

	startResp, err := httpCli.Do(mustNewReq(t, http.MethodGet, srv.URL+"/api/auth/oidc/login", nil))
	require.NoError(t, err)
	_ = startResp.Body.Close()
	require.Equal(t, http.StatusFound, startResp.StatusCode)

	authzResp, err := httpCli.Do(mustNewReq(t, http.MethodGet, startResp.Header.Get("Location"), nil))
	require.NoError(t, err)
	_ = authzResp.Body.Close()
	require.Contains(t, []int{http.StatusFound, http.StatusSeeOther}, authzResp.StatusCode)

	cbResp, err := httpCli.Do(mustNewReq(t, http.MethodGet, authzResp.Header.Get("Location"), nil))
	require.NoError(t, err)
	_ = cbResp.Body.Close()
	require.Equal(t, http.StatusFound, cbResp.StatusCode)

	reqCreate := mustNewReq(t, http.MethodPost, srv.URL+"/api/create/raw", strings.NewReader("authelia-oidc-ok"))
	reqCreate.Header.Set("Origin", srv.URL)
	respCreate, err := httpCli.Do(reqCreate)
	require.NoError(t, err)
	_ = respCreate.Body.Close()
	assert.Equal(t, http.StatusCreated, respCreate.StatusCode)

	verifyContainerBearerJWTFlow(t, m, ep, httpCli, srv.URL)
	verifyContainerForwardAuthFlow(t, m, ep, srv.URL)
}

func verifyContainerBearerJWTFlow(t *testing.T, m *e2eprep.Manifest, ep *e2eprep.Endpoints, autheliaCli *http.Client, otsURL string) {
	t.Helper()
	provider, err := oidc.NewProvider(t.Context(), ep.AutheliaURL)
	require.NoError(t, err)

	verifier := oauth2.GenerateVerifier()
	oauthCfg := oauth2.Config{
		ClientID:     m.OIDCClientID,
		ClientSecret: m.OIDCClientSecretPlain,
		RedirectURL:  m.OTSCallbackURL,
		Endpoint:     provider.Endpoint(),
		Scopes:       []string{"openid", "profile", "email", "groups"},
	}
	authzURL := oauthCfg.AuthCodeURL("bearer-state", oauth2.S256ChallengeOption(verifier), oidc.Nonce("bearer-nonce"))
	resp, err := autheliaCli.Do(mustNewReq(t, http.MethodGet, authzURL, nil))
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Contains(t, []int{http.StatusFound, http.StatusSeeOther}, resp.StatusCode)

	locURL, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	code := locURL.Query().Get("code")
	require.NotEmpty(t, code)

	tok, err := oauthCfg.Exchange(t.Context(), code, oauth2.VerifierOption(verifier))
	require.NoError(t, err)
	idToken, ok := tok.Extra("id_token").(string)
	require.True(t, ok)
	require.NotEmpty(t, idToken)

	bearerReq := mustNewReq(t, http.MethodPost, otsURL+"/api/create/raw", strings.NewReader("authelia-bearer-ok"))
	bearerReq.Header.Set("Authorization", "Bearer "+idToken)
	bearerResp, err := http.DefaultClient.Do(bearerReq)
	require.NoError(t, err)
	_ = bearerResp.Body.Close()
	assert.Equal(t, http.StatusCreated, bearerResp.StatusCode)
}

func verifyContainerForwardAuthFlow(t *testing.T, m *e2eprep.Manifest, ep *e2eprep.Endpoints, otsURL string) {
	t.Helper()
	fwdJar, _ := cookiejar.New(nil)
	fwdCli := &http.Client{Jar: fwdJar}
	fLoginReq := mustNewReq(t, http.MethodPost, ep.AutheliaURL+"/api/firstfactor",
		bytes.NewBufferString(`{"username":"user4","password":`+strconv.Quote(m.FwdUserPassword)+`}`))
	fLoginReq.Header.Set("Content-Type", "application/json")
	fLoginResp, err := fwdCli.Do(fLoginReq)
	require.NoError(t, err)
	_ = fLoginResp.Body.Close()
	require.Equal(t, http.StatusOK, fLoginResp.StatusCode)

	verifyReq := mustNewReq(t, http.MethodGet, ep.AutheliaURL+"/api/authz/forward-auth", nil)
	verifyReq.Header.Set("X-Forwarded-Method", "POST")
	verifyReq.Header.Set("X-Forwarded-Proto", "https")
	verifyReq.Header.Set("X-Forwarded-Host", "127.0.0.1")
	verifyReq.Header.Set("X-Forwarded-Uri", "/api/create/raw")
	verifyResp, err := fwdCli.Do(verifyReq)
	require.NoError(t, err)
	_ = verifyResp.Body.Close()
	require.Equal(t, http.StatusOK, verifyResp.StatusCode)
	assert.Equal(t, "user4", verifyResp.Header.Get("Remote-User"))

	otsFwdReq := mustNewReq(t, http.MethodPost, otsURL+"/api/create/raw", strings.NewReader("authelia-fwd-ok"))
	otsFwdReq.Header.Set("Remote-User", verifyResp.Header.Get("Remote-User"))
	otsFwdReq.Header.Set("Remote-Groups", verifyResp.Header.Get("Remote-Groups"))
	otsFwdResp, err := http.DefaultClient.Do(otsFwdReq)
	require.NoError(t, err)
	_ = otsFwdResp.Body.Close()
	assert.Equal(t, http.StatusCreated, otsFwdResp.StatusCode)

	crossReq := mustNewReq(t, http.MethodPost, otsURL+"/api/create/raw", strings.NewReader("cross-provider-deny"))
	crossReq.Header.Set("Remote-User", "user3")
	crossReq.Header.Set("Remote-Groups", "OTS-Creators")
	crossResp, err := http.DefaultClient.Do(crossReq)
	require.NoError(t, err)
	_ = crossResp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, crossResp.StatusCode)
}

func prepareMailpitAPIServer(t *testing.T, m *e2eprep.Manifest, ep *e2eprep.Endpoints) *httptest.Server {
	t.Helper()
	host, portStr, err := net.SplitHostPort(ep.MailpitSMTPAddr)
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	prevCfg := cfg
	t.Cleanup(func() { cfg = prevCfg })
	cfg = serverConfig{MasterKeyFile: m.MasterKeyFile, SMTPPassword: m.SMTPPasswordEnc}
	resolved, exitCode, err := resolveStartupSecrets(cfg)
	require.NoError(t, err)
	require.Equal(t, ExitSuccess, exitCode)
	assert.Equal(t, m.SMTPPasswordPlain, resolved.smtpPassword)

	usersPath := filepath.Join(t.TempDir(), "users.yaml")
	la, err := auth.NewLocalAuthenticator(usersPath)
	require.NoError(t, err)
	require.NoError(t, la.AddUser(auth.UserRecord{
		Username: "mailer-admin", Provider: "forwardauth", Email: "sender@corp.example",
		Groups: []string{"OTS-Creators", "OTS-Admins"},
	}))
	require.NoError(t, la.SaveUsers())

	am, err := auth.NewAuthMiddleware(auth.IAMConfig{
		Enabled: true, Connector: "forwardauth", UsersFilePath: usersPath,
		ProtectedEndpoints: []string{"/api/create", "/api/notify/email", "/api/admin"},
		Policy: auth.IAMPolicy{
			DefaultPolicy: "deny", AllowedGroups: []string{"OTS-Creators", "OTS-Admins"},
			AdminGroups: []string{"OTS-Admins"},
		},
		Connectors: auth.IAMConnectors{
			ForwardAuth: auth.ForwardAuthConfig{Enabled: true, TrustedProxies: []string{"127.0.0.1"}, EmailHeader: "Remote-Email"},
		},
	}, la)
	require.NoError(t, err)
	t.Cleanup(func() { _ = am.Close() })

	api := NewAPI(memory.New(), testCollector)
	t.Cleanup(func() { _ = api.Close() })
	api.SetAuthMiddleware(am)
	require.NoError(t, api.ConfigureNotifications(auth.NotificationsConfig{
		SMTP: auth.SMTPConfig{
			Enabled: true, Host: host, Port: port, Username: m.SMTPUser, Password: resolved.smtpPassword,
			From: "ots@corp.example", ExternalBaseURL: "https://ots.corp.example",
			AllowOpenRecipients: true, RequireTLS: true, NotifySigningSecret: m.NotifySigningSecretPlain,
		},
		ReadReceipts: auth.ReadReceiptConfig{Enabled: true, EmailOnReveal: true, SigningSecret: m.ReceiptSigningSecretPlain},
	}))

	apiMux := http.NewServeMux()
	api.Register(apiMux)
	rootMux := http.NewServeMux()
	rootMux.Handle("/api/", http.StripPrefix("/api", apiMux))
	srv := httptest.NewServer(am.Handler(rootMux))
	t.Cleanup(srv.Close)
	return srv
}

func TestContainerMailpitSTARTTLSE2E(t *testing.T) {
	m, ep := e2eprep.RequireContainerE2EEnv(t)
	srv := prepareMailpitAPIServer(t, m, ep)

	setFwd := func(r *http.Request) *http.Request {
		r.Header.Set("Remote-User", "mailer-admin")
		r.Header.Set("Remote-Groups", "OTS-Creators,OTS-Admins")
		r.Header.Set("Remote-Email", "sender@corp.example")
		return r
	}

	// 1. /api/admin/smtp/test via real HTTP handler
	smtpReq := setFwd(mustNewReq(t, http.MethodPost, srv.URL+"/api/admin/smtp/test", strings.NewReader(`{"recipient_email":"probe@corp.example"}`)))
	smtpReq.Header.Set("Content-Type", "application/json")
	smtpResp, err := http.DefaultClient.Do(smtpReq)
	require.NoError(t, err)
	smtpBody := mustReadBody(t, smtpResp)
	_ = smtpResp.Body.Close()
	require.Equal(t, http.StatusOK, smtpResp.StatusCode, smtpBody)
	assert.Contains(t, smtpBody, `"tls_mode":"starttls"`)

	// 2. Create secret with receipt + dispatch key-free Dual-Channel email via /api/notify/email
	createReq := setFwd(mustNewReq(t, http.MethodPost, srv.URL+"/api/create", strings.NewReader(`{"secret":"e2e-cipher-payload","receipt":true}`)))
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := http.DefaultClient.Do(createReq)
	require.NoError(t, err)
	var createOut struct {
		SecretID    string `json:"secret_id"`
		NotifyToken string `json:"notify_token"`
	}
	require.Equal(t, http.StatusCreated, createResp.StatusCode)
	require.NoError(t, json.NewDecoder(createResp.Body).Decode(&createOut))
	_ = createResp.Body.Close()

	notifyBody := fmt.Sprintf(`{"secret_id":%q,"recipient_email":"recipient@corp.example","notify_token":%q}`,
		createOut.SecretID, createOut.NotifyToken)
	notifyReq := setFwd(mustNewReq(t, http.MethodPost, srv.URL+"/api/notify/email", strings.NewReader(notifyBody)))
	notifyReq.Header.Set("Content-Type", "application/json")
	notifyResp, err := http.DefaultClient.Do(notifyReq)
	require.NoError(t, err)
	_ = notifyResp.Body.Close()
	require.Equal(t, http.StatusOK, notifyResp.StatusCode)

	// 3. Reveal secret to trigger async EmailOnReveal read-receipt notification
	getResp, err := http.DefaultClient.Do(mustNewReq(t, http.MethodGet, srv.URL+"/api/get/"+createOut.SecretID, nil))
	require.NoError(t, err)
	_ = getResp.Body.Close()
	require.Equal(t, http.StatusOK, getResp.StatusCode)

	verifyMailpitInboxMessages(t, ep.MailpitHTTPURL, createOut.SecretID)
}

func verifyMailpitInboxMessages(t *testing.T, mailpitURL, secretID string) {
	t.Helper()
	type mailpitMsg struct {
		ID      string `json:"ID"`
		Subject string `json:"Subject"`
		Snippet string `json:"Snippet"`
		To      []struct {
			Address string `json:"Address"`
		} `json:"To"`
	}
	var messages []mailpitMsg
	require.Eventually(t, func() bool {
		resp, err := http.DefaultClient.Do(mustNewReq(t, http.MethodGet, mailpitURL+"/api/v1/messages", nil))
		if err != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return false
		}
		var listBody struct {
			Messages []mailpitMsg `json:"messages"`
		}
		if json.NewDecoder(resp.Body).Decode(&listBody) != nil {
			return false
		}
		messages = listBody.Messages
		return len(messages) >= minMailpitEmails
	}, 10*time.Second, 200*time.Millisecond)

	var foundDual, foundReceipt bool
	for _, msg := range messages {
		for _, rcpt := range msg.To {
			if rcpt.Address == "recipient@corp.example" {
				foundDual = true
				respMsg, msgErr := http.DefaultClient.Do(mustNewReq(t, http.MethodGet, fmt.Sprintf("%s/api/v1/message/%s", mailpitURL, msg.ID), nil))
				require.NoError(t, msgErr)
				rawBody := mustReadBody(t, respMsg)
				_ = respMsg.Body.Close()
				require.Equal(t, http.StatusOK, respMsg.StatusCode)
				assert.Contains(t, rawBody, "https://ots.corp.example/#"+secretID)
				assert.NotContains(t, rawBody, "#"+secretID+"|")
			}
			if rcpt.Address == "sender@corp.example" {
				foundReceipt = true
			}
		}
	}
	assert.True(t, foundDual, "expected Channel-1 dual email in Mailpit")
	assert.True(t, foundReceipt, "expected EmailOnReveal read-receipt email in Mailpit")
}
