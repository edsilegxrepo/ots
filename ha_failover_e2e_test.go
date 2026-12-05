//go:build e2e

package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	redissrv "github.com/alicebob/miniredis/v2/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/audit"
	"github.com/edsilegxrepo/ots/pkg/auth"
	"github.com/edsilegxrepo/ots/pkg/storage"
	"github.com/edsilegxrepo/ots/pkg/storage/factory"
)

func attachE2EClusterHook(mr1, mr2 *miniredis.Miniredis) {
	port1, _ := strconv.Atoi(mr1.Port())
	port2, _ := strconv.Atoi(mr2.Port())
	hook := func(c *redissrv.Peer, cmd string, args ...string) bool {
		switch strings.ToUpper(cmd) {
		case "CLUSTER":
			if len(args) > 0 && strings.EqualFold(args[0], "SLOTS") {
				c.WriteLen(2)
				c.WriteLen(3)
				c.WriteInt(0)
				c.WriteInt(8191)
				c.WriteLen(2)
				c.WriteBulk("127.0.0.1")
				c.WriteInt(port1)
				c.WriteLen(3)
				c.WriteInt(8192)
				c.WriteInt(16383)
				c.WriteLen(2)
				c.WriteBulk("127.0.0.1")
				c.WriteInt(port2)
				return true
			}
			c.WriteOK()
			return true
		case "READONLY":
			c.WriteOK()
			return true
		default:
			return false
		}
	}
	mr1.Server().SetPreHook(hook)
	mr2.Server().SetPreHook(hook)
}

func startPhase9BOIDCClusterNode(t *testing.T, store storage.Storage, issuerURL string) (*APIServer, *httptest.Server) {
	t.Helper()
	api := NewAPI(store, testCollector)
	t.Cleanup(func() { _ = api.Close() })

	cfg := auth.IAMConfig{
		Enabled:            true,
		Connector:          "oidc",
		ProtectedEndpoints: []string{"/api/create", "/api/create/raw"},
		Policy: auth.IAMPolicy{
			DefaultPolicy: "deny",
			AllowedGroups: []string{"OTS-Creators"},
		},
		Connectors: auth.IAMConnectors{
			OIDC: auth.OIDCConfig{
				Enabled:  true,
				Issuer:   issuerURL,
				ClientID: "ots-e2e",
			},
		},
	}
	localAuth, err := auth.NewLocalAuthenticator("")
	require.NoError(t, err)
	require.NoError(t, localAuth.AddUser(auth.UserRecord{Username: "oidc-alice", Provider: "oidc"}))

	authMW, err := auth.NewAuthMiddlewareWithLogger(cfg, localAuth, nil)
	require.NoError(t, err)
	authMW.WithSessionStore(auth.NewSessionStoreForStorage(store, auth.DefaultSessionTTL))
	authMW.WithOIDCTxStore(auth.NewOIDCTxStoreForStorage(store))
	api.SetAuthMiddleware(authMW)

	mux := http.NewServeMux()
	api.MountAPI(mux)
	srv := httptest.NewServer(authMW.Handler(mux))
	t.Cleanup(srv.Close)
	return api, srv
}

func TestPhase9BActiveActiveRedisClusterMultiNodeE2E(t *testing.T) {
	t.Setenv("REDIS_KEY", "e2e.ha.ots")
	idp := startE2EMockOIDC(t)
	mr1 := miniredis.RunT(t)
	mr2 := miniredis.RunT(t)
	attachE2EClusterHook(mr1, mr2)

	storeA, err := factory.CreateStorageEngine("redis+cluster://" + mr1.Addr())
	require.NoError(t, err)
	t.Cleanup(func() {
		if cl, ok := storeA.(io.Closer); ok {
			_ = cl.Close()
		}
	})

	storeB, err := factory.CreateStorageEngine("redis+cluster://" + mr2.Addr())
	require.NoError(t, err)
	t.Cleanup(func() {
		if cl, ok := storeB.(io.Closer); ok {
			_ = cl.Close()
		}
	})

	_, nodeA := startPhase9BOIDCClusterNode(t, storeA, idp.server.URL)
	_, nodeB := startPhase9BOIDCClusterNode(t, storeB, idp.server.URL)

	// Start OIDC PKCE on Node A, complete callback on Node B (shared Redis Cluster tx + session stores).
	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	reqStart, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, nodeA.URL+"/api/auth/oidc/login", nil)
	respStart, err := noRedirect.Do(reqStart)
	require.NoError(t, err)
	_ = respStart.Body.Close()
	require.Equal(t, http.StatusFound, respStart.StatusCode)

	loc, err := url.Parse(respStart.Header.Get("Location"))
	require.NoError(t, err)
	idp.setAuthState(loc.Query().Get("code_challenge"), loc.Query().Get("nonce"))

	// Preserve callback host match from Node A while delivering tx cookie to Node B's shared store.
	cbURL := nodeB.URL + "/api/auth/oidc/callback?code=ok&state=" + url.QueryEscape(loc.Query().Get("state"))
	reqCB, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, cbURL, nil)
	for _, c := range respStart.Cookies() {
		reqCB.AddCookie(c)
	}
	respCB, err := noRedirect.Do(reqCB)
	require.NoError(t, err)
	_ = respCB.Body.Close()
	require.Equal(t, http.StatusFound, respCB.StatusCode)

	var sessCookie *http.Cookie
	for _, c := range respCB.Cookies() {
		if c.Name == auth.SessionCookieName && c.Value != "" {
			sessCookie = c
		}
	}
	require.NotNil(t, sessCookie)
	assertCrossNodeSecretFlow(t, storeA, storeB, nodeA.URL, nodeB.URL, sessCookie)
}

func assertCrossNodeSecretFlow(t *testing.T, storeA, storeB storage.Storage, nodeAURL, nodeBURL string, sessCookie *http.Cookie) {
	t.Helper()
	// Create secret on Node A, redeem & burn atomically on Node B, confirm 404 on Node A.
	reqCreate, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, nodeAURL+"/api/create/raw", strings.NewReader("active-active-secret"))
	reqCreate.AddCookie(sessCookie)
	respCreate, err := http.DefaultClient.Do(reqCreate)
	require.NoError(t, err)
	var created apiResponse
	require.NoError(t, json.NewDecoder(respCreate.Body).Decode(&created))
	_ = respCreate.Body.Close()
	require.Equal(t, http.StatusCreated, respCreate.StatusCode)

	countAfterCreate, err := storeB.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(1), countAfterCreate)

	respReadB := mustDoRequest(t, http.MethodGet, nodeBURL+"/api/get/"+created.SecretID, map[string]string{"Accept": "application/octet-stream"}, nil)
	bodyB, err := io.ReadAll(respReadB.Body)
	require.NoError(t, err)
	_ = respReadB.Body.Close()
	require.Equal(t, http.StatusOK, respReadB.StatusCode)
	assert.Equal(t, "active-active-secret", string(bodyB))

	respReadA := mustDoRequest(t, http.MethodGet, nodeAURL+"/api/get/"+created.SecretID, nil, nil)
	_ = respReadA.Body.Close()
	assert.Equal(t, http.StatusNotFound, respReadA.StatusCode)

	countAfterBurn, err := storeA.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(0), countAfterBurn)

	respHealthA := mustDoRequest(t, http.MethodGet, nodeAURL+"/api/healthz", nil, nil)
	_ = respHealthA.Body.Close()
	assert.Equal(t, http.StatusOK, respHealthA.StatusCode)

	respHealthB := mustDoRequest(t, http.MethodGet, nodeBURL+"/api/healthz", nil, nil)
	_ = respHealthB.Body.Close()
	assert.Equal(t, http.StatusOK, respHealthB.StatusCode)
}

func mountStandaloneTestServer(t *testing.T, store storage.Storage) (*APIServer, *httptest.Server) {
	t.Helper()
	api := NewAPI(store, testCollector)
	mux := http.NewServeMux()
	api.MountAPI(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return api, srv
}

func verifyActiveStandbyFailover(t *testing.T, uri string) {
	t.Helper()
	prevCust := cust
	cust.MaxSecretReads = 5
	cust.DisableReusabilityOverride = false
	t.Cleanup(func() { cust = prevCust })

	primaryStore, err := factory.CreateStorageEngine(uri)
	require.NoError(t, err)
	defer func() {
		if cl, ok := primaryStore.(io.Closer); ok {
			_ = cl.Close()
		}
	}()
	primaryAPI, primarySrv := mountStandaloneTestServer(t, primaryStore)

	respSingle := mustDoRequest(t, http.MethodPost, primarySrv.URL+"/api/create/raw", nil, strings.NewReader("standby-single-secret"))
	var singleCreated apiResponse
	require.NoError(t, json.NewDecoder(respSingle.Body).Decode(&singleCreated))
	_ = respSingle.Body.Close()
	require.Equal(t, http.StatusCreated, respSingle.StatusCode)

	respMulti := mustDoRequest(t, http.MethodPost, primarySrv.URL+"/api/create/raw?reads=2", nil, strings.NewReader("standby-multi-secret"))
	var multiCreated apiResponse
	require.NoError(t, json.NewDecoder(respMulti.Body).Decode(&multiCreated))
	_ = respMulti.Body.Close()
	require.Equal(t, http.StatusCreated, respMulti.StatusCode)

	respFirstRead := mustDoRequest(t, http.MethodGet, primarySrv.URL+"/api/get/"+multiCreated.SecretID, map[string]string{"Accept": "application/octet-stream"}, nil)
	firstBytes, err := io.ReadAll(respFirstRead.Body)
	require.NoError(t, err)
	_ = respFirstRead.Body.Close()
	assert.Equal(t, "standby-multi-secret", string(firstBytes))
	assert.Equal(t, "1", respFirstRead.Header.Get("X-Reads-Remaining"))

	// RWO BadgerDB directory lock rejects a simultaneous standby while primary is still open.
	if strings.HasPrefix(uri, "badger://") {
		_, lockErr := factory.CreateStorageEngine(uri)
		require.Error(t, lockErr)
	}

	primarySrv.Close()
	require.NoError(t, primaryAPI.Close())
	if cl, ok := primaryStore.(io.Closer); ok {
		require.NoError(t, cl.Close())
	}

	// Clean SQLite WAL truncation must leave -wal empty or absent after primary Close().
	if sqlitePath, ok := strings.CutPrefix(uri, "sqlite://"); ok {
		if walInfo, statErr := os.Stat(sqlitePath + "-wal"); statErr == nil {
			assert.Equal(t, int64(0), walInfo.Size())
		} else {
			assert.True(t, os.IsNotExist(statErr), "unexpected error inspecting WAL file: %v", statErr)
		}
	}

	standbyStore, err := factory.CreateStorageEngine(uri)
	require.NoError(t, err)
	standbyAPI, standbySrv := mountStandaloneTestServer(t, standbyStore)
	defer func() {
		_ = standbyAPI.Close()
		if cl, ok := standbyStore.(io.Closer); ok {
			_ = cl.Close()
		}
	}()

	assertStandbyFailoverRecovery(t, standbySrv.URL, standbyStore, singleCreated.SecretID, multiCreated.SecretID)
}

func assertStandbyFailoverRecovery(t *testing.T, baseURL string, standbyStore storage.Storage, singleID, multiID string) {
	t.Helper()
	count, err := standbyStore.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(2), count)

	if bsp, ok := standbyStore.(storage.ByteSizeProvider); ok {
		liveBytes, bytesErr := bsp.StorageBytes()
		require.NoError(t, bytesErr)
		assert.Positive(t, liveBytes)
	}

	respHealth := mustDoRequest(t, http.MethodGet, baseURL+"/api/healthz", nil, nil)
	_ = respHealth.Body.Close()
	assert.Equal(t, http.StatusOK, respHealth.StatusCode)

	respSurvivingMulti := mustDoRequest(t, http.MethodGet, baseURL+"/api/get/"+multiID, map[string]string{"Accept": "application/octet-stream"}, nil)
	survivingBytes, err := io.ReadAll(respSurvivingMulti.Body)
	require.NoError(t, err)
	_ = respSurvivingMulti.Body.Close()
	assert.Equal(t, "standby-multi-secret", string(survivingBytes))
	assert.Equal(t, "0", respSurvivingMulti.Header.Get("X-Reads-Remaining"))

	respSurvivingSingle := mustDoRequest(t, http.MethodGet, baseURL+"/api/get/"+singleID, map[string]string{"Accept": "application/octet-stream"}, nil)
	singleBytes, err := io.ReadAll(respSurvivingSingle.Body)
	require.NoError(t, err)
	_ = respSurvivingSingle.Body.Close()
	assert.Equal(t, "standby-single-secret", string(singleBytes))

	respBurnTarget := mustDoRequest(t, http.MethodPost, baseURL+"/api/create/raw", nil, strings.NewReader("standby-burn-target"))
	var burnCreated apiResponse
	require.NoError(t, json.NewDecoder(respBurnTarget.Body).Decode(&burnCreated))
	_ = respBurnTarget.Body.Close()
	require.Equal(t, http.StatusCreated, respBurnTarget.StatusCode)
	respBurn := mustDoRequest(t, http.MethodPost, baseURL+"/api/burn/"+burnCreated.SecretID, nil, nil)
	_ = respBurn.Body.Close()
	assert.Equal(t, http.StatusOK, respBurn.StatusCode)

	if cl, ok := standbyStore.(io.Closer); ok {
		require.NoError(t, cl.Close())
	}
	respDownHealth := mustDoRequest(t, http.MethodGet, baseURL+"/api/healthz", nil, nil)
	_ = respDownHealth.Body.Close()
	assert.Equal(t, http.StatusServiceUnavailable, respDownHealth.StatusCode)

	respDownWritable := mustDoRequest(t, http.MethodGet, baseURL+"/api/isWritable", nil, nil)
	_ = respDownWritable.Body.Close()
	assert.Equal(t, http.StatusServiceUnavailable, respDownWritable.StatusCode)
}

func TestPhase9BActiveStandbySQLiteAndBadgerFailoverE2E(t *testing.T) {
	tmpDir := t.TempDir()
	cases := []struct {
		name string
		uri  string
	}{
		{
			name: "SQLite WAL Active-Standby RWO failover",
			uri:  "sqlite://" + filepath.ToSlash(filepath.Join(tmpDir, "ots-rwo.db")),
		},
		{
			name: "BadgerDB Active-Standby RWO failover",
			uri:  "badger://" + filepath.ToSlash(filepath.Join(tmpDir, "badger-rwo")),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verifyActiveStandbyFailover(t, tc.uri)
		})
	}
}

func attachE2ESentinelHooks(mrSent *miniredis.Miniredis, active *atomic.Pointer[miniredis.Miniredis], primaries ...*miniredis.Miniredis) {
	for _, p := range primaries {
		p.Server().SetPreHook(func(c *redissrv.Peer, cmd string, _ ...string) bool {
			if strings.EqualFold(cmd, "ROLE") {
				c.WriteLen(3)
				c.WriteBulk("master")
				c.WriteInt(0)
				c.WriteLen(0)
				return true
			}
			return false
		})
	}
	mrSent.Server().SetPreHook(func(c *redissrv.Peer, cmd string, args ...string) bool {
		if !strings.EqualFold(cmd, "SENTINEL") || len(args) == 0 {
			return false
		}
		if strings.EqualFold(args[0], "GET-MASTER-ADDR-BY-NAME") {
			cur := active.Load()
			c.WriteLen(2)
			c.WriteBulk("127.0.0.1")
			c.WriteBulk(cur.Port())
			return true
		}
		c.WriteLen(0)
		return true
	})
}

func TestPhase9BRedisSentinelHTTPFailoverE2E(t *testing.T) {
	prevCust := cust
	cust.MaxSecretReads = 5
	cust.DisableReusabilityOverride = false
	t.Cleanup(func() { cust = prevCust })

	mrSent := miniredis.RunT(t)
	mrPrimary1 := miniredis.RunT(t)
	mrPrimary2 := miniredis.RunT(t)
	var active atomic.Pointer[miniredis.Miniredis]
	active.Store(mrPrimary1)
	attachE2ESentinelHooks(mrSent, &active, mrPrimary1, mrPrimary2)

	store, err := factory.CreateStorageEngine("redis+sentinel://" + mrSent.Addr() + "/0?master=mymaster")
	require.NoError(t, err)
	t.Cleanup(func() {
		if cl, ok := store.(io.Closer); ok {
			_ = cl.Close()
		}
	})

	api, srv := mountStandaloneTestServer(t, store)
	require.NoError(t, api.ConfigureNotificationsWithAuth(auth.NotificationsConfig{
		ReadReceipts: auth.ReadReceiptConfig{Enabled: true},
	}, false))

	// Pre-failover write/read/receipt lands on primary 1.
	resp1 := mustDoRequest(t, http.MethodPost, srv.URL+"/api/create/raw?receipt=true&reads=2", nil, strings.NewReader("sentinel-p1"))
	var c1 apiResponse
	require.NoError(t, json.NewDecoder(resp1.Body).Decode(&c1))
	_ = resp1.Body.Close()
	require.Equal(t, http.StatusCreated, resp1.StatusCode)
	assert.NotEmpty(t, mrPrimary1.Keys())

	// Sentinel promotes primary 2 and primary 1 goes down; /api/healthz and CRUD recover seamlessly.
	active.Store(mrPrimary2)
	mrPrimary1.Close()

	require.Eventually(t, func() bool {
		r := mustDoRequest(t, http.MethodGet, srv.URL+"/api/healthz", nil, nil)
		_ = r.Body.Close()
		return r.StatusCode == http.StatusOK
	}, 5*time.Second, 50*time.Millisecond)

	resp2 := mustDoRequest(t, http.MethodPost, srv.URL+"/api/create/raw?receipt=true", nil, strings.NewReader("sentinel-p2"))
	var c2 apiResponse
	require.NoError(t, json.NewDecoder(resp2.Body).Decode(&c2))
	_ = resp2.Body.Close()
	require.Equal(t, http.StatusCreated, resp2.StatusCode)
	require.NotEmpty(t, c2.ReceiptToken)
	assert.NotEmpty(t, mrPrimary2.Keys())

	respBurn := mustDoRequest(t, http.MethodPost, srv.URL+"/api/burn/"+c2.SecretID, nil, nil)
	_ = respBurn.Body.Close()
	assert.Equal(t, http.StatusOK, respBurn.StatusCode)

	respSt := mustDoRequest(t, http.MethodGet, srv.URL+"/api/receipt/status?token="+url.QueryEscape(c2.ReceiptToken), nil, nil)
	var stBody map[string]any
	require.NoError(t, json.NewDecoder(respSt.Body).Decode(&stBody))
	_ = respSt.Body.Close()
	assert.Equal(t, http.StatusOK, respSt.StatusCode)
	assert.Equal(t, "burned", stBody["status"])
}

func startClusterAdminPair(t *testing.T, mr1, mr2 *miniredis.Miniredis) (nodeA, nodeB *httptest.Server) {
	t.Helper()
	storeA, err := factory.CreateStorageEngine("redis+cluster://" + mr1.Addr())
	require.NoError(t, err)
	storeB, err := factory.CreateStorageEngine("redis+cluster://" + mr2.Addr())
	require.NoError(t, err)
	t.Cleanup(func() {
		for _, s := range []storage.Storage{storeA, storeB} {
			if cl, ok := s.(io.Closer); ok {
				_ = cl.Close()
			}
		}
	})

	la, err := auth.NewLocalAuthenticator(filepath.Join(t.TempDir(), "users.yaml"))
	require.NoError(t, err)
	h, err := auth.HashPassword("AdminPass!1")
	require.NoError(t, err)
	require.NoError(t, la.AddUser(auth.UserRecord{Username: "admin", Provider: "local", Hash: h, Groups: []string{"OTS-Admins"}}))
	require.NoError(t, la.SaveUsers())

	mountNode := func(st storage.Storage) *httptest.Server {
		api := NewAPI(st, testCollector)
		am, err := auth.NewAuthMiddleware(auth.IAMConfig{
			Enabled:   true,
			Connector: "local",
			Policy:    auth.IAMPolicy{DefaultPolicy: "allow", AdminGroups: []string{"OTS-Admins"}},
		}, la)
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = api.Close()
			_ = am.Close()
		})
		api.SetAuthMiddleware(am)
		api.SetAdminUserDirectory(la)
		require.NoError(t, api.ConfigureNotificationsWithAuth(auth.NotificationsConfig{
			ReadReceipts: auth.ReadReceiptConfig{Enabled: true},
		}, true))
		mux := http.NewServeMux()
		api.MountAPI(mux)
		srv := httptest.NewServer(am.Handler(mux))
		t.Cleanup(srv.Close)
		return srv
	}
	return mountNode(storeA), mountNode(storeB)
}

func TestPhase9BClusterMultiShardAndPartialOutageE2E(t *testing.T) {
	t.Setenv("REDIS_KEY", "e2e.shard.ots")
	mr1 := miniredis.RunT(t)
	mr2 := miniredis.RunT(t)
	attachE2EClusterHook(mr1, mr2)

	nodeA, nodeB := startClusterAdminPair(t, mr1, mr2)

	// Create enough secrets so keys distribute across both slot ranges (0..8191 and 8192..16383).
	authHdr := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:AdminPass!1"))}
	var created []apiResponse
	for range 16 {
		r := mustDoRequest(t, http.MethodPost, nodeA.URL+"/api/create/raw?receipt=true", authHdr, strings.NewReader("shard-secret"))
		var cr apiResponse
		require.NoError(t, json.NewDecoder(r.Body).Decode(&cr))
		_ = r.Body.Close()
		require.Equal(t, http.StatusCreated, r.StatusCode)
		created = append(created, cr)
	}
	assert.NotEmpty(t, mr1.Keys())
	assert.NotEmpty(t, mr2.Keys())

	// Cross-node burn + cross-node receipt check on Node B -> Node A reads 404.
	rBurn := mustDoRequest(t, http.MethodPost, nodeB.URL+"/api/burn/"+created[0].SecretID, nil, nil)
	_ = rBurn.Body.Close()
	assert.Equal(t, http.StatusOK, rBurn.StatusCode)

	rRec := mustDoRequest(t, http.MethodGet, nodeA.URL+"/api/receipt/status?token="+url.QueryEscape(created[0].ReceiptToken), nil, nil)
	var stBody map[string]any
	require.NoError(t, json.NewDecoder(rRec.Body).Decode(&stBody))
	_ = rRec.Body.Close()
	assert.Equal(t, http.StatusOK, rRec.StatusCode)
	assert.Equal(t, "burned", stBody["status"])

	// Cross-node admin emergency purge by redis_key_hash on Node B -> Node A sees 404.
	reqPurge, err := http.NewRequestWithContext(t.Context(), http.MethodPost, nodeB.URL+"/api/admin/purge",
		strings.NewReader(`{"redis_key_hash":"`+audit.HashResourceID(created[1].SecretID)+`"}`))
	require.NoError(t, err)
	reqPurge.SetBasicAuth("admin", "AdminPass!1")
	reqPurge.Header.Set("Content-Type", "application/json")
	rPurge, err := http.DefaultClient.Do(reqPurge)
	require.NoError(t, err)
	_ = rPurge.Body.Close()
	assert.Equal(t, http.StatusOK, rPurge.StatusCode)

	rGone := mustDoRequest(t, http.MethodGet, nodeA.URL+"/api/get/"+created[1].SecretID, nil, nil)
	_ = rGone.Body.Close()
	assert.Equal(t, http.StatusNotFound, rGone.StatusCode)

	// Closing shard 2 degrades /api/healthz and /api/isWritable to 503.
	mr2.Close()
	rHealth := mustDoRequest(t, http.MethodGet, nodeA.URL+"/api/healthz", nil, nil)
	_ = rHealth.Body.Close()
	assert.Equal(t, http.StatusServiceUnavailable, rHealth.StatusCode)

	rWrite := mustDoRequest(t, http.MethodGet, nodeA.URL+"/api/isWritable", nil, nil)
	_ = rWrite.Body.Close()
	assert.Equal(t, http.StatusServiceUnavailable, rWrite.StatusCode)
}
