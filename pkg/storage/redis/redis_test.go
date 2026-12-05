// Package redis - Redis Storage Engine Unit Test Suite
package redis

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	redissrv "github.com/alicebob/miniredis/v2/server"
	"github.com/edsilegxrepo/secretprotector/pkg/libsecsecrets"
	goredis "github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/secsecrets"
	"github.com/edsilegxrepo/ots/pkg/storage"
)

type mockRedisServer struct {
	listener net.Listener
	mu       sync.Mutex
	kv       map[string]string
	scripts  map[string]string
	quit     chan struct{}
}

func startMockRedisServer(t *testing.T) (*mockRedisServer, string) {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	srv := &mockRedisServer{
		listener: l,
		kv:       make(map[string]string),
		scripts:  make(map[string]string),
		quit:     make(chan struct{}),
	}

	go srv.serve()

	addr := fmt.Sprintf("redis://%s/0", l.Addr().String())
	return srv, addr
}

func (s *mockRedisServer) Close() {
	close(s.quit)
	_ = s.listener.Close()
}

func (s *mockRedisServer) dispatchMockCmd(conn net.Conn, cmd string, args []string) {
	switch cmd {
	case "PING":
		_, _ = conn.Write([]byte("+PONG\r\n"))
	case "HELLO":
		_, _ = conn.Write([]byte("%1\r\n$5\r\nproto\r\n:2\r\n"))
	case "COMMAND":
		_, _ = conn.Write([]byte("*0\r\n"))
	case "SET":
		if len(args) >= 3 {
			s.kv[args[1]] = args[2]
		}
		_, _ = conn.Write([]byte("+OK\r\n"))
	case "GET":
		if val, ok := s.kv[args[1]]; ok {
			_, _ = fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(val), val)
		} else {
			_, _ = conn.Write([]byte("$-1\r\n"))
		}
	case "DEL":
		s.handleMockDel(conn, args[1:])
	case "SCAN":
		s.handleMockScan(conn)
	case "SCRIPT":
		s.handleMockScript(conn, args)
	case "EVAL", "EVALSHA":
		s.handleMockEval(conn, cmd, args)
	default:
		_, _ = conn.Write([]byte("+OK\r\n"))
	}
}

func (s *mockRedisServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	for {
		args, ok := readMockRESPArgs(reader)
		if !ok {
			return
		}
		if len(args) == 0 {
			continue
		}
		s.mu.Lock()
		s.dispatchMockCmd(conn, strings.ToUpper(args[0]), args)
		s.mu.Unlock()
	}
}

func (s *mockRedisServer) handleMockDel(conn net.Conn, keys []string) {
	deleted := 0
	for _, k := range keys {
		if _, ok := s.kv[k]; ok {
			delete(s.kv, k)
			deleted++
		}
	}
	_, _ = fmt.Fprintf(conn, ":%d\r\n", deleted)
}

func (s *mockRedisServer) handleMockEval(conn net.Conn, cmd string, args []string) {
	if len(args) < 4 {
		_, _ = conn.Write([]byte("$-1\r\n"))
		return
	}
	scriptID := args[1]
	isPurge := scriptID == luaPurge.Hash() || (cmd == "EVAL" && !strings.Contains(scriptID, "PTTL"))
	key := args[3]
	val, ok := s.kv[key]
	switch {
	case !ok:
		_, _ = conn.Write([]byte("$-1\r\n"))
	case isPurge:
		delete(s.kv, key)
		_, _ = fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(val), val)
	default:
		s.handleMockEvalRead(conn, key, val)
	}
}

func (s *mockRedisServer) handleMockEvalRead(conn net.Conn, key, val string) {
	rem, sec, err := storage.DecodeBinaryEntry([]byte(val))
	if err != nil {
		delete(s.kv, key)
		resp := fmt.Sprintf("*2\r\n$%d\r\n%s\r\n:0\r\n", len(val), val)
		_, _ = conn.Write([]byte(resp))
		return
	}
	rem--
	if rem <= 0 {
		rem = 0
		delete(s.kv, key)
	} else {
		s.kv[key] = string(storage.EncodeBinaryEntry(rem, sec))
	}
	resp := fmt.Sprintf("*2\r\n$%d\r\n%s\r\n:%d\r\n", len(sec), string(sec), rem)
	_, _ = conn.Write([]byte(resp))
}

func (s *mockRedisServer) handleMockScan(conn net.Conn) {
	var keys []string
	for k := range s.kv {
		keys = append(keys, k)
	}
	resp := fmt.Sprintf("*2\r\n$1\r\n0\r\n*%d\r\n", len(keys))
	for _, k := range keys {
		resp += fmt.Sprintf("$%d\r\n%s\r\n", len(k), k)
	}
	_, _ = conn.Write([]byte(resp))
}

func (*mockRedisServer) handleMockScript(conn net.Conn, args []string) {
	if len(args) >= 3 && strings.EqualFold(args[1], "LOAD") {
		if strings.Contains(args[2], "PTTL") {
			_, _ = fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(luaReadAndDestroy.Hash()), luaReadAndDestroy.Hash())
		} else {
			_, _ = fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(luaPurge.Hash()), luaPurge.Hash())
		}
		return
	}
	_, _ = conn.Write([]byte("$40\r\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4\r\n"))
}

func (s *mockRedisServer) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-s.quit:
				return
			default:
				return
			}
		}
		go s.handleConn(conn)
	}
}

func readMockRESPArgs(reader *bufio.Reader) ([]string, bool) {
	line, err := reader.ReadString('\n')
	if err != nil {
		return nil, false
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "*") {
		return nil, true
	}
	var count int
	_, _ = fmt.Sscanf(line, "*%d", &count)
	args := make([]string, 0, count)
	for range count {
		lenLine, err := reader.ReadString('\n')
		if err != nil {
			return nil, false
		}
		var argLen int
		_, _ = fmt.Sscanf(strings.TrimSpace(lenLine), "$%d", &argLen)
		buf := make([]byte, argLen+2)
		_, _ = io.ReadFull(reader, buf)
		args = append(args, string(buf[:argLen]))
	}
	return args, true
}

func TestRedisStorageNewValidation(t *testing.T) {
	// Test missing REDIS_URL
	t.Setenv("REDIS_URL", "")
	store, err := New()
	require.Error(t, err)
	assert.Nil(t, store)
	assert.Contains(t, err.Error(), "REDIS_URL environment variable not set")

	// Test invalid REDIS_URL
	t.Setenv("REDIS_URL", "invalid_scheme://[::1]:namedport")
	store, err = New()
	require.Error(t, err)
	assert.Nil(t, store)
	assert.Contains(t, err.Error(), "parsing REDIS_URL")

	// Test Ping failure on unreachable Redis server
	store, err = New("redis://127.0.0.1:1/0")
	require.Error(t, err)
	assert.Nil(t, store)
	assert.Contains(t, err.Error(), "pinging redis server")
}

func TestRedisKeyFormatting(t *testing.T) {
	s := storageRedis{}

	// Default prefix
	t.Setenv("REDIS_KEY", "")
	key := s.redisKey("test-id-123")
	assert.Equal(t, "io.ots.secret:test-id-123", key)

	// Custom prefix
	t.Setenv("REDIS_KEY", "custom.prefix")
	key = s.redisKey("test-id-123")
	assert.Equal(t, "custom.prefix:test-id-123", key)
}

func TestRedisStorageFullLifecycle(t *testing.T) {
	srv, addr := startMockRedisServer(t)
	t.Cleanup(srv.Close)

	t.Setenv("REDIS_URL", strings.Replace(addr, "redis://", "tcp://", 1))

	store, err := New()
	require.NoError(t, err)
	require.NotNil(t, store)
	t.Cleanup(func() {
		if cl, ok := store.(interface{ Close() error }); ok {
			_ = cl.Close()
		}
	})

	// Explicit URL parameter takes precedence over empty REDIS_URL
	t.Setenv("REDIS_URL", "")
	explicitStore, err := New(addr)
	require.NoError(t, err)
	require.NotNil(t, explicitStore)
	t.Cleanup(func() {
		if cl, ok := explicitStore.(interface{ Close() error }); ok {
			_ = cl.Close()
		}
	})

	// Create a binary secret and verify exact byte-for-byte decoding (no base64 leakage)
	payload := []byte("confidential redis payload\x00\xff\xfe")
	id, err := store.Create(payload, time.Hour, 1)
	require.NoError(t, err)
	assert.NotEmpty(t, id)

	// Count stored items
	count, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(1), count)

	// Read and destroy
	retrieved, remaining, err := store.ReadAndDestroy(id)
	require.NoError(t, err)
	assert.Equal(t, payload, retrieved)
	assert.Equal(t, 0, remaining)

	// Reading destroyed secret returns ErrSecretNotFound
	_, _, err = store.ReadAndDestroy(id)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	// Multi-read lifecycle
	multiPayload := []byte("multi-read secret")
	multiID, err := explicitStore.Create(multiPayload, time.Hour, 3)
	require.NoError(t, err)

	r1, rem1, err := explicitStore.ReadAndDestroy(multiID)
	require.NoError(t, err)
	assert.Equal(t, multiPayload, r1)
	assert.Equal(t, 2, rem1)

	r2, rem2, err := explicitStore.ReadAndDestroy(multiID)
	require.NoError(t, err)
	assert.Equal(t, multiPayload, r2)
	assert.Equal(t, 1, rem2)

	r3, rem3, err := explicitStore.ReadAndDestroy(multiID)
	require.NoError(t, err)
	assert.Equal(t, multiPayload, r3)
	assert.Equal(t, 0, rem3)

	_, _, err = explicitStore.ReadAndDestroy(multiID)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	// Create and atomically Purge secret
	pPayload := []byte("purge payload\x01\x02")
	pID, err := store.Create(pPayload, time.Hour, 2)
	require.NoError(t, err)

	purgedBytes, err := store.Purge(pID)
	require.NoError(t, err)
	assert.Equal(t, pPayload, purgedBytes)

	// Purging already-purged or missing secret returns ErrSecretNotFound
	_, err = store.Purge(pID)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	_, err = store.Purge("missing-id")
	require.ErrorIs(t, err, storage.ErrSecretNotFound)
}

func TestRedisRealLuaWithMiniredis(t *testing.T) {
	mr := miniredis.RunT(t)
	store, err := New("redis://" + mr.Addr() + "/0")
	require.NoError(t, err)
	t.Cleanup(func() {
		if cl, ok := store.(interface{ Close() error }); ok {
			_ = cl.Close()
		}
	})

	// 1. Multi-read binary secret via real Lua + cjson preserving TTL across reads
	payload := []byte("miniredis-real-lua-\x00\xff")
	id, err := store.Create(payload, 30*time.Second, 2)
	require.NoError(t, err)

	got, rem, err := store.ReadAndDestroy(id)
	require.NoError(t, err)
	assert.Equal(t, payload, got)
	assert.Equal(t, 1, rem)

	// TTL must remain set after 1st decrement
	assert.Positive(t, mr.TTL(storageRedis{}.redisKey(id)))

	got2, rem2, err := store.ReadAndDestroy(id)
	require.NoError(t, err)
	assert.Equal(t, payload, got2)
	assert.Equal(t, 0, rem2)

	_, _, err = store.ReadAndDestroy(id)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	// 2. Expiration via FastForward
	expID, err := store.Create([]byte("expiring"), 5*time.Second, 1)
	require.NoError(t, err)
	mr.FastForward(10 * time.Second)
	_, _, err = store.ReadAndDestroy(expID)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	// 3. Purge
	pID, err := store.Create([]byte("purge-me"), time.Minute, 3)
	require.NoError(t, err)
	purged, err := store.Purge(pID)
	require.NoError(t, err)
	assert.Equal(t, []byte("purge-me"), purged)
	_, _, err = store.ReadAndDestroy(pID)
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	// 4. Concurrent final-read race under real Lua atomicity
	raceID, err := store.Create([]byte("only-one-winner"), time.Minute, 1)
	require.NoError(t, err)
	var winners, misses atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			_, _, readErr := store.ReadAndDestroy(raceID)
			if readErr == nil {
				winners.Add(1)
			} else {
				misses.Add(1)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int32(1), winners.Load())
	assert.Equal(t, int32(15), misses.Load())
}

func clearRedisTestEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"REDIS_URL",
		"REDIS_MASTER_NAME",
		"REDIS_SENTINEL_ADDRS",
		"REDIS_CLUSTER_ADDRS",
		"REDIS_PASSWORD",
		"REDIS_USERNAME",
		"REDIS_SENTINEL_PASSWORD",
		"REDIS_SENTINEL_USERNAME",
		"REDIS_TLS",
		"REDIS_TLS_SKIP_VERIFY",
		"REDIS_DB",
	} {
		t.Setenv(k, "")
	}
}

func TestParseRedisUniversalConfig(t *testing.T) {
	clearRedisTestEnv(t)

	t.Run("sentinel URI and TLS config", func(t *testing.T) {
		cfg, _, err := resolveRedisConfig("rediss+sentinel://otsuser:p%40ss%23word@s1:26379,s2/2?master=ots-primary&sentinel_username=sentu&sentinel_password=sentp")
		require.NoError(t, err)
		assert.Equal(t, redisModeSentinel, cfg.mode)
		assert.Equal(t, "ots-primary", cfg.masterName)
		assert.Equal(t, []string{"s1:26379", "s2:26379"}, cfg.addrs)
		assert.Equal(t, "otsuser", cfg.username)
		assert.Equal(t, "p@ss#word", cfg.password)
		assert.Equal(t, "sentu", cfg.sentinelUsername)
		assert.Equal(t, "sentp", cfg.sentinelPassword)
		assert.Equal(t, 2, cfg.db)
		require.NotNil(t, cfg.tlsConfig)
		assert.Equal(t, uint16(tls.VersionTLS12), cfg.tlsConfig.MinVersion)
	})

	t.Run("cluster URI and multi-host redis://", func(t *testing.T) {
		cfg, _, err := resolveRedisConfig("redis+cluster://node1,node2:6380?max_redirects=5&pool_size=20&dial_timeout=2s&read_timeout=3s&write_timeout=4s&max_retries=4")
		require.NoError(t, err)
		assert.Equal(t, redisModeCluster, cfg.mode)
		assert.Equal(t, []string{"node1:6379", "node2:6380"}, cfg.addrs)
		assert.Equal(t, 5, cfg.maxRedirects)
		assert.Equal(t, 20, cfg.poolSize)
		assert.Equal(t, 2*time.Second, cfg.dialTimeout)
		assert.Equal(t, 3*time.Second, cfg.readTimeout)
		assert.Equal(t, 4*time.Second, cfg.writeTimeout)
		assert.Equal(t, 4, cfg.maxRetries)

		cfgAuto, _, err := resolveRedisConfig("redis://n1:6379,n2:6379")
		require.NoError(t, err)
		assert.Equal(t, redisModeCluster, cfgAuto.mode)
		assert.Equal(t, []string{"n1:6379", "n2:6379"}, cfgAuto.addrs)

		_, _, err = resolveRedisConfig("redis+cluster://node1:6379?route_by_latency=true")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "strongly consistent")

		_, _, err = resolveRedisConfig("redis+cluster://node1:6379?route_randomly=true")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "strongly consistent")

		_, _, err = resolveRedisConfig("redis+cluster://node1:6379/1")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "logical DB 0")

		_, _, err = resolveRedisConfig("redis+sentinel://s1:26379/0")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "master")
	})
}

func TestParseRedisUniversalConfigEdgeCases(t *testing.T) {
	clearRedisTestEnv(t)

	t.Run("IPv6, fragments, anchored scheme, env overrides, and query validation", func(t *testing.T) {
		cfgV6, _, err := resolveRedisConfig("redis+cluster://[::1]:6379,[2001:db8::1]")
		require.NoError(t, err)
		assert.Equal(t, []string{"[::1]:6379", "[2001:db8::1]:6379"}, cfgV6.addrs)

		cfgV6Sent, _, err := resolveRedisConfig("redis+sentinel://[::1],2001:db8::1?master=mym&sentinel_password=%20keep%20")
		require.NoError(t, err)
		assert.Equal(t, []string{"[::1]:26379", "[2001:db8::1]:26379"}, cfgV6Sent.addrs)
		assert.Equal(t, " keep ", cfgV6Sent.sentinelPassword)

		for _, badURI := range []string{
			"redis+cluster://[::1",
			"redis+cluster://:6379",
			"redis+cluster://[::1]:",
			"redis+cluster://node1,node2?unknown_opt=1",
			"redis://s1,s2?cluster=true&master=mymaster",
			"redis+sentinel://s1?master=mymaster&max_redirects=3",
		} {
			_, _, badErr := resolveRedisConfig(badURI)
			require.Error(t, badErr, badURI)
		}

		cfgFrag, _, err := resolveRedisConfig("redis+cluster://node1:6379,node2#ignored-frag")
		require.NoError(t, err)
		assert.Equal(t, []string{"node1:6379", "node2:6379"}, cfgFrag.addrs)

		_, optPass, err := resolveRedisConfig("TCP://user:my_tcp%3A%2F%2Fpass@127.0.0.1:6379/1")
		require.NoError(t, err)
		require.NotNil(t, optPass)
		assert.Equal(t, "127.0.0.1:6379", optPass.Addr)
		assert.Equal(t, "user", optPass.Username)
		assert.Equal(t, "my_tcp://pass", optPass.Password)
		assert.Equal(t, 1, optPass.DB)

		cfgSentTCP, _, err := resolveRedisConfig("redis+sentinel://s1:26379?master=m&sentinel_password=my_tcp://pass")
		require.NoError(t, err)
		assert.Equal(t, "my_tcp://pass", cfgSentTCP.sentinelPassword)

		cfgSkip, _, err := resolveRedisConfig("rediss+cluster://node1:6379?skip_verify=true")
		require.NoError(t, err)
		assert.True(t, cfgSkip.tlsSkipVerify)
		require.NotNil(t, cfgSkip.tlsConfig)
		assert.True(t, cfgSkip.tlsConfig.InsecureSkipVerify)

		t.Setenv("REDIS_USERNAME", "env-u")
		t.Setenv("REDIS_PASSWORD", "env-p")
		t.Setenv("REDIS_DB", "4")
		_, optEnv, err := resolveRedisConfig("redis://127.0.0.1:6379")
		require.NoError(t, err)
		require.NotNil(t, optEnv)
		assert.Equal(t, "env-u", optEnv.Username)
		assert.Equal(t, "env-p", optEnv.Password)
		assert.Equal(t, 4, optEnv.DB)

		t.Setenv("REDIS_MASTER_NAME", "env-master")
		cfgAddr, _, err := resolveRedisConfig("redis://s1,s2?addr=s3:26380")
		require.NoError(t, err)
		assert.Equal(t, redisModeSentinel, cfgAddr.mode)
		assert.Equal(t, "env-master", cfgAddr.masterName)
		assert.Equal(t, []string{"s1:26379", "s2:26379", "s3:26380"}, cfgAddr.addrs)
	})

	t.Run("env var fallback for Sentinel and Cluster", func(t *testing.T) {
		t.Setenv("REDIS_MASTER_NAME", "env-master")
		t.Setenv("REDIS_SENTINEL_ADDRS", "10.0.0.1,10.0.0.2:26380")
		t.Setenv("REDIS_DB", "3")
		t.Setenv("REDIS_TLS", "true")
		cfgSent, _, err := resolveRedisConfig("")
		require.NoError(t, err)
		assert.Equal(t, redisModeSentinel, cfgSent.mode)
		assert.Equal(t, "env-master", cfgSent.masterName)
		assert.Equal(t, []string{"10.0.0.1:26379", "10.0.0.2:26380"}, cfgSent.addrs)
		assert.Equal(t, 3, cfgSent.db)
		require.NotNil(t, cfgSent.tlsConfig)

		t.Setenv("REDIS_MASTER_NAME", "")
		t.Setenv("REDIS_SENTINEL_ADDRS", "")
		t.Setenv("REDIS_CLUSTER_ADDRS", "10.0.1.1,10.0.1.2:6381")
		cfgClust, _, err := resolveRedisConfig("")
		require.NoError(t, err)
		assert.Equal(t, redisModeCluster, cfgClust.mode)
		assert.Equal(t, []string{"10.0.1.1:6379", "10.0.1.2:6381"}, cfgClust.addrs)
	})
}

func attachClusterSlotsHook(mr1, mr2 *miniredis.Miniredis) {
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

func TestRedisClusterMultiMasterHAAndCount(t *testing.T) {
	mr1 := miniredis.RunT(t)
	mr2 := miniredis.RunT(t)
	attachClusterSlotsHook(mr1, mr2)

	// Single seed URI exercises explicit NewClusterClient even with 1 seed host.
	store, err := New("redis+cluster://" + mr1.Addr())
	require.NoError(t, err)
	t.Cleanup(func() {
		if cl, ok := store.(interface{ Close() error }); ok {
			_ = cl.Close()
		}
	})

	provider, ok := store.(interface {
		RedisClient() goredis.UniversalClient
	})
	require.True(t, ok)
	assert.NotNil(t, provider.RedisClient())
	_, isCluster := provider.RedisClient().(*goredis.ClusterClient)
	assert.True(t, isCluster)

	const totalSecrets = 16
	ids := make([]string, 0, totalSecrets)
	for i := range totalSecrets {
		id, createErr := store.Create(fmt.Appendf(nil, "cluster-payload-%d", i), time.Minute, 1)
		require.NoError(t, createErr)
		ids = append(ids, id)
	}

	// Keys span both shards and Count() aggregates across both masters via ForEachMaster.
	assert.NotEmpty(t, mr1.Keys())
	assert.NotEmpty(t, mr2.Keys())
	count, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(totalSecrets), count)

	for i, id := range ids {
		if i == 0 {
			purged, purgeErr := store.Purge(id)
			require.NoError(t, purgeErr)
			assert.Equal(t, "cluster-payload-0", string(purged))
			continue
		}
		if i == 1 {
			hp, ok := store.(storage.HashPurger)
			require.True(t, ok)
			sum := sha256.Sum256([]byte(id))
			purgedByHash, hashErr := hp.PurgeByHash(hex.EncodeToString(sum[:]))
			require.NoError(t, hashErr)
			assert.Equal(t, "cluster-payload-1", string(purgedByHash))
			continue
		}
		got, rem, readErr := store.ReadAndDestroy(id)
		require.NoError(t, readErr)
		assert.Equal(t, fmt.Sprintf("cluster-payload-%d", i), string(got))
		assert.Equal(t, 0, rem)
	}
	countAfter, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(0), countAfter)

	pc, ok := store.(storage.PingChecker)
	require.True(t, ok)
	require.NoError(t, pc.Ping())

	// Partial master outage must fail Cluster Ping() rather than silently succeeding.
	mr2.Close()
	require.Error(t, pc.Ping())
}

func TestRedisKeyPrefixCachedAtInit(t *testing.T) {
	mr := miniredis.RunT(t)
	t.Setenv("REDIS_KEY", "tenant.ots")

	store, err := New("redis://" + mr.Addr() + "/0")
	require.NoError(t, err)
	t.Cleanup(func() {
		if cl, ok := store.(interface{ Close() error }); ok {
			_ = cl.Close()
		}
	})

	kp, ok := store.(interface{ RedisKeyPrefix() string })
	require.True(t, ok)
	assert.Equal(t, "tenant.ots", kp.RedisKeyPrefix())

	// Mutating REDIS_KEY after initialization does not alter cached key prefix.
	t.Setenv("REDIS_KEY", "mutated.ots")
	assert.Equal(t, "tenant.ots", kp.RedisKeyPrefix())

	id, err := store.Create([]byte("scoped"), time.Minute, 1)
	require.NoError(t, err)
	assert.True(t, mr.Exists("tenant.ots:"+id))
	n, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
}

func TestRedisSentinelFailoverHA(t *testing.T) {
	mrSentinel := miniredis.RunT(t)
	mrPrimary1 := miniredis.RunT(t)
	mrPrimary2 := miniredis.RunT(t)

	roleHook := func(c *redissrv.Peer, cmd string, _ ...string) bool {
		if strings.EqualFold(cmd, "ROLE") {
			c.WriteLen(3)
			c.WriteBulk("master")
			c.WriteInt(0)
			c.WriteLen(0)
			return true
		}
		return false
	}
	mrPrimary1.Server().SetPreHook(roleHook)
	mrPrimary2.Server().SetPreHook(roleHook)

	var mu sync.Mutex
	activeHost, activePort := "127.0.0.1", mrPrimary1.Port()
	mrSentinel.Server().SetPreHook(func(c *redissrv.Peer, cmd string, args ...string) bool {
		if !strings.EqualFold(cmd, "SENTINEL") || len(args) == 0 {
			return false
		}
		switch strings.ToUpper(args[0]) {
		case "GET-MASTER-ADDR-BY-NAME":
			mu.Lock()
			h, p := activeHost, activePort
			mu.Unlock()
			c.WriteLen(2)
			c.WriteBulk(h)
			c.WriteBulk(p)
			return true
		case "MASTERS", "SENTINELS", "REPLICAS":
			c.WriteLen(0)
			return true
		default:
			c.WriteOK()
			return true
		}
	})

	store, err := New("redis+sentinel://" + mrSentinel.Addr() + "/0?master=ots-master")
	require.NoError(t, err)
	t.Cleanup(func() {
		if cl, ok := store.(interface{ Close() error }); ok {
			_ = cl.Close()
		}
	})

	id1, err := store.Create([]byte("sentinel-primary-1"), time.Minute, 1)
	require.NoError(t, err)
	got1, _, err := store.ReadAndDestroy(id1)
	require.NoError(t, err)
	assert.Equal(t, []byte("sentinel-primary-1"), got1)

	// Simulate Sentinel master promotion to mrPrimary2.
	mu.Lock()
	activePort = mrPrimary2.Port()
	mu.Unlock()
	mrPrimary1.Close()

	require.Eventually(t, func() bool {
		id2, createErr := store.Create([]byte("sentinel-primary-2"), time.Minute, 1)
		if createErr != nil {
			return false
		}
		got2, _, readErr := store.ReadAndDestroy(id2)
		return readErr == nil && string(got2) == "sentinel-primary-2"
	}, 5*time.Second, 50*time.Millisecond)

	if pc, ok := store.(storage.PingChecker); ok {
		require.NoError(t, pc.Ping())
	}
	idPurge, err := store.Create([]byte("sentinel-purge"), time.Minute, 1)
	require.NoError(t, err)
	nBefore, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(1), nBefore)

	purged, err := store.Purge(idPurge)
	require.NoError(t, err)
	assert.Equal(t, []byte("sentinel-purge"), purged)
	nAfter, err := store.Count()
	require.NoError(t, err)
	assert.Equal(t, int64(0), nAfter)

	idHash, err := store.Create([]byte("sentinel-hash-purge"), time.Minute, 1)
	require.NoError(t, err)
	sum := sha256.Sum256([]byte(idHash))
	hp := store.(storage.HashPurger)
	hashPurged, err := hp.PurgeByHash(hex.EncodeToString(sum[:]))
	require.NoError(t, err)
	assert.Equal(t, []byte("sentinel-hash-purge"), hashPurged)
	_, err = hp.PurgeByHash(hex.EncodeToString(sum[:]))
	require.ErrorIs(t, err, storage.ErrSecretNotFound)
}

func TestRedisZeroTTLAndLegacyFallbackPaths(t *testing.T) {
	mr := miniredis.RunT(t)
	store, err := New("redis://" + mr.Addr() + "/0")
	require.NoError(t, err)
	t.Cleanup(func() {
		if cl, ok := store.(interface{ Close() error }); ok {
			_ = cl.Close()
		}
	})

	// expireIn == 0 preserves persistent key without TTL across multi-read until final read.
	id, err := store.Create([]byte("no-ttl-redis"), 0, 2)
	require.NoError(t, err)
	got1, rem1, err := store.ReadAndDestroy(id)
	require.NoError(t, err)
	assert.Equal(t, []byte("no-ttl-redis"), got1)
	assert.Equal(t, 1, rem1)
	assert.Equal(t, time.Duration(0), mr.TTL(store.(interface{ RedisKeyPrefix() string }).RedisKeyPrefix()+":"+id))

	_, rem2, err := store.ReadAndDestroy(id)
	require.NoError(t, err)
	assert.Equal(t, 0, rem2)

	// Legacy non-0x02 raw payloads still read and purge cleanly.
	prefix := store.(interface{ RedisKeyPrefix() string }).RedisKeyPrefix()
	require.NoError(t, mr.Set(prefix+":legacy-read", "raw-legacy-secret"))
	legacyGot, legacyRem, err := store.ReadAndDestroy("legacy-read")
	require.NoError(t, err)
	assert.Equal(t, []byte("raw-legacy-secret"), legacyGot)
	assert.Equal(t, 0, legacyRem)

	require.NoError(t, mr.Set(prefix+":legacy-purge", "raw-legacy-purge"))
	legacyPurged, err := store.Purge("legacy-purge")
	require.NoError(t, err)
	assert.Equal(t, []byte("raw-legacy-purge"), legacyPurged)
}

func TestRedisClusterZeroMastersAndHashMissErrors(t *testing.T) {
	mr1 := miniredis.RunT(t)
	mr2 := miniredis.RunT(t)
	attachClusterSlotsHook(mr1, mr2)

	store, err := New("redis+cluster://" + mr1.Addr())
	require.NoError(t, err)
	t.Cleanup(func() {
		if cl, ok := store.(interface{ Close() error }); ok {
			_ = cl.Close()
		}
	})

	_, err = store.(storage.HashPurger).PurgeByHash(strings.Repeat("a", 64))
	require.ErrorIs(t, err, storage.ErrSecretNotFound)

	// Closing all masters causes Ping() and PurgeByHash() to fail
	mr1.Close()
	mr2.Close()
	require.Error(t, store.(storage.PingChecker).Ping())
	_, err = store.(storage.HashPurger).PurgeByHash(strings.Repeat("a", 64))
	require.Error(t, err)
}

func TestRedisSecretProtectorAndURLGuards(t *testing.T) {
	clearRedisTestEnv(t)

	rawKey, err := libsecsecrets.GenerateRawKey()
	require.NoError(t, err)
	decodedKey, err := libsecsecrets.ResolveKey(t.Context(), rawKey, "", "")
	require.NoError(t, err)
	t.Cleanup(func() { secsecrets.ZeroBuffer(decodedKey) })

	ctRedisPass, err := libsecsecrets.Encrypt(t.Context(), "super-redis-secret", decodedKey)
	require.NoError(t, err)
	ctSentinelPass, err := libsecsecrets.Encrypt(t.Context(), "super-sentinel-secret", decodedKey)
	require.NoError(t, err)

	t.Run("rejects inline v1:gcm: and v2:gcm: ciphertexts embedded inside REDIS_URL including base64 slash", func(t *testing.T) {
		for _, badURL := range []string{
			"redis://:v1:gcm:abc123@127.0.0.1:6379/0",
			"redis://:v1:gcm:AbCd/EfGh=@127.0.0.1:6379/0",
			"redis://:v1%3Agcm%3Aabc123@127.0.0.1:6379/0",
			"redis://:v2:gcm:AbCd/EfGh=@127.0.0.1:6379/0",
			"redis+sentinel://127.0.0.1:26379?master=ots&sentinel_password=" + ctSentinelPass,
			"redis+cluster://127.0.0.1:6379?password=" + ctRedisPass,
		} {
			_, _, resolveErr := resolveRedisConfigWithCredentials(badURL, Credentials{})
			require.ErrorIs(t, resolveErr, secsecrets.ErrEncryptedRedisURL, badURL)
		}
	})

	t.Run("direct Credentials enforces RequireEncrypted unless PreResolved is set", func(t *testing.T) {
		_, _, directPlainErr := resolveRedisConfigWithCredentials("redis://127.0.0.1:6379/0", Credentials{
			Password:    "plaintext-override", //#nosec:G101 // Negative test input verifying strict rejection
			HasPassword: true,
			SecSecrets:  secsecrets.Options{RequireEncrypted: true},
		})
		require.ErrorIs(t, directPlainErr, secsecrets.ErrPlaintextSecret)

		_, optPreResolved, preErr := resolveRedisConfigWithCredentials("redis://127.0.0.1:6379/0", Credentials{
			Password:    "v1:gcm:literal-decrypted-value", //#nosec:G101 // Synthetic test fixture verifying PreResolved passthrough
			HasPassword: true,
			PreResolved: true,
			SecSecrets:  secsecrets.Options{RequireEncrypted: true},
		})
		require.NoError(t, preErr)
		require.NotNil(t, optPreResolved)
		assert.Equal(t, "v1:gcm:literal-decrypted-value", optPreResolved.Password)
	})

	t.Run("decrypts REDIS_PASSWORD via env fallback for miniredis RequireAuth without mutating env", func(t *testing.T) {
		mr := miniredis.RunT(t)
		mr.RequireAuth("super-redis-secret")

		t.Setenv(secsecrets.DefaultKeyEnv, rawKey)
		t.Setenv("REDIS_PASSWORD", ctRedisPass)
		t.Setenv("REDIS_URL", "redis://"+mr.Addr()+"/0")

		store, storeErr := New()
		require.NoError(t, storeErr)
		t.Cleanup(func() {
			if cl, ok := store.(interface{ Close() error }); ok {
				_ = cl.Close()
			}
		})

		id, createErr := store.Create([]byte("protected-redis-payload"), time.Minute, 1)
		require.NoError(t, createErr)
		got, rem, readErr := store.ReadAndDestroy(id)
		require.NoError(t, readErr)
		assert.Equal(t, []byte("protected-redis-payload"), got)
		assert.Equal(t, 0, rem)

		// Encrypted env var must remain encrypted in process environment.
		assert.Equal(t, ctRedisPass, os.Getenv("REDIS_PASSWORD"))
	})

	t.Run("decrypts sentinel env password and enforces strict RequireEncrypted policy", func(t *testing.T) {
		t.Setenv(secsecrets.DefaultKeyEnv, rawKey)
		t.Setenv("REDIS_PASSWORD", ctRedisPass)
		t.Setenv("REDIS_SENTINEL_PASSWORD", ctSentinelPass)
		t.Setenv("REDIS_MASTER_NAME", "ots-ha")
		t.Setenv("REDIS_SENTINEL_ADDRS", "127.0.0.1:26379")

		cfg, _, cfgErr := resolveRedisConfigWithCredentials("", Credentials{
			SecSecrets: secsecrets.Options{RequireEncrypted: true},
		})
		require.NoError(t, cfgErr)
		assert.Equal(t, "super-redis-secret", cfg.password)
		assert.Equal(t, "super-sentinel-secret", cfg.sentinelPassword)

		t.Setenv("REDIS_PASSWORD", "plaintext-redis-password")
		_, _, strictErr := resolveRedisConfigWithCredentials("", Credentials{
			SecSecrets: secsecrets.Options{RequireEncrypted: true},
		})
		require.ErrorIs(t, strictErr, secsecrets.ErrPlaintextSecret)

		t.Setenv("REDIS_PASSWORD", "")
		_, _, inlinePlainErr := resolveRedisConfigWithCredentials("redis://:plaintext@127.0.0.1:6379/0", Credentials{
			SecSecrets: secsecrets.Options{RequireEncrypted: true},
		})
		require.ErrorIs(t, inlinePlainErr, secsecrets.ErrPlaintextSecret)
	})
}

func TestRedisPreResolvedSentinelAndDBOverrides(t *testing.T) {
	clearRedisTestEnv(t)

	rawKey, err := libsecsecrets.GenerateRawKey()
	require.NoError(t, err)
	decodedKey, err := libsecsecrets.ResolveKey(t.Context(), rawKey, "", "")
	require.NoError(t, err)
	t.Cleanup(func() { secsecrets.ZeroBuffer(decodedKey) })

	ctSentinelPass, err := libsecsecrets.Encrypt(t.Context(), "super-sentinel-secret", decodedKey)
	require.NoError(t, err)

	t.Setenv("REDIS_SENTINEL_PASSWORD", ctSentinelPass)
	cfgSent, _, sentErr := resolveRedisConfigWithCredentials("redis+sentinel://127.0.0.1:26379/0?master=ots-master", Credentials{
		SentinelPassword:    "super-sentinel-secret",
		HasSentinelPassword: true,
		PreResolved:         true,
		SecSecrets:          secsecrets.Options{RequireEncrypted: true},
	})
	require.NoError(t, sentErr)
	assert.Equal(t, "super-sentinel-secret", cfgSent.sentinelPassword)
	assert.Equal(t, ctSentinelPass, os.Getenv("REDIS_SENTINEL_PASSWORD"))

	cfgQueryKeep, _, keepErr := resolveRedisConfigWithCredentials("redis+sentinel://127.0.0.1:26379/0?master=ots-master&sentinel_password=url-pass", Credentials{
		SentinelPassword:    "env-plain",
		HasSentinelPassword: true,
		PreResolved:         true,
		SecSecrets:          secsecrets.Options{RequireEncrypted: false},
	})
	require.NoError(t, keepErr)
	assert.Equal(t, "url-pass", cfgQueryKeep.sentinelPassword)

	_, _, strictQueryErr := resolveRedisConfigWithCredentials("redis+sentinel://127.0.0.1:26379/0?master=ots-master&sentinel_password=url-pass", Credentials{
		SentinelPassword:    "env-plain",
		HasSentinelPassword: true,
		PreResolved:         true,
		SecSecrets:          secsecrets.Options{RequireEncrypted: true},
	})
	require.ErrorIs(t, strictQueryErr, secsecrets.ErrPlaintextSecret)

	t.Setenv("REDIS_DB", "2")
	_, optDB, dbErr := resolveRedisConfigWithCredentials("redis://127.0.0.1:6379/0", Credentials{
		Password:    "pre-plain",
		HasPassword: true,
		PreResolved: true,
	})
	require.NoError(t, dbErr)
	assert.Equal(t, "pre-plain", optDB.Password)
	assert.Equal(t, 2, optDB.DB)
}
