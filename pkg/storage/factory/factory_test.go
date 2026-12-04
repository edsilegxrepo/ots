// Package factory - Unified Storage Engine Factory Unit Test Suite
//
// Test Strategy Explanation:
// - Factory URI Scheme Resolution: Verifies correct engine selection across memory://, sqlite://, badger://, memcached://, and unsupported schemes.
package factory

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	redissrv "github.com/alicebob/miniredis/v2/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edsilegxrepo/ots/pkg/storage"
)

func startPingableRedisStub(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go servePingableRedisConn(conn)
		}
	}()

	return "redis://" + l.Addr().String() + "/0"
}

func servePingableRedisConn(c net.Conn) {
	defer func() { _ = c.Close() }()
	r := bufio.NewReader(c)
	for {
		args, ok := readRESPArgs(r)
		if !ok {
			return
		}
		if len(args) == 0 {
			continue
		}
		switch strings.ToUpper(args[0]) {
		case "HELLO":
			_, _ = c.Write([]byte("%1\r\n$5\r\nproto\r\n:2\r\n"))
		case "PING":
			_, _ = c.Write([]byte("+PONG\r\n"))
		default:
			_, _ = c.Write([]byte("+OK\r\n"))
		}
	}
}

func readRESPArgs(r *bufio.Reader) ([]string, bool) {
	line, err := r.ReadString('\n')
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
		lenLine, err := r.ReadString('\n')
		if err != nil {
			return nil, false
		}
		var argLen int
		_, _ = fmt.Sscanf(strings.TrimSpace(lenLine), "$%d", &argLen)
		buf := make([]byte, argLen+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, false
		}
		args = append(args, string(buf[:argLen]))
	}
	return args, true
}

func TestCreateStorageEngineFactory(t *testing.T) {
	// Empty & Memory defaults
	for _, u := range []string{"", "memory", "memory://"} {
		store, err := CreateStorageEngine(u)
		require.NoError(t, err)
		assert.NotNil(t, store)
	}

	// SQLite
	storeSQLite, err := CreateStorageEngine("sqlite://:memory:")
	require.NoError(t, err)
	assert.NotNil(t, storeSQLite)

	// Badger
	storeBadger, err := CreateStorageEngine("badger://:memory:")
	require.NoError(t, err)
	assert.NotNil(t, storeBadger)

	// Memcached (including comma-separated multi-host cluster URIs)
	storeMC, err := CreateStorageEngine("memcached://127.0.0.1:11211,127.0.0.1:11212")
	require.NoError(t, err)
	assert.NotNil(t, storeMC)

	// Redis scheme with special characters and password passed through cleanly
	t.Setenv("REDIS_URL", "")
	redisStubURL := startPingableRedisStub(t)
	redisWithAuth := strings.Replace(redisStubURL, "redis://", "redis://ots:p@ss%23word@", 1)
	storeRedis, err := CreateStorageEngine(redisWithAuth)
	require.NoError(t, err)
	assert.NotNil(t, storeRedis)
	if cl, ok := storeRedis.(interface{ Close() error }); ok {
		_ = cl.Close()
	}

	// Unreachable Redis should fail startup Ping()
	_, err = CreateStorageEngine("redis://127.0.0.1:1/0")
	require.Error(t, err)

	// HA Sentinel & Cluster schemes dispatch cleanly through the Redis driver
	for _, haURI := range []string{
		"redis+sentinel://127.0.0.1:1/0?master=mymaster",
		"rediss+sentinel://127.0.0.1:1/0?master=mymaster",
		"redis-sentinel://127.0.0.1:1/0?master=mymaster",
		"redis+cluster://127.0.0.1:1,127.0.0.1:2",
		"rediss+cluster://127.0.0.1:1,127.0.0.1:2",
		"redis-cluster://127.0.0.1:1,127.0.0.1:2",
	} {
		_, haErr := CreateStorageEngine(haURI)
		require.Error(t, haErr)
		assert.Contains(t, haErr.Error(), "initializing")
		assert.NotContains(t, haErr.Error(), "unsupported storage scheme")
	}

	// Prefix error path handling for sqlite and badger
	storePrefSQLite, err := CreateStorageEngine("sqlite::memory:")
	require.NoError(t, err)
	assert.NotNil(t, storePrefSQLite)

	storePrefBadger, err := CreateStorageEngine("badger::memory:")
	require.NoError(t, err)
	assert.NotNil(t, storePrefBadger)

	// Invalid URL parse error
	_, err = CreateStorageEngine(":%invalid_url")
	require.Error(t, err)

	// Unsupported scheme
	_, err = CreateStorageEngine("ftp://localhost")
	require.Error(t, err)

	// tcp:// scheme and bare Redis schemes with env fallback
	storeTCP, err := CreateStorageEngine("tcp://" + strings.TrimPrefix(redisStubURL, "redis://"))
	require.NoError(t, err)
	assert.Equal(t, "redis", storeTCP.Type())
	if cl, ok := storeTCP.(io.Closer); ok {
		_ = cl.Close()
	}
}

func TestCreateStorageEngineBareRedisModes(t *testing.T) {
	redisURL := startPingableRedisStub(t)
	t.Run("bare redis uses REDIS_URL", func(t *testing.T) {
		t.Setenv("REDIS_URL", redisURL)
		store, err := CreateStorageEngine("redis")
		require.NoError(t, err)
		assert.Equal(t, "redis", store.Type())
		if cl, ok := store.(io.Closer); ok {
			_ = cl.Close()
		}
	})

	t.Run("bare redis+sentinel uses env vars", func(t *testing.T) {
		mrSent := miniredis.RunT(t)
		mrPrimary := miniredis.RunT(t)
		mrPrimary.Server().SetPreHook(func(c *redissrv.Peer, cmd string, _ ...string) bool {
			if strings.EqualFold(cmd, "ROLE") {
				c.WriteLen(3)
				c.WriteBulk("master")
				c.WriteInt(0)
				c.WriteLen(0)
				return true
			}
			return false
		})
		mrSent.Server().SetPreHook(func(c *redissrv.Peer, cmd string, args ...string) bool {
			if !strings.EqualFold(cmd, "SENTINEL") || len(args) == 0 {
				return false
			}
			if strings.EqualFold(args[0], "GET-MASTER-ADDR-BY-NAME") {
				c.WriteLen(2)
				c.WriteBulk("127.0.0.1")
				c.WriteBulk(mrPrimary.Port())
				return true
			}
			c.WriteLen(0)
			return true
		})

		t.Setenv("REDIS_URL", "")
		t.Setenv("REDIS_MASTER_NAME", "factory-master")
		t.Setenv("REDIS_SENTINEL_ADDRS", mrSent.Addr())
		store, err := CreateStorageEngine("redis+sentinel")
		require.NoError(t, err)
		assert.Equal(t, "redis", store.Type())
		if pc, ok := store.(storage.PingChecker); ok {
			require.NoError(t, pc.Ping())
		}
		if cl, ok := store.(io.Closer); ok {
			_ = cl.Close()
		}
	})

	t.Run("bare redis+cluster uses env vars", func(t *testing.T) {
		mr1 := miniredis.RunT(t)
		port1, _ := strconv.Atoi(mr1.Port())
		mr1.Server().SetPreHook(func(c *redissrv.Peer, cmd string, args ...string) bool {
			if strings.EqualFold(cmd, "CLUSTER") && len(args) > 0 && strings.EqualFold(args[0], "SLOTS") {
				c.WriteLen(1)
				c.WriteLen(3)
				c.WriteInt(0)
				c.WriteInt(16383)
				c.WriteLen(2)
				c.WriteBulk("127.0.0.1")
				c.WriteInt(port1)
				return true
			}
			return false
		})

		t.Setenv("REDIS_URL", "")
		t.Setenv("REDIS_MASTER_NAME", "")
		t.Setenv("REDIS_SENTINEL_ADDRS", "")
		t.Setenv("REDIS_CLUSTER_ADDRS", mr1.Addr())
		store, err := CreateStorageEngine("redis+cluster")
		require.NoError(t, err)
		assert.Equal(t, "redis", store.Type())
		if pc, ok := store.(storage.PingChecker); ok {
			require.NoError(t, pc.Ping())
		}
		if cl, ok := store.(io.Closer); ok {
			_ = cl.Close()
		}
	})
}

func TestFactoryRelativePathsAndRedissVariants(t *testing.T) {
	t.Chdir(t.TempDir())

	sqlStore, err := CreateStorageEngine("sqlite://./ots-rel.db")
	require.NoError(t, err)
	idS, err := sqlStore.Create([]byte("rel-sql"), 0, 1)
	require.NoError(t, err)
	gotS, _, err := sqlStore.ReadAndDestroy(idS)
	require.NoError(t, err)
	assert.Equal(t, []byte("rel-sql"), gotS)
	if cl, ok := sqlStore.(io.Closer); ok {
		require.NoError(t, cl.Close())
	}

	badgerStore, err := CreateStorageEngine("badger://./relative-badger")
	require.NoError(t, err)
	idB, err := badgerStore.Create([]byte("rel-badger"), 0, 1)
	require.NoError(t, err)
	gotB, _, err := badgerStore.ReadAndDestroy(idB)
	require.NoError(t, err)
	assert.Equal(t, []byte("rel-badger"), gotB)
	if cl, ok := badgerStore.(io.Closer); ok {
		require.NoError(t, cl.Close())
	}

	for _, haURI := range []string{
		"rediss-sentinel://127.0.0.1:1/0?master=mymaster",
		"rediss-cluster://127.0.0.1:1,127.0.0.1:2",
	} {
		_, tlsErr := CreateStorageEngine(haURI)
		require.Error(t, tlsErr)
		assert.NotContains(t, tlsErr.Error(), "unsupported storage scheme")
	}

	t.Setenv("REDIS_URL", "rediss://127.0.0.1:1/0")
	_, bareRedissErr := CreateStorageEngine("rediss")
	require.Error(t, bareRedissErr)
	assert.Contains(t, bareRedissErr.Error(), "initializing")
}
