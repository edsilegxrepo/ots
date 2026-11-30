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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
}
