// Package redis - Redis Storage Engine Unit Test Suite
package redis

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
	l, err := net.Listen("tcp", "127.0.0.1:0")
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

func (s *mockRedisServer) handleConn(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "*") {
			continue
		}

		var count int
		fmt.Sscanf(line, "*%d", &count)
		args := make([]string, 0, count)
		for i := 0; i < count; i++ {
			lenLine, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			var argLen int
			fmt.Sscanf(strings.TrimSpace(lenLine), "$%d", &argLen)
			buf := make([]byte, argLen+2)
			_, _ = io.ReadFull(reader, buf)
			args = append(args, string(buf[:argLen]))
		}

		if len(args) == 0 {
			continue
		}

		cmd := strings.ToUpper(args[0])
		s.mu.Lock()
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
			deleted := 0
			for _, k := range args[1:] {
				if _, ok := s.kv[k]; ok {
					delete(s.kv, k)
					deleted++
				}
			}
			_, _ = fmt.Fprintf(conn, ":%d\r\n", deleted)
		case "SCAN":
			var keys []string
			for k := range s.kv {
				keys = append(keys, k)
			}
			resp := fmt.Sprintf("*2\r\n$1\r\n0\r\n*%d\r\n", len(keys))
			for _, k := range keys {
				resp += fmt.Sprintf("$%d\r\n%s\r\n", len(k), k)
			}
			_, _ = conn.Write([]byte(resp))
		case "SCRIPT":
			if len(args) >= 3 && strings.EqualFold(args[1], "LOAD") {
				if strings.Contains(args[2], "reads_remaining") {
					_, _ = fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(luaReadAndDestroy.Hash()), luaReadAndDestroy.Hash())
				} else {
					_, _ = fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(luaPurge.Hash()), luaPurge.Hash())
				}
			} else {
				_, _ = conn.Write([]byte("$40\r\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4\r\n"))
			}
		case "EVAL", "EVALSHA":
			if len(args) >= 4 {
				scriptID := args[1]
				isPurge := scriptID == luaPurge.Hash() || (cmd == "EVAL" && !strings.Contains(scriptID, "reads_remaining"))
				key := args[3]
				val, ok := s.kv[key]
				if !ok {
					_, _ = conn.Write([]byte("$-1\r\n"))
				} else if isPurge {
					delete(s.kv, key)
					_, _ = fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(val), val)
				} else {
					var p struct {
						Payload        []byte `json:"p"`
						Secret         string `json:"secret,omitempty"`
						ReadsRemaining int    `json:"reads_remaining"`
					}
					if err := json.Unmarshal([]byte(val), &p); err == nil && (p.Payload != nil || p.Secret != "") {
						rem := p.ReadsRemaining - 1
						if rem <= 0 {
							delete(s.kv, key)
						} else {
							p.ReadsRemaining = rem
							updated, _ := json.Marshal(p)
							s.kv[key] = string(updated)
						}
						enc := "raw"
						sec := p.Secret
						if p.Payload != nil {
							sec = base64.StdEncoding.EncodeToString(p.Payload)
							enc = "b64"
						}
						resp := fmt.Sprintf("*3\r\n$%d\r\n%s\r\n:%d\r\n$%d\r\n%s\r\n", len(sec), sec, rem, len(enc), enc)
						_, _ = conn.Write([]byte(resp))
					} else {
						delete(s.kv, key)
						resp := fmt.Sprintf("*3\r\n$%d\r\n%s\r\n:0\r\n$3\r\nraw\r\n", len(val), val)
						_, _ = conn.Write([]byte(resp))
					}
				}
			} else {
				_, _ = conn.Write([]byte("$-1\r\n"))
			}
		default:
			_, _ = conn.Write([]byte("+OK\r\n"))
		}
		s.mu.Unlock()
	}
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
	assert.ErrorIs(t, err, storage.ErrSecretNotFound)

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
	assert.ErrorIs(t, err, storage.ErrSecretNotFound)

	// Create and atomically Purge secret
	pPayload := []byte("purge payload\x01\x02")
	pId, err := store.Create(pPayload, time.Hour, 2)
	require.NoError(t, err)

	purgedBytes, err := store.Purge(pId)
	require.NoError(t, err)
	assert.Equal(t, pPayload, purgedBytes)

	// Purging already-purged or missing secret returns ErrSecretNotFound
	_, err = store.Purge(pId)
	assert.ErrorIs(t, err, storage.ErrSecretNotFound)

	_, err = store.Purge("missing-id")
	assert.ErrorIs(t, err, storage.ErrSecretNotFound)
}
