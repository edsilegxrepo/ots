// Package redis implements a Redis backed storage for secrets using binary entry framing.
package redis

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	redis "github.com/redis/go-redis/v9"

	"github.com/edsilegxrepo/ots/pkg/storage"
)

const (
	redisDefaultPrefix = "io.ots.secret"
	redisScanCount     = 10
	redisPingTimeout   = 5 * time.Second
)

type storageRedis struct {
	conn *redis.Client
}

//nolint:dupword // Lua nested if blocks end with matching "end" terminators
var luaReadAndDestroy = redis.NewScript(`
local key = KEYS[1]
local data = redis.call("GET", key)
if not data then
    return nil
end

if #data >= 5 and string.byte(data, 1) == 2 then
    local b1, b2, b3, b4 = string.byte(data, 2, 5)
    local reads = ((b1 * 256 + b2) * 256 + b3) * 256 + b4
    local reads_remaining = reads - 1
    local payload = string.sub(data, 6)
    if reads_remaining <= 0 then
        redis.call("DEL", key)
        reads_remaining = 0
    else
        local updated = string.char(2,
            math.floor(reads_remaining / 16777216) % 256,
            math.floor(reads_remaining / 65536) % 256,
            math.floor(reads_remaining / 256) % 256,
            reads_remaining % 256) .. payload
        local pttl = redis.call("PTTL", key)
        if pttl > 0 then
            redis.call("SET", key, updated, "PX", pttl)
        elseif pttl == 0 then
            redis.call("SET", key, updated, "PX", 1)
        elseif pttl == -1 then
            redis.call("SET", key, updated)
        end
    end
    return { payload, reads_remaining }
end

redis.call("DEL", key)
return { data, 0 }
`)

var luaPurge = redis.NewScript(`
local key = KEYS[1]
local data = redis.call("GET", key)
if not data then
    return nil
end
redis.call("DEL", key)
return data
`)

// New returns a new Redis backed storage using storageURL when provided or REDIS_URL fallback.
func New(storageURL ...string) (storage.Storage, error) {
	rawURL := ""
	if len(storageURL) > 0 {
		rawURL = strings.TrimSpace(storageURL[0])
	}
	if rawURL == "" {
		rawURL = strings.TrimSpace(os.Getenv("REDIS_URL"))
	}
	if rawURL == "" {
		return nil, fmt.Errorf("REDIS_URL environment variable not set")
	}

	opt, err := redis.ParseURL(strings.Replace(rawURL, "tcp://", "redis://", 1))
	if err != nil {
		return nil, fmt.Errorf("parsing REDIS_URL: %w", err)
	}

	conn := redis.NewClient(opt)
	ctx, cancel := context.WithTimeout(context.Background(), redisPingTimeout)
	defer cancel()
	if err := conn.Ping(ctx).Err(); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("pinging redis server: %w", err)
	}

	return &storageRedis{
		conn: conn,
	}, nil
}

// Close closes the underlying Redis client connection pool.
func (s storageRedis) Close() error {
	if err := s.conn.Close(); err != nil {
		return fmt.Errorf("closing redis client: %w", err)
	}
	return nil
}

func (s storageRedis) Count() (n int64, err error) {
	var cursor uint64

	for {
		var keys []string

		keys, cursor, err = s.conn.Scan(context.Background(), cursor, s.redisKey("*"), redisScanCount).Result()
		if err != nil {
			return n, fmt.Errorf("scanning stored keys: %w", err)
		}

		n += int64(len(keys))
		if cursor == 0 {
			break
		}
	}

	return n, nil
}

func (s storageRedis) Create(payload []byte, expireIn time.Duration, reads int) (string, error) {
	id := storage.GenerateUUID()
	data := storage.EncodeBinaryEntry(reads, payload)

	if err := s.conn.Set(context.Background(), s.redisKey(id), data, expireIn).Err(); err != nil {
		return "", fmt.Errorf("writing redis key: %w", err)
	}

	return id, nil
}

// Ping verifies live Redis connectivity for readiness/health checks.
func (s storageRedis) Ping() error {
	ctx, cancel := context.WithTimeout(context.Background(), redisPingTimeout)
	defer cancel()
	if err := s.conn.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("pinging redis server: %w", err)
	}
	return nil
}

// Purge immediately and atomically destroys a stored secret entry in Redis.
func (s storageRedis) Purge(id string) ([]byte, error) {
	val, err := luaPurge.Run(context.Background(), s.conn, []string{s.redisKey(id)}).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, storage.ErrSecretNotFound
		}
		return nil, fmt.Errorf("purging redis key: %w", err)
	}

	rawBytes := decodeLuaBytes(val)
	if rawBytes == nil {
		return nil, storage.ErrSecretNotFound
	}

	if _, payload, decErr := storage.DecodeBinaryEntry(rawBytes); decErr == nil {
		return payload, nil
	}
	return rawBytes, nil
}

func (s storageRedis) ReadAndDestroy(id string) ([]byte, int, error) {
	res, err := luaReadAndDestroy.Run(context.Background(), s.conn, []string{s.redisKey(id)}).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, 0, storage.ErrSecretNotFound
		}
		return nil, 0, fmt.Errorf("getting and updating redis key: %w", err)
	}

	arr, ok := res.([]any)
	if !ok || len(arr) < 2 {
		return nil, 0, storage.ErrSecretNotFound
	}

	rawSecret := decodeLuaBytes(arr[0])
	if rawSecret == nil {
		return nil, 0, storage.ErrSecretNotFound
	}
	readsRem, _ := arr[1].(int64)

	return rawSecret, int(readsRem), nil
}

// RedisClient exposes the pooled Redis client so auxiliary subsystems (such as session storage) can share it.
func (s storageRedis) RedisClient() *redis.Client { return s.conn }

// Type returns the canonical storage backend identifier.
func (storageRedis) Type() string { return "redis" }

func (storageRedis) redisKey(id string) string {
	prefix := redisDefaultPrefix
	if prfx := os.Getenv("REDIS_KEY"); prfx != "" {
		prefix = prfx
	}

	return strings.Join([]string{prefix, id}, ":")
}

func decodeLuaBytes(v any) []byte {
	switch s := v.(type) {
	case string:
		return []byte(s)
	case []byte:
		return s
	default:
		return nil
	}
}
