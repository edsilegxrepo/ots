// Package redis implements a Redis backed storage for secrets using binary entry framing.
package redis

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	redis "github.com/redis/go-redis/v9"

	"github.com/edsilegxrepo/ots/pkg/storage"
)

const (
	redisDefaultPrefix = "io.ots.secret"
	redisScanCount     = 100
	redisPingTimeout   = 5 * time.Second
	redisOpTimeout     = 10 * time.Second
	redisCountTimeout  = 15 * time.Second
)

type storageRedis struct {
	conn      redis.UniversalClient
	keyPrefix string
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

// New returns a new Redis backed storage using storageURL when provided or REDIS_URL/env fallback.
// Supports Standalone (redis://, rediss://), Sentinel (redis+sentinel://), and Cluster (redis+cluster://).
func New(storageURL ...string) (storage.Storage, error) {
	return NewWithCredentials(Credentials{}, storageURL...)
}

// NewWithCredentials returns a Redis backed storage using explicit Credentials overrides and SecretProtector policy options.
func NewWithCredentials(creds Credentials, storageURL ...string) (storage.Storage, error) {
	rawURL := ""
	if len(storageURL) > 0 {
		rawURL = strings.TrimSpace(storageURL[0])
	}

	conn, err := newUniversalRedisClientWithCredentials(rawURL, creds)
	if err != nil {
		return nil, err
	}

	s := &storageRedis{
		conn:      conn,
		keyPrefix: resolveRedisKeyPrefix(),
	}
	if err := s.Ping(); err != nil {
		_ = conn.Close()
		return nil, err
	}

	return s, nil
}

// Close closes the underlying Redis client connection pool.
func (s storageRedis) Close() error {
	if err := s.conn.Close(); err != nil {
		return fmt.Errorf("closing redis client: %w", err)
	}
	return nil
}

func (s storageRedis) Count() (n int64, err error) {
	pattern := s.redisKey("*")
	ctx, cancel := context.WithTimeout(context.Background(), redisCountTimeout)
	defer cancel()
	if cc, ok := s.conn.(*redis.ClusterClient); ok {
		var total atomic.Int64
		err = cc.ForEachMaster(ctx, func(mCtx context.Context, shard *redis.Client) error {
			shardCount, scanErr := countKeysOnClient(mCtx, shard, pattern)
			if scanErr != nil {
				return scanErr
			}
			total.Add(shardCount)
			return nil
		})
		if err != nil {
			return 0, fmt.Errorf("scanning cluster shards: %w", err)
		}
		return total.Load(), nil
	}
	return countKeysOnClient(ctx, s.conn, pattern)
}

func countKeysOnClient(ctx context.Context, client redis.Cmdable, pattern string) (n int64, err error) {
	var cursor uint64
	for {
		var keys []string
		keys, cursor, err = client.Scan(ctx, cursor, pattern, redisScanCount).Result()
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

	ctx, cancel := context.WithTimeout(context.Background(), redisOpTimeout)
	defer cancel()
	if err := s.conn.Set(ctx, s.redisKey(id), data, expireIn).Err(); err != nil {
		return "", fmt.Errorf("writing redis key: %w", err)
	}

	return id, nil
}

// Ping verifies live Redis connectivity for readiness/health checks (including every master shard in Cluster mode).
func (s storageRedis) Ping() error {
	ctx, cancel := context.WithTimeout(context.Background(), redisPingTimeout)
	defer cancel()
	if cc, ok := s.conn.(*redis.ClusterClient); ok {
		var masterCount atomic.Int64
		if err := cc.ForEachMaster(ctx, func(mCtx context.Context, shard *redis.Client) error {
			masterCount.Add(1)
			if pingErr := shard.Ping(mCtx).Err(); pingErr != nil {
				return fmt.Errorf("pinging redis cluster master: %w", pingErr)
			}
			return nil
		}); err != nil {
			return fmt.Errorf("pinging redis cluster: %w", err)
		}
		if masterCount.Load() == 0 {
			return errors.New("pinging redis cluster: no active master shards available")
		}
		return nil
	}
	if err := s.conn.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("pinging redis server: %w", err)
	}
	return nil
}

// Purge immediately and atomically destroys a stored secret entry in Redis.
func (s storageRedis) Purge(id string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), redisOpTimeout)
	defer cancel()
	val, err := luaPurge.Run(ctx, s.conn, []string{s.redisKey(id)}).Result()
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

// PurgeByHash locates and atomically destroys the Redis secret whose ID SHA-256 hex digest equals idHash.
func (s storageRedis) PurgeByHash(idHash string) ([]byte, error) {
	prefix := s.RedisKeyPrefix() + ":"
	pattern := prefix + "*"
	ctx, cancel := context.WithTimeout(context.Background(), redisCountTimeout)
	defer cancel()

	var (
		matchedMu sync.Mutex
		matchedID string
	)
	if cc, ok := s.conn.(*redis.ClusterClient); ok {
		err := cc.ForEachMaster(ctx, func(mCtx context.Context, shard *redis.Client) error {
			found, scanErr := findMatchingIDOnClient(mCtx, shard, pattern, prefix, idHash)
			if scanErr != nil {
				return scanErr
			}
			if found != "" {
				matchedMu.Lock()
				if matchedID == "" {
					matchedID = found
				}
				matchedMu.Unlock()
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("scanning cluster shards for hash: %w", err)
		}
	} else {
		var err error
		matchedID, err = findMatchingIDOnClient(ctx, s.conn, pattern, prefix, idHash)
		if err != nil {
			return nil, err
		}
	}
	if matchedID == "" {
		return nil, storage.ErrSecretNotFound
	}
	return s.Purge(matchedID)
}

func findMatchingIDOnClient(ctx context.Context, client redis.Cmdable, pattern, keyPrefix, idHash string) (string, error) {
	var cursor uint64
	for {
		keys, nextCursor, err := client.Scan(ctx, cursor, pattern, redisScanCount).Result()
		if err != nil {
			return "", fmt.Errorf("scanning stored keys for hash: %w", err)
		}
		for _, k := range keys {
			if secretID, ok := strings.CutPrefix(k, keyPrefix); ok && storage.MatchesIDHash(secretID, idHash) {
				return secretID, nil
			}
		}
		cursor = nextCursor
		if cursor == 0 {
			break
		}
	}
	return "", nil
}

func (s storageRedis) ReadAndDestroy(id string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), redisOpTimeout)
	defer cancel()
	res, err := luaReadAndDestroy.Run(ctx, s.conn, []string{s.redisKey(id)}).Result()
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

// RedisClient exposes the pooled Redis UniversalClient (Standalone/Sentinel/Cluster) so auxiliary subsystems can share it.
func (s storageRedis) RedisClient() redis.UniversalClient { return s.conn }

// RedisKeyPrefix returns the configured Redis key prefix resolved during engine initialization.
func (s storageRedis) RedisKeyPrefix() string {
	if s.keyPrefix != "" {
		return s.keyPrefix
	}
	return resolveRedisKeyPrefix()
}

// Type returns the canonical storage backend identifier.
func (storageRedis) Type() string { return "redis" }

func (s storageRedis) redisKey(id string) string {
	return strings.Join([]string{s.RedisKeyPrefix(), id}, ":")
}

func resolveRedisKeyPrefix() string {
	if prfx := strings.TrimSpace(os.Getenv("REDIS_KEY")); prfx != "" {
		return prfx
	}
	return redisDefaultPrefix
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
