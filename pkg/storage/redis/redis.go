// Package redis implements a Redis backed storage for secrets
package redis

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	redis "github.com/redis/go-redis/v9"

	"github.com/edsilegxrepo/ots/pkg/storage"
)

const (
	redisDefaultPrefix   = "io.ots.secret"
	redisScanCount       = 10
	redisPingTimeout     = 5 * time.Second
	redisLuaTupleWithEnc = 3
)

type (
	storageRedis struct {
		conn *redis.Client
	}

	redisPayload struct {
		Payload        []byte `json:"p"`
		Secret         string `json:"secret,omitempty"`
		ReadsRemaining int    `json:"reads_remaining"`
	}
)

//nolint:dupword // Lua nested if blocks end with matching "end" terminators
var luaReadAndDestroy = redis.NewScript(`
local key = KEYS[1]
local data = redis.call("GET", key)
if not data then
    return nil
end

local secret = data
local reads_remaining = 0
local encoding = "raw"

if string.sub(data, 1, 1) == "{" then
    local ok, secretObj = pcall(cjson.decode, data)
    if ok and type(secretObj) == "table" then
        reads_remaining = (tonumber(secretObj.reads_remaining) or 1) - 1
        if reads_remaining <= 0 then
            redis.call("DEL", key)
        else
            secretObj.reads_remaining = reads_remaining
            local pttl = redis.call("PTTL", key)
            if pttl > 0 then
                redis.call("SET", key, cjson.encode(secretObj), "PX", pttl)
            else
                redis.call("SET", key, cjson.encode(secretObj))
            end
        end

        if type(secretObj.p) == "string" then
            secret = secretObj.p
            encoding = "b64"
        elseif type(secretObj.secret) == "string" then
            secret = secretObj.secret
            encoding = "raw"
        end
        return { secret, reads_remaining, encoding }
    end -- close pcall check
end -- close JSON check

redis.call("DEL", key)
return { secret, reads_remaining, encoding }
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

	// We replace the old URI format
	//		tcp://auth:password@127.0.0.1:6379/0
	// with the new one
	//		redis://<user>:<password>@<host>:<port>/<db_number>
	// in order to maintain backwards compatibility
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
	payloadBytes := payload
	if payloadBytes == nil {
		//nolint:revive // Non-nil empty slice required so JSON encodes "" instead of null
		payloadBytes = make([]byte, 0)
	}
	reads = storage.NormalizeReads(reads)
	id := storage.GenerateUUID()
	// #nosec G117 -- Storage engine payload serialization for encrypted zero-knowledge blob persistence
	data, err := json.Marshal(redisPayload{
		Payload:        payloadBytes,
		ReadsRemaining: reads,
	})
	if err != nil {
		return "", fmt.Errorf("marshalling redis payload: %w", err)
	}

	err = s.conn.Set(context.Background(), s.redisKey(id), string(data), expireIn).Err()
	if err != nil {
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

// Purge immediately and atomically destroys a stored secret entry in Redis
func (s storageRedis) Purge(id string) ([]byte, error) {
	val, err := luaPurge.Run(context.Background(), s.conn, []string{s.redisKey(id)}).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, storage.ErrSecretNotFound
		}
		return nil, fmt.Errorf("purging redis key: %w", err)
	}

	rawStr := decodeLuaString(val)
	if rawStr == "" {
		if _, ok := val.(string); !ok {
			if _, okB := val.([]byte); !okB {
				return nil, storage.ErrSecretNotFound
			}
		}
	}

	var payload redisPayload
	if err := json.Unmarshal([]byte(rawStr), &payload); err == nil {
		if payload.Payload != nil {
			return payload.Payload, nil
		}
		if payload.Secret != "" {
			return []byte(payload.Secret), nil
		}
	}

	return []byte(rawStr), nil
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

	rawSecret := decodeLuaString(arr[0])
	encoding := "raw"
	if len(arr) >= redisLuaTupleWithEnc {
		encoding = decodeLuaString(arr[2])
	}

	var secBytes []byte
	if encoding == "b64" {
		secBytes, err = base64.StdEncoding.DecodeString(rawSecret)
		if err != nil {
			return nil, 0, fmt.Errorf("decoding redis payload: %w", err)
		}
	} else {
		secBytes = []byte(rawSecret)
	}

	readsRem, _ := arr[1].(int64)

	return secBytes, int(readsRem), nil
}

func (storageRedis) redisKey(id string) string {
	prefix := redisDefaultPrefix
	if prfx := os.Getenv("REDIS_KEY"); prfx != "" {
		prefix = prfx
	}

	return strings.Join([]string{prefix, id}, ":")
}

func decodeLuaString(v any) string {
	switch s := v.(type) {
	case string:
		return s
	case []byte:
		return string(s)
	default:
		return ""
	}
}
