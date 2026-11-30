// Package factory provides a unified constructor for instantiating pluggable OTS secret storage backends based on connection URI schemes.
//
// Objectives:
// - Decouple storage engine creation from main server logic and prevent Go import cycles.
// - Support pluggable storage engine schemes (memory://, redis://, memcached://, sqlite://, badger://).
// - Fallback safely to in-memory storage when no URI scheme is specified.
//
// Core Components:
// - CreateStorageEngine: Parses connection URI strings and delegates instantiation to sub-packages.
//
// Data Flow:
// 1. CreateStorageEngine(storageURL) -> Inspect scheme prefix.
// 2. memory:// -> Return memory.New()
// 3. redis:// -> Return redis.New(storageURL)
// 4. memcached:// -> Return memcached.New(storageURL)
// 5. sqlite:// -> Return sqlite.New(storageURL)
// 6. badger:// -> Return badger.New(storageURL)
package factory

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/edsilegxrepo/ots/pkg/storage"
	"github.com/edsilegxrepo/ots/pkg/storage/badger"
	"github.com/edsilegxrepo/ots/pkg/storage/memcached"
	"github.com/edsilegxrepo/ots/pkg/storage/memory"
	"github.com/edsilegxrepo/ots/pkg/storage/redis"
	"github.com/edsilegxrepo/ots/pkg/storage/sqlite"
)

// CreateStorageEngine instantiates a storage.Storage provider based on a connection URI scheme
func CreateStorageEngine(storageURL string) (storage.Storage, error) {
	trimmed := strings.TrimSpace(storageURL)
	if trimmed == "" || trimmed == "memory" || trimmed == "memory://" {
		return memory.New(), nil
	}

	scheme := ""
	if s, _, ok := strings.Cut(trimmed, "://"); ok {
		scheme = strings.ToLower(s)
	} else if s, _, ok := strings.Cut(trimmed, ":"); ok {
		scheme = strings.ToLower(s)
	} else {
		u, err := url.Parse(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid storage URL: %w", err)
		}
		scheme = strings.ToLower(u.Scheme)
	}

	switch scheme {
	case "memory":
		return memory.New(), nil
	case "redis", "rediss":
		return redis.New(trimmed)
	case "memcached":
		return memcached.New(trimmed)
	case "sqlite":
		return sqlite.New(trimmed)
	case "badger":
		return badger.New(trimmed)
	default:
		return nil, fmt.Errorf("unsupported storage scheme: %s", scheme)
	}
}
