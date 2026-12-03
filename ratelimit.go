// Package main - Sliding Window Sharded IP Rate Limiter & Trusted Proxy IP Extraction
//
// Objectives:
// - Protects public API creation endpoints (/api/create) against automated abuse, brute force attacks, and spam.
// - Implements a thread-safe sliding window algorithm per client IP address using sharded mutex buckets to minimize lock contention.
// - Provides a background periodic pruner to clean up stale IP entries and prevent memory growth.
// - Safely extracts client IP address only when requests originate from trusted reverse proxies.
package main

import (
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	numRateLimiterShards                 = 32
	defaultMaxLimiterKeysPerShard        = 512
	fnvOffsetBasis                uint32 = 2166136261
	fnvPrime                      uint32 = 16777619
	rateLimiterCleanupPeriod             = 5 * time.Minute
)

type ipRateLimiterShard struct {
	mu       sync.Mutex
	requests map[string][]time.Time
}

// ipRateLimiter manages sharded in-memory sliding window request counts for client IP addresses.
type ipRateLimiter struct {
	shards    []*ipRateLimiterShard
	limit     int
	window    time.Duration
	closeOnce sync.Once
	stopChan  chan struct{}
	wg        sync.WaitGroup
}

// newIPRateLimiter constructs an ipRateLimiter and launches a background cleanup goroutine.
func newIPRateLimiter(limit int, window time.Duration) *ipRateLimiter {
	limiter := &ipRateLimiter{
		shards:   make([]*ipRateLimiterShard, numRateLimiterShards),
		limit:    limit,
		window:   window,
		stopChan: make(chan struct{}),
	}

	for i := range numRateLimiterShards {
		limiter.shards[i] = &ipRateLimiterShard{
			requests: make(map[string][]time.Time),
		}
	}

	limiter.wg.Go(func() {
		ticker := time.NewTicker(rateLimiterCleanupPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-limiter.stopChan:
				return
			case <-ticker.C:
				limiter.cleanup()
			}
		}
	})

	return limiter
}

// Allow checks whether the specified IP has exceeded the allowed request limit in the current sliding window.
func (l *ipRateLimiter) Allow(ip string) bool {
	allowed, _ := l.AllowWithRetryAfter(ip)
	return allowed
}

// AllowWithRetryAfter records/enforces a sliding-window allowance and returns remaining wait time when blocked.
func (l *ipRateLimiter) AllowWithRetryAfter(key string) (bool, time.Duration) {
	if l == nil || l.limit <= 0 {
		return true, 0 // Rate limiting disabled
	}

	shard := l.getShard(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-l.window)

	existing, exists := shard.requests[key]
	if !exists && len(shard.requests) >= defaultMaxLimiterKeysPerShard {
		evictExpiredFromShardLocked(shard, cutoff)
		if len(shard.requests) >= defaultMaxLimiterKeysPerShard {
			evictOldestFromShardLocked(shard)
		}
	}

	valid := existing[:0]
	for _, t := range existing {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}

	if len(valid) >= l.limit {
		shard.requests[key] = valid
		retryAfter := max(valid[0].Add(l.window).Sub(now), time.Second)
		return false, retryAfter
	}

	valid = append(valid, now)
	shard.requests[key] = valid
	return true, 0
}

// Close stops the background cleanup goroutine and waits for exit.
func (l *ipRateLimiter) Close() {
	if l == nil {
		return
	}
	l.closeOnce.Do(func() {
		close(l.stopChan)
		l.wg.Wait()
	})
}

// cleanup removes expired timestamp entries from all sharded rate limiter maps.
func (l *ipRateLimiter) cleanup() {
	cutoff := time.Now().Add(-l.window)

	for _, shard := range l.shards {
		shard.mu.Lock()
		evictExpiredFromShardLocked(shard, cutoff)
		shard.mu.Unlock()
	}
}

func (l *ipRateLimiter) getShard(ip string) *ipRateLimiterShard {
	h := fnvOffsetBasis
	for i := 0; i < len(ip); i++ {
		h ^= uint32(ip[i])
		h *= fnvPrime
	}
	return l.shards[h%numRateLimiterShards]
}

func evictExpiredFromShardLocked(shard *ipRateLimiterShard, cutoff time.Time) {
	for k, timestamps := range shard.requests {
		valid := timestamps[:0]
		for _, t := range timestamps {
			if t.After(cutoff) {
				valid = append(valid, t)
			}
		}
		if len(valid) == 0 {
			delete(shard.requests, k)
		} else {
			shard.requests[k] = valid
		}
	}
}

func evictOldestFromShardLocked(shard *ipRateLimiterShard) {
	var oldestKey string
	var oldestTime time.Time
	for k, timestamps := range shard.requests {
		if len(timestamps) == 0 {
			delete(shard.requests, k)
			return
		}
		if oldestKey == "" || timestamps[0].Before(oldestTime) {
			oldestKey = k
			oldestTime = timestamps[0]
		}
	}
	if oldestKey != "" {
		delete(shard.requests, oldestKey)
	}
}

func isTrustedProxyIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, cidr := range cust.ResolvedTrustedCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	for _, singleIP := range cust.ResolvedTrustedIPs {
		if singleIP.Equal(ip) {
			return true
		}
	}
	return false
}

// isTrustedProxyRequest reports whether RemoteAddr belongs to a configured trusted reverse proxy.
func isTrustedProxyRequest(r *http.Request) bool {
	if r == nil || len(cust.TrustedProxies) == 0 {
		return false
	}
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = r.RemoteAddr
	}
	return isTrustedProxyIP(net.ParseIP(remoteHost))
}

// getClientIP extracts the client's real IP address from proxy headers if RemoteAddr originates from trusted proxies.
func getClientIP(r *http.Request) string {
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = r.RemoteAddr
	}

	remoteIP := net.ParseIP(remoteHost)
	fallbackHost := remoteHost
	if remoteIP != nil {
		fallbackHost = remoteIP.String()
	}

	// Never trust forwarding headers unless RemoteAddr matches an explicitly configured trusted proxy.
	if len(cust.TrustedProxies) == 0 || !isTrustedProxyIP(remoteIP) {
		return fallbackHost
	}

	if xffHeaders := r.Header.Values("X-Forwarded-For"); len(xffHeaders) > 0 {
		if ip := extractClientIPFromXFF(xffHeaders); ip != "" {
			return ip
		}
	}

	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		if parsed := net.ParseIP(strings.TrimSpace(xri)); parsed != nil {
			return parsed.String()
		}
	}

	return fallbackHost
}

func extractClientIPFromXFF(xffHeaders []string) string {
	// Walk headers and comma-separated hops right-to-left skipping trusted proxies without slice allocation.
	var lastValidIP net.IP
	for _, xff := range slices.Backward(xffHeaders) {
		for end := len(xff); end > 0; {
			comma := strings.LastIndexByte(xff[:end], ',')
			part := strings.TrimSpace(xff[comma+1 : end])
			parsed := net.ParseIP(part)
			if parsed == nil {
				if lastValidIP != nil {
					return lastValidIP.String()
				}
				break
			}
			lastValidIP = parsed
			if !isTrustedProxyIP(parsed) {
				return parsed.String()
			}
			if comma < 0 {
				break
			}
			end = comma
		}
	}
	if lastValidIP != nil {
		return lastValidIP.String()
	}
	return ""
}
