package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestIPRateLimiter(t *testing.T) {
	limiter := newIPRateLimiter(3, 1*time.Minute)

	ip := "192.168.1.100"

	assert.True(t, limiter.Allow(ip))
	assert.True(t, limiter.Allow(ip))
	assert.True(t, limiter.Allow(ip))
	assert.False(t, limiter.Allow(ip)) // 4th request rejected
}

func TestGetClientIP(t *testing.T) {
	cust.TrustedProxies = nil
	cust.ResolvedTrustedCIDRs = nil
	cust.ResolvedTrustedIPs = nil

	// Unconfigured trustedProxies must fail closed and ignore spoofed proxy headers.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	req.RemoteAddr = "198.51.100.42:54321"
	req.Header.Set("X-Forwarded-For", "203.0.113.195, 70.41.3.18")
	req.Header.Set("X-Real-IP", "203.0.113.195")

	ip := getClientIP(req)
	assert.Equal(t, "198.51.100.42", ip)
}

func TestGetClientIPTrustedProxies(t *testing.T) {
	cust.TrustedProxies = []string{" 10.0.0.0/8 "}
	cust.ApplyFixes()

	// Trusted proxy source (10.0.0.5) -> X-Forwarded-For honored
	req1 := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	req1.RemoteAddr = "10.0.0.5:12345"
	req1.Header.Set("X-Forwarded-For", "203.0.113.195")
	assert.Equal(t, "203.0.113.195", getClientIP(req1))

	// Right-to-left parsing prevents leftmost X-Forwarded-For spoofing behind multi-hop trusted proxies
	reqSpoof := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	reqSpoof.RemoteAddr = "10.0.0.5:12345"
	reqSpoof.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.195, 10.0.0.9")
	assert.Equal(t, "203.0.113.195", getClientIP(reqSpoof))

	// Invalid / non-IP X-Forwarded-For falls back safely to RemoteAddr
	reqInvalid := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	reqInvalid.RemoteAddr = "10.0.0.5:12345"
	reqInvalid.Header.Set("X-Forwarded-For", "not-an-ip-string")
	assert.Equal(t, "10.0.0.5", getClientIP(reqInvalid))

	// Untrusted source (198.51.100.2) -> X-Forwarded-For ignored (anti-spoofing)
	req2 := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	req2.RemoteAddr = "198.51.100.2:12345"
	req2.Header.Set("X-Forwarded-For", "203.0.113.195")
	assert.Equal(t, "198.51.100.2", getClientIP(req2))

	// Multi-header X-Forwarded-For honors rightmost untrusted IP across header boundaries
	reqMultiHdr := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	reqMultiHdr.RemoteAddr = "10.0.0.5:12345"
	reqMultiHdr.Header.Add("X-Forwarded-For", "198.51.100.77")
	reqMultiHdr.Header.Add("X-Forwarded-For", "10.0.0.9")
	assert.Equal(t, "198.51.100.77", getClientIP(reqMultiHdr))

	// Reset cust.TrustedProxies
	cust.TrustedProxies = nil
	cust.ApplyFixes()
}

func TestIPRateLimiterSharding(t *testing.T) {
	limiter := newIPRateLimiter(2, 1*time.Minute)

	ips := []string{"192.168.1.1", "10.0.0.2", "172.16.0.3", "1.1.1.1"}
	for _, ip := range ips {
		assert.True(t, limiter.Allow(ip))
		assert.True(t, limiter.Allow(ip))
		assert.False(t, limiter.Allow(ip)) // 3rd request per IP rejected
	}
}

func TestIPRateLimiterConcurrentAndWindowExpiry(t *testing.T) {
	t.Run("parallel stress", func(t *testing.T) {
		limiter := newIPRateLimiter(50, time.Minute)
		defer limiter.Close()

		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				for range 25 {
					limiter.Allow("203.0.113.10")
					limiter.Allow("203.0.113.11")
				}
			})
		}
		wg.Wait()
		assert.False(t, limiter.Allow("203.0.113.10"))
	})

	t.Run("virtual-time window expiration", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			limiter := newIPRateLimiter(2, 10*time.Second)
			defer limiter.Close()

			assert.True(t, limiter.Allow("198.51.100.9"))
			assert.True(t, limiter.Allow("198.51.100.9"))
			assert.False(t, limiter.Allow("198.51.100.9"))

			time.Sleep(11 * time.Second)
			assert.True(t, limiter.Allow("198.51.100.9"))
		})
	})
}
