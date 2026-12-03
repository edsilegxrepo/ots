package auth

import (
	"strings"
	"sync"
	"time"
)

const (
	defaultLoginIPLimit      = 15
	defaultLoginAccountLimit = 5
	defaultLoginWindow       = 15 * time.Minute
	loginLimiterCleanPeriod  = 5 * time.Minute
	maxLoginLimiterKeys      = 10000
)

// loginRateLimiter enforces sliding-window failure backoff independently per IP and normalized account name.
type loginRateLimiter struct {
	mu        sync.Mutex
	attempts  map[string][]time.Time
	ipLimit   int
	acctLimit int
	window    time.Duration
	stopChan  chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func newLoginRateLimiter(ipLimit, acctLimit int, window time.Duration) *loginRateLimiter {
	if ipLimit <= 0 {
		ipLimit = defaultLoginIPLimit
	}
	if acctLimit <= 0 {
		acctLimit = defaultLoginAccountLimit
	}
	if window <= 0 {
		window = defaultLoginWindow
	}
	l := &loginRateLimiter{
		attempts:  make(map[string][]time.Time),
		ipLimit:   ipLimit,
		acctLimit: acctLimit,
		window:    window,
		stopChan:  make(chan struct{}),
	}
	l.wg.Go(func() {
		ticker := time.NewTicker(loginLimiterCleanPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-l.stopChan:
				return
			case <-ticker.C:
				l.cleanup()
			}
		}
	})
	return l
}

func (l *loginRateLimiter) ClearAccount(username string) {
	if l == nil {
		return
	}
	acctKey := loginAccountKey(username)
	if acctKey == "" {
		return
	}
	l.mu.Lock()
	delete(l.attempts, acctKey)
	l.mu.Unlock()
}

func (l *loginRateLimiter) Close() {
	if l == nil {
		return
	}
	l.closeOnce.Do(func() {
		close(l.stopChan)
		l.wg.Wait()
	})
}

// IsBlocked returns true when either client IP or account has exhausted failed-attempt allowance in the current window.
func (l *loginRateLimiter) IsBlocked(ip, username string) (bool, time.Duration) {
	if l == nil {
		return false, 0
	}
	now := time.Now()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	if ip != "" {
		if blocked, retry := l.checkKeyLocked("ip:"+ip, l.ipLimit, now, cutoff); blocked {
			return true, retry
		}
	}
	if acctKey := loginAccountKey(username); acctKey != "" {
		if blocked, retry := l.checkKeyLocked(acctKey, l.acctLimit, now, cutoff); blocked {
			return true, retry
		}
	}
	return false, 0
}

// RecordFailure appends a failed authentication attempt timestamp to both IP and account buckets.
func (l *loginRateLimiter) RecordFailure(ip, username string) {
	if l == nil {
		return
	}
	now := time.Now()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	if ip != "" {
		l.appendKeyLocked("ip:"+ip, now, cutoff)
	}
	if acctKey := loginAccountKey(username); acctKey != "" {
		l.appendKeyLocked(acctKey, now, cutoff)
	}
}

func (l *loginRateLimiter) appendKeyLocked(key string, now, cutoff time.Time) {
	existing, exists := l.attempts[key]
	if !exists && len(l.attempts) >= maxLoginLimiterKeys {
		l.cleanupLocked(cutoff)
		if len(l.attempts) >= maxLoginLimiterKeys {
			return
		}
	}
	valid := pruneTimestamps(existing, cutoff)
	valid = append(valid, now)
	l.attempts[key] = valid
}

func (l *loginRateLimiter) checkKeyLocked(key string, limit int, now, cutoff time.Time) (bool, time.Duration) {
	valid := pruneTimestamps(l.attempts[key], cutoff)
	if len(valid) == 0 {
		delete(l.attempts, key)
		return false, 0
	}
	l.attempts[key] = valid
	if len(valid) < limit {
		return false, 0
	}
	retry := max(valid[0].Add(l.window).Sub(now), time.Second)
	return true, retry
}

func (l *loginRateLimiter) cleanup() {
	cutoff := time.Now().Add(-l.window)
	l.mu.Lock()
	l.cleanupLocked(cutoff)
	l.mu.Unlock()
}

func (l *loginRateLimiter) cleanupLocked(cutoff time.Time) {
	for k, ts := range l.attempts {
		valid := pruneTimestamps(ts, cutoff)
		if len(valid) == 0 {
			delete(l.attempts, k)
		} else {
			l.attempts[k] = valid
		}
	}
}

func loginAccountKey(username string) string {
	trimmed := strings.ToLower(strings.TrimSpace(username))
	if trimmed == "" {
		return ""
	}
	return "acct:" + trimmed
}

func pruneTimestamps(entries []time.Time, cutoff time.Time) []time.Time {
	valid := entries[:0]
	for _, t := range entries {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}
	return valid
}
