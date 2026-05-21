package boundary

import (
	"sync"
	"time"
)

// TokenBucket implements a simple token bucket rate limiter.
type TokenBucket struct {
	rate       float64 // tokens per second
	capacity   float64
	tokens     float64
	lastRefill time.Time
	mu         sync.Mutex
}

// NewTokenBucket creates a new token bucket rate limiter.
func NewTokenBucket(ratePerSecond float64, capacity int) *TokenBucket {
	return &TokenBucket{
		rate:       ratePerSecond,
		capacity:   float64(capacity),
		tokens:     float64(capacity),
		lastRefill: time.Now(),
	}
}

// Allow checks if a request is allowed. Returns true if allowed, false if rate limited.
func (tb *TokenBucket) Allow() bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(tb.lastRefill).Seconds()
	tb.tokens += elapsed * tb.rate
	if tb.tokens > tb.capacity {
		tb.tokens = tb.capacity
	}
	tb.lastRefill = now

	if tb.tokens >= 1 {
		tb.tokens--
		return true
	}
	return false
}

// RateLimiter provides rate limiting for MCP tool calls.
type RateLimiter struct {
	bucket  *TokenBucket
	enabled bool
}

// NewRateLimiter creates a new rate limiter.
func NewRateLimiter(enabled bool, rps int) *RateLimiter {
	return &RateLimiter{
		bucket:  NewTokenBucket(float64(rps), rps),
		enabled: enabled,
	}
}

// Allow checks if the request is within rate limits.
func (rl *RateLimiter) Allow() bool {
	if !rl.enabled {
		return true
	}
	return rl.bucket.Allow()
}
