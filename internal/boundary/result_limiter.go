package boundary

import (
	"strings"
)

// ResultLimiter applies output size limits to tool results.
type ResultLimiter struct {
	maxBytes int
}

// NewResultLimiter creates a new result limiter.
func NewResultLimiter(maxBytes int) *ResultLimiter {
	if maxBytes == 0 {
		maxBytes = 1024 * 1024 // 1MB default
	}
	return &ResultLimiter{maxBytes: maxBytes}
}

// Apply truncates text if it exceeds the byte limit.
// Returns the (possibly truncated) text and whether truncation occurred.
func (rl *ResultLimiter) Apply(text string) (string, bool) {
	if len(text) <= rl.maxBytes {
		return text, false
	}

	// Truncate at the nearest newline boundary
	truncated := text[:rl.maxBytes]
	if idx := strings.LastIndex(truncated, "\n"); idx > rl.maxBytes/2 {
		truncated = truncated[:idx]
	}
	return truncated + "\n... [TRUNCATED: output exceeded size limit]", true
}

// ApplyBytes truncates a byte slice.
func (rl *ResultLimiter) ApplyBytes(data []byte) ([]byte, bool) {
	if len(data) <= rl.maxBytes {
		return data, false
	}
	truncated := make([]byte, rl.maxBytes)
	copy(truncated, data[:rl.maxBytes])
	return truncated, true
}
