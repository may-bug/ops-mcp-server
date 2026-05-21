package boundary

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"mcp-server/internal/config"
)

// ApprovalToken represents a one-time approval token.
type ApprovalToken struct {
	Token     string
	CreatedAt time.Time
	TTL       time.Duration
	Used      bool
}

// ApprovalManager manages approval tokens for risky operations.
type ApprovalManager struct {
	tokens sync.Map // token string -> *ApprovalToken
	ttl    time.Duration
	enabled bool
}

// NewApprovalManager creates a new approval manager.
func NewApprovalManager(cfg *config.ApprovalConfig) *ApprovalManager {
	ttl, _ := time.ParseDuration(cfg.TokenTTL)
	if ttl == 0 {
		ttl = 5 * time.Minute
	}
	return &ApprovalManager{
		ttl:    ttl,
		enabled: cfg.Enabled,
	}
}

// GenerateToken creates a new approval token.
func (am *ApprovalManager) GenerateToken() *ApprovalToken {
	b := make([]byte, 16)
	rand.Read(b)
	token := &ApprovalToken{
		Token:     hex.EncodeToString(b),
		CreatedAt: time.Now(),
		TTL:       am.ttl,
	}
	am.tokens.Store(token.Token, token)

	// Clean up expired tokens periodically
	go func() {
		time.Sleep(token.TTL)
		am.tokens.Delete(token.Token)
	}()

	return token
}

// Validate checks if an approval token is valid.
func (am *ApprovalManager) Validate(tokenStr string) bool {
	if !am.enabled {
		return true
	}

	val, ok := am.tokens.Load(tokenStr)
	if !ok {
		return false
	}

	token := val.(*ApprovalToken)
	if token.Used {
		return false
	}

	if time.Since(token.CreatedAt) > token.TTL {
		am.tokens.Delete(tokenStr)
		return false
	}

	// Mark as used
	token.Used = true
	am.tokens.Delete(tokenStr)
	return true
}

// Enabled returns whether approval is required.
func (am *ApprovalManager) Enabled() bool {
	return am.enabled
}
