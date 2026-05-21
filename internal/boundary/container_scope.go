package boundary

import (
	"strings"

	"mcp-server/internal/config"
)

// ContainerScope manages container access filtering.
type ContainerScope struct {
	enabled   bool
	allowlist []string
}

// NewContainerScope creates a new container scope filter.
func NewContainerScope(cfg *config.ContainerScopeConfig) *ContainerScope {
	return &ContainerScope{
		enabled:   cfg.Enabled,
		allowlist: cfg.Allowed,
	}
}

// IsAllowed checks if a container is in the allowed scope.
func (cs *ContainerScope) IsAllowed(containerName string) bool {
	if !cs.enabled || len(cs.allowlist) == 0 {
		return true
	}

	for _, pattern := range cs.allowlist {
		if matchPattern(pattern, containerName) {
			return true
		}
	}
	return false
}

func matchPattern(pattern, name string) bool {
	if pattern == "*" || pattern == "" {
		return true
	}

	// Simple glob: * matches anything
	if !strings.Contains(pattern, "*") {
		return pattern == name
	}

	parts := strings.Split(pattern, "*")
	rest := name
	for _, part := range parts {
		if part == "" {
			continue
		}
		idx := strings.Index(rest, part)
		if idx < 0 {
			return false
		}
		rest = rest[idx+len(part):]
	}
	return true
}
