package tools

import (
	"context"
	"fmt"
	"sync"
)

// ExecutionContext provides context for tool execution.
type ExecutionContext struct {
	Context   context.Context
	Arguments map[string]interface{}
	SessionID string
	ClientIP  string
	RequestID string

}

// ToolResult represents the result of a tool execution.
type ToolResult struct {
	Text      string                   `json:"text,omitempty"`
	Data      interface{}              `json:"data,omitempty"`
	Content   []map[string]interface{} `json:"content,omitempty"`
	Truncated bool                     `json:"truncated,omitempty"`
}

// ToolParam defines a parameter for a tool.
type ToolParam struct {
	Name        string      `json:"name"`
	Type        string      `json:"type"`
	Description string      `json:"description"`
	Required    bool        `json:"required"`
	Default     interface{} `json:"default,omitempty"`
}

// ToolHandler is the function signature for tool execution.
type ToolHandler func(ctx *ExecutionContext) (*ToolResult, error)

// Tool represents a registered MCP tool.
type Tool struct {
	Name        string
	Description string
	Parameters  []ToolParam
	RiskLevel   RiskLevel
	Handler     ToolHandler
}

// RiskLevel classifies the risk of a tool.
type RiskLevel int

const (
	RiskSafe       RiskLevel = iota
	RiskRestricted
	RiskSensitive
	RiskDangerous
	RiskBlocked
)

func (r RiskLevel) String() string {
	switch r {
	case RiskSafe:
		return "safe"
	case RiskRestricted:
		return "restricted"
	case RiskSensitive:
		return "sensitive"
	case RiskDangerous:
		return "dangerous"
	case RiskBlocked:
		return "blocked"
	default:
		return "unknown"
	}
}

// Registry manages tool registration and lookup.
type Registry struct {
	tools map[string]*Tool
	mu    sync.RWMutex
}

// NewRegistry creates a new tool registry.
func NewRegistry() *Registry {
	return &Registry{
		tools: make(map[string]*Tool),
	}
}

// Register adds a tool to the registry.
func (r *Registry) Register(tool *Tool) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.tools[tool.Name]; exists {
		return fmt.Errorf("tool already registered: %s", tool.Name)
	}

	r.tools[tool.Name] = tool
	return nil
}

// GetTool retrieves a tool by name.
func (r *Registry) GetTool(name string) *Tool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.tools[name]
}

// ListTools returns all registered tools.
func (r *Registry) ListTools() []*Tool {
	r.mu.RLock()
	defer r.mu.RUnlock()

	tools := make([]*Tool, 0, len(r.tools))
	for _, t := range r.tools {
		tools = append(tools, t)
	}
	return tools
}

// Unregister removes a tool from the registry.
func (r *Registry) Unregister(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.tools, name)
}
