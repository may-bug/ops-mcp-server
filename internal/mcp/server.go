package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync"

	"mcp-server/internal/tools"
)

// Server wraps MCP server functionality.
type Server struct {
	name     string
	version  string
	registry *tools.Registry
	logger   *slog.Logger
	mu       sync.RWMutex

	// capabilities that will be reported in initialize
	capabilities map[string]interface{}
}

// NewServer creates a new MCP server.
func NewServer(name, version string, registry *tools.Registry) *Server {
	return &Server{
		name:     name,
		version:  version,
		registry: registry,
		logger:   slog.Default(),
		capabilities: map[string]interface{}{
			"tools": map[string]interface{}{},
		},
	}
}

// SetLogger sets the logger for the server.
func (s *Server) SetLogger(logger *slog.Logger) {
	s.logger = logger
}

// handleInitialize processes the MCP initialize request.
func (t *Transport) handleInitialize(ctx context.Context, w http.ResponseWriter, msg *jsonRPCRequest) {
	clientIP := getClientIP(ctx)
	sessionID := ""
	if sid, ok := ctx.Value(SessionIDKey).(string); ok {
		sessionID = sid
	}

	t.logger.Info("client connected",
		"method", "initialize",
		"client_ip", clientIP,
		"session_id", sessionID,
	)

	result := map[string]interface{}{
		"protocolVersion": "2025-11-25",
		"capabilities": map[string]interface{}{
			"tools": map[string]interface{}{},
		},
		"serverInfo": map[string]interface{}{
			"name":    t.mcpServer.name,
			"version": t.mcpServer.version,
		},
	}

	writeJSONResult(w, msg.ID, result)
}

// handleToolsList processes the MCP tools/list request.
func (t *Transport) handleToolsList(ctx context.Context, w http.ResponseWriter, msg *jsonRPCRequest) {
	toolList := t.mcpServer.registry.ListTools()

	t.logger.Info("tools/list requested",
		"client_ip", getClientIP(ctx),
		"session_id", ctx.Value(SessionIDKey),
		"tool_count", len(toolList),
	)

	mcpTools := make([]map[string]interface{}, 0, len(toolList))
	for _, tool := range toolList {
		// Build JSON Schema for input parameters
		inputSchema := buildInputSchema(tool)

		mcpTools = append(mcpTools, map[string]interface{}{
			"name":        tool.Name,
			"description": tool.Description,
			"inputSchema": inputSchema,
		})
	}

	result := map[string]interface{}{
		"tools": mcpTools,
	}

	writeJSONResult(w, msg.ID, result)
}

// handleToolsCall processes the MCP tools/call request.
func (t *Transport) handleToolsCall(ctx context.Context, w http.ResponseWriter, msg *jsonRPCRequest, sessionID string) {
	var params struct {
		Name      string                 `json:"name"`
		Arguments map[string]interface{} `json:"arguments"`
	}
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		writeJSONError(w, -32602, "Invalid params", msg.ID)
		return
	}

	tool := t.mcpServer.registry.GetTool(params.Name)
	if tool == nil {
		t.logger.Warn("tool not found",
			"tool", params.Name,
			"client_ip", getClientIP(ctx),
		)
		writeJSONError(w, -32602, fmt.Sprintf("Tool not found: %s", params.Name), msg.ID)
		return
	}

	t.logger.Info("tool call started",
		"tool", params.Name,
		"arguments", params.Arguments,
		"client_ip", getClientIP(ctx),
		"session_id", sessionID,
		"request_id", getRequestID(ctx),
	)

	execCtx := &tools.ExecutionContext{
		Context:   ctx,
		Arguments: params.Arguments,
		SessionID: sessionID,
		ClientIP:  getClientIP(ctx),
		RequestID: getRequestID(ctx),
	}

	result, err := tool.Handler(execCtx)
	if err != nil {
		t.logger.Error("tool call failed",
			"tool", params.Name,
			"error", err,
			"client_ip", getClientIP(ctx),
			"session_id", sessionID,
			"request_id", getRequestID(ctx),
		)
		writeJSONResult(w, msg.ID, map[string]interface{}{
			"content": []map[string]interface{}{
				{
					"type": "text",
					"text": fmt.Sprintf("Error: %v", err),
				},
			},
			"isError": true,
		})
		return
	}

	t.logger.Info("tool call completed",
		"tool", params.Name,
		"client_ip", getClientIP(ctx),
		"session_id", sessionID,
		"request_id", getRequestID(ctx),
		"truncated", result.Truncated,
	)

	// Format result for MCP response
	mcpResult := formatMCPResult(result)
	writeJSONResult(w, msg.ID, mcpResult)
}

// buildInputSchema creates a JSON Schema from tool parameters.
func buildInputSchema(tool *tools.Tool) map[string]interface{} {
	schema := map[string]interface{}{
		"type":       "object",
		"properties": make(map[string]interface{}),
	}

	if len(tool.Parameters) == 0 {
		return schema
	}

	props := schema["properties"].(map[string]interface{})
	for _, param := range tool.Parameters {
		prop := map[string]interface{}{
			"type":        param.Type,
			"description": param.Description,
		}
		if param.Required {
			prop["required"] = true
		}
		if param.Default != nil {
			prop["default"] = param.Default
		}
		props[param.Name] = prop
	}

	return schema
}

// formatMCPResult converts a tool result to MCP format.
func formatMCPResult(result *tools.ToolResult) map[string]interface{} {
	content := make([]map[string]interface{}, 0)

	if result.Text != "" {
		content = append(content, map[string]interface{}{
			"type": "text",
			"text": result.Text,
		})
	}

	if result.Data != nil {
		dataJSON, _ := json.Marshal(result.Data)
		content = append(content, map[string]interface{}{
			"type": "text",
			"text": string(dataJSON),
		})
	}

	if len(result.Content) > 0 {
		for _, c := range result.Content {
			content = append(content, c)
		}
	}

	resp := map[string]interface{}{
		"content": content,
	}

	if result.Truncated {
		resp["truncated"] = true
	}

	return resp
}

func getClientIP(ctx context.Context) string {
	if ip, ok := ctx.Value(ClientIPKey).(string); ok {
		return ip
	}
	return "unknown"
}

func getRequestID(ctx context.Context) string {
	if id, ok := ctx.Value(RequestIDKey).(string); ok {
		return id
	}
	return "unknown"
}
