package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/google/uuid"
)

// SessionKey is the type for context keys.
type sessionKeyType string

const (
	SessionIDKey sessionKeyType = "session_id"
	ClientIPKey  sessionKeyType = "client_ip"
	RequestIDKey sessionKeyType = "request_id"
)

// Transport handles Streamable HTTP transport for MCP protocol.
type Transport struct {
	mcpServer    *Server
	authEnabled  bool
	authToken    string
	logger       *slog.Logger
	onDisconnect func(sessionID string)
}

// NewTransport creates a new transport handler.
func NewTransport(mcpServer *Server, authEnabled bool, authToken string, onDisconnect func(sessionID string)) *Transport {
	return &Transport{
		mcpServer:    mcpServer,
		authEnabled:  authEnabled,
		authToken:    authToken,
		logger:       slog.Default(),
		onDisconnect: onDisconnect,
	}
}

// Handler returns the HTTP handler with auth and CORS middleware.
func (t *Transport) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", t.handleMCP)
	mux.HandleFunc("/health", t.handleHealth)

	var handler http.Handler = mux
	handler = corsMiddleware(handler)
	handler = AuthMiddleware(t.authEnabled, t.authToken)(handler)
	handler = requestIDMiddleware(handler)
	return handler
}

// handleHealth returns a simple health check.
func (t *Transport) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"ok"}`))
}

// handleMCP handles JSON-RPC MCP requests via Streamable HTTP.
func (t *Transport) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "application/json")

	sessionID := r.Header.Get("Mcp-Session-Id")
	clientIP := r.RemoteAddr

	body, err := io.ReadAll(io.LimitReader(r.Body, 10*1024*1024)) // 10MB max body
	if err != nil {
		t.logger.Error("failed to read request body",
			"client_ip", clientIP,
			"error", err,
		)
		writeJSONError(w, -32700, "Parse error", nil)
		return
	}
	defer r.Body.Close()

	// Parse JSON-RPC message
	var msg jsonRPCRequest
	if err := json.Unmarshal(body, &msg); err != nil {
		t.logger.Error("failed to parse JSON-RPC request",
			"client_ip", clientIP,
			"error", err,
		)
		writeJSONError(w, -32700, "Parse error", nil)
		return
	}

	// Create request context
	ctx := context.WithValue(r.Context(), SessionIDKey, sessionID)
	ctx = context.WithValue(ctx, ClientIPKey, clientIP)

	t.logger.Info("request received",
		"method", msg.Method,
		"client_ip", clientIP,
		"session_id", sessionID,
		"request_id", ctx.Value(RequestIDKey),
	)

	// Dispatch to appropriate handler
	switch msg.Method {
	case "initialize":
		t.handleInitialize(ctx, w, &msg)
	case "tools/list":
		t.handleToolsList(ctx, w, &msg)
	case "tools/call":
		t.handleToolsCall(ctx, w, &msg, sessionID)
	case "notifications/cancelled":
		t.handleCancellation(ctx, w, &msg)
	default:
		t.logger.Warn("unknown method",
			"method", msg.Method,
			"client_ip", clientIP,
		)
		writeJSONError(w, -32601, fmt.Sprintf("Method not found: %s", msg.Method), msg.ID)
	}
}

// handleCancellation processes cancellation notifications.
func (t *Transport) handleCancellation(ctx context.Context, w http.ResponseWriter, msg *jsonRPCRequest) {
	if sessionID, ok := ctx.Value(SessionIDKey).(string); ok && sessionID != "" {
		t.logger.Info("cancellation received", "session_id", sessionID)
		if t.onDisconnect != nil {
			t.onDisconnect(sessionID)
		}
	}
	// No response for notifications
	w.WriteHeader(http.StatusNoContent)
}

// jsonRPCRequest represents a JSON-RPC 2.0 request.
type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      interface{}     `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// jsonRPCResponse represents a JSON-RPC 2.0 response.
type jsonRPCResponse struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      interface{}   `json:"id,omitempty"`
	Result  interface{}   `json:"result,omitempty"`
	Error   *jsonRPCError `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int         `json:"code"`
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
}

func writeJSONError(w http.ResponseWriter, code int, message string, id interface{}) {
	resp := jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &jsonRPCError{
			Code:    code,
			Message: message,
		},
	}
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(resp)
}

func writeJSONResult(w http.ResponseWriter, id interface{}, result interface{}) {
	resp := jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	}
	json.NewEncoder(w).Encode(resp)
}

// corsMiddleware adds CORS headers.
func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Mcp-Session-Id")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// requestIDMiddleware adds a unique request ID to each request.
func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := uuid.New().String()
		ctx := context.WithValue(r.Context(), RequestIDKey, requestID)
		w.Header().Set("X-Request-Id", requestID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}