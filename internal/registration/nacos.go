package registration

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"mcp-server/internal/config"
)

// NacosClient handles MCP server registration, heartbeat, and deregistration with Nacos.
type NacosClient struct {
	cfg    *config.NacosConfig
	client *http.Client
	logger *slog.Logger

	mu          sync.RWMutex
	accessToken string
	tokenExpiry time.Time
}

// serverSpecification is the JSON-string form param for MCP server metadata.
type serverSpecification struct {
	Name               string               `json:"name"`
	Protocol           string               `json:"protocol"`
	FrontProtocol      string               `json:"frontProtocol"`
	Description        string               `json:"description,omitempty"`
	VersionDetail      versionDetail        `json:"versionDetail"`
	Enabled            bool                 `json:"enabled"`
	RemoteServerConfig *remoteServerConfig  `json:"remoteServerConfig,omitempty"`
}

type versionDetail struct {
	Version string `json:"version"`
}

type remoteServerConfig struct {
	ServiceRef serviceRef `json:"serviceRef"`
	ExportPath string     `json:"exportPath"`
}

type serviceRef struct {
	NamespaceID string `json:"namespaceId"`
	GroupName   string `json:"groupName"`
	ServiceName string `json:"serviceName"`
}

// toolSpecification is the JSON-string form param for MCP tool list.
type toolSpecification struct {
	Tools     []McpTool              `json:"tools"`
	ToolsMeta map[string]toolMeta    `json:"toolsMeta,omitempty"`
}

type toolMeta struct {
	Enabled bool `json:"enabled"`
}

// endpointSpecification is the JSON-string form param for backend service discovery.
type endpointSpecification struct {
	Type string            `json:"type"`
	Data map[string]string `json:"data"`
}

// McpTool represents a single MCP tool.
type McpTool struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description,omitempty"`
	InputSchema map[string]interface{} `json:"inputSchema,omitempty"`
}

// NacosLoginResponse is the response from /nacos/v1/auth/login.
type NacosLoginResponse struct {
	AccessToken string `json:"accessToken"`
	TokenTTL    int    `json:"tokenTtl"`
}

// NacosErrorResponse is returned by Nacos on errors.
type NacosErrorResponse struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data"`
}

// NewNacosClient creates a new Nacos HTTP client.
func NewNacosClient(cfg *config.NacosConfig) *NacosClient {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: false,
		},
		DialContext: (&net.Dialer{
			Timeout: 10 * time.Second,
		}).DialContext,
	}

	return &NacosClient{
		cfg: cfg,
		client: &http.Client{
			Timeout:   30 * time.Second,
			Transport: transport,
		},
		logger: slog.Default().With("component", "nacos"),
	}
}

// SetLogger sets the logger for the Nacos client.
func (c *NacosClient) SetLogger(logger *slog.Logger) {
	c.logger = logger.With("component", "nacos")
}

// ─── Authentication ───────────────────────────────────────────────────────────

// Login authenticates with Nacos and caches the access token.
func (c *NacosClient) Login(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Return cached token if still valid (5min buffer)
	if c.accessToken != "" && time.Now().Add(5*time.Minute).Before(c.tokenExpiry) {
		return nil
	}

	form := url.Values{}
	form.Set("username", c.cfg.Username)
	form.Set("password", c.cfg.Password)

	loginURL := fmt.Sprintf("http://%s/nacos/v1/auth/login", c.cfg.ServerAddr)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, loginURL, bytes.NewBufferString(form.Encode()))
	if err != nil {
		return fmt.Errorf("failed to create login request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("login request failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		// Legacy Nacos versions return accessToken on 200 with different structure.
		// Try to parse regardless.
		return fmt.Errorf("login failed: HTTP %d: %s", resp.StatusCode, string(body))
	}

	var loginResp NacosLoginResponse
	if err := json.Unmarshal(body, &loginResp); err != nil {
		// Some Nacos versions return plain text token
		token := string(body)
		if len(token) > 0 && token[0] != '{' {
			c.accessToken = token
			c.tokenExpiry = time.Now().Add(6 * time.Hour)
			c.logger.Debug("nacos login successful (plain token)")
			return nil
		}
		return fmt.Errorf("failed to parse login response: %w", err)
	}

	c.accessToken = loginResp.AccessToken
	if loginResp.TokenTTL > 0 {
		c.tokenExpiry = time.Now().Add(time.Duration(loginResp.TokenTTL) * time.Second)
	} else {
		c.tokenExpiry = time.Now().Add(6 * time.Hour)
	}

	c.logger.Debug("nacos login successful")
	return nil
}

// accessTokenHeader returns the access token for auth, refreshing if needed.
func (c *NacosClient) getAccessToken(ctx context.Context) (string, error) {
	c.mu.RLock()
	token := c.accessToken
	valid := c.accessToken != "" && time.Now().Add(5*time.Minute).Before(c.tokenExpiry)
	c.mu.RUnlock()

	if valid {
		return token, nil
	}

	if err := c.Login(ctx); err != nil {
		return "", err
	}

	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.accessToken, nil
}

// doAuthenticated performs an HTTP request with Nacos auth token.
func (c *NacosClient) doAuthenticated(ctx context.Context, method, urlStr string, body []byte, contentType string) (*http.Response, []byte, error) {
	token, err := c.getAccessToken(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("auth failed: %w", err)
	}

	var req *http.Request
	if body != nil {
		req, err = http.NewRequestWithContext(ctx, method, urlStr, bytes.NewReader(body))
	} else {
		req, err = http.NewRequestWithContext(ctx, method, urlStr, nil)
	}
	if err != nil {
		return nil, nil, err
	}

	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("accessToken", token)

	resp, err := c.client.Do(req)
	if err != nil {
		return resp, nil, err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	return resp, respBody, nil
}

// ─── MCP Server Metadata ─────────────────────────────────────────────────────

// RegisterMcpServer creates or updates the MCP server metadata in Nacos.
func (c *NacosClient) RegisterMcpServer(ctx context.Context, tools []McpTool) error {
	ip := c.detectIP()

	// Build serverSpecification JSON
	serverSpec := serverSpecification{
		Name:          c.cfg.ServiceName,
		Protocol:      c.cfg.Protocol,
		FrontProtocol: "",
		Description:   fmt.Sprintf("MCP Server: %s", c.cfg.ServiceName),
		VersionDetail: versionDetail{Version: c.cfg.Version},
		Enabled:       true,
		RemoteServerConfig: &remoteServerConfig{
			ServiceRef: serviceRef{
				NamespaceID: c.cfg.Namespace,
				GroupName:   c.cfg.Group,
				ServiceName: c.instanceServiceName(),
			},
			ExportPath: c.cfg.ExportPath,
		},
	}
	serverSpecJSON, err := json.Marshal(serverSpec)
	if err != nil {
		return fmt.Errorf("failed to marshal serverSpecification: %w", err)
	}

	// Build toolSpecification JSON
	toolMetaMap := make(map[string]toolMeta, len(tools))
	for _, t := range tools {
		toolMetaMap[t.Name] = toolMeta{Enabled: true}
	}
	toolSpec := toolSpecification{
		Tools:     tools,
		ToolsMeta: toolMetaMap,
	}
	toolSpecJSON, err := json.Marshal(toolSpec)
	if err != nil {
		return fmt.Errorf("failed to marshal toolSpecification: %w", err)
	}

	// Build endpointSpecification JSON
	endpointSpec := endpointSpecification{
		Type: "REF",
		Data: map[string]string{
			"namespaceId": c.cfg.Namespace,
			"groupName":   c.cfg.Group,
			"serviceName": c.instanceServiceName(),
		},
	}
	endpointSpecJSON, err := json.Marshal(endpointSpec)
	if err != nil {
		return fmt.Errorf("failed to marshal endpointSpecification: %w", err)
	}

	// Build form-encoded body
	form := url.Values{}
	form.Set("namespaceId", c.cfg.Namespace)
	form.Set("mcpName", c.cfg.ServiceName)
	form.Set("serverSpecification", string(serverSpecJSON))
	form.Set("toolSpecification", string(toolSpecJSON))
	form.Set("endpointSpecification", string(endpointSpecJSON))

	mcpURL := fmt.Sprintf("http://%s/nacos/v3/admin/ai/mcp", c.cfg.ServerAddr)

	// Try POST (create) first
	resp, respBody, err := c.doAuthenticated(ctx, http.MethodPost, mcpURL, []byte(form.Encode()), "application/x-www-form-urlencoded")
	if err != nil {
		return fmt.Errorf("mcp server registration failed: %w", err)
	}

	// If already exists (409), try PUT (update) instead
	if resp.StatusCode == http.StatusConflict {
		c.logger.Debug("mcp server already exists, updating")
		resp, respBody, err = c.doAuthenticated(ctx, http.MethodPut, mcpURL, []byte(form.Encode()), "application/x-www-form-urlencoded")
		if err != nil {
			return fmt.Errorf("mcp server update failed: %w", err)
		}
	}

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
		c.logger.Info("mcp server metadata registered in nacos",
			"server_name", c.cfg.ServiceName,
			"ip", ip,
			"port", c.cfg.ServicePort,
			"tools_count", len(tools),
		)
		return nil
	}

	return fmt.Errorf("mcp server registration failed: HTTP %d: %s", resp.StatusCode, string(respBody))
}

// UpdateTools updates the tools list in Nacos for this MCP server.
func (c *NacosClient) UpdateTools(ctx context.Context, tools []McpTool) error {
	// Build toolSpecification JSON
	toolMetaMap := make(map[string]toolMeta, len(tools))
	for _, t := range tools {
		toolMetaMap[t.Name] = toolMeta{Enabled: true}
	}
	toolSpec := toolSpecification{
		Tools:     tools,
		ToolsMeta: toolMetaMap,
	}
	toolSpecJSON, err := json.Marshal(toolSpec)
	if err != nil {
		return fmt.Errorf("failed to marshal toolSpecification: %w", err)
	}

	// Build form-encoded body
	form := url.Values{}
	form.Set("namespaceId", c.cfg.Namespace)
	form.Set("mcpName", c.cfg.ServiceName)
	form.Set("toolSpecification", string(toolSpecJSON))

	mcpURL := fmt.Sprintf("http://%s/nacos/v3/admin/ai/mcp", c.cfg.ServerAddr)
	resp, respBody, err := c.doAuthenticated(ctx, http.MethodPut, mcpURL, []byte(form.Encode()), "application/x-www-form-urlencoded")
	if err != nil {
		return fmt.Errorf("tools update failed: %w", err)
	}

	if resp.StatusCode == http.StatusOK {
		c.logger.Info("mcp server tools updated in nacos", "tools_count", len(tools))
		return nil
	}

	return fmt.Errorf("tools update failed: HTTP %d: %s", resp.StatusCode, string(respBody))
}

// DeleteMcpServer removes the MCP server metadata from Nacos.
func (c *NacosClient) DeleteMcpServer(ctx context.Context) error {
	params := url.Values{}
	params.Set("namespaceId", c.cfg.Namespace)
	params.Set("mcpName", c.cfg.ServiceName)

	deleteURL := fmt.Sprintf("http://%s/nacos/v3/admin/ai/mcp?%s", c.cfg.ServerAddr, params.Encode())

	resp, _, err := c.doAuthenticated(ctx, http.MethodDelete, deleteURL, nil, "")
	if err != nil {
		return fmt.Errorf("mcp server deletion failed: %w", err)
	}

	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
		c.logger.Info("mcp server metadata removed from nacos", "server_name", c.cfg.ServiceName)
		return nil
	}

	c.logger.Warn("mcp server deletion returned non-200", "status", resp.StatusCode)
	return nil
}

// ─── Service Instance ─────────────────────────────────────────────────────────

// instanceServiceName returns the Nacos service name used for instance registration.
func (c *NacosClient) instanceServiceName() string {
	if c.cfg.ServiceName != "" {
		return c.cfg.ServiceName
	}
	return c.cfg.ServiceName
}

// detectIP returns the local IP address to register with Nacos.
func (c *NacosClient) detectIP() string {
	if c.cfg.ServiceIP != "" {
		return c.cfg.ServiceIP
	}

	// Try to detect preferred outbound IP
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return "127.0.0.1"
	}
	defer conn.Close()

	localAddr := conn.LocalAddr().(*net.UDPAddr)
	return localAddr.IP.String()
}

// RegisterInstance registers this server as a Nacos service instance.
func (c *NacosClient) RegisterInstance(ctx context.Context) error {
	ip := c.detectIP()
	port := c.cfg.ServicePort

	params := url.Values{}
	params.Set("serviceName", c.instanceServiceName())
	params.Set("ip", ip)
	params.Set("port", fmt.Sprintf("%d", port))
	params.Set("namespaceId", c.cfg.Namespace)
	params.Set("groupName", c.cfg.Group)
	params.Set("ephemeral", "true")
	params.Set("healthy", "true")

	registerURL := fmt.Sprintf("http://%s/nacos/v3/client/ns/instance", c.cfg.ServerAddr)
	resp, respBody, err := c.doAuthenticated(ctx, http.MethodPost, registerURL, []byte(params.Encode()), "application/x-www-form-urlencoded")
	if err != nil {
		return fmt.Errorf("instance registration failed: %w", err)
	}

	if resp.StatusCode == http.StatusOK && isNacosSuccess(respBody) {
		c.logger.Info("service instance registered in nacos",
			"ip", ip,
			"port", port,
			"service_name", c.instanceServiceName(),
		)
		return nil
	}

	return fmt.Errorf("instance registration failed: HTTP %d: %s", resp.StatusCode, string(respBody))
}

// ─── Heartbeat ────────────────────────────────────────────────────────────────

// StartHeartbeat starts a goroutine that sends periodic heartbeats to Nacos.
func (c *NacosClient) StartHeartbeat(ctx context.Context) {
	ip := c.detectIP()
	port := c.cfg.ServicePort
	interval := time.Duration(c.cfg.HeartbeatInterval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}

	c.logger.Info("starting nacos heartbeat",
		"ip", ip,
		"port", port,
		"interval", interval.String(),
	)

	consecutiveFailures := 0

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		// Send first heartbeat immediately
		c.sendHeartbeat(ip, port, &consecutiveFailures)

		for {
			select {
			case <-ctx.Done():
				c.logger.Info("nacos heartbeat stopped")
				return
			case <-ticker.C:
				c.sendHeartbeat(ip, port, &consecutiveFailures)
			}
		}
	}()
}

func (c *NacosClient) sendHeartbeat(ip string, port int, failures *int) {
	params := url.Values{}
	params.Set("serviceName", c.instanceServiceName())
	params.Set("ip", ip)
	params.Set("port", fmt.Sprintf("%d", port))
	params.Set("namespaceId", c.cfg.Namespace)
	params.Set("groupName", c.cfg.Group)
	params.Set("heartBeat", "true")

	beatURL := fmt.Sprintf("http://%s/nacos/v3/client/ns/instance", c.cfg.ServerAddr)

	token, err := c.getAccessToken(context.Background())
	if err != nil {
		*failures++
		if *failures <= 3 {
			c.logger.Debug("heartbeat auth failed", "error", err)
		} else {
			c.logger.Warn("heartbeat auth failing repeatedly",
				"consecutive_failures", *failures,
				"error", err,
			)
		}
		return
	}

	req, err := http.NewRequest(http.MethodPost, beatURL, bytes.NewBufferString(params.Encode()))
	if err != nil {
		*failures++
		c.logger.Debug("failed to create heartbeat request", "error", err)
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("accessToken", token)

	resp, err := c.client.Do(req)
	if err != nil {
		*failures++
		if *failures <= 3 {
			c.logger.Debug("heartbeat request failed", "error", err)
		} else {
			c.logger.Warn("heartbeat failing repeatedly",
				"consecutive_failures", *failures,
				"error", err,
			)
		}
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		*failures++
		if *failures <= 3 {
			c.logger.Debug("heartbeat returned non-200", "status", resp.StatusCode)
		} else {
			c.logger.Warn("heartbeat failing repeatedly",
				"consecutive_failures", *failures,
				"status", resp.StatusCode,
			)
		}
		return
	}

	*failures = 0
}

// ─── Deregistration ───────────────────────────────────────────────────────────

// Deregister removes the instance and MCP metadata from Nacos.
func (c *NacosClient) Deregister(ctx context.Context) {
	// 1. Deregister instance
	ip := c.detectIP()
	port := c.cfg.ServicePort

	params := url.Values{}
	params.Set("serviceName", c.instanceServiceName())
	params.Set("ip", ip)
	params.Set("port", fmt.Sprintf("%d", port))
	params.Set("namespaceId", c.cfg.Namespace)
	params.Set("groupName", c.cfg.Group)

	deleteURL := fmt.Sprintf("http://%s/nacos/v3/client/ns/instance", c.cfg.ServerAddr)
	resp, _, err := c.doAuthenticated(ctx, http.MethodDelete, deleteURL, []byte(params.Encode()), "application/x-www-form-urlencoded")
	if err != nil {
		c.logger.Warn("failed to deregister instance from nacos", "error", err)
	} else if resp.StatusCode == http.StatusOK {
		c.logger.Info("service instance deregistered from nacos")
	}

	// 2. Delete MCP server metadata
	if err := c.DeleteMcpServer(ctx); err != nil {
		c.logger.Warn("failed to delete mcp server metadata from nacos", "error", err)
	}
}

// ─── Combined Registration ────────────────────────────────────────────────────

// Register performs the full Nacos registration flow and returns the result.
func (c *NacosClient) Register(ctx context.Context, tools []McpTool) *config.NacosResult {
	result := &config.NacosResult{
		ServerAddr:  c.cfg.ServerAddr,
		ServiceName: c.cfg.ServiceName,
	}

	// Step 1: Authenticate
	if err := c.Login(ctx); err != nil {
		result.Error = fmt.Sprintf("nacos login failed: %v", err)
		return result
	}

	// Step 2: Register MCP server metadata
	if err := c.RegisterMcpServer(ctx, tools); err != nil {
		result.Error = fmt.Sprintf("mcp server metadata registration failed: %v", err)
		return result
	}

	// Step 3: Register service instance
	if err := c.RegisterInstance(ctx); err != nil {
		result.Error = fmt.Sprintf("instance registration failed: %v", err)
		return result
	}

	result.Registered = true
	return result
}

// ─── Failure Policy ───────────────────────────────────────────────────────────

// isNacosSuccess checks if a Nacos API response indicates success.
// Nacos 3.x returns JSON: {"code":0,"message":"success","data":"ok"}
// Nacos 2.x returns plain text: "ok"
func isNacosSuccess(body []byte) bool {
	s := string(bytes.TrimSpace(body))
	if s == "ok" {
		return true
	}
	var resp NacosErrorResponse
	if err := json.Unmarshal(body, &resp); err == nil {
		return resp.Code == 0
	}
	return false
}

// HandleNacosRegistrationFailure applies the failure policy for Nacos registration.
func HandleNacosRegistrationFailure(cfg *config.NacosConfig, err error) {
	fmt.Fprintf(os.Stderr, "Nacos registration failed: %v\n", err)
	slog.Warn("nacos registration failed, continuing as standalone",
		"error", err,
	)
}
