package registration

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"time"

	"mcp-server/internal/config"
)

// ConnectionInfo holds all connection-related information for output.
type ConnectionInfo struct {
	ServerName      string              `json:"server_name"`
	Version         string              `json:"version"`
	MCPEndpoint     string              `json:"mcp_endpoint"`
	HealthEndpoint  string              `json:"health_endpoint"`
	AuthEnabled     bool                `json:"auth_enabled"`
	AuthToken       string              `json:"auth_token,omitempty"`
	StartedAt       string              `json:"started_at"`
	Nacos           *config.NacosResult `json:"nacos"`
	MCPClientConfig MCPClientConfig     `json:"mcp_client_config"`
}

// MCPClientConfig is the MCP client configuration snippet.
type MCPClientConfig struct {
	MCPServers map[string]MCPServerEntry `json:"mcpServers"`
}

// MCPServerEntry is a single server entry in MCP client config.
type MCPServerEntry struct {
	URL       string            `json:"url"`
	Transport string            `json:"transport"`
	Headers   map[string]string `json:"headers,omitempty"`
}

// BuildConnectionInfo constructs the ConnectionInfo from configuration.
func BuildConnectionInfo(cfg *config.Config, nacosResult *config.NacosResult) *ConnectionInfo {
	scheme := "http"
	host := cfg.AdvertiseHost()
	port := cfg.AdvertisePort()

	info := &ConnectionInfo{
		ServerName:     cfg.MCP.Name,
		Version:        cfg.MCP.Version,
		MCPEndpoint:    fmt.Sprintf("%s://%s:%d/mcp", scheme, host, port),
		HealthEndpoint: fmt.Sprintf("%s://%s:%d/health", scheme, host, port),
		AuthEnabled:    cfg.Server.Auth.Enabled,
		StartedAt:      time.Now().UTC().Format(time.RFC3339),
		Nacos:          nacosResult,
	}

	if cfg.Server.Auth.Enabled {
		info.AuthToken = cfg.Server.Auth.Token
		info.MCPClientConfig = MCPClientConfig{
			MCPServers: map[string]MCPServerEntry{
				cfg.MCP.Name: {
					URL:       info.MCPEndpoint,
					Transport: "streamable",
					Headers: map[string]string{
						"Authorization": "Bearer " + cfg.Server.Auth.Token,
					},
				},
			},
		}
	} else {
		info.MCPClientConfig = MCPClientConfig{
			MCPServers: map[string]MCPServerEntry{
				cfg.MCP.Name: {
					URL:       info.MCPEndpoint,
					Transport: "streamable",
				},
			},
		}
	}

	return info
}

// PrintToConsole outputs connection information to stdout.
// Token is never shown, regardless of console_show_token setting (per spec).
func PrintToConsole(info *ConnectionInfo, cfg *config.ConnectionInfoConfig) {
	if !cfg.Console {
		return
	}

	separator := "══════════════════════════════════════════════════════"

	fmt.Fprintln(os.Stdout)
	fmt.Fprintln(os.Stdout, separator)
	fmt.Fprintf(os.Stdout, "  %s v%s - Ready\n", info.ServerName, info.Version)
	fmt.Fprintln(os.Stdout, separator)
	fmt.Fprintf(os.Stdout, "  MCP Endpoint:  %s\n", info.MCPEndpoint)
	fmt.Fprintf(os.Stdout, "  Health Check:  %s\n", info.HealthEndpoint)
	fmt.Fprintf(os.Stdout, "  Auth Enabled:  %v\n", info.AuthEnabled)

	if info.Nacos != nil && info.Nacos.Registered {
		fmt.Fprintf(os.Stdout, "  Nacos:         %s (registered ✓, service=%s)\n", info.Nacos.ServerAddr, info.Nacos.ServiceName)
	} else if info.Nacos != nil && !info.Nacos.Registered {
		fmt.Fprintf(os.Stdout, "  Nacos:         %s (not registered: %s)\n", info.Nacos.ServerAddr, info.Nacos.Error)
	} else {
		fmt.Fprintln(os.Stdout, "  Nacos:         not configured")
	}

	if info.Nacos != nil {
		fmt.Fprintln(os.Stdout, separator)
	}

	fmt.Fprintln(os.Stdout)
}

// WriteToFile writes the connection info as JSON to a file.
func WriteToFile(info *ConnectionInfo, cfg *config.ConnectionInfoConfig) error {
	if !cfg.File.Enabled {
		return nil
	}

	path := cfg.File.Path
	if path == "" {
		path = "connection-info.json"
	}

	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal connection info: %w", err)
	}

	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("failed to write connection info file: %w", err)
	}

	slog.Info("connection info saved", "path", path)
	fmt.Fprintf(os.Stdout, "  Connection info saved to: %s\n", path)

	return nil
}
