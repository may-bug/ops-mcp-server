package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"mcp-server/internal/collectors"
	"mcp-server/internal/config"
	"mcp-server/internal/mcp"
	"mcp-server/internal/registration"
	"mcp-server/internal/tools"
)

func main() {
	configPath := flag.String("config", "config.yaml", "Path to configuration YAML file")
	logLevel := flag.String("log-level", "", "Log level override (debug, info, warn, error)")
	logFormat := flag.String("log-format", "", "Log format override (json, text)")
	flag.Parse()

	// Load configuration
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to load config: %v\n", err)
		os.Exit(1)
	}

	// CLI overrides
	if *logLevel != "" {
		cfg.Logging.Level = *logLevel
	}
	if *logFormat != "" {
		cfg.Logging.Format = *logFormat
	}

	// Initialize structured logging
	logger := mcp.InitLogging(cfg.Logging.Level, cfg.Logging.Format, cfg.Logging.Output,
		cfg.Logging.Console, cfg.Logging.MaxSizeMB, cfg.Logging.DailyRotate)
	slog.SetDefault(logger)

	logger.Info("Starting MCP Server Collector",
		"version", cfg.MCP.Version,
		"config", *configPath,
	)

	// Validate auth configuration
	if cfg.Server.Auth.Enabled && cfg.Server.Auth.Token == "" {
		logger.Warn("Authentication is enabled but no token is configured — all requests will be rejected. Set MCP_AUTH_TOKEN environment variable or update the config file.")
	}

	// Initialize tool registry
	registry := tools.NewRegistry()

	// Register server info tools (always available)
	if err := tools.RegisterServerInfoTools(registry, cfg); err != nil {
		logger.Error("Failed to register server info tools", "error", err)
		os.Exit(1)
	}
	logger.Info("Registered server info tools")

	// Create stream manager for Docker log streaming (shared with shutdown)
	streamMgr := tools.NewStreamManager()

	// Initialize Docker collector (optional)
	var dockerCollector *collectors.DockerCollector
	if cfg.Docker.Enabled {
		dockerCollector, err = collectors.NewDockerCollector(cfg.Docker.Socket)
		if err != nil {
			logger.Warn("Failed to initialize Docker collector, Docker tools disabled",
				"error", err,
			)
		} else if dockerCollector.IsAvailable() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := dockerCollector.Ping(ctx); err != nil {
				logger.Warn("Docker daemon not reachable, Docker tools disabled",
					"error", err,
				)
			} else {
				logger.Info("Docker daemon reachable, registering Docker tools")

				// Register Docker info tools
				tools.RegisterDockerInfoTools(registry, cfg, dockerCollector)

				// Register Docker log tools
				tools.RegisterDockerLogTools(registry, cfg, dockerCollector, streamMgr)
				logger.Info("Registered Docker tools (info + logs)")
			}
			cancel()
		}
	}

	// Register command execution tools (always available)
	tools.RegisterCommandTools(registry, cfg, dockerCollector)
	logger.Info("Registered command execution tools")

	// Create MCP server
	server := mcp.NewServer(cfg.MCP.Name, cfg.MCP.Version, registry)
	server.SetLogger(logger)

	// On-disconnect handler: clean up streams for disconnected sessions
	onDisconnect := func(sessionID string) {
		logger.Info("Session disconnected, cleaning up", "session_id", sessionID)
		streamMgr.Cancel(sessionID)
	}

	// Create transport handler
	transport := mcp.NewTransport(server, cfg.Server.Auth.Enabled, cfg.Server.Auth.Token, onDisconnect)
	handler := transport.Handler()

	// ─── Nacos Registration (after tool registration, before HTTP listen) ───
	var nacosResult *config.NacosResult
	heartbeatCtx, heartbeatCancel := context.WithCancel(context.Background())

	if cfg.Nacos.Enabled {
		nacosClient := registration.NewNacosClient(&cfg.Nacos)
		nacosClient.SetLogger(logger)

		// Build tools list for registration payload
		toolList := buildNacosTools(registry)

		nacosResult = nacosClient.Register(context.Background(), toolList)

		if !nacosResult.Registered {
			registration.HandleNacosRegistrationFailure(&cfg.Nacos, fmt.Errorf("%s", nacosResult.Error))
		} else {
			// Start heartbeat
			nacosClient.StartHeartbeat(heartbeatCtx)
		}
	}

	// ─── Connection Info Output ───
	connInfo := registration.BuildConnectionInfo(cfg, nacosResult)
	registration.PrintToConsole(connInfo, &cfg.ConnectionInfo)
	if err := registration.WriteToFile(connInfo, &cfg.ConnectionInfo); err != nil {
		logger.Error("Failed to write connection info file", "error", err)
	}

	// ─── HTTP Server Start ───
	httpServer := &http.Server{
		Addr:         cfg.ListenAddr(),
		Handler:      handler,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 300 * time.Second, // Long timeout for streaming responses
		IdleTimeout:  120 * time.Second,
	}

	go func() {
		logger.Info("HTTP server listening",
			"address", cfg.ListenAddr(),
			"auth_enabled", cfg.Server.Auth.Enabled,
		)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("HTTP server error", "error", err)
			os.Exit(1)
		}
	}()

	// ─── Graceful Shutdown ───
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	logger.Info("Shutting down server...")

	// Stop heartbeat
	heartbeatCancel()

	// Deregister from Nacos if registered
	if nacosResult != nil && nacosResult.Registered {
		nacosClient := registration.NewNacosClient(&cfg.Nacos)
		nacosClient.SetLogger(logger)
		deregCtx, deregCancel := context.WithTimeout(context.Background(), 10*time.Second)
		nacosClient.Deregister(deregCtx)
		deregCancel()
	}

	// Cancel all active streams
	streamMgr.CancelAll()
	logger.Info("Cancelled all active streams",
		"stream_count", streamMgr.ActiveCount(),
	)

	// Shutdown HTTP server with timeout
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		logger.Error("HTTP server forced to shutdown", "error", err)
	}

	// Close Docker client
	if dockerCollector != nil {
		dockerCollector.Close()
	}

	logger.Info("Server stopped")
}

// buildNacosTools converts the tool registry into the Nacos MCP tool format.
func buildNacosTools(registry *tools.Registry) []registration.McpTool {
	toolList := registry.ListTools()
	items := make([]registration.McpTool, 0, len(toolList))

	for _, t := range toolList {
		item := registration.McpTool{
			Name:        t.Name,
			Description: t.Description,
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": make(map[string]interface{}),
			},
		}

		for _, p := range t.Parameters {
			prop := map[string]interface{}{
				"type":        p.Type,
				"description": p.Description,
			}
			if p.Required {
				schema := item.InputSchema
				if required, ok := schema["required"].([]string); ok {
					schema["required"] = append(required, p.Name)
				} else {
					schema["required"] = []string{p.Name}
				}
			}
			props := item.InputSchema["properties"].(map[string]interface{})
			props[p.Name] = prop
		}

		items = append(items, item)
	}

	return items
}
