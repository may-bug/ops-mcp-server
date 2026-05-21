package tools

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"mcp-server/internal/collectors"
	"mcp-server/internal/config"
)

// RegisterDockerLogTools registers Docker log tools.
func RegisterDockerLogTools(registry *Registry, cfg *config.Config, dockerCollector *collectors.DockerCollector, streamMgr *StreamManager) {
	if !cfg.Docker.Enabled || !dockerCollector.IsAvailable() {
		return
	}

	maxLines := cfg.Boundary.ResultLimit.LogLinesMax
	maxOutput := cfg.Boundary.ResultLimit.MaxOutputSizeMB * 1024 * 1024

	// docker_logs_tail
	registry.Register(&Tool{
		Name:        "docker_logs_tail",
		Description: "Retrieve the most recent N lines of logs from a Docker container.",
		Parameters: []ToolParam{
			{Name: "container", Type: "string", Description: "Container ID or name", Required: true},
			{Name: "lines", Type: "integer", Description: "Number of log lines to return (default: 100, max: configured limit)", Required: false},
		},
		RiskLevel: RiskRestricted,
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			if !checkContainerScope(cfg, ctx) {
				return nil, fmt.Errorf("container not in allowed scope")
			}

			container, _ := ctx.Arguments["container"].(string)
			if container == "" {
				return nil, fmt.Errorf("container is required")
			}

			lines := 100
			if l, ok := ctx.Arguments["lines"]; ok {
				switch v := l.(type) {
				case float64:
					lines = int(v)
				}
			}
			if lines > maxLines {
				lines = maxLines
			}

			return fetchLogs(ctx, dockerCollector, cfg, container, "", "", fmt.Sprintf("%d", lines), maxOutput)
		},
	})

	// docker_logs_since
	registry.Register(&Tool{
		Name:        "docker_logs_since",
		Description: "Retrieve container logs from a specific time point (Go duration like '10m', '1h' or RFC3339 timestamp).",
		Parameters: []ToolParam{
			{Name: "container", Type: "string", Description: "Container ID or name", Required: true},
			{Name: "since", Type: "string", Description: "Start time: Go duration (10m, 1h) or RFC3339 timestamp (2026-05-20T10:00:00Z)", Required: true},
		},
		RiskLevel: RiskRestricted,
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			if !checkContainerScope(cfg, ctx) {
				return nil, fmt.Errorf("container not in allowed scope")
			}

			container, _ := ctx.Arguments["container"].(string)
			since, _ := ctx.Arguments["since"].(string)
			if container == "" || since == "" {
				return nil, fmt.Errorf("container and since are required")
			}

			sinceStr, err := parseTimeArg(since)
			if err != nil {
				return nil, fmt.Errorf("invalid since format: %w", err)
			}

			return fetchLogs(ctx, dockerCollector, cfg, container, sinceStr, "", "", maxOutput)
		},
	})

	// docker_logs_range
	registry.Register(&Tool{
		Name:        "docker_logs_range",
		Description: "Retrieve container logs within a time range.",
		Parameters: []ToolParam{
			{Name: "container", Type: "string", Description: "Container ID or name", Required: true},
			{Name: "since", Type: "string", Description: "Start time (Go duration or RFC3339 timestamp)", Required: true},
			{Name: "until", Type: "string", Description: "End time (Go duration or RFC3339 timestamp)", Required: true},
		},
		RiskLevel: RiskRestricted,
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			if !checkContainerScope(cfg, ctx) {
				return nil, fmt.Errorf("container not in allowed scope")
			}

			container, _ := ctx.Arguments["container"].(string)
			since, _ := ctx.Arguments["since"].(string)
			until, _ := ctx.Arguments["until"].(string)
			if container == "" || since == "" || until == "" {
				return nil, fmt.Errorf("container, since, and until are required")
			}

			sinceStr, err := parseTimeArg(since)
			if err != nil {
				return nil, fmt.Errorf("invalid since format: %w", err)
			}
			untilStr, err := parseTimeArg(until)
			if err != nil {
				return nil, fmt.Errorf("invalid until format: %w", err)
			}

			return fetchLogs(ctx, dockerCollector, cfg, container, sinceStr, untilStr, "", maxOutput)
		},
	})

	// docker_logs_follow
	registry.Register(&Tool{
		Name:        "docker_logs_follow",
		Description: "Stream container logs in real-time. Collects logs until the stream ends or the configured timeout is reached.",
		Parameters: []ToolParam{
			{Name: "container", Type: "string", Description: "Container ID or name", Required: true},
			{Name: "since", Type: "string", Description: "Start time (Go duration or RFC3339 timestamp)", Required: false},
		},
		RiskLevel: RiskSensitive,
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			if !checkContainerScope(cfg, ctx) {
				return nil, fmt.Errorf("container not in allowed scope")
			}

			container, _ := ctx.Arguments["container"].(string)
			if container == "" {
				return nil, fmt.Errorf("container is required")
			}

			// Check streaming concurrent limit
			if streamMgr.ActiveCount() >= cfg.Boundary.RateLimit.StreamingMaxConcurrent {
				return nil, fmt.Errorf("max concurrent streams reached (%d)", cfg.Boundary.RateLimit.StreamingMaxConcurrent)
			}

			sinceStr := ""
			if since, ok := ctx.Arguments["since"].(string); ok && since != "" {
				var err error
				sinceStr, err = parseTimeArg(since)
				if err != nil {
					return nil, fmt.Errorf("invalid since format: %w", err)
				}
			}

			return followLogs(ctx, dockerCollector, cfg, streamMgr, container, sinceStr)
		},
	})
}

func fetchLogs(ctx *ExecutionContext, dc *collectors.DockerCollector, cfg *config.Config, container, since, until, tail string, maxBytes int) (*ToolResult, error) {
	timeoutCtx, cancel := context.WithTimeout(ctx.Context, mustParseDuration(cfg.Boundary.Timeout.DockerAPI))
	defer cancel()

	reader, err := dc.GetContainerLogs(timeoutCtx, container, since, until, tail)
	if err != nil {
		return nil, err
	}
	defer reader.Close()

	data, err := io.ReadAll(io.LimitReader(reader, int64(maxBytes)))
	if err != nil {
		return nil, fmt.Errorf("failed to read logs: %w", err)
	}

	truncated := len(data) >= maxBytes
	return &ToolResult{
		Text:      string(data),
		Truncated: truncated,
	}, nil
}

func followLogs(ctx *ExecutionContext, dc *collectors.DockerCollector, cfg *config.Config, streamMgr *StreamManager, container, since string) (*ToolResult, error) {
	streamingTimeout := mustParseDuration(cfg.Boundary.Timeout.Streaming)
	streamCtx, cancel := context.WithTimeout(ctx.Context, streamingTimeout)

	reader, err := dc.GetContainerLogs(streamCtx, container, since, "", "all")
	if err != nil {
		cancel()
		return nil, err
	}

	// Register the stream
	streamID := ctx.RequestID + "-docker-logs"
	streamMgr.Add(streamID, cancel)

	defer func() {
		reader.Close()
		cancel()
		streamMgr.Remove(streamID)
	}()

	var logs []byte
	buf := make([]byte, 4096)
	maxBytes := cfg.Boundary.ResultLimit.LogLinesMax * 8192 // rough estimate: 8KB per line
	for {
		select {
		case <-streamCtx.Done():
			truncated := len(logs) >= maxBytes
			return &ToolResult{
				Text:      string(logs),
				Truncated: truncated,
			}, nil
		default:
		}

		n, err := reader.Read(buf)
		if n > 0 {
			logs = append(logs, buf[:n]...)
			if len(logs) >= maxBytes {
				return &ToolResult{
					Text:      string(logs),
					Truncated: true,
				}, nil
			}
		}
		if err != nil {
			if err == io.EOF {
				return &ToolResult{
					Text: string(logs),
				}, nil
			}
			return nil, fmt.Errorf("log stream error: %w", err)
		}
	}
}

func checkContainerScope(cfg *config.Config, ctx *ExecutionContext) bool {
	if !cfg.Boundary.ContainerScope.Enabled || len(cfg.Boundary.ContainerScope.Allowed) == 0 {
		return true
	}

	container, _ := ctx.Arguments["container"].(string)
	for _, pattern := range cfg.Boundary.ContainerScope.Allowed {
		if matchGlob(pattern, container) {
			return true
		}
	}
	return false
}

func matchGlob(pattern, name string) bool {
	// Simple glob matching: * matches anything
	if pattern == "*" {
		return true
	}
	if strings.Contains(pattern, "*") {
		parts := strings.Split(pattern, "*")
		idx := 0
		for _, part := range parts {
			if part == "" {
				continue
			}
			pos := strings.Index(name[idx:], part)
			if pos < 0 {
				return false
			}
			idx += pos + len(part)
		}
		return true
	}
	return pattern == name
}

func parseTimeArg(s string) (string, error) {
	// Try as Go duration
	if d, err := time.ParseDuration(s); err == nil {
		return time.Now().Add(-d).Format(time.RFC3339Nano), nil
	}
	// Try as RFC3339
	if _, err := time.Parse(time.RFC3339, s); err == nil {
		return s, nil
	}
	return "", fmt.Errorf("invalid time format: use Go duration (10m, 1h) or RFC3339 timestamp")
}
