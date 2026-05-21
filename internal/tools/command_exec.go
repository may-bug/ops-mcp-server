package tools

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	"mcp-server/internal/collectors"
	"mcp-server/internal/config"
)

// ExecSemaphore limits concurrent command executions.
type ExecSemaphore struct {
	ch       chan struct{}
	active   atomic.Int32
	maxCon   int
}

// NewExecSemaphore creates a new execution semaphore.
func NewExecSemaphore(maxConcurrent int) *ExecSemaphore {
	return &ExecSemaphore{
		ch:     make(chan struct{}, maxConcurrent),
		maxCon: maxConcurrent,
	}
}

// Acquire acquires a slot. Returns false if context is cancelled before slot is available.
func (s *ExecSemaphore) Acquire(ctx context.Context) bool {
	select {
	case s.ch <- struct{}{}:
		s.active.Add(1)
		return true
	case <-ctx.Done():
		return false
	}
}

// Release releases a slot.
func (s *ExecSemaphore) Release() {
	<-s.ch
	s.active.Add(-1)
}

// ActiveCount returns the number of active executions.
func (s *ExecSemaphore) ActiveCount() int32 {
	return s.active.Load()
}

// RegisterCommandTools registers command execution tools.
func RegisterCommandTools(registry *Registry, cfg *config.Config, dockerCollector *collectors.DockerCollector) {
	execSem := NewExecSemaphore(cfg.Boundary.RateLimit.ExecMaxConcurrent)
	execMaxOutput := cfg.Boundary.ResultLimit.ExecStdoutMaxMB * 1024 * 1024
	execMaxStderr := cfg.Boundary.ResultLimit.ExecStderrMaxMB * 1024 * 1024

	// exec_command
	registry.Register(&Tool{
		Name:        "exec_command",
		Description: "Execute a command on the host OS. Commands are subject to the security boundary pipeline (classification, blocklist/allowlist, approval). Use with caution.",
		Parameters: []ToolParam{
			{Name: "cmd", Type: "string", Description: "The command to execute (e.g., 'systemctl status nginx')", Required: true},
			{Name: "timeout", Type: "integer", Description: "Timeout in seconds (default: configured default, max: configured max)", Required: false},
			{Name: "cwd", Type: "string", Description: "Working directory for the command", Required: false},
			{Name: "env", Type: "object", Description: "Environment variables (key=value map)", Required: false},
		},
		RiskLevel: RiskSafe, // Actual risk determined by classifier at runtime
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			cmdStr, _ := ctx.Arguments["cmd"].(string)
			if cmdStr == "" {
				return nil, fmt.Errorf("cmd is required")
			}

			if !execSem.Acquire(ctx.Context) {
				return nil, fmt.Errorf("max concurrent executions reached")
			}
			defer execSem.Release()

			// Determine timeout
			timeout := cfg.ExecDefaultTimeout()
			if t, ok := ctx.Arguments["timeout"]; ok {
				var secs float64
				switch v := t.(type) {
				case float64:
					secs = v
				}
				reqTimeout := time.Duration(secs) * time.Second
				if reqTimeout > cfg.ExecMaxTimeout() {
					return nil, fmt.Errorf("timeout exceeds maximum (%s)", cfg.Boundary.Timeout.ExecMax)
				}
				if reqTimeout > 0 {
					timeout = reqTimeout
				}
			}

			// Working directory
			cwd := ""
			if d, ok := ctx.Arguments["cwd"].(string); ok && d != "" {
				cwd = d
			}

			// Environment
			env := os.Environ()
			if envMap, ok := ctx.Arguments["env"].(map[string]interface{}); ok {
				for k, v := range envMap {
					env = append(env, fmt.Sprintf("%s=%s", k, v))
				}
			}

			return executeCommand(ctx.Context, cmdStr, cwd, env, timeout, execMaxOutput, execMaxStderr)
		},
	})

	// docker_exec (only if Docker is available)
	if cfg.Docker.Enabled && dockerCollector.IsAvailable() {
		registry.Register(&Tool{
			Name:        "docker_exec",
			Description: "Execute a command inside a running Docker container. Subject to the same security boundary as exec_command.",
			Parameters: []ToolParam{
				{Name: "container", Type: "string", Description: "Container ID or name", Required: true},
				{Name: "cmd", Type: "string", Description: "The command to execute inside the container", Required: true},
				{Name: "timeout", Type: "integer", Description: "Timeout in seconds", Required: false},
			},
			RiskLevel: RiskSensitive,
			Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
				container, _ := ctx.Arguments["container"].(string)
				cmdStr, _ := ctx.Arguments["cmd"].(string)
				if container == "" || cmdStr == "" {
					return nil, fmt.Errorf("container and cmd are required")
				}

				if !execSem.Acquire(ctx.Context) {
					return nil, fmt.Errorf("max concurrent executions reached")
				}
				defer execSem.Release()

				timeout := cfg.ExecDefaultTimeout()
				if t, ok := ctx.Arguments["timeout"]; ok {
					if secs, ok := t.(float64); ok {
						reqTimeout := time.Duration(secs) * time.Second
						if reqTimeout > cfg.ExecMaxTimeout() {
							return nil, fmt.Errorf("timeout exceeds maximum")
						}
						if reqTimeout > 0 {
							timeout = reqTimeout
						}
					}
				}

				return execInContainer(ctx.Context, dockerCollector, container, cmdStr, timeout, execMaxOutput, execMaxStderr)
			},
		})
	}
}

func executeCommand(ctx context.Context, cmdStr, cwd string, env []string, timeout time.Duration, maxStdout, maxStderr int) (*ToolResult, error) {
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(execCtx, "sh", "-c", cmdStr)
	if cwd != "" {
		cmd.Dir = cwd
	}
	if env != nil {
		cmd.Env = env
	}

	var stdout, stderr limitedBuffer
	stdout.max = maxStdout
	stderr.max = maxStderr
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	startTime := time.Now()
	err := cmd.Run()
	duration := time.Since(startTime)

	exitCode := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else if execCtx.Err() == context.DeadlineExceeded {
			return &ToolResult{
				Text: fmt.Sprintf("command timed out after %s", timeout),
				Data: map[string]interface{}{
					"exit_code": -1,
					"timed_out": true,
					"duration":  duration.String(),
					"stderr":    limitString(stderr.String(), maxStderr),
				},
			}, nil
		} else {
			return nil, fmt.Errorf("command failed: %w", err)
		}
	}

	stdoutStr := limitString(stdout.String(), maxStdout)
	stderrStr := limitString(stderr.String(), maxStderr)

	truncated := len(stdout.String()) > maxStdout || len(stderr.String()) > maxStderr

	return &ToolResult{
		Text: stdoutStr,
		Data: map[string]interface{}{
			"exit_code":   exitCode,
			"duration_ms": duration.Milliseconds(),
			"stdout_len":  len(stdoutStr),
			"stderr_len":  len(stderrStr),
			"stderr":      stderrStr,
			"truncated":   truncated,
		},
	}, nil
}

func execInContainer(ctx context.Context, dc *collectors.DockerCollector, container, cmdStr string, timeout time.Duration, maxStdout, maxStderr int) (*ToolResult, error) {
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Use the host exec approach with docker exec
	// This calls "docker exec <container> <cmd>" via the Docker API
	dockerCmd := fmt.Sprintf("docker exec %s %s", container, cmdStr)
	return executeCommand(execCtx, dockerCmd, "", nil, timeout, maxStdout, maxStderr)
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (lb *limitedBuffer) Write(p []byte) (int, error) {
	remaining := lb.max - lb.buf.Len()
	if remaining <= 0 {
		return len(p), nil // discard but don't error
	}
	if len(p) > remaining {
		p = p[:remaining]
	}
	return lb.buf.Write(p)
}

func (lb *limitedBuffer) String() string {
	return lb.buf.String()
}

func limitString(s string, maxLen int) string {
	if len(s) > maxLen {
		return s[:maxLen]
	}
	return s
}

// parseCommand splits a command string into base command and arguments.
func parseCommand(cmdStr string) (baseCmd, subCmd string, args []string) {
	parts := strings.Fields(cmdStr)
	if len(parts) == 0 {
		return "", "", nil
	}
	baseCmd = parts[0]
	if len(parts) > 1 {
		subCmd = parts[1]
	}
	if len(parts) > 2 {
		args = parts[2:]
	}
	return
}

// DetectShellInjection checks for shell injection patterns.
func DetectShellInjection(cmdStr string) bool {
	patterns := []string{"$((", "$(", "`", ";", "&&", "||", "| sh", "| bash", "> /dev/sd", "base64 -d"}
	for _, p := range patterns {
		if strings.Contains(cmdStr, p) {
			return true
		}
	}
	return false
}
