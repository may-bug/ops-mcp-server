package boundary

import (
	"fmt"
	"log/slog"
	"time"

	"mcp-server/internal/config"
)

// Pipeline orchestrates the security boundary checks.
type Pipeline struct {
	classifier      *Classifier
	rateLimiter     *RateLimiter
	policyEngine    *PolicyEngine
	approvalMgr     *ApprovalManager
	resultLimiter   *ResultLimiter
	containerScope  *ContainerScope
	logger          *slog.Logger
}

// NewPipeline creates a new security boundary pipeline.
func NewPipeline(cfg *config.Config) *Pipeline {
	return &Pipeline{
		classifier:     NewClassifier(&cfg.Boundary),
		rateLimiter:    NewRateLimiter(cfg.Boundary.RateLimit.Enabled, cfg.Boundary.RateLimit.GlobalRPS),
		policyEngine:   NewPolicyEngine(&cfg.Boundary.CommandPolicy),
		approvalMgr:    NewApprovalManager(&cfg.Boundary.Approval),
		resultLimiter:  NewResultLimiter(cfg.Boundary.ResultLimit.MaxOutputSizeMB * 1024 * 1024),
		containerScope: NewContainerScope(&cfg.Boundary.ContainerScope),
		logger:         slog.Default(),
	}
}

// CheckResult holds the result of pipeline checks.
type CheckResult struct {
	Allowed        bool
	Reason         string
	ApprovalToken  string
	NeedApproval   bool
	RiskLevel      config.RiskLevel
	Category       string
}

// CheckRateLimit checks if the request should be rate-limited.
func (p *Pipeline) CheckRateLimit() error {
	if !p.rateLimiter.Allow() {
		return fmt.Errorf("rate limit exceeded")
	}
	return nil
}

// CheckCommand validates a command through the full policy pipeline.
func (p *Pipeline) CheckCommand(cmdStr string) (*CheckResult, error) {
	// 1. Classify the command
	profile := p.classifier.Classify(cmdStr)

	// 2. Evaluate policy
	policyResult := p.policyEngine.Evaluate(profile)

	result := &CheckResult{
		Allowed:      policyResult.Allowed,
		Reason:       policyResult.Reason,
		RiskLevel:    profile.RiskLevel,
		Category:     profile.Category,
		NeedApproval: policyResult.NeedsApproval,
	}

	// If command is blocked, return immediately
	if !result.Allowed {
		p.logger.Warn("command blocked",
			"command", cmdStr,
			"risk_level", profile.RiskLevel.String(),
			"category", profile.Category,
			"reason", policyResult.Reason,
		)
		return result, fmt.Errorf("%s", policyResult.Reason)
	}

	// 3. Check if approval is needed
	if policyResult.NeedsApproval && p.approvalMgr.Enabled() {
		token := p.approvalMgr.GenerateToken()
		result.ApprovalToken = token.Token
		result.Allowed = false
		result.NeedApproval = true
		result.Reason = fmt.Sprintf("approval required for %s command", profile.RiskLevel.String())

		p.logger.Info("approval required",
			"command", cmdStr,
			"risk_level", profile.RiskLevel.String(),
			"category", profile.Category,
		)
	}

	return result, nil
}

// ValidateApproval checks if an approval token is valid.
func (p *Pipeline) ValidateApproval(token string) bool {
	return p.approvalMgr.Validate(token)
}

// CheckContainerScope checks if a container is in the allowed scope.
func (p *Pipeline) CheckContainerScope(containerName string) bool {
	return p.containerScope.IsAllowed(containerName)
}

// ApplyResultLimit truncates a result if it exceeds the limit.
func (p *Pipeline) ApplyResultLimit(text string) (string, bool) {
	return p.resultLimiter.Apply(text)
}

// AuditLog records an audit log entry for a tool call.
func (p *Pipeline) AuditLog(toolName string, riskLevel string, clientIP string, duration time.Duration, result string, extra ...interface{}) {
	args := []interface{}{
		"tool", toolName,
		"risk", riskLevel,
		"client_ip", clientIP,
		"duration_ms", duration.Milliseconds(),
		"result", result,
	}
	args = append(args, extra...)

	if result == "blocked" || result == "error" {
		p.logger.Warn("AUDIT", args...)
	} else {
		p.logger.Info("AUDIT", args...)
	}
}

// GetRiskLevel returns the risk level for a tool. Returns empty string for non-exec tools.
func (p *Pipeline) GetRiskLevel(toolName string) string {
	// Risk levels are per-tool — this is used for audit logging
	switch toolName {
	case "exec_command", "docker_exec":
		return "dynamic" // Determined at runtime by classifier
	case "docker_logs_follow":
		return "sensitive"
	case "get_process_list", "get_disk_io", "docker_inspect_container",
		"docker_container_stats", "docker_logs_tail", "docker_logs_since",
		"docker_logs_range":
		return "restricted"
	default:
		return "safe"
	}
}

// GetCategory returns the tool category for logging.
func (p *Pipeline) GetCategory(toolName string) string {
	switch {
	case toolName == "exec_command" || toolName == "docker_exec":
		return "command"
	case toolName[:7] == "docker_logs":
		return "docker_logs"
	case toolName[:6] == "docker":
		return "docker_info"
	case toolName[:3] == "get":
		return "server_info"
	default:
		return "other"
	}
}
