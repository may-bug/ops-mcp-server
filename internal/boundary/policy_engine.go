package boundary

import (
	"fmt"
	"strings"

	"mcp-server/internal/config"
)

// PolicyEngine enforces command execution policies.
type PolicyEngine struct {
	cfg *config.CommandPolicyConfig
}

// NewPolicyEngine creates a new policy engine.
func NewPolicyEngine(cfg *config.CommandPolicyConfig) *PolicyEngine {
	return &PolicyEngine{cfg: cfg}
}

// PolicyResult holds the result of a policy check.
type PolicyResult struct {
	Allowed      bool
	Reason       string
	RiskLevel    config.RiskLevel
	NeedsApproval bool
}

// Evaluate checks a command against the configured policies.
func (pe *PolicyEngine) Evaluate(profile *CommandProfile) *PolicyResult {
	result := &PolicyResult{
		RiskLevel: profile.RiskLevel,
	}

	// Blocked commands are never allowed
	if profile.RiskLevel == config.RiskBlocked {
		result.Allowed = false
		result.Reason = fmt.Sprintf("command is blocked (category: %s)", profile.Category)
		return result
	}

	// Check blocklist
	if pe.isBlocked(profile.BaseCmd, profile.SubCmd) {
		result.Allowed = false
		result.Reason = fmt.Sprintf("command '%s' is in the blocklist", profile.BaseCmd)
		return result
	}

	// If allowlist is non-empty, only allow listed commands
	if len(pe.cfg.Allowlist.Commands) > 0 {
		if !pe.isAllowed(profile.BaseCmd) {
			result.Allowed = false
			result.Reason = fmt.Sprintf("command '%s' is not in the allowlist", profile.BaseCmd)
			return result
		}
	}

	// Check argument constraints for the specific command
	if err := pe.checkArgConstraints(profile.BaseCmd, profile.SubCmd); err != nil {
		result.Allowed = false
		result.Reason = err.Error()
		return result
	}

	// Determine if approval is needed
	result.Allowed = true
	result.NeedsApproval = pe.needsApproval(profile.RiskLevel)

	return result
}

func (pe *PolicyEngine) isBlocked(baseCmd, subCmd string) bool {
	if pe.cfg.Blocklist.Commands == nil {
		return false
	}
	cmdLower := strings.ToLower(baseCmd)
	for _, blocked := range pe.cfg.Blocklist.Commands {
		if strings.ToLower(blocked) == cmdLower {
			return true
		}
	}
	return false
}

func (pe *PolicyEngine) isAllowed(baseCmd string) bool {
	if len(pe.cfg.Allowlist.Commands) == 0 {
		return true
	}
	cmdLower := strings.ToLower(baseCmd)
	for _, allowed := range pe.cfg.Allowlist.Commands {
		if strings.ToLower(allowed) == cmdLower {
			return true
		}
	}
	return false
}

func (pe *PolicyEngine) checkArgConstraints(baseCmd, subCmd string) error {
	constraints, ok := pe.cfg.ArgConstraints[strings.ToLower(baseCmd)]
	if !ok {
		return nil // No constraints for this command
	}

	// Check blocked sub-commands
	subLower := strings.ToLower(subCmd)
	for _, blocked := range constraints.BlockedSub {
		if strings.ToLower(blocked) == subLower {
			return fmt.Errorf("sub-command '%s' is blocked for %s", subCmd, baseCmd)
		}
	}

	// If sub_commands is non-empty, only allow those
	if len(constraints.SubCommands) > 0 && subCmd != "" {
		allowed := false
		for _, sc := range constraints.SubCommands {
			if strings.ToLower(sc) == subLower {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("sub-command '%s' is not allowed for %s (allowed: %s)",
				subCmd, baseCmd, strings.Join(constraints.SubCommands, ", "))
		}
	}

	return nil
}

func (pe *PolicyEngine) needsApproval(level config.RiskLevel) bool {
	autoApprove, _ := config.ParseRiskLevel(pe.cfg.AutoApproveUpTo)
	return level > autoApprove
}
