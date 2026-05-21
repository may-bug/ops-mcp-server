package boundary

import (
	"regexp"
	"strings"

	"mcp-server/internal/config"
)

// CommandProfile holds the result of command classification.
type CommandProfile struct {
	RiskLevel    config.RiskLevel
	Category     string
	BaseCmd      string
	SubCmd       string
	HasShellMeta bool
}

// Classifier analyzes commands and assigns risk levels.
type Classifier struct {
	blocklistCmds     map[string]bool
	blocklistPatterns []*regexp.Regexp
	autoApproveLevel  config.RiskLevel
	unknownPolicy     config.RiskLevel
}

// NewClassifier creates a new command classifier.
func NewClassifier(cfg *config.BoundaryConfig) *Classifier {
	c := &Classifier{
		blocklistCmds:    make(map[string]bool),
		autoApproveLevel: config.RiskRestricted,
		unknownPolicy:    config.RiskRestricted,
	}

	// Parse risk levels
	if level, err := config.ParseRiskLevel(cfg.CommandPolicy.AutoApproveUpTo); err == nil {
		c.autoApproveLevel = level
	}
	if level, err := config.ParseRiskLevel(cfg.CommandPolicy.UnknownCommandPolicy); err == nil {
		c.unknownPolicy = level
	}

	// Compile blocklist commands
	for _, cmd := range cfg.CommandPolicy.Blocklist.Commands {
		c.blocklistCmds[strings.ToLower(cmd)] = true
	}

	// Compile blocklist patterns
	for _, pattern := range cfg.CommandPolicy.Blocklist.Patterns {
		if re, err := regexp.Compile(pattern); err == nil {
			c.blocklistPatterns = append(c.blocklistPatterns, re)
		}
	}

	return c
}

// Classify analyzes a command string and returns its risk profile.
func (c *Classifier) Classify(cmdStr string) *CommandProfile {
	cmdStr = strings.TrimSpace(cmdStr)

	profile := &CommandProfile{
		BaseCmd: extractBaseCmd(cmdStr),
		SubCmd:  extractSubCmd(cmdStr),
	}

	// 1. Check for shell injection (permanent block)
	if DetectShellInjection(cmdStr) {
		profile.RiskLevel = config.RiskBlocked
		profile.Category = "shell_injection"
		profile.HasShellMeta = true
		return profile
	}

	// 2. Check blocklist patterns
	for _, re := range c.blocklistPatterns {
		if re.MatchString(cmdStr) {
			profile.RiskLevel = config.RiskBlocked
			profile.Category = "blocklist_pattern"
			return profile
		}
	}

	// 3. Check blocklist commands
	baseCmdLower := strings.ToLower(profile.BaseCmd)
	if c.blocklistCmds[baseCmdLower] {
		profile.RiskLevel = config.RiskBlocked
		profile.Category = "blocklist_command"
		return profile
	}

	// 4. Classify by command category
	profile.Category, profile.RiskLevel = classifyByCategory(baseCmdLower, profile.SubCmd)

	return profile
}

// classifyByCategory assigns risk based on command category.
func classifyByCategory(baseCmd, subCmd string) (string, config.RiskLevel) {
	// safe: resource queries
	safeCmds := []string{"df", "du", "free", "uptime", "who", "w", "uname", "hostname",
		"ls", "pwd", "echo", "date", "env", "printenv", "id", "whoami"}
	for _, c := range safeCmds {
		if baseCmd == c {
			return "resource_query", config.RiskSafe
		}
	}

	// safe: docker/kubectl read-only sub-commands
	if baseCmd == "docker" && isReadOnlyDocker(subCmd) {
		return "docker_query", config.RiskSafe
	}
	if baseCmd == "kubectl" && isReadOnlyK8s(subCmd) {
		return "k8s_query", config.RiskSafe
	}

	// restricted: file reading
	restrictedCmds := []string{"cat", "tail", "head", "less", "more", "grep", "find", "stat",
		"wc", "sort", "uniq", "cut", "awk", "sed", "diff", "file"}
	for _, c := range restrictedCmds {
		if baseCmd == c {
			return "file_read", config.RiskRestricted
		}
	}

	// restricted: system info
	restrictedSysCmds := []string{"ps", "top", "netstat", "ss", "lsof", "dmesg", "journalctl",
		"ip", "ifconfig", "route", "ping", "traceroute", "nslookup", "dig"}
	for _, c := range restrictedSysCmds {
		if baseCmd == c {
			return "system_info", config.RiskRestricted
		}
	}

	// sensitive: service management
	sensitiveCmds := map[string]bool{
		"systemctl": true, "service": true, "supervisorctl": true,
		"docker": true,
	}
	if sensitiveCmds[baseCmd] {
		switch subCmd {
		case "restart", "start", "stop", "reload", "enable", "disable":
			return "service_management", config.RiskSensitive
		case "kill", "pause", "unpause":
			return "container_control", config.RiskSensitive
		}
	}

	// sensitive: process signals
	if baseCmd == "kill" || baseCmd == "killall" || baseCmd == "pkill" {
		return "process_signal", config.RiskSensitive
	}

	// dangerous: destructive operations
	dangerousCmds := []string{"rm", "mv", "cp", "dd", "mkfs", "fdisk", "parted",
		"chmod", "chown", "useradd", "userdel", "passwd", "shutdown", "reboot", "halt"}
	for _, c := range dangerousCmds {
		if baseCmd == c {
			return "destructive", config.RiskDangerous
		}
	}

	// dangerous: package management
	pkgCmds := []string{"apt", "apt-get", "yum", "dnf", "pacman", "pip", "npm", "gem", "cargo"}
	for _, c := range pkgCmds {
		if baseCmd == c {
			return "package_management", config.RiskDangerous
		}
	}

	// Unknown command: use the configured unknown policy
	return "unknown", config.RiskRestricted
}

func isReadOnlyDocker(subCmd string) bool {
	roCmds := map[string]bool{
		"ps": true, "inspect": true, "logs": true, "stats": true,
		"images": true, "network": true, "volume": true, "version": true,
		"info": true, "events": true,
	}
	if roCmds[subCmd] {
		return true
	}
	// docker network ls, docker volume ls, etc.
	if subCmd == "ls" {
		return true
	}
	return false
}

func isReadOnlyK8s(subCmd string) bool {
	roCmds := map[string]bool{
		"get": true, "describe": true, "logs": true, "top": true,
		"explain": true, "api-resources": true, "api-versions": true,
		"cluster-info": true, "version": true, "config": true,
	}
	return roCmds[subCmd]
}

func extractBaseCmd(cmdStr string) string {
	parts := strings.Fields(cmdStr)
	if len(parts) == 0 {
		return ""
	}
	return parts[0]
}

func extractSubCmd(cmdStr string) string {
	parts := strings.Fields(cmdStr)
	if len(parts) >= 2 {
		return parts[1]
	}
	return ""
}

// DetectShellInjection checks for shell injection patterns.
func DetectShellInjection(cmdStr string) bool {
	indicators := []string{
		"$(", "`", // command substitution
		"$((",                                        // arithmetic expansion
		"> /dev/sd",                                  // writing to block device
		"| sh", "| bash", "| zsh", "| ksh", "| dash", // piping to shell
		"wget ", "curl ", // remote fetch + pipe
		"base64 -d", "base64 --decode",
		":(){ :|:& };:", // fork bomb
	}

	for _, indicator := range indicators {
		if strings.Contains(cmdStr, indicator) {
			return true
		}
	}

	// Check for pipes followed by shells
	if strings.Contains(cmdStr, "|") {
		parts := strings.Split(cmdStr, "|")
		for _, part := range parts[1:] {
			trimmed := strings.TrimSpace(part)
			if strings.HasPrefix(trimmed, "sh ") || strings.HasPrefix(trimmed, "bash ") ||
				strings.HasPrefix(trimmed, "/bin/sh") || strings.HasPrefix(trimmed, "/bin/bash") {
				return true
			}
		}
	}

	return false
}

// NeedsApproval returns true if the command's risk level requires approval.
func (c *Classifier) NeedsApproval(level config.RiskLevel) bool {
	return level > c.autoApproveLevel
}
