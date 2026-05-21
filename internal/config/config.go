package config

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// Config is the root configuration structure.
type Config struct {
	Server         ServerConfig         `mapstructure:"server"`
	MCP            MCPConfig            `mapstructure:"mcp"`
	Docker         DockerConfig         `mapstructure:"docker"`
	ServerInfo     ServerInfoConfig     `mapstructure:"server_info"`
	Logging        LoggingConfig        `mapstructure:"logging"`
	Boundary       BoundaryConfig       `mapstructure:"boundary"`
	Nacos          NacosConfig          `mapstructure:"nacos"`
	ConnectionInfo ConnectionInfoConfig `mapstructure:"connection_info"`
}

// ServerConfig holds HTTP server and auth settings.
type ServerConfig struct {
	Port int        `mapstructure:"port"`
	Host string     `mapstructure:"host"`
	Auth AuthConfig `mapstructure:"auth"`
}

// AuthConfig holds authentication settings.
type AuthConfig struct {
	Enabled bool   `mapstructure:"enabled"`
	Token   string `mapstructure:"token"`
}

// MCPConfig holds MCP server identity.
type MCPConfig struct {
	Name    string `mapstructure:"name"`
	Version string `mapstructure:"version"`
}

// DockerConfig holds Docker connection settings.
type DockerConfig struct {
	Enabled bool   `mapstructure:"enabled"`
	Socket  string `mapstructure:"socket"`
}

// ServerInfoConfig holds server info collection settings.
type ServerInfoConfig struct {
	ProcessListEnabled bool `mapstructure:"process_list_enabled"`
	ProcessSanitize    bool `mapstructure:"process_sanitize"`
}

// LoggingConfig holds logging settings.
type LoggingConfig struct {
	Level       string `mapstructure:"level"`
	Format      string `mapstructure:"format"`
	Output      string `mapstructure:"output"`
	Console     bool   `mapstructure:"console"`
	MaxSizeMB   int    `mapstructure:"max_size_mb"`
	DailyRotate bool   `mapstructure:"daily_rotate"`
}

// BoundaryConfig holds all security boundary settings.
type BoundaryConfig struct {
	RateLimit      RateLimitConfig      `mapstructure:"rate_limit"`
	Timeout        TimeoutConfig        `mapstructure:"timeout"`
	ResultLimit    ResultLimitConfig    `mapstructure:"result_limit"`
	ContainerScope ContainerScopeConfig `mapstructure:"container_scope"`
	CommandPolicy  CommandPolicyConfig  `mapstructure:"command_policy"`
	Approval       ApprovalConfig       `mapstructure:"approval"`
}

// RateLimitConfig holds rate limiting settings.
type RateLimitConfig struct {
	Enabled                bool `mapstructure:"enabled"`
	GlobalRPS              int  `mapstructure:"global_rps"`
	StreamingMaxConcurrent int  `mapstructure:"streaming_max_concurrent"`
	ExecMaxConcurrent      int  `mapstructure:"exec_max_concurrent"`
}

// TimeoutConfig holds timeout policies.
type TimeoutConfig struct {
	Query       string `mapstructure:"query"`
	Streaming   string `mapstructure:"streaming"`
	DockerAPI   string `mapstructure:"docker_api"`
	ExecDefault string `mapstructure:"exec_default"`
	ExecMax     string `mapstructure:"exec_max"`
}

// ResultLimitConfig holds result size limits.
type ResultLimitConfig struct {
	MaxOutputSizeMB   int `mapstructure:"max_output_size_mb"`
	ProcessMaxCount   int `mapstructure:"process_max_count"`
	ContainerMaxCount int `mapstructure:"container_max_count"`
	LogLinesMax       int `mapstructure:"log_lines_max"`
	ExecStdoutMaxMB   int `mapstructure:"exec_stdout_max_mb"`
	ExecStderrMaxMB   int `mapstructure:"exec_stderr_max_mb"`
}

// ContainerScopeConfig holds container access scope.
type ContainerScopeConfig struct {
	Enabled bool     `mapstructure:"enabled"`
	Allowed []string `mapstructure:"allowed"`
}

// CommandPolicyConfig holds command execution security policy.
type CommandPolicyConfig struct {
	Enabled              bool                      `mapstructure:"enabled"`
	Blocklist            BlocklistConfig           `mapstructure:"blocklist"`
	Allowlist            AllowlistConfig           `mapstructure:"allowlist"`
	AutoApproveUpTo      string                    `mapstructure:"auto_approve_up_to"`
	UnknownCommandPolicy string                    `mapstructure:"unknown_command_policy"`
	ArgConstraints       map[string]ArgConstraints `mapstructure:"arg_constraints"`
}

// BlocklistConfig holds blocked commands and patterns.
type BlocklistConfig struct {
	Patterns []string `mapstructure:"patterns"`
	Commands []string `mapstructure:"commands"`
}

// AllowlistConfig holds allowed commands.
type AllowlistConfig struct {
	Commands []string `mapstructure:"commands"`
}

// ArgConstraints holds sub-command constraints for a command.
type ArgConstraints struct {
	SubCommands []string `mapstructure:"sub_commands"`
	BlockedSub  []string `mapstructure:"blocked_sub"`
}

// ApprovalConfig holds approval gate settings.
type ApprovalConfig struct {
	Enabled  bool   `mapstructure:"enabled"`
	TokenTTL string `mapstructure:"token_ttl"`
}

// NacosConfig holds Nacos registration settings.
type NacosConfig struct {
	Enabled           bool   `mapstructure:"enabled"`
	ServerAddr        string `mapstructure:"server_addr"`
	Namespace         string `mapstructure:"namespace"`
	Group             string `mapstructure:"group"`
	Username          string `mapstructure:"username"`
	Password          string `mapstructure:"password"`
	ServiceName       string `mapstructure:"service_name"`
	ServiceIP         string `mapstructure:"service_ip"`
	ServicePort       int    `mapstructure:"service_port"`
	Protocol          string `mapstructure:"protocol"`
	ExportPath        string `mapstructure:"export_path"`
	Version           string `mapstructure:"version"`
	HeartbeatInterval int    `mapstructure:"heartbeat_interval"`
}

// NacosResult holds the result of Nacos registration.
type NacosResult struct {
	Registered  bool   `json:"registered"`
	ServiceName string `json:"service_name,omitempty"`
	ServerAddr  string `json:"server_addr,omitempty"`
	Error       string `json:"error,omitempty"`
}

// ConnectionInfoConfig holds connection info output settings.
type ConnectionInfoConfig struct {
	Console          bool               `mapstructure:"console"`
	ConsoleShowToken bool               `mapstructure:"console_show_token"`
	File             ConnectionInfoFile `mapstructure:"file"`
}

// ConnectionInfoFile holds file output settings.
type ConnectionInfoFile struct {
	Enabled bool   `mapstructure:"enabled"`
	Path    string `mapstructure:"path"`
}

// RiskLevel represents the risk classification of a command.
type RiskLevel int

const (
	RiskSafe       RiskLevel = iota // 🟢 safe queries
	RiskRestricted                  // 🟡 restricted reads
	RiskSensitive                   // 🟠 state changes
	RiskDangerous                   // 🔴 destructive operations
	RiskBlocked                     // ⛔ permanently blocked
)

var riskLevelNames = map[RiskLevel]string{
	RiskSafe:       "safe",
	RiskRestricted: "restricted",
	RiskSensitive:  "sensitive",
	RiskDangerous:  "dangerous",
	RiskBlocked:    "blocked",
}

func (r RiskLevel) String() string {
	if s, ok := riskLevelNames[r]; ok {
		return s
	}
	return "unknown"
}

// ParseRiskLevel parses a risk level string.
func ParseRiskLevel(s string) (RiskLevel, error) {
	for level, name := range riskLevelNames {
		if name == s {
			return level, nil
		}
	}
	return RiskSafe, fmt.Errorf("unknown risk level: %s", s)
}

// ParseDuration parses a duration string, supporting both time.Duration and ISO 8601.
func ParseDuration(s string) (time.Duration, error) {
	if d, err := time.ParseDuration(s); err == nil {
		return d, nil
	}
	// Try ISO 8601 (simplified)
	if d, err := time.Parse("2006-01-02T15:04:05Z", s); err == nil {
		return time.Until(d), nil
	}
	return 0, fmt.Errorf("invalid duration: %s", s)
}

// ParseDurationFallback parses a duration string and returns fallback on error.
func ParseDurationFallback(s string, fallback time.Duration) time.Duration {
	if d, err := time.ParseDuration(s); err == nil {
		return d
	}
	return fallback
}

// envVarPattern matches ${ENV_VAR} or ${ENV_VAR:default} patterns.
var envVarPattern = regexp.MustCompile(`\$\{([^}:]+)(?::([^}]*))?\}`)

// resolveEnvVars replaces ${VAR} and ${VAR:default} in a string.
func resolveEnvVars(s string) string {
	return envVarPattern.ReplaceAllStringFunc(s, func(match string) string {
		parts := envVarPattern.FindStringSubmatch(match)
		if len(parts) < 2 {
			return match
		}
		envName := parts[1]
		if val, ok := os.LookupEnv(envName); ok && val != "" {
			return val
		}
		if len(parts) >= 3 && parts[2] != "" {
			return parts[2] // default value
		}
		return "" // unresolvable, return empty
	})
}

// Load reads and parses the configuration file.
func Load(configPath string) (*Config, error) {
	v := viper.New()

	if configPath != "" {
		v.SetConfigFile(configPath)
	} else {
		v.SetConfigName("config")
		v.SetConfigType("yaml")
		v.AddConfigPath(".")
		v.AddConfigPath("./configs")
	}

	// Environment variable binding
	v.SetEnvPrefix("MCP")
	v.AutomaticEnv()
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))

	if err := v.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}

	// Resolve environment variables in tokens
	cfg.Server.Auth.Token = resolveEnvVars(cfg.Server.Auth.Token)
	cfg.Nacos.Password = resolveEnvVars(cfg.Nacos.Password)

	// Set defaults for empty values
	cfg.applyDefaults()

	return &cfg, nil
}

func (c *Config) applyDefaults() {
	if c.Server.Port == 0 {
		c.Server.Port = 9090
	}
	if c.Server.Host == "" {
		c.Server.Host = "0.0.0.0"
	}
	if c.MCP.Name == "" {
		c.MCP.Name = "server-collector"
	}
	if c.MCP.Version == "" {
		c.MCP.Version = "1.0.0"
	}
	if c.Logging.Level == "" {
		c.Logging.Level = "info"
	}
	if c.Logging.Format == "" {
		c.Logging.Format = "json"
	}
	if c.Logging.Output == "" {
		c.Logging.Output = "stderr"
	}
	if c.Logging.MaxSizeMB == 0 {
		c.Logging.MaxSizeMB = 10
	}
	if c.Boundary.Timeout.Query == "" {
		c.Boundary.Timeout.Query = "30s"
	}
	if c.Boundary.Timeout.Streaming == "" {
		c.Boundary.Timeout.Streaming = "300s"
	}
	if c.Boundary.Timeout.DockerAPI == "" {
		c.Boundary.Timeout.DockerAPI = "10s"
	}
	if c.Boundary.Timeout.ExecDefault == "" {
		c.Boundary.Timeout.ExecDefault = "60s"
	}
	if c.Boundary.Timeout.ExecMax == "" {
		c.Boundary.Timeout.ExecMax = "300s"
	}
	if c.Boundary.ResultLimit.MaxOutputSizeMB == 0 {
		c.Boundary.ResultLimit.MaxOutputSizeMB = 1
	}
	if c.Boundary.ResultLimit.ProcessMaxCount == 0 {
		c.Boundary.ResultLimit.ProcessMaxCount = 200
	}
	if c.Boundary.ResultLimit.ContainerMaxCount == 0 {
		c.Boundary.ResultLimit.ContainerMaxCount = 100
	}
	if c.Boundary.ResultLimit.LogLinesMax == 0 {
		c.Boundary.ResultLimit.LogLinesMax = 10000
	}
	if c.Boundary.ResultLimit.ExecStdoutMaxMB == 0 {
		c.Boundary.ResultLimit.ExecStdoutMaxMB = 1
	}
	if c.Boundary.ResultLimit.ExecStderrMaxMB == 0 {
		c.Boundary.ResultLimit.ExecStderrMaxMB = 1
	}
	if c.Boundary.RateLimit.GlobalRPS == 0 {
		c.Boundary.RateLimit.GlobalRPS = 100
	}
	if c.Boundary.RateLimit.StreamingMaxConcurrent == 0 {
		c.Boundary.RateLimit.StreamingMaxConcurrent = 3
	}
	if c.Boundary.RateLimit.ExecMaxConcurrent == 0 {
		c.Boundary.RateLimit.ExecMaxConcurrent = 5
	}
	if c.Boundary.CommandPolicy.AutoApproveUpTo == "" {
		c.Boundary.CommandPolicy.AutoApproveUpTo = "restricted"
	}
	if c.Boundary.CommandPolicy.UnknownCommandPolicy == "" {
		c.Boundary.CommandPolicy.UnknownCommandPolicy = "restricted"
	}
	if c.Boundary.Approval.TokenTTL == "" {
		c.Boundary.Approval.TokenTTL = "5m"
	}
	if c.Nacos.ServerAddr == "" {
		c.Nacos.ServerAddr = "127.0.0.1:8848"
	}
	if c.Nacos.Namespace == "" {
		c.Nacos.Namespace = "public"
	}
	if c.Nacos.Group == "" {
		c.Nacos.Group = "DEFAULT_GROUP"
	}
	if c.Nacos.ServiceName == "" {
		c.Nacos.ServiceName = c.MCP.Name
	}
	if c.Nacos.Protocol == "" {
		c.Nacos.Protocol = "streamable"
	}
	if c.Nacos.ExportPath == "" {
		c.Nacos.ExportPath = "/mcp"
	}
	if c.Nacos.Version == "" {
		c.Nacos.Version = "1.0.0"
	}
	if c.Nacos.HeartbeatInterval == 0 {
		c.Nacos.HeartbeatInterval = 5
	}
	if c.Nacos.ServicePort == 0 {
		c.Nacos.ServicePort = c.Server.Port
	}
	if c.ConnectionInfo.File.Path == "" {
		c.ConnectionInfo.File.Path = "./connection-info.json"
	}
}

// ParseDuration is a convenience method on the parsed config.
func (c *Config) QueryTimeout() time.Duration {
	d, _ := time.ParseDuration(c.Boundary.Timeout.Query)
	return d
}

// StreamingTimeout returns the streaming timeout as Duration.
func (c *Config) StreamingTimeout() time.Duration {
	d, _ := time.ParseDuration(c.Boundary.Timeout.Streaming)
	return d
}

// DockerAPITimeout returns the Docker API timeout as Duration.
func (c *Config) DockerAPITimeout() time.Duration {
	d, _ := time.ParseDuration(c.Boundary.Timeout.DockerAPI)
	return d
}

// ExecDefaultTimeout returns the default execution timeout.
func (c *Config) ExecDefaultTimeout() time.Duration {
	d, _ := time.ParseDuration(c.Boundary.Timeout.ExecDefault)
	return d
}

// ExecMaxTimeout returns the maximum execution timeout.
func (c *Config) ExecMaxTimeout() time.Duration {
	d, _ := time.ParseDuration(c.Boundary.Timeout.ExecMax)
	return d
}

// ApprovalTokenTTL returns the approval token TTL.
func (c *Config) ApprovalTokenTTL() time.Duration {
	d, _ := time.ParseDuration(c.Boundary.Approval.TokenTTL)
	return d
}

// AutoApproveLevel returns the auto-approve risk level.
func (c *Config) AutoApproveLevel() RiskLevel {
	level, err := ParseRiskLevel(c.Boundary.CommandPolicy.AutoApproveUpTo)
	if err != nil {
		return RiskRestricted
	}
	return level
}

// UnknownCommandLevel returns the risk level for unknown commands.
func (c *Config) UnknownCommandLevel() RiskLevel {
	level, err := ParseRiskLevel(c.Boundary.CommandPolicy.UnknownCommandPolicy)
	if err != nil {
		return RiskRestricted
	}
	return level
}

// ListenAddr returns the formatted listen address.
func (c *Config) ListenAddr() string {
	return fmt.Sprintf("%s:%d", c.Host(), c.Server.Port)
}

// Host returns the bind host.
func (c *Config) Host() string {
	if c.Server.Host == "" {
		return "0.0.0.0"
	}
	return c.Server.Host
}

// AdvertiseHost returns the host to advertise externally.
func (c *Config) AdvertiseHost() string {
	if c.Nacos.ServiceIP != "" {
		return c.Nacos.ServiceIP
	}
	return c.Host()
}

// AdvertisePort returns the port to advertise externally.
func (c *Config) AdvertisePort() int {
	if c.Nacos.ServicePort != 0 {
		return c.Nacos.ServicePort
	}
	return c.Server.Port
}

// AdvertiseAddr returns the full advertise address.
func (c *Config) AdvertiseAddr() string {
	return fmt.Sprintf("%s:%d", c.AdvertiseHost(), c.AdvertisePort())
}
