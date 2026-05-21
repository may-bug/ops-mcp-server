package tools

import (
	"encoding/json"
	"fmt"

	"mcp-server/internal/collectors"
	"mcp-server/internal/config"
)

// RegisterServerInfoTools registers all server info collection tools.
func RegisterServerInfoTools(registry *Registry, cfg *config.Config) error {
	collector := collectors.NewSystemCollector()

	// get_cpu_info
	registry.Register(&Tool{
		Name:        "get_cpu_info",
		Description: "Get CPU information including model, cores, and usage percentage.",
		Parameters:  []ToolParam{},
		RiskLevel:   RiskSafe,
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			info, err := collector.GetCPUInfo()
			if err != nil {
				return nil, err
			}
			return dataResult(info)
		},
	})

	// get_memory_info
	registry.Register(&Tool{
		Name:        "get_memory_info",
		Description: "Get memory and swap usage information.",
		Parameters:  []ToolParam{},
		RiskLevel:   RiskSafe,
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			info, err := collector.GetMemoryInfo()
			if err != nil {
				return nil, err
			}
			return dataResult(info)
		},
	})

	// get_disk_info
	registry.Register(&Tool{
		Name:        "get_disk_info",
		Description: "Get disk partition information including device, mount point, filesystem type, and usage.",
		Parameters:  []ToolParam{},
		RiskLevel:   RiskSafe,
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			info, err := collector.GetDiskInfo()
			if err != nil {
				return nil, err
			}
			return dataResult(info)
		},
	})

	// get_disk_io
	registry.Register(&Tool{
		Name:        "get_disk_io",
		Description: "Get disk I/O statistics (read/write bytes, counts, I/O time). May be unavailable on some Windows systems.",
		Parameters:  []ToolParam{},
		RiskLevel:   RiskRestricted,
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			info, available := collector.GetDiskIOInfo()
			if available != nil && !*available {
				return &ToolResult{
					Data: map[string]interface{}{
						"available": false,
						"message":   "Disk I/O statistics are not available on this platform",
					},
				}, nil
			}
			return dataResult(info)
		},
	})

	// get_network_info
	registry.Register(&Tool{
		Name:        "get_network_info",
		Description: "Get network interface information including IP addresses, MAC, MTU, and traffic statistics.",
		Parameters:  []ToolParam{},
		RiskLevel:   RiskSafe,
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			info, err := collector.GetNetworkInfo()
			if err != nil {
				return nil, err
			}
			return dataResult(info)
		},
	})

	// get_os_info
	registry.Register(&Tool{
		Name:        "get_os_info",
		Description: "Get operating system and host information including hostname, platform, kernel version, and uptime.",
		Parameters:  []ToolParam{},
		RiskLevel:   RiskSafe,
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			info, err := collector.GetOSInfo()
			if err != nil {
				return nil, err
			}
			return dataResult(info)
		},
	})

	// get_process_list (conditional)
	if cfg.ServerInfo.ProcessListEnabled {
		registry.Register(&Tool{
			Name:        "get_process_list",
			Description: "Get a list of running processes sorted by CPU usage.",
			Parameters: []ToolParam{
				{Name: "limit", Type: "integer", Description: "Maximum number of processes to return (default: 50, max: configured limit)", Required: false},
			},
			RiskLevel: RiskRestricted,
			Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
				limit := 50
				if l, ok := ctx.Arguments["limit"]; ok {
					switch v := l.(type) {
					case float64:
						limit = int(v)
					case int:
						limit = v
					}
				}
				if limit > cfg.Boundary.ResultLimit.ProcessMaxCount {
					limit = cfg.Boundary.ResultLimit.ProcessMaxCount
				}

				info, err := collector.GetProcessList(limit, cfg.ServerInfo.ProcessSanitize)
				if err != nil {
					return nil, err
				}
				return dataResult(info)
			},
		})
	}

	return nil
}

func dataResult(data interface{}) (*ToolResult, error) {
	dataJSON, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to serialize result: %w", err)
	}
	return &ToolResult{
		Data: data,
		Text: string(dataJSON),
	}, nil
}
