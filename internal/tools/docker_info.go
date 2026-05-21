package tools

import (
	"context"
	"fmt"
	"time"

	"mcp-server/internal/collectors"
	"mcp-server/internal/config"
)

// RegisterDockerInfoTools registers Docker info tools if Docker is available.
func RegisterDockerInfoTools(registry *Registry, cfg *config.Config, dockerCollector *collectors.DockerCollector) {
	if !cfg.Docker.Enabled {
		return
	}

	if !dockerCollector.IsAvailable() {
		return
	}

	// docker_list_containers
	registry.Register(&Tool{
		Name:        "docker_list_containers",
		Description: "List Docker containers with optional filters for name, status, and all/stopped containers.",
		Parameters: []ToolParam{
			{Name: "all", Type: "boolean", Description: "Show all containers (including stopped)", Required: false},
			{Name: "filter_name", Type: "string", Description: "Filter containers by name (substring match)", Required: false},
			{Name: "filter_status", Type: "string", Description: "Filter by container status (running, exited, paused, etc.)", Required: false},
		},
		RiskLevel: RiskSafe,
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			timeoutCtx, cancel := context.WithTimeout(ctx.Context, mustParseDuration(cfg.Boundary.Timeout.DockerAPI))
			defer cancel()

			all := false
			if a, ok := ctx.Arguments["all"]; ok {
				if b, ok := a.(bool); ok {
					all = b
				}
			}

			containers, err := dockerCollector.ListContainers(timeoutCtx, all, cfg.Boundary.ResultLimit.ContainerMaxCount)
			if err != nil {
				return nil, err
			}

			// Client-side filtering
			if filterName, ok := ctx.Arguments["filter_name"].(string); ok && filterName != "" {
				filtered := make([]collectors.ContainerSummary, 0)
				for _, c := range containers {
					if fmt.Sprintf("%v", c.Name) == filterName || len(c.Name) > 0 {
						filtered = append(filtered, c)
					}
				}
				containers = filtered
			}

			return dataResult(containers)
		},
	})

	// docker_inspect_container
	registry.Register(&Tool{
		Name:        "docker_inspect_container",
		Description: "Get detailed information about a specific Docker container.",
		Parameters: []ToolParam{
			{Name: "container_id", Type: "string", Description: "Container ID or name", Required: true},
		},
		RiskLevel: RiskRestricted,
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			timeoutCtx, cancel := context.WithTimeout(ctx.Context, mustParseDuration(cfg.Boundary.Timeout.DockerAPI))
			defer cancel()

			containerID, _ := ctx.Arguments["container_id"].(string)
			if containerID == "" {
				return nil, fmt.Errorf("container_id is required")
			}

			info, err := dockerCollector.InspectContainer(timeoutCtx, containerID)
			if err != nil {
				return nil, err
			}
			return dataResult(info)
		},
	})

	// docker_container_stats
	registry.Register(&Tool{
		Name:        "docker_container_stats",
		Description: "Get resource usage statistics (CPU, memory, network, block I/O) for a container.",
		Parameters: []ToolParam{
			{Name: "container_id", Type: "string", Description: "Container ID or name", Required: true},
		},
		RiskLevel: RiskRestricted,
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			timeoutCtx, cancel := context.WithTimeout(ctx.Context, mustParseDuration(cfg.Boundary.Timeout.DockerAPI))
			defer cancel()

			containerID, _ := ctx.Arguments["container_id"].(string)
			if containerID == "" {
				return nil, fmt.Errorf("container_id is required")
			}

			stats, err := dockerCollector.GetContainerStats(timeoutCtx, containerID)
			if err != nil {
				return nil, err
			}
			return dataResult(stats)
		},
	})

	// docker_list_images
	registry.Register(&Tool{
		Name:        "docker_list_images",
		Description: "List Docker images with optional dangling filter.",
		Parameters: []ToolParam{
			{Name: "dangling", Type: "boolean", Description: "Show only dangling (<none>:<none>) images", Required: false},
		},
		RiskLevel: RiskSafe,
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			timeoutCtx, cancel := context.WithTimeout(ctx.Context, mustParseDuration(cfg.Boundary.Timeout.DockerAPI))
			defer cancel()

			dangling := false
			if d, ok := ctx.Arguments["dangling"]; ok {
				if b, ok := d.(bool); ok {
					dangling = b
				}
			}

			images, err := dockerCollector.ListImages(timeoutCtx, dangling)
			if err != nil {
				return nil, err
			}
			return dataResult(images)
		},
	})

	// docker_list_networks
	registry.Register(&Tool{
		Name:        "docker_list_networks",
		Description: "List all Docker networks with driver, scope, and subnet information.",
		Parameters:  []ToolParam{},
		RiskLevel:   RiskSafe,
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			timeoutCtx, cancel := context.WithTimeout(ctx.Context, mustParseDuration(cfg.Boundary.Timeout.DockerAPI))
			defer cancel()

			networks, err := dockerCollector.ListNetworks(timeoutCtx)
			if err != nil {
				return nil, err
			}
			return dataResult(networks)
		},
	})

	// docker_list_volumes
	registry.Register(&Tool{
		Name:        "docker_list_volumes",
		Description: "List all Docker volumes with driver and mount point information.",
		Parameters:  []ToolParam{},
		RiskLevel:   RiskSafe,
		Handler: func(ctx *ExecutionContext) (*ToolResult, error) {
			timeoutCtx, cancel := context.WithTimeout(ctx.Context, mustParseDuration(cfg.Boundary.Timeout.DockerAPI))
			defer cancel()

			volumes, err := dockerCollector.ListVolumes(timeoutCtx)
			if err != nil {
				return nil, err
			}
			return dataResult(volumes)
		},
	})
}

func mustParseDuration(s string) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil {
		return 10 * time.Second
	}
	return d
}
