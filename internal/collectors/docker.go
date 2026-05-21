package collectors

import (
	"context"
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/api/types/volume"
	"github.com/docker/docker/client"
)

// DockerCollector wraps Docker SDK operations.
type DockerCollector struct {
	client  *client.Client
	enabled bool
}

// NewDockerCollector creates a new Docker collector.
// If socket is empty, auto-detects based on OS.
func NewDockerCollector(socket string) (*DockerCollector, error) {
	var opts []client.Opt

	if socket != "" {
		opts = append(opts, client.WithHost(socket))
	} else {
		// Auto-detect socket
		if runtime.GOOS == "windows" {
			opts = append(opts, client.WithHost("npipe:////./pipe/docker_engine"))
		} else {
			opts = append(opts, client.WithHost("unix:///var/run/docker.sock"))
		}
	}

	opts = append(opts, client.WithAPIVersionNegotiation())

	cli, err := client.NewClientWithOpts(opts...)
	if err != nil {
		return &DockerCollector{enabled: false}, fmt.Errorf("failed to create Docker client: %w", err)
	}

	return &DockerCollector{
		client:  cli,
		enabled: true,
	}, nil
}

// IsAvailable checks if Docker daemon is reachable.
func (d *DockerCollector) IsAvailable() bool {
	return d.enabled && d.client != nil
}

// Ping checks Docker daemon connectivity.
func (d *DockerCollector) Ping(ctx context.Context) error {
	if !d.IsAvailable() {
		return fmt.Errorf("docker is not available")
	}
	_, err := d.client.Ping(ctx)
	return err
}

// Close closes the Docker client.
func (d *DockerCollector) Close() error {
	if d.client != nil {
		return d.client.Close()
	}
	return nil
}

// ContainerSummary holds summarized container information.
type ContainerSummary struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Image      string   `json:"image"`
	Status     string   `json:"status"`
	State      string   `json:"state"`
	Ports      []string `json:"ports"`
	Created    string   `json:"created"`
	CreatedAt  int64    `json:"created_at_unix"`
}

// ContainerDetail holds detailed container information.
type ContainerDetail struct {
	ID      string                 `json:"id"`
	Name    string                 `json:"name"`
	Image   string                 `json:"image"`
	State   map[string]interface{} `json:"state"`
	Config  map[string]interface{} `json:"config"`
	Mounts  []interface{}          `json:"mounts"`
	Network map[string]interface{} `json:"network"`
	Health  interface{}            `json:"health,omitempty"`
}

// ContainerStats holds container resource usage.
type ContainerStats struct {
	Name      string  `json:"name"`
	CPUPercent float64 `json:"cpu_percent"`
	MemUsage  uint64  `json:"mem_usage_bytes"`
	MemLimit  uint64  `json:"mem_limit_bytes"`
	MemPercent float64 `json:"mem_percent"`
	NetRx     uint64  `json:"net_rx_bytes"`
	NetTx     uint64  `json:"net_tx_bytes"`
	BlockRead  uint64  `json:"block_read_bytes"`
	BlockWrite uint64  `json:"block_write_bytes"`
}

// ImageSummary holds summarized image information.
type ImageSummary struct {
	ID       string   `json:"id"`
	Repo     string   `json:"repository"`
	Tag      string   `json:"tag"`
	Size     int64    `json:"size_bytes"`
	Created  string   `json:"created"`
	CreatedAt int64   `json:"created_at_unix"`
}

// NetworkSummary holds network information.
type NetworkSummary struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Driver  string `json:"driver"`
	Scope   string `json:"scope"`
	Subnet  string `json:"subnet,omitempty"`
	Gateway string `json:"gateway,omitempty"`
}

// VolumeSummary holds volume information.
type VolumeSummary struct {
	Name       string `json:"name"`
	Driver     string `json:"driver"`
	Mountpoint string `json:"mountpoint"`
	Size       int64  `json:"size_bytes,omitempty"`
}

// ListContainers lists containers with optional filters.
func (d *DockerCollector) ListContainers(ctx context.Context, all bool, maxCount int) ([]ContainerSummary, error) {
	if !d.IsAvailable() {
		return nil, fmt.Errorf("docker is not available")
	}

	containers, err := d.client.ContainerList(ctx, container.ListOptions{
		All:  all,
		Size: false,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list containers: %w", err)
	}

	result := make([]ContainerSummary, 0, len(containers))
	for i, c := range containers {
		if i >= maxCount {
			break
		}

		names := c.Names
		if len(names) == 0 {
			names = []string{"/"}
		}

		var ports []string
		for _, p := range c.Ports {
			ports = append(ports, fmt.Sprintf("%d/%s", p.PrivatePort, p.Type))
		}

		result = append(result, ContainerSummary{
			ID:        c.ID[:12],
			Name:      strings.TrimPrefix(names[0], "/"),
			Image:     c.Image,
			Status:    c.Status,
			State:     c.State,
			Ports:     ports,
			Created:   time.Unix(c.Created, 0).Format(time.RFC3339),
			CreatedAt: c.Created,
		})
	}

	return result, nil
}

// InspectContainer returns detailed container information.
func (d *DockerCollector) InspectContainer(ctx context.Context, containerID string) (*ContainerDetail, error) {
	if !d.IsAvailable() {
		return nil, fmt.Errorf("docker is not available")
	}

	info, err := d.client.ContainerInspect(ctx, containerID)
	if err != nil {
		return nil, fmt.Errorf("failed to inspect container %s: %w", containerID, err)
	}

	return &ContainerDetail{
		ID:    info.ID[:12],
		Name:  strings.TrimPrefix(info.Name, "/"),
		Image: info.Config.Image,
		State: map[string]interface{}{
			"status":     info.State.Status,
			"running":    info.State.Running,
			"paused":     info.State.Paused,
			"restarting": info.State.Restarting,
			"pid":        info.State.Pid,
			"exit_code":  info.State.ExitCode,
			"started_at": info.State.StartedAt,
			"finished_at": info.State.FinishedAt,
		},
		Config: map[string]interface{}{
			"image":    info.Config.Image,
			"cmd":      info.Config.Cmd,
			"env":      sanitizeEnv(info.Config.Env),
			"exposed_ports": info.Config.ExposedPorts,
		},
		Mounts:  mountsToInterface(info.Mounts),
		Network: networkToInterface(info.NetworkSettings),
		Health:  getHealth(info.State.Health),
	}, nil
}

// GetContainerStats returns one-shot container stats.
func (d *DockerCollector) GetContainerStats(ctx context.Context, containerID string) (*ContainerStats, error) {
	if !d.IsAvailable() {
		return nil, fmt.Errorf("docker is not available")
	}

	resp, err := d.client.ContainerStatsOneShot(ctx, containerID)
	if err != nil {
		return nil, fmt.Errorf("failed to get container stats: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read stats: %w", err)
	}

	// Parse basic stats from Docker stats response
	stats, err := parseStats(body, containerID)
	if err != nil {
		return nil, err
	}

	return stats, nil
}

// ListImages lists Docker images.
func (d *DockerCollector) ListImages(ctx context.Context, dangling bool) ([]ImageSummary, error) {
	if !d.IsAvailable() {
		return nil, fmt.Errorf("docker is not available")
	}

	images, err := d.client.ImageList(ctx, image.ListOptions{
		All: true,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list images: %w", err)
	}

	var result []ImageSummary
	for _, img := range images {
		for _, repoTag := range img.RepoTags {
			if dangling && repoTag != "<none>:<none>" {
				continue
			}

			repo, tag := splitRepoTag(repoTag)
			result = append(result, ImageSummary{
				ID:        img.ID[:12],
				Repo:      repo,
				Tag:       tag,
				Size:      img.Size,
				Created:   time.Unix(img.Created, 0).Format(time.RFC3339),
				CreatedAt: img.Created,
			})
		}
	}

	return result, nil
}

// ListNetworks lists Docker networks.
func (d *DockerCollector) ListNetworks(ctx context.Context) ([]NetworkSummary, error) {
	if !d.IsAvailable() {
		return nil, fmt.Errorf("docker is not available")
	}

	networks, err := d.client.NetworkList(ctx, network.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to list networks: %w", err)
	}

	var result []NetworkSummary
	for _, n := range networks {
		ns := NetworkSummary{
			ID:     n.ID[:12],
			Name:   n.Name,
			Driver: n.Driver,
			Scope:  n.Scope,
		}
		// Extract subnet from IPAM config
		if len(n.IPAM.Config) > 0 {
			ns.Subnet = n.IPAM.Config[0].Subnet
			ns.Gateway = n.IPAM.Config[0].Gateway
		}
		result = append(result, ns)
	}

	return result, nil
}

// ListVolumes lists Docker volumes.
func (d *DockerCollector) ListVolumes(ctx context.Context) ([]VolumeSummary, error) {
	if !d.IsAvailable() {
		return nil, fmt.Errorf("docker is not available")
	}

	volumes, err := d.client.VolumeList(ctx, volume.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to list volumes: %w", err)
	}

	var result []VolumeSummary
	for _, v := range volumes.Volumes {
		result = append(result, VolumeSummary{
			Name:       v.Name,
			Driver:     v.Driver,
			Mountpoint: v.Mountpoint,
		})
	}

	return result, nil
}

// GetContainerLogs returns container log reader.
func (d *DockerCollector) GetContainerLogs(ctx context.Context, containerID string, since, until string, tail string) (io.ReadCloser, error) {
	if !d.IsAvailable() {
		return nil, fmt.Errorf("docker is not available")
	}

	options := container.LogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Timestamps: true,
		Tail:       tail,
	}

	if since != "" {
		options.Since = since
	}
	if until != "" {
		options.Until = until
	}

	reader, err := d.client.ContainerLogs(ctx, containerID, options)
	if err != nil {
		return nil, fmt.Errorf("failed to get container logs: %w", err)
	}

	return reader, nil
}

// Helper functions

func sanitizeEnv(env []string) []string {
	// Filter out potentially sensitive environment variables
	var result []string
	for _, e := range env {
		upper := strings.ToUpper(e)
		if strings.Contains(upper, "PASSWORD") || strings.Contains(upper, "SECRET") ||
			strings.Contains(upper, "TOKEN") || strings.Contains(upper, "KEY") {
			parts := strings.SplitN(e, "=", 2)
			if len(parts) == 2 {
				result = append(result, parts[0]+"=<redacted>")
				continue
			}
		}
		result = append(result, e)
	}
	return result
}

func mountToInterface(m container.MountPoint) interface{} {
	return map[string]interface{}{
		"type":        m.Type,
		"source":      m.Source,
		"destination": m.Destination,
		"mode":        m.Mode,
		"rw":          m.RW,
	}
}

func mountsToInterface(mounts []container.MountPoint) []interface{} {
	result := make([]interface{}, 0, len(mounts))
	for _, m := range mounts {
		result = append(result, mountToInterface(m))
	}
	return result
}

func networkToInterface(ns *container.NetworkSettings) map[string]interface{} {
	if ns == nil {
		return map[string]interface{}{}
	}

	networks := make(map[string]interface{})
	for name, ep := range ns.Networks {
		networks[name] = map[string]interface{}{
			"ip_address":  ep.IPAddress,
			"gateway":     ep.Gateway,
			"mac_address": ep.MacAddress,
		}
	}

	return map[string]interface{}{
		"ip_address": ns.IPAddress,
		"networks":   networks,
	}
}

func getHealth(health *container.Health) interface{} {
	if health == nil {
		return nil
	}
	return map[string]interface{}{
		"status":        health.Status,
		"failing_streak": health.FailingStreak,
	}
}

func splitRepoTag(repoTag string) (string, string) {
	parts := strings.SplitN(repoTag, ":", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return repoTag, "latest"
}

// parseStats parses Docker stats JSON.
func parseStats(body []byte, containerID string) (*ContainerStats, error) {
	// Docker stats API returns JSON with these fields
	var raw struct {
		Name string `json:"name"`
		CPUStats struct {
			CPUUsage struct {
				TotalUsage uint64 `json:"total_usage"`
			} `json:"cpu_usage"`
			SystemCPUUsage uint64 `json:"system_cpu_usage"`
			OnlineCPUs     uint32 `json:"online_cpus"`
		} `json:"cpu_stats"`
		PreCPUStats struct {
			CPUUsage struct {
				TotalUsage uint64 `json:"total_usage"`
			} `json:"cpu_usage"`
			SystemCPUUsage uint64 `json:"system_cpu_usage"`
		} `json:"precpu_stats"`
		MemoryStats struct {
			Usage uint64 `json:"usage"`
			Limit uint64 `json:"limit"`
		} `json:"memory_stats"`
		Networks map[string]struct {
			RxBytes uint64 `json:"rx_bytes"`
			TxBytes uint64 `json:"tx_bytes"`
		} `json:"networks"`
		BlkioStats struct {
			IoServiceBytesRecursive []struct {
				Major uint64 `json:"major"`
				Minor uint64 `json:"minor"`
				Op    string `json:"op"`
				Value uint64 `json:"value"`
			} `json:"io_service_bytes_recursive"`
		} `json:"blkio_stats"`
	}

	// Simple JSON unmarshaling with flexible parsing
	stats := &ContainerStats{
		Name: containerID,
	}

	jsonStr := string(body)
	stats.CPUPercent = parseCPUPercent(jsonStr)
	stats.MemUsage = parseMemUsage(jsonStr)
	stats.MemLimit = parseMemLimit(jsonStr)
	if stats.MemLimit > 0 {
		stats.MemPercent = float64(stats.MemUsage) / float64(stats.MemLimit) * 100
	}

	var netRx, netTx uint64
	for _, v := range raw.Networks {
		netRx += v.RxBytes
		netTx += v.TxBytes
	}
	stats.NetRx = netRx
	stats.NetTx = netTx

	return stats, nil
}

// Simple JSON value extractors (avoiding full struct parsing for Docker's complex format)
func parseCPUPercent(jsonStr string) float64 {
	// Find "total_usage" values
	totalUsage := extractJSONUint64(jsonStr, "total_usage")
	// Find precpu "total_usage"
	preCPUUsage := extractJSONUint64After(jsonStr, "precpu_stats", "total_usage")
	systemCPU := extractJSONUint64(jsonStr, "system_cpu_usage")
	onlineCPUs := extractJSONUint32(jsonStr, "online_cpus")

	if systemCPU > 0 && onlineCPUs > 0 && totalUsage > preCPUUsage {
		cpuDelta := float64(totalUsage - preCPUUsage)
		systemDelta := float64(systemCPU)
		if systemDelta > 0 {
			return (cpuDelta / systemDelta) * float64(onlineCPUs) * 100
		}
	}
	return 0
}

func parseMemUsage(jsonStr string) uint64 {
	return extractJSONUint64(jsonStr, "usage")
}

func parseMemLimit(jsonStr string) uint64 {
	return extractJSONUint64(jsonStr, "limit")
}

// Basic JSON value extractors (simplified)
func extractJSONUint64(jsonStr, key string) uint64 {
	search := `"` + key + `":`
	idx := strings.Index(jsonStr, search)
	if idx < 0 {
		return 0
	}
	rest := jsonStr[idx+len(search):]
	var value uint64
	for i := 0; i < len(rest); i++ {
		if rest[i] >= '0' && rest[i] <= '9' {
			value = value*10 + uint64(rest[i]-'0')
		} else {
			break
		}
	}
	return value
}

func extractJSONUint64After(jsonStr, section, key string) uint64 {
	secSearch := `"` + section + `":`
	idx := strings.Index(jsonStr, secSearch)
	if idx < 0 {
		return 0
	}
	return extractJSONUint64(jsonStr[idx+len(secSearch):], key)
}

func extractJSONUint32(jsonStr, key string) uint32 {
	return uint32(extractJSONUint64(jsonStr, key))
}
