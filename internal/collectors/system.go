package collectors

import (
	"fmt"
	"runtime"
	"sort"
	"strings"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

// SystemCollector collects system information using gopsutil.
type SystemCollector struct{}

// NewSystemCollector creates a new system collector.
func NewSystemCollector() *SystemCollector {
	return &SystemCollector{}
}

// CPUInfo holds CPU information.
type CPUInfo struct {
	Model       string    `json:"model"`
	Cores       int       `json:"cores"`
	LogicalCPUs int       `json:"logical_cpus"`
	Usage       float64   `json:"usage_percent"`
	PerCPU      []float64 `json:"per_cpu_percent,omitempty"`
}

// MemoryInfo holds memory information.
type MemoryInfo struct {
	Total       uint64  `json:"total_bytes"`
	Used        uint64  `json:"used_bytes"`
	Free        uint64  `json:"free_bytes"`
	Available   uint64  `json:"available_bytes"`
	UsedPercent float64 `json:"used_percent"`
	SwapTotal   uint64  `json:"swap_total_bytes"`
	SwapUsed    uint64  `json:"swap_used_bytes"`
	SwapFree    uint64  `json:"swap_free_bytes"`
	SwapPercent float64 `json:"swap_percent"`
}

// DiskInfo holds disk partition information.
type DiskInfo struct {
	Device     string  `json:"device"`
	MountPoint string  `json:"mountpoint"`
	FSType     string  `json:"fstype"`
	Total      uint64  `json:"total_bytes"`
	Used       uint64  `json:"used_bytes"`
	Free       uint64  `json:"free_bytes"`
	Percent    float64 `json:"used_percent"`
}

// DiskIOInfo holds disk I/O statistics.
type DiskIOInfo struct {
	Name       string `json:"name"`
	ReadBytes  uint64 `json:"read_bytes"`
	WriteBytes uint64 `json:"write_bytes"`
	ReadCount  uint64 `json:"read_count"`
	WriteCount uint64 `json:"write_count"`
	IOTime     uint64 `json:"io_time_ms"`
}

// NetworkInfo holds network interface information.
type NetworkInfo struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
	MAC       string   `json:"mac"`
	MTU       int      `json:"mtu"`
	RxBytes   uint64   `json:"rx_bytes"`
	TxBytes   uint64   `json:"tx_bytes"`
	RxPackets uint64   `json:"rx_packets"`
	TxPackets uint64   `json:"tx_packets"`
}

// OSInfo holds operating system information.
type OSInfo struct {
	Hostname     string `json:"hostname"`
	Platform     string `json:"platform"`
	Family       string `json:"family"`
	OSVersion    string `json:"os_version"`
	Kernel       string `json:"kernel_version"`
	KernelArch   string `json:"kernel_arch"`
	Uptime       uint64 `json:"uptime_seconds"`
	BootTime     uint64 `json:"boot_time_unix"`
}

// ProcessInfo holds process information.
type ProcessInfo struct {
	PID       int32   `json:"pid"`
	Name      string  `json:"name"`
	CPUPercent float64 `json:"cpu_percent"`
	MemPercent float32 `json:"mem_percent"`
	CmdLine   string  `json:"cmdline"`
}

// GetCPUInfo returns CPU information.
func (s *SystemCollector) GetCPUInfo() (*CPUInfo, error) {
	info := &CPUInfo{}

	cpuInfo, err := cpu.Info()
	if err != nil {
		return nil, fmt.Errorf("failed to get CPU info: %w", err)
	}
	if len(cpuInfo) > 0 {
		info.Model = cpuInfo[0].ModelName
		info.Cores = int(cpuInfo[0].Cores)
	}
	info.LogicalCPUs = runtime.NumCPU()

	// Get CPU usage
	perCPU, err := cpu.Percent(0, false)
	if err != nil {
		return nil, fmt.Errorf("failed to get CPU usage: %w", err)
	}
	if len(perCPU) > 0 {
		info.Usage = perCPU[0]
	}

	// Per-core usage
	perCoreUsage, err := cpu.Percent(0, true)
	if err == nil {
		info.PerCPU = perCoreUsage
	}

	return info, nil
}

// GetMemoryInfo returns memory information.
func (s *SystemCollector) GetMemoryInfo() (*MemoryInfo, error) {
	info := &MemoryInfo{}

	vmem, err := mem.VirtualMemory()
	if err != nil {
		return nil, fmt.Errorf("failed to get virtual memory: %w", err)
	}
	info.Total = vmem.Total
	info.Used = vmem.Used
	info.Free = vmem.Free
	info.Available = vmem.Available
	info.UsedPercent = vmem.UsedPercent

	swap, err := mem.SwapMemory()
	if err == nil {
		info.SwapTotal = swap.Total
		info.SwapUsed = swap.Used
		info.SwapFree = swap.Free
		info.SwapPercent = swap.UsedPercent
	}

	return info, nil
}

// GetDiskInfo returns disk partition information.
func (s *SystemCollector) GetDiskInfo() ([]DiskInfo, error) {
	partitions, err := disk.Partitions(false)
	if err != nil {
		return nil, fmt.Errorf("failed to get partitions: %w", err)
	}

	var disks []DiskInfo
	for _, p := range partitions {
		usage, err := disk.Usage(p.Mountpoint)
		if err != nil {
			continue
		}
		disks = append(disks, DiskInfo{
			Device:     p.Device,
			MountPoint: p.Mountpoint,
			FSType:     p.Fstype,
			Total:      usage.Total,
			Used:       usage.Used,
			Free:       usage.Free,
			Percent:    usage.UsedPercent,
		})
	}

	return disks, nil
}

// GetDiskIOInfo returns disk I/O statistics.
func (s *SystemCollector) GetDiskIOInfo() ([]DiskIOInfo, *bool) {
	ioStats, err := disk.IOCounters()
	if err != nil {
		available := false
		return nil, &available
	}

	var ios []DiskIOInfo
	for name, stat := range ioStats {
		ios = append(ios, DiskIOInfo{
			Name:       name,
			ReadBytes:  stat.ReadBytes,
			WriteBytes: stat.WriteBytes,
			ReadCount:  stat.ReadCount,
			WriteCount: stat.WriteCount,
			IOTime:     stat.IoTime,
		})
	}
	available := true
	return ios, &available
}

// GetNetworkInfo returns network interface information.
func (s *SystemCollector) GetNetworkInfo() ([]NetworkInfo, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("failed to get network interfaces: %w", err)
	}

	ioStats, _ := net.IOCounters(true)
	ioMap := make(map[string]net.IOCountersStat)
	for _, stat := range ioStats {
		ioMap[stat.Name] = stat
	}

	var nets []NetworkInfo
	for _, iface := range interfaces {
		ni := NetworkInfo{
			Name: iface.Name,
			MAC:  iface.HardwareAddr,
			MTU:  iface.MTU,
		}

		for _, addr := range iface.Addrs {
			ni.Addresses = append(ni.Addresses, addr.Addr)
		}

		if stat, ok := ioMap[iface.Name]; ok {
			ni.RxBytes = stat.BytesRecv
			ni.TxBytes = stat.BytesSent
			ni.RxPackets = stat.PacketsRecv
			ni.TxPackets = stat.PacketsSent
		}

		nets = append(nets, ni)
	}

	return nets, nil
}

// GetOSInfo returns operating system information.
func (s *SystemCollector) GetOSInfo() (*OSInfo, error) {
	info := &OSInfo{}

	hostInfo, err := host.Info()
	if err != nil {
		return nil, fmt.Errorf("failed to get host info: %w", err)
	}

	info.Hostname = hostInfo.Hostname
	info.Platform = hostInfo.Platform
	info.Family = hostInfo.PlatformFamily
	info.OSVersion = hostInfo.OS
	info.Kernel = hostInfo.KernelVersion
	info.KernelArch = hostInfo.KernelArch
	info.Uptime = hostInfo.Uptime
	info.BootTime = hostInfo.BootTime

	// Load average (Linux only)
	if runtime.GOOS == "linux" {
		loadAvg, err := load.Avg()
		if err == nil {
			info.OSVersion = fmt.Sprintf("%s (load: %.2f %.2f %.2f)", info.OSVersion,
				loadAvg.Load1, loadAvg.Load5, loadAvg.Load15)
		}
	}

	return info, nil
}

// GetProcessList returns process information.
func (s *SystemCollector) GetProcessList(maxCount int, sanitize bool) ([]ProcessInfo, error) {
	procs, err := process.Processes()
	if err != nil {
		return nil, fmt.Errorf("failed to get process list: %w", err)
	}

	// Sort by CPU usage
	sort.Slice(procs, func(i, j int) bool {
		pi, _ := procs[i].CPUPercent()
		pj, _ := procs[j].CPUPercent()
		return pi > pj
	})

	if maxCount > len(procs) {
		maxCount = len(procs)
	}

	result := make([]ProcessInfo, 0, maxCount)
	for i := 0; i < maxCount; i++ {
		p := procs[i]

		name, _ := p.Name()
		cpuPercent, _ := p.CPUPercent()
		memPercent, _ := p.MemoryPercent()
		cmdLine, _ := p.Cmdline()

		if sanitize {
			// Keep only executable path, strip arguments
			cmdLine = sanitizeCmdLine(cmdLine, name)
		}

		result = append(result, ProcessInfo{
			PID:        p.Pid,
			Name:       name,
			CPUPercent: cpuPercent,
			MemPercent: memPercent,
			CmdLine:    cmdLine,
		})
	}

	return result, nil
}

func sanitizeCmdLine(cmdLine, procName string) string {
	if cmdLine == "" {
		return ""
	}
	// Keep only the executable path, replace arguments with <redacted>
	if strings.Contains(cmdLine, " ") {
		parts := strings.SplitN(cmdLine, " ", 2)
		return parts[0] + " <redacted>"
	}
	return cmdLine
}
