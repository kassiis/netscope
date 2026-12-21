package scanner

import (
	"time"
)

// PortState represents the state of a scanned port.
type PortState string

const (
	StateOpen   PortState = "open"
	StateClosed PortState = "closed"
)

// ScanResult holds the outcome of a single port scan.
type ScanResult struct {
	Port            int           `json:"port"`
	State           PortState     `json:"state"`
	Latency         time.Duration `json:"latency_ns"`
	LatencyString   string        `json:"latency"`
	InferredService string        `json:"inferred_service"`
	Description     string        `json:"description"`
	Protocol        string        `json:"protocol"`
	Banner          string        `json:"banner,omitempty"`
	Verified        bool          `json:"verified"`
}

// HostReport represents the complete scan result for a host.
type HostReport struct {
	Target          string        `json:"target"`
	HostName        string        `json:"hostname,omitempty"`
	MAC             string        `json:"mac,omitempty"`
	Profile         string        `json:"profile"`
	TotalPorts      int           `json:"total_ports"`
	OpenPortsCount  int           `json:"open_ports_count"`
	OpenPorts       []ScanResult  `json:"open_ports"`
	ScanStartTime   time.Time     `json:"scan_start_time"`
	ScanDuration    time.Duration `json:"scan_duration_ns"`
	ScanDurationStr string        `json:"scan_duration"`
	Concurrency     int           `json:"concurrency"`
	TimeoutMs       int64         `json:"timeout_ms"`
}
