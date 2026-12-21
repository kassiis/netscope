package discovery

import (
	"time"
)

// DiscoveredHost represents an active host found during discovery.
type DiscoveredHost struct {
	IP             string        `json:"ip"`
	Hostname       string        `json:"hostname,omitempty"`
	MAC            string        `json:"mac,omitempty"`
	Vendor         string        `json:"vendor,omitempty"`
	Latency        time.Duration `json:"latency_ns"`
	LatencyString  string        `json:"latency"`
	DetectionProbe string        `json:"detection_probe"`
}

// DiscoveryReport summarizes subnet or host discovery operations.
type DiscoveryReport struct {
	TargetNetwork   string           `json:"target_network"`
	TotalProbed     int              `json:"total_probed"`
	ActiveHosts     int              `json:"active_hosts"`
	Hosts           []DiscoveredHost `json:"hosts"`
	StartTime       time.Time        `json:"start_time"`
	Duration        time.Duration    `json:"duration_ns"`
	DurationString  string           `json:"duration"`
	Concurrency     int              `json:"concurrency"`
	TimeoutMs       int64            `json:"timeout_ms"`
}
