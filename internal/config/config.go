package config

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Profile defines the scan profile type.
type Profile string

const (
	ProfileQuick  Profile = "quick"
	ProfileFull   Profile = "full"
	ProfileCustom Profile = "custom"
)

// Predefined quick scan ports covering the most common services.
var QuickPorts = []int{
	21,   // FTP
	22,   // SSH
	23,   // Telnet
	25,   // SMTP
	53,   // DNS
	80,   // HTTP
	110,  // POP3
	111,  // RPCBind
	135,  // MSRPC
	139,  // NetBIOS
	143,  // IMAP
	443,  // HTTPS
	445,  // Microsoft-DS / SMB
	993,  // IMAPS
	995,  // POP3S
	1433, // MSSQL
	1521, // Oracle DB
	3306, // MySQL
	3389, // RDP
	5432, // PostgreSQL
	5900, // VNC
	6379, // Redis
	8000, // HTTP-Alt
	8080, // HTTP-Proxy
	8443, // HTTPS-Alt
	8888, // HTTP-Alt
	9000, // SonarQube/Storage
	9200, // Elasticsearch
	27017,// MongoDB
}

// Config encapsulates runtime configuration options for NetScope.
type Config struct {
	Target        string
	Profile       Profile
	PortSpec      string
	Ports         []int
	Concurrency   int
	Timeout       time.Duration
	BannerGrab    bool
	BannerTimeout time.Duration
	OutputFile    string
	OutputFormat  string
	Quiet         bool
	Verbose       bool
	ResolveDNS    bool
}

// NewDefaultConfig returns a configuration with sensible defaults.
func NewDefaultConfig() *Config {
	return &Config{
		Profile:       ProfileQuick,
		Concurrency:   100,
		Timeout:       1000 * time.Millisecond,
		BannerGrab:    true,
		BannerTimeout: 500 * time.Millisecond,
		ResolveDNS:    true,
	}
}

// ParsePortSpec parses a port specification string (e.g. "22,80,443", "1-1024", "22,80-88,443")
// into a sorted slice of unique, valid port numbers (1-65535).
func ParsePortSpec(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, errors.New("port specification cannot be empty")
	}

	seen := make(map[int]struct{})
	parts := strings.Split(spec, ",")

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if strings.Contains(part, "-") {
			rangeParts := strings.SplitN(part, "-", 2)
			startStr := strings.TrimSpace(rangeParts[0])
			endStr := strings.TrimSpace(rangeParts[1])

			start, err := strconv.Atoi(startStr)
			if err != nil {
				return nil, fmt.Errorf("invalid range start %q: %w", startStr, err)
			}
			end, err := strconv.Atoi(endStr)
			if err != nil {
				return nil, fmt.Errorf("invalid range end %q: %w", endStr, err)
			}

			if start < 1 || start > 65535 {
				return nil, fmt.Errorf("port %d out of valid range (1-65535)", start)
			}
			if end < 1 || end > 65535 {
				return nil, fmt.Errorf("port %d out of valid range (1-65535)", end)
			}
			if start > end {
				return nil, fmt.Errorf("invalid range %d-%d: start cannot be greater than end", start, end)
			}

			for p := start; p <= end; p++ {
				seen[p] = struct{}{}
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("invalid port %q: %w", part, err)
			}
			if p < 1 || p > 65535 {
				return nil, fmt.Errorf("port %d out of valid range (1-65535)", p)
			}
			seen[p] = struct{}{}
		}
	}

	if len(seen) == 0 {
		return nil, errors.New("no valid ports parsed")
	}

	ports := make([]int, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}

// FullPorts returns ports 1 through 1024.
func FullPorts() []int {
	ports := make([]int, 1024)
	for i := 0; i < 1024; i++ {
		ports[i] = i + 1
	}
	return ports
}
