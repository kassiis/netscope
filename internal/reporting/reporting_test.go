package reporting

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kassiis/netscope/internal/discovery"
	"github.com/kassiis/netscope/internal/scanner"
)

func TestExportScanReport(t *testing.T) {
	tmpDir := t.TempDir()

	report := &scanner.HostReport{
		Target:          "127.0.0.1",
		Profile:         "quick",
		TotalPorts:      10,
		OpenPortsCount:  1,
		ScanStartTime:   time.Now(),
		ScanDuration:    50 * time.Millisecond,
		ScanDurationStr: "50ms",
		Concurrency:     10,
		TimeoutMs:       500,
		OpenPorts: []scanner.ScanResult{
			{
				Port:            80,
				State:           scanner.StateOpen,
				Latency:         2 * time.Millisecond,
				LatencyString:   "2ms",
				InferredService: "http",
				Description:     "Hypertext Transfer Protocol",
				Protocol:        "TCP",
				Banner:          "Server: test",
			},
		},
	}

	formats := []string{"json", "csv", "txt"}
	for _, f := range formats {
		outPath := filepath.Join(tmpDir, "scan_report."+f)
		err := ExportScanReport(report, outPath, f)
		if err != nil {
			t.Fatalf("failed to export scan report as %s: %v", f, err)
		}

		data, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("failed to read written %s file: %v", f, err)
		}
		if len(data) == 0 {
			t.Fatalf("exported %s file is empty", f)
		}
		if !strings.Contains(string(data), "127.0.0.1") {
			t.Errorf("expected target 127.0.0.1 in %s export", f)
		}
	}
}

func TestExportDiscoveryReport(t *testing.T) {
	tmpDir := t.TempDir()

	report := &discovery.DiscoveryReport{
		TargetNetwork:  "192.168.1.0/24",
		TotalProbed:    254,
		ActiveHosts:    1,
		StartTime:      time.Now(),
		Duration:       200 * time.Millisecond,
		DurationString: "200ms",
		Concurrency:    50,
		TimeoutMs:      750,
		Hosts: []discovery.DiscoveredHost{
			{
				IP:             "192.168.1.1",
				Hostname:       "gateway.local",
				MAC:            "00:11:22:33:44:55",
				Latency:        5 * time.Millisecond,
				LatencyString:  "5ms",
				DetectionProbe: "TCP/80",
			},
		},
	}

	formats := []string{"json", "csv", "txt"}
	for _, f := range formats {
		outPath := filepath.Join(tmpDir, "discovery_report."+f)
		err := ExportDiscoveryReport(report, outPath, f)
		if err != nil {
			t.Fatalf("failed to export discovery report as %s: %v", f, err)
		}

		data, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("failed to read written %s file: %v", f, err)
		}
		if len(data) == 0 {
			t.Fatalf("exported %s file is empty", f)
		}
		if !strings.Contains(string(data), "192.168.1.1") {
			t.Errorf("expected host IP in %s export", f)
		}
	}
}
