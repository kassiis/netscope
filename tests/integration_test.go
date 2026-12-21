package tests

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kassiis/netscope/internal/config"
	"github.com/kassiis/netscope/internal/discovery"
	"github.com/kassiis/netscope/internal/reporting"
	"github.com/kassiis/netscope/internal/scanner"
)

func TestIntegrationLocalhostScan(t *testing.T) {
	// Start dummy HTTP listener
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to listen on localhost: %v", err)
	}
	defer httpLn.Close()
	httpPort := httpLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, err := httpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 256)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nServer: NetScopeTest/1.0\r\n\r\n"))
			}(conn)
		}
	}()

	// Start dummy Banner/Greeting listener
	ftpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to listen on localhost: %v", err)
	}
	defer ftpLn.Close()
	ftpPort := ftpLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, err := ftpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write([]byte("220 Welcome to NetScope Mock FTP Server\r\n"))
			}(conn)
		}
	}()

	portsToScan := []int{httpPort, ftpPort}

	cfg := &config.Config{
		Target:        "127.0.0.1",
		Profile:       config.ProfileCustom,
		Ports:         portsToScan,
		Concurrency:   10,
		Timeout:       500 * time.Millisecond,
		BannerGrab:    true,
		BannerTimeout: 300 * time.Millisecond,
	}

	sc := scanner.NewScanner(cfg, nil)
	report, err := sc.ScanPorts(context.Background(), "127.0.0.1", portsToScan)
	if err != nil {
		t.Fatalf("ScanPorts returned error: %v", err)
	}

	if len(report.OpenPorts) != 2 {
		t.Fatalf("Expected 2 open ports, got %d", len(report.OpenPorts))
	}

	foundHTTP := false
	foundFTP := false
	for _, p := range report.OpenPorts {
		if p.Port == httpPort {
			foundHTTP = true
			if p.State != scanner.StateOpen {
				t.Errorf("Port %d state expected open, got %s", httpPort, p.State)
			}
		}
		if p.Port == ftpPort {
			foundFTP = true
			if p.State != scanner.StateOpen {
				t.Errorf("Port %d state expected open, got %s", ftpPort, p.State)
			}
			if p.Banner == "" {
				t.Logf("Banner for port %d is empty", ftpPort)
			}
		}
	}

	if !foundHTTP || !foundFTP {
		t.Errorf("Did not detect both mock ports (HTTP: %v, FTP: %v)", foundHTTP, foundFTP)
	}

	// Test Reporting: JSON, CSV, TXT export
	tmpDir := t.TempDir()

	jsonPath := filepath.Join(tmpDir, "report.json")
	if err := reporting.ExportScanReport(report, jsonPath, "json"); err != nil {
		t.Fatalf("ExportScanReport JSON failed: %v", err)
	}
	jsonBytes, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("Failed to read exported JSON: %v", err)
	}
	var decoded scanner.HostReport
	if err := json.Unmarshal(jsonBytes, &decoded); err != nil {
		t.Fatalf("Exported JSON is invalid: %v", err)
	}
	if len(decoded.OpenPorts) != 2 {
		t.Errorf("Exported JSON open ports expected 2, got %d", len(decoded.OpenPorts))
	}

	csvPath := filepath.Join(tmpDir, "report.csv")
	if err := reporting.ExportScanReport(report, csvPath, "csv"); err != nil {
		t.Fatalf("ExportScanReport CSV failed: %v", err)
	}

	txtPath := filepath.Join(tmpDir, "report.txt")
	if err := reporting.ExportScanReport(report, txtPath, "txt"); err != nil {
		t.Fatalf("ExportScanReport TXT failed: %v", err)
	}
}

func TestIntegrationContextCancellation(t *testing.T) {
	// Test cancellation of long scan
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	ports := make([]int, 100)
	for i := 0; i < 100; i++ {
		ports[i] = 10000 + i
	}

	cfg := &config.Config{
		Target:      "127.0.0.1",
		Profile:     config.ProfileCustom,
		Ports:       ports,
		Concurrency: 5,
		Timeout:     1000 * time.Millisecond,
	}

	sc := scanner.NewScanner(cfg, nil)
	start := time.Now()
	_, _ = sc.ScanPorts(ctx, "127.0.0.1", ports)
	elapsed := time.Since(start)

	if elapsed > 2*time.Second {
		t.Errorf("ScanPorts did not exit promptly upon context cancellation, took %v", elapsed)
	}
}

func TestIntegrationDiscoveryLocalhost(t *testing.T) {
	engine := discovery.NewEngine(5, 500*time.Millisecond, false, nil)
	report, err := engine.Discover(context.Background(), "127.0.0.1", []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("Discovery failed: %v", err)
	}
	if report.TotalProbed != 1 {
		t.Errorf("Expected 1 probed, got %d", report.TotalProbed)
	}
}

