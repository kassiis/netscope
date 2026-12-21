package scanner

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/kassiis/netscope/internal/config"
)

func TestScannerDetectOpenPort(t *testing.T) {
	// Start loopback listener
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to bind loopback: %v", err)
	}
	defer l.Close()

	openPort := l.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	cfg := &config.Config{
		Profile:       config.ProfileCustom,
		Concurrency:   10,
		Timeout:       300 * time.Millisecond,
		BannerGrab:    false,
		BannerTimeout: 100 * time.Millisecond,
	}

	sc := NewScanner(cfg, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Probe openPort plus a closed port (e.g. 59999)
	ports := []int{openPort, 59999}
	report, err := sc.ScanPorts(ctx, "127.0.0.1", ports)
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	if report.OpenPortsCount != 1 {
		t.Fatalf("expected 1 open port, got %d", report.OpenPortsCount)
	}
	if report.OpenPorts[0].Port != openPort {
		t.Fatalf("expected port %d to be open, got %d", openPort, report.OpenPorts[0].Port)
	}
}

func TestScannerContextCancellation(t *testing.T) {
	cfg := &config.Config{
		Profile:       config.ProfileFull,
		Concurrency:   5,
		Timeout:       1000 * time.Millisecond,
		BannerGrab:    false,
		BannerTimeout: 100 * time.Millisecond,
	}

	sc := NewScanner(cfg, nil)
	ctx, cancel := context.WithCancel(context.Background())

	// Cancel immediately
	cancel()

	ports := make([]int, 100)
	for i := 0; i < 100; i++ {
		ports[i] = 10000 + i
	}

	report, err := sc.ScanPorts(ctx, "127.0.0.1", ports)
	if err != nil {
		t.Fatalf("unexpected error on canceled context: %v", err)
	}
	// Should complete gracefully without hanging or leaking
	if report.OpenPortsCount > 0 {
		t.Errorf("expected 0 open ports on canceled context")
	}
}

func BenchmarkScanLoopback(b *testing.B) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("failed to bind loopback: %v", err)
	}
	defer l.Close()

	port := l.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	cfg := &config.Config{
		Concurrency:   20,
		Timeout:       100 * time.Millisecond,
		BannerGrab:    false,
		BannerTimeout: 50 * time.Millisecond,
	}

	sc := NewScanner(cfg, nil)
	ports := []int{port}
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = sc.ScanPorts(ctx, "127.0.0.1", ports)
	}
}
