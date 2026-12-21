package discovery

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestParseTargetSingleIP(t *testing.T) {
	ips, err := ParseTarget("127.0.0.1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ips) != 1 || ips[0] != "127.0.0.1" {
		t.Fatalf("expected [127.0.0.1], got %v", ips)
	}
}

func TestParseTargetCIDR(t *testing.T) {
	ips, err := ParseTarget("192.168.1.0/30")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// /30 has 4 addresses: .0, .1, .2, .3; after trimming network and broadcast: .1, .2
	if len(ips) != 2 {
		t.Fatalf("expected 2 usable IPs for /30, got %d (%v)", len(ips), ips)
	}
	if ips[0] != "192.168.1.1" || ips[1] != "192.168.1.2" {
		t.Fatalf("unexpected IPs: %v", ips)
	}
}

func TestParseTargetRange(t *testing.T) {
	ips, err := ParseTarget("10.0.0.5-10.0.0.8")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ips) != 4 {
		t.Fatalf("expected 4 IPs, got %d", len(ips))
	}
	if ips[0] != "10.0.0.5" || ips[3] != "10.0.0.8" {
		t.Fatalf("unexpected range endpoints: %v", ips)
	}

	// Shorthand range
	ipsShort, err := ParseTarget("10.0.0.5-8")
	if err != nil {
		t.Fatalf("unexpected error for shorthand range: %v", err)
	}
	if len(ipsShort) != 4 {
		t.Fatalf("expected 4 IPs for shorthand, got %d", len(ipsShort))
	}
}

func TestParseTargetInvalid(t *testing.T) {
	_, err := ParseTarget("")
	if err == nil {
		t.Error("expected error for empty target")
	}

	_, err = ParseTarget("999.999.999.999")
	if err == nil {
		t.Error("expected error for invalid IP")
	}

	_, err = ParseTarget("192.168.1.50-10")
	if err == nil {
		t.Error("expected error for inverted range")
	}
}

func TestEngineDiscover(t *testing.T) {
	// Start mock TCP listener on loopback
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to bind loopback listener: %v", err)
	}
	defer l.Close()

	port := l.Addr().(*net.TCPAddr).Port

	// Temporarily prepend listener port to probePorts to test detection
	origProbePorts := probePorts
	probePorts = append([]int{port}, origProbePorts...)
	defer func() {
		probePorts = origProbePorts
	}()

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	engine := NewEngine(5, 500*time.Millisecond, false, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	report, err := engine.Discover(ctx, "127.0.0.1", []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("discovery error: %v", err)
	}

	if report.ActiveHosts != 1 {
		t.Fatalf("expected 1 active host, got %d", report.ActiveHosts)
	}
	if report.Hosts[0].IP != "127.0.0.1" {
		t.Fatalf("expected host IP 127.0.0.1, got %s", report.Hosts[0].IP)
	}
}
