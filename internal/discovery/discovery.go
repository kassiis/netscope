package discovery

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Common probe ports used to verify host reachability via TCP
var probePorts = []int{80, 443, 22, 445, 135, 139, 8080, 53, 3389}

// HostProgressFunc reports host discovery progress
type HostProgressFunc func(probed, total int, host *DiscoveredHost)

// Engine performs host discovery across an IP slice.
type Engine struct {
	concurrency int
	timeout     time.Duration
	resolveDNS  bool
	progressFn  HostProgressFunc
}

// NewEngine returns a new Discovery Engine.
func NewEngine(concurrency int, timeout time.Duration, resolveDNS bool, progressFn HostProgressFunc) *Engine {
	if concurrency <= 0 {
		concurrency = 50
	}
	if timeout <= 0 {
		timeout = 750 * time.Millisecond
	}
	return &Engine{
		concurrency: concurrency,
		timeout:     timeout,
		resolveDNS:  resolveDNS,
		progressFn:  progressFn,
	}
}

// Discover probes all provided IP targets concurrently.
func (e *Engine) Discover(ctx context.Context, targetSpec string, targets []string) (*DiscoveryReport, error) {
	total := len(targets)
	if total == 0 {
		return nil, fmt.Errorf("no target IP addresses to probe")
	}

	startTime := time.Now()
	jobs := make(chan string, e.concurrency*2)
	results := make(chan *DiscoveredHost, e.concurrency*2)

	var wg sync.WaitGroup
	var completedCount int64

	// Spawn workers
	for i := 0; i < e.concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case ip, ok := <-jobs:
					if !ok {
						return
					}
					host := e.probeHost(ctx, ip)
					atomic.AddInt64(&completedCount, 1)

					select {
					case results <- host:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}

	// Producer
	go func() {
		defer close(jobs)
		for _, ip := range targets {
			select {
			case <-ctx.Done():
				return
			case jobs <- ip:
			}
		}
	}()

	// Closer
	go func() {
		wg.Wait()
		close(results)
	}()

	var activeHosts []DiscoveredHost

	for host := range results {
		probed := int(atomic.LoadInt64(&completedCount))
		if host != nil {
			activeHosts = append(activeHosts, *host)
			if e.progressFn != nil {
				e.progressFn(probed, total, host)
			}
		} else {
			if e.progressFn != nil {
				e.progressFn(probed, total, nil)
			}
		}
	}

	// Sort hosts numerically
	sort.Slice(activeHosts, func(i, j int) bool {
		return ipToUint32(activeHosts[i].IP) < ipToUint32(activeHosts[j].IP)
	})

	duration := time.Since(startTime)
	report := &DiscoveryReport{
		TargetNetwork:  targetSpec,
		TotalProbed:    total,
		ActiveHosts:    len(activeHosts),
		Hosts:          activeHosts,
		StartTime:      startTime,
		Duration:       duration,
		DurationString: duration.Round(time.Millisecond).String(),
		Concurrency:    e.concurrency,
		TimeoutMs:      e.timeout.Milliseconds(),
	}

	return report, nil
}

// probeHost checks if an IP is active using multi-port TCP connect probes.
func (e *Engine) probeHost(ctx context.Context, ip string) *DiscoveredHost {
	dialer := net.Dialer{Timeout: e.timeout}

	for _, port := range probePorts {
		if ctx.Err() != nil {
			return nil
		}

		start := time.Now()
		conn, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", ip, port))
		if err == nil {
			latency := time.Since(start)
			_ = conn.Close()

			host := &DiscoveredHost{
				IP:             ip,
				Latency:        latency,
				LatencyString:  latency.Round(time.Microsecond).String(),
				DetectionProbe: fmt.Sprintf("TCP/%d", port),
			}

			// Reverse DNS lookup if enabled
			if e.resolveDNS {
				host.Hostname = lookupHostname(ip)
			}

			// ARP lookup for local network MAC
			host.MAC = LookupMAC(ip)

			return host
		}
	}

	return nil
}

func lookupHostname(ip string) string {
	names, err := net.LookupAddr(ip)
	if err == nil && len(names) > 0 {
		return strings.TrimSuffix(names[0], ".")
	}
	return ""
}

func ipToUint32(ipStr string) uint32 {
	parsed := net.ParseIP(ipStr).To4()
	if parsed == nil {
		return 0
	}
	return uint32(parsed[0])<<24 | uint32(parsed[1])<<16 | uint32(parsed[2])<<8 | uint32(parsed[3])
}
