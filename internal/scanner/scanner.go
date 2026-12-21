package scanner

import (
	"context"
	"fmt"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kassiis/netscope/internal/config"
	"github.com/kassiis/netscope/internal/services"
)

// ProgressFunc is called periodically or per scanned port to report live progress.
type ProgressFunc func(completed, total int, openResult *ScanResult)

// Scanner coordinates concurrent port scanning using a bounded worker pool.
type Scanner struct {
	cfg        *config.Config
	onProgress ProgressFunc
}

// NewScanner creates a new Scanner instance with the given configuration.
func NewScanner(cfg *config.Config, progressFn ProgressFunc) *Scanner {
	if cfg == nil {
		cfg = config.NewDefaultConfig()
	}
	return &Scanner{
		cfg:        cfg,
		onProgress: progressFn,
	}
}

// ScanPorts scans the specified target on the provided port slice.
func (s *Scanner) ScanPorts(ctx context.Context, target string, ports []int) (*HostReport, error) {
	if len(ports) == 0 {
		return nil, fmt.Errorf("no ports specified for target %s", target)
	}

	startTime := time.Now()
	total := len(ports)

	concurrency := s.cfg.Concurrency
	if concurrency <= 0 {
		concurrency = 100
	}
	if concurrency > total {
		concurrency = total
	}

	jobs := make(chan int, concurrency*2)
	results := make(chan ScanResult, concurrency*2)

	var wg sync.WaitGroup
	var completedCount int64

	// Spawn bounded worker pool
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dialer := net.Dialer{
				Timeout: s.cfg.Timeout,
			}

			for {
				select {
				case <-ctx.Done():
					return
				case port, ok := <-jobs:
					if !ok {
						return
					}

					res := s.scanSinglePort(ctx, &dialer, target, port)
					atomic.AddInt64(&completedCount, 1)

					select {
					case results <- res:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}

	// Producer: feed jobs to the worker pool in a separate goroutine
	go func() {
		defer close(jobs)
		for _, port := range ports {
			select {
			case <-ctx.Done():
				return
			case jobs <- port:
			}
		}
	}()

	// Closer: wait for all workers to finish and close results channel
	go func() {
		wg.Wait()
		close(results)
	}()

	var openResults []ScanResult

	// Collect results from workers
	for res := range results {
		if res.State == StateOpen {
			openResults = append(openResults, res)
			if s.onProgress != nil {
				s.onProgress(int(atomic.LoadInt64(&completedCount)), total, &res)
			}
		} else {
			if s.onProgress != nil {
				s.onProgress(int(atomic.LoadInt64(&completedCount)), total, nil)
			}
		}
	}

	// Sort open ports numerically
	sort.Slice(openResults, func(i, j int) bool {
		return openResults[i].Port < openResults[j].Port
	})

	duration := time.Since(startTime)

	report := &HostReport{
		Target:          target,
		Profile:         string(s.cfg.Profile),
		TotalPorts:      total,
		OpenPortsCount:  len(openResults),
		OpenPorts:       openResults,
		ScanStartTime:   startTime,
		ScanDuration:    duration,
		ScanDurationStr: duration.Round(time.Millisecond).String(),
		Concurrency:     s.cfg.Concurrency,
		TimeoutMs:       s.cfg.Timeout.Milliseconds(),
	}

	return report, nil
}

// scanSinglePort attempts a TCP dial on target:port and returns a ScanResult.
func (s *Scanner) scanSinglePort(ctx context.Context, dialer *net.Dialer, target string, port int) ScanResult {
	addr := fmt.Sprintf("%s:%d", target, port)
	start := time.Now()

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return ScanResult{
			Port:  port,
			State: StateClosed,
		}
	}
	defer conn.Close()

	latency := time.Since(start)
	svc := services.Lookup(port)

	result := ScanResult{
		Port:            port,
		State:           StateOpen,
		Latency:         latency,
		LatencyString:   latency.Round(time.Microsecond).String(),
		InferredService: svc.InferredService,
		Description:     svc.Description,
		Protocol:        svc.Protocol,
	}

	// Safe banner grabbing if enabled
	if s.cfg.BannerGrab {
		banner := services.GrabBanner(ctx, target, port, s.cfg.BannerTimeout)
		if banner != "" {
			result.Banner = banner
			result.Verified = true
		}
	}

	return result
}
