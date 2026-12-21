package cli

import (
	"fmt"
	"strings"

	"github.com/kassiis/netscope/internal/discovery"
	"github.com/kassiis/netscope/internal/scanner"
)

// PrintScanSummary prints a clean formatted table of scan results to stdout.
func PrintScanSummary(report *scanner.HostReport, quiet bool) {
	if quiet {
		for _, p := range report.OpenPorts {
			fmt.Printf("%d/tcp open %s\n", p.Port, p.InferredService)
		}
		return
	}

	fmt.Println()
	fmt.Printf("[*] Scan target        : %s\n", report.Target)
	if report.HostName != "" {
		fmt.Printf("[*] Resolved hostname  : %s\n", report.HostName)
	}
	if report.MAC != "" {
		fmt.Printf("[*] Hardware MAC       : %s\n", report.MAC)
	}
	fmt.Printf("[*] Scan profile       : %s (%d ports probed)\n", report.Profile, report.TotalPorts)
	fmt.Printf("[*] Duration           : %s (workers: %d, timeout: %dms)\n", report.ScanDurationStr, report.Concurrency, report.TimeoutMs)
	fmt.Printf("[*] Open ports found   : %d\n\n", report.OpenPortsCount)

	if len(report.OpenPorts) == 0 {
		fmt.Println("No open TCP ports found on target.")
		return
	}

	fmt.Printf(" %-7s %-8s %-16s %-12s %s\n", "PORT", "STATE", "SERVICE", "LATENCY", "BANNER / INFO")
	fmt.Println(strings.Repeat("-", 80))

	for _, p := range report.OpenPorts {
		extra := p.Description
		if p.Banner != "" {
			extra = fmt.Sprintf("[%s] %s", p.Banner, p.Description)
		}
		fmt.Printf(" %-7d %-8s %-16s %-12s %s\n", p.Port, p.State, p.InferredService, p.LatencyString, extra)
	}
	fmt.Println(strings.Repeat("-", 80))
}

// PrintDiscoverySummary prints a clean formatted table of discovered hosts to stdout.
func PrintDiscoverySummary(report *discovery.DiscoveryReport, quiet bool) {
	if quiet {
		for _, h := range report.Hosts {
			fmt.Println(h.IP)
		}
		return
	}

	fmt.Println()
	fmt.Printf("[*] Network scope      : %s\n", report.TargetNetwork)
	fmt.Printf("[*] Addresses probed   : %d\n", report.TotalProbed)
	fmt.Printf("[*] Duration           : %s (concurrency: %d)\n", report.DurationString, report.Concurrency)
	fmt.Printf("[*] Active hosts found : %d\n\n", report.ActiveHosts)

	if len(report.Hosts) == 0 {
		fmt.Println("No active hosts discovered on the target network.")
		return
	}

	fmt.Printf(" %-16s %-22s %-18s %-10s %s\n", "IP ADDRESS", "HOSTNAME", "MAC ADDRESS", "LATENCY", "PROBE")
	fmt.Println(strings.Repeat("-", 80))

	for _, h := range report.Hosts {
		hn := h.Hostname
		if hn == "" {
			hn = "-"
		}
		mac := h.MAC
		if mac == "" {
			mac = "-"
		}
		fmt.Printf(" %-16s %-22s %-18s %-10s %s\n", h.IP, hn, mac, h.LatencyString, h.DetectionProbe)
	}
	fmt.Println(strings.Repeat("-", 80))
}
