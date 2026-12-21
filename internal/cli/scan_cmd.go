package cli

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/kassiis/netscope/internal/config"
	"github.com/kassiis/netscope/internal/discovery"
	"github.com/kassiis/netscope/internal/reporting"
	"github.com/kassiis/netscope/internal/scanner"
)

func runScan(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)

	var (
		target        string
		profile       string
		portSpec      string
		concurrency   int
		timeoutMs     int
		outputFile    string
		outputFormat  string
		noBanner      bool
		bannerTimeout int
		quiet         bool
		verbose       bool
	)

	fs.StringVar(&target, "target", "", "Target IPv4 address or hostname to scan (required)")
	fs.StringVar(&target, "t", "", "Target IPv4 address or hostname (shorthand)")
	fs.StringVar(&profile, "profile", "quick", "Scan profile: quick (top ports), full (1-1024), custom")
	fs.StringVar(&profile, "p", "quick", "Scan profile (shorthand)")
	fs.StringVar(&portSpec, "ports", "", "Custom port specification (e.g. 80,443,1000-2000)")
	fs.IntVar(&concurrency, "concurrency", 100, "Maximum concurrent worker goroutines")
	fs.IntVar(&concurrency, "c", 100, "Concurrency (shorthand)")
	fs.IntVar(&timeoutMs, "timeout", 1000, "Connection timeout in milliseconds")
	fs.StringVar(&outputFile, "output", "", "Output file path (.json, .csv, .txt)")
	fs.StringVar(&outputFile, "o", "", "Output file path (shorthand)")
	fs.StringVar(&outputFormat, "format", "", "Output format override (json, csv, txt)")
	fs.BoolVar(&noBanner, "no-banner", false, "Disable service banner grabbing")
	fs.IntVar(&bannerTimeout, "banner-timeout", 500, "Banner grabbing timeout in milliseconds")
	fs.BoolVar(&quiet, "quiet", false, "Quiet mode: print only open ports")
	fs.BoolVar(&quiet, "q", false, "Quiet mode (shorthand)")
	fs.BoolVar(&verbose, "verbose", false, "Verbose output mode")
	fs.BoolVar(&verbose, "v", false, "Verbose mode (shorthand)")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	if target == "" {
		fmt.Fprintln(os.Stderr, "Error: Target is required. Use --target <ip/host>")
		fs.Usage()
		return 1
	}

	PrintBanner(quiet)

	// Resolve target and determine ports
	var ports []int
	var err error

	if portSpec != "" {
		profile = string(config.ProfileCustom)
		ports, err = config.ParsePortSpec(portSpec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: Invalid port specification %q: %v\n", portSpec, err)
			return 1
		}
	} else {
		switch strings.ToLower(profile) {
		case "quick":
			ports = config.QuickPorts
		case "full":
			ports = config.FullPorts()
		case "custom":
			fmt.Fprintln(os.Stderr, "Error: Profile 'custom' requires --ports specification")
			return 1
		default:
			fmt.Fprintf(os.Stderr, "Error: Unknown profile %q. Choose 'quick', 'full', or 'custom'\n", profile)
			return 1
		}
	}

	cfg := &config.Config{
		Target:        target,
		Profile:       config.Profile(profile),
		PortSpec:      portSpec,
		Ports:         ports,
		Concurrency:   concurrency,
		Timeout:       time.Duration(timeoutMs) * time.Millisecond,
		BannerGrab:    !noBanner,
		BannerTimeout: time.Duration(bannerTimeout) * time.Millisecond,
		OutputFile:    outputFile,
		OutputFormat:  outputFormat,
		Quiet:         quiet,
		Verbose:       verbose,
	}

	if !quiet {
		fmt.Printf("[+] Initializing TCP scan on target: %s\n", target)
		fmt.Printf("[+] Ports to probe: %d | Concurrency: %d workers | Timeout: %dms\n", len(ports), concurrency, timeoutMs)
	}

	var progressFn scanner.ProgressFunc
	if !quiet {
		progressFn = func(completed, total int, openRes *scanner.ScanResult) {
			if openRes != nil {
				fmt.Printf("    -> Discovered open port: %d/tcp (%s)\n", openRes.Port, openRes.InferredService)
			}
			if verbose && completed%100 == 0 {
				pct := (float64(completed) / float64(total)) * 100
				fmt.Printf("    [*] Progress: %d/%d ports (%.1f%%)\n", completed, total, pct)
			}
		}
	}

	sc := scanner.NewScanner(cfg, progressFn)
	report, err := sc.ScanPorts(ctx, target, ports)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Scan error: %v\n", err)
		return 1
	}

	// Host enrichment: reverse DNS and ARP MAC
	if names, err := net.LookupAddr(target); err == nil && len(names) > 0 {
		report.HostName = strings.TrimSuffix(names[0], ".")
	}
	report.MAC = discovery.LookupMAC(target)

	PrintScanSummary(report, quiet)

	if outputFile != "" {
		if err := reporting.ExportScanReport(report, outputFile, outputFormat); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving report to %q: %v\n", outputFile, err)
			return 1
		}
		if !quiet {
			fmt.Printf("[+] Scan report successfully saved to: %s\n", outputFile)
		}
	}

	return 0
}
