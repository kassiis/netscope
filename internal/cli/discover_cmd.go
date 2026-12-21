package cli

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/kassiis/netscope/internal/discovery"
	"github.com/kassiis/netscope/internal/reporting"
)

func runDiscover(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)

	var (
		target       string
		concurrency  int
		timeoutMs    int
		outputFile   string
		outputFormat string
		noDNS        bool
		quiet        bool
		verbose      bool
	)

	fs.StringVar(&target, "target", "", "Target network CIDR, range, or single IPv4 (required, e.g. 192.168.1.0/24)")
	fs.StringVar(&target, "t", "", "Target network (shorthand)")
	fs.IntVar(&concurrency, "concurrency", 50, "Maximum concurrent worker goroutines")
	fs.IntVar(&concurrency, "c", 50, "Concurrency (shorthand)")
	fs.IntVar(&timeoutMs, "timeout", 750, "Host reachability timeout in milliseconds")
	fs.StringVar(&outputFile, "output", "", "Output file path (.json, .csv, .txt)")
	fs.StringVar(&outputFile, "o", "", "Output file path (shorthand)")
	fs.StringVar(&outputFormat, "format", "", "Output format override (json, csv, txt)")
	fs.BoolVar(&noDNS, "no-dns", false, "Disable reverse DNS lookups for active hosts")
	fs.BoolVar(&quiet, "quiet", false, "Quiet mode: print only active host IP addresses")
	fs.BoolVar(&quiet, "q", false, "Quiet mode (shorthand)")
	fs.BoolVar(&verbose, "verbose", false, "Verbose output mode")
	fs.BoolVar(&verbose, "v", false, "Verbose mode (shorthand)")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	if target == "" {
		fmt.Fprintln(os.Stderr, "Error: Target network is required. Use --target <CIDR/IP>")
		fs.Usage()
		return 1
	}

	PrintBanner(quiet)

	targets, err := discovery.ParseTarget(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: Invalid target %q: %v\n", target, err)
		return 1
	}

	if !quiet {
		fmt.Printf("[+] Target network parsed: %s (%d hosts to probe)\n", target, len(targets))
		fmt.Printf("[+] Concurrency: %d workers | Reachability timeout: %dms\n", concurrency, timeoutMs)
	}

	var progressFn discovery.HostProgressFunc
	if !quiet {
		progressFn = func(probed, total int, host *discovery.DiscoveredHost) {
			if host != nil {
				extra := ""
				if host.Hostname != "" {
					extra = fmt.Sprintf(" (%s)", host.Hostname)
				}
				fmt.Printf("    -> Active host: %-15s%s [%s]\n", host.IP, extra, host.DetectionProbe)
			}
			if verbose && probed%50 == 0 {
				pct := (float64(probed) / float64(total)) * 100
				fmt.Printf("    [*] Progress: %d/%d hosts (%.1f%%)\n", probed, total, pct)
			}
		}
	}

	engine := discovery.NewEngine(concurrency, time.Duration(timeoutMs)*time.Millisecond, !noDNS, progressFn)
	report, err := engine.Discover(ctx, target, targets)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Discovery error: %v\n", err)
		return 1
	}

	PrintDiscoverySummary(report, quiet)

	if outputFile != "" {
		if err := reporting.ExportDiscoveryReport(report, outputFile, outputFormat); err != nil {
			fmt.Fprintf(os.Stderr, "Error saving report to %q: %v\n", outputFile, err)
			return 1
		}
		if !quiet {
			fmt.Printf("[+] Discovery report successfully saved to: %s\n", outputFile)
		}
	}

	return 0
}
