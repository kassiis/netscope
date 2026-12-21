package cli

import (
	"context"
	"fmt"
	"os"
	"runtime"
)

// Run parses CLI arguments and executes the corresponding subcommand.
func Run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		PrintBanner(false)
		PrintHelp()
		return 0
	}

	cmd := args[0]
	cmdArgs := args[1:]

	switch cmd {
	case "scan":
		return runScan(ctx, cmdArgs)
	case "discover":
		return runDiscover(ctx, cmdArgs)
	case "info":
		return runInfo()
	case "version", "--version", "-v":
		return runVersion()
	case "help", "--help", "-h":
		PrintBanner(false)
		PrintHelp()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %q\n\n", cmd)
		PrintHelp()
		return 1
	}
}

// PrintHelp outputs the main usage text.
func PrintHelp() {
	fmt.Println(`Usage:
  netscope <command> [flags]

Available Commands:
  scan        Perform concurrent TCP port scanning against a target
  discover    Discover active IPv4 hosts across a local subnet or IP range
  info        Display scan profiles, features, and security guidelines
  version     Display NetScope version and runtime build information
  help        Show this help message

Global Flags:
  -h, --help     Show context-sensitive help for any command

Run 'netscope <command> --help' for details on a specific command.

Examples:
  netscope discover --target 192.168.1.0/24
  netscope scan --target 192.168.1.10 --profile quick
  netscope scan --target 192.168.1.10 --ports 20-100
  netscope scan --target 192.168.1.10 --profile full --output results.json
  netscope info
  netscope version`)
}

func runVersion() int {
	fmt.Printf("NetScope version %s (%s) %s/%s\n", AppVersion, AppBuild, runtime.GOOS, runtime.GOARCH)
	fmt.Printf("Built with %s\n", runtime.Version())
	return 0
}

func runInfo() int {
	PrintBanner(false)
	fmt.Println(`NetScope Architectural & Operational Overview:
--------------------------------------------------------------------------------
1. Core Scan Profiles:
   - quick   : Probes top 28 most critical infrastructure services (SSH, HTTP, SMB, etc.)
   - full    : Comprehensive scan of TCP ports 1 through 1024
   - custom  : Tailored scan using --ports (e.g. 80,443,8000-8100)

2. Host Discovery:
   - Validates IPv4 targets and parses CIDR subnets (e.g. /24) and IP ranges.
   - Non-privileged concurrent TCP reachability verification.
   - Automatic reverse DNS hostname resolution.
   - Local ARP table cache extraction for physical MAC addressing.

3. Reporting Formats:
   - JSON    : Machine-parseable, structured scan results.
   - CSV     : Spreadsheet-compatible tabular data for audits.
   - TXT     : Human-readable text summary for log files and terminals.

4. Ethical Restrictions:
   - Target specification is strictly required; internet-wide scanning is prevented.
   - Non-destructive passive diagnosis only; no exploitation or brute-forcing.
--------------------------------------------------------------------------------`)
	return 0
}
