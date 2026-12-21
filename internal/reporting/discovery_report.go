package reporting

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/kassiis/netscope/internal/discovery"
)

// ExportDiscoveryReport writes a DiscoveryReport to the given file in JSON, CSV, or TXT format.
func ExportDiscoveryReport(report *discovery.DiscoveryReport, filePath string, format string) error {
	if format == "" {
		format = DetectFormat(filePath)
	}

	dir := filepath.Dir(filePath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create output directory: %w", err)
		}
	}

	file, err := os.Create(filePath)
	if err != nil {
		return fmt.Errorf("failed to create output file %q: %w", filePath, err)
	}
	defer file.Close()

	switch strings.ToLower(format) {
	case "json":
		return writeDiscoveryJSON(file, report)
	case "csv":
		return writeDiscoveryCSV(file, report)
	case "txt", "text":
		return writeDiscoveryTXT(file, report)
	default:
		return fmt.Errorf("unsupported output format %q (supported: json, csv, txt)", format)
	}
}

func writeDiscoveryJSON(w io.Writer, report *discovery.DiscoveryReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func writeDiscoveryCSV(w io.Writer, report *discovery.DiscoveryReport) error {
	writer := csv.NewWriter(w)
	defer writer.Flush()

	headers := []string{"Network", "IP", "Hostname", "MAC", "Latency", "Probe"}
	if err := writer.Write(headers); err != nil {
		return err
	}

	for _, h := range report.Hosts {
		record := []string{
			report.TargetNetwork,
			h.IP,
			h.Hostname,
			h.MAC,
			h.LatencyString,
			h.DetectionProbe,
		}
		if err := writer.Write(record); err != nil {
			return err
		}
	}
	return nil
}

func writeDiscoveryTXT(w io.Writer, report *discovery.DiscoveryReport) error {
	var b strings.Builder
	b.WriteString("================================================================================\n")
	b.WriteString(" NETSCOPE HOST DISCOVERY REPORT\n")
	b.WriteString("================================================================================\n")
	fmt.Fprintf(&b, " Network Target   : %s\n", report.TargetNetwork)
	fmt.Fprintf(&b, " Timestamp        : %s\n", report.StartTime.UTC().Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(&b, " Duration         : %s\n", report.DurationString)
	fmt.Fprintf(&b, " Concurrency      : %d workers\n", report.Concurrency)
	fmt.Fprintf(&b, " Probed Addresses : %d\n", report.TotalProbed)
	fmt.Fprintf(&b, " Active Hosts     : %d\n", report.ActiveHosts)
	b.WriteString("--------------------------------------------------------------------------------\n")
	fmt.Fprintf(&b, " %-16s %-20s %-18s %-10s %s\n", "IP ADDRESS", "HOSTNAME", "MAC ADDRESS", "LATENCY", "PROBE")
	b.WriteString("--------------------------------------------------------------------------------\n")

	for _, h := range report.Hosts {
		hn := h.Hostname
		if hn == "" {
			hn = "-"
		}
		mac := h.MAC
		if mac == "" {
			mac = "-"
		}
		fmt.Fprintf(&b, " %-16s %-20s %-18s %-10s %s\n", h.IP, hn, mac, h.LatencyString, h.DetectionProbe)
	}
	b.WriteString("================================================================================\n")

	_, err := w.Write([]byte(b.String()))
	return err
}
