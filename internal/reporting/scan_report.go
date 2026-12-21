package reporting

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/kassiis/netscope/internal/scanner"
)

// ExportScanReport writes a HostReport to the given file in JSON, CSV, or TXT format.
func ExportScanReport(report *scanner.HostReport, filePath string, format string) error {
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
		return writeScanJSON(file, report)
	case "csv":
		return writeScanCSV(file, report)
	case "txt", "text":
		return writeScanTXT(file, report)
	default:
		return fmt.Errorf("unsupported output format %q (supported: json, csv, txt)", format)
	}
}

// DetectFormat infers format from file extension.
func DetectFormat(filePath string) string {
	ext := strings.ToLower(filepath.Ext(filePath))
	switch ext {
	case ".json":
		return "json"
	case ".csv":
		return "csv"
	case ".txt":
		return "txt"
	default:
		return "txt"
	}
}

func writeScanJSON(w io.Writer, report *scanner.HostReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func writeScanCSV(w io.Writer, report *scanner.HostReport) error {
	writer := csv.NewWriter(w)
	defer writer.Flush()

	headers := []string{"Target", "Port", "Protocol", "State", "Inferred_Service", "Description", "Banner", "Latency"}
	if err := writer.Write(headers); err != nil {
		return err
	}

	for _, p := range report.OpenPorts {
		record := []string{
			report.Target,
			strconv.Itoa(p.Port),
			p.Protocol,
			string(p.State),
			p.InferredService,
			p.Description,
			p.Banner,
			p.LatencyString,
		}
		if err := writer.Write(record); err != nil {
			return err
		}
	}
	return nil
}

func writeScanTXT(w io.Writer, report *scanner.HostReport) error {
	var b strings.Builder
	b.WriteString("================================================================================\n")
	b.WriteString(" NETSCOPE TCP PORT SCAN REPORT\n")
	b.WriteString("================================================================================\n")
	fmt.Fprintf(&b, " Target           : %s\n", report.Target)
	if report.HostName != "" {
		fmt.Fprintf(&b, " Hostname         : %s\n", report.HostName)
	}
	if report.MAC != "" {
		fmt.Fprintf(&b, " MAC Address      : %s\n", report.MAC)
	}
	fmt.Fprintf(&b, " Profile          : %s\n", report.Profile)
	fmt.Fprintf(&b, " Timestamp        : %s\n", report.ScanStartTime.UTC().Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(&b, " Duration         : %s\n", report.ScanDurationStr)
	fmt.Fprintf(&b, " Concurrency      : %d workers\n", report.Concurrency)
	fmt.Fprintf(&b, " Timeout          : %d ms\n", report.TimeoutMs)
	fmt.Fprintf(&b, " Total Probed     : %d ports\n", report.TotalPorts)
	fmt.Fprintf(&b, " Open Ports Found : %d\n", report.OpenPortsCount)
	b.WriteString("--------------------------------------------------------------------------------\n")
	fmt.Fprintf(&b, " %-7s %-8s %-16s %-12s %s\n", "PORT", "STATE", "SERVICE", "LATENCY", "BANNER / DESCRIPTION")
	b.WriteString("--------------------------------------------------------------------------------\n")

	for _, p := range report.OpenPorts {
		desc := p.Description
		if p.Banner != "" {
			desc = "[" + p.Banner + "] " + desc
		}
		fmt.Fprintf(&b, " %-7d %-8s %-16s %-12s %s\n", p.Port, p.State, p.InferredService, p.LatencyString, desc)
	}
	b.WriteString("================================================================================\n")

	_, err := w.Write([]byte(b.String()))
	return err
}
