update # NetScope

A high-performance, concurrent network discovery and TCP port scanning utility written in Go.

NetScope uses a bounded worker-pool architecture with context-aware cancellation, non-privileged TCP reachability probing, service identification, safe banner collection, and structured reporting in JSON, CSV, and TXT formats.

---

## Features

- **Concurrent TCP Port Scanning**: Bounded worker-pool execution with configurable concurrency and per-connection timeouts.
- **Scan Profiles**:
  - `quick`: Probes high-priority infrastructure ports (SSH, HTTP, HTTPS, SMB, RDP, MySQL, PostgreSQL, Redis, etc.).
  - `full`: Comprehensive scan across TCP ports `1-1024`.
  - `custom`: Flexible port specification supporting lists and ranges (e.g. `22,80,443,8000-8080`).
- **Host Discovery**:
  - Supports single IPv4 addresses, CIDR subnets (e.g. `192.168.1.0/24`), and IP ranges (e.g. `192.168.1.1-192.168.1.50`).
  - Non-privileged TCP reachability probing.
  - Reverse DNS resolution and local ARP cache MAC lookup.
- **Service Identification & Banner Collection**:
  - Maps well-known TCP ports to service names and descriptions.
  - Safe, non-intrusive banner grabbing with sanitization and configurable timeouts.
- **Structured Reporting**:
  - Export scan and discovery reports to **JSON**, **CSV**, or **TXT**.
- **Graceful Cancellation**:
  - Full `context.Context` propagation and OS signal handling (`SIGINT`, `SIGTERM`).

---

## Installation & Build

### Prerequisites
- Go 1.22+ (built and tested with Go 1.26)

### Build from Source

```bash
git clone https://github.com/kassiis/netscope.git
cd netscope
go build -o netscope ./cmd/netscope
```

### Cross-Compilation

**Windows (AMD64):**
```bash
GOOS=windows GOARCH=amd64 go build -o dist/netscope-windows-amd64.exe ./cmd/netscope
```

**Linux (AMD64):**
```bash
GOOS=linux GOARCH=amd64 go build -o dist/netscope-linux-amd64 ./cmd/netscope
```

---

## Usage

```text
Usage:
  netscope <command> [flags]

Available Commands:
  scan        Perform concurrent TCP port scanning against a target
  discover    Discover active IPv4 hosts across a local subnet or IP range
  info        Display scan profiles, features, and security guidelines
  version     Display NetScope version and runtime build information
  help        Show this help message
```

### Examples

**Quick TCP Port Scan:**
```bash
netscope scan --target 127.0.0.1 --profile quick
```

**Custom Port Range Scan with JSON Export:**
```bash
netscope scan --target 192.168.1.10 --ports 22,80,443,8000-8080 --concurrency 150 --output report.json
```

**Full Scan (Ports 1-1024) with CSV Export:**
```bash
netscope scan --target 192.168.1.10 --profile full --output scan_results.csv
```

**Host Discovery on a Local Subnet:**
```bash
netscope discover --target 192.168.1.0/24 --concurrency 50 --output hosts.txt
```

**Version & Help:**
```bash
netscope version
netscope --help
netscope scan --help
```

---

## Project Structure

```text
netscope/
├── .github/workflows/ci.yml   # Automated CI build and test workflow
├── cmd/netscope/main.go       # Application entrypoint and signal handling
├── internal/
│   ├── cli/                   # CLI command parsing, help, banner, output formatting
│   ├── config/                # Scan profiles, configuration, and port-spec parser
│   ├── discovery/             # CIDR/range parsing, host reachability, ARP/DNS lookup
│   ├── reporting/             # JSON, CSV, and TXT report exporters
│   ├── scanner/               # Concurrent TCP scanner with bounded worker pool
│   └── services/              # Service catalog lookup and safe banner collection
├── tests/                     # Integration tests against controlled localhost listeners
├── .gitignore
├── go.mod
├── LICENSE
└── README.md
```

---

## Testing

Run unit and integration tests:

```bash
go test -v ./...
```

Run static analysis:

```bash
go vet ./...
```

---

## Legal Disclaimer

NetScope is developed strictly for authorized network diagnostics, system administration, and cybersecurity education. Scanning networks or systems without explicit prior authorization may violate applicable laws. Use responsibly.
