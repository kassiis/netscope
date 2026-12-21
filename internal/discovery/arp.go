package discovery

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
)

var (
	arpCache sync.Map
	macRegex = regexp.MustCompile(`^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$`)
)

// LookupMAC looks up the MAC address for a given IP in the system ARP table.
func LookupMAC(ip string) string {
	if val, ok := arpCache.Load(ip); ok {
		return val.(string)
	}

	// Refresh ARP cache
	refreshARPCache()

	if val, ok := arpCache.Load(ip); ok {
		return val.(string)
	}
	return ""
}

func refreshARPCache() {
	if runtime.GOOS == "linux" {
		readLinuxProcARP()
		return
	}

	// On Windows and other OSes, execute arp -a
	readSystemARPCommand()
}

func readLinuxProcARP() {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		readSystemARPCommand()
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// Skip header line
	if scanner.Scan() {
		// Header: IP address HW type Flags HW address Mask Device
	}

	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 4 {
			ip := fields[0]
			mac := fields[3]
			if macRegex.MatchString(mac) && mac != "00:00:00:00:00:00" {
				arpCache.Store(ip, strings.ToUpper(mac))
			}
		}
	}
}

func readSystemARPCommand() {
	cmd := exec.Command("arp", "-a")
	out, err := cmd.Output()
	if err != nil {
		return
	}

	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			var ip, mac string
			for _, field := range fields {
				cleanField := strings.ReplaceAll(field, "-", ":")
				if macRegex.MatchString(cleanField) {
					mac = strings.ToUpper(cleanField)
				} else if strings.Count(field, ".") == 3 {
					ip = field
				}
			}
			if ip != "" && mac != "" && mac != "00:00:00:00:00:00" && mac != "FF:FF:FF:FF:FF:FF" {
				arpCache.Store(ip, mac)
			}
		}
	}
}
