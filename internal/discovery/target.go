package discovery

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// ParseTarget parses a target specification which can be:
// 1. Single IPv4 (e.g. "192.168.1.1")
// 2. IPv4 CIDR (e.g. "192.168.1.0/24")
// 3. IPv4 Range (e.g. "192.168.1.10-192.168.1.25" or "192.168.1.10-25")
// 4. Hostname (e.g. "localhost", "router.local")
func ParseTarget(target string) ([]string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, errors.New("target cannot be empty")
	}

	// Case 1: CIDR
	if strings.Contains(target, "/") {
		prefix, err := netip.ParsePrefix(target)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR prefix %q: %w", target, err)
		}
		if !prefix.Addr().Is4() {
			return nil, fmt.Errorf("IPv6 CIDR %q is currently not supported for subnet discovery", target)
		}

		var ips []string
		curr := prefix.Masked().Addr()
		last := prefixLastAddr(prefix)

		for {
			ips = append(ips, curr.String())
			if curr == last {
				break
			}
			curr = curr.Next()
		}

		// If subnet is /24 or smaller with > 2 addresses, trim network and broadcast for cleaner discovery
		if prefix.Bits() <= 30 && len(ips) > 2 {
			ips = ips[1 : len(ips)-1]
		}
		return ips, nil
	}

	// Case 2: Range e.g. "192.168.1.1-192.168.1.10" or "192.168.1.1-10"
	if strings.Contains(target, "-") {
		parts := strings.SplitN(target, "-", 2)
		startStr := strings.TrimSpace(parts[0])
		endStr := strings.TrimSpace(parts[1])

		startIP := net.ParseIP(startStr).To4()
		if startIP == nil {
			return nil, fmt.Errorf("invalid start IP %q in range", startStr)
		}

		var endIP net.IP
		if strings.Contains(endStr, ".") {
			endIP = net.ParseIP(endStr).To4()
			if endIP == nil {
				return nil, fmt.Errorf("invalid end IP %q in range", endStr)
			}
		} else {
			// Shorthand range, e.g. "192.168.1.5-20"
			lastOctet, err := parseOctet(endStr)
			if err != nil {
				return nil, fmt.Errorf("invalid range end octet %q: %w", endStr, err)
			}
			endIP = net.IPv4(startIP[0], startIP[1], startIP[2], byte(lastOctet)).To4()
		}

		startInt := binary.BigEndian.Uint32(startIP)
		endInt := binary.BigEndian.Uint32(endIP)
		if startInt > endInt {
			return nil, fmt.Errorf("range start %s is greater than end %s", startStr, endStr)
		}

		// Cap max range to 65536 to prevent uncontrolled memory allocation
		if endInt-startInt > 65536 {
			return nil, fmt.Errorf("range too large (%d hosts), maximum allowed is 65536", endInt-startInt+1)
		}

		var ips []string
		for i := startInt; i <= endInt; i++ {
			ip := make(net.IP, 4)
			binary.BigEndian.PutUint32(ip, i)
			ips = append(ips, ip.String())
		}
		return ips, nil
	}

	// Case 3: Single IP or hostname
	ip := net.ParseIP(target)
	if ip != nil {
		if ip.To4() == nil {
			return nil, fmt.Errorf("IPv6 address %q is currently not supported for IPv4 discovery", target)
		}
		return []string{ip.String()}, nil
	}

	// Hostname resolution
	resolvedIPs, err := net.LookupHost(target)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve target %q: %w", target, err)
	}

	for _, rip := range resolvedIPs {
		if parsed := net.ParseIP(rip); parsed != nil && parsed.To4() != nil {
			return []string{parsed.String()}, nil
		}
	}

	return nil, fmt.Errorf("no IPv4 address found for hostname %q", target)
}

func parseOctet(s string) (int, error) {
	var val int
	_, err := fmt.Sscanf(s, "%d", &val)
	if err != nil || val < 0 || val > 255 {
		return 0, fmt.Errorf("invalid octet: %s", s)
	}
	return val, nil
}

func prefixLastAddr(prefix netip.Prefix) netip.Addr {
	b := prefix.Addr().As4()
	maskLen := prefix.Bits()
	var mask uint32 = 0xFFFFFFFF
	if maskLen < 32 {
		mask = ^(uint32(0xFFFFFFFF) >> maskLen)
	}
	ipInt := binary.BigEndian.Uint32(b[:])
	lastInt := ipInt | (^mask)

	var lastBytes [4]byte
	binary.BigEndian.PutUint32(lastBytes[:], lastInt)
	return netip.AddrFrom4(lastBytes)
}
