package services

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode"
)

// GrabBanner attempts a safe, passive banner grab on an already-open port.
// It never executes commands or authenticates.
func GrabBanner(ctx context.Context, target string, port int, timeout time.Duration) string {
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}

	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", target, port))
	if err != nil {
		return ""
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	buf := make([]byte, 512)

	// Step 1: Wait briefly to see if server greets automatically (e.g. SSH, FTP, SMTP, Redis)
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		return SanitizeBanner(string(buf[:n]))
	}

	// Step 2: If server did not send an initial greeting, send a safe HTTP HEAD request
	safeProbe := fmt.Sprintf("HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: NetScope/1.0\r\n\r\n", target)
	_ = conn.SetDeadline(time.Now().Add(timeout))
	_, writeErr := conn.Write([]byte(safeProbe))
	if writeErr == nil {
		scanner := bufio.NewScanner(conn)
		var lines []string
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(strings.ToLower(line), "server:") {
				return SanitizeBanner(line)
			}
			if strings.HasPrefix(strings.ToLower(line), "http/") {
				lines = append(lines, line)
			}
			if len(lines) >= 2 {
				break
			}
		}
		if len(lines) > 0 {
			return SanitizeBanner(strings.Join(lines, " | "))
		}
	}

	return ""
}

// SanitizeBanner cleans non-printable characters and truncates the banner string.
func SanitizeBanner(raw string) string {
	raw = strings.TrimSpace(raw)
	var b strings.Builder
	for _, r := range raw {
		if r == '\r' || r == '\n' {
			b.WriteRune(' ')
		} else if unicode.IsPrint(r) {
			b.WriteRune(r)
		}
	}
	res := strings.Join(strings.Fields(b.String()), " ")
	if len(res) > 80 {
		res = res[:77] + "..."
	}
	return res
}
