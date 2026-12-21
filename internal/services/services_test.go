package services

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestLookup(t *testing.T) {
	ssh := Lookup(22)
	if ssh.InferredService != "ssh" {
		t.Errorf("expected ssh, got %s", ssh.InferredService)
	}

	http := Lookup(80)
	if http.InferredService != "http" {
		t.Errorf("expected http, got %s", http.InferredService)
	}

	unknown := Lookup(49999)
	if unknown.InferredService != "unknown" {
		t.Errorf("expected unknown, got %s", unknown.InferredService)
	}
}

func TestSanitizeBanner(t *testing.T) {
	raw := "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n\t"
	clean := SanitizeBanner(raw)
	expected := "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"
	if clean != expected {
		t.Errorf("expected %q, got %q", expected, clean)
	}
}

func TestGrabBannerGreeting(t *testing.T) {
	// Start mock TCP greeting server
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on loopback: %v", err)
	}
	defer l.Close()

	port := l.Addr().(*net.TCPAddr).Port

	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("220 Welcome to Mock FTP Server\r\n"))
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	banner := GrabBanner(ctx, "127.0.0.1", port, 500*time.Millisecond)
	if banner != "220 Welcome to Mock FTP Server" {
		t.Errorf("expected FTP banner, got %q", banner)
	}
}

func TestGrabBannerHTTP(t *testing.T) {
	// Start mock HTTP server
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on loopback: %v", err)
	}
	defer l.Close()

	port := l.Addr().(*net.TCPAddr).Port

	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 256)
		_, _ = conn.Read(buf)
		resp := "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 0\r\n\r\n"
		_, _ = conn.Write([]byte(resp))
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	banner := GrabBanner(ctx, "127.0.0.1", port, 500*time.Millisecond)
	if banner != "Server: nginx/1.24.0" {
		t.Errorf("expected HTTP Server banner, got %q", banner)
	}
}
