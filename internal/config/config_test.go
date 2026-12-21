package config

import (
	"reflect"
	"testing"
)

func TestParsePortSpec(t *testing.T) {
	tests := []struct {
		name      string
		spec      string
		expected  []int
		shouldErr bool
	}{
		{
			name:      "single port",
			spec:      "80",
			expected:  []int{80},
			shouldErr: false,
		},
		{
			name:      "comma-separated ports",
			spec:      "80,443,22",
			expected:  []int{22, 80, 443},
			shouldErr: false,
		},
		{
			name:      "range of ports",
			spec:      "20-25",
			expected:  []int{20, 21, 22, 23, 24, 25},
			shouldErr: false,
		},
		{
			name:      "mixed ports and ranges with duplicates",
			spec:      "80, 22, 80-82, 443",
			expected:  []int{22, 80, 81, 82, 443},
			shouldErr: false,
		},
		{
			name:      "empty spec",
			spec:      "",
			expected:  nil,
			shouldErr: true,
		},
		{
			name:      "invalid port non-numeric",
			spec:      "80,http,443",
			expected:  nil,
			shouldErr: true,
		},
		{
			name:      "port zero",
			spec:      "0",
			expected:  nil,
			shouldErr: true,
		},
		{
			name:      "port greater than 65535",
			spec:      "70000",
			expected:  nil,
			shouldErr: true,
		},
		{
			name:      "inverted range",
			spec:      "100-50",
			expected:  nil,
			shouldErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePortSpec(tc.spec)
			if tc.shouldErr {
				if err == nil {
					t.Fatalf("expected error for spec %q, got nil", tc.spec)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for spec %q: %v", tc.spec, err)
			}
			if !reflect.DeepEqual(got, tc.expected) {
				t.Fatalf("expected %v, got %v", tc.expected, got)
			}
		})
	}
}

func TestFullPorts(t *testing.T) {
	ports := FullPorts()
	if len(ports) != 1024 {
		t.Fatalf("expected 1024 ports, got %d", len(ports))
	}
	if ports[0] != 1 || ports[1023] != 1024 {
		t.Fatalf("expected ports 1 to 1024, got start %d and end %d", ports[0], ports[1023])
	}
}

func TestNewDefaultConfig(t *testing.T) {
	cfg := NewDefaultConfig()
	if cfg.Profile != ProfileQuick {
		t.Errorf("expected default profile quick, got %s", cfg.Profile)
	}
	if cfg.Concurrency != 100 {
		t.Errorf("expected default concurrency 100, got %d", cfg.Concurrency)
	}
	if !cfg.BannerGrab {
		t.Errorf("expected default BannerGrab true, got false")
	}
}
