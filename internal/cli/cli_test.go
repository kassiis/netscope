package cli

import (
	"context"
	"testing"
)

func TestCLIVersion(t *testing.T) {
	ctx := context.Background()
	code := Run(ctx, []string{"version"})
	if code != 0 {
		t.Errorf("expected exit code 0, got %d", code)
	}
}

func TestCLIInfo(t *testing.T) {
	ctx := context.Background()
	code := Run(ctx, []string{"info"})
	if code != 0 {
		t.Errorf("expected exit code 0, got %d", code)
	}
}

func TestCLIHelp(t *testing.T) {
	ctx := context.Background()
	code := Run(ctx, []string{"help"})
	if code != 0 {
		t.Errorf("expected exit code 0, got %d", code)
	}

	codeNoArgs := Run(ctx, []string{})
	if codeNoArgs != 0 {
		t.Errorf("expected exit code 0 for no args, got %d", codeNoArgs)
	}
}

func TestCLIScanMissingTarget(t *testing.T) {
	ctx := context.Background()
	code := Run(ctx, []string{"scan"})
	if code != 1 {
		t.Errorf("expected exit code 1 when target is missing, got %d", code)
	}
}

func TestCLIDiscoverMissingTarget(t *testing.T) {
	ctx := context.Background()
	code := Run(ctx, []string{"discover"})
	if code != 1 {
		t.Errorf("expected exit code 1 when target is missing, got %d", code)
	}
}

func TestCLIUnknownCommand(t *testing.T) {
	ctx := context.Background()
	code := Run(ctx, []string{"invalidcommand"})
	if code != 1 {
		t.Errorf("expected exit code 1 for unknown command, got %d", code)
	}
}
