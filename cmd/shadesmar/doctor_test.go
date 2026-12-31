package main

import (
	"context"
	"testing"
)

func TestProbeToolVersion_ContextAndSuccess(t *testing.T) {
	out, err := probeToolVersion(context.Background(), "go", "version")
	if err != nil {
		t.Fatalf("probeToolVersion(go version) failed: %v", err)
	}
	if out == "" {
		t.Fatal("expected non-empty go version output")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := probeToolVersion(ctx, "go", "version"); err == nil {
		t.Fatal("expected error when caller context is already cancelled")
	}
}
