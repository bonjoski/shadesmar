package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestRunDiffPropagatesContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var stdout, stderr bytes.Buffer
	code := runContext(ctx, []string{"diff", "--base", "main"}, &stdout, &stderr)
	if code == exitOK {
		t.Fatalf("expected non-zero exit code for cancelled context, got %d (stdout=%q)", code, stdout.String())
	}
	if !strings.Contains(stderr.String(), context.Canceled.Error()) {
		t.Fatalf("expected stderr to contain %q, got %q", context.Canceled.Error(), stderr.String())
	}
}
