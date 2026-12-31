package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestRunCLI_Version(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{"version"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected 0, got %d (%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "shadesmar v") {
		t.Fatalf("unexpected output: %q", out.String())
	}
}
