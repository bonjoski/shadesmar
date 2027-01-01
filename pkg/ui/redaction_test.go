package ui

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/bonjoski/kit/logging"
	"github.com/bonjoski/kit/redact"
)

func TestServerSessionTokenRedaction(t *testing.T) {
	val := "shadesmar-" + "sess-" + "secret99"
	wrapped := redact.NewSecret(val)

	if got := wrapped.String(); got != "[REDACTED]" {
		t.Fatalf("wrapped.String() = %q, want [REDACTED]", got)
	}
	if got := fmt.Sprintf("%v", wrapped); got != "[REDACTED]" {
		t.Fatalf("fmt %%v = %q, want [REDACTED]", got)
	}
	if got := fmt.Sprintf("%#v", wrapped); got != "[REDACTED]" {
		t.Fatalf("fmt %%#v = %q, want [REDACTED]", got)
	}
	rawJSON, err := json.Marshal(map[string]any{"session": wrapped})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if strings.Contains(string(rawJSON), val) || !strings.Contains(string(rawJSON), "[REDACTED]") {
		t.Fatalf("json.Marshal leaked or missed redaction: %s", rawJSON)
	}

	for _, format := range []string{"json", "text"} {
		var buf bytes.Buffer
		logger := logging.NewLogger(logging.Config{
			Format: format,
			Writer: &buf,
		})
		logger.Info("ui session", "cred", wrapped, "raw", "bearer "+val)
		out := buf.String()
		if strings.Contains(out, val) {
			t.Fatalf("format %q leaked value: %s", format, out)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Fatalf("format %q missing [REDACTED]: %s", format, out)
		}
	}
}
