package cli

import (
	"bytes"
	"testing"
)

func TestConfigureServeLogger_Validation(t *testing.T) {
	for _, tc := range []struct {
		format  string
		level   string
		wantErr bool
	}{
		{"json", "info", false},
		{"TEXT", "DEBUG", false},
		{"json", "warn", false},
		{"text", "error", false},
		{"yaml", "info", true},
		{"", "info", true},
		{"json", "trace", true},
		{"json", "info+2", true},
		{"json", "debug-4", true},
		{"json", "", true},
	} {
		var buf bytes.Buffer
		logger, err := configureServeLogger(tc.format, tc.level, &buf)
		if (err != nil) != tc.wantErr {
			t.Fatalf("configureServeLogger(%q, %q) err=%v wantErr=%v", tc.format, tc.level, err, tc.wantErr)
		}
		if !tc.wantErr && logger == nil {
			t.Fatalf("configureServeLogger(%q, %q) returned nil logger", tc.format, tc.level)
		}
	}
}

func TestRunServe_InvalidLogFlagsFailClosed(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"serve", "--log-format", "xml"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("invalid --log-format exit=%d, want %d (stderr=%q)", code, ExitUsage, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"serve", "--log-level", "verbose"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("invalid --log-level exit=%d, want %d (stderr=%q)", code, ExitUsage, errBuf.String())
	}
}
