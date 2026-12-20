package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/shadesmar/pkg/epvp"
)

func TestCLI_PolicyManifestAndValidate(t *testing.T) {
	t.Run("manifest emits valid PPMS v1 JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runWithIO(context.Background(), []string{"policy", "manifest", "--json"}, nil, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("invalid manifest JSON: %v", err)
		}
		if doc["tool"] != "shadesmar" || doc["manifest_version"] != "1.0" || doc["epvp_version"] != "1.0" || doc["category"] != "observability" {
			t.Fatalf("unexpected manifest header: %+v", doc)
		}
	})

	t.Run("validate accepts valid stdin payload", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"max_files_per_scan":500}}`)
		code := runWithIO(context.Background(), []string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("expected exit 0, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || !resp.Valid {
			t.Fatalf("expected valid EPVP response, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate fails closed on invalid policy", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"require_csp_headers":true,"max_files_per_scan":999999}}`)
		code := runWithIO(context.Background(), []string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != exitPolicyInvalid {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || resp.Valid || len(resp.Errors) == 0 {
			t.Fatalf("expected invalid EPVP response with errors, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate rejects missing --stdin or positional argv smuggling", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runWithIO(context.Background(), []string{"policy", "validate", `{"policy":{}}`}, strings.NewReader(""), &stdout, &stderr)
		if code != exitUsage {
			t.Fatalf("expected exit 2 (usage), got %d", code)
		}
	})
}

func TestCLI_StartupPolicyFailClosedAndEnforcement(t *testing.T) {
	t.Run("malformed BONJOSKI_POLICY_SHADESMAR fails closed at startup", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_SHADESMAR", `{"loopback_only":true,"require_csp_headers":true,"evil":1}`)
		var stdout, stderr bytes.Buffer
		code := runWithIO(context.Background(), []string{"doctor", "--json"}, nil, &stdout, &stderr)
		if code != exitFailClose {
			t.Fatalf("expected exitFailClose (%d), got %d (stderr=%q)", exitFailClose, code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "ERR_POLICY_INVALID") {
			t.Fatalf("expected ERR_POLICY_INVALID, got %q", stderr.String())
		}
	})

	t.Run("oversized BONJOSKI_POLICY_SHADESMAR fails closed at startup", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_SHADESMAR", strings.Repeat("a", epvp.MaxEnvPolicyBytes+16))
		var stdout, stderr bytes.Buffer
		code := runWithIO(context.Background(), []string{"version"}, nil, &stdout, &stderr)
		if code != exitFailClose {
			t.Fatalf("expected exitFailClose (%d), got %d (stderr=%q)", exitFailClose, code, stderr.String())
		}
	})

	t.Run("enforces max_files_per_scan fail-closed on export", func(t *testing.T) {
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/pol\n\ngo 1.27.5\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "a.go"), []byte("package main\nfunc a() {}\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "b.go"), []byte("package main\nfunc main() { a() }\n"), 0o644)

		t.Setenv("BONJOSKI_POLICY_SHADESMAR", `{"loopback_only":true,"require_csp_headers":true,"max_files_per_scan":1}`)
		var stdout, stderr bytes.Buffer
		code := runWithIO(context.Background(), []string{"export", "--repo", dir, "--json"}, nil, &stdout, &stderr)
		if code != exitFailClose || !strings.Contains(stderr.String(), "max_files_per_scan") {
			t.Fatalf("expected max_files_per_scan failure, got code=%d stderr=%q", code, stderr.String())
		}
	})

	t.Run("enforces denied_egress_hosts and allow_remote_bind conflict on doctor", func(t *testing.T) {
		t.Setenv("OLLAMA_HOST", "http://localhost:11434")
		t.Setenv("BONJOSKI_POLICY_SHADESMAR", `{"loopback_only":true,"require_csp_headers":true,"denied_egress_hosts":["*","localhost"]}`)
		var stdout, stderr bytes.Buffer
		code := runWithIO(context.Background(), []string{"doctor", "--json"}, nil, &stdout, &stderr)
		if code != exitFailClose || !strings.Contains(stderr.String(), "ERR_EGRESS_DENIED") {
			t.Fatalf("expected ERR_EGRESS_DENIED, got code=%d stderr=%q", code, stderr.String())
		}

		t.Setenv("OLLAMA_HOST", "http://127.0.0.1:11434")
		t.Setenv("BONJOSKI_POLICY_SHADESMAR", `{"loopback_only":true,"require_csp_headers":true,"allow_remote_bind":true}`)
		stdout.Reset()
		stderr.Reset()
		code = runWithIO(context.Background(), []string{"doctor", "--json"}, nil, &stdout, &stderr)
		if code != exitFailClose || !strings.Contains(stderr.String(), "ERR_POLICY_CONFLICT") {
			t.Fatalf("expected ERR_POLICY_CONFLICT, got code=%d stderr=%q", code, stderr.String())
		}
	})

	t.Run("enforces block_on_new_high_risk_edge on diff without --fail-on-unguarded", func(t *testing.T) {
		dir := t.TempDir()
		runGit := func(args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
			}
		}
		runGit("init", "-b", "main")
		runGit("config", "user.email", "test@example.com")
		runGit("config", "user.name", "Test")
		_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/diffpol\n\ngo 1.27.5\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644)
		runGit("add", ".")
		runGit("commit", "-m", "base")

		headSrc := `package main

import (
	"net/http"
	"os/exec"
)

func main() {
	http.HandleFunc("/exec", execHandler)
}

func execHandler(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("id")
}
`
		_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte(headSrc), 0o644)

		t.Setenv("BONJOSKI_POLICY_SHADESMAR", `{"loopback_only":true,"require_csp_headers":true,"block_on_new_high_risk_edge":true}`)
		var stdout, stderr bytes.Buffer
		code := runWithIO(context.Background(), []string{"diff", "--repo", dir, "--base", "main", "--json"}, nil, &stdout, &stderr)
		if code != exitFailClose || !strings.Contains(stderr.String(), "ERR_TRUST_BOUNDARY_REGRESSION") {
			t.Fatalf("expected ERR_TRUST_BOUNDARY_REGRESSION exit %d, got code=%d stderr=%q", exitFailClose, code, stderr.String())
		}

		// --trust-tier mcp must NOT bypass block_on_new_high_risk_edge=true on network_http regressions.
		stdout.Reset()
		stderr.Reset()
		code = runWithIO(context.Background(), []string{"diff", "--repo", dir, "--base", "main", "--trust-tier", "mcp", "--json"}, nil, &stdout, &stderr)
		if code != exitFailClose || !strings.Contains(stderr.String(), "ERR_TRUST_BOUNDARY_REGRESSION") {
			t.Fatalf("expected ERR_TRUST_BOUNDARY_REGRESSION even with --trust-tier mcp, got code=%d stderr=%q", code, stderr.String())
		}
	})

	t.Run("enforces max_files_per_scan inside diff materializeGitTree", func(t *testing.T) {
		dir := t.TempDir()
		runGit := func(args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
			}
		}
		runGit("init", "-b", "main")
		runGit("config", "user.email", "test@example.com")
		runGit("config", "user.name", "Test")
		_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/gitlim\n\ngo 1.27.5\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "a.go"), []byte("package main\nfunc a() {}\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "b.go"), []byte("package main\nfunc main() { a() }\n"), 0o644)
		runGit("add", ".")
		runGit("commit", "-m", "base")

		t.Setenv("BONJOSKI_POLICY_SHADESMAR", `{"loopback_only":true,"require_csp_headers":true,"max_files_per_scan":1}`)
		var stdout, stderr bytes.Buffer
		code := runWithIO(context.Background(), []string{"diff", "--repo", dir, "--base", "main", "--json"}, nil, &stdout, &stderr)
		if code != exitFailClose || !strings.Contains(stderr.String(), "max_files_per_scan") {
			t.Fatalf("expected max_files_per_scan failure in diff, got code=%d stderr=%q", code, stderr.String())
		}
	})
}
