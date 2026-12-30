package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/shadesmar/pkg/diff"
	"github.com/bonjoski/shadesmar/pkg/explain"
	"github.com/bonjoski/shadesmar/pkg/graph"
	"github.com/bonjoski/shadesmar/pkg/version"
)

func TestCLIVersionAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != exitOK {
		t.Fatalf("version exit = %d, stderr=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), version.Version) {
		t.Fatalf("version output = %q, want %q", out.String(), version.Version)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"help"}, &out, &errBuf); code != exitOK {
		t.Fatalf("help exit = %d", code)
	}
	if !strings.Contains(out.String(), "shadesmar <command>") {
		t.Fatalf("unexpected help output: %q", out.String())
	}
}

func TestCLIUnknownCommand(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"bogus"}, &out, &errBuf)
	if code != exitUsage {
		t.Fatalf("unknown command exit = %d, want %d", code, exitUsage)
	}
	if !strings.Contains(errBuf.String(), "ERR_UNKNOWN_COMMAND") {
		t.Fatalf("stderr = %q, want ERR_UNKNOWN_COMMAND", errBuf.String())
	}
}

func TestCLIDoctorTextAndJSON(t *testing.T) {
	t.Setenv("OLLAMA_HOST", "127.0.0.1:11434")

	var out, errBuf bytes.Buffer
	if code := run([]string{"doctor"}, &out, &errBuf); code != exitOK {
		t.Fatalf("doctor text exit = %d, stderr=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "status: ok") {
		t.Fatalf("unexpected doctor text: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"doctor", "--json"}, &out, &errBuf); code != exitOK {
		t.Fatalf("doctor json exit = %d, stderr=%q", code, errBuf.String())
	}
	var rep doctorReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor json: %v", err)
	}
	if !rep.LoopbackOK || rep.Status != "ok" || rep.Version != version.Version {
		t.Fatalf("unexpected doctor report: %#v", rep)
	}
}

func TestCLIExportJSON(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer
	if code := run([]string{"export", "--repo", dir, "--json"}, &out, &errBuf); code != exitOK {
		t.Fatalf("export exit = %d, stderr=%q", code, errBuf.String())
	}
	var g graph.ArchGraph
	if err := json.Unmarshal(out.Bytes(), &g); err != nil {
		t.Fatalf("decode export json: %v", err)
	}
	if g.SchemaVersion != graph.SchemaVersion {
		t.Fatalf("SchemaVersion = %q, want %q", g.SchemaVersion, graph.SchemaVersion)
	}
	raw := out.String()
	if !strings.Contains(raw, `"nodes": []`) || !strings.Contains(raw, `"edges": []`) {
		t.Fatalf("expected empty JSON arrays for nodes and edges, got:\n%s", raw)
	}
}

func TestCLIExportJSONWithGoFixture(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/demo\n\ngo 1.27.5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package main

import (
	"net/http"
	"os/exec"
)

func main() {
	http.HandleFunc("/run", runHandler)
}

func runHandler(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("echo", "ok")
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"export", "--repo", dir, "--json"}, &out, &errBuf); code != exitOK {
		t.Fatalf("export exit = %d, stderr=%q", code, errBuf.String())
	}
	var g graph.ArchGraph
	if err := json.Unmarshal(out.Bytes(), &g); err != nil {
		t.Fatalf("decode export json: %v", err)
	}
	if len(g.Nodes) < 3 || len(g.Edges) < 2 {
		t.Fatalf("expected extracted surface->domain->sink graph, got nodes=%d edges=%d", len(g.Nodes), len(g.Edges))
	}
}

func TestCLIServeModeAndGitRefValidation(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"serve", "--mode", "invalid"}, &out, &errBuf); code != exitUsage {
		t.Fatalf("serve invalid mode exit = %d, want %d", code, exitUsage)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"diff", "--base", "--upload-pack=evil"}, &out, &errBuf); code != exitUsage {
		t.Fatalf("diff flag injection exit = %d, want %d", code, exitUsage)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"serve", "--diff", "-c core.pager=id"}, &out, &errBuf); code != exitUsage {
		t.Fatalf("serve git ref injection exit = %d, want %d", code, exitUsage)
	}
}

func TestCLIServeLiveHTTPAndShutdown(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/cliserve\n\ngo 1.27.5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	baseGo := `package main

import "net/http"

func main() {
	http.HandleFunc("/health", health)
}

func health(w http.ResponseWriter, r *http.Request) {}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(baseGo), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "-A")
	runGit("commit", "--no-gpg-sign", "-m", "base")

	headGo := `package main

import (
	"net/http"
	"os/exec"
)

func main() {
	http.HandleFunc("/health", health)
	http.HandleFunc("/run", runCmd)
}

func health(w http.ResponseWriter, r *http.Request) {}
func runCmd(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("id")
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(headGo), 0o644); err != nil {
		t.Fatal(err)
	}

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pr.Close() }()

	var errBuf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	exitCh := make(chan int, 1)
	go func() {
		defer func() { _ = pw.Close() }()
		exitCh <- runContext(ctx, []string{"serve", "--repo", dir, "--mode", "security", "--diff", "main"}, pw, &errBuf)
	}()

	reader := bufio.NewReader(pr)
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read serve output: %v", err)
	}
	const prefix = "shadesmar explorer listening on "
	if !strings.HasPrefix(line, prefix) {
		t.Fatalf("unexpected serve startup line: %q", line)
	}
	launchURL := strings.TrimSpace(strings.TrimPrefix(line, prefix))
	baseURL, token, ok := strings.Cut(launchURL, "/#token=")
	if !ok || !strings.HasPrefix(baseURL, "http://127.0.0.1:") || len(token) != 64 {
		t.Fatalf("unexpected launch URL %q", launchURL)
	}

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(baseURL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
	}

	// /api/graph without token -> 401
	unauthResp, err := client.Get(baseURL + "/api/graph")
	if err != nil {
		t.Fatalf("GET /api/graph unauth: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /api/graph unauth status = %d, want 401", unauthResp.StatusCode)
	}

	// /api/graph with token -> 200
	req, err := http.NewRequest(http.MethodGet, baseURL+"/api/graph", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Shadesmar-Token", token)
	authResp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /api/graph auth: %v", err)
	}
	var g graph.ArchGraph
	if err := json.NewDecoder(authResp.Body).Decode(&g); err != nil {
		_ = authResp.Body.Close()
		t.Fatalf("decode /api/graph: %v", err)
	}
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK || len(g.Slices) < 2 {
		t.Fatalf("unexpected /api/graph response: status=%d slices=%d", authResp.StatusCode, len(g.Slices))
	}

	cancel()
	if code := <-exitCh; code != exitOK {
		t.Fatalf("serve exit = %d, stderr=%q", code, errBuf.String())
	}
}

func TestValidateOllamaHostAcceptsLoopbackVariants(t *testing.T) {
	valid := []string{
		"",
		"127.0.0.1:11434",
		"http://127.0.0.1:11434",
		"http://localhost:11434",
		"http://[::1]:11434",
		"[::1]:11434",
	}
	for _, raw := range valid {
		if _, err := validateOllamaHost(raw); err != nil {
			t.Fatalf("validateOllamaHost(%q) unexpected error: %v", raw, err)
		}
	}
}

func TestCLIDiffRealGitRepoJSONTextAndFailFlag(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/clidiff\n\ngo 1.27.5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	baseGo := `package main

import "net/http"

func main() {
	http.HandleFunc("/health", health)
}

func health(w http.ResponseWriter, r *http.Request) {}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(baseGo), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "-A")
	runGit("commit", "--no-gpg-sign", "-m", "base")

	headGo := `package main

import (
	"net/http"
	"os/exec"
)

func main() {
	http.HandleFunc("/health", health)
	http.HandleFunc("/exec", runExec)
}

func health(w http.ResponseWriter, r *http.Request) {}
func runExec(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("id")
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(headGo), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"diff", "--repo", dir, "--base", "main", "--json"}, &out, &errBuf); code != exitOK {
		t.Fatalf("diff json exit = %d, stderr=%q", code, errBuf.String())
	}
	var d diff.DeltaGraph
	if err := json.Unmarshal(out.Bytes(), &d); err != nil {
		t.Fatalf("unmarshal diff json: %v", err)
	}
	if d.SchemaVersion != diff.SchemaVersion || d.Summary.NewUnguardedPaths != 1 {
		t.Fatalf("unexpected diff delta: schema=%q summary=%#v", d.SchemaVersion, d.Summary)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"diff", "--repo", dir, "--base", "main"}, &out, &errBuf); code != exitOK {
		t.Fatalf("diff text exit = %d, stderr=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "new_unguarded_path") {
		t.Fatalf("expected new_unguarded_path in text output, got:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"diff", "--repo", dir, "--base", "main", "--fail-on-unguarded"}, &out, &errBuf); code != exitFailClose {
		t.Fatalf("diff --fail-on-unguarded exit = %d, want %d (stderr=%q)", code, exitFailClose, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"diff", "--repo", dir, "--base", "nonexistent-branch"}, &out, &errBuf); code != exitFailClose {
		t.Fatalf("diff missing ref exit = %d, want %d (stderr=%q)", code, exitFailClose, errBuf.String())
	}
}

func TestFixForwardError_SanitizesTerminalControls(t *testing.T) {
	ff := &FixForwardError{
		Code:     "ERR\x1b[31m_BAD",
		Message:  "bad\nline\u202eoverride\x1b]0;pwn\x07",
		Hint:     "try\tthis\x00now",
		ExitCode: exitFailClose,
	}
	got := ff.Error()
	if strings.ContainsAny(got, "\x1b\x07\x00\n\t\u202e") {
		t.Fatalf("FixForwardError.Error() leaked control/bidi sequence: %q", got)
	}
}

func TestCLIExplainPrepareSubmitAndOllama(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/expcli\n\ngo 1.27.5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package main

import (
	"net/http"
	"os/exec"
)

func main() {
	http.HandleFunc("/run", runHandler)
}

func runHandler(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("id")
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	// Discover node ID from export --json.
	var expOut, errBuf bytes.Buffer
	if code := run([]string{"export", "--repo", dir, "--json"}, &expOut, &errBuf); code != exitOK {
		t.Fatalf("export exit=%d stderr=%q", code, errBuf.String())
	}
	var g graph.ArchGraph
	if err := json.Unmarshal(expOut.Bytes(), &g); err != nil {
		t.Fatal(err)
	}
	var sinkID string
	for _, n := range g.Nodes {
		if n.Layer == graph.LayerSink {
			sinkID = n.ID
			break
		}
	}
	if sinkID == "" {
		t.Fatalf("expected sink node in extracted graph")
	}

	// 1. Zero-key prepare.
	var prepOut bytes.Buffer
	errBuf.Reset()
	if code := run([]string{"explain", "--repo", dir, "--node", sinkID, "--prepare", "--json"}, &prepOut, &errBuf); code != exitOK {
		t.Fatalf("explain --prepare exit=%d stderr=%q", code, errBuf.String())
	}
	var prep explain.Explanation
	if err := json.Unmarshal(prepOut.Bytes(), &prep); err != nil {
		t.Fatalf("decode prepare JSON: %v", err)
	}
	if prep.Status != explain.StatusPrepared || prep.PrepareBundle == nil || !strings.Contains(prep.PrepareBundle.FencedArtifact, "<untrusted_artifact") {
		t.Fatalf("unexpected prepare output: %#v", prep)
	}

	bundlePath := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(bundlePath, prepOut.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Zero-key submit via stdin.
	var subOut bytes.Buffer
	errBuf.Reset()
	stdin := strings.NewReader(`{"summary":"Exec sink reachable from /run without auth.","security_posture":"unguarded","recommended_controls":["RequireAuth"]}`)
	if code := runWithIO(context.Background(), []string{"explain", "--repo", dir, "--bundle", bundlePath, "--submit", "-", "--json"}, stdin, &subOut, &errBuf); code != exitOK {
		t.Fatalf("explain --submit exit=%d stderr=%q", code, errBuf.String())
	}
	var sub explain.Explanation
	if err := json.Unmarshal(subOut.Bytes(), &sub); err != nil {
		t.Fatalf("decode submit JSON: %v", err)
	}
	if sub.Status != explain.StatusSynthesized || sub.Provider != "mcp-zero-key" || sub.SecurityPosture != "unguarded" {
		t.Fatalf("unexpected submit output: %#v", sub)
	}

	// 3. Loopback Ollama synthesis.
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"model":    "gemma4",
			"response": `{"summary":"Loopback Ollama explanation.","security_posture":"unguarded"}`,
		})
	}))
	defer ollamaSrv.Close()
	t.Setenv("OLLAMA_HOST", ollamaSrv.URL)

	var olOut bytes.Buffer
	errBuf.Reset()
	if code := run([]string{"explain", "--repo", dir, "--node", sinkID, "--provider", "ollama", "--json"}, &olOut, &errBuf); code != exitOK {
		t.Fatalf("explain --provider ollama exit=%d stderr=%q", code, errBuf.String())
	}
	var ol explain.Explanation
	if err := json.Unmarshal(olOut.Bytes(), &ol); err != nil {
		t.Fatal(err)
	}
	if ol.Provider != "ollama" || ol.Summary != "Loopback Ollama explanation." {
		t.Fatalf("unexpected ollama output: %#v", ol)
	}

	// 4. Non-loopback OLLAMA_HOST fails closed with exit 10.
	t.Setenv("OLLAMA_HOST", "http://169.254.169.254:11434")
	olOut.Reset()
	errBuf.Reset()
	if code := run([]string{"explain", "--repo", dir, "--node", sinkID, "--provider", "ollama"}, &olOut, &errBuf); code != exitFailClose {
		t.Fatalf("non-loopback OLLAMA_HOST exit = %d, want %d (stderr=%q)", code, exitFailClose, errBuf.String())
	}
}

func TestCLIExportCanonicalSchemaForCoppermindAndDustbringer(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/interop\n\ngo 1.27.5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package main

import (
	"database/sql"
	"net/http"
	"os/exec"
)

func main() {
	http.HandleFunc("/public", publicExecHandler)
	http.Handle("/admin", RequireAuth(http.HandlerFunc(adminQueryHandler)))
}

func RequireAuth(next http.Handler) http.Handler {
	return next
}

func publicExecHandler(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("id")
}

func adminQueryHandler(w http.ResponseWriter, r *http.Request) {
	var db *sql.DB
	_, _ = db.Query("SELECT 1")
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	var out1, out2, compactOut, errBuf bytes.Buffer
	if code := run([]string{"export", "--repo", dir, "--json"}, &out1, &errBuf); code != exitOK {
		t.Fatalf("export 1 exit=%d stderr=%q", code, errBuf.String())
	}
	if code := run([]string{"export", "--repo", dir, "--json"}, &out2, &errBuf); code != exitOK {
		t.Fatalf("export 2 exit=%d stderr=%q", code, errBuf.String())
	}
	if out1.String() != out2.String() {
		t.Fatalf("export --json is non-deterministic across identical runs")
	}
	if code := run([]string{"export", "--repo", dir, "--json", "--compact"}, &compactOut, &errBuf); code != exitOK {
		t.Fatalf("export --compact exit=%d stderr=%q", code, errBuf.String())
	}
	if strings.Contains(strings.TrimSpace(compactOut.String()), "\n") {
		t.Fatalf("expected single-line compact JSON, got:\n%s", compactOut.String())
	}

	// Verify size is well within Coppermind (1 MiB) and Dustbringer (4 MiB) caps.
	if compactOut.Len() > 1<<20 {
		t.Fatalf("compact export exceeded 1 MiB Coppermind stdin cap: %d bytes", compactOut.Len())
	}

	// Simulate Dustbringer `check --targets-from -` consumer parsing canonical ArchGraph JSON.
	var g graph.ArchGraph
	if err := json.Unmarshal(out1.Bytes(), &g); err != nil {
		t.Fatalf("decode export JSON: %v", err)
	}
	if err := g.Validate(); err != nil {
		t.Fatalf("exported graph failed Validate(): %v", err)
	}
	if g.SchemaVersion != graph.SchemaVersion {
		t.Fatalf("schema_version = %q, want %q", g.SchemaVersion, graph.SchemaVersion)
	}
	if len(g.Slices) < 2 {
		t.Fatalf("expected >=2 FeatureSlices for HTTP entrypoints, got %d", len(g.Slices))
	}

	var sawPublicUnguarded, sawAdminGuarded bool
	for _, sl := range g.Slices {
		if sl.Entrypoint.File == "" || sl.Entrypoint.StartLine == 0 {
			t.Fatalf("slice %q entrypoint missing file/line for Dustbringer targeting: %#v", sl.FeatureID, sl.Entrypoint)
		}
		if strings.Contains(sl.Entrypoint.Name, "/public") && sl.UnguardedSinkCount >= 1 {
			sawPublicUnguarded = true
		}
		if strings.Contains(sl.Entrypoint.Name, "/admin") && sl.UnguardedSinkCount == 0 {
			sawAdminGuarded = true
		}
	}
	if !sawPublicUnguarded || !sawAdminGuarded {
		t.Fatalf("expected unguarded /public and guarded /admin slices, got public=%t admin=%t", sawPublicUnguarded, sawAdminGuarded)
	}
}

func TestCLISubcommandHelpAndNoGoPackagesDiagnostic(t *testing.T) {
	subcommands := []string{"serve", "diff", "export", "explain", "doctor"}
	flags := []string{"-h", "--help"}

	for _, sub := range subcommands {
		for _, fl := range flags {
			var out, errBuf bytes.Buffer
			code := run([]string{sub, fl}, &out, &errBuf)
			if code != exitOK {
				t.Fatalf("%s %s exit = %d, want %d (stderr=%q)", sub, fl, code, exitOK, errBuf.String())
			}
			if errBuf.Len() != 0 {
				t.Fatalf("%s %s wrote unexpected stderr: %q", sub, fl, errBuf.String())
			}
			if !strings.Contains(out.String(), "shadesmar "+sub) {
				t.Fatalf("%s %s stdout missing subcommand usage: %q", sub, fl, out.String())
			}
		}
	}

	// Invalid flags must still fail closed with exitUsage and ERR_INVALID_FLAGS.
	var out, errBuf bytes.Buffer
	if code := run([]string{"export", "--no-such-flag"}, &out, &errBuf); code != exitUsage {
		t.Fatalf("export --no-such-flag exit = %d, want %d", code, exitUsage)
	}
	if !strings.Contains(errBuf.String(), "ERR_INVALID_FLAGS") {
		t.Fatalf("expected ERR_INVALID_FLAGS in stderr, got %q", errBuf.String())
	}

	// Non-Go repo emits structured no_go_packages warning while exiting 0 cleanly.
	nonGoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(nonGoDir, "README.md"), []byte("# docs only\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"export", "--repo", nonGoDir, "--json"}, &out, &errBuf); code != exitOK {
		t.Fatalf("export on non-Go repo exit = %d, stderr=%q", code, errBuf.String())
	}
	var g graph.ArchGraph
	if err := json.Unmarshal(out.Bytes(), &g); err != nil {
		t.Fatalf("decode export json: %v", err)
	}
	var sawNoGo bool
	for _, w := range g.Warnings {
		if strings.Contains(w, "no_go_packages") {
			sawNoGo = true
			break
		}
	}
	if !sawNoGo {
		t.Fatalf("expected no_go_packages warning for non-Go repo, got %v", g.Warnings)
	}
}

func TestCLITrustTierFilteringOnExportAndDiff(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/tiercli\n\ngo 1.27.5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	baseGo := `package main

import "net/http"

func main() {
	http.HandleFunc("/health", health)
}

func health(w http.ResponseWriter, r *http.Request) {}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(baseGo), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "-A")
	runGit("commit", "--no-gpg-sign", "-m", "base")

	headGo := `package main

import (
	"flag"
	"net/http"
	"os/exec"
)

func main() {
	switchIf := flag.NewFlagSet("local-task", flag.ContinueOnError)
	_ = switchIf.Parse(nil)
	runLocal()
	http.HandleFunc("/health", health)
}

func health(w http.ResponseWriter, r *http.Request) {}
func runLocal() {
	_ = exec.Command("id")
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(headGo), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. export --trust-tier network keeps only /health (network_http).
	var out, errBuf bytes.Buffer
	if code := run([]string{"export", "--repo", dir, "--trust-tier", "network", "--json"}, &out, &errBuf); code != exitOK {
		t.Fatalf("export --trust-tier network exit=%d stderr=%q", code, errBuf.String())
	}
	var netGraph graph.ArchGraph
	if err := json.Unmarshal(out.Bytes(), &netGraph); err != nil {
		t.Fatal(err)
	}
	if len(netGraph.Slices) != 1 || netGraph.Slices[0].TrustBoundary != graph.TrustBoundaryNetworkHTTP {
		t.Fatalf("expected 1 network_http slice, got %#v", netGraph.Slices)
	}

	// 2. diff --trust-tier network --fail-on-unguarded passes when only a CLI unguarded path was added.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"diff", "--repo", dir, "--base", "main", "--trust-tier", "network", "--fail-on-unguarded"}, &out, &errBuf); code != exitOK {
		t.Fatalf("diff --trust-tier network --fail-on-unguarded exit=%d, want 0 (stderr=%q)", code, errBuf.String())
	}

	// 3. diff --trust-tier cli --fail-on-unguarded fails closed (exit 10).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"diff", "--repo", dir, "--base", "main", "--trust-tier", "cli", "--fail-on-unguarded"}, &out, &errBuf); code != exitFailClose {
		t.Fatalf("diff --trust-tier cli --fail-on-unguarded exit=%d, want %d", code, exitFailClose)
	}

	// 4. Invalid --trust-tier fails closed with exitUsage.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"export", "--repo", dir, "--trust-tier", "bogus"}, &out, &errBuf); code != exitUsage {
		t.Fatalf("export --trust-tier bogus exit=%d, want %d", code, exitUsage)
	}
	if !strings.Contains(errBuf.String(), "ERR_INVALID_TRUST_TIER") {
		t.Fatalf("expected ERR_INVALID_TRUST_TIER, got %q", errBuf.String())
	}
}
