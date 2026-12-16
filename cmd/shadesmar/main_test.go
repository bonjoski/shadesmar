package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/shadesmar/pkg/diff"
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
	if code := run([]string{"serve", "--mode", "security", "--diff", "origin/main"}, &out, &errBuf); code != exitOK {
		t.Fatalf("serve valid exit = %d, stderr=%q", code, errBuf.String())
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
