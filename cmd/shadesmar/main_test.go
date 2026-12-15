package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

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
