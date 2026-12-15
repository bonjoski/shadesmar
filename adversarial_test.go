package shadesmar_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bonjoski/shadesmar/pkg/extract"
	"github.com/bonjoski/shadesmar/pkg/graph"
)

func buildTestBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "shadesmar")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/shadesmar")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build test binary: %v\n%s", err, string(out))
	}
	return bin
}

func TestPublicZeroPrivateRefHygiene(t *testing.T) {
	forbidden := []string{
		"half" + "shard",
		"storm" + "cage",
		"stone" + "ward",
		"span" + "reed",
		"coin" + "shot",
		"cryp" + "tic",
		"homebrew-" + "private",
		"palo " + "alto",
		"pris" + "ma",
	}

	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Base(path) == "adversarial_test.go" || d.Name() == "shadesmar" {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lower := strings.ToLower(string(raw))
		for _, tok := range forbidden {
			if strings.Contains(lower, tok) {
				t.Errorf("file %s contains forbidden private/employer reference %q", path, tok)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo: %v", err)
	}
}

func TestDoctorRejectsNonLoopbackOllamaHost(t *testing.T) {
	bin := buildTestBinary(t)
	badHosts := []string{
		"http://169.254.169.254:11434",
		"http://evil.example:11434",
		"http://127.0.0.1@evil.example:11434",
		"https://0.0.0.0:11434",
	}

	for _, host := range badHosts {
		t.Run(host, func(t *testing.T) {
			cmd := exec.Command(bin, "doctor")
			cmd.Env = append(os.Environ(), "OLLAMA_HOST="+host)
			out, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				t.Fatalf("expected non-zero exit for %q, got err=%v out=%s", host, err, string(out))
			}
			if exitErr.ExitCode() != 10 {
				t.Fatalf("exit code = %d, want 10 (out=%s)", exitErr.ExitCode(), string(out))
			}
		})
	}
}

func TestGitRefInjectionBlocked(t *testing.T) {
	bin := buildTestBinary(t)
	cases := [][]string{
		{"diff", "--base", "--upload-pack=id"},
		{"serve", "--diff", "-c core.pager=id"},
		{"diff", "--base", "main..HEAD"},
		{"diff", "--base", "HEAD@{0}"},
	}

	for _, args := range cases {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			cmd := exec.Command(bin, args...)
			out, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				t.Fatalf("expected failure for %v, got err=%v out=%s", args, err, string(out))
			}
			code := exitErr.ExitCode()
			if code != 2 && code != 10 {
				t.Fatalf("exit code = %d, want 2 or 10 (out=%s)", code, string(out))
			}
		})
	}
}

type noopExtractor struct{}

func (noopExtractor) Name() string        { return "noop" }
func (noopExtractor) Languages() []string { return []string{"go"} }
func (noopExtractor) Detect(_ context.Context, root *os.Root) (bool, error) {
	_, err := root.Stat("go.mod")
	return err == nil, nil
}
func (noopExtractor) Extract(_ context.Context, _ *os.Root, _ extract.Request) (*extract.Result, error) {
	return &extract.Result{
		Nodes: []graph.Node{
			{ID: "surface:cli:root", Layer: graph.LayerSurface, Kind: "cli_cmd", Name: "root"},
		},
	}, nil
}

func TestConcurrentRegistryRunAllN8(t *testing.T) {
	reg := extract.NewRegistry()
	if err := reg.Register(noopExtractor{}); err != nil {
		t.Fatal(err)
	}

	const workers = 8
	dirs := make([]string, workers)
	for i := 0; i < workers; i++ {
		d := t.TempDir()
		if err := os.WriteFile(filepath.Join(d, "go.mod"), []byte("module example.com/w\n\ngo 1.27.5\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		dirs[i] = d
	}

	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			g, err := reg.RunAll(context.Background(), dirs[idx], extract.Request{})
			if err != nil {
				errs <- fmt.Errorf("worker %d: %w", idx, err)
				return
			}
			if len(g.Nodes) != 1 || g.Nodes[0].ID != "surface:cli:root" {
				errs <- fmt.Errorf("worker %d: unexpected nodes %#v", idx, g.Nodes)
			}
		}(i)
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Error(err)
	}
}
