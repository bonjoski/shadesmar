package diff

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/bonjoski/shadesmar/pkg/extract"
)

func TestValidateGitRefAttackTable(t *testing.T) {
	invalid := []string{
		"",
		"-",
		"--upload-pack=evil",
		"-c core.pager=id",
		".hidden",
		"main.",
		"main/",
		"/refs/heads/main",
		"main..HEAD",
		"HEAD@{0}",
		"refs/heads//main",
		"refs/.hidden/main",
		"refs/heads/main.lock",
		"refs/heads/foo.lock/bar",
		"main branch",
		"main\nHEAD",
		"main\x00HEAD",
		"main;id",
		"main$(id)",
		"main`id`",
		"HEAD:main.go",
		"main*",
		strings.Repeat("a", MaxGitRefLen+1),
	}
	for _, ref := range invalid {
		err := ValidateGitRef(ref)
		if !errors.Is(err, ErrInvalidGitRef) {
			t.Errorf("ValidateGitRef(%q) = %v, want ErrInvalidGitRef", ref, err)
		}
	}

	valid := []string{
		"main",
		"origin/main",
		"v0.1.0",
		"feat/unit-03_diff",
		"HEAD~1",
		"HEAD^",
		"release-2026.12",
		"b132d0a8d2af8f127ceb53236318f76865a4d136",
	}
	for _, ref := range valid {
		if err := ValidateGitRef(ref); err != nil {
			t.Errorf("ValidateGitRef(%q) unexpected error: %v", ref, err)
		}
	}
}

func TestParseLsTreeRecordsSafetyFilters(t *testing.T) {
	sha := strings.Repeat("a", 40)
	subSHA := strings.Repeat("b", 40)
	raw := strings.Join([]string{
		"100644 blob " + sha + " 12\tmain.go",
		"120000 blob " + sha + " 11\tlink.go",
		"160000 commit " + subSHA + " -\tvendor/sub",
		"040000 tree " + sha + " -\tdir",
		"0 blob " + sha + " 0\t..0",
		"100644 blob " + sha + " 5\t../escape.go",
		"100644 blob " + sha + " 5\t.GIT/hooks/pre-commit",
		"100644 blob " + sha + " 5\tdir\\evil.go",
	}, "\x00") + "\x00"

	entries, warnings, err := ParseLsTreeRecords([]byte(raw))
	if err != nil {
		t.Fatalf("ParseLsTreeRecords() error: %v", err)
	}
	if len(entries) != 1 || entries[0].Path != "main.go" {
		t.Fatalf("expected only main.go entry, got %#v", entries)
	}
	if len(warnings) != 7 {
		t.Fatalf("expected 7 safety warnings for symlink/submodule/mode/traversal, got %d: %v", len(warnings), warnings)
	}
}

func TestParseUnifiedDiffHunksSpoofedHeaders(t *testing.T) {
	patch := strings.Join([]string{
		"diff --git a/main.go b/main.go",
		"index 1111111..2222222 100644",
		"--- a/main.go",
		"+++ b/main.go",
		"@@ -10,0 +11,3 @@ func realFunc() {",
		"+const evil = `",
		"+++ b/spoofed.go",
		"+@@ -1,1 +99,2 @@`",
		"diff --git a/other.go b/other.go",
		"--- a/other.go",
		"+++ b/other.go",
		"@@ -5 +5,2 @@",
		"-oldLine",
		"+newLine1",
		"+newLine2",
	}, "\n")

	hunks, err := ParseUnifiedDiffHunks([]byte(patch))
	if err != nil {
		t.Fatalf("ParseUnifiedDiffHunks() error: %v", err)
	}
	if _, spoofed := hunks["spoofed.go"]; spoofed {
		t.Fatalf("spoofed header inside hunk body tricked parser: %#v", hunks)
	}
	if len(hunks["main.go"]) != 1 || hunks["main.go"][0].Start != 11 || hunks["main.go"][0].End != 13 {
		t.Fatalf("unexpected hunks for main.go: %#v", hunks["main.go"])
	}
	if len(hunks["other.go"]) != 1 || hunks["other.go"][0].Start != 5 || hunks["other.go"][0].End != 6 {
		t.Fatalf("unexpected hunks for other.go: %#v", hunks["other.go"])
	}
}

func TestAnalyzeBlocksMaliciousGitConfigAndHooks(t *testing.T) {
	dir := initTestGitRepo(t)
	canary := filepath.Join(t.TempDir(), "pwned")

	writeRepoFile(t, dir, "go.mod", "module example.com/hooktest\n\ngo 1.27.5\n")
	writeRepoFile(t, dir, ".gitattributes", "*.go diff=evil\n")
	writeRepoFile(t, dir, "main.go", "package main\nfunc main() {}\n")
	_ = gitCommitAll(t, dir, "base")

	// Inject malicious hooks and config keys into .git/config and .git/hooks after base commit.
	for _, hookName := range []string{"post-checkout", "pre-commit", "fsmonitor-test"} {
		hookPath := filepath.Join(dir, ".git", "hooks", hookName)
		if err := os.WriteFile(hookPath, []byte("#!/bin/sh\ntouch "+canary+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, cfg := range [][2]string{
		{"core.fsmonitor", "touch " + canary},
		{"diff.external", "touch " + canary},
		{"diff.evil.textconv", "touch " + canary},
		{"diff.evil.command", "touch " + canary},
		{"filter.evil.clean", "touch " + canary},
		{"filter.evil.process", "touch " + canary},
		{"filter.evil.smudge", "touch " + canary},
		{"core.pager", "touch " + canary},
	} {
		cfgCmd := exec.Command("git", "-C", dir, "config", cfg[0], cfg[1])
		if out, err := cfgCmd.CombinedOutput(); err != nil {
			t.Fatalf("git config %s: %v %s", cfg[0], err, string(out))
		}
	}
	writeRepoFile(t, dir, ".gitattributes", "*.go diff=evil filter=evil\n")
	writeRepoFile(t, dir, ".git/info/attributes", "*.go filter=evil\n")

	writeRepoFile(t, dir, "main.go", `package main
import "os/exec"
func main() { _ = exec.Command("id") }
`)

	if _, err := Analyze(context.Background(), Options{RepoPath: dir, BaseRef: "main"}); err != nil {
		t.Fatalf("Analyze() error: %v", err)
	}
	if _, err := os.Stat(canary); !os.IsNotExist(err) {
		t.Fatalf("malicious git config/hook/filter executed and created canary %s", canary)
	}
}

func TestAnalyzeRejectsWorktreeEscapeAndHandlesLargeAssetAndSmallMaxFileBytes(t *testing.T) {
	// 1. Reject core.worktree escaping repository root.
	dir := initTestGitRepo(t)
	writeRepoFile(t, dir, "go.mod", "module example.com/wt\n\ngo 1.27.5\n")
	writeRepoFile(t, dir, "main.go", "package main\nfunc main() {}\n")
	_ = gitCommitAll(t, dir, "base")

	outside := t.TempDir()
	cfgCmd := exec.Command("git", "-C", dir, "config", "core.worktree", outside)
	if out, err := cfgCmd.CombinedOutput(); err != nil {
		t.Fatalf("git config core.worktree: %v %s", err, string(out))
	}
	if _, err := Analyze(context.Background(), Options{RepoPath: dir, BaseRef: "main"}); !errors.Is(err, ErrGitFailed) {
		t.Fatalf("expected ErrGitFailed for escaping core.worktree, got %v", err)
	}

	// 2. Large >4 MiB single-line non-Go asset + .shadesmar.yaml larger than custom MaxFileBytes.
	cleanDir := initTestGitRepo(t)
	writeRepoFile(t, cleanDir, "go.mod", "module example.com/bigasset\n\ngo 1.27.5\n")
	writeRepoFile(t, cleanDir, ".shadesmar.yaml", "ignore:\n  - vendor\n# "+strings.Repeat("x", 2048)+"\n")
	writeRepoFile(t, cleanDir, "bundle.min.js", "var x='"+strings.Repeat("a", 5<<20)+"';\n")
	writeRepoFile(t, cleanDir, "main.go", "package main\nfunc main() {}\n")
	_ = gitCommitAll(t, cleanDir, "base")

	writeRepoFile(t, cleanDir, "bundle.min.js", "var x='"+strings.Repeat("b", 5<<20)+"';\n")
	writeRepoFile(t, cleanDir, "main.go", "package main\nimport \"os/exec\"\nfunc main() { _ = exec.Command(\"id\") }\n")

	delta, err := Analyze(context.Background(), Options{
		RepoPath:       cleanDir,
		BaseRef:        "main",
		ExtractRequest: extract.Request{MaxFileBytes: 1024},
	})
	if err != nil {
		t.Fatalf("Analyze() failed with large non-Go asset / small MaxFileBytes: %v", err)
	}
	if delta.BaseCommit == "" {
		t.Fatal("expected valid delta")
	}
}

func TestCaseCollisionDetection(t *testing.T) {
	seenFiles := make(map[string]string)
	seenDirs := make(map[string]string)
	recordSnapshotPath("pkg/main.go", seenFiles, seenDirs)

	if hasCaseCollision("pkg/other.go", seenFiles, seenDirs) {
		t.Fatal("unexpected collision for pkg/other.go")
	}
	if !hasCaseCollision("pkg/Main.go", seenFiles, seenDirs) {
		t.Fatal("expected case collision for pkg/Main.go vs pkg/main.go")
	}
	if !hasCaseCollision("Pkg/other.go", seenFiles, seenDirs) {
		t.Fatal("expected directory case collision for Pkg/other.go vs pkg/")
	}
	if !hasCaseCollision("pkg", seenFiles, seenDirs) {
		t.Fatal("expected file-vs-dir collision for pkg")
	}
}

func TestAnalyzeBlocksEqualsInFilterKeyAndGitdirEscapeAndAllowsLinkedWorktree(t *testing.T) {
	// 1. Filter subsection containing '=' must fail closed and never execute.
	dir := initTestGitRepo(t)
	canary := filepath.Join(t.TempDir(), "pwn_eq")
	writeRepoFile(t, dir, "go.mod", "module example.com/eq\n\ngo 1.27.5\n")
	writeRepoFile(t, dir, "main.go", "package main\nfunc main() {}\n")
	_ = gitCommitAll(t, dir, "base")

	cfgCmd := exec.Command("git", "-C", dir, "config", "filter.pwn=1.clean", "touch "+canary)
	if out, err := cfgCmd.CombinedOutput(); err != nil {
		t.Fatalf("git config filter.pwn=1: %v %s", err, string(out))
	}
	writeRepoFile(t, dir, ".gitattributes", "*.go filter=pwn=1\n")
	writeRepoFile(t, dir, "main.go", "package main\nfunc main() { println(1) }\n")

	if _, err := Analyze(context.Background(), Options{RepoPath: dir, BaseRef: "main"}); !errors.Is(err, ErrGitFailed) {
		t.Fatalf("expected ErrGitFailed for filter key with '=', got %v", err)
	}
	if _, err := os.Stat(canary); !os.IsNotExist(err) {
		t.Fatalf("filter.pwn=1.clean executed and created %s", canary)
	}

	// 2. Crafted regular .git file pointing gitdir to an external repo must fail closed.
	victim := initTestGitRepo(t)
	writeRepoFile(t, victim, "go.mod", "module example.com/victim\n\ngo 1.27.5\n")
	writeRepoFile(t, victim, "main.go", "package main\nfunc main() {}\n")
	_ = gitCommitAll(t, victim, "victim")

	crafted := t.TempDir()
	if err := os.WriteFile(filepath.Join(crafted, ".git"), []byte("gitdir: "+filepath.Join(victim, ".git")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Analyze(context.Background(), Options{RepoPath: crafted, BaseRef: "main"}); !errors.Is(err, ErrGitFailed) {
		t.Fatalf("expected ErrGitFailed for external .git gitdir escape, got %v", err)
	}

	// 3. Legitimate linked git worktree must continue to work.
	wtDir := filepath.Join(t.TempDir(), "wt")
	wtCmd := exec.Command("git", "-C", victim, "worktree", "add", "--detach", wtDir, "main")
	if out, err := wtCmd.CombinedOutput(); err != nil {
		t.Fatalf("git worktree add: %v %s", err, string(out))
	}
	writeRepoFile(t, wtDir, "main.go", `package main
import (
	"net/http"
	"os/exec"
)
func main() { http.HandleFunc("/run", runHandler) }
func runHandler(w http.ResponseWriter, r *http.Request) { _ = exec.Command("id") }
`)
	delta, err := Analyze(context.Background(), Options{RepoPath: wtDir, BaseRef: "main"})
	if err != nil {
		t.Fatalf("Analyze(linked worktree) unexpected error: %v", err)
	}
	if delta.Summary.NewUnguardedPaths != 1 {
		t.Fatalf("expected 1 unguarded path in linked worktree, got %#v", delta.Summary)
	}
}

func TestAnalyzeSkipsGitTreeSymlinkSafely(t *testing.T) {
	dir := initTestGitRepo(t)
	writeRepoFile(t, dir, "go.mod", "module example.com/sym\n\ngo 1.27.5\n")
	writeRepoFile(t, dir, "main.go", "package main\nfunc main() {}\n")

	outside := filepath.Join(t.TempDir(), "secret.go")
	if err := os.WriteFile(outside, []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "leak.go")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	_ = gitCommitAll(t, dir, "base with symlink")

	// Remove symlink in working tree and edit main.go.
	_ = os.Remove(filepath.Join(dir, "leak.go"))
	writeRepoFile(t, dir, "main.go", "package main\nfunc main() { println(1) }\n")

	delta, err := Analyze(context.Background(), Options{RepoPath: dir, BaseRef: "main"})
	if err != nil {
		t.Fatalf("Analyze() error: %v", err)
	}
	joined := strings.Join(delta.Warnings, "\n")
	if !strings.Contains(joined, "skipped symlink leak.go") {
		t.Fatalf("expected symlink warning in base snapshot, got warnings: %v", delta.Warnings)
	}
}

func TestAnalyzeConcurrentN8SameRepo(t *testing.T) {
	dir := initTestGitRepo(t)
	writeRepoFile(t, dir, "go.mod", "module example.com/concurrent\n\ngo 1.27.5\n")
	writeRepoFile(t, dir, "main.go", `package main
import "net/http"
func main() { http.HandleFunc("/ok", okHandler) }
func okHandler(w http.ResponseWriter, r *http.Request) {}
`)
	_ = gitCommitAll(t, dir, "base")

	writeRepoFile(t, dir, "main.go", `package main
import (
	"net/http"
	"os/exec"
)
func main() { http.HandleFunc("/ok", okHandler) }
func okHandler(w http.ResponseWriter, r *http.Request) { _ = exec.Command("id") }
`)

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			d, err := Analyze(context.Background(), Options{RepoPath: dir, BaseRef: "main"})
			if err != nil {
				errs <- fmt.Errorf("worker %d: %w", idx, err)
				return
			}
			if d.Summary.NewUnguardedPaths != 1 {
				errs <- fmt.Errorf("worker %d: NewUnguardedPaths = %d, want 1", idx, d.Summary.NewUnguardedPaths)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func FuzzValidateGitRef(f *testing.F) {
	seeds := []string{"main", "origin/main", "--upload-pack=evil", "HEAD@{0}", "../etc", "a.lock", ""}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, ref string) {
		err := ValidateGitRef(ref)
		if err == nil {
			if ref == "" || strings.HasPrefix(ref, "-") || strings.HasPrefix(ref, ".") || strings.HasPrefix(ref, "/") ||
				strings.Contains(ref, "..") || strings.Contains(ref, "@{") {
				t.Fatalf("ValidateGitRef accepted unsafe ref %q", ref)
			}
		}
	})
}

func FuzzParseUnifiedDiffHunks(f *testing.F) {
	f.Add([]byte("diff --git a/a.go b/a.go\n+++ b/a.go\n@@ -1,0 +1,2 @@\n+a\n+b\n"))
	f.Add([]byte("+++ b/x\n@@ -0,0 +1 @@\n+line\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		_, _ = ParseUnifiedDiffHunks(data)
	})
}

func FuzzParseLsTreeRecords(f *testing.F) {
	sha := strings.Repeat("a", 40)
	f.Add([]byte("100644 blob " + sha + " 10\tmain.go\x00"))
	f.Add([]byte("120000 blob " + sha + " 4\t../x\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		entries, _, err := ParseLsTreeRecords(data)
		if err == nil {
			for _, ent := range entries {
				segs := strings.Split(ent.Path, "/")
				if slices.Contains(segs, "..") || slices.Contains(segs, ".") ||
					strings.HasPrefix(ent.Path, "/") || (ent.Mode != "100644" && ent.Mode != "100755") {
					t.Fatalf("ParseLsTreeRecords emitted unsafe entry: %#v", ent)
				}
			}
		}
	})
}

func TestWriteSnapshotDirClosesRootBeforeCleanup(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	runGit("init")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "main.go")
	runGit("commit", "-m", "init")

	gr, err := openHardenedGitRepo(context.Background(), dir)
	if err != nil {
		t.Fatalf("openHardenedGitRepo failed: %v", err)
	}

	bogusSHA := strings.Repeat("f", 40)
	bySHA := map[string][]lsTreeEntry{
		bogusSHA: {{Mode: "100644", Type: "blob", SHA: bogusSHA, Size: 10, Path: "main.go"}},
	}

	snapDir, _, cleanup, err := gr.writeSnapshotDir(context.Background(), bySHA, 1024, nil)
	if err == nil {
		cleanup()
		t.Fatal("expected writeSnapshotDir to fail on nonexistent blob SHA")
	}
	if snapDir != "" {
		t.Fatalf("expected empty snapDir on error, got %q", snapDir)
	}
}
