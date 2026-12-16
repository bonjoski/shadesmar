package diff

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bonjoski/shadesmar/pkg/graph"
)

func initTestGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(safeGitEnv(),
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	return dir
}

func gitCommitAll(t *testing.T, dir, msg string) string {
	t.Helper()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(safeGitEnv(),
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	runGit("add", "-A")
	runGit("commit", "--no-gpg-sign", "-m", msg)
	return runGit("rev-parse", "HEAD")
}

func writeRepoFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCompareGraphsLineShiftStability(t *testing.T) {
	base := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "surface:http:GET /items:main.go:10", Layer: graph.LayerSurface, Kind: "http_route", Name: "GET /items", File: "main.go", StartLine: 10, EndLine: 10},
			{ID: "middleware:RequireJWT", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireJWT", File: "main.go", StartLine: 9, EndLine: 9, Controls: []string{"auth_jwt"}},
			{ID: "domain:inline:main.go:11", Layer: graph.LayerDomain, Kind: "handler", Name: "inline@main.go:11", File: "main.go", StartLine: 11, EndLine: 15},
			{ID: "sink:sql:database/sql.DB.Query:main.go:13", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSQL, Name: "database/sql.DB.Query", File: "main.go", StartLine: 13, EndLine: 13},
		},
		Edges: []graph.Edge{
			{From: "surface:http:GET /items:main.go:10", To: "middleware:RequireJWT", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT", To: "domain:inline:main.go:11", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
			{From: "domain:inline:main.go:11", To: "sink:sql:database/sql.DB.Query:main.go:13", Kind: graph.EdgeReadsWrites, Controls: []string{"auth_jwt"}},
		},
	}

	// Same graph shifted down by 5 lines (e.g., imports added above).
	head := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "surface:http:GET /items:main.go:15", Layer: graph.LayerSurface, Kind: "http_route", Name: "GET /items", File: "main.go", StartLine: 15, EndLine: 15},
			{ID: "middleware:RequireJWT", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireJWT", File: "main.go", StartLine: 14, EndLine: 14, Controls: []string{"auth_jwt"}},
			{ID: "domain:inline:main.go:16", Layer: graph.LayerDomain, Kind: "handler", Name: "inline@main.go:16", File: "main.go", StartLine: 16, EndLine: 20},
			{ID: "sink:sql:database/sql.DB.Query:main.go:18", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSQL, Name: "database/sql.DB.Query", File: "main.go", StartLine: 18, EndLine: 18},
		},
		Edges: []graph.Edge{
			{From: "surface:http:GET /items:main.go:15", To: "middleware:RequireJWT", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT", To: "domain:inline:main.go:16", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
			{From: "domain:inline:main.go:16", To: "sink:sql:database/sql.DB.Query:main.go:18", Kind: graph.EdgeReadsWrites, Controls: []string{"auth_jwt"}},
		},
	}

	changes := &RepoChanges{
		TouchedLines: map[string][]LineRange{
			"main.go": {{Start: 3, End: 7}},
		},
	}

	delta, err := CompareGraphs(base, head, changes)
	if err != nil {
		t.Fatalf("CompareGraphs() error: %v", err)
	}
	if delta.Summary.AddedNodes != 0 || delta.Summary.RemovedNodes != 0 || delta.Summary.ModifiedNodes != 0 {
		t.Fatalf("expected zero node churn on line shift, got summary=%#v", delta.Summary)
	}
	if delta.Summary.AddedEdges != 0 || delta.Summary.RemovedEdges != 0 || delta.Summary.ModifiedEdges != 0 {
		t.Fatalf("expected zero edge churn on line shift, got summary=%#v", delta.Summary)
	}
	if len(delta.Findings) != 0 {
		t.Fatalf("expected zero trust findings on line shift, got %#v", delta.Findings)
	}
}

func TestCompareGraphsRemovedMiddlewareAndTLSWeakening(t *testing.T) {
	base := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "surface:http:POST /orders:main.go:10", Layer: graph.LayerSurface, Kind: "http_route", Name: "POST /orders", File: "main.go", StartLine: 10},
			{ID: "middleware:RequireJWT", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireJWT", Controls: []string{"auth_jwt"}},
			{ID: "domain:svc.Create", Layer: graph.LayerDomain, Kind: "func", Name: "svc.Create", File: "main.go", StartLine: 20, EndLine: 30},
			{ID: "sink:sql:db.Exec:main.go:25", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSQL, Name: "db.Exec", File: "main.go", StartLine: 25},
			{ID: "sink:tls:tls.Config:main.go:28", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkTLS, Name: "tls.Config", File: "main.go", StartLine: 28, Controls: []string{"tls_strict"}},
		},
		Edges: []graph.Edge{
			{From: "surface:http:POST /orders:main.go:10", To: "middleware:RequireJWT", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT", To: "domain:svc.Create", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
			{From: "domain:svc.Create", To: "sink:sql:db.Exec:main.go:25", Kind: graph.EdgeReadsWrites, Controls: []string{"auth_jwt"}},
			{From: "domain:svc.Create", To: "sink:tls:tls.Config:main.go:28", Kind: graph.EdgeReadsWrites, Controls: []string{"auth_jwt", "tls_strict"}},
		},
	}

	// Head removes RequireJWT and sets InsecureSkipVerify: true, plus adds a second entrypoint to db.Exec.
	head := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "surface:http:POST /orders:main.go:10", Layer: graph.LayerSurface, Kind: "http_route", Name: "POST /orders", File: "main.go", StartLine: 10},
			{ID: "surface:mcp:create_order:main.go:40", Layer: graph.LayerSurface, Kind: "mcp_tool", Name: "create_order", File: "main.go", StartLine: 40},
			{ID: "domain:svc.Create", Layer: graph.LayerDomain, Kind: "func", Name: "svc.Create", File: "main.go", StartLine: 20, EndLine: 30},
			{ID: "sink:sql:db.Exec:main.go:25", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSQL, Name: "db.Exec", File: "main.go", StartLine: 25},
			{ID: "sink:tls:tls.Config:main.go:28", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkTLS, Name: "tls.Config", File: "main.go", StartLine: 28, Metadata: map[string]string{"insecure_skip_verify": "true"}},
		},
		Edges: []graph.Edge{
			{From: "surface:http:POST /orders:main.go:10", To: "domain:svc.Create", Kind: graph.EdgeRoutesTo},
			{From: "surface:mcp:create_order:main.go:40", To: "domain:svc.Create", Kind: graph.EdgeRoutesTo},
			{From: "domain:svc.Create", To: "sink:sql:db.Exec:main.go:25", Kind: graph.EdgeReadsWrites, UnguardedRisk: true},
			{From: "domain:svc.Create", To: "sink:tls:tls.Config:main.go:28", Kind: graph.EdgeReadsWrites, UnguardedRisk: true},
		},
	}

	delta, err := CompareGraphs(base, head, nil)
	if err != nil {
		t.Fatalf("CompareGraphs() error: %v", err)
	}

	kinds := make(map[TrustFindingKind]int)
	for _, f := range delta.Findings {
		kinds[f.Kind]++
	}

	if kinds[FindingRemovedControl] < 2 {
		t.Fatalf("expected removed controls on slice + tls node, got %#v", delta.Findings)
	}
	if kinds[FindingNewUnguardedPath] < 2 {
		t.Fatalf("expected new unguarded paths for POST /orders and mcp create_order, got %#v", delta.Findings)
	}
	if kinds[FindingWeakenedTLS] != 1 {
		t.Fatalf("expected 1 weakened TLS finding, got %#v", delta.Findings)
	}
	if kinds[FindingExpandedBlastRadius] != 2 {
		t.Fatalf("expected 2 expanded blast radius findings (sql + tls sinks), got %#v", delta.Findings)
	}
	if kinds[FindingNewExposedSurface] != 1 {
		t.Fatalf("expected 1 new exposed surface finding, got %#v", delta.Findings)
	}

	// Ensure removed middleware node appears in overlay graph with DiffRemoved.
	var foundRemovedMW bool
	for _, n := range delta.Graph.Nodes {
		if n.ID == "middleware:RequireJWT" && n.DiffState == graph.DiffRemoved {
			foundRemovedMW = true
		}
	}
	if !foundRemovedMW {
		t.Fatalf("expected middleware:RequireJWT marked DiffRemoved in overlay graph")
	}
}

func TestAnalyzeRealGitRepoWorkingAndHeadDiff(t *testing.T) {
	dir := initTestGitRepo(t)
	writeRepoFile(t, dir, "go.mod", "module example.com/demo\n\ngo 1.27.5\n")
	writeRepoFile(t, dir, "main.go", `package main

import (
	"database/sql"
	"net/http"
)

func RequireJWT(next http.HandlerFunc) http.HandlerFunc { return next }

func main() {
	http.HandleFunc("/orders", RequireJWT(createOrder))
}

func createOrder(w http.ResponseWriter, r *http.Request) {
	var db *sql.DB
	_, _ = db.Exec("INSERT INTO orders VALUES (1)")
}
`)
	baseSHA := gitCommitAll(t, dir, "initial guarded route")

	// Modify working tree: remove RequireJWT wrapper and add untracked handler with exec.Command.
	writeRepoFile(t, dir, "main.go", `package main

import (
	"database/sql"
	"net/http"
)

func RequireJWT(next http.HandlerFunc) http.HandlerFunc { return next }

func main() {
	http.HandleFunc("/orders", createOrder)
}

func createOrder(w http.ResponseWriter, r *http.Request) {
	var db *sql.DB
	_, _ = db.Exec("INSERT INTO orders VALUES (1)")
}
`)
	writeRepoFile(t, dir, "admin.go", `package main

import (
	"net/http"
	"os/exec"
)

func registerAdmin() {
	http.HandleFunc("/admin/exec", runCmd)
}

func runCmd(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("sh", "-c", r.URL.RawQuery)
}
`)

	delta, err := Analyze(context.Background(), Options{
		RepoPath: dir,
		BaseRef:  "main",
	})
	if err != nil {
		t.Fatalf("Analyze(working) error: %v", err)
	}
	if delta.BaseCommit != baseSHA || delta.HeadRef != "working" {
		t.Fatalf("unexpected refs: baseCommit=%q headRef=%q", delta.BaseCommit, delta.HeadRef)
	}
	if delta.Summary.RemovedControlsCount < 1 {
		t.Fatalf("expected RemovedControlsCount >= 1 when RequireJWT removed, got %#v", delta.Summary)
	}
	if delta.Summary.NewUnguardedPaths < 2 {
		t.Fatalf("expected NewUnguardedPaths >= 2 (/orders SQL + /admin/exec Exec), got %#v\nfindings=%#v", delta.Summary, delta.Findings)
	}

	var sawMainModified, sawAdminAdded bool
	for _, cf := range delta.ChangedFiles {
		if cf.Path == "main.go" && cf.Status == graph.DiffModified {
			sawMainModified = true
		}
		if cf.Path == "admin.go" && cf.Status == graph.DiffAdded {
			sawAdminAdded = true
		}
	}
	if !sawMainModified || !sawAdminAdded {
		t.Fatalf("unexpected ChangedFiles: %#v", delta.ChangedFiles)
	}

	// Also verify commit-to-commit HeadRef mode.
	headSHA := gitCommitAll(t, dir, "unprotected changes")
	deltaCommits, err := Analyze(context.Background(), Options{
		RepoPath: dir,
		BaseRef:  baseSHA,
		HeadRef:  headSHA,
	})
	if err != nil {
		t.Fatalf("Analyze(commit-vs-commit) error: %v", err)
	}
	if deltaCommits.Summary.NewUnguardedPaths < 2 {
		t.Fatalf("commit-vs-commit expected >=2 unguarded paths, got %#v", deltaCommits.Summary)
	}
}

func TestAnalyzeSubdirectoryInGitRepo(t *testing.T) {
	dir := initTestGitRepo(t)
	writeRepoFile(t, dir, "README.md", "# monorepo\n")
	writeRepoFile(t, dir, "svc/go.mod", "module example.com/sub\n\ngo 1.27.5\n")
	writeRepoFile(t, dir, "svc/main.go", `package main

import "net/http"

func main() {
	http.HandleFunc("/ping", ping)
}

func ping(w http.ResponseWriter, r *http.Request) {}
`)
	_ = gitCommitAll(t, dir, "base monorepo")

	writeRepoFile(t, dir, "svc/main.go", `package main

import (
	"net/http"
	"os/exec"
)

func main() {
	http.HandleFunc("/ping", ping)
}

func ping(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("uname")
}
`)

	subDir := filepath.Join(dir, "svc")
	delta, err := Analyze(context.Background(), Options{
		RepoPath: subDir,
		BaseRef:  "main",
	})
	if err != nil {
		t.Fatalf("Analyze(subdir) error: %v", err)
	}
	if delta.Summary.NewUnguardedPaths != 1 {
		t.Fatalf("expected 1 new unguarded path in subdir, got %#v", delta.Summary)
	}
	if !slices.ContainsFunc(delta.ChangedFiles, func(cf ChangedFile) bool {
		return cf.Path == "main.go" && cf.Status == graph.DiffModified
	}) {
		t.Fatalf("expected relative path main.go in ChangedFiles, got %#v", delta.ChangedFiles)
	}
}

func TestCompareGraphsDetectsNewPathToAlreadyUnguardedSinkAndMaskedControl(t *testing.T) {
	// Regression test for:
	// 1. New/newly-unguarded edge to a sink already reached unguarded by a sibling path in the same slice.
	// 2. Removed guard node masked by another branch carrying the same control badge name.
	base := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "surface:http:POST /orders:main.go:10", Layer: graph.LayerSurface, Kind: "http_route", Name: "POST /orders", File: "main.go", StartLine: 10},
			{ID: "middleware:RequireJWT", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireJWT", Controls: []string{"auth_jwt"}},
			{ID: "domain:orderEntry", Layer: graph.LayerDomain, Kind: "func", Name: "orderEntry"},
			{ID: "domain:readPath", Layer: graph.LayerDomain, Kind: "func", Name: "readPath"},
			{ID: "domain:ValidateAdmin", Layer: graph.LayerDomain, Kind: "func", Name: "ValidateAdmin", Controls: []string{"auth_rbac"}},
			{ID: "domain:adminPath", Layer: graph.LayerDomain, Kind: "func", Name: "adminPath"},
			{ID: "domain:ValidatePayload", Layer: graph.LayerDomain, Kind: "func", Name: "ValidatePayload", Controls: []string{"input_validation"}},
			{ID: "domain:ValidateHeader", Layer: graph.LayerDomain, Kind: "func", Name: "ValidateHeader", Controls: []string{"input_validation"}},
			{ID: "sink:sql:db.Exec:main.go:50", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSQL, Name: "db.Exec", File: "main.go", StartLine: 50},
			{ID: "sink:fs:os.Open:main.go:70", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkFS, Name: "os.Open", File: "main.go", StartLine: 70},
		},
		Edges: []graph.Edge{
			{From: "surface:http:POST /orders:main.go:10", To: "domain:orderEntry", Kind: graph.EdgeRoutesTo},
			// Unauthenticated/unguarded readPath -> db.Exec in base (no RequireJWT on orderEntry).
			{From: "domain:orderEntry", To: "domain:readPath", Kind: graph.EdgeCalls},
			{From: "domain:readPath", To: "sink:sql:db.Exec:main.go:50", Kind: graph.EdgeReadsWrites, UnguardedRisk: true},
			// Guarded adminPath -> db.Exec in base via ValidateAdmin.
			{From: "domain:orderEntry", To: "domain:ValidateAdmin", Kind: graph.EdgeCalls, Controls: []string{"auth_rbac"}},
			{From: "domain:ValidateAdmin", To: "domain:adminPath", Kind: graph.EdgeCalls, Controls: []string{"auth_rbac"}},
			{From: "domain:adminPath", To: "sink:sql:db.Exec:main.go:50", Kind: graph.EdgeReadsWrites, Controls: []string{"auth_rbac"}},
			// Guarded payload & header branches both using input_validation badge.
			{From: "domain:orderEntry", To: "domain:ValidatePayload", Kind: graph.EdgeCalls, Controls: []string{"input_validation"}},
			{From: "domain:ValidatePayload", To: "sink:sql:db.Exec:main.go:50", Kind: graph.EdgeReadsWrites, Controls: []string{"input_validation"}},
			{From: "domain:orderEntry", To: "middleware:RequireJWT", Kind: graph.EdgeCalls, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT", To: "domain:ValidateHeader", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt", "input_validation"}},
			{From: "domain:ValidateHeader", To: "sink:fs:os.Open:main.go:70", Kind: graph.EdgeReadsWrites, Controls: []string{"auth_jwt", "input_validation"}},
		},
	}

	// Head removes ValidateAdmin (exposing adminPath -> db.Exec unguarded) and removes ValidatePayload
	// while ValidateHeader still keeps "input_validation" in the slice.
	head := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "surface:http:POST /orders:main.go:10", Layer: graph.LayerSurface, Kind: "http_route", Name: "POST /orders", File: "main.go", StartLine: 10},
			{ID: "middleware:RequireJWT", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireJWT", Controls: []string{"auth_jwt"}},
			{ID: "domain:orderEntry", Layer: graph.LayerDomain, Kind: "func", Name: "orderEntry"},
			{ID: "domain:readPath", Layer: graph.LayerDomain, Kind: "func", Name: "readPath"},
			{ID: "domain:adminPath", Layer: graph.LayerDomain, Kind: "func", Name: "adminPath"},
			{ID: "domain:ValidateHeader", Layer: graph.LayerDomain, Kind: "func", Name: "ValidateHeader", Controls: []string{"input_validation"}},
			{ID: "sink:sql:db.Exec:main.go:50", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSQL, Name: "db.Exec", File: "main.go", StartLine: 50},
			{ID: "sink:fs:os.Open:main.go:70", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkFS, Name: "os.Open", File: "main.go", StartLine: 70},
		},
		Edges: []graph.Edge{
			{From: "surface:http:POST /orders:main.go:10", To: "domain:orderEntry", Kind: graph.EdgeRoutesTo},
			{From: "domain:orderEntry", To: "domain:readPath", Kind: graph.EdgeCalls},
			{From: "domain:readPath", To: "sink:sql:db.Exec:main.go:50", Kind: graph.EdgeReadsWrites, UnguardedRisk: true},
			{From: "domain:orderEntry", To: "domain:adminPath", Kind: graph.EdgeCalls},
			{From: "domain:adminPath", To: "sink:sql:db.Exec:main.go:50", Kind: graph.EdgeReadsWrites, UnguardedRisk: true},
			{From: "domain:orderEntry", To: "middleware:RequireJWT", Kind: graph.EdgeCalls, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT", To: "domain:ValidateHeader", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt", "input_validation"}},
			{From: "domain:ValidateHeader", To: "sink:fs:os.Open:main.go:70", Kind: graph.EdgeReadsWrites, Controls: []string{"auth_jwt", "input_validation"}},
		},
	}

	delta, err := CompareGraphs(base, head, nil)
	if err != nil {
		t.Fatalf("CompareGraphs() error: %v", err)
	}
	if delta.Summary.NewUnguardedPaths != 1 {
		t.Fatalf("NewUnguardedPaths = %d, want 1 (adminPath->db.Exec); findings=%#v", delta.Summary.NewUnguardedPaths, delta.Findings)
	}
	if delta.Summary.RemovedControlsCount < 2 {
		t.Fatalf("RemovedControlsCount = %d, want >= 2 (ValidateAdmin + ValidatePayload); findings=%#v", delta.Summary.RemovedControlsCount, delta.Findings)
	}
}

func TestCompareGraphsDisambiguatesIdenticalSinksByCaller(t *testing.T) {
	base := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "domain:fnA", Layer: graph.LayerDomain, Kind: "func", Name: "fnA"},
			{ID: "domain:fnB", Layer: graph.LayerDomain, Kind: "func", Name: "fnB"},
			{ID: "sink:sql:db.Exec:main.go:10", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSQL, Name: "db.Exec", File: "main.go", StartLine: 10},
			{ID: "sink:sql:db.Exec:main.go:50", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSQL, Name: "db.Exec", File: "main.go", StartLine: 50},
		},
		Edges: []graph.Edge{
			{From: "domain:fnA", To: "sink:sql:db.Exec:main.go:10", Kind: graph.EdgeReadsWrites, UnguardedRisk: true},
			{From: "domain:fnB", To: "sink:sql:db.Exec:main.go:50", Kind: graph.EdgeReadsWrites, UnguardedRisk: true},
		},
	}

	// Delete fnA's sink@10 and shift fnB's sink from line 50 up to line 12 (closer to 10 than 50!).
	head := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "domain:fnA", Layer: graph.LayerDomain, Kind: "func", Name: "fnA"},
			{ID: "domain:fnB", Layer: graph.LayerDomain, Kind: "func", Name: "fnB"},
			{ID: "sink:sql:db.Exec:main.go:12", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSQL, Name: "db.Exec", File: "main.go", StartLine: 12},
		},
		Edges: []graph.Edge{
			{From: "domain:fnB", To: "sink:sql:db.Exec:main.go:12", Kind: graph.EdgeReadsWrites, UnguardedRisk: true},
		},
	}

	delta, err := CompareGraphs(base, head, nil)
	if err != nil {
		t.Fatalf("CompareGraphs() error: %v", err)
	}
	if len(delta.RemovedNodes) != 1 || delta.RemovedNodes[0].ID != "sink:sql:db.Exec:main.go:10" {
		t.Fatalf("expected fnA sink@10 removed and fnB sink@50 matched to @12; got removed=%#v", delta.RemovedNodes)
	}
	if delta.Summary.AddedEdges != 0 || delta.Summary.RemovedEdges != 1 {
		t.Fatalf("expected 0 added edges and 1 removed edge (fnA), got summary=%#v", delta.Summary)
	}
}

func TestCompareGraphsDeterministicWithShiftedCallersAndIdenticalSinks(t *testing.T) {
	base := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "surface:http:GET /a:main.go:10", Layer: graph.LayerSurface, Kind: "http_route", Name: "GET /a", File: "main.go", StartLine: 10},
			{ID: "surface:http:GET /b:main.go:40", Layer: graph.LayerSurface, Kind: "http_route", Name: "GET /b", File: "main.go", StartLine: 40},
			{ID: "domain:inline:main.go:11", Layer: graph.LayerDomain, Kind: "handler", Name: "inline@main.go:11", File: "main.go", StartLine: 11, EndLine: 15},
			{ID: "domain:inline:main.go:41", Layer: graph.LayerDomain, Kind: "handler", Name: "inline@main.go:41", File: "main.go", StartLine: 41, EndLine: 45},
			{ID: "sink:sql:db.Exec:main.go:13", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSQL, Name: "db.Exec", File: "main.go", StartLine: 13},
			{ID: "sink:sql:db.Exec:main.go:43", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSQL, Name: "db.Exec", File: "main.go", StartLine: 43},
		},
		Edges: []graph.Edge{
			{From: "surface:http:GET /a:main.go:10", To: "domain:inline:main.go:11", Kind: graph.EdgeRoutesTo},
			{From: "domain:inline:main.go:11", To: "sink:sql:db.Exec:main.go:13", Kind: graph.EdgeReadsWrites, UnguardedRisk: true},
			{From: "surface:http:GET /b:main.go:40", To: "domain:inline:main.go:41", Kind: graph.EdgeRoutesTo},
			{From: "domain:inline:main.go:41", To: "sink:sql:db.Exec:main.go:43", Kind: graph.EdgeReadsWrites, UnguardedRisk: true},
		},
	}

	// Delete GET /a + its sink, and shift GET /b up to lines 10..15.
	head := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "surface:http:GET /b:main.go:10", Layer: graph.LayerSurface, Kind: "http_route", Name: "GET /b", File: "main.go", StartLine: 10},
			{ID: "domain:inline:main.go:11", Layer: graph.LayerDomain, Kind: "handler", Name: "inline@main.go:11", File: "main.go", StartLine: 11, EndLine: 15},
			{ID: "sink:sql:db.Exec:main.go:13", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSQL, Name: "db.Exec", File: "main.go", StartLine: 13},
		},
		Edges: []graph.Edge{
			{From: "surface:http:GET /b:main.go:10", To: "domain:inline:main.go:11", Kind: graph.EdgeRoutesTo},
			{From: "domain:inline:main.go:11", To: "sink:sql:db.Exec:main.go:13", Kind: graph.EdgeReadsWrites, UnguardedRisk: true},
		},
	}

	for iter := 0; iter < 15; iter++ {
		delta, err := CompareGraphs(base, head, nil)
		if err != nil {
			t.Fatalf("iter %d CompareGraphs() error: %v", iter, err)
		}
		if delta.Summary.AddedNodes != 0 || delta.Summary.RemovedNodes != 3 {
			t.Fatalf("iter %d unexpected churn: summary=%#v", iter, delta.Summary)
		}
		if delta.Summary.NewUnguardedPaths != 0 {
			t.Fatalf("iter %d unexpected NewUnguardedPaths=%d", iter, delta.Summary.NewUnguardedPaths)
		}
	}
}

func TestCompareGraphsDetectsPerEdgeControlLossAcrossSiblingGuards(t *testing.T) {
	base := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "surface:http:POST /bill:main.go:10", Layer: graph.LayerSurface, Kind: "http_route", Name: "POST /bill", File: "main.go", StartLine: 10},
			{ID: "middleware:RequireJWT", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireJWT", Controls: []string{"auth_jwt"}},
			{ID: "domain:billEntry", Layer: graph.LayerDomain, Kind: "func", Name: "billEntry"},
			{ID: "domain:ValidateAdmin", Layer: graph.LayerDomain, Kind: "func", Name: "ValidateAdmin", Controls: []string{"auth_rbac"}},
			{ID: "domain:ValidateBilling", Layer: graph.LayerDomain, Kind: "func", Name: "ValidateBilling", Controls: []string{"auth_rbac"}},
			{ID: "domain:logAudit", Layer: graph.LayerDomain, Kind: "func", Name: "logAudit"},
			{ID: "sink:sql:db.Exec:main.go:40", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSQL, Name: "db.Exec", File: "main.go", StartLine: 40},
		},
		Edges: []graph.Edge{
			{From: "surface:http:POST /bill:main.go:10", To: "middleware:RequireJWT", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT", To: "domain:billEntry", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
			{From: "domain:billEntry", To: "domain:ValidateAdmin", Kind: graph.EdgeCalls},
			{From: "domain:ValidateAdmin", To: "domain:logAudit", Kind: graph.EdgeCalls},
			{From: "domain:billEntry", To: "domain:ValidateBilling", Kind: graph.EdgeCalls},
			{From: "domain:ValidateBilling", To: "sink:sql:db.Exec:main.go:40", Kind: graph.EdgeReadsWrites},
		},
	}

	// Head keeps ValidateAdmin on logAudit AND keeps ValidateBilling in slice on a harmless branch,
	// while bypassing ValidateBilling directly to db.Exec (so db.Exec stays guarded by auth_jwt
	// while losing auth_rbac on the edge to db.Exec).
	head := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "surface:http:POST /bill:main.go:10", Layer: graph.LayerSurface, Kind: "http_route", Name: "POST /bill", File: "main.go", StartLine: 10},
			{ID: "middleware:RequireJWT", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireJWT", Controls: []string{"auth_jwt"}},
			{ID: "domain:billEntry", Layer: graph.LayerDomain, Kind: "func", Name: "billEntry"},
			{ID: "domain:ValidateAdmin", Layer: graph.LayerDomain, Kind: "func", Name: "ValidateAdmin", Controls: []string{"auth_rbac"}},
			{ID: "domain:ValidateBilling", Layer: graph.LayerDomain, Kind: "func", Name: "ValidateBilling", Controls: []string{"auth_rbac"}},
			{ID: "domain:logAudit", Layer: graph.LayerDomain, Kind: "func", Name: "logAudit"},
			{ID: "sink:sql:db.Exec:main.go:40", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSQL, Name: "db.Exec", File: "main.go", StartLine: 40},
		},
		Edges: []graph.Edge{
			{From: "surface:http:POST /bill:main.go:10", To: "middleware:RequireJWT", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT", To: "domain:billEntry", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
			{From: "domain:billEntry", To: "domain:ValidateAdmin", Kind: graph.EdgeCalls},
			{From: "domain:ValidateAdmin", To: "domain:logAudit", Kind: graph.EdgeCalls},
			{From: "domain:billEntry", To: "domain:ValidateBilling", Kind: graph.EdgeCalls},
			{From: "domain:ValidateBilling", To: "domain:logAudit", Kind: graph.EdgeCalls},
			{From: "domain:billEntry", To: "sink:sql:db.Exec:main.go:40", Kind: graph.EdgeReadsWrites},
		},
	}

	delta, err := CompareGraphs(base, head, nil)
	if err != nil {
		t.Fatalf("CompareGraphs() error: %v", err)
	}
	if delta.Summary.RemovedControlsCount < 1 {
		t.Fatalf("expected RemovedControlsCount >= 1 when auth_rbac bypassed on sink edge, got summary=%#v findings=%#v",
			delta.Summary, delta.Findings)
	}
}

func TestDeltaGraphFilterByTrustTier(t *testing.T) {
	base := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "surface:http:GET /ok", Layer: graph.LayerSurface, Kind: "http_route", Name: "GET /ok"},
		},
		Edges: []graph.Edge{},
	}
	head := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "surface:http:GET /ok", Layer: graph.LayerSurface, Kind: "http_route", Name: "GET /ok"},
			{ID: "surface:cli:sync", Layer: graph.LayerSurface, Kind: "cli_cmd", Name: "sync"},
			{ID: "sink:exec:cli", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkExec, Name: "os/exec.Command"},
		},
		Edges: []graph.Edge{
			{From: "surface:cli:sync", To: "sink:exec:cli", Kind: graph.EdgeReadsWrites, UnguardedRisk: true},
		},
	}

	delta, err := CompareGraphs(base, head, nil)
	if err != nil {
		t.Fatalf("CompareGraphs: %v", err)
	}
	if delta.Summary.NewUnguardedPaths != 1 {
		t.Fatalf("expected 1 unguarded CLI path in unfiltered diff, got %#v", delta.Summary)
	}

	netDelta, err := delta.FilterByTrustTier(graph.TrustTierNetwork)
	if err != nil {
		t.Fatalf("FilterByTrustTier(network): %v", err)
	}
	if netDelta.Summary.NewUnguardedPaths != 0 || len(netDelta.Findings) != 0 {
		t.Fatalf("expected 0 network findings when only CLI path added, got summary=%#v findings=%#v",
			netDelta.Summary, netDelta.Findings)
	}

	cliDelta, err := delta.FilterByTrustTier(graph.TrustTierCLI)
	if err != nil {
		t.Fatalf("FilterByTrustTier(cli): %v", err)
	}
	if cliDelta.Summary.NewUnguardedPaths != 1 || len(cliDelta.Findings) < 1 {
		t.Fatalf("expected CLI findings preserved under TrustTierCLI, got summary=%#v findings=%#v",
			cliDelta.Summary, cliDelta.Findings)
	}
}

func TestCompareGraphsScopedMiddlewareLineShiftAndAntiSteal(t *testing.T) {
	// 1. Multi-middleware line shift across two routes sharing the same middleware names
	// must produce zero node/edge churn or trust findings.
	base := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "surface:http:GET /a:main.go:10", Layer: graph.LayerSurface, Kind: "http_route", Name: "GET /a", File: "main.go", StartLine: 10},
			{ID: "surface:http:GET /b:main.go:20", Layer: graph.LayerSurface, Kind: "http_route", Name: "GET /b", File: "main.go", StartLine: 20},
			{ID: "middleware:RequireJWT@surface:http:GET /a:main.go:10", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireJWT", File: "main.go", StartLine: 5, Controls: []string{"auth_jwt"}},
			{ID: "middleware:AuditMW@surface:http:GET /a:main.go:10", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "AuditMW", File: "main.go", StartLine: 5},
			{ID: "middleware:RequireJWT@surface:http:GET /b:main.go:20", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireJWT", File: "main.go", StartLine: 5, Controls: []string{"auth_jwt"}},
			{ID: "middleware:AuditMW@surface:http:GET /b:main.go:20", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "AuditMW", File: "main.go", StartLine: 5},
			{ID: "domain:handleA", Layer: graph.LayerDomain, Kind: "func", Name: "handleA", File: "main.go", StartLine: 30},
			{ID: "domain:handleB", Layer: graph.LayerDomain, Kind: "func", Name: "handleB", File: "main.go", StartLine: 35},
		},
		Edges: []graph.Edge{
			{From: "surface:http:GET /a:main.go:10", To: "middleware:RequireJWT@surface:http:GET /a:main.go:10", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT@surface:http:GET /a:main.go:10", To: "middleware:AuditMW@surface:http:GET /a:main.go:10", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:AuditMW@surface:http:GET /a:main.go:10", To: "domain:handleA", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
			{From: "surface:http:GET /b:main.go:20", To: "middleware:RequireJWT@surface:http:GET /b:main.go:20", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT@surface:http:GET /b:main.go:20", To: "middleware:AuditMW@surface:http:GET /b:main.go:20", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:AuditMW@surface:http:GET /b:main.go:20", To: "domain:handleB", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
		},
	}

	headShifted := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "surface:http:GET /a:main.go:15", Layer: graph.LayerSurface, Kind: "http_route", Name: "GET /a", File: "main.go", StartLine: 15},
			{ID: "surface:http:GET /b:main.go:25", Layer: graph.LayerSurface, Kind: "http_route", Name: "GET /b", File: "main.go", StartLine: 25},
			{ID: "middleware:RequireJWT@surface:http:GET /a:main.go:15", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireJWT", File: "main.go", StartLine: 10, Controls: []string{"auth_jwt"}},
			{ID: "middleware:AuditMW@surface:http:GET /a:main.go:15", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "AuditMW", File: "main.go", StartLine: 10},
			{ID: "middleware:RequireJWT@surface:http:GET /b:main.go:25", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireJWT", File: "main.go", StartLine: 10, Controls: []string{"auth_jwt"}},
			{ID: "middleware:AuditMW@surface:http:GET /b:main.go:25", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "AuditMW", File: "main.go", StartLine: 10},
			{ID: "domain:handleA", Layer: graph.LayerDomain, Kind: "func", Name: "handleA", File: "main.go", StartLine: 35},
			{ID: "domain:handleB", Layer: graph.LayerDomain, Kind: "func", Name: "handleB", File: "main.go", StartLine: 40},
		},
		Edges: []graph.Edge{
			{From: "surface:http:GET /a:main.go:15", To: "middleware:RequireJWT@surface:http:GET /a:main.go:15", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT@surface:http:GET /a:main.go:15", To: "middleware:AuditMW@surface:http:GET /a:main.go:15", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:AuditMW@surface:http:GET /a:main.go:15", To: "domain:handleA", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
			{From: "surface:http:GET /b:main.go:25", To: "middleware:RequireJWT@surface:http:GET /b:main.go:25", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT@surface:http:GET /b:main.go:25", To: "middleware:AuditMW@surface:http:GET /b:main.go:25", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:AuditMW@surface:http:GET /b:main.go:25", To: "domain:handleB", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
		},
	}

	shiftDelta, err := CompareGraphs(base, headShifted, nil)
	if err != nil {
		t.Fatalf("CompareGraphs(shifted): %v", err)
	}
	if shiftDelta.Summary.AddedNodes != 0 || shiftDelta.Summary.RemovedNodes != 0 ||
		shiftDelta.Summary.AddedEdges != 0 || shiftDelta.Summary.RemovedEdges != 0 || len(shiftDelta.Findings) != 0 {
		t.Fatalf("expected zero churn on shifted scoped middleware chains, got summary=%#v findings=%#v",
			shiftDelta.Summary, shiftDelta.Findings)
	}

	// 2. Removing RequireJWT from GET /a while adding GET /c with RequireJWT must NOT steal
	// GET /c's middleware to mask GET /a's removed control.
	headRemovedAAddedC := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "surface:http:GET /a:main.go:10", Layer: graph.LayerSurface, Kind: "http_route", Name: "GET /a", File: "main.go", StartLine: 10},
			{ID: "surface:http:GET /b:main.go:20", Layer: graph.LayerSurface, Kind: "http_route", Name: "GET /b", File: "main.go", StartLine: 20},
			{ID: "surface:http:GET /c:main.go:25", Layer: graph.LayerSurface, Kind: "http_route", Name: "GET /c", File: "main.go", StartLine: 25},
			{ID: "middleware:RequireJWT@surface:http:GET /b:main.go:20", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireJWT", File: "main.go", StartLine: 5, Controls: []string{"auth_jwt"}},
			{ID: "middleware:AuditMW@surface:http:GET /b:main.go:20", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "AuditMW", File: "main.go", StartLine: 5},
			{ID: "middleware:RequireJWT@surface:http:GET /c:main.go:25", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireJWT", File: "main.go", StartLine: 25, Controls: []string{"auth_jwt"}},
			{ID: "domain:handleA", Layer: graph.LayerDomain, Kind: "func", Name: "handleA", File: "main.go", StartLine: 30},
			{ID: "domain:handleB", Layer: graph.LayerDomain, Kind: "func", Name: "handleB", File: "main.go", StartLine: 35},
			{ID: "sink:exec:cmd:main.go:31", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkExec, Name: "os/exec.Command", File: "main.go", StartLine: 31},
		},
		Edges: []graph.Edge{
			{From: "surface:http:GET /a:main.go:10", To: "domain:handleA", Kind: graph.EdgeRoutesTo},
			{From: "domain:handleA", To: "sink:exec:cmd:main.go:31", Kind: graph.EdgeReadsWrites, UnguardedRisk: true},
			{From: "surface:http:GET /b:main.go:20", To: "middleware:RequireJWT@surface:http:GET /b:main.go:20", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT@surface:http:GET /b:main.go:20", To: "middleware:AuditMW@surface:http:GET /b:main.go:20", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:AuditMW@surface:http:GET /b:main.go:20", To: "domain:handleB", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
			{From: "surface:http:GET /c:main.go:25", To: "middleware:RequireJWT@surface:http:GET /c:main.go:25", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT@surface:http:GET /c:main.go:25", To: "domain:handleB", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
		},
	}

	stealDelta, err := CompareGraphs(base, headRemovedAAddedC, nil)
	if err != nil {
		t.Fatalf("CompareGraphs(anti-steal): %v", err)
	}
	if stealDelta.Summary.RemovedControlsCount < 1 || stealDelta.Summary.NewUnguardedPaths < 1 {
		t.Fatalf("expected RemovedControlsCount >= 1 and NewUnguardedPaths >= 1, got summary=%#v findings=%#v",
			stealDelta.Summary, stealDelta.Findings)
	}

	// 3. Deleting GET /a while adding brand-new POST /d with RequireJWT must NOT match
	// RequireJWT@/a to RequireJWT@/d (GET /a's guard must remain RemovedNodes).
	headDeletedAAddedD := &graph.ArchGraph{
		Nodes: []graph.Node{
			{ID: "surface:http:GET /b:main.go:20", Layer: graph.LayerSurface, Kind: "http_route", Name: "GET /b", File: "main.go", StartLine: 20},
			{ID: "surface:http:POST /d:main.go:28", Layer: graph.LayerSurface, Kind: "http_route", Name: "POST /d", File: "main.go", StartLine: 28},
			{ID: "middleware:RequireJWT@surface:http:GET /b:main.go:20", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireJWT", File: "main.go", StartLine: 5, Controls: []string{"auth_jwt"}},
			{ID: "middleware:AuditMW@surface:http:GET /b:main.go:20", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "AuditMW", File: "main.go", StartLine: 5},
			{ID: "middleware:RequireJWT@surface:http:POST /d:main.go:28", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireJWT", File: "main.go", StartLine: 28, Controls: []string{"auth_jwt"}},
			{ID: "domain:handleB", Layer: graph.LayerDomain, Kind: "func", Name: "handleB", File: "main.go", StartLine: 35},
		},
		Edges: []graph.Edge{
			{From: "surface:http:GET /b:main.go:20", To: "middleware:RequireJWT@surface:http:GET /b:main.go:20", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT@surface:http:GET /b:main.go:20", To: "middleware:AuditMW@surface:http:GET /b:main.go:20", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:AuditMW@surface:http:GET /b:main.go:20", To: "domain:handleB", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
			{From: "surface:http:POST /d:main.go:28", To: "middleware:RequireJWT@surface:http:POST /d:main.go:28", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT@surface:http:POST /d:main.go:28", To: "domain:handleB", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
		},
	}

	delDelta, err := CompareGraphs(base, headDeletedAAddedD, nil)
	if err != nil {
		t.Fatalf("CompareGraphs(deleted-vs-added): %v", err)
	}
	var sawRemovedRequireJWTOnA, sawAddedRequireJWTOnD bool
	for _, rn := range delDelta.RemovedNodes {
		if rn.ID == "middleware:RequireJWT@surface:http:GET /a:main.go:10" {
			sawRemovedRequireJWTOnA = true
		}
	}
	for _, hn := range delDelta.Graph.Nodes {
		if hn.ID == "middleware:RequireJWT@surface:http:POST /d:main.go:28" && hn.DiffState == graph.DiffAdded {
			sawAddedRequireJWTOnD = true
		}
	}
	if !sawRemovedRequireJWTOnA || !sawAddedRequireJWTOnD {
		t.Fatalf("expected RequireJWT@/a removed and RequireJWT@/d added (zero cross-route stealing), removed=%v nodes=%v",
			delDelta.RemovedNodes, delDelta.Graph.Nodes)
	}
}
