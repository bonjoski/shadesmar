package golang_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bonjoski/shadesmar/pkg/extract"
	"github.com/bonjoski/shadesmar/pkg/extract/golang"
	"github.com/bonjoski/shadesmar/pkg/graph"
)

func writeFixtureFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runExtract(t *testing.T, dir string, req extract.Request) *graph.ArchGraph {
	t.Helper()
	reg := extract.NewRegistry()
	if err := reg.Register(golang.New()); err != nil {
		t.Fatal(err)
	}
	g, err := reg.RunAll(context.Background(), dir, req)
	if err != nil {
		t.Fatalf("RunAll() error: %v", err)
	}
	return g
}

func TestExtractHTTPMiddlewareDomainAndSinks(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/svc\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "router/router.go", `package router

import "net/http"

type Router struct{}

func (r *Router) Use(mw func(http.Handler) http.Handler) {}
func (r *Router) Route(prefix string, fn func(*Router)) { fn(r) }
func (r *Router) Post(pattern string, h http.HandlerFunc) {}
`)
	writeFixtureFile(t, dir, "main.go", `package main

import (
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"os/exec"
	"strings"

	"example.com/svc/router"
)

func RequireJWT(next http.Handler) http.Handler { return next }
func RequireAuth(next http.HandlerFunc) http.HandlerFunc { return next }

func setup(r *router.Router, db *sql.DB) {
	r.Route("/api", func(sub *router.Router) {
		sub.Use(RequireJWT)
		sub.Post("/orders", func(w http.ResponseWriter, req *http.Request) {
			createOrder(db)
		})
	})
	http.HandleFunc("/admin", RequireAuth(runAdminTask))
}

func createOrder(db *sql.DB) {
	slog.Info(strings.TrimSpace(fmt.Sprintf("creating %s", "order")))
	_, _ = db.Exec("INSERT INTO orders VALUES (1)")
}

func runAdminTask(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("sh", "-c", "id")
}
`)

	g := runExtract(t, dir, extract.Request{})

	var hasPostOrders, hasAdminRoute, hasJWT, hasSQL, hasExec bool
	for _, n := range g.Nodes {
		switch {
		case n.Layer == graph.LayerSurface && n.Name == "POST /api/orders":
			hasPostOrders = true
		case n.Layer == graph.LayerSurface && n.Name == "/admin":
			hasAdminRoute = true
		case n.Layer == graph.LayerMiddleware && n.Name == "RequireJWT" && slices.Contains(n.Controls, "auth_jwt"):
			hasJWT = true
		case n.Layer == graph.LayerSink && n.SinkClass == graph.SinkSQL:
			hasSQL = true
		case n.Layer == graph.LayerSink && n.SinkClass == graph.SinkExec:
			hasExec = true
		case strings.Contains(n.Name, "fmt.") || strings.Contains(n.Name, "slog.") || strings.Contains(n.Name, "strings."):
			t.Fatalf("unexpected stdlib noise node emitted: %#v", n)
		}
	}
	if !hasPostOrders || !hasAdminRoute || !hasJWT || !hasSQL || !hasExec {
		t.Fatalf("missing expected nodes: post=%t admin=%t jwt=%t sql=%t exec=%t\nnodes=%#v",
			hasPostOrders, hasAdminRoute, hasJWT, hasSQL, hasExec, g.Nodes)
	}

	// Verify SQL sink edge is guarded by auth_jwt (UnguardedRisk=false).
	for _, e := range g.Edges {
		if strings.HasPrefix(e.To, "sink:sql:") && e.UnguardedRisk {
			t.Fatalf("expected guarded SQL edge, got unguarded: %#v", e)
		}
	}
}

func TestExtractCLIFSMCPSSRFAndTLS(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/cli\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "cobra/cobra.go", `package cobra

type Command struct {
	Use  string
	RunE func(cmd *Command, args []string) error
}
`)
	writeFixtureFile(t, dir, "mcp/mcp.go", `package mcp

type Server struct{}
func (s *Server) AddTool(name string, fn func(string)) {}
`)
	writeFixtureFile(t, dir, "main.go", `package main

import (
	"crypto/tls"
	"flag"
	"net/http"
	"os"
	"os/exec"

	"example.com/cli/cobra"
	"example.com/cli/mcp"
)

func buildCLI(s *mcp.Server) {
	_ = &cobra.Command{
		Use:  "sync",
		RunE: runSync,
	}
	s.AddTool("fetch_url", fetchTool)
}

func runSync(cmd *cobra.Command, args []string) error {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	_ = fs.Parse(args)
	root, _ := os.OpenRoot(".")
	if root != nil {
		defer root.Close()
		_, _ = root.Open("state.json")
	}
	_ = os.Getenv("API_TOKEN")
	_ = exec.Command("uname")
	return nil
}

func fetchTool(raw string) {
	_ = &tls.Config{InsecureSkipVerify: true}
	_, _ = http.Get(raw)
}
`)

	g := runExtract(t, dir, extract.Request{})

	var hasCLI, hasMCP, hasFS, hasSecret, hasSSRF, hasTLS bool
	var fsGuardedByOpenRoot, execUnguarded, tlsInsecure bool
	for _, n := range g.Nodes {
		switch {
		case n.Kind == "cli_cmd" && n.Name == "sync":
			hasCLI = true
		case n.Kind == "mcp_tool" && n.Name == "fetch_url":
			hasMCP = true
		case n.Layer == graph.LayerSink && n.SinkClass == graph.SinkFS:
			hasFS = true
			if slices.Contains(n.Controls, "open_root") {
				fsGuardedByOpenRoot = true
			}
		case n.Layer == graph.LayerSink && n.SinkClass == graph.SinkSecret:
			hasSecret = true
		case n.Layer == graph.LayerSink && n.SinkClass == graph.SinkSSRF:
			hasSSRF = true
		case n.Layer == graph.LayerSink && n.SinkClass == graph.SinkTLS:
			hasTLS = true
			if n.Metadata["insecure_skip_verify"] == "true" {
				tlsInsecure = true
			}
		}
	}
	for _, e := range g.Edges {
		if strings.HasPrefix(e.To, "sink:exec:") && e.UnguardedRisk {
			execUnguarded = true
		}
	}

	if !hasCLI || !hasMCP || !hasFS || !hasSecret || !hasSSRF || !hasTLS {
		t.Fatalf("missing expected sinks/surfaces: cli=%t mcp=%t fs=%t secret=%t ssrf=%t tls=%t",
			hasCLI, hasMCP, hasFS, hasSecret, hasSSRF, hasTLS)
	}
	if !fsGuardedByOpenRoot {
		t.Fatal("expected os.Root fs sink to carry open_root control")
	}
	if !execUnguarded {
		t.Fatal("expected os/exec sink edge in runSync not to inherit open_root and remain unguarded")
	}
	if !tlsInsecure {
		t.Fatal("expected tls.Config with InsecureSkipVerify: true to record insecure_skip_verify metadata")
	}
}

func TestConfigCustomRulesAndValidation(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/custom\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, ".shadesmar.yaml", `controls:
  - match: VerifySession
    badge: custom_auth
sinks:
  - match: customSink
    sink_class: exec
`)
	writeFixtureFile(t, dir, "main.go", `package main

import "net/http"

func VerifySession() {}
func customSink(s string) {}

func main() {
	http.HandleFunc("/custom", handler)
}

func handler(w http.ResponseWriter, r *http.Request) {
	VerifySession()
	customSink("cmd")
}
`)

	g := runExtract(t, dir, extract.Request{})
	var foundCustomSink, guardedByCustom bool
	for _, n := range g.Nodes {
		if n.Layer == graph.LayerSink && n.SinkClass == graph.SinkExec && strings.Contains(n.Name, "customSink") {
			foundCustomSink = true
		}
	}
	for _, e := range g.Edges {
		if strings.HasPrefix(e.To, "sink:exec:") && slices.Contains(e.Controls, "custom_auth") && !e.UnguardedRisk {
			guardedByCustom = true
		}
	}
	if !foundCustomSink || !guardedByCustom {
		t.Fatalf("expected custom sink and custom_auth control: sink=%t guarded=%t", foundCustomSink, guardedByCustom)
	}

	// Reject unknown YAML fields fail-closed.
	badDir := t.TempDir()
	writeFixtureFile(t, badDir, "go.mod", "module example.com/bad\n\ngo 1.27.5\n")
	writeFixtureFile(t, badDir, ".shadesmar.yaml", "unknown_key: true\n")
	writeFixtureFile(t, badDir, "main.go", "package main\nfunc main() {}\n")

	reg := extract.NewRegistry()
	_ = reg.Register(golang.New())
	if _, err := reg.RunAll(context.Background(), badDir, extract.Request{}); err == nil {
		t.Fatal("expected KnownFields(true) error for unknown_key in .shadesmar.yaml")
	}

	// Reject oversized config > MaxConfigBytes.
	bigDir := t.TempDir()
	writeFixtureFile(t, bigDir, "go.mod", "module example.com/big\n\ngo 1.27.5\n")
	writeFixtureFile(t, bigDir, ".shadesmar.yaml", "# "+strings.Repeat("a", graph.MaxConfigBytes+10)+"\n")
	writeFixtureFile(t, bigDir, "main.go", "package main\nfunc main() {}\n")
	if _, err := reg.RunAll(context.Background(), bigDir, extract.Request{}); err == nil {
		t.Fatal("expected error for oversized .shadesmar.yaml")
	}
}

func TestSymlinkAndOversizedFileSkippedWithWarnings(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/bounds\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "main.go", "package main\nfunc main() {}\n")

	outside := filepath.Join(t.TempDir(), "secret.go")
	if err := os.WriteFile(outside, []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link.go")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	// Create a file exceeding custom small MaxFileBytes (1 KiB).
	writeFixtureFile(t, dir, "huge.go", "package main\n// "+strings.Repeat("x", 2048)+"\n")

	g := runExtract(t, dir, extract.Request{MaxFileBytes: 1024})
	joined := strings.Join(g.Warnings, "\n")
	if !strings.Contains(joined, "skipped symlink link.go") {
		t.Fatalf("expected symlink warning, got warnings: %v", g.Warnings)
	}
	if !strings.Contains(joined, "skipped oversized file huge.go") {
		t.Fatalf("expected oversized file warning, got warnings: %v", g.Warnings)
	}
}

func TestSelfExtractionOnShadesmarRepo(t *testing.T) {
	repoRoot := filepath.Join("..", "..", "..")
	g := runExtract(t, repoRoot, extract.Request{})
	if len(g.Nodes) == 0 || len(g.Edges) == 0 {
		t.Fatalf("expected non-empty graph from shadesmar self-extraction, got nodes=%d edges=%d", len(g.Nodes), len(g.Edges))
	}
}

func TestEmptyCobraUseDoesNotPanic(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/emptycli\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "cobra/cobra.go", `package cobra
type Command struct {
	Use string
	Run func(cmd *Command, args []string)
}
`)
	writeFixtureFile(t, dir, "main.go", `package main

import "example.com/emptycli/cobra"

func main() {
	_ = &cobra.Command{Use: ""}
	_ = &cobra.Command{Use: "   "}
}
`)

	g := runExtract(t, dir, extract.Request{})
	for _, n := range g.Nodes {
		if n.Kind == "cli_cmd" {
			t.Fatalf("unexpected cli_cmd node for blank Use: %#v", n)
		}
	}
}

func TestRouterMiddlewareIsolationAndDiamondUnguardedPath(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/isolation\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "router/router.go", `package router

import "net/http"

type Router struct{}

func (r *Router) Use(mw func(http.Handler) http.Handler) {}
func (r *Router) Get(pattern string, h http.HandlerFunc) {}
`)
	writeFixtureFile(t, dir, "main.go", `package main

import (
	"net/http"
	"os/exec"

	"example.com/isolation/router"
)

func RequireJWT(next http.Handler) http.Handler { return next }
func ValidateInput() {}

func setup(r1, r2 *router.Router) {
	r1.Use(RequireJWT)
	r1.Get("/private", privateHandler)
	r2.Get("/public", publicHandler)
}

func privateHandler(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("ls")
}

func publicHandler(w http.ResponseWriter, r *http.Request) {
	guardedBranch()
	unguardedBranch()
}

func guardedBranch() {
	ValidateInput()
	sharedExec()
}

func unguardedBranch() {
	sharedExec()
}

func sharedExec() {
	_ = exec.Command("id")
}
`)

	g := runExtract(t, dir, extract.Request{})

	// Verify r1 middleware does not leak onto r2 -> publicHandler.
	for _, e := range g.Edges {
		if strings.Contains(e.From, "public") && e.To == "middleware:RequireJWT" {
			t.Fatalf("r1 middleware leaked onto r2 route: %#v", e)
		}
		if strings.Contains(e.From, "publicHandler") && strings.HasPrefix(e.To, "sink:exec:") && !e.UnguardedRisk {
			t.Fatalf("expected publicHandler exec sink to be unguarded, got %#v", e)
		}
	}

	// Verify diamond call graph preserves UnguardedRisk=true on sharedExec -> sink:exec.
	var foundUnguardedShared bool
	for _, e := range g.Edges {
		if strings.Contains(e.From, "sharedExec") && strings.HasPrefix(e.To, "sink:exec:") && e.UnguardedRisk {
			foundUnguardedShared = true
		}
	}
	if !foundUnguardedShared {
		t.Fatalf("expected unguarded edge from sharedExec to exec sink in diamond graph, got edges=%#v", g.Edges)
	}
}

func TestExtractMCPCompositeLitAndEnvSecretHeuristics(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/mcpenv\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "mcp/mcp.go", `package mcp

type Server struct{}
type Tool struct {
	Name string
}

func AddTool(s *Server, t *Tool, fn func(string)) {}
func (s *Server) AddTool(name string, fn func(string)) {}
`)
	writeFixtureFile(t, dir, "main.go", `package main

import (
	"os"

	"example.com/mcpenv/mcp"
)

func setup(server *mcp.Server, dynKey string) {
	mcp.AddTool(server, &mcp.Tool{Name: "locksmith_get_secret"}, handleSecret)
	server.AddTool("fetch_url", func(string) {})
	_ = dynKey
}

func handleSecret(name string) {
	_ = os.Getenv("API_TOKEN")
	_ = os.Getenv("SSH_KEY_PATH")
	_ = os.Getenv("TLS_CERT_FILE")
	_ = os.Getenv("DB_PWD")
	_, _ = os.LookupEnv("GITHUB_TOKEN")
	_ = os.Getenv(name)
	_ = os.Environ()

	_ = os.Getenv("LOCKSMITH_AUDIT_PATH")
	_ = os.Getenv("LOCKSMITH_AUDIT_IDENTITY")
	_ = os.Getenv("HOME")
	_ = os.Getenv("PATH")
	_ = os.Getenv("PWD")
	_ = os.Getenv("LOG_LEVEL")
	_, _ = os.LookupEnv("XDG_CONFIG_HOME")

	root, _ := os.OpenRoot(".")
	if root != nil {
		defer root.Close()
		_ = root.MkdirAll("sub", 0o700)
	}
}
`)

	g := runExtract(t, dir, extract.Request{})

	var hasLocksmithTool, hasFetchTool, hasServerTool bool
	var secretLines []int
	var hasRootMkdirAll bool

	for _, n := range g.Nodes {
		if n.Kind == "mcp_tool" {
			switch n.Name {
			case "locksmith_get_secret":
				hasLocksmithTool = true
			case "fetch_url":
				hasFetchTool = true
			case "server":
				hasServerTool = true
			}
		}
		if n.Layer == graph.LayerSink && n.SinkClass == graph.SinkSecret {
			secretLines = append(secretLines, n.StartLine)
		}
		if n.Layer == graph.LayerSink && n.SinkClass == graph.SinkFS && n.Name == "*os.Root.MkdirAll" || (n.Layer == graph.LayerSink && n.SinkClass == graph.SinkFS && strings.HasSuffix(n.Name, ".MkdirAll") && slices.Contains(n.Controls, "open_root")) {
			if slices.Contains(n.Controls, "open_root") {
				hasRootMkdirAll = true
			}
		}
	}

	if !hasLocksmithTool || !hasFetchTool || hasServerTool {
		t.Fatalf("unexpected MCP tool names: locksmith=%t fetch=%t server=%t nodes=%#v",
			hasLocksmithTool, hasFetchTool, hasServerTool, g.Nodes)
	}
	if len(secretLines) != 7 {
		t.Fatalf("expected 7 secret env sinks (API_TOKEN, SSH_KEY_PATH, TLS_CERT_FILE, DB_PWD, GITHUB_TOKEN, dynamic, Environ), got %d at lines %v",
			len(secretLines), secretLines)
	}
	if !hasRootMkdirAll {
		t.Fatalf("expected root.MkdirAll to be classified as SinkFS with open_root control")
	}
}
