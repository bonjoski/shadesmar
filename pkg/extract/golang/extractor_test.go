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
		if strings.Contains(e.From, "public") && strings.Contains(e.To, "RequireJWT") {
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

func TestUnit01ReceiverAwareSSRFAndOpenRootControl(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/unit01\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "main.go", `package main

import (
	"net/http"
	"net/url"
	"os"
	"os/exec"
)

func main() {
	http.HandleFunc("/headers", handleHeaders)
	http.HandleFunc("/outbound", handleOutbound)
	http.HandleFunc("/root-only", handleRootOnly)
	http.HandleFunc("/root-and-exec", handleRootAndExec)
}

func handleHeaders(w http.ResponseWriter, r *http.Request) {
	_ = r.Header.Get("Authorization")
	_ = r.Header.Get("Origin")
	q := url.Values{}
	_ = q.Get("redirect")
}

func handleOutbound(w http.ResponseWriter, r *http.Request) {
	_, _ = http.Get("https://example.com/health")
	c := &http.Client{}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/items", nil)
	_, _ = c.Do(req)
}

func handleRootOnly(w http.ResponseWriter, r *http.Request) {
	root, _ := os.OpenRoot(".")
	if root != nil {
		defer root.Close()
	}
}

func handleRootAndExec(w http.ResponseWriter, r *http.Request) {
	root, _ := os.OpenRoot(".")
	if root != nil {
		defer root.Close()
		_, _ = root.Open("config.json")
	}
	_ = exec.Command("uname")
}
`)

	g := runExtract(t, dir, extract.Request{})

	var ssrfCount, openRootControlCount, openRootSinkCount int
	var headersUnguarded, outboundSSRF, rootOnlyUnguarded, rootExecUnguarded int
	for _, n := range g.Nodes {
		if n.Layer == graph.LayerSink && n.SinkClass == graph.SinkSSRF {
			ssrfCount++
		}
		if n.Layer == graph.LayerMiddleware && n.Kind == "control" && n.Name == "os.OpenRoot" {
			openRootControlCount++
		}
		if n.Layer == graph.LayerSink && n.SinkClass == graph.SinkFS && strings.Contains(n.Name, "OpenRoot") {
			openRootSinkCount++
		}
	}
	for _, sl := range g.Slices {
		switch {
		case strings.Contains(sl.Entrypoint.Name, "/headers"):
			headersUnguarded = sl.UnguardedSinkCount
		case strings.Contains(sl.Entrypoint.Name, "/outbound"):
			for _, n := range sl.Nodes {
				if n.Layer == graph.LayerSink && n.SinkClass == graph.SinkSSRF {
					outboundSSRF++
				}
			}
		case strings.Contains(sl.Entrypoint.Name, "/root-only"):
			rootOnlyUnguarded = sl.UnguardedSinkCount
		case strings.Contains(sl.Entrypoint.Name, "/root-and-exec"):
			rootExecUnguarded = sl.UnguardedSinkCount
		}
	}

	if openRootControlCount < 2 {
		t.Fatalf("expected os.OpenRoot control nodes, got %d", openRootControlCount)
	}
	if openRootSinkCount != 0 {
		t.Fatalf("expected 0 SinkFS nodes for os.OpenRoot itself, got %d", openRootSinkCount)
	}
	if headersUnguarded != 0 {
		t.Fatalf("expected 0 unguarded sinks on /headers (r.Header.Get / url.Values.Get), got %d", headersUnguarded)
	}
	if outboundSSRF != 3 || ssrfCount != 3 {
		t.Fatalf("expected 3 real outbound SSRF sinks (http.Get, NewRequest, Client.Do), got slice=%d total=%d", outboundSSRF, ssrfCount)
	}
	if rootOnlyUnguarded != 0 {
		t.Fatalf("expected 0 unguarded sinks on /root-only, got %d", rootOnlyUnguarded)
	}
	if rootExecUnguarded != 1 {
		t.Fatalf("expected 1 unguarded exec sink on /root-and-exec (open_root must not guard exec.Command), got %d", rootExecUnguarded)
	}
}

func TestUnit01TLSStrictFailClosedAndControls(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/tlsstrict\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "main.go", `package main

import (
	mytls "crypto/tls"
	"net/http"
)

func main() {
	http.HandleFunc("/strict", handleStrict)
	http.HandleFunc("/spoof-lit", handleSpoofLit)
	http.HandleFunc("/spoof-mut", handleSpoofMut)
	http.HandleFunc("/dynamic", handleDynamic)
}

func handleStrict(w http.ResponseWriter, r *http.Request) {
	_ = &mytls.Config{
		MinVersion:         mytls.VersionTLS13,
		InsecureSkipVerify: false,
	}
}

func handleSpoofLit(w http.ResponseWriter, r *http.Request) {
	_ = &mytls.Config{
		MinVersion:         mytls.VersionTLS13,
		InsecureSkipVerify: true,
	}
}

func handleSpoofMut(w http.ResponseWriter, r *http.Request) {
	cfg := &mytls.Config{
		MinVersion: mytls.VersionTLS13,
	}
	cfg.InsecureSkipVerify = true
	_ = cfg
}

func handleDynamic(w http.ResponseWriter, r *http.Request) {
	skip := r.Header.Get("X-Skip") == "1"
	_ = &mytls.Config{
		MinVersion:         mytls.VersionTLS13,
		InsecureSkipVerify: skip,
	}
}
`)

	g := runExtract(t, dir, extract.Request{})

	slicePosture := make(map[string]struct {
		unguarded int
		hasStrict bool
		insecure  bool
	})
	for _, sl := range g.Slices {
		var hasStrict, insecure bool
		for _, n := range sl.Nodes {
			if n.Layer == graph.LayerSink && n.SinkClass == graph.SinkTLS {
				if slices.Contains(n.Controls, "tls_strict") {
					hasStrict = true
				}
				if n.Metadata["insecure_skip_verify"] == "true" {
					insecure = true
				}
			}
		}
		slicePosture[sl.Entrypoint.Name] = struct {
			unguarded int
			hasStrict bool
			insecure  bool
		}{unguarded: sl.UnguardedSinkCount, hasStrict: hasStrict, insecure: insecure}
	}

	strict, ok := slicePosture["/strict"]
	if !ok || !strict.hasStrict || strict.insecure || strict.unguarded != 0 {
		t.Fatalf("unexpected /strict posture (ok=%t): %+v", ok, strict)
	}
	spoofLit, ok := slicePosture["/spoof-lit"]
	if !ok || spoofLit.hasStrict || !spoofLit.insecure || spoofLit.unguarded != 1 {
		t.Fatalf("expected /spoof-lit to fail closed without tls_strict (ok=%t): %+v", ok, spoofLit)
	}
	spoofMut, ok := slicePosture["/spoof-mut"]
	if !ok || spoofMut.hasStrict || !spoofMut.insecure || spoofMut.unguarded != 1 {
		t.Fatalf("expected /spoof-mut to fail closed on subsequent mutation (ok=%t): %+v", ok, spoofMut)
	}
	dyn, ok := slicePosture["/dynamic"]
	if !ok || dyn.hasStrict || dyn.unguarded != 1 {
		t.Fatalf("expected /dynamic InsecureSkipVerify to omit tls_strict and stay unguarded (ok=%t): %+v", ok, dyn)
	}
}

func TestUnit01TLSFailClosedAdversarialCasesAndDialer(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/tlsadv\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "main.go", `package main

import (
	"crypto/tls"
	"net/http"
	"os/exec"
)

func disableVerify(c *tls.Config) {
	c.InsecureSkipVerify = true
}

func handleOpenRootAndExec(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("uname")
}

func main() {
	http.HandleFunc("/cond-min", func(w http.ResponseWriter, r *http.Request) {
		cfg := &tls.Config{}
		if r.Header.Get("X-Strict") == "1" {
			cfg.MinVersion = tls.VersionTLS13
		}
		_ = cfg
	})
	http.HandleFunc("/alias-mut", func(w http.ResponseWriter, r *http.Request) {
		cfg := &tls.Config{MinVersion: tls.VersionTLS13}
		alias := cfg
		alias.InsecureSkipVerify = true
		_ = alias
	})
	http.HandleFunc("/helper-mut", func(w http.ResponseWriter, r *http.Request) {
		cfg := &tls.Config{MinVersion: tls.VersionTLS13}
		disableVerify(cfg)
	})
	http.HandleFunc("/max-ssl30", func(w http.ResponseWriter, r *http.Request) {
		_ = &tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionSSL30,
		}
	})
	http.HandleFunc("/max-zero-ok", func(w http.ResponseWriter, r *http.Request) {
		_ = &tls.Config{
			MinVersion: tls.VersionTLS13,
			MaxVersion: 0,
		}
	})
	http.HandleFunc("/tls-dialer", func(w http.ResponseWriter, r *http.Request) {
		d := &tls.Dialer{}
		_, _ = d.Dial("tcp", "example.com:443")
	})
	http.HandleFunc("/openroot-name-exec", handleOpenRootAndExec)
}
`)

	g := runExtract(t, dir, extract.Request{})
	byRoute := make(map[string]graph.FeatureSlice)
	for _, sl := range g.Slices {
		byRoute[sl.Entrypoint.Name] = sl
	}

	assertNoStrict := func(route string) {
		t.Helper()
		sl, ok := byRoute[route]
		if !ok {
			t.Fatalf("missing slice %s", route)
		}
		if sl.UnguardedSinkCount != 1 {
			t.Fatalf("%s expected UnguardedSinkCount=1, got %d", route, sl.UnguardedSinkCount)
		}
		for _, n := range sl.Nodes {
			if n.Layer == graph.LayerSink && n.SinkClass == graph.SinkTLS && slices.Contains(n.Controls, "tls_strict") {
				t.Fatalf("%s must NOT carry tls_strict", route)
			}
		}
	}

	assertNoStrict("/cond-min")
	assertNoStrict("/alias-mut")
	assertNoStrict("/helper-mut")
	assertNoStrict("/max-ssl30")

	if sl, ok := byRoute["/max-zero-ok"]; !ok || sl.UnguardedSinkCount != 0 {
		t.Fatalf("/max-zero-ok expected guarded (MaxVersion: 0 is valid TLS 1.3), ok=%t got=%d", ok, sl.UnguardedSinkCount)
	}
	if sl, ok := byRoute["/tls-dialer"]; !ok || sl.UnguardedSinkCount != 1 {
		t.Fatalf("/tls-dialer expected 1 unguarded SinkTLS, ok=%t got=%d", ok, sl.UnguardedSinkCount)
	}
	if sl, ok := byRoute["/openroot-name-exec"]; !ok || sl.UnguardedSinkCount != 1 {
		t.Fatalf("/openroot-name-exec must NOT inherit open_root onto exec.Command, ok=%t got=%d", ok, sl.UnguardedSinkCount)
	}
}

func TestUnit01ExpandedClassifyControlAndNoGoPackages(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/ctrls\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "main.go", `package main

import (
	"net/http"
	"os/exec"
)

func authorizeAdmin()         {}
func checkBearerAuth()        {}
func bearerAuthMiddleware()   {}
func securityMiddleware()     {}
func isSafePath(p string)     {}
func verifySignature()        {}
func shouldBlock() bool       { return false }

func main() {
	http.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		authorizeAdmin()
		_ = exec.Command("id")
	})
	http.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {
		checkBearerAuth()
		_ = exec.Command("id")
	})
	http.HandleFunc("/c", func(w http.ResponseWriter, r *http.Request) {
		bearerAuthMiddleware()
		_ = exec.Command("id")
	})
	http.HandleFunc("/d", func(w http.ResponseWriter, r *http.Request) {
		securityMiddleware()
		_ = exec.Command("id")
	})
	http.HandleFunc("/e", func(w http.ResponseWriter, r *http.Request) {
		isSafePath("x")
		_ = exec.Command("id")
	})
	http.HandleFunc("/f", func(w http.ResponseWriter, r *http.Request) {
		verifySignature()
		_ = exec.Command("id")
	})
	http.HandleFunc("/g", func(w http.ResponseWriter, r *http.Request) {
		_ = shouldBlock()
		_ = exec.Command("id")
	})
}
`)

	g := runExtract(t, dir, extract.Request{})
	for _, sl := range g.Slices {
		if sl.UnguardedSinkCount != 0 {
			t.Fatalf("expected slice %s to be guarded by expanded control heuristics, got unguarded=%d",
				sl.Entrypoint.Name, sl.UnguardedSinkCount)
		}
	}

	// Verify no_go_packages diagnostic for go.mod-only repository.
	onlyMod := t.TempDir()
	writeFixtureFile(t, onlyMod, "go.mod", "module example.com/empty\n\ngo 1.27.5\n")
	gEmpty := runExtract(t, onlyMod, extract.Request{})
	var hasWarn bool
	for _, w := range gEmpty.Warnings {
		if strings.Contains(w, "no_go_packages") {
			hasWarn = true
			break
		}
	}
	if !hasWarn {
		t.Fatalf("expected no_go_packages warning for go.mod-only dir, got %v", gEmpty.Warnings)
	}
}
