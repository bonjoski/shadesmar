package golang_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/shadesmar/pkg/extract"
	"github.com/bonjoski/shadesmar/pkg/graph"
)

func TestUnit02OuterHTTPServerMiddlewareChains(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/outermw\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "main.go", `package main

import (
	"database/sql"
	"net"
	"net/http"
	"os/exec"
)

func securityMiddleware(next http.Handler) http.Handler { return next }
func requireAuth(next http.Handler) http.Handler        { return next }
func checkBearerAuth() bool                             { return true }
func rateLimitMiddleware(next http.Handler) http.Handler {
	return next
}
func RequireRole(role string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler { return next }
}
func gatekeeper(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !checkBearerAuth() {
			return
		}
		next.ServeHTTP(w, r)
	})
}

type App struct {
	handler http.Handler
	srv     *http.Server
}

func (a *App) buildAppMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /app/orders", handleSQL)
	return gatekeeper(mux)
}

func registerExtraRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/app/exec", handleExec)
}

func main() {
	// 1. Direct &http.Server{Handler: mw1(mw2(mux))}
	srvMux := http.NewServeMux()
	srvMux.HandleFunc("/orders", handleSQL)
	registerExtraRoutes(srvMux)
	_ = &http.Server{
		Addr:    "127.0.0.1:8080",
		Handler: securityMiddleware(requireAuth(srvMux)),
	}

	// 2. http.ListenAndServe with reassigned wrapper variable + curried middleware
	listenMux := http.NewServeMux()
	listenMux.HandleFunc("/listen", handleExec)
	h := http.Handler(listenMux)
	h = RequireRole("admin")(h)
	h = rateLimitMiddleware(h)
	_ = http.ListenAndServe("127.0.0.1:8081", h)

	// 3. http.Serve with wrapper
	var ln net.Listener
	serveMux := http.NewServeMux()
	serveMux.HandleFunc("/serve", handleSQL)
	_ = http.Serve(ln, requireAuth(serveMux))

	// 4. Field-bound helper returning wrapped mux
	app := &App{}
	app.handler = app.buildAppMux()
	app.srv = &http.Server{Handler: app.handler}

	// 5. Public unguarded server must stay unguarded (no middleware leak)
	pubMux := http.NewServeMux()
	pubMux.HandleFunc("/public", handleExec)
	_ = &http.Server{Handler: pubMux}

	// 6. Multi-server exposure: one server guarded, one server unguarded -> fail closed!
	mixedMux := http.NewServeMux()
	mixedMux.HandleFunc("/mixed", handleExec)
	_ = &http.Server{Addr: ":8082", Handler: mixedMux}
	_ = &http.Server{Addr: ":8443", Handler: requireAuth(mixedMux)}
}

func handleSQL(w http.ResponseWriter, r *http.Request) {
	var db *sql.DB
	_, _ = db.Query("SELECT 1")
}

func handleExec(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("id")
}
`)

	g := runExtract(t, dir, extract.Request{})

	for _, n := range g.Nodes {
		if n.Layer == graph.LayerMiddleware && (n.Name == "http.HandlerFunc" || n.Name == "http.Handler") {
			t.Fatalf("unexpected middleware node for Go type conversion: %#v", n)
		}
	}

	byRoute := make(map[string]graph.FeatureSlice)
	for _, sl := range g.Slices {
		byRoute[sl.Entrypoint.Name] = sl
	}

	guardedRoutes := []string{"/orders", "/app/exec", "/listen", "/serve", "GET /app/orders"}
	for _, route := range guardedRoutes {
		sl, ok := byRoute[route]
		if !ok {
			t.Fatalf("missing slice for route %q", route)
		}
		if sl.UnguardedSinkCount != 0 {
			t.Fatalf("route %q expected UnguardedSinkCount=0 via outer middleware, got %d (nodes=%#v edges=%#v)",
				route, sl.UnguardedSinkCount, sl.Nodes, sl.Edges)
		}
	}

	// Verify /orders carries both securityMiddleware and requireAuth in middleware layer.
	ordersSlice := byRoute["/orders"]
	var hasSecMW, hasReqAuth bool
	for _, n := range ordersSlice.Nodes {
		if n.Layer == graph.LayerMiddleware && n.Name == "securityMiddleware" {
			hasSecMW = true
		}
		if n.Layer == graph.LayerMiddleware && n.Name == "requireAuth" {
			hasReqAuth = true
		}
	}
	if !hasSecMW || !hasReqAuth {
		t.Fatalf("expected /orders slice to contain securityMiddleware and requireAuth, got sec=%t req=%t", hasSecMW, hasReqAuth)
	}

	// Verify /public and /mixed fail closed as unguarded.
	for _, unguardedRoute := range []string{"/public", "/mixed"} {
		sl, ok := byRoute[unguardedRoute]
		if !ok {
			t.Fatalf("missing slice for route %q", unguardedRoute)
		}
		if sl.UnguardedSinkCount != 1 {
			t.Fatalf("route %q expected UnguardedSinkCount=1, got %d", unguardedRoute, sl.UnguardedSinkCount)
		}
	}
}

func TestUnit02OuterHTTPWrapperDepthBoundAndCycles(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/wrapbounds\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "main.go", `package main

import (
	"net/http"
	"os/exec"
)

func mw1(next http.Handler) http.Handler         { return next }
func mw2(next http.Handler) http.Handler         { return next }
func mw3(next http.Handler) http.Handler         { return next }
func mw4(next http.Handler) http.Handler         { return next }
func mw5(next http.Handler) http.Handler         { return next }
func mw6(next http.Handler) http.Handler         { return next }
func mw7(next http.Handler) http.Handler         { return next }
func requireAuth(next http.Handler) http.Handler { return next }
func mw9(next http.Handler) http.Handler         { return next }
func mw10(next http.Handler) http.Handler        { return next }

func buildCycleA() http.Handler { return mw1(buildCycleB()) }
func buildCycleB() http.Handler { return mw2(buildCycleA()) }

func main() {
	// Exactly depth 8: all 8 wrappers must propagate onto /depth8.
	mux8 := http.NewServeMux()
	mux8.HandleFunc("/depth8", runExec)
	_ = &http.Server{
		Handler: mw1(mw2(mw3(mw4(mw5(mw6(mw7(requireAuth(mux8)))))))),
	}

	// Depth 10 (>8): stops cleanly at maxWrapperDepth=8 without walking mw9/mw10.
	mux10 := http.NewServeMux()
	mux10.HandleFunc("/depth10", runExec)
	_ = &http.Server{
		Handler: mw1(mw2(mw3(mw4(mw5(mw6(mw7(requireAuth(mw9(mw10(mux10)))))))))),
	}

	// Mutual variable cycle and cross-function return cycle must terminate immediately.
	var a, b http.Handler
	b = mw2(a)
	a = mw1(b)
	_ = &http.Server{Handler: a}
	_ = &http.Server{Handler: buildCycleA()}
}

func runExec(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("uname")
}
`)

	g := runExtract(t, dir, extract.Request{})
	for _, n := range g.Nodes {
		if n.Layer == graph.LayerMiddleware && (n.Name == "mw9" || n.Name == "mw10") {
			t.Fatalf("expected wrapper depth > 8 to stop before extracting %q", n.Name)
		}
	}

	var depth8Slice, depth10Slice *graph.FeatureSlice
	for i := range g.Slices {
		if g.Slices[i].Entrypoint.Name == "/depth8" {
			depth8Slice = &g.Slices[i]
		}
		if g.Slices[i].Entrypoint.Name == "/depth10" {
			depth10Slice = &g.Slices[i]
		}
	}
	if depth8Slice == nil || depth10Slice == nil {
		t.Fatalf("expected both /depth8 and /depth10 slices")
	}

	var mwCount8 int
	for _, n := range depth8Slice.Nodes {
		if n.Layer == graph.LayerMiddleware {
			mwCount8++
		}
	}
	if mwCount8 != 8 || depth8Slice.UnguardedSinkCount != 0 {
		t.Fatalf("/depth8 expected 8 middleware nodes and UnguardedSinkCount=0, got mw=%d unguarded=%d",
			mwCount8, depth8Slice.UnguardedSinkCount)
	}
	if depth10Slice.UnguardedSinkCount != 1 {
		t.Fatalf("/depth10 expected fail-closed UnguardedSinkCount=1 when depth > 8 cut off, got %d", depth10Slice.UnguardedSinkCount)
	}
}

func TestUnit02JSONRPCMCPToolsExtraction(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/mcprpc\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "main.go", `package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"os/exec"
)

type rpcRequest struct {
	Method string          `+"`json:\"method\"`"+`
	Params json.RawMessage `+"`json:\"params\"`"+`
}

type toolSpec struct {
	Description string
	Handler     func(json.RawMessage) error
}

type Server struct {
	tools map[string]toolSpec
}

func authorizeCaller() bool { return true }

func NewServer() *Server {
	s := &Server{
		tools: map[string]toolSpec{
			"map_query": {
				Description: "query records",
				Handler:     handleQuery,
			},
		},
	}
	s.tools["map_exec"] = toolSpec{Handler: s.handleExec}
	return s
}

func (s *Server) handleRPC(req rpcRequest) error {
	switch req.Method {
	case "initialize":
		return nil
	case "tools/list":
		return nil
	case "tools/call":
		return s.dispatchSwitchTool(req.Params)
	}
	return nil
}

func (s *Server) dispatchSwitchTool(raw json.RawMessage) error {
	var p struct {
		Name string `+"`json:\"name\"`"+`
	}
	_ = json.Unmarshal(raw, &p)
	switch p.Name {
	case "switch_query":
		return handleQuery(raw)
	case "switch_fetch", "switch_fetch_alias":
		_, _ = http.Get("https://example.com/data")
		return nil
	}
	return nil
}

func (s *Server) handleMapRPC(method string, raw json.RawMessage) error {
	if method != "tools/call" {
		return nil
	}
	if !authorizeCaller() {
		return nil
	}
	var p struct {
		Name string `+"`json:\"name\"`"+`
	}
	_ = json.Unmarshal(raw, &p)
	if spec, ok := s.tools[p.Name]; ok && spec.Handler != nil {
		return spec.Handler(raw)
	}
	return nil
}

func handleQuery(raw json.RawMessage) error {
	mode := "fast"
	switch mode {
	case "fast", "slow":
	}
	var db *sql.DB
	_, _ = db.Query("SELECT 1")
	return nil
}

func (s *Server) handleExec(raw json.RawMessage) error {
	_ = exec.Command("id")
	return nil
}
`)

	g := runExtract(t, dir, extract.Request{})

	mcpSlices := make(map[string]graph.FeatureSlice)
	for _, sl := range g.Slices {
		if sl.Entrypoint.Kind == "mcp_tool" {
			mcpSlices[sl.Entrypoint.Name] = sl
		}
	}

	expected := []string{"switch_query", "switch_fetch", "switch_fetch_alias", "map_query", "map_exec"}
	for _, name := range expected {
		if _, ok := mcpSlices[name]; !ok {
			t.Fatalf("missing extracted MCP tool %q; got %v", name, mcpSlices)
		}
	}
	for _, bogus := range []string{"initialize", "tools/list", "tools/call", "fast", "slow"} {
		if _, ok := mcpSlices[bogus]; ok {
			t.Fatalf("unexpected non-tool %q extracted as MCP tool", bogus)
		}
	}

	if mcpSlices["switch_query"].UnguardedSinkCount != 1 {
		t.Fatalf("expected unguarded SQL sink under switch_query, got %d", mcpSlices["switch_query"].UnguardedSinkCount)
	}
	if mcpSlices["switch_fetch"].UnguardedSinkCount != 1 {
		t.Fatalf("expected unguarded SSRF sink under switch_fetch, got %d", mcpSlices["switch_fetch"].UnguardedSinkCount)
	}
	// map_exec follows handleMapRPC which calls authorizeCaller() pre-dispatch.
	if mcpSlices["map_exec"].UnguardedSinkCount != 0 {
		t.Fatalf("expected authorizeCaller() pre-dispatch control to guard map_exec, got unguarded=%d", mcpSlices["map_exec"].UnguardedSinkCount)
	}
}

func TestUnit02CLISwitchOSArgsAndDepthBound(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/cliswitch\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "main.go", `package main

import (
	"os"
	"os/exec"
)

func main() {
	if len(os.Args) < 2 {
		return
	}
	runCLI(os.Args[1:])
}

func runCLI(args []string) {
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "status":
		showStatus()
	case "version", "--version", "-v":
		showStatus()
	case "db":
		runDB(rest)
	case "l1":
		if len(rest) == 0 {
			return
		}
		switch rest[0] {
		case "l2":
			if len(rest) < 2 {
				return
			}
			switch rest[1] {
			case "l3":
				if len(rest) < 3 {
					return
				}
				switch rest[2] {
				case "l4":
					if len(rest) < 4 {
						return
					}
					switch rest[3] {
					case "l5_too_deep":
						runExec()
					}
				}
			}
		}
	case "loop":
		runCLI(rest)
	}
}

func runDB(args []string) {
	if len(args) == 0 {
		return
	}
	switch args[0] {
	case "migrate":
		runExec()
	case "seed":
		showStatus()
	}
}

func showStatus() {
	mode := "summary"
	switch mode {
	case "summary", "verbose":
	}
}

func runExec() {
	_ = exec.Command("id")
}
`)

	g := runExtract(t, dir, extract.Request{})

	cliSlices := make(map[string]graph.FeatureSlice)
	for _, sl := range g.Slices {
		if sl.Entrypoint.Kind == "cli_cmd" {
			cliSlices[sl.Entrypoint.Name] = sl
		}
	}

	for _, want := range []string{"status", "version", "db migrate", "db seed", "l1 l2 l3 l4", "loop"} {
		if _, ok := cliSlices[want]; !ok {
			t.Fatalf("missing CLI subcommand %q; got %v", want, cliSlices)
		}
	}
	for _, unwanted := range []string{"--version", "-v", "summary", "verbose", "l1 l2 l3 l4 l5_too_deep"} {
		if _, ok := cliSlices[unwanted]; ok {
			t.Fatalf("unexpected CLI subcommand %q extracted; got %v", unwanted, cliSlices)
		}
	}
	if cliSlices["db migrate"].UnguardedSinkCount != 1 {
		t.Fatalf("expected db migrate to trace to unguarded exec sink, got %d", cliSlices["db migrate"].UnguardedSinkCount)
	}
}

func TestUnit02SelfExtractionCoversShadesmarCLIAndUIMiddleware(t *testing.T) {
	repoRoot := filepath.Join("..", "..", "..")
	if _, err := os.Stat(filepath.Join(repoRoot, "go.mod")); err != nil {
		t.Skipf("repo root not accessible: %v", err)
	}
	g := runExtract(t, repoRoot, extract.Request{})

	cliNames := make(map[string]bool)
	var hasBaselineMW bool
	for _, n := range g.Nodes {
		if n.Kind == "cli_cmd" {
			cliNames[n.Name] = true
		}
		if n.Layer == graph.LayerMiddleware && strings.Contains(n.Name, "withSecurityBaseline") {
			hasBaselineMW = true
		}
	}
	for _, sub := range []string{"serve", "diff", "export", "explain", "doctor", "version", "help"} {
		if !cliNames[sub] {
			t.Fatalf("expected shadesmar self-extraction to include CLI subcommand %q, got %v", sub, cliNames)
		}
	}
	if !hasBaselineMW {
		t.Fatalf("expected shadesmar self-extraction to detect outer UI middleware s.withSecurityBaseline")
	}

	// Verify /api/meta route links through s.withSecurityBaseline -> s.protectAPI.
	var routesThroughBaseline bool
	for _, e := range g.Edges {
		if strings.Contains(e.From, "/api/meta") && strings.Contains(e.To, "withSecurityBaseline") {
			routesThroughBaseline = true
			break
		}
	}
	if !routesThroughBaseline {
		t.Fatalf("expected /api/meta surface edge through middleware:s.withSecurityBaseline")
	}
}

func TestUnit02AdditionalVariantsAndSyntaxOnlyFallback(t *testing.T) {
	// 1. DefaultServeMux, srv.Handler assignment, ListenAndServeTLS, ServeTLS, r.Route/Mount, TimeoutHandler
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/variants\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "router/router.go", `package router

import "net/http"

type Router struct{}
func NewRouter() *Router { return &Router{} }
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {}
func (r *Router) Route(pattern string, fn func(*Router)) {}
func (r *Router) Mount(pattern string, h http.Handler) {}
func (r *Router) Get(pattern string, fn http.HandlerFunc) {}
`)
	writeFixtureFile(t, dir, "main.go", `package main

import (
	"net"
	"net/http"
	"os/exec"
	"time"

	"example.com/variants/router"
)

func requireAuth(next http.Handler) http.Handler { return next }
func rateLimit(next http.Handler) http.Handler   { return next }

func main() {
	// DefaultServeMux
	http.HandleFunc("/legacy", execSink)
	_ = http.ListenAndServe(":8080", requireAuth(http.DefaultServeMux))

	// srv.Handler = ...
	assignMux := http.NewServeMux()
	assignMux.HandleFunc("/assigned", execSink)
	srv := &http.Server{Addr: ":8081"}
	srv.Handler = requireAuth(assignMux)

	// ListenAndServeTLS & ServeTLS
	tlsMux := http.NewServeMux()
	tlsMux.HandleFunc("/tls-listen", execSink)
	_ = http.ListenAndServeTLS(":8443", "cert.pem", "key.pem", http.TimeoutHandler(requireAuth(tlsMux), time.Second, "timeout"))

	var ln net.Listener
	serveTLSMux := http.NewServeMux()
	serveTLSMux.HandleFunc("/tls-serve", execSink)
	_ = http.ServeTLS(ln, requireAuth(serveTLSMux), "cert.pem", "key.pem")

	// chi-style Route + Mount wrapped by outer server
	root := router.NewRouter()
	mounted := router.NewRouter()
	mounted.Get("/mounted", execSink)
	root.Route("/v1", func(sub *router.Router) {
		sub.Get("/nested", execSink)
	})
	root.Mount("/m", rateLimit(mounted))
	_ = &http.Server{Handler: requireAuth(root)}
}

func execSink(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("id")
}
`)

	g := runExtract(t, dir, extract.Request{})
	byRoute := make(map[string]graph.FeatureSlice)
	for _, sl := range g.Slices {
		byRoute[sl.Entrypoint.Name] = sl
	}
	for _, route := range []string{"/legacy", "/assigned", "/tls-listen", "/tls-serve", "GET /v1/nested", "GET /mounted"} {
		sl, ok := byRoute[route]
		if !ok {
			t.Fatalf("missing slice for %q", route)
		}
		if sl.UnguardedSinkCount != 0 {
			t.Fatalf("expected %q to be guarded by outer middleware, got unguarded=%d", route, sl.UnguardedSinkCount)
		}
	}

	// 2. Syntax-only fallback (no go.mod) covering outer middleware, JSON-RPC map["tools/call"], and cross-arg CLI switch
	noMod := t.TempDir()
	writeFixtureFile(t, noMod, "app.go", `package main

import (
	"flag"
	"net/http"
	"os"
	"os/exec"
)

func requireAuth(next http.Handler) http.Handler { return next }

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/nomod", func(w http.ResponseWriter, r *http.Request) {
		_ = exec.Command("id")
	})
	_ = http.ListenAndServe(":8080", requireAuth(mux))

	sub := ""
	if len(os.Args) > 1 {
		sub = os.Args[1]
	}
	switch sub {
	case "apply":
		_ = exec.Command("id")
	}

	flag.Parse()
	switch flag.Arg(0) {
	case "verify-flag":
		_ = exec.Command("id")
	}

	rpc := map[string]func(map[string]any){
		"tools/call": handleTools,
	}
	_ = rpc
}

func handleTools(params map[string]any) {
	switch params["name"] {
	case "nomod_tool":
		_ = exec.Command("id")
	}
}
`)

	gNoMod := runExtract(t, noMod, extract.Request{})
	var hasNoModRouteGuarded, hasApply, hasVerifyFlag, hasNoModTool bool
	for _, sl := range gNoMod.Slices {
		switch {
		case sl.Entrypoint.Kind == "http_route" && sl.Entrypoint.Name == "/nomod" && sl.UnguardedSinkCount == 0:
			hasNoModRouteGuarded = true
		case sl.Entrypoint.Kind == "cli_cmd" && sl.Entrypoint.Name == "apply":
			hasApply = true
		case sl.Entrypoint.Kind == "cli_cmd" && sl.Entrypoint.Name == "verify-flag":
			hasVerifyFlag = true
		case sl.Entrypoint.Kind == "mcp_tool" && sl.Entrypoint.Name == "nomod_tool":
			hasNoModTool = true
		}
	}
	if !hasNoModRouteGuarded || !hasApply || !hasVerifyFlag || !hasNoModTool {
		t.Fatalf("syntax-only fallback missed feature: route=%t apply=%t flag=%t mcp=%t",
			hasNoModRouteGuarded, hasApply, hasVerifyFlag, hasNoModTool)
	}
}

func TestUnit02CrossPackageCLIAndMCPCycleGuard(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/crosspkg\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "internal/cli/run.go", `package cli

import "os/exec"

func Execute(args []string) {
	if len(args) == 0 {
		return
	}
	switch args[0] {
	case "deploy":
		_ = exec.Command("id")
	}
}
`)
	writeFixtureFile(t, dir, "main.go", `package main

import (
	"os"

	"example.com/crosspkg/internal/cli"
)

func main() {
	cli.Execute(os.Args[1:])
}

func mcpDispatchLoop(method string, depth int) {
	if method == "tools/call" && depth < 10 {
		mcpDispatchLoop(method, depth+1)
	}
}
`)

	g := runExtract(t, dir, extract.Request{})
	var hasDeploy bool
	for _, n := range g.Nodes {
		if n.Kind == "cli_cmd" && n.Name == "deploy" {
			hasDeploy = true
		}
	}
	if !hasDeploy {
		t.Fatalf("expected cross-package cli.Execute(os.Args[1:]) to extract 'deploy', nodes=%#v", g.Nodes)
	}
}

func TestUnit02AdversarialAuditRegressions(t *testing.T) {
	// 1. Fail-closed nil DefaultServeMux exposure alongside guarded DefaultServeMux,
	//    conditional handler wrapping, transparent wrapper return bypass,
	//    and standalone (&http.Server{Handler: mw(mux)}).ListenAndServe().
	dir1 := t.TempDir()
	writeFixtureFile(t, dir1, "go.mod", "module example.com/failclosed\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir1, "main.go", `package main

import (
	"net/http"
	"os/exec"
)

func requireAuth(next http.Handler) http.Handler { return next }

func buildCondReturn(prod bool) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/cond-ret", execCmd)
	base := http.Handler(m)
	if prod {
		return requireAuth(base)
	}
	return base
}

func transparentWrap(mux http.Handler, dev bool) http.Handler {
	if dev {
		return mux
	}
	return requireAuth(mux)
}

func main() {
	// DefaultServeMux exposed unguarded via nil ListenAndServe alongside guarded TLS server
	http.HandleFunc("/default-exposed", execCmd)
	go http.ListenAndServe(":8080", nil)
	_ = http.ListenAndServe(":8443", requireAuth(http.DefaultServeMux))

	// Conditional assignment in if-block must not mask unguarded base
	condAssignMux := http.NewServeMux()
	condAssignMux.HandleFunc("/cond-assign", execCmd)
	h := http.Handler(condAssignMux)
	if true {
		h = requireAuth(h)
	}
	_ = http.ListenAndServe(":8081", h)

	// Conditional return in helper
	_ = &http.Server{Addr: ":8082", Handler: buildCondReturn(true)}

	// Transparent wrapper with dev bypass
	transMux := http.NewServeMux()
	transMux.HandleFunc("/transparent", execCmd)
	_ = &http.Server{Addr: ":8083", Handler: transparentWrap(transMux, false)}

	// Standalone anonymous &http.Server{}.ListenAndServe()
	anonMux := http.NewServeMux()
	anonMux.HandleFunc("/anon-srv", execCmd)
	_ = (&http.Server{Addr: ":8084", Handler: requireAuth(anonMux)}).ListenAndServe()
}

func execCmd(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("id")
}
`)

	g1 := runExtract(t, dir1, extract.Request{})
	byRoute1 := make(map[string]graph.FeatureSlice)
	for _, sl := range g1.Slices {
		byRoute1[sl.Entrypoint.Name] = sl
	}
	for _, mustUnguarded := range []string{"/default-exposed", "/cond-assign", "/cond-ret", "/transparent"} {
		sl, ok := byRoute1[mustUnguarded]
		if !ok {
			t.Fatalf("missing slice %q", mustUnguarded)
		}
		if sl.UnguardedSinkCount != 1 {
			t.Fatalf("%q must fail closed as unguarded (UnguardedSinkCount=1), got %d", mustUnguarded, sl.UnguardedSinkCount)
		}
	}
	if sl, ok := byRoute1["/anon-srv"]; !ok || sl.UnguardedSinkCount != 0 {
		t.Fatalf("/anon-srv expected guarded via standalone &http.Server{}, ok=%t unguarded=%d", ok, sl.UnguardedSinkCount)
	}

	// 2. Qualified middleware IDs: AdminSrv.Wrap (calls checkBearerAuth) must NOT leak auth_jwt onto PublicSrv.Wrap.
	dir2 := t.TempDir()
	writeFixtureFile(t, dir2, "go.mod", "module example.com/mwiso\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir2, "main.go", `package main

import (
	"net/http"
	"os/exec"
)

func checkBearerAuth() bool { return true }

type AdminSrv struct{}
func (s *AdminSrv) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !checkBearerAuth() {
			return
		}
		next.ServeHTTP(w, r)
	})
}

type PublicSrv struct{}
func (s *PublicSrv) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r)
	})
}

func main() {
	adminMux := http.NewServeMux()
	adminMux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) { _ = exec.Command("id") })
	as := &AdminSrv{}
	_ = &http.Server{Handler: as.Wrap(adminMux)}

	pubMux := http.NewServeMux()
	pubMux.HandleFunc("/pub", func(w http.ResponseWriter, r *http.Request) { _ = exec.Command("id") })
	ps := &PublicSrv{}
	_ = &http.Server{Handler: ps.Wrap(pubMux)}
}
`)

	g2 := runExtract(t, dir2, extract.Request{})
	byRoute2 := make(map[string]graph.FeatureSlice)
	for _, sl := range g2.Slices {
		byRoute2[sl.Entrypoint.Name] = sl
	}
	if sl := byRoute2["/admin"]; sl.UnguardedSinkCount != 0 {
		t.Fatalf("/admin expected guarded by AdminSrv.Wrap, got %d", sl.UnguardedSinkCount)
	}
	if sl := byRoute2["/pub"]; sl.UnguardedSinkCount != 1 {
		t.Fatalf("/pub must remain unguarded (must NOT collide on middleware:s.Wrap), got %d", sl.UnguardedSinkCount)
	}

	// 3. MCP fail-closed intersection across guarded + unguarded callers, short-circuit/inverted guard rejection,
	//    std-lib arg sink tracing, rejected header switch inside tools/call, and shared CLI helper backtracking.
	dir3 := t.TempDir()
	writeFixtureFile(t, dir3, "go.mod", "module example.com/mcpcliadv\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir3, "main.go", `package main

import (
	"net/http"
	"os"
	"os/exec"
)

func authorizeCaller() bool { return true }

func handleAdminRPC(method, name string) {
	if method != "tools/call" {
		return
	}
	if !authorizeCaller() {
		return
	}
	dispatchTool(name)
}

func handlePublicRPC(method, name string) {
	if method == "ping" && !authorizeCaller() {
		return
	}
	if method == "tools/call" {
		if authorizeCaller() {
			return
		}
		dispatchTool(name)
	}
}

func dispatchTool(name string) {
	switch name {
	case "shared_tool":
		_ = exec.Command("id")
	}
}

func handleInlineArgsRPC(method, name string, r *http.Request) {
	if method != "tools/call" {
		return
	}
	switch r.Header.Get("X-Mode") {
	case "json", "text":
	}
	switch name {
	case "env_arg_tool":
		wrapSecret(os.Getenv("API_SECRET"))
	}
}

func wrapSecret(s string) {}

func main() {
	if len(os.Args) < 2 {
		return
	}
	switch os.Args[1] {
	case "prod":
		runEnvDB(os.Args[2:])
	case "staging":
		runEnvDB(os.Args[2:])
	}
}

func runEnvDB(args []string) {
	if len(args) == 0 {
		return
	}
	switch args[0] {
	case "migrate":
		_ = exec.Command("id")
	}
}
`)

	g3 := runExtract(t, dir3, extract.Request{})
	mcpByName := make(map[string]graph.FeatureSlice)
	cliByName := make(map[string]graph.FeatureSlice)
	for _, sl := range g3.Slices {
		if sl.Entrypoint.Kind == "mcp_tool" {
			mcpByName[sl.Entrypoint.Name] = sl
		}
		if sl.Entrypoint.Kind == "cli_cmd" {
			cliByName[sl.Entrypoint.Name] = sl
		}
	}
	if sl, ok := mcpByName["shared_tool"]; !ok || sl.UnguardedSinkCount != 1 {
		t.Fatalf("shared_tool reached by both guarded and unguarded callers must fail closed (UnguardedSinkCount=1), ok=%t got=%d",
			ok, sl.UnguardedSinkCount)
	}
	if sl, ok := mcpByName["env_arg_tool"]; !ok || sl.UnguardedSinkCount != 1 {
		t.Fatalf("env_arg_tool expected to trace os.Getenv(API_SECRET) arg sink, ok=%t got=%d", ok, sl.UnguardedSinkCount)
	}
	for _, bogus := range []string{"json", "text"} {
		if _, ok := mcpByName[bogus]; ok {
			t.Fatalf("unexpected header switch case %q emitted as mcp_tool", bogus)
		}
	}
	if _, ok := cliByName["prod migrate"]; !ok {
		t.Fatalf("missing 'prod migrate' CLI subcommand")
	}
	if _, ok := cliByName["staging migrate"]; !ok {
		t.Fatalf("missing 'staging migrate' CLI subcommand (visitedSwitches must backtrack across sibling cases)")
	}
}

func TestUnit02Round2AdversarialRegressions(t *testing.T) {
	// 1. Intra-anchor MCP if/else guarded+unguarded dispatch (switch and map lookup),
	//    aliased >8 wrapper fail-closed intersection, conditional srv.Handler,
	//    zero-value `var srv http.Server`, >8 inline wrappers still tracing sinks,
	//    and distinct struct instance isolation (app1 vs app2) + conditional local + cross-func init.
	dir := t.TempDir()
	writeFixtureFile(t, dir, "go.mod", "module example.com/r2adv\n\ngo 1.27.5\n")
	writeFixtureFile(t, dir, "main.go", `package main

import (
	"net/http"
	"os/exec"
)

func authorizeCaller() bool                      { return true }
func requireAuth(next http.Handler) http.Handler { return next }
func mw1(next http.Handler) http.Handler         { return next }
func mw2(next http.Handler) http.Handler         { return next }
func mw3(next http.Handler) http.Handler         { return next }
func mw4(next http.Handler) http.Handler         { return next }
func mw5(next http.Handler) http.Handler         { return next }
func mw6(next http.Handler) http.Handler         { return next }
func mw7(next http.Handler) http.Handler         { return next }
func mw8(next http.Handler) http.Handler         { return next }
func mw9(next http.Handler) http.Handler         { return next }

type App struct {
	handler http.Handler
}

func (a *App) initDefault(mux http.Handler) {
	a.handler = mux
}

func runExec(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("id")
}

func handleIntraAnchorSwitch(method, name string, isAdmin bool) {
	if method != "tools/call" {
		return
	}
	if isAdmin {
		if !authorizeCaller() {
			return
		}
		dispatchSwitch(name)
		return
	}
	dispatchSwitch(name)
}

func dispatchSwitch(name string) {
	switch name {
	case "intra_switch_tool":
		_ = exec.Command("id")
	}
}

func handleIntraAnchorMap(method, name string, isAdmin bool) {
	tools := map[string]func(){
		"intra_map_tool": func() { _ = exec.Command("id") },
	}
	if method != "tools/call" {
		return
	}
	if isAdmin {
		if !authorizeCaller() {
			return
		}
		if fn, ok := tools[name]; ok {
			fn()
		}
		return
	}
	if fn, ok := tools[name]; ok {
		fn()
	}
}

func main() {
	// Zero-value http.Server + conditional srv.Handler alongside guarded DefaultServeMux
	http.HandleFunc("/default-zeroval", runExec)
	var zeroSrv http.Server
	go zeroSrv.ListenAndServe()

	condSrv := &http.Server{Addr: ":8081"}
	if true {
		condSrv.Handler = requireAuth(http.DefaultServeMux)
	}
	go condSrv.ListenAndServe()
	_ = http.ListenAndServe(":8443", requireAuth(http.DefaultServeMux))

	// Aliased handler in >8 outer wrappers alongside guarded server -> must fail closed!
	aliasMux := http.NewServeMux()
	aliasMux.HandleFunc("/alias-deep", runExec)
	aliasH := http.Handler(aliasMux)
	_ = &http.Server{Addr: ":8082", Handler: mw1(mw2(mw3(mw4(mw5(mw6(mw7(mw8(mw9(aliasH)))))))))}
	_ = &http.Server{Addr: ":8444", Handler: requireAuth(aliasMux)}

	// >8 inline wrappers on route must still link runExec fail-closed (never drop sinks)
	inlineDeepMux := http.NewServeMux()
	inlineDeepMux.Handle("/deep-inline", mw1(mw2(mw3(mw4(mw5(mw6(mw7(mw8(mw9(http.HandlerFunc(runExec)))))))))))

	// Distinct struct instances app1 vs app2 in same func
	m1 := http.NewServeMux()
	m1.HandleFunc("/app1", runExec)
	m2 := http.NewServeMux()
	m2.HandleFunc("/app2", runExec)
	app1 := &App{}
	app2 := &App{}
	app1.handler = m1
	app2.handler = requireAuth(m2)
	_ = &http.Server{Addr: ":8085", Handler: app1.handler}
	_ = &http.Server{Addr: ":8086", Handler: app2.handler}

	// Conditional local assignment falling through to cross-function initDefault
	m3 := http.NewServeMux()
	m3.HandleFunc("/app3", runExec)
	app3 := &App{}
	app3.initDefault(m3)
	if true {
		app3.handler = requireAuth(m3)
	}
	_ = &http.Server{Addr: ":8087", Handler: app3.handler}
}
`)

	g := runExtract(t, dir, extract.Request{})
	byName := make(map[string]graph.FeatureSlice)
	for _, sl := range g.Slices {
		byName[sl.Entrypoint.Name] = sl
	}

	for _, mustUnguarded := range []string{
		"intra_switch_tool",
		"intra_map_tool",
		"/default-zeroval",
		"/alias-deep",
		"/deep-inline",
		"/app1",
		"/app3",
	} {
		sl, ok := byName[mustUnguarded]
		if !ok {
			t.Fatalf("missing slice %q", mustUnguarded)
		}
		if sl.UnguardedSinkCount != 1 {
			t.Fatalf("%q expected fail-closed UnguardedSinkCount=1, got %d", mustUnguarded, sl.UnguardedSinkCount)
		}
	}

	if sl, ok := byName["/app2"]; !ok || sl.UnguardedSinkCount != 0 {
		t.Fatalf("/app2 expected guarded by requireAuth, ok=%t unguarded=%d", ok, sl.UnguardedSinkCount)
	}
}
