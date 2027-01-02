package ui

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/shadesmar/pkg/diff"
	"github.com/bonjoski/shadesmar/pkg/explain"
	"github.com/bonjoski/shadesmar/pkg/graph"
)

func sampleTestGraph() *graph.ArchGraph {
	g := &graph.ArchGraph{
		RepoName: "demo",
		Nodes: []graph.Node{
			{
				ID:        "surface:http:GET /public",
				Layer:     graph.LayerSurface,
				Kind:      "http_route",
				Name:      "GET /public <img src=x onerror=alert(1)>",
				File:      "routes.go",
				StartLine: 12,
			},
			{
				ID:        "surface:http:POST /admin",
				Layer:     graph.LayerSurface,
				Kind:      "http_route",
				Name:      "POST /admin",
				File:      "routes.go",
				StartLine: 20,
			},
			{
				ID:       "middleware:RequireJWT",
				Layer:    graph.LayerMiddleware,
				Kind:     "middleware",
				Name:     "RequireJWT",
				Controls: []string{"auth_jwt"},
			},
			{
				ID:        "domain:execHelper",
				Layer:     graph.LayerDomain,
				Kind:      "func",
				Name:      "execHelper",
				File:      "exec.go",
				StartLine: 30,
			},
			{
				ID:        "sink:exec:cmd",
				Layer:     graph.LayerSink,
				Kind:      "sink",
				SinkClass: graph.SinkExec,
				Name:      "os/exec.Command",
				File:      "exec.go",
				StartLine: 35,
			},
		},
		Edges: []graph.Edge{
			{From: "surface:http:GET /public", To: "domain:execHelper", Kind: graph.EdgeRoutesTo},
			{From: "surface:http:POST /admin", To: "middleware:RequireJWT", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT", To: "domain:execHelper", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
			{From: "domain:execHelper", To: "sink:exec:cmd", Kind: graph.EdgeReadsWrites},
		},
	}
	return g
}

func TestNewServerBindsLoopbackAndGeneratesCSPRNGToken(t *testing.T) {
	srv, err := NewServer(Config{Graph: sampleTestGraph(), InitialMode: "security"})
	if err != nil {
		t.Fatalf("NewServer() error: %v", err)
	}
	defer func() { _ = srv.Close() }()

	if !strings.HasPrefix(srv.Addr(), "127.0.0.1:") {
		t.Fatalf("Addr() = %q, must bind strictly to 127.0.0.1:<port>", srv.Addr())
	}
	if len(srv.Token()) != 64 {
		t.Fatalf("Token() length = %d, want 64 hex chars", len(srv.Token()))
	}
	if !strings.HasPrefix(srv.URL(), "http://127.0.0.1:") || !strings.Contains(srv.URL(), "/#token="+srv.Token()) {
		t.Fatalf("unexpected launch URL: %q", srv.URL())
	}

	// Verify Close() immediately closes s.ln even when Serve() was never called.
	if err := srv.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
	if _, err := srv.ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected net.ErrClosed after Close(), got %v", err)
	}
}

func TestServerHostDNSRebindingGuard(t *testing.T) {
	srv, err := NewServer(Config{Graph: sampleTestGraph()})
	if err != nil {
		t.Fatalf("NewServer() error: %v", err)
	}
	defer func() { _ = srv.Close() }()

	badHosts := []string{
		"",
		"evil.com:" + srv.portStr,
		"127.0.0.1.evil.com:" + srv.portStr,
		"127.0.0.1:9999",
		"127.0.0.1",
		"localhost",
		"0.0.0.0:" + srv.portStr,
		"[::1]:" + srv.portStr,
		"127.0.0.1:" + srv.portStr + "@evil.com",
	}

	for _, host := range badHosts {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Host %q status = %d, want 403", host, rec.Code)
		}
	}

	for _, goodHost := range []string{srv.Addr(), "localhost:" + srv.portStr, "LOCALHOST:" + srv.portStr} {
		req := httptest.NewRequest(http.MethodGet, "http://"+goodHost+"/", nil)
		req.Host = goodHost
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("valid Host %q status = %d, want 200", goodHost, rec.Code)
		}
	}
}

func TestServerAPITokenOriginFetchMetadataAndReadOnly(t *testing.T) {
	srv, err := NewServer(Config{Graph: sampleTestGraph()})
	if err != nil {
		t.Fatalf("NewServer() error: %v", err)
	}
	defer func() { _ = srv.Close() }()

	endpoints := []string{
		"/api/meta",
		"/api/graph",
		"/api/diff",
		"/api/slice?id=surface:http:GET+%2Fpublic",
		"/api/blast-radius?id=sink:exec:cmd",
	}

	for _, ep := range endpoints {
		// 1. Missing token -> 401
		req := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+ep, nil)
		req.Host = srv.Addr()
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without token status = %d, want 401", ep, rec.Code)
		}

		// 2. Wrong token -> 401
		req = httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+ep, nil)
		req.Host = srv.Addr()
		req.Header.Set("X-Shadesmar-Token", "0000")
		rec = httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s wrong token status = %d, want 401", ep, rec.Code)
		}

		// 3. Query param token rejected -> 403
		sep := "?"
		if strings.Contains(ep, "?") {
			sep = "&"
		}
		req = httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+ep+sep+"token="+srv.Token(), nil)
		req.Host = srv.Addr()
		req.Header.Set("X-Shadesmar-Token", srv.Token())
		rec = httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("GET %s query token status = %d, want 403", ep, rec.Code)
		}

		// 4. Cross-site Sec-Fetch-Site -> 403
		req = httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+ep, nil)
		req.Host = srv.Addr()
		req.Header.Set("X-Shadesmar-Token", srv.Token())
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		rec = httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("GET %s cross-site status = %d, want 403", ep, rec.Code)
		}

		// 5. Foreign Origin -> 403
		req = httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+ep, nil)
		req.Host = srv.Addr()
		req.Header.Set("X-Shadesmar-Token", srv.Token())
		req.Header.Set("Origin", "http://evil.com:"+srv.portStr)
		rec = httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("GET %s foreign Origin status = %d, want 403", ep, rec.Code)
		}

		// 6. Valid X-Shadesmar-Token -> 200 with security headers
		req = httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+ep, nil)
		req.Host = srv.Addr()
		req.Header.Set("X-Shadesmar-Token", srv.Token())
		req.Header.Set("Origin", srv.BaseURL())
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		rec = httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s valid token status = %d, want 200 (body=%s)", ep, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("GET %s Cache-Control = %q, want no-store", ep, got)
		}
	}

	// Authorization: Bearer also accepted.
	req := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/api/meta", nil)
	req.Host = srv.Addr()
	req.Header.Set("Authorization", "Bearer "+srv.Token())
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Authorization Bearer status = %d, want 200", rec.Code)
	}

	// Mutating methods rejected -> 405.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(method, "http://"+srv.Addr()+"/api/graph", nil)
		req.Host = srv.Addr()
		req.Header.Set("X-Shadesmar-Token", srv.Token())
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /api/graph status = %d, want 405", method, rec.Code)
		}
	}
}

func TestServerSecurityHeadersAndStaticAssetSafety(t *testing.T) {
	srv, err := NewServer(Config{Graph: sampleTestGraph()})
	if err != nil {
		t.Fatalf("NewServer() error: %v", err)
	}
	defer func() { _ = srv.Close() }()

	for _, path := range []string{"/", "/styles.css", "/app.js"} {
		req := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+path, nil)
		req.Host = srv.Addr()
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, rec.Code)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "object-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("GET %s weak CSP: %q", path, csp)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("GET %s missing nosniff", path)
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("GET %s missing X-Frame-Options: DENY", path)
		}
		if rec.Header().Get("Cross-Origin-Resource-Policy") != "same-origin" {
			t.Errorf("GET %s missing CORP: same-origin", path)
		}
	}

	// Scan embedded static assets to guarantee zero dangerous DOM sinks or inline scripts.
	dangerous := []string{
		"innerHTML",
		"outerHTML",
		"insertAdjacentHTML",
		"document.write",
		"eval(",
		"new Function",
		"javascript:",
	}
	inlineEventRe := regexp.MustCompile(`\bon[a-z]+\s*=`)
	inlineScriptRe := regexp.MustCompile(`<script(?:\s+[^>]*)?>\s*[^<\s]`)

	err = fs.WalkDir(staticFiles, "static", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		raw, err := fs.ReadFile(staticFiles, path)
		if err != nil {
			return err
		}
		body := string(raw)
		for _, sink := range dangerous {
			if strings.Contains(body, sink) {
				t.Errorf("%s contains forbidden DOM/script sink %q", path, sink)
			}
		}
		if strings.HasSuffix(path, ".html") {
			if inlineEventRe.MatchString(strings.ToLower(body)) {
				t.Errorf("%s contains inline event handler attribute", path)
			}
			if inlineScriptRe.MatchString(strings.ToLower(body)) {
				t.Errorf("%s contains inline script body", path)
			}
			for _, required := range []string{"Architecture", "Security &amp; Trust Boundaries", "PR Diff", "1. Surface", "2. Middleware / Controls", "3. Domain / Service", "4. Data &amp; Security Sinks"} {
				if !strings.Contains(body, required) {
					t.Errorf("index.html missing required UI element %q", required)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk static assets: %v", err)
	}
}

func TestServerBlastRadiusAndDiffEndpoints(t *testing.T) {
	base := &graph.ArchGraph{Nodes: []graph.Node{}, Edges: []graph.Edge{}}
	head := sampleTestGraph()
	delta, err := diff.CompareGraphs(base, head, nil)
	if err != nil {
		t.Fatalf("CompareGraphs() error: %v", err)
	}

	srv, err := NewServer(Config{
		Graph:       delta.Graph,
		Delta:       delta,
		InitialMode: "diff",
	})
	if err != nil {
		t.Fatalf("NewServer() error: %v", err)
	}
	defer func() { _ = srv.Close() }()

	// Blast radius for sink:exec:cmd
	req := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/api/blast-radius?id=sink:exec:cmd", nil)
	req.Host = srv.Addr()
	req.Header.Set("X-Shadesmar-Token", srv.Token())
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("blast-radius status = %d, want 200", rec.Code)
	}

	var br graph.ReverseBlastRadius
	if err := json.Unmarshal(rec.Body.Bytes(), &br); err != nil {
		t.Fatalf("decode blast-radius: %v", err)
	}
	if len(br.Entrypoints) != 2 {
		t.Fatalf("len(Entrypoints) = %d, want 2", len(br.Entrypoints))
	}
	if !slices.Equal(br.UnguardedEntrypoints, []string{"surface:http:GET /public"}) {
		t.Fatalf("UnguardedEntrypoints = %v, want [surface:http:GET /public]", br.UnguardedEntrypoints)
	}

	// /api/meta reflects diff metadata
	req = httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/api/meta", nil)
	req.Host = srv.Addr()
	req.Header.Set("X-Shadesmar-Token", srv.Token())
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("meta status = %d, want 200", rec.Code)
	}
	var meta metaResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &meta); err != nil {
		t.Fatalf("decode meta: %v", err)
	}
	if !meta.HasDiff || meta.InitialMode != ModeDiff || meta.DiffSummary == nil {
		t.Fatalf("unexpected diff meta: %#v", meta)
	}
}

func TestServerN8ConcurrentServeAndShutdown(t *testing.T) {
	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Go(func() {
			srv, err := NewServer(Config{Graph: sampleTestGraph()})
			if err != nil {
				errs <- err
				return
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			serveDone := make(chan error, 1)
			go func() {
				serveDone <- srv.Serve(ctx)
			}()

			client := &http.Client{Timeout: 3 * time.Second}
			req, err := http.NewRequest(http.MethodGet, srv.BaseURL()+"/api/meta", nil)
			if err != nil {
				errs <- err
				return
			}
			req.Header.Set("X-Shadesmar-Token", srv.Token())
			resp, err := client.Do(req)
			if err != nil {
				errs <- err
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errs <- http.ErrServerClosed
			}

			cancel()
			if err := <-serveDone; err != nil {
				errs <- err
			}
		})
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent server error: %v", err)
	}
}

func FuzzHostAndOriginValidation(f *testing.F) {
	srv, err := NewServer(Config{Graph: sampleTestGraph()})
	if err != nil {
		f.Fatalf("NewServer() error: %v", err)
	}
	defer func() { _ = srv.Close() }()

	seeds := []string{
		srv.Addr(),
		"localhost:" + srv.portStr,
		"evil.com:" + srv.portStr,
		"127.0.0.1.evil.com:" + srv.portStr,
		"127.0.0.1:9999",
		"127.0.0.1",
		"localhost.",
		"[::1]:" + srv.portStr,
		"127.0.0.1:" + srv.portStr + "@evil.com",
		"http://127.0.0.1:" + srv.portStr,
		"http://localhost:" + srv.portStr,
		"https://127.0.0.1:" + srv.portStr,
		"http://127.0.0.1:" + srv.portStr + "/evil",
		"http://127.0.0.1:" + srv.portStr + "?x=1",
	}
	for _, s := range seeds {
		f.Add(s, "http://"+s)
	}

	f.Fuzz(func(t *testing.T, host string, origin string) {
		if srv.isAllowedHost(host) {
			lower := strings.ToLower(host)
			if lower != srv.Addr() && lower != "localhost:"+srv.portStr {
				t.Fatalf("isAllowedHost(%q) unexpectedly allowed non-loopback/wrong-port host", host)
			}
		}
		if srv.isAllowedOrigin(origin, host) {
			if !srv.isAllowedHost(host) {
				t.Fatalf("isAllowedOrigin(%q, %q) allowed origin for disallowed host", origin, host)
			}
			if !strings.EqualFold(origin, "http://"+host) && !strings.EqualFold(origin, "http://"+host+"/") {
				t.Fatalf("isAllowedOrigin(%q, %q) allowed unexpected origin form", origin, host)
			}
		}
	})
}

func TestServerExplainDisabledByDefault(t *testing.T) {
	srv, err := NewServer(Config{Graph: sampleTestGraph(), ExplainEnabled: false})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	req := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/api/explain?id=sink:exec:cmd", nil)
	req.Host = srv.Addr()
	req.Header.Set("X-Shadesmar-Token", srv.Token())
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("GET /api/explain when disabled = %d, want 403", rec.Code)
	}

	postReq := httptest.NewRequest(http.MethodPost, "http://"+srv.Addr()+"/api/explain/submit", strings.NewReader(`{}`))
	postReq.Host = srv.Addr()
	postReq.Header.Set("X-Shadesmar-Token", srv.Token())
	postReq.Header.Set("Content-Type", "application/json")
	postRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/explain/submit when disabled = %d, want 405", postRec.Code)
	}
}

func TestServerExplainEnabledOllamaAndZeroKeyMCP(t *testing.T) {
	ollamaMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"model":    "gemma4",
			"response": `{"summary":"Command execution sink reachable from GET /public.","security_posture":"unguarded","trust_boundary_notes":["GET /public lacks auth"],"recommended_controls":["RequireJWT"]}`,
		})
	}))
	defer ollamaMock.Close()

	expSvc, err := explain.NewService(explain.Options{
		OllamaHost: ollamaMock.URL,
		Model:      "gemma4",
		Provider:   explain.ProviderAuto,
	})
	if err != nil {
		t.Fatalf("explain.NewService: %v", err)
	}

	srv, err := NewServer(Config{
		Graph:          sampleTestGraph(),
		ExplainEnabled: true,
		Explainer:      expSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	// 1. /api/meta reports explain_enabled=true.
	metaReq := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/api/meta", nil)
	metaReq.Host = srv.Addr()
	metaReq.Header.Set("X-Shadesmar-Token", srv.Token())
	metaRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(metaRec, metaReq)
	if metaRec.Code != http.StatusOK {
		t.Fatalf("GET /api/meta = %d", metaRec.Code)
	}
	var meta metaResponse
	if err := json.Unmarshal(metaRec.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if !meta.ExplainEnabled || meta.OllamaModel != "gemma4" {
		t.Fatalf("unexpected metaResponse: %#v", meta)
	}

	// 2. GET /api/explain synthesizes via loopback Ollama.
	expReq := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/api/explain?id=sink:exec:cmd", nil)
	expReq.Host = srv.Addr()
	expReq.Header.Set("X-Shadesmar-Token", srv.Token())
	expRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusOK {
		t.Fatalf("GET /api/explain = %d, body=%s", expRec.Code, expRec.Body.String())
	}
	var exp explain.Explanation
	if err := json.Unmarshal(expRec.Body.Bytes(), &exp); err != nil {
		t.Fatal(err)
	}
	if exp.Status != explain.StatusSynthesized || exp.Provider != "ollama" || !exp.UntrustedFenced {
		t.Fatalf("unexpected Ollama explanation: %#v", exp)
	}

	// 3. GET /api/explain?provider=mcp prepares zero-key ticket.
	mcpReq := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/api/explain?id=sink:exec:cmd&provider=mcp", nil)
	mcpReq.Host = srv.Addr()
	mcpReq.Header.Set("X-Shadesmar-Token", srv.Token())
	mcpRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(mcpRec, mcpReq)
	if mcpRec.Code != http.StatusOK {
		t.Fatalf("GET /api/explain?provider=mcp = %d, body=%s", mcpRec.Code, mcpRec.Body.String())
	}
	var prep explain.Explanation
	if err := json.Unmarshal(mcpRec.Body.Bytes(), &prep); err != nil {
		t.Fatal(err)
	}
	if prep.Status != explain.StatusPrepared || prep.PrepareBundle == nil {
		t.Fatalf("expected prepared bundle, got %#v", prep)
	}

	// 4. POST /api/explain/submit enforces token, Origin, and single-use ticket.
	body := `{"ticket":` + mustJSONQuote(t, prep.PrepareBundle.Ticket) + `,"response":{"summary":"Zero-key synthesized summary.","security_posture":"unguarded"}}`

	unauthPost := httptest.NewRequest(http.MethodPost, "http://"+srv.Addr()+"/api/explain/submit", strings.NewReader(body))
	unauthPost.Host = srv.Addr()
	unauthPost.Header.Set("Content-Type", "application/json")
	unauthRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unauthRec, unauthPost)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth POST /api/explain/submit = %d, want 401", unauthRec.Code)
	}

	missingCTPost := httptest.NewRequest(http.MethodPost, "http://"+srv.Addr()+"/api/explain/submit", strings.NewReader(body))
	missingCTPost.Host = srv.Addr()
	missingCTPost.Header.Set("X-Shadesmar-Token", srv.Token())
	missingCTRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(missingCTRec, missingCTPost)
	if missingCTRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("missing Content-Type POST /api/explain/submit = %d, want 415", missingCTRec.Code)
	}

	badOriginPost := httptest.NewRequest(http.MethodPost, "http://"+srv.Addr()+"/api/explain/submit", strings.NewReader(body))
	badOriginPost.Host = srv.Addr()
	badOriginPost.Header.Set("X-Shadesmar-Token", srv.Token())
	badOriginPost.Header.Set("Origin", "http://evil.com:"+srv.portStr)
	badOriginPost.Header.Set("Content-Type", "application/json")
	badOriginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badOriginRec, badOriginPost)
	if badOriginRec.Code != http.StatusForbidden {
		t.Fatalf("foreign origin POST /api/explain/submit = %d, want 403", badOriginRec.Code)
	}

	goodPost := httptest.NewRequest(http.MethodPost, "http://"+srv.Addr()+"/api/explain/submit", strings.NewReader(body))
	goodPost.Host = srv.Addr()
	goodPost.Header.Set("X-Shadesmar-Token", srv.Token())
	goodPost.Header.Set("Origin", srv.BaseURL())
	goodPost.Header.Set("Sec-Fetch-Site", "same-origin")
	goodPost.Header.Set("Content-Type", "application/json")
	goodRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(goodRec, goodPost)
	if goodRec.Code != http.StatusOK {
		t.Fatalf("valid POST /api/explain/submit = %d, body=%s", goodRec.Code, goodRec.Body.String())
	}
	var subExp explain.Explanation
	if err := json.Unmarshal(goodRec.Body.Bytes(), &subExp); err != nil {
		t.Fatal(err)
	}
	if subExp.Status != explain.StatusSynthesized || subExp.Provider != "mcp-zero-key" {
		t.Fatalf("unexpected submitted explanation: %#v", subExp)
	}

	// Replay of same single-use ticket must fail closed.
	replayPost := httptest.NewRequest(http.MethodPost, "http://"+srv.Addr()+"/api/explain/submit", strings.NewReader(body))
	replayPost.Host = srv.Addr()
	replayPost.Header.Set("X-Shadesmar-Token", srv.Token())
	replayPost.Header.Set("Content-Type", "application/json")
	replayRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(replayRec, replayPost)
	if replayRec.Code != http.StatusBadRequest {
		t.Fatalf("replay POST /api/explain/submit = %d, want 400", replayRec.Code)
	}

	// Other endpoints remain strictly read-only even when ExplainEnabled=true.
	postGraph := httptest.NewRequest(http.MethodPost, "http://"+srv.Addr()+"/api/graph", nil)
	postGraph.Host = srv.Addr()
	postGraph.Header.Set("X-Shadesmar-Token", srv.Token())
	postGraphRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(postGraphRec, postGraph)
	if postGraphRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/graph = %d, want 405", postGraphRec.Code)
	}
}

func mustJSONQuote(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestServerTrustTierQueryAndUIControls(t *testing.T) {
	g := sampleTestGraph()
	g.Nodes = append(g.Nodes,
		graph.Node{ID: "surface:cli:admin", Layer: graph.LayerSurface, Kind: "cli_cmd", Name: "admin"},
		graph.Node{ID: "sink:fs:cfg", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkFS, Name: "os.ReadFile"},
	)
	g.Edges = append(g.Edges, graph.Edge{From: "surface:cli:admin", To: "sink:fs:cfg", Kind: graph.EdgeReadsWrites})

	srv, err := NewServer(Config{Graph: g, InitialMode: "security"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	for _, tc := range []struct {
		tier       string
		wantCode   int
		wantSlices int
	}{
		{tier: "all", wantCode: http.StatusOK, wantSlices: 3},
		{tier: "network", wantCode: http.StatusOK, wantSlices: 2},
		{tier: "cli", wantCode: http.StatusOK, wantSlices: 1},
		{tier: "mcp", wantCode: http.StatusOK, wantSlices: 0},
		{tier: "invalid", wantCode: http.StatusBadRequest},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/api/graph?trust_tier="+tc.tier, nil)
		req.Host = srv.Addr()
		req.Header.Set("X-Shadesmar-Token", srv.Token())
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != tc.wantCode {
			t.Fatalf("GET /api/graph?trust_tier=%s status=%d, want %d", tc.tier, rec.Code, tc.wantCode)
		}
		if tc.wantCode == http.StatusOK {
			var filtered graph.ArchGraph
			if err := json.Unmarshal(rec.Body.Bytes(), &filtered); err != nil {
				t.Fatal(err)
			}
			if len(filtered.Slices) != tc.wantSlices {
				t.Fatalf("trust_tier=%s slices=%d, want %d", tc.tier, len(filtered.Slices), tc.wantSlices)
			}
		}
	}

	indexBytes, err := fs.ReadFile(staticFiles, "static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	indexBody := string(indexBytes)
	for _, tok := range []string{`data-tier="all"`, `data-tier="network"`, `data-tier="mcp"`, `data-tier="cli"`, `id="group-trust-btn"`} {
		if !strings.Contains(indexBody, tok) {
			t.Fatalf("index.html missing trust-tier UI token %q", tok)
		}
	}

	jsBytes, err := fs.ReadFile(staticFiles, "static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	jsBody := string(jsBytes)
	for _, tok := range []string{"trustTierRank", "sliceTrustBoundary", "missing_context", "missing_timeout"} {
		if !strings.Contains(jsBody, tok) {
			t.Fatalf("app.js missing trust-tier/metadata UI token %q", tok)
		}
	}
}

func TestServerUIUnit01ConnectivityAndSecurityRollups(t *testing.T) {
	indexBytes, err := fs.ReadFile(staticFiles, "static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	indexBody := string(indexBytes)
	for _, tok := range []string{`id="kpi-unguarded-btn"`, `id="kpi-findings-btn"`, `id="kpi-findings"`, `class="edge-legend"`} {
		if !strings.Contains(indexBody, tok) {
			t.Fatalf("index.html missing UNIT-01 token %q", tok)
		}
	}

	cssBytes, err := fs.ReadFile(staticFiles, "static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	cssBody := string(cssBytes)
	for _, tok := range []string{".edge-legend", ".edge-path.edge-intra", ".node-card.is-path-active", ".node-card.is-warn-node", ".kpi-action", ".remediation-card", ".remediation-code"} {
		if !strings.Contains(cssBody, tok) {
			t.Fatalf("styles.css missing UNIT-01 selector %q", tok)
		}
	}

	edgeLayerIdx := strings.Index(cssBody, ".edge-layer")
	swimlaneGridIdx := strings.Index(cssBody, ".swimlane-grid")
	if edgeLayerIdx < 0 || swimlaneGridIdx < 0 {
		t.Fatalf("missing .edge-layer or .swimlane-grid in styles.css")
	}
	edgeLayerBlock := cssBody[edgeLayerIdx : edgeLayerIdx+220]
	swimlaneGridBlock := cssBody[swimlaneGridIdx : swimlaneGridIdx+220]
	if !strings.Contains(edgeLayerBlock, "z-index: 2") || !strings.Contains(swimlaneGridBlock, "z-index: 1") {
		t.Fatalf("expected .edge-layer (z-index: 2) above .swimlane-grid (z-index: 1), got edge=%q grid=%q", edgeLayerBlock, swimlaneGridBlock)
	}

	jsBytes, err := fs.ReadFile(staticFiles, "static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	jsBody := string(jsBytes)
	for _, tok := range []string{
		"kpi-findings",
		"arrow-unguarded",
		"computeConnectedPath",
		"collectNodeSecurityFlags",
		"summarizeSliceRisks",
		"buildSinkRiskMap",
		"applyPathHighlight",
		"buildRemediationGuidance",
		"renderRemediationSection",
		"edge-intra",
		"is-path-active",
	} {
		if !strings.Contains(jsBody, tok) {
			t.Fatalf("app.js missing UNIT-01 token %q", tok)
		}
	}
}

func TestServerUIUnit02SecurityPostureDashboardAndMatrix(t *testing.T) {
	indexBytes, err := fs.ReadFile(staticFiles, "static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	indexBody := string(indexBytes)
	for _, tok := range []string{
		`id="security-subview-bar"`,
		`id="sec-view-dashboard-btn"`,
		`id="sec-view-swimlane-btn"`,
		`id="security-dashboard"`,
		`id="sec-matrix-table"`,
		`id="matrix-mode-classes"`,
		`id="matrix-mode-sinks"`,
		`id="matrix-orphan-pill"`,
		`id="sec-findings-table"`,
		`id="sec-filter-severity"`,
		`id="sec-filter-tier"`,
		`id="sec-filter-sink-class"`,
		`id="sec-filter-query"`,
		`id="sec-filter-reset"`,
		`data-sort-col="severity"`,
		`data-sort-col="issue"`,
		`data-sort-col="trust"`,
		`data-sort-col="sink_class"`,
		`data-sort-col="target"`,
		`class="sort-btn"`,
	} {
		if !strings.Contains(indexBody, tok) {
			t.Fatalf("index.html missing UNIT-02 token %q", tok)
		}
	}
	if strings.Contains(strings.ToLower(indexBody), " style=") {
		t.Fatalf("index.html must not contain inline style= attributes under strict style-src 'self' CSP")
	}

	cssBytes, err := fs.ReadFile(staticFiles, "static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	cssBody := string(cssBytes)
	for _, tok := range []string{
		".security-subview-bar",
		".security-dashboard",
		".matrix-table",
		".matrix-cell-btn.cell-unguarded",
		".matrix-cell-btn.cell-warn",
		".matrix-cell-btn.cell-guarded",
		".matrix-blank",
		".findings-table",
		`th[aria-sort="ascending"]`,
		`th[aria-sort="descending"]`,
		"@container (width < 580px)",
	} {
		if !strings.Contains(cssBody, tok) {
			t.Fatalf("styles.css missing UNIT-02 selector %q", tok)
		}
	}

	jsBytes, err := fs.ReadFile(staticFiles, "static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	jsBody := string(jsBytes)
	for _, tok := range []string{
		"securityView",
		"collectAllSecurityFindings",
		"findingMatchesFilters",
		"buildSecurityMatrixData",
		"evaluateSinkCell",
		"renderSecurityMatrix",
		"renderSecurityFindingsTable",
		"renderSecurityDashboard",
		"activeSecuritySlices",
		"blastReqSeq",
		"activateFinding",
		"activateMatrixCell",
		"sortFindingsTableByHeader",
		"insecure_skip_verify",
		"weak_tls",
		"missing_timeout",
		"missing_context",
		"orphan_sink",
	} {
		if !strings.Contains(jsBody, tok) {
			t.Fatalf("app.js missing UNIT-02 token %q", tok)
		}
	}
	for _, styleSink := range []string{".style.", "cssText", `setAttribute('style'`, `setAttribute("style"`} {
		if strings.Contains(jsBody, styleSink) {
			t.Fatalf("app.js contains inline style sink %q forbidden under strict style-src 'self'", styleSink)
		}
	}

	// Build a multi-tier ArchGraph exercising unguarded paths, HIGH/MEDIUM metadata flags,
	// guarded sinks, and an orphan sink for live API + CSP verification.
	g := &graph.ArchGraph{
		RepoName: "posture-demo",
		Nodes: []graph.Node{
			{ID: "surface:http:GET /exec", Layer: graph.LayerSurface, Kind: "http_route", Name: "GET /exec <img src=x onerror=alert(1)>", File: "http.go", StartLine: 10},
			{ID: "surface:http:POST /tls", Layer: graph.LayerSurface, Kind: "http_route", Name: "POST /tls", File: "http.go", StartLine: 25},
			{ID: "surface:mcp:query", Layer: graph.LayerSurface, Kind: "mcp_tool", Name: "mcp_query", File: "mcp.go", StartLine: 12},
			{ID: "surface:cli:sync", Layer: graph.LayerSurface, Kind: "cli_cmd", Name: "cli sync", File: "cli.go", StartLine: 8},
			{ID: "middleware:AuthHTTP", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireAuthHTTP", Controls: []string{"auth_jwt"}},
			{ID: "middleware:AuthMCP", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireAuthMCP", Controls: []string{"auth_jwt"}},
			{ID: "domain:tlsSvc", Layer: graph.LayerDomain, Kind: "func", Name: "tlsSvc", File: "tls.go", StartLine: 15},
			{ID: "domain:mcpSvc", Layer: graph.LayerDomain, Kind: "func", Name: "mcpSvc", File: "mcp.go", StartLine: 18},
			{ID: "domain:cliSvc", Layer: graph.LayerDomain, Kind: "func", Name: "cliSvc", File: "cli.go", StartLine: 12},
			{ID: "sink:exec:cmd", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkExec, Name: "os/exec.Command", File: "exec.go", StartLine: 40, Metadata: map[string]string{"missing_context": "true"}},
			{ID: "sink:tls:weak", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkTLS, Name: "tls.ConfigWeak", File: "tls.go", StartLine: 18, Metadata: map[string]string{"weak_tls": "true"}},
			{ID: "sink:ssrf:dial", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSSRF, Name: "net.Dial", File: "dial.go", StartLine: 22, Metadata: map[string]string{"missing_timeout": "true"}},
			{ID: "sink:sql:db", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSQL, Name: "db.QueryContext", File: "db.go", StartLine: 55, Controls: []string{"parameterized_sql"}},
			{ID: "sink:tls:insecure", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkTLS, Name: "tls.ConfigInsecure", File: "cli_tls.go", StartLine: 14, Metadata: map[string]string{"insecure_skip_verify": "true"}},
			{ID: "sink:secret:orphan", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSecret, Name: "os.Getenv", File: "bg.go", StartLine: 9},
		},
		Edges: []graph.Edge{
			{From: "surface:http:GET /exec", To: "sink:exec:cmd", Kind: graph.EdgeReadsWrites},
			{From: "surface:http:POST /tls", To: "middleware:AuthHTTP", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:AuthHTTP", To: "domain:tlsSvc", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
			{From: "domain:tlsSvc", To: "sink:tls:weak", Kind: graph.EdgeReadsWrites},
			{From: "domain:tlsSvc", To: "sink:ssrf:dial", Kind: graph.EdgeReadsWrites},
			{From: "surface:mcp:query", To: "middleware:AuthMCP", Kind: "routes_to", Controls: []string{"auth_jwt"}},
			{From: "middleware:AuthMCP", To: "domain:mcpSvc", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
			{From: "domain:mcpSvc", To: "sink:sql:db", Kind: graph.EdgeReadsWrites},
			{From: "surface:cli:sync", To: "domain:cliSvc", Kind: graph.EdgeRoutesTo},
			{From: "domain:cliSvc", To: "sink:tls:insecure", Kind: graph.EdgeReadsWrites},
		},
	}

	srv, err := NewServer(Config{Graph: g, InitialMode: "security"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	for _, asset := range []string{"/", "/styles.css", "/app.js"} {
		req := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+asset, nil)
		req.Host = srv.Addr()
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", asset, rec.Code)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "style-src 'self'") {
			t.Fatalf("GET %s CSP missing strict script/style self: %q", asset, csp)
		}
	}

	metaReq := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/api/meta", nil)
	metaReq.Host = srv.Addr()
	metaReq.Header.Set("X-Shadesmar-Token", srv.Token())
	metaRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(metaRec, metaReq)
	if metaRec.Code != http.StatusOK {
		t.Fatalf("GET /api/meta = %d", metaRec.Code)
	}
	var meta metaResponse
	if err := json.Unmarshal(metaRec.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.InitialMode != ModeSecurity || meta.UnguardedSinkCount != 2 {
		t.Fatalf("unexpected security meta: %#v", meta)
	}

	graphReq := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/api/graph", nil)
	graphReq.Host = srv.Addr()
	graphReq.Header.Set("X-Shadesmar-Token", srv.Token())
	graphRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(graphRec, graphReq)
	if graphRec.Code != http.StatusOK {
		t.Fatalf("GET /api/graph = %d", graphRec.Code)
	}
	var respGraph graph.ArchGraph
	if err := json.Unmarshal(graphRec.Body.Bytes(), &respGraph); err != nil {
		t.Fatal(err)
	}
	if len(respGraph.Slices) != 4 {
		t.Fatalf("len(Slices) = %d, want 4", len(respGraph.Slices))
	}

	var foundOrphan bool
	for _, n := range respGraph.Nodes {
		if n.ID == "sink:secret:orphan" {
			foundOrphan = true
			if len(n.ReverseReachableFrom) != 0 {
				t.Fatalf("expected orphan sink ReverseReachableFrom empty, got %v", n.ReverseReachableFrom)
			}
		}
	}
	if !foundOrphan {
		t.Fatalf("orphan sink missing from /api/graph response")
	}

	// Verify /api/blast-radius works cleanly for the orphan sink (0 entrypoints).
	brReq := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/api/blast-radius?id=sink:secret:orphan", nil)
	brReq.Host = srv.Addr()
	brReq.Header.Set("X-Shadesmar-Token", srv.Token())
	brRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(brRec, brReq)
	if brRec.Code != http.StatusOK {
		t.Fatalf("GET /api/blast-radius orphan = %d", brRec.Code)
	}
	var orphanBR graph.ReverseBlastRadius
	if err := json.Unmarshal(brRec.Body.Bytes(), &orphanBR); err != nil {
		t.Fatal(err)
	}
	if len(orphanBR.Entrypoints) != 0 || len(orphanBR.AffectedSlices) != 0 {
		t.Fatalf("expected 0 entrypoints/slices for orphan sink, got %#v", orphanBR)
	}
}

func TestServerUIUnit03CallFlowDAGAndCanvasSwitcher(t *testing.T) {
	indexBytes, err := fs.ReadFile(staticFiles, "static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	indexBody := string(indexBytes)
	for _, tok := range []string{
		`id="canvas-view-tablist"`,
		`id="view-tab-swimlane"`,
		`id="view-tab-callflow"`,
		`data-canvas-view="swimlane"`,
		`data-canvas-view="callflow"`,
		`id="callflow-stage"`,
		`id="callflow-depth-badge"`,
		`id="callflow-cycle-badge"`,
		`id="callflow-zoom-out"`,
		`id="callflow-zoom-readout"`,
		`id="callflow-zoom-in"`,
		`id="callflow-zoom-fit"`,
		`id="callflow-zoom-reset"`,
		`id="callflow-viewport-wrap"`,
		`id="callflow-svg"`,
	} {
		if !strings.Contains(indexBody, tok) {
			t.Fatalf("index.html missing UNIT-03 token %q", tok)
		}
	}
	if strings.Contains(strings.ToLower(indexBody), " style=") {
		t.Fatalf("index.html must not contain inline style= attributes under strict style-src 'self' CSP")
	}

	cssBytes, err := fs.ReadFile(staticFiles, "static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	cssBody := string(cssBytes)
	for _, tok := range []string{
		".canvas-view-tablist",
		".canvas-view-tab",
		".callflow-stage",
		".callflow-toolbar",
		".callflow-viewport-wrap",
		".callflow-svg",
		".dag-depth-band",
		".dag-node",
		".dag-edge",
		".dag-edge-label",
	} {
		if !strings.Contains(cssBody, tok) {
			t.Fatalf("styles.css missing UNIT-03 selector %q", tok)
		}
	}

	jsBytes, err := fs.ReadFile(staticFiles, "static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	jsBody := string(jsBytes)
	for _, tok := range []string{
		"canvasView",
		"setCanvasView",
		"computeCallFlowLayout",
		"renderCallFlowDAG",
		"buildDagNodeElement",
		"fitCallFlowView",
		"resetCallFlowView",
		"zoomCallFlowBy",
		"applyCallFlowTransform",
		"collectSliceDisplayGraph",
		"MAX_SLICE_NODES",
		"MAX_SLICE_EDGES",
		"visited",
		"dag-edge-label",
		"reads_writes",
	} {
		if !strings.Contains(jsBody, tok) {
			t.Fatalf("app.js missing UNIT-03 token %q", tok)
		}
	}
	for _, styleSink := range []string{".style.", "cssText", `setAttribute('style'`, `setAttribute("style"`} {
		if strings.Contains(jsBody, styleSink) {
			t.Fatalf("app.js contains inline style sink %q forbidden under strict style-src 'self'", styleSink)
		}
	}

	// Build a multi-depth slice with adjacent, skip-layer, intra-depth, cyclic back-edges,
	// and an XSS payload in node name to verify live serving + CSP + API endpoints.
	g := &graph.ArchGraph{
		RepoName: "callflow-demo",
		Nodes: []graph.Node{
			{ID: "surface:http:POST /run", Layer: graph.LayerSurface, Kind: "http_route", Name: "POST /run <svg/onload=alert(1)>", File: "api.go", StartLine: 10},
			{ID: "middleware:Auth", Layer: graph.LayerMiddleware, Kind: "middleware", Name: "RequireAuth", Controls: []string{"auth_jwt"}},
			{ID: "domain:workerA", Layer: graph.LayerDomain, Kind: "func", Name: "workerA", File: "worker.go", StartLine: 20},
			{ID: "domain:workerB", Layer: graph.LayerDomain, Kind: "func", Name: "workerB", File: "worker.go", StartLine: 45},
			{ID: "sink:exec:cmd", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkExec, Name: "os/exec.Command", File: "exec.go", StartLine: 60, Metadata: map[string]string{"missing_context": "true"}},
			{ID: "sink:sql:audit", Layer: graph.LayerSink, Kind: "sink", SinkClass: graph.SinkSQL, Name: "db.Exec", File: "audit.go", StartLine: 18},
		},
		Edges: []graph.Edge{
			{From: "surface:http:POST /run", To: "middleware:Auth", Kind: graph.EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:Auth", To: "domain:workerA", Kind: graph.EdgeGuards, Controls: []string{"auth_jwt"}},
			{From: "domain:workerA", To: "domain:workerB", Kind: graph.EdgeCalls},
			{From: "domain:workerB", To: "domain:workerA", Kind: graph.EdgeCalls},
			{From: "domain:workerB", To: "sink:exec:cmd", Kind: graph.EdgeReadsWrites},
			{From: "surface:http:POST /run", To: "sink:sql:audit", Kind: graph.EdgeReadsWrites},
		},
	}

	srv, err := NewServer(Config{Graph: g, InitialMode: "architecture"})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	for _, asset := range []string{"/", "/styles.css", "/app.js"} {
		req := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+asset, nil)
		req.Host = srv.Addr()
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200", asset, rec.Code)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "style-src 'self'") {
			t.Fatalf("GET %s CSP missing strict script/style self: %q", asset, csp)
		}
	}

	sliceReq := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/api/slice?id=surface:http:POST+%2Frun", nil)
	sliceReq.Host = srv.Addr()
	sliceReq.Header.Set("X-Shadesmar-Token", srv.Token())
	sliceRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(sliceRec, sliceReq)
	if sliceRec.Code != http.StatusOK {
		t.Fatalf("GET /api/slice = %d, body=%s", sliceRec.Code, sliceRec.Body.String())
	}
	if strings.Contains(sliceRec.Body.String(), "<svg") {
		t.Fatalf("expected HTML-escaped JSON response for XSS node name, got raw <svg")
	}
	var sl graph.FeatureSlice
	if err := json.Unmarshal(sliceRec.Body.Bytes(), &sl); err != nil {
		t.Fatal(err)
	}
	if len(sl.Nodes) != 6 || len(sl.Edges) != 6 {
		t.Fatalf("unexpected slice shape: nodes=%d edges=%d", len(sl.Nodes), len(sl.Edges))
	}
}

type uiRoundTripFunc func(*http.Request) (*http.Response, error)

func (f uiRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestExplainCircuitOpenStatusCode(t *testing.T) {
	expSvc, err := explain.NewService(explain.Options{
		Provider: explain.ProviderAuto,
		HTTPClient: &http.Client{
			Transport: uiRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusInternalServerError,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("ollama error")),
				}, nil
			}),
		},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	srv, err := NewServer(Config{
		Graph:          sampleTestGraph(),
		ExplainEnabled: true,
		Explainer:      expSvc,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	// Trip the breaker (FailureThreshold=3).
	for i := range 3 {
		req := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/api/explain?id=sink:exec:cmd", nil)
		req.Host = srv.Addr()
		req.Header.Set("X-Shadesmar-Token", srv.Token())
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("trip call %d status = %d, want 502 (body=%s)", i, rec.Code, rec.Body.String())
		}
	}

	// Next call hits open circuit -> must return HTTP 503 Service Unavailable.
	req := httptest.NewRequest(http.MethodGet, "http://"+srv.Addr()+"/api/explain?id=sink:exec:cmd", nil)
	req.Host = srv.Addr()
	req.Header.Set("X-Shadesmar-Token", srv.Token())
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("open circuit status = %d, want 503 (body=%s)", rec.Code, rec.Body.String())
	}
}
