package ui

import (
	"context"
	"encoding/json"
	"errors"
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
		wg.Add(1)
		go func() {
			defer wg.Done()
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
		}()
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
