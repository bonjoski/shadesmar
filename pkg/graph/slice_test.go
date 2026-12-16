package graph

import (
	"fmt"
	"slices"
	"testing"
)

func TestBuildFeatureSlicesPrunesNoiseAndUtilityNodes(t *testing.T) {
	g := &ArchGraph{
		Nodes: []Node{
			{ID: "surface:http:GET /orders", Layer: LayerSurface, Kind: "http_route", Name: "GET /orders", File: "routes.go", StartLine: 10},
			{ID: "middleware:RequireJWT", Layer: LayerMiddleware, Kind: "middleware", Name: "RequireJWT", Controls: []string{"auth_jwt"}},
			{ID: "domain:orderHandler", Layer: LayerDomain, Kind: "func", Name: "example.com/svc.orderHandler", File: "orders.go", StartLine: 20},
			{ID: "domain:fmt.Sprintf", Layer: LayerDomain, Kind: "func", Name: "fmt.Sprintf"},
			{ID: "domain:log/slog.Info", Layer: LayerDomain, Kind: "func", Name: "log/slog.Info"},
			{ID: "sink:sql:db.Query", Layer: LayerSink, Kind: "sink", SinkClass: SinkSQL, Name: "database/sql.DB.Query", File: "orders.go", StartLine: 45},
		},
		Edges: []Edge{
			{From: "surface:http:GET /orders", To: "middleware:RequireJWT", Kind: EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT", To: "domain:orderHandler", Kind: EdgeGuards, Controls: []string{"auth_jwt"}},
			{From: "domain:orderHandler", To: "domain:fmt.Sprintf", Kind: EdgeCalls},
			{From: "domain:orderHandler", To: "domain:log/slog.Info", Kind: EdgeCalls},
			{From: "domain:orderHandler", To: "sink:sql:db.Query", Kind: EdgeReadsWrites, Controls: []string{"auth_jwt"}},
		},
	}

	// Add 40 non-causal domain utility nodes to exceed DefaultSliceTargetNodes (30).
	for i := 0; i < 40; i++ {
		id := fmt.Sprintf("domain:util_%02d", i)
		g.Nodes = append(g.Nodes, Node{
			ID:    id,
			Layer: LayerDomain,
			Kind:  "func",
			Name:  fmt.Sprintf("example.com/svc.util_%02d", i),
		})
		g.Edges = append(g.Edges, Edge{
			From: "domain:orderHandler",
			To:   id,
			Kind: EdgeCalls,
		})
	}

	if err := g.BuildFeatureSlices(SliceOptions{}); err != nil {
		t.Fatalf("BuildFeatureSlices() error: %v", err)
	}
	if len(g.Slices) != 1 {
		t.Fatalf("len(g.Slices) = %d, want 1", len(g.Slices))
	}

	sl := g.Slices[0]
	if len(sl.Nodes) != DefaultSliceTargetNodes {
		t.Fatalf("len(sl.Nodes) = %d, want pruned to %d", len(sl.Nodes), DefaultSliceTargetNodes)
	}
	if sl.UnguardedSinkCount != 0 {
		t.Fatalf("UnguardedSinkCount = %d, want 0", sl.UnguardedSinkCount)
	}

	var hasSink, hasMW, hasNoise bool
	for _, n := range sl.Nodes {
		switch n.ID {
		case "sink:sql:db.Query":
			hasSink = true
		case "middleware:RequireJWT":
			hasMW = true
		case "domain:fmt.Sprintf", "domain:log/slog.Info":
			hasNoise = true
		}
	}
	if !hasSink || !hasMW || hasNoise {
		t.Fatalf("unexpected slice contents: hasSink=%t hasMW=%t hasNoise=%t", hasSink, hasMW, hasNoise)
	}
}

func TestReverseBlastRadiusAndSliceIsolation(t *testing.T) {
	g := &ArchGraph{
		Nodes: []Node{
			{ID: "surface:http:POST /private", Layer: LayerSurface, Kind: "http_route", Name: "POST /private"},
			{ID: "surface:http:GET /public", Layer: LayerSurface, Kind: "http_route", Name: "GET /public"},
			{ID: "middleware:RequireJWT", Layer: LayerMiddleware, Kind: "middleware", Name: "RequireJWT", Controls: []string{"auth_jwt"}},
			{ID: "domain:privateHandler", Layer: LayerDomain, Kind: "func", Name: "privateHandler"},
			{ID: "domain:publicHandler", Layer: LayerDomain, Kind: "func", Name: "publicHandler"},
			{ID: "domain:guardedBranch", Layer: LayerDomain, Kind: "func", Name: "guardedBranch", Controls: []string{"input_validation"}},
			{ID: "domain:unguardedBranch", Layer: LayerDomain, Kind: "func", Name: "unguardedBranch"},
			{ID: "domain:sharedExec", Layer: LayerDomain, Kind: "func", Name: "sharedExec"},
			{ID: "sink:exec:cmd", Layer: LayerSink, Kind: "sink", SinkClass: SinkExec, Name: "os/exec.Command"},
		},
		Edges: []Edge{
			{From: "surface:http:POST /private", To: "middleware:RequireJWT", Kind: EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT", To: "domain:privateHandler", Kind: EdgeGuards, Controls: []string{"auth_jwt"}},
			// Intentionally pollute EdgeCalls.Controls like multi-entrypoint AST traces can do.
			{From: "domain:privateHandler", To: "domain:sharedExec", Kind: EdgeCalls, Controls: []string{"auth_jwt"}},
			{From: "surface:http:GET /public", To: "domain:publicHandler", Kind: EdgeRoutesTo},
			{From: "domain:publicHandler", To: "domain:guardedBranch", Kind: EdgeCalls, Controls: []string{"input_validation"}},
			{From: "domain:publicHandler", To: "domain:unguardedBranch", Kind: EdgeCalls},
			{From: "domain:guardedBranch", To: "domain:sharedExec", Kind: EdgeCalls, Controls: []string{"input_validation"}},
			{From: "domain:unguardedBranch", To: "domain:sharedExec", Kind: EdgeCalls},
			{
				From:          "domain:sharedExec",
				To:            "sink:exec:cmd",
				Kind:          EdgeReadsWrites,
				Controls:      []string{"auth_jwt", "input_validation"},
				UnguardedRisk: true,
			},
		},
	}

	if err := g.BuildFeatureSlices(SliceOptions{}); err != nil {
		t.Fatalf("BuildFeatureSlices() error: %v", err)
	}

	// Verify reverse blast-radius index on sink node.
	br, ok := g.LookupReverseBlastRadius("sink:exec:cmd")
	if !ok {
		t.Fatal("expected reverse blast radius lookup for sink:exec:cmd")
	}
	if len(br.Entrypoints) != 2 {
		t.Fatalf("len(Entrypoints) = %d, want 2: %#v", len(br.Entrypoints), br.Entrypoints)
	}
	wantUnguarded := []string{"surface:http:GET /public"}
	if !slices.Equal(br.UnguardedEntrypoints, wantUnguarded) {
		t.Fatalf("UnguardedEntrypoints = %v, want %v", br.UnguardedEntrypoints, wantUnguarded)
	}

	// Verify slice-level isolation: POST /private must be guarded (0), GET /public unguarded (1).
	for _, sl := range g.Slices {
		switch sl.FeatureID {
		case "surface:http:POST /private":
			if sl.UnguardedSinkCount != 0 {
				t.Fatalf("POST /private UnguardedSinkCount = %d, want 0", sl.UnguardedSinkCount)
			}
			for _, e := range sl.Edges {
				if e.To == "sink:exec:cmd" {
					if e.UnguardedRisk {
						t.Fatalf("POST /private sink edge should not be unguarded: %#v", e)
					}
					if slices.Contains(e.Controls, "input_validation") {
						t.Fatalf("POST /private leaked input_validation control from GET /public: %#v", e)
					}
				}
			}
		case "surface:http:GET /public":
			if sl.UnguardedSinkCount != 1 {
				t.Fatalf("GET /public UnguardedSinkCount = %d, want 1", sl.UnguardedSinkCount)
			}
		default:
			t.Fatalf("unexpected slice %q", sl.FeatureID)
		}
	}
}

func TestBuildFeatureSlicesHandlesCyclesAndInsecureTLS(t *testing.T) {
	g := &ArchGraph{
		Nodes: []Node{
			{ID: "surface:mcp:fetch", Layer: LayerSurface, Kind: "mcp_tool", Name: "fetch"},
			{ID: "middleware:Auth", Layer: LayerMiddleware, Kind: "middleware", Name: "Auth", Controls: []string{"auth_rbac"}},
			{ID: "domain:a", Layer: LayerDomain, Kind: "func", Name: "a"},
			{ID: "domain:b", Layer: LayerDomain, Kind: "func", Name: "b"},
			{
				ID:        "sink:tls:cfg",
				Layer:     LayerSink,
				Kind:      "sink",
				SinkClass: SinkTLS,
				Name:      "tls.Config",
				Metadata:  map[string]string{"insecure_skip_verify": "true"},
			},
		},
		Edges: []Edge{
			{From: "surface:mcp:fetch", To: "middleware:Auth", Kind: EdgeRoutesTo, Controls: []string{"auth_rbac"}},
			{From: "middleware:Auth", To: "domain:a", Kind: EdgeGuards, Controls: []string{"auth_rbac"}},
			{From: "domain:a", To: "domain:b", Kind: EdgeCalls},
			{From: "domain:b", To: "domain:a", Kind: EdgeCalls},
			{From: "domain:b", To: "sink:tls:cfg", Kind: EdgeReadsWrites, Controls: []string{"auth_rbac"}, UnguardedRisk: true},
		},
	}

	if err := g.BuildFeatureSlices(SliceOptions{}); err != nil {
		t.Fatalf("BuildFeatureSlices() error on cycle: %v", err)
	}
	if len(g.Slices) != 1 || g.Slices[0].UnguardedSinkCount != 1 {
		t.Fatalf("expected insecure_skip_verify TLS sink to remain unguarded in slice: %#v", g.Slices)
	}
}

func TestIsNoiseNodeDoesNotMisclassifyCustomPackages(t *testing.T) {
	if !IsNoiseNode(Node{Layer: LayerDomain, Name: "fmt.Sprintf"}) {
		t.Fatal("expected fmt.Sprintf to be classified as noise")
	}
	if !IsNoiseNode(Node{Layer: LayerDomain, Name: "log/slog.(*Logger).Info"}) {
		t.Fatal("expected log/slog.(*Logger).Info to be classified as noise")
	}
	if IsNoiseNode(Node{Layer: LayerDomain, Name: "github.com/acme/fmt.Render"}) {
		t.Fatal("must not misclassify custom package github.com/acme/fmt as stdlib fmt noise")
	}
	if IsNoiseNode(Node{Layer: LayerDomain, Name: "fmt.Sprintf", Controls: []string{"custom_guard"}}) {
		t.Fatal("must never classify control-bearing node as noise")
	}
	if IsNoiseNode(Node{Layer: LayerSink, SinkClass: SinkExec, Name: "fmt.Sprintf"}) {
		t.Fatal("must never classify sink node as noise")
	}
}

func TestSliceIgnoresPreMergedSinkControlsAcrossEntrypoints(t *testing.T) {
	// Regression test for cross-entrypoint EdgeReadsWrites.Controls pollution when
	// another entrypoint (e.g., at maxCallDepth) reached sharedExec without guards
	// while the global EdgeReadsWrites had UnguardedRisk=false + Controls=["auth_jwt"].
	g := &ArchGraph{
		Nodes: []Node{
			{ID: "surface:http:POST /private", Layer: LayerSurface, Kind: "http_route", Name: "POST /private"},
			{ID: "surface:http:GET /public", Layer: LayerSurface, Kind: "http_route", Name: "GET /public"},
			{ID: "middleware:RequireJWT", Layer: LayerMiddleware, Kind: "middleware", Name: "RequireJWT", Controls: []string{"auth_jwt"}},
			{ID: "domain:privateHandler", Layer: LayerDomain, Kind: "func", Name: "privateHandler"},
			{ID: "domain:publicHandler", Layer: LayerDomain, Kind: "func", Name: "publicHandler"},
			{ID: "domain:sharedExec", Layer: LayerDomain, Kind: "func", Name: "sharedExec"},
			{ID: "sink:exec:cmd", Layer: LayerSink, Kind: "sink", SinkClass: SinkExec, Name: "os/exec.Command"},
		},
		Edges: []Edge{
			{From: "surface:http:POST /private", To: "middleware:RequireJWT", Kind: EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT", To: "domain:privateHandler", Kind: EdgeGuards, Controls: []string{"auth_jwt"}},
			{From: "domain:privateHandler", To: "domain:sharedExec", Kind: EdgeCalls, Controls: []string{"auth_jwt"}},
			{From: "surface:http:GET /public", To: "domain:publicHandler", Kind: EdgeRoutesTo},
			{From: "domain:publicHandler", To: "domain:sharedExec", Kind: EdgeCalls},
			{
				From:          "domain:sharedExec",
				To:            "sink:exec:cmd",
				Kind:          EdgeReadsWrites,
				Controls:      []string{"auth_jwt"},
				UnguardedRisk: false, // simulates unguarded trace truncated at maxCallDepth
			},
		},
	}

	if err := g.BuildFeatureSlices(SliceOptions{}); err != nil {
		t.Fatalf("BuildFeatureSlices() error: %v", err)
	}

	for _, sl := range g.Slices {
		if sl.FeatureID != "surface:http:GET /public" {
			continue
		}
		if sl.UnguardedSinkCount != 1 {
			t.Fatalf("GET /public UnguardedSinkCount = %d, want 1", sl.UnguardedSinkCount)
		}
		for _, e := range sl.Edges {
			if e.To == "sink:exec:cmd" {
				if !e.UnguardedRisk {
					t.Fatalf("expected GET /public sink edge UnguardedRisk=true, got %#v", e)
				}
				if slices.Contains(e.Controls, "auth_jwt") {
					t.Fatalf("GET /public sink edge leaked auth_jwt from POST /private: %#v", e)
				}
			}
		}
	}
}

func TestSliceIgnoresLeakedEdgeGuardsThroughSharedNonControlMiddleware(t *testing.T) {
	// Regression test for r1.Use(RequireJWT, LogMW) + r2.Use(LogMW) sharing
	// LogMW -> sharedExec (EdgeGuards) with pre-merged auth_jwt from r1.
	g := &ArchGraph{
		Nodes: []Node{
			{ID: "surface:http:POST /private", Layer: LayerSurface, Kind: "http_route", Name: "POST /private"},
			{ID: "surface:http:GET /public", Layer: LayerSurface, Kind: "http_route", Name: "GET /public"},
			{ID: "middleware:RequireJWT", Layer: LayerMiddleware, Kind: "middleware", Name: "RequireJWT", Controls: []string{"auth_jwt"}},
			{ID: "middleware:LogMW", Layer: LayerMiddleware, Kind: "middleware", Name: "LogMW"},
			{ID: "middleware:AuditMW", Layer: LayerMiddleware, Kind: "middleware", Name: "AuditMW"},
			{ID: "domain:sharedHandler", Layer: LayerDomain, Kind: "func", Name: "sharedHandler"},
			{ID: "sink:exec:cmd", Layer: LayerSink, Kind: "sink", SinkClass: SinkExec, Name: "os/exec.Command"},
		},
		Edges: []Edge{
			{From: "surface:http:POST /private", To: "middleware:RequireJWT", Kind: EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:RequireJWT", To: "middleware:LogMW", Kind: EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "surface:http:GET /public", To: "middleware:LogMW", Kind: EdgeRoutesTo},
			{From: "middleware:LogMW", To: "middleware:AuditMW", Kind: EdgeRoutesTo, Controls: []string{"auth_jwt"}},
			{From: "middleware:AuditMW", To: "domain:sharedHandler", Kind: EdgeGuards, Controls: []string{"auth_jwt"}},
			{From: "domain:sharedHandler", To: "sink:exec:cmd", Kind: EdgeReadsWrites, Controls: []string{"auth_jwt"}, UnguardedRisk: true},
		},
	}

	if err := g.BuildFeatureSlices(SliceOptions{}); err != nil {
		t.Fatalf("BuildFeatureSlices() error: %v", err)
	}
	for _, sl := range g.Slices {
		switch sl.FeatureID {
		case "surface:http:POST /private":
			if sl.UnguardedSinkCount != 0 {
				t.Fatalf("POST /private UnguardedSinkCount = %d, want 0", sl.UnguardedSinkCount)
			}
		case "surface:http:GET /public":
			if sl.UnguardedSinkCount != 1 {
				t.Fatalf("GET /public UnguardedSinkCount = %d, want 1", sl.UnguardedSinkCount)
			}
			for _, e := range sl.Edges {
				if e.To == "sink:exec:cmd" {
					if !e.UnguardedRisk || slices.Contains(e.Controls, "auth_jwt") {
						t.Fatalf("GET /public leaked auth_jwt via shared LogMW: %#v", e)
					}
				}
				if (e.Kind == EdgeGuards || (e.Kind == EdgeRoutesTo && e.From != sl.Entrypoint.ID)) && slices.Contains(e.Controls, "auth_jwt") {
					t.Fatalf("GET /public leaked auth_jwt badge on non-sink edge %#v", e)
				}
			}
		}
	}
}

func TestLookupReverseBlastRadiusIgnoresDiffRemovedEdges(t *testing.T) {
	overlay := &ArchGraph{
		Nodes: []Node{
			{ID: "surface:http:GET /fixed", Layer: LayerSurface, Kind: "http_route", Name: "GET /fixed"},
			{ID: "middleware:RequireJWT", Layer: LayerMiddleware, Kind: "middleware", Name: "RequireJWT", Controls: []string{"auth_jwt"}, DiffState: DiffAdded},
			{ID: "domain:handler", Layer: LayerDomain, Kind: "func", Name: "handler"},
			{ID: "sink:exec:cmd", Layer: LayerSink, Kind: "sink", SinkClass: SinkExec, Name: "os/exec.Command", ReverseReachableFrom: []string{"surface:http:GET /fixed"}},
		},
		Edges: []Edge{
			{From: "surface:http:GET /fixed", To: "middleware:RequireJWT", Kind: EdgeRoutesTo, Controls: []string{"auth_jwt"}, DiffState: DiffAdded},
			{From: "middleware:RequireJWT", To: "domain:handler", Kind: EdgeGuards, Controls: []string{"auth_jwt"}, DiffState: DiffAdded},
			{From: "domain:handler", To: "sink:exec:cmd", Kind: EdgeReadsWrites, Controls: []string{"auth_jwt"}, UnguardedRisk: false},
		},
		Slices: []FeatureSlice{
			{
				FeatureID:  "surface:http:GET /fixed",
				Entrypoint: Node{ID: "surface:http:GET /fixed", Layer: LayerSurface, Kind: "http_route", Name: "GET /fixed"},
				Nodes: []Node{
					{ID: "surface:http:GET /fixed", Layer: LayerSurface, Kind: "http_route", Name: "GET /fixed"},
					{ID: "middleware:RequireJWT", Layer: LayerMiddleware, Kind: "middleware", Name: "RequireJWT", Controls: []string{"auth_jwt"}, DiffState: DiffAdded},
					{ID: "domain:handler", Layer: LayerDomain, Kind: "func", Name: "handler"},
					{ID: "sink:exec:cmd", Layer: LayerSink, Kind: "sink", SinkClass: SinkExec, Name: "os/exec.Command"},
				},
				Edges: []Edge{
					{From: "surface:http:GET /fixed", To: "domain:handler", Kind: EdgeRoutesTo, DiffState: DiffRemoved},
					{From: "surface:http:GET /fixed", To: "middleware:RequireJWT", Kind: EdgeRoutesTo, Controls: []string{"auth_jwt"}, DiffState: DiffAdded},
					{From: "middleware:RequireJWT", To: "domain:handler", Kind: EdgeGuards, Controls: []string{"auth_jwt"}, DiffState: DiffAdded},
					{From: "domain:handler", To: "sink:exec:cmd", Kind: EdgeReadsWrites, UnguardedRisk: true, DiffState: DiffRemoved},
					{From: "domain:handler", To: "sink:exec:cmd", Kind: EdgeReadsWrites, Controls: []string{"auth_jwt"}, UnguardedRisk: false, DiffState: DiffAdded},
				},
				UnguardedSinkCount: 0,
			},
		},
	}

	br, ok := overlay.LookupReverseBlastRadius("sink:exec:cmd")
	if !ok {
		t.Fatal("expected blast radius result for sink:exec:cmd")
	}
	if len(br.UnguardedEntrypoints) != 0 {
		t.Fatalf("expected 0 unguarded entrypoints after DiffRemoved path, got %v", br.UnguardedEntrypoints)
	}
}

func TestFilterByTrustTierAndTrustBoundaryValidation(t *testing.T) {
	g := &ArchGraph{
		Nodes: []Node{
			{ID: "surface:http:GET /api", Layer: LayerSurface, Kind: "http_route", Name: "GET /api"},
			{ID: "surface:grpc:RegisterEchoServer", Layer: LayerSurface, Kind: "grpc_service", Name: "RegisterEchoServer"},
			{ID: "surface:mcp:fetch", Layer: LayerSurface, Kind: "mcp_tool", Name: "fetch"},
			{ID: "surface:cli:run", Layer: LayerSurface, Kind: "cli_cmd", Name: "run"},
			{ID: "domain:sharedExec", Layer: LayerDomain, Kind: "func", Name: "sharedExec"},
			{ID: "sink:exec:cmd", Layer: LayerSink, Kind: "sink", SinkClass: SinkExec, Name: "os/exec.Command"},
			{ID: "sink:fs:cliFile", Layer: LayerSink, Kind: "sink", SinkClass: SinkFS, Name: "os.ReadFile"},
		},
		Edges: []Edge{
			{From: "surface:http:GET /api", To: "domain:sharedExec", Kind: EdgeRoutesTo},
			{From: "surface:grpc:RegisterEchoServer", To: "domain:sharedExec", Kind: EdgeRoutesTo},
			{From: "surface:mcp:fetch", To: "domain:sharedExec", Kind: EdgeRoutesTo},
			{From: "surface:cli:run", To: "sink:fs:cliFile", Kind: EdgeReadsWrites},
			{From: "domain:sharedExec", To: "sink:exec:cmd", Kind: EdgeReadsWrites},
		},
	}
	if err := g.BuildFeatureSlices(SliceOptions{}); err != nil {
		t.Fatalf("BuildFeatureSlices: %v", err)
	}

	netGraph, err := g.FilterByTrustTier(TrustTierNetwork)
	if err != nil {
		t.Fatalf("FilterByTrustTier(network): %v", err)
	}
	if len(netGraph.Slices) != 2 {
		t.Fatalf("expected 2 network slices (http + grpc), got %d", len(netGraph.Slices))
	}
	for _, sl := range netGraph.Slices {
		if sl.TrustBoundary != TrustBoundaryNetworkHTTP && sl.TrustBoundary != TrustBoundaryNetworkGRPC {
			t.Fatalf("unexpected non-network slice %q (%q)", sl.FeatureID, sl.TrustBoundary)
		}
	}
	for _, n := range netGraph.Nodes {
		if n.ID == "sink:fs:cliFile" || n.ID == "surface:cli:run" || n.ID == "surface:mcp:fetch" {
			t.Fatalf("unexpected non-network node leaked into network graph: %s", n.ID)
		}
		if n.ID == "sink:exec:cmd" {
			if slices.Contains(n.ReverseReachableFrom, "surface:mcp:fetch") {
				t.Fatalf("ReverseReachableFrom leaked filtered-out mcp entrypoint: %v", n.ReverseReachableFrom)
			}
			if len(n.ReverseReachableFrom) != 2 {
				t.Fatalf("expected 2 network callers on sink:exec:cmd, got %v", n.ReverseReachableFrom)
			}
		}
	}

	cliGraph, err := g.FilterByTrustTier(TrustTierCLI)
	if err != nil {
		t.Fatalf("FilterByTrustTier(cli): %v", err)
	}
	if len(cliGraph.Slices) != 1 || cliGraph.Slices[0].TrustBoundary != TrustBoundaryLocalCLI {
		t.Fatalf("expected 1 local_cli slice, got %#v", cliGraph.Slices)
	}

	if _, err := ParseTrustTier("invalid"); err == nil {
		t.Fatal("expected ParseTrustTier(invalid) error")
	}
}
