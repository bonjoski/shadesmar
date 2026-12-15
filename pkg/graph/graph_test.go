package graph

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestArchGraphNormalizeAndJSONRoundTrip(t *testing.T) {
	g := &ArchGraph{
		RepoName: "example",
		Nodes: []Node{
			{
				ID:                   "sink:sql:db_query",
				Layer:                LayerSink,
				Kind:                 "sink",
				SinkClass:            SinkSQL,
				Name:                 "db.QueryContext",
				File:                 "store/repo.go",
				StartLine:            42,
				EndLine:              45,
				Controls:             []string{"prepared_stmt", "auth_jwt", "prepared_stmt"},
				ReverseReachableFrom: []string{"surface:http:GET:/users", "surface:cli:users", "surface:http:GET:/users"},
			},
			{
				ID:        "surface:http:GET:/users",
				Layer:     LayerSurface,
				Kind:      "http_route",
				Name:      "GET /users",
				File:      "api/routes.go",
				StartLine: 10,
				EndLine:   12,
			},
		},
		Edges: []Edge{
			{
				From:     "surface:http:GET:/users",
				To:       "sink:sql:db_query",
				Kind:     EdgeCalls,
				Controls: []string{"rate_limit", "auth_jwt", "auth_jwt"},
			},
		},
		Warnings: []string{"b-warn", "a-warn", "a-warn"},
	}

	g.Normalize()
	if err := g.Validate(); err != nil {
		t.Fatalf("Validate() unexpected error: %v", err)
	}

	if g.SchemaVersion != SchemaVersion {
		t.Fatalf("SchemaVersion = %q, want %q", g.SchemaVersion, SchemaVersion)
	}
	if g.Nodes[0].ID != "sink:sql:db_query" {
		t.Fatalf("expected sorted first node sink:sql:db_query, got %q", g.Nodes[0].ID)
	}
	if len(g.Nodes[0].Controls) != 2 || g.Nodes[0].Controls[0] != "auth_jwt" {
		t.Fatalf("unexpected normalized controls: %#v", g.Nodes[0].Controls)
	}
	if len(g.Nodes[0].ReverseReachableFrom) != 2 || g.Nodes[0].ReverseReachableFrom[0] != "surface:cli:users" {
		t.Fatalf("unexpected normalized reverse_reachable_from: %#v", g.Nodes[0].ReverseReachableFrom)
	}
	if len(g.Warnings) != 2 || g.Warnings[0] != "a-warn" {
		t.Fatalf("unexpected normalized warnings: %#v", g.Warnings)
	}

	raw, err := json.Marshal(g)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var decoded ArchGraph
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("decoded Validate(): %v", err)
	}
	if len(decoded.Nodes) != 2 || len(decoded.Edges) != 1 {
		t.Fatalf("round-trip count mismatch: nodes=%d edges=%d", len(decoded.Nodes), len(decoded.Edges))
	}
}

func TestArchGraphValidateRejectsInvalidInputs(t *testing.T) {
	tests := []struct {
		name    string
		graph   *ArchGraph
		wantErr string
	}{
		{
			name:    "nil graph",
			graph:   nil,
			wantErr: "graph is nil",
		},
		{
			name: "duplicate node id",
			graph: &ArchGraph{
				Nodes: []Node{
					{ID: "n1", Layer: LayerSurface},
					{ID: "n1", Layer: LayerDomain},
				},
			},
			wantErr: "duplicate node id",
		},
		{
			name: "dangling edge",
			graph: &ArchGraph{
				Nodes: []Node{{ID: "n1", Layer: LayerSurface}},
				Edges: []Edge{{From: "n1", To: "missing", Kind: EdgeCalls}},
			},
			wantErr: "missing target node",
		},
		{
			name: "invalid layer",
			graph: &ArchGraph{
				Nodes: []Node{{ID: "n1", Layer: Layer("kernel")}},
			},
			wantErr: "invalid layer",
		},
		{
			name: "sink without sink_class",
			graph: &ArchGraph{
				Nodes: []Node{{ID: "n1", Layer: LayerSink}},
			},
			wantErr: "invalid sink_class",
		},
		{
			name: "non-sink with sink_class",
			graph: &ArchGraph{
				Nodes: []Node{{ID: "n1", Layer: LayerDomain, SinkClass: SinkExec}},
			},
			wantErr: "must not set sink_class",
		},
		{
			name: "invalid edge kind",
			graph: &ArchGraph{
				Nodes: []Node{{ID: "n1", Layer: LayerSurface}, {ID: "n2", Layer: LayerDomain}},
				Edges: []Edge{{From: "n1", To: "n2", Kind: EdgeKind("spawns")}},
			},
			wantErr: "invalid kind",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.graph.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestArchGraphValidateRejectsOversizedSlice(t *testing.T) {
	nodes := make([]Node, MaxSliceNodes+1)
	for i := range nodes {
		nodes[i] = Node{
			ID:    fmt.Sprintf("n-%d", i),
			Layer: LayerDomain,
		}
	}
	g := &ArchGraph{
		Nodes: nodes,
		Slices: []FeatureSlice{
			{
				FeatureID:  "feat-big",
				Entrypoint: nodes[0],
				Nodes:      nodes,
			},
		},
	}
	err := g.Validate()
	if err == nil || !strings.Contains(err.Error(), "MaxSliceNodes") {
		t.Fatalf("expected MaxSliceNodes error, got %v", err)
	}
}
