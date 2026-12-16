package graph

import (
	"fmt"
	"slices"
)

const (
	// SchemaVersion identifies the canonical ArchGraph JSON schema.
	SchemaVersion = "shadesmar.graph.v1"

	// MaxSliceNodes bounds the number of nodes in a single feature slice view.
	MaxSliceNodes = 2000
	// MaxSliceEdges bounds the number of edges in a single feature slice view.
	MaxSliceEdges = 5000

	// MaxGraphNodes bounds the total nodes in an ArchGraph to prevent unbounded memory growth.
	MaxGraphNodes = 20000
	// MaxGraphEdges bounds the total edges in an ArchGraph to prevent unbounded memory growth.
	MaxGraphEdges = 50000

	// MaxFileBytes bounds the maximum size of a single inspected source file (2 MiB).
	MaxFileBytes = 2 << 20
	// MaxConfigBytes bounds the maximum size of .shadesmar.yaml (256 KiB).
	MaxConfigBytes = 256 << 10
)

// Layer identifies the architectural swimlane for a Node.
type Layer string

const (
	LayerSurface    Layer = "surface"
	LayerMiddleware Layer = "middleware"
	LayerDomain     Layer = "domain"
	LayerSink       Layer = "sink"
)

// Valid reports whether l is a recognized architectural layer.
func (l Layer) Valid() bool {
	switch l {
	case LayerSurface, LayerMiddleware, LayerDomain, LayerSink:
		return true
	default:
		return false
	}
}

// SinkClass categorizes privileged security or data sinks.
type SinkClass string

const (
	SinkSQL    SinkClass = "sql"
	SinkExec   SinkClass = "exec"
	SinkFS     SinkClass = "fs"
	SinkSSRF   SinkClass = "ssrf"
	SinkTLS    SinkClass = "tls"
	SinkSecret SinkClass = "secret"
)

// Valid reports whether s is a recognized sink class.
func (s SinkClass) Valid() bool {
	switch s {
	case SinkSQL, SinkExec, SinkFS, SinkSSRF, SinkTLS, SinkSecret:
		return true
	default:
		return false
	}
}

// EdgeKind categorizes relationships between graph nodes.
type EdgeKind string

const (
	EdgeRoutesTo    EdgeKind = "routes_to"
	EdgeGuards      EdgeKind = "guards"
	EdgeCalls       EdgeKind = "calls"
	EdgeReadsWrites EdgeKind = "reads_writes"
)

// Valid reports whether k is a recognized edge kind.
func (k EdgeKind) Valid() bool {
	switch k {
	case EdgeRoutesTo, EdgeGuards, EdgeCalls, EdgeReadsWrites:
		return true
	default:
		return false
	}
}

// DiffState indicates PR delta status for nodes and edges.
type DiffState string

const (
	DiffUnchanged DiffState = ""
	DiffAdded     DiffState = "added"
	DiffModified  DiffState = "modified"
	DiffRemoved   DiffState = "removed"
)

// Valid reports whether d is a recognized diff state.
func (d DiffState) Valid() bool {
	switch d {
	case DiffUnchanged, DiffAdded, DiffModified, DiffRemoved:
		return true
	default:
		return false
	}
}

// Node represents a component in one of the four architectural layers.
type Node struct {
	ID                   string            `json:"id"`
	Layer                Layer             `json:"layer"`
	Kind                 string            `json:"kind"`
	SinkClass            SinkClass         `json:"sink_class,omitempty"`
	Name                 string            `json:"name"`
	File                 string            `json:"file"`
	StartLine            int               `json:"start_line"`
	EndLine              int               `json:"end_line"`
	Controls             []string          `json:"controls,omitempty"`
	DiffState            DiffState         `json:"diff_state,omitempty"`
	ReverseReachableFrom []string          `json:"reverse_reachable_from,omitempty"`
	Metadata             map[string]string `json:"metadata,omitempty"`
}

// Edge represents a directed causal or trust-boundary relationship between two nodes.
type Edge struct {
	From          string    `json:"from"`
	To            string    `json:"to"`
	Kind          EdgeKind  `json:"kind"`
	Controls      []string  `json:"controls,omitempty"`
	UnguardedRisk bool      `json:"unguarded_risk,omitempty"`
	DiffState     DiffState `json:"diff_state,omitempty"`
}

// FeatureSlice captures an entrypoint-scoped causal slice across all four layers.
type FeatureSlice struct {
	FeatureID          string `json:"feature_id"`
	Entrypoint         Node   `json:"entrypoint"`
	Nodes              []Node `json:"nodes"`
	Edges              []Edge `json:"edges"`
	UnguardedSinkCount int    `json:"unguarded_sink_count"`
}

// ArchGraph is the canonical architecture and security graph emitted by Shadesmar.
type ArchGraph struct {
	SchemaVersion string         `json:"schema_version"`
	RepoName      string         `json:"repo_name,omitempty"`
	Nodes         []Node         `json:"nodes"`
	Edges         []Edge         `json:"edges"`
	Slices        []FeatureSlice `json:"slices,omitempty"`
	Warnings      []string       `json:"warnings,omitempty"`
}

// Normalize deterministically sorts and deduplicates all slices inside g.
func (g *ArchGraph) Normalize() {
	if g == nil {
		return
	}
	if g.SchemaVersion == "" {
		g.SchemaVersion = SchemaVersion
	}
	if g.Nodes == nil {
		g.Nodes = []Node{}
	}
	if g.Edges == nil {
		g.Edges = []Edge{}
	}

	for i := range g.Nodes {
		normalizeNode(&g.Nodes[i])
	}
	slices.SortFunc(g.Nodes, compareNodes)

	for i := range g.Edges {
		g.Edges[i].Controls = dedupSorted(g.Edges[i].Controls)
	}
	slices.SortFunc(g.Edges, compareEdges)

	for i := range g.Slices {
		if g.Slices[i].Nodes == nil {
			g.Slices[i].Nodes = []Node{}
		}
		if g.Slices[i].Edges == nil {
			g.Slices[i].Edges = []Edge{}
		}
		normalizeNode(&g.Slices[i].Entrypoint)
		for j := range g.Slices[i].Nodes {
			normalizeNode(&g.Slices[i].Nodes[j])
		}
		slices.SortFunc(g.Slices[i].Nodes, compareNodes)
		for j := range g.Slices[i].Edges {
			g.Slices[i].Edges[j].Controls = dedupSorted(g.Slices[i].Edges[j].Controls)
		}
		slices.SortFunc(g.Slices[i].Edges, compareEdges)
	}
	slices.SortFunc(g.Slices, func(a, b FeatureSlice) int {
		if a.FeatureID < b.FeatureID {
			return -1
		}
		if a.FeatureID > b.FeatureID {
			return 1
		}
		return 0
	})

	g.Warnings = dedupSorted(g.Warnings)
}

// Validate enforces structural, semantic, and capacity invariants on g.
func (g *ArchGraph) Validate() error {
	if g == nil {
		return fmt.Errorf("graph is nil")
	}
	if g.SchemaVersion != "" && g.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported schema_version %q", g.SchemaVersion)
	}
	if len(g.Nodes) > MaxGraphNodes {
		return fmt.Errorf("graph node count %d exceeds MaxGraphNodes (%d)", len(g.Nodes), MaxGraphNodes)
	}
	if len(g.Edges) > MaxGraphEdges {
		return fmt.Errorf("graph edge count %d exceeds MaxGraphEdges (%d)", len(g.Edges), MaxGraphEdges)
	}

	nodeSet, err := validateNodesAndEdges(g.Nodes, g.Edges)
	if err != nil {
		return err
	}

	sliceIDs := make(map[string]struct{}, len(g.Slices))
	for i := range g.Slices {
		sl := &g.Slices[i]
		if sl.FeatureID == "" {
			return fmt.Errorf("slice[%d] has empty feature_id", i)
		}
		if _, dup := sliceIDs[sl.FeatureID]; dup {
			return fmt.Errorf("duplicate slice feature_id %q", sl.FeatureID)
		}
		sliceIDs[sl.FeatureID] = struct{}{}

		if len(sl.Nodes) > MaxSliceNodes {
			return fmt.Errorf("slice %q node count %d exceeds MaxSliceNodes (%d)", sl.FeatureID, len(sl.Nodes), MaxSliceNodes)
		}
		if len(sl.Edges) > MaxSliceEdges {
			return fmt.Errorf("slice %q edge count %d exceeds MaxSliceEdges (%d)", sl.FeatureID, len(sl.Edges), MaxSliceEdges)
		}
		if err := validateNode(sl.Entrypoint); err != nil {
			return fmt.Errorf("slice %q entrypoint: %w", sl.FeatureID, err)
		}
		if _, ok := nodeSet[sl.Entrypoint.ID]; len(nodeSet) > 0 && !ok {
			return fmt.Errorf("slice %q entrypoint %q not in graph nodes", sl.FeatureID, sl.Entrypoint.ID)
		}
		if _, err := validateNodesAndEdges(sl.Nodes, sl.Edges); err != nil {
			return fmt.Errorf("slice %q: %w", sl.FeatureID, err)
		}
	}
	return nil
}

func validateNodesAndEdges(nodes []Node, edges []Edge) (map[string]struct{}, error) {
	nodeSet := make(map[string]struct{}, len(nodes))
	for i := range nodes {
		if err := validateNode(nodes[i]); err != nil {
			return nil, fmt.Errorf("node[%d]: %w", i, err)
		}
		if _, dup := nodeSet[nodes[i].ID]; dup {
			return nil, fmt.Errorf("duplicate node id %q", nodes[i].ID)
		}
		nodeSet[nodes[i].ID] = struct{}{}
	}
	for i := range edges {
		e := edges[i]
		if !e.Kind.Valid() {
			return nil, fmt.Errorf("edge[%d] (%s -> %s) has invalid kind %q", i, e.From, e.To, e.Kind)
		}
		if !e.DiffState.Valid() {
			return nil, fmt.Errorf("edge[%d] (%s -> %s) has invalid diff_state %q", i, e.From, e.To, e.DiffState)
		}
		if _, ok := nodeSet[e.From]; !ok {
			return nil, fmt.Errorf("edge[%d] references missing source node %q", i, e.From)
		}
		if _, ok := nodeSet[e.To]; !ok {
			return nil, fmt.Errorf("edge[%d] references missing target node %q", i, e.To)
		}
	}
	return nodeSet, nil
}

func validateNode(n Node) error {
	if n.ID == "" {
		return fmt.Errorf("empty node id")
	}
	if !n.Layer.Valid() {
		return fmt.Errorf("node %q has invalid layer %q", n.ID, n.Layer)
	}
	if n.Layer == LayerSink {
		if !n.SinkClass.Valid() {
			return fmt.Errorf("sink node %q has invalid sink_class %q", n.ID, n.SinkClass)
		}
	} else if n.SinkClass != "" {
		return fmt.Errorf("non-sink node %q (%s) must not set sink_class %q", n.ID, n.Layer, n.SinkClass)
	}
	if !n.DiffState.Valid() {
		return fmt.Errorf("node %q has invalid diff_state %q", n.ID, n.DiffState)
	}
	return nil
}

func normalizeNode(n *Node) {
	n.Controls = dedupSorted(n.Controls)
	n.ReverseReachableFrom = dedupSorted(n.ReverseReachableFrom)
}

func dedupSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v != "" {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func compareNodes(a, b Node) int {
	if a.ID < b.ID {
		return -1
	}
	if a.ID > b.ID {
		return 1
	}
	return 0
}

func compareEdges(a, b Edge) int {
	if a.From != b.From {
		if a.From < b.From {
			return -1
		}
		return 1
	}
	if a.To != b.To {
		if a.To < b.To {
			return -1
		}
		return 1
	}
	if a.Kind < b.Kind {
		return -1
	}
	if a.Kind > b.Kind {
		return 1
	}
	return 0
}
