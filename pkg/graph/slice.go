package graph

import (
	"fmt"
	"slices"
	"strings"
)

const (
	// DefaultSliceTargetNodes is the target node budget per pruned feature slice.
	DefaultSliceTargetNodes = 30
)

// SliceOptions configures feature-slice pruning and reverse blast-radius indexing.
type SliceOptions struct {
	// TargetMaxNodes caps non-essential domain nodes retained in each feature slice.
	// Zero uses DefaultSliceTargetNodes (30). Values above MaxSliceNodes are clamped.
	TargetMaxNodes int
}

func (o SliceOptions) targetMaxNodes() int {
	n := o.TargetMaxNodes
	if n <= 0 {
		n = DefaultSliceTargetNodes
	}
	if n > MaxSliceNodes {
		n = MaxSliceNodes
	}
	return n
}

// ReverseBlastRadius summarizes all surface entrypoints that can reach a target node.
type ReverseBlastRadius struct {
	Target               Node     `json:"target"`
	Entrypoints          []Node   `json:"entrypoints"`
	AffectedSlices       []string `json:"affected_slices,omitempty"`
	UnguardedEntrypoints []string `json:"unguarded_entrypoints,omitempty"`
}

var stdlibNoisePackages = map[string]bool{
	"bytes":         true,
	"context":       true,
	"encoding/json": true,
	"errors":        true,
	"fmt":           true,
	"io":            true,
	"log":           true,
	"log/slog":      true,
	"maps":          true,
	"math":          true,
	"path":          true,
	"path/filepath": true,
	"reflect":       true,
	"slices":        true,
	"sort":          true,
	"strconv":       true,
	"strings":       true,
	"sync":          true,
	"sync/atomic":   true,
	"time":          true,
	"unicode":       true,
	"unicode/utf8":  true,
}

// IsNoiseNode reports whether n represents stdlib/logging/utility noise eligible for slice pruning.
// Entrypoints, middleware, sinks, and control-bearing nodes are never classified as noise.
func IsNoiseNode(n Node) bool {
	if n.Layer != LayerDomain || len(n.Controls) > 0 {
		return false
	}
	if n.Metadata["noise"] == "true" {
		return true
	}
	name := strings.TrimPrefix(strings.TrimSpace(n.Name), "domain:")
	if name == "" {
		return false
	}
	// Strip optional receiver prefix or trailing symbol: pkg.Func or pkg.(Type).Func.
	if idx := strings.IndexByte(name, '('); idx > 0 && strings.HasSuffix(name[:idx], ".") {
		pkg := strings.TrimSuffix(name[:idx], ".")
		return stdlibNoisePackages[pkg]
	}
	if dot := strings.LastIndexByte(name, '.'); dot > 0 {
		pkg := name[:dot]
		return stdlibNoisePackages[pkg]
	}
	return false
}

// BuildFeatureSlices populates ReverseReachableFrom across g.Nodes and builds pruned
// causal FeatureSlices for every LayerSurface entrypoint in g.
func (g *ArchGraph) BuildFeatureSlices(opts SliceOptions) error {
	if g == nil {
		return fmt.Errorf("graph is nil")
	}

	g.Normalize()
	targetMax := opts.targetMaxNodes()

	nodeByID := make(map[string]Node, len(g.Nodes))
	adj := make(map[string][]Edge, len(g.Nodes))
	var entrypoints []Node
	for i := range g.Nodes {
		n := g.Nodes[i]
		n.ReverseReachableFrom = nil
		g.Nodes[i] = n
		nodeByID[n.ID] = n
		if n.Layer == LayerSurface {
			entrypoints = append(entrypoints, n)
		}
	}
	for _, e := range g.Edges {
		adj[e.From] = append(adj[e.From], e)
	}
	for k := range adj {
		slices.SortFunc(adj[k], compareEdges)
	}

	// 1. Compute full reverse blast-radius index from every surface entrypoint.
	revReachable := make(map[string][]string, len(g.Nodes))
	for _, ep := range entrypoints {
		visited := bfsReachable(ep.ID, adj)
		for nid := range visited {
			if nid == ep.ID {
				continue
			}
			revReachable[nid] = append(revReachable[nid], ep.ID)
		}
	}
	for i := range g.Nodes {
		if eps := dedupSorted(revReachable[g.Nodes[i].ID]); len(eps) > 0 {
			g.Nodes[i].ReverseReachableFrom = eps
		}
		nodeByID[g.Nodes[i].ID] = g.Nodes[i]
	}

	// 2. Build pruned causal slices for each entrypoint.
	builtSlices := make([]FeatureSlice, 0, len(entrypoints))
	for _, ep := range entrypoints {
		sl, warn := buildSingleSlice(ep, nodeByID, adj, targetMax)
		if warn != "" {
			g.Warnings = append(g.Warnings, warn)
		}
		builtSlices = append(builtSlices, sl)
	}
	g.Slices = builtSlices
	g.Normalize()
	return g.Validate()
}

// LookupReverseBlastRadius returns every entrypoint reaching targetID, the affected feature
// slice IDs, and which entrypoints reach targetID along an unguarded path.
func (g *ArchGraph) LookupReverseBlastRadius(targetID string) (ReverseBlastRadius, bool) {
	if g == nil || targetID == "" {
		return ReverseBlastRadius{}, false
	}

	nodeByID := make(map[string]Node, len(g.Nodes))
	for _, n := range g.Nodes {
		nodeByID[n.ID] = n
	}
	target, ok := nodeByID[targetID]
	if !ok {
		return ReverseBlastRadius{}, false
	}

	epSet := make(map[string]struct{}, len(target.ReverseReachableFrom))
	for _, epID := range target.ReverseReachableFrom {
		epSet[epID] = struct{}{}
	}

	var affectedSlices []string
	var unguardedEPs []string
	for _, sl := range g.Slices {
		if sl.Entrypoint.DiffState == DiffRemoved {
			continue
		}
		containsTarget := sl.Entrypoint.ID == targetID
		if !containsTarget {
			for _, n := range sl.Nodes {
				if n.DiffState != DiffRemoved && n.ID == targetID {
					containsTarget = true
					break
				}
			}
		}
		if !containsTarget {
			continue
		}
		affectedSlices = append(affectedSlices, sl.FeatureID)
		if sl.Entrypoint.ID != targetID {
			epSet[sl.Entrypoint.ID] = struct{}{}
		}
		if sliceReachesTargetUnguarded(sl, target) {
			unguardedEPs = append(unguardedEPs, sl.Entrypoint.ID)
		}
	}

	epIDs := make([]string, 0, len(epSet))
	for epID := range epSet {
		epIDs = append(epIDs, epID)
	}
	slices.Sort(epIDs)

	entrypoints := make([]Node, 0, len(epIDs))
	for _, epID := range epIDs {
		if epNode, exists := nodeByID[epID]; exists {
			entrypoints = append(entrypoints, epNode)
		}
	}

	return ReverseBlastRadius{
		Target:               target,
		Entrypoints:          entrypoints,
		AffectedSlices:       dedupSorted(affectedSlices),
		UnguardedEntrypoints: dedupSorted(unguardedEPs),
	}, true
}

func sliceReachesTargetUnguarded(sl FeatureSlice, target Node) bool {
	if sl.Entrypoint.DiffState == DiffRemoved || target.DiffState == DiffRemoved {
		return false
	}
	if target.Layer == LayerSink {
		for _, e := range sl.Edges {
			if e.DiffState == DiffRemoved {
				continue
			}
			if e.To == target.ID && e.UnguardedRisk {
				return true
			}
		}
		return false
	}

	// For non-sink targets, reuse slice path-guard analysis.
	nodeMap := make(map[string]Node, len(sl.Nodes))
	adj := make(map[string][]Edge, len(sl.Nodes))
	for _, n := range sl.Nodes {
		if n.DiffState == DiffRemoved {
			continue
		}
		nodeMap[n.ID] = n
	}
	for _, e := range sl.Edges {
		if e.DiffState == DiffRemoved {
			continue
		}
		adj[e.From] = append(adj[e.From], e)
	}
	unguardedReached, _ := analyzeSlicePaths(sl.Entrypoint, nodeMap, adj)
	return unguardedReached[target.ID]
}

func bfsReachable(start string, adj map[string][]Edge) map[string]int {
	dist := map[string]int{start: 0}
	queue := []string{start}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		curDist := dist[cur]
		for _, e := range adj[cur] {
			if _, seen := dist[e.To]; seen {
				continue
			}
			dist[e.To] = curDist + 1
			queue = append(queue, e.To)
		}
	}
	return dist
}

func buildSingleSlice(ep Node, nodeByID map[string]Node, adj map[string][]Edge, targetMax int) (FeatureSlice, string) {
	dist := bfsReachable(ep.ID, adj)
	rawOrder := sortedReachableIDs(dist)
	causalSpine := computeCausalSpine(ep.ID, rawOrder, dist, nodeByID, adj)
	kept, warn := selectSliceNodes(ep.ID, rawOrder, causalSpine, nodeByID, targetMax)

	sliceNodesMap, sliceNodes := collectSortedSliceNodes(kept, nodeByID)
	sliceAdj, rawEdges := collectSortedSliceEdges(kept, adj)

	// Recompute slice-local path controls and UnguardedRisk to prevent cross-entrypoint control pollution.
	unguardedReached, forwardControls := analyzeSlicePaths(ep, sliceNodesMap, sliceAdj)
	sliceEdges, unguardedSinks, edgeWarn := buildSliceEdges(ep.ID, rawEdges, sliceNodesMap, unguardedReached, forwardControls)
	if edgeWarn != "" {
		warn = edgeWarn
	}

	return FeatureSlice{
		FeatureID:          ep.ID,
		TrustBoundary:      ClassifyTrustBoundary(ep),
		Entrypoint:         ep,
		Nodes:              sliceNodes,
		Edges:              sliceEdges,
		UnguardedSinkCount: len(unguardedSinks),
	}, warn
}

func sortedReachableIDs(dist map[string]int) []string {
	rawOrder := make([]string, 0, len(dist))
	for id := range dist {
		rawOrder = append(rawOrder, id)
	}
	slices.SortFunc(rawOrder, func(a, b string) int {
		if dist[a] != dist[b] {
			if dist[a] < dist[b] {
				return -1
			}
			return 1
		}
		if a < b {
			return -1
		}
		if a > b {
			return 1
		}
		return 0
	})
	return rawOrder
}

func computeCausalSpine(epID string, rawOrder []string, dist map[string]int, nodeByID map[string]Node, adj map[string][]Edge) map[string]bool {
	revAdj := make(map[string][]string, len(dist))
	for u := range dist {
		for _, e := range adj[u] {
			if _, ok := dist[e.To]; ok {
				revAdj[e.To] = append(revAdj[e.To], u)
			}
		}
	}

	essentialTargets := make(map[string]bool)
	essentialTargets[epID] = true
	for _, id := range rawOrder {
		n := nodeByID[id]
		if n.Layer == LayerSink || n.Layer == LayerMiddleware || len(n.Controls) > 0 {
			essentialTargets[id] = true
		}
	}

	causalSpine := make(map[string]bool)
	var stack []string
	for id := range essentialTargets {
		causalSpine[id] = true
		stack = append(stack, id)
	}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, prev := range revAdj[cur] {
			if !causalSpine[prev] {
				causalSpine[prev] = true
				stack = append(stack, prev)
			}
		}
	}
	return causalSpine
}

func selectSliceNodes(epID string, rawOrder []string, causalSpine map[string]bool, nodeByID map[string]Node, targetMax int) (map[string]bool, string) {
	kept := make(map[string]bool, min(len(rawOrder), targetMax))
	kept[epID] = true

	var warn string
	addNode := func(id string) bool {
		if kept[id] {
			return true
		}
		if len(kept) >= MaxSliceNodes {
			warn = fmt.Sprintf("slice %s truncated at MaxSliceNodes (%d)", epID, MaxSliceNodes)
			return false
		}
		kept[id] = true
		return true
	}

	// Pass 1: causal spine (entrypoint, sinks, middleware, control-bearing nodes, and their bridges).
	for _, id := range rawOrder {
		if causalSpine[id] && !addNode(id) {
			break
		}
	}

	// Pass 2: fill remaining causal budget up to targetMax with non-noise domain/surface nodes in BFS order.
	for _, id := range rawOrder {
		if len(kept) >= targetMax {
			break
		}
		if kept[id] || IsNoiseNode(nodeByID[id]) {
			continue
		}
		addNode(id)
	}
	return kept, warn
}

func collectSortedSliceNodes(kept map[string]bool, nodeByID map[string]Node) (map[string]Node, []Node) {
	sliceNodesMap := make(map[string]Node, len(kept))
	sliceNodes := make([]Node, 0, len(kept))
	for id := range kept {
		n := nodeByID[id]
		sliceNodesMap[id] = n
		sliceNodes = append(sliceNodes, n)
	}
	slices.SortFunc(sliceNodes, compareNodes)
	return sliceNodesMap, sliceNodes
}

func collectSortedSliceEdges(kept map[string]bool, adj map[string][]Edge) (map[string][]Edge, []Edge) {
	sliceAdj := make(map[string][]Edge, len(kept))
	rawEdges := make([]Edge, 0)
	for id := range kept {
		for _, e := range adj[id] {
			if !kept[e.To] {
				continue
			}
			rawEdges = append(rawEdges, e)
			sliceAdj[e.From] = append(sliceAdj[e.From], e)
		}
	}
	slices.SortFunc(rawEdges, compareEdges)
	return sliceAdj, rawEdges
}

func buildSliceEdges(epID string, rawEdges []Edge, sliceNodesMap map[string]Node, unguardedReached map[string]bool, forwardControls map[string][]string) ([]Edge, map[string]bool, string) {
	sliceEdges := make([]Edge, 0, len(rawEdges))
	unguardedSinks := make(map[string]bool)
	var warn string
	for _, e := range rawEdges {
		if len(sliceEdges) >= MaxSliceEdges {
			warn = fmt.Sprintf("slice %s truncated at MaxSliceEdges (%d)", epID, MaxSliceEdges)
			break
		}
		targetNode := sliceNodesMap[e.To]
		updated := e
		if targetNode.Layer == LayerSink {
			insecure := targetNode.Metadata["insecure_skip_verify"] == "true" || targetNode.Metadata["force_unguarded"] == "true"
			edgeControls := make([]string, 0, len(forwardControls[e.From])+len(targetNode.Controls))
			edgeControls = append(edgeControls, forwardControls[e.From]...)
			edgeControls = append(edgeControls, targetNode.Controls...)
			updated.Controls = dedupSorted(edgeControls)

			isUnguarded := insecure || (unguardedReached[e.From] && len(targetNode.Controls) == 0)
			updated.UnguardedRisk = isUnguarded
			if isUnguarded {
				unguardedSinks[targetNode.ID] = true
			}
		} else {
			edgeControls := make([]string, 0, len(forwardControls[e.From])+len(targetNode.Controls)+len(e.Controls))
			edgeControls = append(edgeControls, forwardControls[e.From]...)
			edgeControls = append(edgeControls, targetNode.Controls...)
			// Only preserve raw edge Controls on edges directly leaving the slice entrypoint
			// (matching computeUnguardedReachability and computeForwardControls), preventing
			// cross-entrypoint control leaks on shared EdgeGuards/EdgeRoutesTo/EdgeCalls edges.
			if e.From == epID && (e.Kind == EdgeRoutesTo || e.Kind == EdgeGuards) {
				edgeControls = append(edgeControls, e.Controls...)
			}
			updated.Controls = dedupSorted(edgeControls)
		}
		sliceEdges = append(sliceEdges, updated)
	}
	return sliceEdges, unguardedSinks, warn
}
