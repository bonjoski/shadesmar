package graph

import (
	"fmt"
	"maps"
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

	// Separate reachable nodes into non-noise vs noise, keeping track of essential targets.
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

	// Build reverse adjacency strictly inside the entrypoint's reachable subgraph.
	revAdj := make(map[string][]string, len(dist))
	for u := range dist {
		for _, e := range adj[u] {
			if _, ok := dist[e.To]; ok {
				revAdj[e.To] = append(revAdj[e.To], u)
			}
		}
	}

	// Essential nodes: entrypoint, all reachable sinks, middleware, and control-bearing nodes.
	essentialTargets := make(map[string]bool)
	essentialTargets[ep.ID] = true
	for _, id := range rawOrder {
		n := nodeByID[id]
		if n.Layer == LayerSink || n.Layer == LayerMiddleware || len(n.Controls) > 0 {
			essentialTargets[id] = true
		}
	}

	// Backwards closure from essential targets marks every node on any causal path to a sink/control.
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

	// Select nodes: causal spine first (dropping pure non-causal noise), then non-noise domain nodes up to targetMax.
	kept := make(map[string]bool, min(len(rawOrder), targetMax))
	kept[ep.ID] = true

	var warn string
	addNode := func(id string) bool {
		if kept[id] {
			return true
		}
		if len(kept) >= MaxSliceNodes {
			warn = fmt.Sprintf("slice %s truncated at MaxSliceNodes (%d)", ep.ID, MaxSliceNodes)
			return false
		}
		kept[id] = true
		return true
	}

	// Pass 1: causal spine (entrypoint, sinks, middleware, control-bearing nodes, and their bridges).
	for _, id := range rawOrder {
		if !causalSpine[id] {
			continue
		}
		if !addNode(id) {
			break
		}
	}

	// Pass 2: fill remaining causal budget up to targetMax with non-noise domain/surface nodes in BFS order.
	for _, id := range rawOrder {
		if len(kept) >= targetMax {
			break
		}
		if kept[id] {
			continue
		}
		if IsNoiseNode(nodeByID[id]) {
			continue
		}
		addNode(id)
	}

	// Collect kept nodes and edges.
	sliceNodesMap := make(map[string]Node, len(kept))
	sliceNodes := make([]Node, 0, len(kept))
	for id := range kept {
		n := nodeByID[id]
		sliceNodesMap[id] = n
		sliceNodes = append(sliceNodes, n)
	}
	slices.SortFunc(sliceNodes, compareNodes)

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

	// Recompute slice-local path controls and UnguardedRisk to prevent cross-entrypoint control pollution.
	unguardedReached, forwardControls := analyzeSlicePaths(ep, sliceNodesMap, sliceAdj)

	sliceEdges := make([]Edge, 0, len(rawEdges))
	unguardedSinks := make(map[string]bool)
	for _, e := range rawEdges {
		if len(sliceEdges) >= MaxSliceEdges {
			warn = fmt.Sprintf("slice %s truncated at MaxSliceEdges (%d)", ep.ID, MaxSliceEdges)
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
			if e.From == ep.ID && (e.Kind == EdgeRoutesTo || e.Kind == EdgeGuards) {
				edgeControls = append(edgeControls, e.Controls...)
			}
			updated.Controls = dedupSorted(edgeControls)
		}
		sliceEdges = append(sliceEdges, updated)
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

// FilterByTrustTier returns a validated ArchGraph copy scoped to entrypoints matching tier.
// When tier is TrustTierAll (or empty), all slices and nodes are retained.
func (g *ArchGraph) FilterByTrustTier(tier TrustTier) (*ArchGraph, error) {
	if g == nil {
		return nil, fmt.Errorf("graph is nil")
	}
	if tier != "" && !tier.Valid() {
		return nil, fmt.Errorf("invalid trust tier %q", tier)
	}

	out := &ArchGraph{
		SchemaVersion: g.SchemaVersion,
		RepoName:      g.RepoName,
		Nodes:         make([]Node, len(g.Nodes)),
		Edges:         make([]Edge, len(g.Edges)),
		Slices:        make([]FeatureSlice, len(g.Slices)),
		Warnings:      append([]string(nil), g.Warnings...),
	}
	for i, n := range g.Nodes {
		out.Nodes[i] = cloneGraphNode(n)
	}
	for i, e := range g.Edges {
		out.Edges[i] = cloneGraphEdge(e)
	}
	for i, sl := range g.Slices {
		out.Slices[i] = cloneFeatureSlice(sl)
	}
	out.Normalize()
	if len(out.Slices) == 0 && len(out.Nodes) > 0 {
		if err := out.BuildFeatureSlices(SliceOptions{}); err != nil {
			return nil, err
		}
	}
	if tier == "" || tier == TrustTierAll {
		if err := out.Validate(); err != nil {
			return nil, err
		}
		return out, nil
	}

	keptSlices := make([]FeatureSlice, 0, len(out.Slices))
	keptEPIDs := make(map[string]bool)
	keptNodeIDs := make(map[string]bool)
	for _, sl := range out.Slices {
		tb := sl.TrustBoundary
		if tb == "" {
			tb = ClassifyTrustBoundary(sl.Entrypoint)
		}
		if !tb.MatchesTier(tier) {
			continue
		}
		sl.TrustBoundary = tb
		keptSlices = append(keptSlices, sl)
		keptEPIDs[sl.Entrypoint.ID] = true
		keptNodeIDs[sl.Entrypoint.ID] = true
		for _, n := range sl.Nodes {
			keptNodeIDs[n.ID] = true
		}
	}

	keptNodes := make([]Node, 0, len(keptNodeIDs))
	for _, n := range out.Nodes {
		if !keptNodeIDs[n.ID] {
			continue
		}
		if len(n.ReverseReachableFrom) > 0 {
			var filteredEPs []string
			for _, epID := range n.ReverseReachableFrom {
				if keptEPIDs[epID] {
					filteredEPs = append(filteredEPs, epID)
				}
			}
			n.ReverseReachableFrom = filteredEPs
		}
		keptNodes = append(keptNodes, n)
	}

	keptEdges := make([]Edge, 0, len(out.Edges))
	for _, e := range out.Edges {
		if keptNodeIDs[e.From] && keptNodeIDs[e.To] {
			keptEdges = append(keptEdges, e)
		}
	}

	filtered := &ArchGraph{
		SchemaVersion: out.SchemaVersion,
		RepoName:      out.RepoName,
		Nodes:         keptNodes,
		Edges:         keptEdges,
		Slices:        keptSlices,
		Warnings:      out.Warnings,
	}
	filtered.Normalize()
	if err := filtered.Validate(); err != nil {
		return nil, err
	}
	return filtered, nil
}

func cloneGraphNode(n Node) Node {
	n.Controls = append([]string(nil), n.Controls...)
	n.ReverseReachableFrom = append([]string(nil), n.ReverseReachableFrom...)
	if len(n.Metadata) > 0 {
		m := make(map[string]string, len(n.Metadata))
		maps.Copy(m, n.Metadata)
		n.Metadata = m
	}
	return n
}

func cloneGraphEdge(e Edge) Edge {
	e.Controls = append([]string(nil), e.Controls...)
	return e
}

func cloneFeatureSlice(sl FeatureSlice) FeatureSlice {
	out := FeatureSlice{
		FeatureID:          sl.FeatureID,
		TrustBoundary:      sl.TrustBoundary,
		Entrypoint:         cloneGraphNode(sl.Entrypoint),
		Nodes:              make([]Node, len(sl.Nodes)),
		Edges:              make([]Edge, len(sl.Edges)),
		UnguardedSinkCount: sl.UnguardedSinkCount,
	}
	for i, n := range sl.Nodes {
		out.Nodes[i] = cloneGraphNode(n)
	}
	for i, e := range sl.Edges {
		out.Edges[i] = cloneGraphEdge(e)
	}
	return out
}

// analyzeSlicePaths tracks two independent reachability facts within a single slice:
// 1. unguardedReached[id]: true if id is reachable from ep with zero intrinsic controls along at least one path.
// 2. forwardControls[id]: union of intrinsic controls present along paths reaching id within this slice.
func analyzeSlicePaths(ep Node, sliceNodes map[string]Node, sliceAdj map[string][]Edge) (map[string]bool, map[string][]string) {
	unguardedReached := computeUnguardedReachability(ep, sliceNodes, sliceAdj)
	outControls := computeForwardControls(ep, sliceNodes, sliceAdj)
	return unguardedReached, outControls
}

func computeUnguardedReachability(ep Node, sliceNodes map[string]Node, sliceAdj map[string][]Edge) map[string]bool {
	unguardedReached := make(map[string]bool)
	if len(ep.Controls) > 0 {
		return unguardedReached
	}
	unguardedReached[ep.ID] = true
	queue := []string{ep.ID}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, e := range sliceAdj[cur] {
			target, ok := sliceNodes[e.To]
			if !ok || target.Layer == LayerSink || len(target.Controls) > 0 {
				continue
			}
			// Only trust edge-level controls directly on edges leaving the entrypoint;
			// deeper edges (EdgeGuards/EdgeCalls) can hold merged controls from other entrypoints.
			if cur == ep.ID && (e.Kind == EdgeRoutesTo || e.Kind == EdgeGuards) && len(e.Controls) > 0 {
				continue
			}
			if !unguardedReached[target.ID] {
				unguardedReached[target.ID] = true
				queue = append(queue, target.ID)
			}
		}
	}
	return unguardedReached
}

func computeForwardControls(ep Node, sliceNodes map[string]Node, sliceAdj map[string][]Edge) map[string][]string {
	// Note: EdgeCalls.Controls is excluded as an intrinsic step guard because multi-entrypoint
	// AST traces can merge another caller's controls onto a shared domain->domain edge.
	forwardControls := make(map[string]map[string]bool, len(sliceNodes))
	var ctrlQueue []string
	inCtrlQueue := make(map[string]bool, len(sliceNodes))

	addControls := func(id string, ctrls []string) {
		if len(ctrls) == 0 {
			return
		}
		m := forwardControls[id]
		if m == nil {
			m = make(map[string]bool, len(ctrls))
			forwardControls[id] = m
		}
		changed := false
		for _, c := range ctrls {
			if c != "" && !m[c] {
				m[c] = true
				changed = true
			}
		}
		if changed && !inCtrlQueue[id] {
			inCtrlQueue[id] = true
			ctrlQueue = append(ctrlQueue, id)
		}
	}

	addControls(ep.ID, ep.Controls)
	for id, n := range sliceNodes {
		if n.Layer != LayerSink && len(n.Controls) > 0 {
			addControls(id, n.Controls)
		}
	}
	for _, e := range sliceAdj[ep.ID] {
		target, ok := sliceNodes[e.To]
		if !ok || target.Layer == LayerSink {
			continue
		}
		if (e.Kind == EdgeRoutesTo || e.Kind == EdgeGuards) && len(e.Controls) > 0 {
			addControls(target.ID, e.Controls)
		}
	}

	for len(ctrlQueue) > 0 {
		cur := ctrlQueue[0]
		ctrlQueue = ctrlQueue[1:]
		inCtrlQueue[cur] = false

		curSet := forwardControls[cur]
		if len(curSet) == 0 {
			continue
		}
		curList := make([]string, 0, len(curSet))
		for c := range curSet {
			curList = append(curList, c)
		}
		for _, e := range sliceAdj[cur] {
			target, ok := sliceNodes[e.To]
			if !ok || target.Layer == LayerSink {
				continue
			}
			addControls(target.ID, curList)
		}
	}

	outControls := make(map[string][]string, len(forwardControls))
	for id, set := range forwardControls {
		list := make([]string, 0, len(set))
		for c := range set {
			list = append(list, c)
		}
		slices.Sort(list)
		outControls[id] = list
	}
	return outControls
}
