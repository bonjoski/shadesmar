package graph

import (
	"fmt"
	"maps"
	"slices"
)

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
