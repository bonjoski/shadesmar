package diff

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/bonjoski/shadesmar/pkg/graph"
)

type nodeStructKey struct {
	layer     graph.Layer
	kind      string
	sinkClass graph.SinkClass
	name      string
	file      string
}

type edgeKey struct {
	from string
	to   string
	kind graph.EdgeKind
}

type graphDiffResult struct {
	overlay      *graph.ArchGraph
	removedNodes []graph.Node
	removedEdges []graph.Edge
	baseToHead   map[string]string
	headToBase   map[string]string
	baseByID     map[string]graph.Node
	headByID     map[string]graph.Node
	summary      DiffSummary
	warnings     []string
}

func cloneArchGraph(src *graph.ArchGraph) *graph.ArchGraph {
	if src == nil {
		return &graph.ArchGraph{SchemaVersion: graph.SchemaVersion}
	}
	out := &graph.ArchGraph{
		SchemaVersion: src.SchemaVersion,
		RepoName:      src.RepoName,
		Nodes:         make([]graph.Node, len(src.Nodes)),
		Edges:         make([]graph.Edge, len(src.Edges)),
		Slices:        make([]graph.FeatureSlice, len(src.Slices)),
		Warnings:      append([]string(nil), src.Warnings...),
	}
	for i, n := range src.Nodes {
		out.Nodes[i] = cloneNode(n)
	}
	for i, e := range src.Edges {
		out.Edges[i] = cloneEdge(e)
	}
	for i, sl := range src.Slices {
		cloned := graph.FeatureSlice{
			FeatureID:          sl.FeatureID,
			TrustBoundary:      sl.TrustBoundary,
			Entrypoint:         cloneNode(sl.Entrypoint),
			Nodes:              make([]graph.Node, len(sl.Nodes)),
			Edges:              make([]graph.Edge, len(sl.Edges)),
			UnguardedSinkCount: sl.UnguardedSinkCount,
		}
		for j, n := range sl.Nodes {
			cloned.Nodes[j] = cloneNode(n)
		}
		for j, e := range sl.Edges {
			cloned.Edges[j] = cloneEdge(e)
		}
		out.Slices[i] = cloned
	}
	return out
}

func cloneNode(n graph.Node) graph.Node {
	n.Controls = append([]string(nil), n.Controls...)
	n.ReverseReachableFrom = append([]string(nil), n.ReverseReachableFrom...)
	if len(n.Metadata) > 0 {
		m := make(map[string]string, len(n.Metadata))
		maps.Copy(m, n.Metadata)
		n.Metadata = m
	}
	return n
}

func cloneEdge(e graph.Edge) graph.Edge {
	e.Controls = append([]string(nil), e.Controls...)
	return e
}

func canonicalNodeName(n graph.Node) string {
	if n.Kind == "handler" && strings.HasPrefix(n.Name, "inline@") {
		if idx := strings.LastIndexByte(n.Name, ':'); idx > 0 {
			if _, err := strconv.Atoi(n.Name[idx+1:]); err == nil {
				return n.Name[:idx]
			}
		}
	}
	return n.Name
}

func makeStructKey(n graph.Node) nodeStructKey {
	return nodeStructKey{
		layer:     n.Layer,
		kind:      n.Kind,
		sinkClass: n.SinkClass,
		name:      canonicalNodeName(n),
		file:      n.File,
	}
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func linesOverlap(ranges []LineRange, startLine, endLine int) bool {
	if startLine <= 0 || len(ranges) == 0 {
		return false
	}
	if endLine < startLine {
		endLine = startLine
	}
	for _, r := range ranges {
		rEnd := r.End
		if rEnd < r.Start {
			rEnd = r.Start
		}
		if startLine <= rEnd && r.Start <= endLine {
			return true
		}
	}
	return false
}

func isNodeModified(b, h graph.Node, changes *RepoChanges) bool {
	if !slices.Equal(b.Controls, h.Controls) {
		return true
	}
	if !maps.Equal(b.Metadata, h.Metadata) {
		return true
	}
	if canonicalNodeName(b) != canonicalNodeName(h) || b.File != h.File || b.TrustBoundary != h.TrustBoundary {
		return true
	}
	if changes != nil {
		if changes.NewUntrackedFiles[h.File] {
			return true
		}
		if linesOverlap(changes.TouchedLines[h.File], h.StartLine, h.EndLine) {
			return true
		}
	}
	return false
}

func matchGraphs(base, head *graph.ArchGraph, changes *RepoChanges) (*graphDiffResult, error) {
	baseToHead, headToBase, baseByID, headByID := matchNodes(base, head)

	var summary DiffSummary
	headNodeState := make(map[string]graph.Node, len(head.Nodes))
	overlayNodes := make([]graph.Node, 0, len(head.Nodes)+len(base.Nodes))
	overlayNodeIDs := make(map[string]struct{}, len(head.Nodes)+len(base.Nodes))

	for _, hn := range head.Nodes {
		annotated := cloneNode(hn)
		if bID, matched := headToBase[hn.ID]; matched {
			if isNodeModified(baseByID[bID], hn, changes) {
				annotated.DiffState = graph.DiffModified
				summary.ModifiedNodes++
			} else {
				annotated.DiffState = graph.DiffUnchanged
			}
		} else {
			annotated.DiffState = graph.DiffAdded
			summary.AddedNodes++
		}
		headNodeState[annotated.ID] = annotated
		overlayNodes = append(overlayNodes, annotated)
		overlayNodeIDs[annotated.ID] = struct{}{}
	}

	removedNodes, removedIDMap, nodeWarns, removedNodeCount := collectRemovedNodes(base.Nodes, baseToHead, overlayNodeIDs, &overlayNodes)
	summary.RemovedNodes = removedNodeCount

	headEdgeState, overlayEdges, removedEdges, edgeWarns := diffEdges(base.Edges, head.Edges, baseToHead, removedIDMap, overlayNodeIDs, &summary)

	overlayNodeByID := make(map[string]graph.Node, len(overlayNodes))
	for _, n := range overlayNodes {
		overlayNodeByID[n.ID] = n
	}

	overlaySlices := buildOverlaySlices(base, head, baseToHead, headToBase, removedIDMap, headNodeState, overlayNodeByID, headEdgeState)
	warnings := append(nodeWarns, edgeWarns...)

	overlay := &graph.ArchGraph{
		SchemaVersion: graph.SchemaVersion,
		RepoName:      head.RepoName,
		Nodes:         overlayNodes,
		Edges:         overlayEdges,
		Slices:        overlaySlices,
		Warnings:      dedupStrings(append(append([]string(nil), head.Warnings...), warnings...)),
	}
	overlay.Normalize()
	if err := overlay.Validate(); err != nil {
		return nil, fmt.Errorf("validate delta overlay graph: %w", err)
	}

	return &graphDiffResult{
		overlay:      overlay,
		removedNodes: removedNodes,
		removedEdges: removedEdges,
		baseToHead:   baseToHead,
		headToBase:   headToBase,
		baseByID:     baseByID,
		headByID:     headByID,
		summary:      summary,
		warnings:     warnings,
	}, nil
}

func matchNodes(base, head *graph.ArchGraph) (baseToHead, headToBase map[string]string, baseByID, headByID map[string]graph.Node) {
	baseToHead = make(map[string]string, len(base.Nodes))
	headToBase = make(map[string]string, len(head.Nodes))
	baseByID = make(map[string]graph.Node, len(base.Nodes))
	headByID = make(map[string]graph.Node, len(head.Nodes))

	for _, bn := range base.Nodes {
		baseByID[bn.ID] = bn
	}
	for _, hn := range head.Nodes {
		headByID[hn.ID] = hn
	}

	// Pass 1: exact ID match for stable symbol IDs (non-line-numbered). Line-numbered IDs
	// (inline handlers and sinks) flow through Pass 2 so caller context prevents cross-matching
	// when one item is deleted and a sibling shifts onto its old line number.
	for _, bn := range base.Nodes {
		if hasLineSuffixedID(bn) {
			continue
		}
		if hn, ok := headByID[bn.ID]; ok &&
			bn.Layer == hn.Layer &&
			bn.Kind == hn.Kind &&
			bn.SinkClass == hn.SinkClass {
			baseToHead[bn.ID] = hn.ID
			headToBase[hn.ID] = bn.ID
		}
	}

	// Pass 2: structural match for line-numbered IDs (e.g., line shifts in routes/sinks).
	unmatchedBase := make(map[nodeStructKey][]graph.Node)
	for _, bn := range base.Nodes {
		if _, matched := baseToHead[bn.ID]; !matched {
			k := makeStructKey(bn)
			unmatchedBase[k] = append(unmatchedBase[k], bn)
		}
	}
	unmatchedHead := make(map[nodeStructKey][]graph.Node)
	for _, hn := range head.Nodes {
		if _, matched := headToBase[hn.ID]; !matched {
			k := makeStructKey(hn)
			unmatchedHead[k] = append(unmatchedHead[k], hn)
		}
	}

	baseIncoming := buildIncomingMap(base.Edges)
	headIncoming := buildIncomingMap(head.Edges)

	sortedKeys := make([]nodeStructKey, 0, len(unmatchedBase))
	for k := range unmatchedBase {
		sortedKeys = append(sortedKeys, k)
	}
	slices.SortFunc(sortedKeys, compareStructKeys)

	type pairScore struct {
		baseID         string
		headID         string
		callerMismatch int
		dist           int
	}
	matchKeys := func(keys []nodeStructKey, requireCallerMatch bool) int {
		matchedCount := 0
		for _, k := range keys {
			bList := unmatchedBase[k]
			hList := unmatchedHead[k]
			if len(hList) == 0 {
				continue
			}
			pairs := make([]pairScore, 0, len(bList)*len(hList))
			for _, bn := range bList {
				if _, usedB := baseToHead[bn.ID]; usedB {
					continue
				}
				for _, hn := range hList {
					if _, usedH := headToBase[hn.ID]; usedH {
						continue
					}
					if !compatibleScopedMiddleware(bn, hn, baseByID, headByID, baseToHead, headToBase) {
						continue
					}
					mismatch := 1
					if sharesMatchedCaller(baseIncoming[bn.ID], headIncoming[hn.ID], baseToHead) {
						mismatch = 0
					}
					if requireCallerMatch && mismatch != 0 {
						continue
					}
					pairs = append(pairs, pairScore{
						baseID:         bn.ID,
						headID:         hn.ID,
						callerMismatch: mismatch,
						dist:           absInt(hn.StartLine - bn.StartLine),
					})
				}
			}
			slices.SortFunc(pairs, func(a, b pairScore) int {
				if a.callerMismatch != b.callerMismatch {
					if a.callerMismatch < b.callerMismatch {
						return -1
					}
					return 1
				}
				if a.dist != b.dist {
					if a.dist < b.dist {
						return -1
					}
					return 1
				}
				if a.baseID != b.baseID {
					if a.baseID < b.baseID {
						return -1
					}
					return 1
				}
				if a.headID < b.headID {
					return -1
				}
				if a.headID > b.headID {
					return 1
				}
				return 0
			})
			for _, p := range pairs {
				if _, usedB := baseToHead[p.baseID]; usedB {
					continue
				}
				if _, usedH := headToBase[p.headID]; usedH {
					continue
				}
				baseToHead[p.baseID] = p.headID
				headToBase[p.headID] = p.baseID
				matchedCount++
			}
		}
		return matchedCount
	}

	keysByOrder := make(map[int][]nodeStructKey)
	var orders []int
	for _, k := range sortedKeys {
		ord := layerMatchOrder(k.layer)
		if _, seen := keysByOrder[ord]; !seen {
			orders = append(orders, ord)
		}
		keysByOrder[ord] = append(keysByOrder[ord], k)
	}
	slices.Sort(orders)
	for _, ord := range orders {
		keys := keysByOrder[ord]
		if ord > 0 {
			for matchKeys(keys, true) > 0 {
			}
		}
		matchKeys(keys, false)
	}
	return baseToHead, headToBase, baseByID, headByID
}

func middlewareEntrypointScope(id string) (string, bool) {
	if !strings.HasPrefix(id, "middleware:") {
		return "", false
	}
	_, scope, ok := strings.Cut(id, "@surface:")
	if !ok || scope == "" {
		return "", false
	}
	return "surface:" + scope, true
}

func compatibleScopedMiddleware(bn, hn graph.Node, baseByID, headByID map[string]graph.Node, baseToHead, headToBase map[string]string) bool {
	if bn.Layer != graph.LayerMiddleware || hn.Layer != graph.LayerMiddleware {
		return true
	}
	bScope, bOK := middlewareEntrypointScope(bn.ID)
	hScope, hOK := middlewareEntrypointScope(hn.ID)
	if !bOK || !hOK {
		return true
	}
	if _, hasB := baseByID[bScope]; hasB {
		mappedHead, matched := baseToHead[bScope]
		if !matched || mappedHead != hScope {
			return false
		}
	}
	if _, hasH := headByID[hScope]; hasH {
		mappedBase, matched := headToBase[hScope]
		if !matched || mappedBase != bScope {
			return false
		}
	}
	return true
}

func hasLineSuffixedID(n graph.Node) bool {
	return n.Kind == "handler" || n.Layer == graph.LayerSink
}

func layerMatchOrder(l graph.Layer) int {
	switch l {
	case graph.LayerSurface:
		return 0
	case graph.LayerMiddleware:
		return 1
	case graph.LayerDomain:
		return 2
	case graph.LayerSink:
		return 3
	default:
		return 4
	}
}

func compareStructKeys(a, b nodeStructKey) int {
	if ra, rb := layerMatchOrder(a.layer), layerMatchOrder(b.layer); ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	if a.kind != b.kind {
		if a.kind < b.kind {
			return -1
		}
		return 1
	}
	if a.sinkClass != b.sinkClass {
		if a.sinkClass < b.sinkClass {
			return -1
		}
		return 1
	}
	if a.file != b.file {
		if a.file < b.file {
			return -1
		}
		return 1
	}
	if a.name < b.name {
		return -1
	}
	if a.name > b.name {
		return 1
	}
	return 0
}

func buildIncomingMap(edges []graph.Edge) map[string][]string {
	in := make(map[string][]string, len(edges))
	for _, e := range edges {
		in[e.To] = append(in[e.To], e.From)
	}
	return in
}

func sharesMatchedCaller(baseCallers, headCallers []string, baseToHead map[string]string) bool {
	if len(baseCallers) == 0 || len(headCallers) == 0 {
		return false
	}
	headSet := make(map[string]bool, len(headCallers))
	for _, hc := range headCallers {
		headSet[hc] = true
	}
	for _, bc := range baseCallers {
		if mapped, ok := baseToHead[bc]; ok && headSet[mapped] {
			return true
		}
	}
	return false
}

func collectRemovedNodes(baseNodes []graph.Node, baseToHead map[string]string, overlayNodeIDs map[string]struct{}, overlayNodes *[]graph.Node) ([]graph.Node, map[string]string, []string, int) {
	var removedNodes []graph.Node
	removedIDMap := make(map[string]string)
	var warnings []string
	count := 0

	for _, bn := range baseNodes {
		if _, matched := baseToHead[bn.ID]; matched {
			continue
		}
		count++
		rn := cloneNode(bn)
		rn.DiffState = graph.DiffRemoved
		removedNodes = append(removedNodes, rn)

		if len(*overlayNodes) >= graph.MaxGraphNodes {
			warnings = append(warnings, fmt.Sprintf("delta graph truncated removed nodes at MaxGraphNodes (%d)", graph.MaxGraphNodes))
			continue
		}
		ovNode := cloneNode(rn)
		if _, exists := overlayNodeIDs[ovNode.ID]; exists {
			candidate := "removed:" + ovNode.ID
			for n := 2; ; n++ {
				if _, used := overlayNodeIDs[candidate]; !used {
					break
				}
				candidate = fmt.Sprintf("removed:%d:%s", n, ovNode.ID)
			}
			ovNode.ID = candidate
		}
		removedIDMap[bn.ID] = ovNode.ID
		overlayNodeIDs[ovNode.ID] = struct{}{}
		*overlayNodes = append(*overlayNodes, ovNode)
	}
	return removedNodes, removedIDMap, warnings, count
}

func diffEdges(baseEdges, headEdges []graph.Edge, baseToHead, removedIDMap map[string]string, overlayNodeIDs map[string]struct{}, summary *DiffSummary) (map[edgeKey]graph.Edge, []graph.Edge, []graph.Edge, []string) {
	baseEdgeByMappedKey := make(map[edgeKey]graph.Edge, len(baseEdges))
	for _, be := range baseEdges {
		if mFrom, okF := baseToHead[be.From]; okF {
			if mTo, okT := baseToHead[be.To]; okT {
				baseEdgeByMappedKey[edgeKey{from: mFrom, to: mTo, kind: be.Kind}] = be
			}
		}
	}

	headEdgeSet := make(map[edgeKey]bool, len(headEdges))
	headEdgeState := make(map[edgeKey]graph.Edge, len(headEdges))
	overlayEdges := make([]graph.Edge, 0, len(headEdges)+len(baseEdges))

	for _, he := range headEdges {
		k := edgeKey{from: he.From, to: he.To, kind: he.Kind}
		headEdgeSet[k] = true
		annotated := cloneEdge(he)
		if be, matched := baseEdgeByMappedKey[k]; matched {
			if !slices.Equal(be.Controls, he.Controls) || be.UnguardedRisk != he.UnguardedRisk {
				annotated.DiffState = graph.DiffModified
				summary.ModifiedEdges++
			} else {
				annotated.DiffState = graph.DiffUnchanged
			}
		} else {
			annotated.DiffState = graph.DiffAdded
			summary.AddedEdges++
		}
		headEdgeState[k] = annotated
		overlayEdges = append(overlayEdges, annotated)
	}

	var removedEdges []graph.Edge
	var warnings []string
	for _, be := range baseEdges {
		mFrom, okF := baseToHead[be.From]
		mTo, okT := baseToHead[be.To]
		if okF && okT && headEdgeSet[edgeKey{from: mFrom, to: mTo, kind: be.Kind}] {
			continue
		}
		summary.RemovedEdges++
		re := cloneEdge(be)
		re.DiffState = graph.DiffRemoved
		removedEdges = append(removedEdges, re)

		if len(overlayEdges) >= graph.MaxGraphEdges {
			warnings = append(warnings, fmt.Sprintf("delta graph truncated removed edges at MaxGraphEdges (%d)", graph.MaxGraphEdges))
			continue
		}
		ovFrom := mapBaseEndpoint(be.From, baseToHead, removedIDMap)
		ovTo := mapBaseEndpoint(be.To, baseToHead, removedIDMap)
		if _, ok := overlayNodeIDs[ovFrom]; !ok {
			continue
		}
		if _, ok := overlayNodeIDs[ovTo]; !ok {
			continue
		}
		ovEdge := cloneEdge(re)
		ovEdge.From = ovFrom
		ovEdge.To = ovTo
		overlayEdges = append(overlayEdges, ovEdge)
	}
	return headEdgeState, overlayEdges, removedEdges, warnings
}

func mapBaseEndpoint(id string, baseToHead, removedIDMap map[string]string) string {
	if mapped, ok := baseToHead[id]; ok {
		return mapped
	}
	return removedIDMap[id]
}

func buildOverlaySlices(
	base, head *graph.ArchGraph,
	baseToHead, headToBase, removedIDMap map[string]string,
	headNodeState, overlayNodeByID map[string]graph.Node,
	headEdgeState map[edgeKey]graph.Edge,
) []graph.FeatureSlice {
	baseSliceByEP := make(map[string]graph.FeatureSlice, len(base.Slices))
	for _, bsl := range base.Slices {
		baseSliceByEP[bsl.Entrypoint.ID] = bsl
	}

	matchedBaseSliceIDs := make(map[string]bool)
	overlaySlices := make([]graph.FeatureSlice, 0, len(head.Slices)+len(base.Slices))

	for _, hsl := range head.Slices {
		outSlice := buildHeadOverlaySlice(hsl, baseToHead, headToBase, removedIDMap, headNodeState, overlayNodeByID, headEdgeState, baseSliceByEP, matchedBaseSliceIDs)
		overlaySlices = append(overlaySlices, outSlice)
	}

	usedSliceIDs := make(map[string]bool, len(overlaySlices))
	for _, sl := range overlaySlices {
		usedSliceIDs[sl.FeatureID] = true
	}
	for _, bsl := range base.Slices {
		if matchedBaseSliceIDs[bsl.FeatureID] {
			continue
		}
		if removedSlice, ok := buildRemovedOverlaySlice(bsl, baseToHead, removedIDMap, overlayNodeByID, usedSliceIDs); ok {
			overlaySlices = append(overlaySlices, removedSlice)
		}
	}
	return overlaySlices
}

func buildHeadOverlaySlice(
	hsl graph.FeatureSlice,
	baseToHead, headToBase, removedIDMap map[string]string,
	headNodeState, overlayNodeByID map[string]graph.Node,
	headEdgeState map[edgeKey]graph.Edge,
	baseSliceByEP map[string]graph.FeatureSlice,
	matchedBaseSliceIDs map[string]bool,
) graph.FeatureSlice {
	sliceNodeMap := make(map[string]graph.Node, len(hsl.Nodes))
	for _, hn := range hsl.Nodes {
		if st, ok := headNodeState[hn.ID]; ok {
			sliceNodeMap[st.ID] = cloneNode(st)
		} else {
			sliceNodeMap[hn.ID] = cloneNode(hn)
		}
	}

	sliceEdgeMap := make(map[edgeKey]graph.Edge, len(hsl.Edges))
	for _, he := range hsl.Edges {
		k := edgeKey{from: he.From, to: he.To, kind: he.Kind}
		cp := cloneEdge(he)
		if st, ok := headEdgeState[k]; ok {
			cp.DiffState = st.DiffState
		} else {
			cp.DiffState = graph.DiffAdded
		}
		sliceEdgeMap[k] = cp
	}

	baseEPID, matched := headToBase[hsl.Entrypoint.ID]
	if matched {
		if bsl, ok := baseSliceByEP[baseEPID]; ok {
			matchedBaseSliceIDs[bsl.FeatureID] = true
			annotateMatchedSliceDelta(bsl, baseToHead, removedIDMap, overlayNodeByID, sliceNodeMap, sliceEdgeMap)
		}
	} else {
		for k, e := range sliceEdgeMap {
			e.DiffState = graph.DiffAdded
			sliceEdgeMap[k] = e
		}
	}

	nodes := make([]graph.Node, 0, len(sliceNodeMap))
	for _, n := range sliceNodeMap {
		nodes = append(nodes, n)
	}
	edges := make([]graph.Edge, 0, len(sliceEdgeMap))
	for _, e := range sliceEdgeMap {
		edges = append(edges, e)
	}
	ep := headNodeState[hsl.Entrypoint.ID]
	tb := hsl.TrustBoundary
	if tb == "" {
		tb = graph.ClassifyTrustBoundary(ep)
	}
	return graph.FeatureSlice{
		FeatureID:          hsl.FeatureID,
		TrustBoundary:      tb,
		Entrypoint:         ep,
		Nodes:              nodes,
		Edges:              edges,
		UnguardedSinkCount: hsl.UnguardedSinkCount,
	}
}

func annotateMatchedSliceDelta(
	bsl graph.FeatureSlice,
	baseToHead, removedIDMap map[string]string,
	overlayNodeByID, sliceNodeMap map[string]graph.Node,
	sliceEdgeMap map[edgeKey]graph.Edge,
) {
	baseSliceEdgeSet := make(map[edgeKey]graph.Edge, len(bsl.Edges))
	for _, be := range bsl.Edges {
		if mFrom, okF := baseToHead[be.From]; okF {
			if mTo, okT := baseToHead[be.To]; okT {
				baseSliceEdgeSet[edgeKey{from: mFrom, to: mTo, kind: be.Kind}] = be
			}
		}
	}
	for k, he := range sliceEdgeMap {
		if be, ok := baseSliceEdgeSet[k]; ok {
			if !slices.Equal(be.Controls, he.Controls) || be.UnguardedRisk != he.UnguardedRisk {
				he.DiffState = graph.DiffModified
			} else {
				he.DiffState = graph.DiffUnchanged
			}
		} else {
			he.DiffState = graph.DiffAdded
		}
		sliceEdgeMap[k] = he
	}

	for _, bn := range bsl.Nodes {
		if _, ok := baseToHead[bn.ID]; ok {
			continue
		}
		ovID := removedIDMap[bn.ID]
		if ovID == "" {
			continue
		}
		if _, exists := sliceNodeMap[ovID]; !exists && len(sliceNodeMap) < graph.MaxSliceNodes {
			if ovNode, ok := overlayNodeByID[ovID]; ok {
				sliceNodeMap[ovID] = cloneNode(ovNode)
			}
		}
	}
	for _, be := range bsl.Edges {
		ovFrom := mapBaseEndpoint(be.From, baseToHead, removedIDMap)
		ovTo := mapBaseEndpoint(be.To, baseToHead, removedIDMap)
		k := edgeKey{from: ovFrom, to: ovTo, kind: be.Kind}
		if _, exists := sliceEdgeMap[k]; exists {
			continue
		}
		if _, ok := sliceNodeMap[ovFrom]; !ok {
			continue
		}
		if _, ok := sliceNodeMap[ovTo]; !ok {
			continue
		}
		if len(sliceEdgeMap) >= graph.MaxSliceEdges {
			break
		}
		re := cloneEdge(be)
		re.From = ovFrom
		re.To = ovTo
		re.DiffState = graph.DiffRemoved
		sliceEdgeMap[k] = re
	}
}

func buildRemovedOverlaySlice(
	bsl graph.FeatureSlice,
	baseToHead, removedIDMap map[string]string,
	overlayNodeByID map[string]graph.Node,
	usedSliceIDs map[string]bool,
) (graph.FeatureSlice, bool) {
	epOvID := removedIDMap[bsl.Entrypoint.ID]
	if epOvID == "" {
		return graph.FeatureSlice{}, false
	}
	epNode, ok := overlayNodeByID[epOvID]
	if !ok {
		return graph.FeatureSlice{}, false
	}
	featID := bsl.FeatureID
	if usedSliceIDs[featID] {
		featID = epOvID
	}
	usedSliceIDs[featID] = true

	sliceNodeMap := make(map[string]graph.Node, len(bsl.Nodes))
	for _, bn := range bsl.Nodes {
		ovID := mapBaseEndpoint(bn.ID, baseToHead, removedIDMap)
		if ovNode, exists := overlayNodeByID[ovID]; exists && len(sliceNodeMap) < graph.MaxSliceNodes {
			sliceNodeMap[ovID] = cloneNode(ovNode)
		}
	}
	var slEdges []graph.Edge
	for _, be := range bsl.Edges {
		ovFrom := mapBaseEndpoint(be.From, baseToHead, removedIDMap)
		ovTo := mapBaseEndpoint(be.To, baseToHead, removedIDMap)
		if _, okF := sliceNodeMap[ovFrom]; !okF {
			continue
		}
		if _, okT := sliceNodeMap[ovTo]; !okT {
			continue
		}
		if len(slEdges) >= graph.MaxSliceEdges {
			break
		}
		re := cloneEdge(be)
		re.From = ovFrom
		re.To = ovTo
		re.DiffState = graph.DiffRemoved
		slEdges = append(slEdges, re)
	}
	slNodes := make([]graph.Node, 0, len(sliceNodeMap))
	for _, n := range sliceNodeMap {
		slNodes = append(slNodes, n)
	}
	epCopy := cloneNode(epNode)
	return graph.FeatureSlice{
		FeatureID:     featID,
		TrustBoundary: graph.ClassifyTrustBoundary(epCopy),
		Entrypoint:    epCopy,
		Nodes:         slNodes,
		Edges:         slEdges,
	}, true
}
