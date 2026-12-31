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

type pairScore struct {
	baseID         string
	headID         string
	callerMismatch int
	dist           int
}

func matchNodes(base, head *graph.ArchGraph) (baseToHead, headToBase map[string]string, baseByID, headByID map[string]graph.Node) {
	baseToHead = make(map[string]string, len(base.Nodes))
	headToBase = make(map[string]string, len(head.Nodes))
	baseByID = indexNodesByID(base.Nodes)
	headByID = indexNodesByID(head.Nodes)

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
	unmatchedBase := groupUnmatchedByStruct(base.Nodes, baseToHead)
	unmatchedHead := groupUnmatchedByStruct(head.Nodes, headToBase)
	baseIncoming := buildIncomingMap(base.Edges)
	headIncoming := buildIncomingMap(head.Edges)

	sortedKeys := make([]nodeStructKey, 0, len(unmatchedBase))
	for k := range unmatchedBase {
		sortedKeys = append(sortedKeys, k)
	}
	slices.SortFunc(sortedKeys, compareStructKeys)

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
			for matchStructuralKeys(keys, true, unmatchedBase, unmatchedHead, baseByID, headByID, baseIncoming, headIncoming, baseToHead, headToBase) > 0 {
			}
		}
		matchStructuralKeys(keys, false, unmatchedBase, unmatchedHead, baseByID, headByID, baseIncoming, headIncoming, baseToHead, headToBase)
	}
	return baseToHead, headToBase, baseByID, headByID
}

func indexNodesByID(nodes []graph.Node) map[string]graph.Node {
	out := make(map[string]graph.Node, len(nodes))
	for _, n := range nodes {
		out[n.ID] = n
	}
	return out
}

func groupUnmatchedByStruct(nodes []graph.Node, matched map[string]string) map[nodeStructKey][]graph.Node {
	out := make(map[nodeStructKey][]graph.Node)
	for _, n := range nodes {
		if _, ok := matched[n.ID]; !ok {
			k := makeStructKey(n)
			out[k] = append(out[k], n)
		}
	}
	return out
}

func matchStructuralKeys(
	keys []nodeStructKey,
	requireCallerMatch bool,
	unmatchedBase, unmatchedHead map[nodeStructKey][]graph.Node,
	baseByID, headByID map[string]graph.Node,
	baseIncoming, headIncoming map[string][]string,
	baseToHead, headToBase map[string]string,
) int {
	matchedCount := 0
	for _, k := range keys {
		bList := unmatchedBase[k]
		hList := unmatchedHead[k]
		if len(hList) == 0 {
			continue
		}
		pairs := buildScoredPairs(bList, hList, requireCallerMatch, baseByID, headByID, baseIncoming, headIncoming, baseToHead, headToBase)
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

func buildScoredPairs(
	bList, hList []graph.Node,
	requireCallerMatch bool,
	baseByID, headByID map[string]graph.Node,
	baseIncoming, headIncoming map[string][]string,
	baseToHead, headToBase map[string]string,
) []pairScore {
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
	slices.SortFunc(pairs, comparePairScores)
	return pairs
}

func comparePairScores(a, b pairScore) int {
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
