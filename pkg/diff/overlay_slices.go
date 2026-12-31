package diff

import (
	"slices"

	"github.com/bonjoski/shadesmar/pkg/graph"
)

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
