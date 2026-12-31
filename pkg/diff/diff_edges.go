package diff

import (
	"fmt"
	"slices"

	"github.com/bonjoski/shadesmar/pkg/graph"
)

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
