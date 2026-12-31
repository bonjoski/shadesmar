package diff

import (
	"fmt"
	"strings"

	"github.com/bonjoski/shadesmar/pkg/graph"
)

// detectSliceControlLosses catches:
//  1. Any control-bearing node in baseSlice that was removed from the repo or detached from headSlice
//     (preventing same-named badges on sibling branches from masking guard removal).
//  2. Any matched sink-targeting edge in headSlice whose Controls shrank compared to baseSlice.
//  3. Fallback per-sink control loss when the incoming caller node itself changed or was replaced.
func detectSliceControlLosses(
	bsl, hsl graph.FeatureSlice,
	baseToHead map[string]string,
	headNodeSet map[string]graph.Node,
	nodeLostControls map[string]map[string]bool,
	attributedRemovedNodes map[string]bool,
	addFinding func(TrustFinding),
) {
	detectDetachedGuardNodes(bsl, hsl, baseToHead, headNodeSet, attributedRemovedNodes, addFinding)
	edgeLostBySink := detectLostSinkEdgeControls(bsl, hsl, baseToHead, headNodeSet, nodeLostControls, addFinding)
	detectRewiredSinkControlLosses(bsl, hsl, baseToHead, headNodeSet, nodeLostControls, edgeLostBySink, addFinding)
}

func detectDetachedGuardNodes(
	bsl, hsl graph.FeatureSlice,
	baseToHead map[string]string,
	headNodeSet map[string]graph.Node,
	attributedRemovedNodes map[string]bool,
	addFinding func(TrustFinding),
) {
	for _, bn := range bsl.Nodes {
		if len(bn.Controls) == 0 {
			continue
		}
		mappedID, matched := baseToHead[bn.ID]
		if matched {
			if _, inHeadSlice := headNodeSet[mappedID]; inHeadSlice {
				continue
			}
		} else {
			attributedRemovedNodes[bn.ID] = true
		}
		addFinding(TrustFinding{
			ID:           fmt.Sprintf("%s:slice_node:%s:%s", FindingRemovedControl, hsl.Entrypoint.ID, bn.ID),
			Kind:         FindingRemovedControl,
			Severity:     SeverityHigh,
			Title:        fmt.Sprintf("Guard %s removed from slice %s", bn.Name, hsl.Entrypoint.Name),
			Detail:       fmt.Sprintf("Entrypoint %s lost guard node %s with control(s): %s", hsl.Entrypoint.Name, bn.Name, strings.Join(bn.Controls, ", ")),
			EntrypointID: hsl.Entrypoint.ID,
			NodeID:       bn.ID,
			File:         hsl.Entrypoint.File,
			Line:         hsl.Entrypoint.StartLine,
			LostControls: append([]string(nil), bn.Controls...),
		})
	}
}

func detectLostSinkEdgeControls(
	bsl, hsl graph.FeatureSlice,
	baseToHead map[string]string,
	headNodeSet map[string]graph.Node,
	nodeLostControls map[string]map[string]bool,
	addFinding func(TrustFinding),
) map[string]map[string]bool {
	headEdgeByKey := make(map[edgeKey]graph.Edge, len(hsl.Edges))
	for _, he := range hsl.Edges {
		headEdgeByKey[edgeKey{from: he.From, to: he.To, kind: he.Kind}] = he
	}
	baseSinkLayer := make(map[string]graph.Layer, len(bsl.Nodes))
	for _, bn := range bsl.Nodes {
		baseSinkLayer[bn.ID] = bn.Layer
	}
	edgeLostBySink := make(map[string]map[string]bool)
	for _, be := range bsl.Edges {
		if baseSinkLayer[be.To] != graph.LayerSink {
			continue
		}
		mFrom, okF := baseToHead[be.From]
		mTo, okT := baseToHead[be.To]
		if !okF || !okT {
			continue
		}
		he, ok := headEdgeByKey[edgeKey{from: mFrom, to: mTo, kind: be.Kind}]
		if !ok {
			continue
		}
		lost := diffStrings(be.Controls, he.Controls)
		var unattributed []string
		for _, c := range lost {
			if nodeLostControls[mFrom][c] || nodeLostControls[mTo][c] {
				continue
			}
			unattributed = append(unattributed, c)
			if edgeLostBySink[mTo] == nil {
				edgeLostBySink[mTo] = make(map[string]bool)
			}
			edgeLostBySink[mTo][c] = true
		}
		if len(unattributed) > 0 {
			addFinding(TrustFinding{
				ID:           fmt.Sprintf("%s:sink_edge:%s:%s->%s:%s", FindingRemovedControl, hsl.Entrypoint.ID, mFrom, mTo, strings.Join(unattributed, ",")),
				Kind:         FindingRemovedControl,
				Severity:     SeverityHigh,
				Title:        fmt.Sprintf("Sink edge lost controls in slice %s", hsl.Entrypoint.Name),
				Detail:       fmt.Sprintf("Path %s -> %s in entrypoint %s lost protecting control(s): %s", mFrom, mTo, hsl.Entrypoint.Name, strings.Join(unattributed, ", ")),
				EntrypointID: hsl.Entrypoint.ID,
				NodeID:       mTo,
				EdgeFrom:     mFrom,
				EdgeTo:       mTo,
				File:         headNodeSet[mTo].File,
				Line:         headNodeSet[mTo].StartLine,
				LostControls: unattributed,
			})
		}
	}
	return edgeLostBySink
}

func detectRewiredSinkControlLosses(
	bsl, hsl graph.FeatureSlice,
	baseToHead map[string]string,
	headNodeSet map[string]graph.Node,
	nodeLostControls map[string]map[string]bool,
	edgeLostBySink map[string]map[string]bool,
	addFinding func(TrustFinding),
) {
	baseSinkCtrls := sliceSinkControls(bsl, baseToHead)
	headSinkCtrls := sliceSinkControls(hsl, nil)
	for sinkID, bCtrls := range baseSinkCtrls {
		if _, inHead := headNodeSet[sinkID]; !inHead {
			continue
		}
		lost := diffStrings(bCtrls, headSinkCtrls[sinkID])
		var unattributed []string
		for _, c := range lost {
			if edgeLostBySink[sinkID][c] || nodeLostControls[sinkID][c] {
				continue
			}
			alreadyNode := false
			for _, hn := range hsl.Nodes {
				if nodeLostControls[hn.ID][c] {
					alreadyNode = true
					break
				}
			}
			if !alreadyNode {
				unattributed = append(unattributed, c)
			}
		}
		if len(unattributed) > 0 {
			addFinding(TrustFinding{
				ID:           fmt.Sprintf("%s:sink_edge:%s:%s:%s", FindingRemovedControl, hsl.Entrypoint.ID, sinkID, strings.Join(unattributed, ",")),
				Kind:         FindingRemovedControl,
				Severity:     SeverityHigh,
				Title:        fmt.Sprintf("Sink path lost controls in slice %s", hsl.Entrypoint.Name),
				Detail:       fmt.Sprintf("Sink %s in entrypoint %s lost protecting control(s): %s", sinkID, hsl.Entrypoint.Name, strings.Join(unattributed, ", ")),
				EntrypointID: hsl.Entrypoint.ID,
				NodeID:       sinkID,
				File:         headNodeSet[sinkID].File,
				Line:         headNodeSet[sinkID].StartLine,
				LostControls: unattributed,
			})
		}
	}
}

func collectUnattributedRemovedControlNodes(diffRes *graphDiffResult, attributed map[string]bool, addFinding func(TrustFinding)) {
	for _, rn := range diffRes.removedNodes {
		if len(rn.Controls) == 0 || attributed[rn.ID] {
			continue
		}
		addFinding(TrustFinding{
			ID:           fmt.Sprintf("%s:removed_node:%s", FindingRemovedControl, rn.ID),
			Kind:         FindingRemovedControl,
			Severity:     SeverityHigh,
			Title:        fmt.Sprintf("Security guard node removed: %s", rn.Name),
			Detail:       fmt.Sprintf("Removed node %s had control(s): %s", rn.ID, strings.Join(rn.Controls, ", ")),
			NodeID:       rn.ID,
			File:         rn.File,
			Line:         rn.StartLine,
			LostControls: append([]string(nil), rn.Controls...),
		})
	}
}

func sliceUnguardedEdges(sl graph.FeatureSlice, baseToHead map[string]string) map[edgeKey]bool {
	out := make(map[edgeKey]bool)
	nodeLayer := make(map[string]graph.Layer, len(sl.Nodes))
	for _, n := range sl.Nodes {
		nodeLayer[n.ID] = n.Layer
	}
	for _, e := range sl.Edges {
		if nodeLayer[e.To] != graph.LayerSink || !e.UnguardedRisk {
			continue
		}
		mFrom, okF := baseToHead[e.From]
		mTo, okT := baseToHead[e.To]
		if okF && okT {
			out[edgeKey{from: mFrom, to: mTo, kind: e.Kind}] = true
		}
	}
	return out
}

func sliceSinkControls(sl graph.FeatureSlice, idMap map[string]string) map[string][]string {
	nodeLayer := make(map[string]graph.Layer, len(sl.Nodes))
	for _, n := range sl.Nodes {
		nodeLayer[n.ID] = n.Layer
	}
	acc := make(map[string][]string)
	for _, e := range sl.Edges {
		if nodeLayer[e.To] != graph.LayerSink {
			continue
		}
		targetID := e.To
		if idMap != nil {
			mapped, ok := idMap[e.To]
			if !ok {
				continue
			}
			targetID = mapped
		}
		acc[targetID] = append(acc[targetID], e.Controls...)
	}
	out := make(map[string][]string, len(acc))
	for k, v := range acc {
		out[k] = dedupStrings(v)
	}
	return out
}

func collectFallbackEdgeFindings(base, head *graph.ArchGraph, diffRes *graphDiffResult, covered map[edgeKey]bool, addFinding func(TrustFinding)) {
	baseEdgeLookup := make(map[edgeKey]graph.Edge, len(base.Edges))
	for _, be := range base.Edges {
		if mFrom, okF := diffRes.baseToHead[be.From]; okF {
			if mTo, okT := diffRes.baseToHead[be.To]; okT {
				baseEdgeLookup[edgeKey{from: mFrom, to: mTo, kind: be.Kind}] = be
			}
		}
	}
	for _, he := range head.Edges {
		target, ok := diffRes.headByID[he.To]
		if !ok || target.Layer != graph.LayerSink || !he.UnguardedRisk {
			continue
		}
		ek := edgeKey{from: he.From, to: he.To, kind: he.Kind}
		if covered[ek] {
			continue
		}
		if be, existed := baseEdgeLookup[ek]; existed && be.UnguardedRisk {
			continue
		}
		addFinding(TrustFinding{
			ID:        fmt.Sprintf("%s:edge:%s->%s", FindingNewUnguardedPath, he.From, he.To),
			Kind:      FindingNewUnguardedPath,
			Severity:  SeverityHigh,
			Title:     fmt.Sprintf("New unguarded edge to %s sink %s", target.SinkClass, target.Name),
			Detail:    fmt.Sprintf("Unguarded edge %s -> %s reaches %s sink", he.From, he.To, target.SinkClass),
			NodeID:    target.ID,
			EdgeFrom:  he.From,
			EdgeTo:    he.To,
			SinkClass: target.SinkClass,
			File:      target.File,
			Line:      target.StartLine,
		})
	}
}

func collectAddedNodeFindings(head *graph.ArchGraph, diffRes *graphDiffResult, headSliceByEP map[string]graph.FeatureSlice, addFinding func(TrustFinding)) {
	for _, ovNode := range diffRes.overlay.Nodes {
		if ovNode.DiffState != graph.DiffAdded {
			continue
		}
		switch ovNode.Layer {
		case graph.LayerSurface:
			sev := SeverityInfo
			if sl, ok := headSliceByEP[ovNode.ID]; ok && sl.UnguardedSinkCount > 0 {
				sev = SeverityMedium
			}
			addFinding(TrustFinding{
				ID:           fmt.Sprintf("%s:%s", FindingNewExposedSurface, ovNode.ID),
				Kind:         FindingNewExposedSurface,
				Severity:     sev,
				Title:        fmt.Sprintf("New %s entrypoint: %s", ovNode.Kind, ovNode.Name),
				Detail:       fmt.Sprintf("Added entrypoint %s at %s:%d", ovNode.Name, ovNode.File, ovNode.StartLine),
				EntrypointID: ovNode.ID,
				NodeID:       ovNode.ID,
				File:         ovNode.File,
				Line:         ovNode.StartLine,
			})
		case graph.LayerSink:
			if ovNode.SinkClass == graph.SinkTLS && ovNode.Metadata["insecure_skip_verify"] == "true" {
				addFinding(TrustFinding{
					ID:        fmt.Sprintf("%s:added:%s", FindingWeakenedTLS, ovNode.ID),
					Kind:      FindingWeakenedTLS,
					Severity:  SeverityCritical,
					Title:     fmt.Sprintf("New TLS sink with InsecureSkipVerify: true (%s)", ovNode.Name),
					Detail:    fmt.Sprintf("Added insecure TLS config at %s:%d", ovNode.File, ovNode.StartLine),
					NodeID:    ovNode.ID,
					SinkClass: ovNode.SinkClass,
					File:      ovNode.File,
					Line:      ovNode.StartLine,
				})
			}
			sev := SeverityInfo
			if sinkHasUnguardedEdge(ovNode.ID, head) {
				sev = SeverityMedium
			}
			addFinding(TrustFinding{
				ID:        fmt.Sprintf("%s:%s", FindingNewPrivilegedSink, ovNode.ID),
				Kind:      FindingNewPrivilegedSink,
				Severity:  sev,
				Title:     fmt.Sprintf("New %s sink: %s", ovNode.SinkClass, ovNode.Name),
				Detail:    fmt.Sprintf("Added %s sink %s at %s:%d", ovNode.SinkClass, ovNode.Name, ovNode.File, ovNode.StartLine),
				NodeID:    ovNode.ID,
				SinkClass: ovNode.SinkClass,
				File:      ovNode.File,
				Line:      ovNode.StartLine,
			})
		}
	}
}

func sinkHasUnguardedEdge(sinkID string, g *graph.ArchGraph) bool {
	for _, sl := range g.Slices {
		for _, e := range sl.Edges {
			if e.To == sinkID && e.UnguardedRisk {
				return true
			}
		}
	}
	for _, e := range g.Edges {
		if e.To == sinkID && e.UnguardedRisk {
			return true
		}
	}
	return false
}

func isNetworkOrToolSurface(kind string) bool {
	switch kind {
	case "http_route", "grpc_service", "mcp_tool":
		return true
	default:
		return false
	}
}

func diffStrings(baseList, headList []string) []string {
	headSet := make(map[string]bool, len(headList))
	for _, s := range headList {
		headSet[s] = true
	}
	var lost []string
	for _, s := range baseList {
		if s != "" && !headSet[s] {
			lost = append(lost, s)
		}
	}
	return dedupStrings(lost)
}

func severityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 0
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	default:
		return 3
	}
}

func compareFindings(a, b TrustFinding) int {
	if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	if a.Kind != b.Kind {
		if a.Kind < b.Kind {
			return -1
		}
		return 1
	}
	if a.File != b.File {
		if a.File < b.File {
			return -1
		}
		return 1
	}
	if a.Line != b.Line {
		if a.Line < b.Line {
			return -1
		}
		return 1
	}
	if a.ID < b.ID {
		return -1
	}
	if a.ID > b.ID {
		return 1
	}
	return 0
}

func lineSuffixedPrefix(n graph.Node) (string, bool) {
	if n.Kind != "handler" && n.Layer != graph.LayerSink {
		return "", false
	}
	idx := strings.LastIndexByte(n.ID, ':')
	if idx <= 0 {
		return "", false
	}
	return n.ID[:idx], true
}

// FilterByTrustTier returns a DeltaGraph view filtered to entrypoints, reachable nodes,
// and trust-boundary findings matching tier. When tier is TrustTierAll (or empty), d is returned unchanged.
func (d *DeltaGraph) FilterByTrustTier(tier graph.TrustTier) (*DeltaGraph, error) {
	if d == nil {
		return nil, fmt.Errorf("delta graph is nil")
	}
	if tier != "" && !tier.Valid() {
		return nil, fmt.Errorf("invalid trust tier %q", tier)
	}
	if tier == "" || tier == graph.TrustTierAll {
		return d, nil
	}

	var filteredGraph *graph.ArchGraph
	if d.Graph != nil {
		var err error
		filteredGraph, err = d.Graph.FilterByTrustTier(tier)
		if err != nil {
			return nil, err
		}
	}

	keptNodeIDs, keptRemovedIDs, origNodeByID := indexFilteredGraphNodes(d.Graph, filteredGraph)
	filteredRemovedNodes := filterRemovedNodesForTier(d.RemovedNodes, tier, keptRemovedIDs)
	filteredRemovedEdges := filterRemovedEdgesForTier(d.RemovedEdges, filteredGraph, keptNodeIDs, keptRemovedIDs)
	filteredFindings := filterFindingsForTier(d.Findings, tier, origNodeByID, keptNodeIDs, keptRemovedIDs)
	summary := summarizeFilteredDelta(filteredGraph, filteredRemovedNodes, filteredRemovedEdges, filteredFindings)

	return &DeltaGraph{
		SchemaVersion: d.SchemaVersion,
		RepoName:      d.RepoName,
		BaseRef:       d.BaseRef,
		BaseCommit:    d.BaseCommit,
		HeadRef:       d.HeadRef,
		ChangedFiles:  append([]ChangedFile(nil), d.ChangedFiles...),
		Graph:         filteredGraph,
		RemovedNodes:  filteredRemovedNodes,
		RemovedEdges:  filteredRemovedEdges,
		Findings:      filteredFindings,
		Summary:       summary,
		Warnings:      append([]string(nil), d.Warnings...),
	}, nil
}

func indexFilteredGraphNodes(origGraph, filteredGraph *graph.ArchGraph) (keptNodeIDs, keptRemovedIDs map[string]bool, origNodeByID map[string]graph.Node) {
	keptNodeIDs = make(map[string]bool)
	keptRemovedIDs = make(map[string]bool)
	if filteredGraph != nil {
		for _, n := range filteredGraph.Nodes {
			keptNodeIDs[n.ID] = true
			if n.DiffState == graph.DiffRemoved {
				keptRemovedIDs[n.ID] = true
			}
		}
	}
	origNodeByID = make(map[string]graph.Node)
	if origGraph != nil {
		for _, n := range origGraph.Nodes {
			origNodeByID[n.ID] = n
		}
	}
	return keptNodeIDs, keptRemovedIDs, origNodeByID
}

func filterRemovedNodesForTier(removed []graph.Node, tier graph.TrustTier, keptRemovedIDs map[string]bool) []graph.Node {
	out := make([]graph.Node, 0, len(removed))
	for _, rn := range removed {
		keep := keptRemovedIDs[rn.ID] || keptRemovedIDs["removed:"+rn.ID]
		if !keep && rn.Layer == graph.LayerSurface {
			keep = graph.ClassifyTrustBoundary(rn).MatchesTier(tier)
		}
		if keep {
			out = append(out, cloneNode(rn))
			keptRemovedIDs[rn.ID] = true
		}
	}
	return out
}

func filterRemovedEdgesForTier(removedEdges []graph.Edge, filteredGraph *graph.ArchGraph, keptNodeIDs, keptRemovedIDs map[string]bool) []graph.Edge {
	keptShiftedPrefixes := make(map[string]bool)
	if filteredGraph != nil {
		for _, n := range filteredGraph.Nodes {
			if p, ok := lineSuffixedPrefix(n); ok {
				keptShiftedPrefixes[p] = true
			}
		}
	}
	idKept := func(id string) bool {
		if keptNodeIDs[id] || keptRemovedIDs[id] {
			return true
		}
		if idx := strings.LastIndexByte(id, ':'); idx > 0 {
			if keptShiftedPrefixes[id[:idx]] {
				return true
			}
		}
		return false
	}

	out := make([]graph.Edge, 0, len(removedEdges))
	for _, re := range removedEdges {
		if idKept(re.From) && idKept(re.To) {
			out = append(out, cloneEdge(re))
		}
	}
	return out
}

func filterFindingsForTier(findings []TrustFinding, tier graph.TrustTier, origNodeByID map[string]graph.Node, keptNodeIDs, keptRemovedIDs map[string]bool) []TrustFinding {
	out := make([]TrustFinding, 0, len(findings))
	for _, f := range findings {
		if findingMatchesTier(f, tier, origNodeByID, keptNodeIDs, keptRemovedIDs) {
			out = append(out, f)
		}
	}
	return out
}

func findingMatchesTier(f TrustFinding, tier graph.TrustTier, origNodeByID map[string]graph.Node, keptNodeIDs, keptRemovedIDs map[string]bool) bool {
	targetID := f.EntrypointID
	if targetID == "" {
		targetID = f.NodeID
	}
	if targetID == "" {
		return false
	}
	if n, ok := origNodeByID[targetID]; ok && n.Layer == graph.LayerSurface {
		return graph.ClassifyTrustBoundary(n).MatchesTier(tier)
	}
	if tb := graph.ClassifyTrustBoundary(graph.Node{ID: targetID, Layer: graph.LayerSurface}); tb != "" {
		return tb.MatchesTier(tier)
	}
	return keptNodeIDs[targetID] || keptRemovedIDs[targetID]
}

func summarizeFilteredDelta(filteredGraph *graph.ArchGraph, removedNodes []graph.Node, removedEdges []graph.Edge, findings []TrustFinding) DiffSummary {
	var summary DiffSummary
	if filteredGraph != nil {
		for _, n := range filteredGraph.Nodes {
			switch n.DiffState {
			case graph.DiffAdded:
				summary.AddedNodes++
			case graph.DiffModified:
				summary.ModifiedNodes++
			}
		}
		for _, e := range filteredGraph.Edges {
			switch e.DiffState {
			case graph.DiffAdded:
				summary.AddedEdges++
			case graph.DiffModified:
				summary.ModifiedEdges++
			}
		}
	}
	summary.RemovedNodes = len(removedNodes)
	summary.RemovedEdges = len(removedEdges)
	summary.TotalFindings = len(findings)
	for _, f := range findings {
		switch f.Kind {
		case FindingNewUnguardedPath:
			summary.NewUnguardedPaths++
		case FindingRemovedControl:
			summary.RemovedControlsCount++
		}
	}
	return summary
}
