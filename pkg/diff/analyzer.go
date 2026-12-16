package diff

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/bonjoski/shadesmar/pkg/extract"
	"github.com/bonjoski/shadesmar/pkg/extract/golang"
	"github.com/bonjoski/shadesmar/pkg/graph"
)

// Analyze computes a hardened base-vs-head DeltaGraph and Trust-Boundary findings
// for the git repository at opts.RepoPath.
func Analyze(ctx context.Context, opts Options) (*DeltaGraph, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.RepoPath) == "" {
		return nil, fmt.Errorf("repository path must not be empty")
	}
	if err := ValidateGitRef(opts.BaseRef); err != nil {
		return nil, err
	}
	if opts.HeadRef != "" {
		if err := ValidateGitRef(opts.HeadRef); err != nil {
			return nil, err
		}
	}

	absRepo, err := filepath.Abs(opts.RepoPath)
	if err != nil {
		return nil, fmt.Errorf("resolve repository path %q: %w", opts.RepoPath, err)
	}
	repoRoot, err := os.OpenRoot(absRepo)
	if err != nil {
		return nil, fmt.Errorf("open repository root %q: %w", absRepo, err)
	}
	_ = repoRoot.Close()

	gr, err := openHardenedGitRepo(ctx, absRepo)
	if err != nil {
		return nil, err
	}

	reg := opts.Extractors
	if reg == nil {
		reg = extract.NewRegistry()
		if err := reg.Register(golang.New()); err != nil {
			return nil, fmt.Errorf("register default golang extractor: %w", err)
		}
	}

	baseSHA, err := gr.resolveCommitSHA(ctx, opts.BaseRef)
	if err != nil {
		return nil, err
	}

	var headSHA string
	headLabel := "working"
	if opts.HeadRef != "" {
		headSHA, err = gr.resolveCommitSHA(ctx, opts.HeadRef)
		if err != nil {
			return nil, err
		}
		headLabel = opts.HeadRef + " (" + shortSHA(headSHA) + ")"
	}

	changes, err := gr.collectGitChanges(ctx, baseSHA, headSHA, opts.ExtractRequest.ConfigPath)
	if err != nil {
		return nil, err
	}

	repoName := filepath.Base(absRepo)

	baseGraph, baseWarns, err := extractCommitGraph(ctx, gr, baseSHA, repoName, reg, opts.ExtractRequest)
	if err != nil {
		return nil, fmt.Errorf("extract base ref %q: %w", opts.BaseRef, err)
	}

	var (
		headGraph *graph.ArchGraph
		headWarns []string
	)
	if headSHA != "" {
		headGraph, headWarns, err = extractCommitGraph(ctx, gr, headSHA, repoName, reg, opts.ExtractRequest)
		if err != nil {
			return nil, fmt.Errorf("extract head ref %q: %w", opts.HeadRef, err)
		}
	} else {
		headGraph, err = reg.RunAll(ctx, absRepo, opts.ExtractRequest)
		if err != nil {
			return nil, fmt.Errorf("extract working tree: %w", err)
		}
		headGraph.RepoName = repoName
	}

	delta, err := CompareGraphsWithOptions(baseGraph, headGraph, changes, opts.SliceOptions)
	if err != nil {
		return nil, err
	}

	delta.RepoName = repoName
	if delta.Graph != nil {
		delta.Graph.RepoName = repoName
	}
	delta.BaseRef = opts.BaseRef
	delta.BaseCommit = baseSHA
	delta.HeadRef = headLabel
	delta.ChangedFiles = changes.ChangedFiles
	delta.Warnings = dedupStrings(append(append(append(delta.Warnings, changes.Warnings...), baseWarns...), headWarns...))
	return delta, nil
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

func extractCommitGraph(ctx context.Context, gr *gitRepo, commitSHA, repoName string, reg *extract.Registry, req extract.Request) (*graph.ArchGraph, []string, error) {
	tmpDir, snapWarns, cleanup, err := gr.materializeGitTree(ctx, commitSHA, req)
	if err != nil {
		return nil, snapWarns, err
	}
	defer cleanup()

	if tmpDir == "" {
		return &graph.ArchGraph{
			SchemaVersion: graph.SchemaVersion,
			RepoName:      repoName,
			Nodes:         []graph.Node{},
			Edges:         []graph.Edge{},
		}, snapWarns, nil
	}

	g, err := reg.RunAll(ctx, tmpDir, req)
	if err != nil {
		return nil, snapWarns, err
	}
	g.RepoName = repoName
	for i := range g.Warnings {
		g.Warnings[i] = strings.ReplaceAll(g.Warnings[i], tmpDir, ".")
	}
	return g, snapWarns, nil
}

// CompareGraphs compares pre-extracted base and head ArchGraphs using default slice pruning.
func CompareGraphs(base, head *graph.ArchGraph, changes *RepoChanges) (*DeltaGraph, error) {
	return CompareGraphsWithOptions(base, head, changes, graph.SliceOptions{})
}

// CompareGraphsWithOptions builds feature slices/reverse indexes on base and head copies,
// performs canonical node/edge matching, and synthesizes Trust-Boundary findings.
func CompareGraphsWithOptions(base, head *graph.ArchGraph, changes *RepoChanges, sliceOpts graph.SliceOptions) (*DeltaGraph, error) {
	bClone := cloneArchGraph(base)
	hClone := cloneArchGraph(head)

	if err := bClone.BuildFeatureSlices(sliceOpts); err != nil {
		return nil, fmt.Errorf("build base feature slices: %w", err)
	}
	if err := hClone.BuildFeatureSlices(sliceOpts); err != nil {
		return nil, fmt.Errorf("build head feature slices: %w", err)
	}

	diffRes, err := matchGraphs(bClone, hClone, changes)
	if err != nil {
		return nil, err
	}

	findings := analyzeTrustBoundaries(bClone, hClone, diffRes)
	summary := diffRes.summary
	summary.TotalFindings = len(findings)
	for _, f := range findings {
		switch f.Kind {
		case FindingNewUnguardedPath:
			summary.NewUnguardedPaths++
		case FindingRemovedControl:
			summary.RemovedControlsCount++
		}
	}

	var changedFiles []ChangedFile
	var changeWarns []string
	if changes != nil {
		changedFiles = append([]ChangedFile(nil), changes.ChangedFiles...)
		changeWarns = append([]string(nil), changes.Warnings...)
	}

	return &DeltaGraph{
		SchemaVersion: SchemaVersion,
		RepoName:      hClone.RepoName,
		ChangedFiles:  changedFiles,
		Graph:         diffRes.overlay,
		RemovedNodes:  diffRes.removedNodes,
		RemovedEdges:  diffRes.removedEdges,
		Findings:      findings,
		Summary:       summary,
		Warnings:      dedupStrings(append(append([]string(nil), diffRes.warnings...), changeWarns...)),
	}, nil
}

func analyzeTrustBoundaries(base, head *graph.ArchGraph, diffRes *graphDiffResult) []TrustFinding {
	findings := make([]TrustFinding, 0)
	seenID := make(map[string]bool)
	addFinding := func(f TrustFinding) {
		if seenID[f.ID] {
			return
		}
		seenID[f.ID] = true
		findings = append(findings, f)
	}

	headSliceByEP := make(map[string]graph.FeatureSlice, len(head.Slices))
	for _, sl := range head.Slices {
		headSliceByEP[sl.Entrypoint.ID] = sl
	}

	nodeLostControls := collectMatchedNodeFindings(head, diffRes, addFinding)
	covered, attributedRemovedNodes := collectSliceBoundaryFindings(base, head, diffRes, nodeLostControls, addFinding)
	collectUnattributedRemovedControlNodes(diffRes, attributedRemovedNodes, addFinding)
	collectFallbackEdgeFindings(base, head, diffRes, covered, addFinding)
	collectAddedNodeFindings(head, diffRes, headSliceByEP, addFinding)

	slices.SortFunc(findings, compareFindings)
	return findings
}

func collectMatchedNodeFindings(head *graph.ArchGraph, diffRes *graphDiffResult, addFinding func(TrustFinding)) map[string]map[string]bool {
	nodeLostControls := make(map[string]map[string]bool)
	for _, hn := range head.Nodes {
		baseID, matched := diffRes.headToBase[hn.ID]
		if !matched {
			continue
		}
		bn := diffRes.baseByID[baseID]
		lost := diffStrings(bn.Controls, hn.Controls)
		if len(lost) > 0 {
			nodeLostControls[hn.ID] = make(map[string]bool, len(lost))
			for _, c := range lost {
				nodeLostControls[hn.ID][c] = true
			}
			addFinding(TrustFinding{
				ID:           fmt.Sprintf("%s:%s:%s", FindingRemovedControl, hn.ID, strings.Join(lost, ",")),
				Kind:         FindingRemovedControl,
				Severity:     SeverityHigh,
				Title:        fmt.Sprintf("Security controls removed from %s", hn.Name),
				Detail:       fmt.Sprintf("Node %s lost control(s): %s", hn.ID, strings.Join(lost, ", ")),
				NodeID:       hn.ID,
				File:         hn.File,
				Line:         hn.StartLine,
				LostControls: lost,
			})
		}

		if hn.Layer == graph.LayerSink && hn.SinkClass == graph.SinkTLS {
			if hn.Metadata["insecure_skip_verify"] == "true" && bn.Metadata["insecure_skip_verify"] != "true" {
				addFinding(TrustFinding{
					ID:        fmt.Sprintf("%s:insecure:%s", FindingWeakenedTLS, hn.ID),
					Kind:      FindingWeakenedTLS,
					Severity:  SeverityCritical,
					Title:     fmt.Sprintf("TLS verification disabled at %s", hn.Name),
					Detail:    fmt.Sprintf("%s now sets InsecureSkipVerify: true", hn.Name),
					NodeID:    hn.ID,
					SinkClass: hn.SinkClass,
					File:      hn.File,
					Line:      hn.StartLine,
				})
			} else if slices.Contains(bn.Controls, "tls_strict") && !slices.Contains(hn.Controls, "tls_strict") {
				addFinding(TrustFinding{
					ID:           fmt.Sprintf("%s:minver:%s", FindingWeakenedTLS, hn.ID),
					Kind:         FindingWeakenedTLS,
					Severity:     SeverityHigh,
					Title:        fmt.Sprintf("Strict TLS MinVersion removed at %s", hn.Name),
					Detail:       fmt.Sprintf("%s lost tls_strict enforcement", hn.Name),
					NodeID:       hn.ID,
					SinkClass:    hn.SinkClass,
					File:         hn.File,
					Line:         hn.StartLine,
					LostControls: []string{"tls_strict"},
				})
			}
		}

		if hn.Layer == graph.LayerSink && len(bn.ReverseReachableFrom) > 0 {
			mappedBaseEPs := make(map[string]bool, len(bn.ReverseReachableFrom))
			for _, bep := range bn.ReverseReachableFrom {
				if hep, ok := diffRes.baseToHead[bep]; ok {
					mappedBaseEPs[hep] = true
				}
			}
			var newlyExposed []string
			for _, hep := range hn.ReverseReachableFrom {
				if !mappedBaseEPs[hep] {
					newlyExposed = append(newlyExposed, hep)
				}
			}
			if len(newlyExposed) > 0 {
				addFinding(TrustFinding{
					ID:        fmt.Sprintf("%s:%s", FindingExpandedBlastRadius, hn.ID),
					Kind:      FindingExpandedBlastRadius,
					Severity:  SeverityMedium,
					Title:     fmt.Sprintf("Blast radius expanded for %s sink %s", hn.SinkClass, hn.Name),
					Detail:    fmt.Sprintf("Sink now reachable from %d additional entrypoint(s): %s", len(newlyExposed), strings.Join(newlyExposed, ", ")),
					NodeID:    hn.ID,
					SinkClass: hn.SinkClass,
					File:      hn.File,
					Line:      hn.StartLine,
				})
			}
		}
	}
	return nodeLostControls
}

func collectSliceBoundaryFindings(base, head *graph.ArchGraph, diffRes *graphDiffResult, nodeLostControls map[string]map[string]bool, addFinding func(TrustFinding)) (map[edgeKey]bool, map[string]bool) {
	baseSliceByEP := make(map[string]graph.FeatureSlice, len(base.Slices))
	for _, sl := range base.Slices {
		baseSliceByEP[sl.Entrypoint.ID] = sl
	}

	coveredUnguardedSinkEdges := make(map[edgeKey]bool)
	attributedRemovedNodes := make(map[string]bool)

	for _, hsl := range head.Slices {
		headNodeSet := make(map[string]graph.Node, len(hsl.Nodes))
		for _, n := range hsl.Nodes {
			headNodeSet[n.ID] = n
		}

		var baseUnguardedEdges map[edgeKey]bool
		if baseEPID, hadBaseEP := diffRes.headToBase[hsl.Entrypoint.ID]; hadBaseEP {
			if bsl, ok := baseSliceByEP[baseEPID]; ok {
				baseUnguardedEdges = sliceUnguardedEdges(bsl, diffRes.baseToHead)
				detectSliceControlLosses(bsl, hsl, diffRes.baseToHead, headNodeSet, nodeLostControls, attributedRemovedNodes, addFinding)
			}
		}

		for _, he := range hsl.Edges {
			target, ok := headNodeSet[he.To]
			if !ok || target.Layer != graph.LayerSink || !he.UnguardedRisk {
				continue
			}
			ek := edgeKey{from: he.From, to: he.To, kind: he.Kind}
			coveredUnguardedSinkEdges[ek] = true

			if baseUnguardedEdges != nil && baseUnguardedEdges[ek] {
				continue
			}

			sev := SeverityHigh
			if (hsl.Entrypoint.TrustBoundary == graph.TrustBoundaryNetworkHTTP ||
				hsl.Entrypoint.TrustBoundary == graph.TrustBoundaryNetworkGRPC ||
				hsl.Entrypoint.TrustBoundary == graph.TrustBoundaryMCPTool ||
				isNetworkOrToolSurface(hsl.Entrypoint.Kind)) &&
				(target.SinkClass == graph.SinkExec || target.SinkClass == graph.SinkSQL || target.SinkClass == graph.SinkSSRF) {
				sev = SeverityCritical
			}
			addFinding(TrustFinding{
				ID:           fmt.Sprintf("%s:%s:%s->%s", FindingNewUnguardedPath, hsl.Entrypoint.ID, he.From, he.To),
				Kind:         FindingNewUnguardedPath,
				Severity:     sev,
				Title:        fmt.Sprintf("New unguarded %s -> %s sink path (%s)", hsl.Entrypoint.Name, target.SinkClass, target.Name),
				Detail:       fmt.Sprintf("Entrypoint %s reaches %s sink %s via %s without active controls", hsl.Entrypoint.Name, target.SinkClass, target.Name, he.From),
				EntrypointID: hsl.Entrypoint.ID,
				NodeID:       target.ID,
				EdgeFrom:     he.From,
				EdgeTo:       he.To,
				SinkClass:    target.SinkClass,
				File:         target.File,
				Line:         target.StartLine,
			})
		}
	}
	return coveredUnguardedSinkEdges, attributedRemovedNodes
}

// detectSliceControlLosses catches:
// 1. Any control-bearing node in baseSlice that was removed from the repo or detached from headSlice
//    (preventing same-named badges on sibling branches from masking guard removal).
// 2. Any matched sink-targeting edge in headSlice whose Controls shrank compared to baseSlice.
// 3. Fallback per-sink control loss when the incoming caller node itself changed or was replaced.
func detectSliceControlLosses(
	bsl, hsl graph.FeatureSlice,
	baseToHead map[string]string,
	headNodeSet map[string]graph.Node,
	nodeLostControls map[string]map[string]bool,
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

	// Compare per-edge controls on matched sink edges to catch single-branch guard bypasses
	// even when another node/branch in the same slice keeps the same badge name.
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

	// Fallback per-sink check when incoming edges were rewired across different caller nodes.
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

	keptNodeIDs := make(map[string]bool)
	keptRemovedIDs := make(map[string]bool)
	if filteredGraph != nil {
		for _, n := range filteredGraph.Nodes {
			keptNodeIDs[n.ID] = true
			if n.DiffState == graph.DiffRemoved {
				keptRemovedIDs[n.ID] = true
			}
		}
	}

	// Also build lookup from original overlay nodes to inspect surface nodes cleanly.
	origNodeByID := make(map[string]graph.Node)
	if d.Graph != nil {
		for _, n := range d.Graph.Nodes {
			origNodeByID[n.ID] = n
		}
	}

	filteredRemovedNodes := make([]graph.Node, 0, len(d.RemovedNodes))
	for _, rn := range d.RemovedNodes {
		keep := keptRemovedIDs[rn.ID] || keptRemovedIDs["removed:"+rn.ID]
		if !keep && rn.Layer == graph.LayerSurface {
			keep = graph.ClassifyTrustBoundary(rn).MatchesTier(tier)
		}
		if keep {
			filteredRemovedNodes = append(filteredRemovedNodes, cloneNode(rn))
			keptRemovedIDs[rn.ID] = true
		}
	}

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

	filteredRemovedEdges := make([]graph.Edge, 0, len(d.RemovedEdges))
	for _, re := range d.RemovedEdges {
		if idKept(re.From) && idKept(re.To) {
			filteredRemovedEdges = append(filteredRemovedEdges, cloneEdge(re))
		}
	}

	findingMatchesTier := func(f TrustFinding) bool {
		if f.EntrypointID != "" {
			if ep, ok := origNodeByID[f.EntrypointID]; ok && ep.Layer == graph.LayerSurface {
				return graph.ClassifyTrustBoundary(ep).MatchesTier(tier)
			}
			if tb := graph.ClassifyTrustBoundary(graph.Node{ID: f.EntrypointID, Layer: graph.LayerSurface}); tb != "" {
				return tb.MatchesTier(tier)
			}
			return keptNodeIDs[f.EntrypointID] || keptRemovedIDs[f.EntrypointID]
		}
		if f.NodeID != "" {
			if n, ok := origNodeByID[f.NodeID]; ok && n.Layer == graph.LayerSurface {
				return graph.ClassifyTrustBoundary(n).MatchesTier(tier)
			}
			if tb := graph.ClassifyTrustBoundary(graph.Node{ID: f.NodeID, Layer: graph.LayerSurface}); tb != "" {
				return tb.MatchesTier(tier)
			}
			return keptNodeIDs[f.NodeID] || keptRemovedIDs[f.NodeID]
		}
		return false
	}

	filteredFindings := make([]TrustFinding, 0, len(d.Findings))
	for _, f := range d.Findings {
		if findingMatchesTier(f) {
			filteredFindings = append(filteredFindings, f)
		}
	}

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
	summary.RemovedNodes = len(filteredRemovedNodes)
	summary.RemovedEdges = len(filteredRemovedEdges)
	summary.TotalFindings = len(filteredFindings)
	for _, f := range filteredFindings {
		switch f.Kind {
		case FindingNewUnguardedPath:
			summary.NewUnguardedPaths++
		case FindingRemovedControl:
			summary.RemovedControlsCount++
		}
	}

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
