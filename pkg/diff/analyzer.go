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
	absRepo, err := validateAnalyzeOptions(ctx, opts)
	if err != nil {
		return nil, err
	}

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

	baseSHA, headSHA, headLabel, err := resolveAnalyzeRefs(ctx, gr, opts)
	if err != nil {
		return nil, err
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

	headGraph, headWarns, err := extractHeadGraph(ctx, gr, absRepo, headSHA, repoName, opts.HeadRef, reg, opts.ExtractRequest)
	if err != nil {
		return nil, err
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

func validateAnalyzeOptions(ctx context.Context, opts Options) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if strings.TrimSpace(opts.RepoPath) == "" {
		return "", fmt.Errorf("repository path must not be empty")
	}
	if err := ValidateGitRef(opts.BaseRef); err != nil {
		return "", err
	}
	if opts.HeadRef != "" {
		if err := ValidateGitRef(opts.HeadRef); err != nil {
			return "", err
		}
	}
	absRepo, err := filepath.Abs(opts.RepoPath)
	if err != nil {
		return "", fmt.Errorf("resolve repository path %q: %w", opts.RepoPath, err)
	}
	repoRoot, err := os.OpenRoot(absRepo)
	if err != nil {
		return "", fmt.Errorf("open repository root %q: %w", absRepo, err)
	}
	_ = repoRoot.Close()
	return absRepo, nil
}

func resolveAnalyzeRefs(ctx context.Context, gr *gitRepo, opts Options) (baseSHA, headSHA, headLabel string, err error) {
	baseSHA, err = gr.resolveCommitSHA(ctx, opts.BaseRef)
	if err != nil {
		return "", "", "", err
	}
	headLabel = "working"
	if opts.HeadRef != "" {
		headSHA, err = gr.resolveCommitSHA(ctx, opts.HeadRef)
		if err != nil {
			return "", "", "", err
		}
		headLabel = opts.HeadRef + " (" + shortSHA(headSHA) + ")"
	}
	return baseSHA, headSHA, headLabel, nil
}

func extractHeadGraph(ctx context.Context, gr *gitRepo, absRepo, headSHA, repoName, headRef string, reg *extract.Registry, req extract.Request) (*graph.ArchGraph, []string, error) {
	if headSHA != "" {
		headGraph, headWarns, err := extractCommitGraph(ctx, gr, headSHA, repoName, reg, req)
		if err != nil {
			return nil, nil, fmt.Errorf("extract head ref %q: %w", headRef, err)
		}
		return headGraph, headWarns, nil
	}
	headGraph, err := reg.RunAll(ctx, absRepo, req)
	if err != nil {
		return nil, nil, fmt.Errorf("extract working tree: %w", err)
	}
	headGraph.RepoName = repoName
	return headGraph, nil, nil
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
