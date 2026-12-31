package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/bonjoski/shadesmar/pkg/diff"
	"github.com/bonjoski/shadesmar/pkg/epvp"
	"github.com/bonjoski/shadesmar/pkg/graph"
)

func runDiff(ctx context.Context, args []string, stdout io.Writer, activePolicy epvp.Policy, policyActive bool) error {
	fs := newFlagSet("diff")
	repo := fs.String("repo", ".", "path to local git repository")
	base := fs.String("base", "", "base git ref to diff against (required)")
	head := fs.String("head", "", "optional head git ref (defaults to working tree)")
	asJSON := fs.Bool("json", false, "emit JSON output")
	trustTierFlag := fs.String("trust-tier", string(graph.TrustTierAll), "filter findings and graph by surface trust tier (all|network|mcp|cli)")
	failOnUnguarded := fs.Bool("fail-on-unguarded", false, "exit with code 10 if new unguarded paths or removed controls are detected")
	if helpShown, err := parseFlags(fs, args, stdout); err != nil {
		return err
	} else if helpShown {
		return nil
	}

	tier, err := parseCLITrustTier(*trustTierFlag)
	if err != nil {
		return err
	}

	if strings.TrimSpace(*base) == "" {
		return &FixForwardError{
			Code:     "ERR_MISSING_BASE_REF",
			Message:  "--base git ref is required",
			Hint:     "example: shadesmar diff --base main",
			ExitCode: ExitUsage,
		}
	}
	if refErr := validateCLIReference(*base); refErr != nil {
		return refErr
	}
	if *head != "" {
		if refErr := validateCLIReference(*head); refErr != nil {
			return refErr
		}
	}

	delta, err := diff.Analyze(ctx, diff.Options{
		RepoPath:       *repo,
		BaseRef:        *base,
		HeadRef:        *head,
		ExtractRequest: extractRequestForPolicy(activePolicy, policyActive),
	})
	if err != nil {
		if errors.Is(err, diff.ErrInvalidGitRef) {
			return &FixForwardError{
				Code:     "ERR_INVALID_GIT_REF",
				Message:  err.Error(),
				Hint:     "provide a standard branch, tag, or commit ref without leading '-' or '.'",
				ExitCode: ExitUsage,
			}
		}
		return &FixForwardError{
			Code:     "ERR_DIFF_FAILED",
			Message:  err.Error(),
			Hint:     "verify --repo is a git repository and --base/--head refs exist",
			ExitCode: ExitFailClose,
		}
	}

	unfilteredSummary := delta.Summary
	policyBlocksRegression := policyActive && activePolicy.BlockOnNewHighRiskEdge &&
		(unfilteredSummary.NewUnguardedPaths > 0 || unfilteredSummary.RemovedControlsCount > 0 || hasHighRiskFinding(delta.Findings))

	if tier != graph.TrustTierAll {
		delta, err = delta.FilterByTrustTier(tier)
		if err != nil {
			return &FixForwardError{
				Code:     "ERR_TRUST_TIER_FILTER",
				Message:  err.Error(),
				ExitCode: ExitFailClose,
			}
		}
	}

	if *asJSON {
		if err := writeJSON(stdout, delta); err != nil {
			return err
		}
	} else {
		printDiffSummary(stdout, delta)
	}

	if policyBlocksRegression {
		return &FixForwardError{
			Code:     "ERR_TRUST_BOUNDARY_REGRESSION",
			Message:  fmt.Sprintf("detected %d new unguarded path(s), %d removed control(s), and %d finding(s)", unfilteredSummary.NewUnguardedPaths, unfilteredSummary.RemovedControlsCount, unfilteredSummary.TotalFindings),
			Hint:     "inspect findings above or run with --json for full node/edge details",
			ExitCode: ExitFailClose,
		}
	}
	if *failOnUnguarded && (delta.Summary.NewUnguardedPaths > 0 || delta.Summary.RemovedControlsCount > 0) {
		return &FixForwardError{
			Code:     "ERR_TRUST_BOUNDARY_REGRESSION",
			Message:  fmt.Sprintf("detected %d new unguarded path(s) and %d removed control(s)", delta.Summary.NewUnguardedPaths, delta.Summary.RemovedControlsCount),
			Hint:     "inspect findings above or run with --json for full node/edge details",
			ExitCode: ExitFailClose,
		}
	}
	return nil
}

func hasHighRiskFinding(findings []diff.TrustFinding) bool {
	for _, f := range findings {
		if f.Severity == diff.SeverityCritical || f.Severity == diff.SeverityHigh {
			return true
		}
	}
	return false
}

func printDiffSummary(w io.Writer, d *diff.DeltaGraph) {
	baseShort := d.BaseCommit
	if len(baseShort) > 12 {
		baseShort = baseShort[:12]
	}
	_, _ = fmt.Fprintf(w, "shadesmar diff: %s (%s [%s] -> %s)\n", d.RepoName, d.BaseRef, baseShort, d.HeadRef)
	_, _ = fmt.Fprintf(w, "files changed: %d | nodes: +%d ~%d -%d | edges: +%d ~%d -%d\n",
		len(d.ChangedFiles),
		d.Summary.AddedNodes, d.Summary.ModifiedNodes, d.Summary.RemovedNodes,
		d.Summary.AddedEdges, d.Summary.ModifiedEdges, d.Summary.RemovedEdges,
	)
	_, _ = fmt.Fprintf(w, "trust findings: %d (new_unguarded=%d, removed_controls=%d)\n",
		d.Summary.TotalFindings, d.Summary.NewUnguardedPaths, d.Summary.RemovedControlsCount)
	for _, f := range d.Findings {
		loc := ""
		if f.File != "" {
			if f.Line > 0 {
				loc = fmt.Sprintf(" (%s:%d)", f.File, f.Line)
			} else {
				loc = fmt.Sprintf(" (%s)", f.File)
			}
		}
		_, _ = fmt.Fprintf(w, "  [%s] %s: %s%s — %s\n", f.Severity, f.Kind, f.Title, loc, f.Detail)
	}
}
