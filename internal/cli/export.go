package cli

import (
	"context"
	"io"

	"github.com/bonjoski/shadesmar/pkg/epvp"
	"github.com/bonjoski/shadesmar/pkg/graph"
)

func runExport(ctx context.Context, args []string, stdout io.Writer, activePolicy epvp.Policy, policyActive bool) error {
	fs := newFlagSet("export")
	repo := fs.String("repo", ".", "path to local git repository")
	asJSON := fs.Bool("json", true, "emit canonical ArchGraph JSON")
	compact := fs.Bool("compact", false, "emit compact single-line JSON (useful for piping into coppermind)")
	trustTierFlag := fs.String("trust-tier", string(graph.TrustTierAll), "filter exported graph by surface trust tier (all|network|mcp|cli)")
	if helpShown, err := parseFlags(fs, args, stdout); err != nil {
		return err
	} else if helpShown {
		return nil
	}

	tier, err := parseCLITrustTier(*trustTierFlag)
	if err != nil {
		return err
	}
	if !*asJSON {
		return &FixForwardError{
			Code:     "ERR_UNSUPPORTED_FORMAT",
			Message:  "non-JSON export is not supported",
			Hint:     "pass --json (default)",
			ExitCode: ExitUsage,
		}
	}

	g, err := extractGraph(ctx, *repo, extractRequestForPolicy(activePolicy, policyActive))
	if err != nil {
		return err
	}
	if tier != graph.TrustTierAll {
		g, err = g.FilterByTrustTier(tier)
		if err != nil {
			return &FixForwardError{
				Code:     "ERR_TRUST_TIER_FILTER",
				Message:  err.Error(),
				ExitCode: ExitFailClose,
			}
		}
	}
	if *compact {
		return writeCompactJSON(stdout, g)
	}
	return writeJSON(stdout, g)
}
