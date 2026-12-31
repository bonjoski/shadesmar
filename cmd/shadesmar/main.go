package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/kit/ux"
	"github.com/bonjoski/shadesmar/pkg/diff"
	"github.com/bonjoski/shadesmar/pkg/epvp"
	"github.com/bonjoski/shadesmar/pkg/explain"
	"github.com/bonjoski/shadesmar/pkg/extract"
	"github.com/bonjoski/shadesmar/pkg/extract/golang"
	"github.com/bonjoski/shadesmar/pkg/graph"
	"github.com/bonjoski/shadesmar/pkg/ui"
	"github.com/bonjoski/shadesmar/pkg/version"
)

const (
	exitOK        = 0
	exitUsage     = 2
	exitFailClose = 10
)

// FixForwardError is a typed fail-closed CLI error carrying remediation guidance.
type FixForwardError struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Hint     string `json:"hint,omitempty"`
	ExitCode int    `json:"exit_code"`
}

func (e *FixForwardError) Error() string {
	code := ux.SanitizeSingleLine(e.Code)
	msg := ux.SanitizeSingleLine(e.Message)
	hint := ux.SanitizeSingleLine(e.Hint)
	if hint != "" {
		return fmt.Sprintf("[%s] %s (hint: %s)", code, msg, hint)
	}
	return fmt.Sprintf("[%s] %s", code, msg)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(runWithIO(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithIO(context.Background(), args, os.Stdin, stdout, stderr)
}

func runContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runWithIO(ctx, args, os.Stdin, stdout, stderr)
}

func runWithIO(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return exitOK
	}

	sub := args[0]
	rest := args[1:]

	var activePolicy epvp.Policy
	var policyActive bool
	if sub != "policy" && sub != "help" && sub != "--help" && sub != "-h" {
		var pErr error
		activePolicy, policyActive, pErr = epvp.LoadFromEnv()
		if pErr != nil {
			return handleErr(&FixForwardError{
				Code:     "ERR_POLICY_INVALID",
				Message:  pErr.Error(),
				Hint:     "validate policy with 'shadesmar policy validate --stdin' or unset BONJOSKI_POLICY_SHADESMAR",
				ExitCode: exitFailClose,
			}, stderr)
		}
	}

	switch sub {
	case "serve":
		return handleErr(runServe(ctx, rest, stdout, activePolicy, policyActive), stderr)
	case "diff":
		return handleErr(runDiff(ctx, rest, stdout, activePolicy, policyActive), stderr)
	case "export":
		return handleErr(runExport(ctx, rest, stdout, activePolicy, policyActive), stderr)
	case "explain":
		return handleErr(runExplain(ctx, rest, stdin, stdout, activePolicy, policyActive), stderr)
	case "doctor":
		return handleErr(runDoctor(ctx, rest, stdout, activePolicy, policyActive), stderr)
	case "policy":
		return runPolicy(rest, stdin, stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "shadesmar v%s\n", version.Version)
		return exitOK
	case "help", "--help", "-h":
		printUsage(stdout)
		return exitOK
	default:
		return handleErr(&FixForwardError{
			Code:     "ERR_UNKNOWN_COMMAND",
			Message:  fmt.Sprintf("unknown command %q", sub),
			Hint:     "run 'shadesmar help' for supported commands",
			ExitCode: exitUsage,
		}, stderr)
	}
}

func handleErr(err error, stderr io.Writer) int {
	if err == nil {
		return exitOK
	}
	var ff *FixForwardError
	if errors.As(err, &ff) {
		fmt.Fprintln(stderr, ff.Error())
		if ff.ExitCode != 0 {
			return ff.ExitCode
		}
		return exitFailClose
	}
	fmt.Fprintln(stderr, err.Error())
	return exitFailClose
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `shadesmar - Interactive Multi-Layer Production Feature & Security Explorer

Usage:
  shadesmar <command> [flags]

Commands:
  serve     Launch hardened 127.0.0.1:0 interactive explorer
  diff      Compare architecture and trust-boundary changes against a base git ref
  export    Export canonical ArchGraph JSON for coppermind and dustbringer
  explain   Synthesize a node summary via loopback Ollama or zero-key MCP prepare/submit
  doctor    Verify Go toolchain, git safety, and loopback OLLAMA_HOST pinning
  policy    Inspect PPMS v1 manifest or validate EPVP 1.0 policy (--stdin)
  version   Print shadesmar version
  help      Show this help message
`)
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func printSubcommandUsage(fs *flag.FlagSet, w io.Writer) {
	if w == nil {
		w = os.Stdout
	}
	fmt.Fprintf(w, "Usage:\n  shadesmar %s [flags]\n\nFlags:\n", fs.Name())
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(io.Discard)
}

func parseFlags(fs *flag.FlagSet, args []string, stdout io.Writer) (helpShown bool, err error) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printSubcommandUsage(fs, stdout)
			return true, nil
		}
		return false, &FixForwardError{
			Code:     "ERR_INVALID_FLAGS",
			Message:  err.Error(),
			Hint:     fmt.Sprintf("run 'shadesmar %s -h' or 'shadesmar help'", fs.Name()),
			ExitCode: exitUsage,
		}
	}
	if fs.NArg() > 0 {
		return false, &FixForwardError{
			Code:     "ERR_UNEXPECTED_ARGS",
			Message:  fmt.Sprintf("unexpected positional arguments: %v", fs.Args()),
			ExitCode: exitUsage,
		}
	}
	return false, nil
}

func runServe(ctx context.Context, args []string, stdout io.Writer, activePolicy epvp.Policy, policyActive bool) error {
	if ctx == nil {
		ctx = context.Background()
	}

	fs := newFlagSet("serve")
	repo := fs.String("repo", ".", "path to local git repository")
	diffRef := fs.String("diff", "", "optional base git ref for PR diff overlay")
	mode := fs.String("mode", "architecture", "initial explorer mode (architecture|security|diff)")
	explainFlag := fs.Bool("explain", false, "enable optional loopback explainer")
	explainProvider := fs.String("explain-provider", string(explain.ProviderAuto), "explainer provider when --explain is set (auto|ollama|mcp)")
	ollamaModel := fs.String("ollama-model", "", "optional Ollama model name when --explain is set")
	if helpShown, err := parseFlags(fs, args, stdout); err != nil {
		return err
	} else if helpShown {
		return nil
	}

	switch *mode {
	case "architecture", "security", "diff":
	default:
		return &FixForwardError{
			Code:     "ERR_INVALID_MODE",
			Message:  fmt.Sprintf("invalid mode %q", *mode),
			Hint:     "allowed values: architecture, security, diff",
			ExitCode: exitUsage,
		}
	}

	if *diffRef != "" {
		if err := validateCLIReference(*diffRef); err != nil {
			return err
		}
	}

	if policyActive && activePolicy.LoopbackOnly && activePolicy.AllowRemoteBind {
		return &FixForwardError{
			Code:     "ERR_POLICY_CONFLICT",
			Message:  "allow_remote_bind=true conflicts with loopback_only=true in BONJOSKI_POLICY_SHADESMAR",
			Hint:     "set allow_remote_bind=false or validate policy with 'shadesmar policy validate --stdin'",
			ExitCode: exitFailClose,
		}
	}

	var expSvc *explain.Service
	if *explainFlag {
		if policyActive {
			if err := activePolicy.CheckEgressHost(os.Getenv("OLLAMA_HOST")); err != nil {
				return &FixForwardError{
					Code:     "ERR_EGRESS_DENIED",
					Message:  err.Error(),
					Hint:     "pin OLLAMA_HOST to an allowed loopback address",
					ExitCode: exitFailClose,
				}
			}
		}
		prov := explain.Provider(strings.TrimSpace(*explainProvider))
		if !prov.Valid() {
			return &FixForwardError{
				Code:     "ERR_INVALID_PROVIDER",
				Message:  fmt.Sprintf("invalid explain provider %q", *explainProvider),
				Hint:     "allowed values: auto, ollama, mcp",
				ExitCode: exitUsage,
			}
		}
		var expErr error
		expSvc, expErr = explain.NewService(explain.Options{
			OllamaHost: os.Getenv("OLLAMA_HOST"),
			Model:      *ollamaModel,
			Provider:   prov,
			RepoPath:   *repo,
		})
		if expErr != nil {
			if errors.Is(expErr, explain.ErrNonLoopbackOllama) {
				return &FixForwardError{
					Code:     "ERR_NON_LOOPBACK_OLLAMA",
					Message:  expErr.Error(),
					Hint:     "pin OLLAMA_HOST to http://127.0.0.1:11434 or http://[::1]:11434",
					ExitCode: exitFailClose,
				}
			}
			return &FixForwardError{
				Code:     "ERR_EXPLAIN_INIT",
				Message:  expErr.Error(),
				ExitCode: exitFailClose,
			}
		}
	}

	var (
		archGraph *graph.ArchGraph
		delta     *diff.DeltaGraph
		err       error
	)
	req := extractRequestForPolicy(activePolicy, policyActive)
	if *diffRef != "" {
		delta, err = diff.Analyze(ctx, diff.Options{
			RepoPath:       *repo,
			BaseRef:        *diffRef,
			ExtractRequest: req,
		})
		if err != nil {
			if errors.Is(err, diff.ErrInvalidGitRef) {
				return &FixForwardError{
					Code:     "ERR_INVALID_GIT_REF",
					Message:  err.Error(),
					Hint:     "provide a standard branch, tag, or commit ref without leading '-' or '.'",
					ExitCode: exitUsage,
				}
			}
			return &FixForwardError{
				Code:     "ERR_SERVE_DIFF_FAILED",
				Message:  err.Error(),
				Hint:     "verify --repo is a git repository and --diff ref exists",
				ExitCode: exitFailClose,
			}
		}
		archGraph = delta.Graph
	} else {
		archGraph, err = extractGraph(ctx, *repo, req)
		if err != nil {
			return err
		}
	}

	srv, err := ui.NewServer(ui.Config{
		Graph:          archGraph,
		Delta:          delta,
		InitialMode:    *mode,
		ExplainEnabled: *explainFlag,
		Explainer:      expSvc,
		RepoPath:       *repo,
		Version:        version.Version,
	})
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_UI_SERVER_INIT",
			Message:  err.Error(),
			ExitCode: exitFailClose,
		}
	}

	fmt.Fprintf(stdout, "shadesmar explorer listening on %s\n", srv.URL())
	fmt.Fprintf(stdout, "repo=%s mode=%s slices=%d nodes=%d edges=%d explain=%t\n",
		archGraph.RepoName, *mode, len(archGraph.Slices), len(archGraph.Nodes), len(archGraph.Edges), *explainFlag)

	if err := srv.Serve(ctx); err != nil {
		return &FixForwardError{
			Code:     "ERR_UI_SERVER_FAILED",
			Message:  err.Error(),
			ExitCode: exitFailClose,
		}
	}
	return nil
}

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
			ExitCode: exitUsage,
		}
	}
	if err := validateCLIReference(*base); err != nil {
		return err
	}
	if *head != "" {
		if err := validateCLIReference(*head); err != nil {
			return err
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
				ExitCode: exitUsage,
			}
		}
		return &FixForwardError{
			Code:     "ERR_DIFF_FAILED",
			Message:  err.Error(),
			Hint:     "verify --repo is a git repository and --base/--head refs exist",
			ExitCode: exitFailClose,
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
				ExitCode: exitFailClose,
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
			ExitCode: exitFailClose,
		}
	}
	if *failOnUnguarded && (delta.Summary.NewUnguardedPaths > 0 || delta.Summary.RemovedControlsCount > 0) {
		return &FixForwardError{
			Code:     "ERR_TRUST_BOUNDARY_REGRESSION",
			Message:  fmt.Sprintf("detected %d new unguarded path(s) and %d removed control(s)", delta.Summary.NewUnguardedPaths, delta.Summary.RemovedControlsCount),
			Hint:     "inspect findings above or run with --json for full node/edge details",
			ExitCode: exitFailClose,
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

func extractRequestForPolicy(activePolicy epvp.Policy, policyActive bool) extract.Request {
	if !policyActive || activePolicy.MaxFilesPerScan <= 0 {
		return extract.Request{}
	}
	return extract.Request{MaxFiles: activePolicy.MaxFilesPerScan}
}

func printDiffSummary(w io.Writer, d *diff.DeltaGraph) {
	baseShort := d.BaseCommit
	if len(baseShort) > 12 {
		baseShort = baseShort[:12]
	}
	fmt.Fprintf(w, "shadesmar diff: %s (%s [%s] -> %s)\n", d.RepoName, d.BaseRef, baseShort, d.HeadRef)
	fmt.Fprintf(w, "files changed: %d | nodes: +%d ~%d -%d | edges: +%d ~%d -%d\n",
		len(d.ChangedFiles),
		d.Summary.AddedNodes, d.Summary.ModifiedNodes, d.Summary.RemovedNodes,
		d.Summary.AddedEdges, d.Summary.ModifiedEdges, d.Summary.RemovedEdges,
	)
	fmt.Fprintf(w, "trust findings: %d (new_unguarded=%d, removed_controls=%d)\n",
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
		fmt.Fprintf(w, "  [%s] %s: %s%s — %s\n", f.Severity, f.Kind, f.Title, loc, f.Detail)
	}
}

func extractGraph(ctx context.Context, repo string, req extract.Request) (*graph.ArchGraph, error) {
	reg := extract.NewRegistry()
	if err := reg.Register(golang.New()); err != nil {
		return nil, &FixForwardError{
			Code:     "ERR_EXTRACTOR_INIT",
			Message:  err.Error(),
			ExitCode: exitFailClose,
		}
	}
	g, err := reg.RunAll(ctx, repo, req)
	if err != nil {
		return nil, &FixForwardError{
			Code:     "ERR_EXTRACT_FAILED",
			Message:  err.Error(),
			Hint:     "verify --repo points to a readable local directory",
			ExitCode: exitFailClose,
		}
	}
	if len(g.Nodes) == 0 && !hasWarningPrefix(g.Warnings, "no_go_packages") {
		g.Warnings = append(g.Warnings, "no_go_packages: no Go module or .go source files detected")
		g.Normalize()
	}
	return g, nil
}

func hasWarningPrefix(warnings []string, prefix string) bool {
	for _, w := range warnings {
		if strings.HasPrefix(w, prefix) {
			return true
		}
	}
	return false
}

func runExport(ctx context.Context, args []string, stdout io.Writer, activePolicy epvp.Policy, policyActive bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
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
			ExitCode: exitUsage,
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
				ExitCode: exitFailClose,
			}
		}
	}
	if *compact {
		return writeCompactJSON(stdout, g)
	}
	return writeJSON(stdout, g)
}

func runExplain(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer, activePolicy epvp.Policy, policyActive bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if stdin == nil {
		stdin = os.Stdin
	}

	fs := newFlagSet("explain")
	repo := fs.String("repo", ".", "path to local git repository")
	nodeID := fs.String("node", "", "target node ID to explain")
	providerStr := fs.String("provider", string(explain.ProviderAuto), "explainer provider (auto|ollama|mcp)")
	model := fs.String("model", "", "optional loopback Ollama model override")
	prepare := fs.Bool("prepare", false, "prepare a zero-key <untrusted_artifact>-fenced MCP prompt bundle")
	submit := fs.String("submit", "", "submit host-evaluated MCP JSON response from file or '-' for stdin")
	bundlePath := fs.String("bundle", "", "optional prepare JSON file emitted by 'shadesmar explain --prepare --json'")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if helpShown, err := parseFlags(fs, args, stdout); err != nil {
		return err
	} else if helpShown {
		return nil
	}

	if policyActive {
		if err := activePolicy.CheckEgressHost(os.Getenv("OLLAMA_HOST")); err != nil {
			return &FixForwardError{
				Code:     "ERR_EGRESS_DENIED",
				Message:  err.Error(),
				Hint:     "pin OLLAMA_HOST to an allowed loopback address",
				ExitCode: exitFailClose,
			}
		}
	}

	if *submit != "" {
		if *submit == "-" && strings.TrimSpace(*bundlePath) == "-" {
			return &FixForwardError{
				Code:     "ERR_CONFLICTING_STDIN",
				Message:  "--submit - and --bundle - cannot both read from stdin",
				ExitCode: exitUsage,
			}
		}
		rawResp, err := readBoundedInput(*submit, stdin, explain.MaxSubmitBytes)
		if err != nil {
			return &FixForwardError{
				Code:     "ERR_EXPLAIN_SUBMIT_READ",
				Message:  err.Error(),
				ExitCode: exitUsage,
			}
		}

		var bundle explain.PrepareBundle
		if strings.TrimSpace(*bundlePath) != "" {
			rawBundle, err := readBoundedInput(*bundlePath, stdin, explain.MaxResponseBytes)
			if err != nil {
				return &FixForwardError{
					Code:     "ERR_EXPLAIN_BUNDLE_READ",
					Message:  err.Error(),
					ExitCode: exitUsage,
				}
			}
			bundle, err = decodePrepareBundle(rawBundle)
			if err != nil {
				return &FixForwardError{
					Code:     "ERR_EXPLAIN_BUNDLE_INVALID",
					Message:  err.Error(),
					ExitCode: exitUsage,
				}
			}
		} else {
			if strings.TrimSpace(*nodeID) == "" {
				return &FixForwardError{
					Code:     "ERR_MISSING_NODE",
					Message:  "--node or --bundle is required with --submit",
					ExitCode: exitUsage,
				}
			}
			g, err := extractGraph(ctx, *repo, extractRequestForPolicy(activePolicy, policyActive))
			if err != nil {
				return err
			}
			svc, err := explain.NewService(explain.Options{
				OllamaHost: os.Getenv("OLLAMA_HOST"),
				Model:      *model,
				Provider:   explain.ProviderMCP,
				RepoPath:   *repo,
			})
			if err != nil {
				return mapExplainErr(err)
			}
			prep, err := svc.Prepare(explain.Request{
				Graph:    g,
				NodeID:   *nodeID,
				RepoPath: *repo,
			})
			if err != nil {
				return mapExplainErr(err)
			}
			bundle = *prep.PrepareBundle
		}

		exp, err := explain.ValidatePreparedSubmission(bundle, rawResp)
		if err != nil {
			return &FixForwardError{
				Code:     "ERR_EXPLAIN_SUBMIT_INVALID",
				Message:  err.Error(),
				ExitCode: exitFailClose,
			}
		}
		if *asJSON {
			return writeJSON(stdout, exp)
		}
		printExplanationText(stdout, exp)
		return nil
	}

	if strings.TrimSpace(*nodeID) == "" {
		return &FixForwardError{
			Code:     "ERR_MISSING_NODE",
			Message:  "--node is required",
			Hint:     "find node IDs via 'shadesmar export --json'",
			ExitCode: exitUsage,
		}
	}

	prov := explain.Provider(strings.TrimSpace(*providerStr))
	if *prepare {
		prov = explain.ProviderMCP
	}
	if !prov.Valid() {
		return &FixForwardError{
			Code:     "ERR_INVALID_PROVIDER",
			Message:  fmt.Sprintf("invalid provider %q", *providerStr),
			Hint:     "allowed values: auto, ollama, mcp",
			ExitCode: exitUsage,
		}
	}

	svc, err := explain.NewService(explain.Options{
		OllamaHost: os.Getenv("OLLAMA_HOST"),
		Model:      *model,
		Provider:   prov,
		RepoPath:   *repo,
	})
	if err != nil {
		return mapExplainErr(err)
	}

	g, err := extractGraph(ctx, *repo, extractRequestForPolicy(activePolicy, policyActive))
	if err != nil {
		return err
	}

	exp, err := svc.Explain(ctx, explain.Request{
		Graph:    g,
		NodeID:   *nodeID,
		RepoPath: *repo,
		Provider: prov,
	})
	if err != nil {
		return mapExplainErr(err)
	}

	if *asJSON {
		return writeJSON(stdout, exp)
	}
	printExplanationText(stdout, exp)
	return nil
}

func mapExplainErr(err error) error {
	if errors.Is(err, explain.ErrNonLoopbackOllama) || errors.Is(err, explain.ErrRedirectBlocked) {
		return &FixForwardError{
			Code:     "ERR_NON_LOOPBACK_OLLAMA",
			Message:  err.Error(),
			Hint:     "pin OLLAMA_HOST to http://127.0.0.1:11434 or http://[::1]:11434",
			ExitCode: exitFailClose,
		}
	}
	return &FixForwardError{
		Code:     "ERR_EXPLAIN_FAILED",
		Message:  err.Error(),
		ExitCode: exitFailClose,
	}
}

func decodePrepareBundle(raw []byte) (explain.PrepareBundle, error) {
	var exp explain.Explanation
	if err := json.Unmarshal(raw, &exp); err == nil && exp.PrepareBundle != nil {
		return *exp.PrepareBundle, nil
	}
	var bundle explain.PrepareBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return explain.PrepareBundle{}, err
	}
	return bundle, nil
}

func readBoundedInput(path string, stdin io.Reader, maxBytes int64) ([]byte, error) {
	if path == "-" {
		raw, err := io.ReadAll(io.LimitReader(stdin, maxBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read stdin: %w", err)
		}
		if int64(len(raw)) > maxBytes {
			return nil, fmt.Errorf("stdin input exceeded %d bytes", maxBytes)
		}
		return raw, nil
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve path %q: %w", path, err)
	}
	dir := filepath.Dir(absPath)
	base := filepath.Base(absPath)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open parent dir %q: %w", dir, err)
	}
	defer func() { _ = root.Close() }()

	info, err := root.Lstat(base)
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refused symlink input %q", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("input %q is not a regular file", path)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("input %q exceeds %d bytes", path, maxBytes)
	}
	f, err := root.Open(base)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("input %q exceeds %d bytes", path, maxBytes)
	}
	return raw, nil
}

func printExplanationText(w io.Writer, exp *explain.Explanation) {
	fmt.Fprintf(w, "node: %s (%s, layer=%s)\nstatus: %s | provider: %s\n",
		exp.NodeName, exp.NodeID, exp.Layer, exp.Status, exp.Provider)
	if exp.Model != "" {
		fmt.Fprintf(w, "model: %s\n", exp.Model)
	}
	if exp.SecurityPosture != "" {
		fmt.Fprintf(w, "posture: %s\n", exp.SecurityPosture)
	}
	if exp.Summary != "" {
		fmt.Fprintf(w, "summary: %s\n", exp.Summary)
	}
	for _, note := range exp.TrustBoundaryNotes {
		fmt.Fprintf(w, "  - note: %s\n", note)
	}
	for _, ctrl := range exp.RecommendedControls {
		fmt.Fprintf(w, "  - control: %s\n", ctrl)
	}
	if exp.Status == explain.StatusPrepared && exp.PrepareBundle != nil {
		fmt.Fprintf(w, "\n%s\n\n%s\n", exp.PrepareBundle.SystemPrompt, exp.PrepareBundle.UserPrompt)
	}
	for _, warn := range exp.Warnings {
		fmt.Fprintf(w, "warning: %s\n", warn)
	}
}

type doctorReport struct {
	Version    string `json:"version"`
	GoVersion  string `json:"go_version,omitempty"`
	GitVersion string `json:"git_version,omitempty"`
	OllamaHost string `json:"ollama_host,omitempty"`
	LoopbackOK bool   `json:"loopback_ok"`
	Status     string `json:"status"`
}

func runDoctor(ctx context.Context, args []string, stdout io.Writer, activePolicy epvp.Policy, policyActive bool) error {
	fs := newFlagSet("doctor")
	asJSON := fs.Bool("json", false, "emit JSON report")
	if helpShown, err := parseFlags(fs, args, stdout); err != nil {
		return err
	} else if helpShown {
		return nil
	}

	if policyActive {
		if activePolicy.LoopbackOnly && activePolicy.AllowRemoteBind {
			return &FixForwardError{
				Code:     "ERR_POLICY_CONFLICT",
				Message:  "allow_remote_bind=true conflicts with loopback_only=true in BONJOSKI_POLICY_SHADESMAR",
				Hint:     "set allow_remote_bind=false or validate policy with 'shadesmar policy validate --stdin'",
				ExitCode: exitFailClose,
			}
		}
		if err := activePolicy.CheckEgressHost(os.Getenv("OLLAMA_HOST")); err != nil {
			return &FixForwardError{
				Code:     "ERR_EGRESS_DENIED",
				Message:  err.Error(),
				Hint:     "pin OLLAMA_HOST to an allowed loopback address",
				ExitCode: exitFailClose,
			}
		}
	}

	ollamaHost, err := validateOllamaHost(os.Getenv("OLLAMA_HOST"))
	if err != nil {
		return err
	}

	goVer, err := probeToolVersion(ctx, "go", "version")
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_GO_UNAVAILABLE",
			Message:  fmt.Sprintf("go toolchain check failed: %v", err),
			Hint:     "install Go 1.27+ and ensure 'go' is on PATH",
			ExitCode: exitFailClose,
		}
	}

	gitVer, err := probeToolVersion(ctx, "git", "--version")
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_GIT_UNAVAILABLE",
			Message:  fmt.Sprintf("git check failed: %v", err),
			Hint:     "install git and ensure 'git' is on PATH",
			ExitCode: exitFailClose,
		}
	}

	rep := doctorReport{
		Version:    version.Version,
		GoVersion:  goVer,
		GitVersion: gitVer,
		OllamaHost: ollamaHost,
		LoopbackOK: true,
		Status:     "ok",
	}

	if *asJSON {
		return writeJSON(stdout, rep)
	}
	fmt.Fprintf(stdout, "status: %s\nversion: %s\ngo: %s\ngit: %s\nollama_host: %s (loopback_ok=%t)\n",
		rep.Status, rep.Version, rep.GoVersion, rep.GitVersion, rep.OllamaHost, rep.LoopbackOK)
	return nil
}

func probeToolVersion(ctx context.Context, name string, arg string) (string, error) {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// #nosec G204 -- probeToolVersion is only called with fixed tool names ("go", "git")
	cmd := exec.CommandContext(probeCtx, name, arg)
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 3 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func validateCLIReference(ref string) error {
	if err := diff.ValidateGitRef(ref); err != nil {
		return &FixForwardError{
			Code:     "ERR_INVALID_GIT_REF",
			Message:  err.Error(),
			Hint:     "provide a standard branch, tag, or commit ref without leading '-' or '.'",
			ExitCode: exitUsage,
		}
	}
	return nil
}

// validateOllamaHost pins OLLAMA_HOST strictly to loopback (127.0.0.1, ::1, or localhost).
// When unset, it returns the safe default http://127.0.0.1:11434.
func validateOllamaHost(raw string) (string, error) {
	host, err := explain.ValidateOllamaHost(raw)
	if err != nil {
		return "", &FixForwardError{
			Code:     "ERR_NON_LOOPBACK_OLLAMA",
			Message:  err.Error(),
			Hint:     "pin OLLAMA_HOST to http://127.0.0.1:11434 or http://[::1]:11434",
			ExitCode: exitFailClose,
		}
	}
	return host, nil
}

func parseCLITrustTier(raw string) (graph.TrustTier, error) {
	tier, err := graph.ParseTrustTier(raw)
	if err != nil {
		return "", &FixForwardError{
			Code:     "ERR_INVALID_TRUST_TIER",
			Message:  err.Error(),
			Hint:     "allowed values: all, network, mcp, cli",
			ExitCode: exitUsage,
		}
	}
	return tier, nil
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func writeCompactJSON(w io.Writer, v any) error {
	return json.NewEncoder(w).Encode(v)
}
