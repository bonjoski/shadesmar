package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/kit/resilience"
	"github.com/bonjoski/shadesmar/pkg/epvp"
	"github.com/bonjoski/shadesmar/pkg/explain"
)

func runExplain(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer, activePolicy epvp.Policy, policyActive bool) error {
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
				ExitCode: ExitFailClose,
			}
		}
	}

	if *submit != "" {
		return runExplainSubmit(ctx, stdin, stdout, *repo, *nodeID, *model, *submit, *bundlePath, *asJSON, activePolicy, policyActive)
	}

	if strings.TrimSpace(*nodeID) == "" {
		return &FixForwardError{
			Code:     "ERR_MISSING_NODE",
			Message:  "--node is required",
			Hint:     "find node IDs via 'shadesmar export --json'",
			ExitCode: ExitUsage,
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
			ExitCode: ExitUsage,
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

func runExplainSubmit(ctx context.Context, stdin io.Reader, stdout io.Writer, repo, nodeID, model, submit, bundlePath string, asJSON bool, activePolicy epvp.Policy, policyActive bool) error {
	if submit == "-" && strings.TrimSpace(bundlePath) == "-" {
		return &FixForwardError{
			Code:     "ERR_CONFLICTING_STDIN",
			Message:  "--submit - and --bundle - cannot both read from stdin",
			ExitCode: ExitUsage,
		}
	}
	rawResp, err := readBoundedInput(submit, stdin, explain.MaxSubmitBytes)
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_EXPLAIN_SUBMIT_READ",
			Message:  err.Error(),
			ExitCode: ExitUsage,
		}
	}

	bundle, err := loadPrepareBundle(ctx, stdin, repo, nodeID, model, bundlePath, activePolicy, policyActive)
	if err != nil {
		return err
	}

	exp, err := explain.ValidatePreparedSubmission(bundle, rawResp)
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_EXPLAIN_SUBMIT_INVALID",
			Message:  err.Error(),
			ExitCode: ExitFailClose,
		}
	}
	if asJSON {
		return writeJSON(stdout, exp)
	}
	printExplanationText(stdout, exp)
	return nil
}

func loadPrepareBundle(ctx context.Context, stdin io.Reader, repo, nodeID, model, bundlePath string, activePolicy epvp.Policy, policyActive bool) (explain.PrepareBundle, error) {
	if strings.TrimSpace(bundlePath) != "" {
		rawBundle, err := readBoundedInput(bundlePath, stdin, explain.MaxResponseBytes)
		if err != nil {
			return explain.PrepareBundle{}, &FixForwardError{
				Code:     "ERR_EXPLAIN_BUNDLE_READ",
				Message:  err.Error(),
				ExitCode: ExitUsage,
			}
		}
		bundle, err := decodePrepareBundle(rawBundle)
		if err != nil {
			return explain.PrepareBundle{}, &FixForwardError{
				Code:     "ERR_EXPLAIN_BUNDLE_INVALID",
				Message:  err.Error(),
				ExitCode: ExitUsage,
			}
		}
		return bundle, nil
	}

	if strings.TrimSpace(nodeID) == "" {
		return explain.PrepareBundle{}, &FixForwardError{
			Code:     "ERR_MISSING_NODE",
			Message:  "--node or --bundle is required with --submit",
			ExitCode: ExitUsage,
		}
	}
	g, err := extractGraph(ctx, repo, extractRequestForPolicy(activePolicy, policyActive))
	if err != nil {
		return explain.PrepareBundle{}, err
	}
	svc, err := explain.NewService(explain.Options{
		OllamaHost: os.Getenv("OLLAMA_HOST"),
		Model:      model,
		Provider:   explain.ProviderMCP,
		RepoPath:   repo,
	})
	if err != nil {
		return explain.PrepareBundle{}, mapExplainErr(err)
	}
	prep, err := svc.Prepare(explain.Request{
		Graph:    g,
		NodeID:   nodeID,
		RepoPath: repo,
	})
	if err != nil {
		return explain.PrepareBundle{}, mapExplainErr(err)
	}
	return *prep.PrepareBundle, nil
}

func mapExplainErr(err error) error {
	if errors.Is(err, explain.ErrNonLoopbackOllama) || errors.Is(err, explain.ErrRedirectBlocked) {
		return &FixForwardError{
			Code:     "ERR_NON_LOOPBACK_OLLAMA",
			Message:  err.Error(),
			Hint:     "pin OLLAMA_HOST to http://127.0.0.1:11434 or http://[::1]:11434",
			ExitCode: ExitFailClose,
		}
	}
	if errors.Is(err, resilience.ErrCircuitOpen) {
		return &FixForwardError{
			Code:     "ERR_OLLAMA_CIRCUIT_OPEN",
			Message:  err.Error(),
			Hint:     "wait for the Ollama circuit breaker reset timeout or use --provider mcp",
			ExitCode: ExitFailClose,
		}
	}
	return &FixForwardError{
		Code:     "ERR_EXPLAIN_FAILED",
		Message:  err.Error(),
		ExitCode: ExitFailClose,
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
	_, _ = fmt.Fprintf(w, "node: %s (%s, layer=%s)\nstatus: %s | provider: %s\n",
		exp.NodeName, exp.NodeID, exp.Layer, exp.Status, exp.Provider)
	if exp.Model != "" {
		_, _ = fmt.Fprintf(w, "model: %s\n", exp.Model)
	}
	if exp.SecurityPosture != "" {
		_, _ = fmt.Fprintf(w, "posture: %s\n", exp.SecurityPosture)
	}
	if exp.Summary != "" {
		_, _ = fmt.Fprintf(w, "summary: %s\n", exp.Summary)
	}
	for _, note := range exp.TrustBoundaryNotes {
		_, _ = fmt.Fprintf(w, "  - note: %s\n", note)
	}
	for _, ctrl := range exp.RecommendedControls {
		_, _ = fmt.Fprintf(w, "  - control: %s\n", ctrl)
	}
	if exp.Status == explain.StatusPrepared && exp.PrepareBundle != nil {
		_, _ = fmt.Fprintf(w, "\n%s\n\n%s\n", exp.PrepareBundle.SystemPrompt, exp.PrepareBundle.UserPrompt)
	}
	for _, warn := range exp.Warnings {
		_, _ = fmt.Fprintf(w, "warning: %s\n", warn)
	}
}
