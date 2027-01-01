package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/bonjoski/kit/logging"

	"github.com/bonjoski/shadesmar/pkg/diff"
	"github.com/bonjoski/shadesmar/pkg/epvp"
	"github.com/bonjoski/shadesmar/pkg/explain"
	"github.com/bonjoski/shadesmar/pkg/extract"
	"github.com/bonjoski/shadesmar/pkg/graph"
	"github.com/bonjoski/shadesmar/pkg/ui"
	"github.com/bonjoski/shadesmar/pkg/version"
)

func runServe(ctx context.Context, args []string, stdout io.Writer, activePolicy epvp.Policy, policyActive bool) error {
	fs := newFlagSet("serve")
	repo := fs.String("repo", ".", "path to local git repository")
	diffRef := fs.String("diff", "", "optional base git ref for PR diff overlay")
	mode := fs.String("mode", "architecture", "initial explorer mode (architecture|security|diff)")
	explainFlag := fs.Bool("explain", false, "enable optional loopback explainer")
	explainProvider := fs.String("explain-provider", string(explain.ProviderAuto), "explainer provider when --explain is set (auto|ollama|mcp)")
	ollamaModel := fs.String("ollama-model", "", "optional Ollama model name when --explain is set")
	logFormat := fs.String("log-format", "json", "structured log format on stderr (json|text)")
	logLevel := fs.String("log-level", "info", "structured log level on stderr (debug|info|warn|error)")
	if helpShown, err := parseFlags(fs, args, stdout); err != nil {
		return err
	} else if helpShown {
		return nil
	}

	logger, err := configureServeLogger(*logFormat, *logLevel, os.Stderr)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)

	if err := validateServeInputs(*mode, *diffRef, activePolicy, policyActive); err != nil {
		return err
	}

	var expSvc *explain.Service
	if *explainFlag {
		var err error
		expSvc, err = initServeExplainer(*repo, *explainProvider, *ollamaModel, activePolicy, policyActive)
		if err != nil {
			return err
		}
	}

	req := extractRequestForPolicy(activePolicy, policyActive)
	archGraph, delta, err := loadServeGraph(ctx, *repo, *diffRef, req)
	if err != nil {
		return err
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
			ExitCode: ExitFailClose,
		}
	}

	_, _ = fmt.Fprintf(stdout, "shadesmar explorer listening on %s\n", srv.URL())
	_, _ = fmt.Fprintf(stdout, "repo=%s mode=%s slices=%d nodes=%d edges=%d explain=%t\n",
		archGraph.RepoName, *mode, len(archGraph.Slices), len(archGraph.Nodes), len(archGraph.Edges), *explainFlag)

	slog.Info("shadesmar serve starting",
		"addr", srv.Addr(),
		"repo", archGraph.RepoName,
		"mode", *mode,
		"slices", len(archGraph.Slices),
		"nodes", len(archGraph.Nodes),
		"edges", len(archGraph.Edges),
		"explain", *explainFlag,
	)

	if err := srv.Serve(ctx); err != nil {
		slog.Error("shadesmar serve failed", "error", err)
		return &FixForwardError{
			Code:     "ERR_UI_SERVER_FAILED",
			Message:  err.Error(),
			ExitCode: ExitFailClose,
		}
	}
	return nil
}

func configureServeLogger(format, level string, w io.Writer) (*slog.Logger, error) {
	if w == nil {
		w = os.Stderr
	}
	fmtNorm := strings.ToLower(strings.TrimSpace(format))
	switch fmtNorm {
	case "json", "text":
	default:
		return nil, &FixForwardError{
			Code:     "ERR_INVALID_LOG_FORMAT",
			Message:  fmt.Sprintf("invalid --log-format %q", format),
			Hint:     "allowed values: json, text",
			ExitCode: ExitUsage,
		}
	}

	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		lvl = slog.LevelDebug
	case "info":
		lvl = slog.LevelInfo
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return nil, &FixForwardError{
			Code:     "ERR_INVALID_LOG_LEVEL",
			Message:  fmt.Sprintf("invalid --log-level %q", level),
			Hint:     "allowed values: debug, info, warn, error",
			ExitCode: ExitUsage,
		}
	}

	return logging.NewLogger(logging.Config{
		Format: fmtNorm,
		Level:  lvl,
		Writer: w,
	}), nil
}

func validateServeInputs(mode, diffRef string, activePolicy epvp.Policy, policyActive bool) error {
	switch mode {
	case "architecture", "security", "diff":
	default:
		return &FixForwardError{
			Code:     "ERR_INVALID_MODE",
			Message:  fmt.Sprintf("invalid mode %q", mode),
			Hint:     "allowed values: architecture, security, diff",
			ExitCode: ExitUsage,
		}
	}

	if diffRef != "" {
		if err := validateCLIReference(diffRef); err != nil {
			return err
		}
	}

	if policyActive && activePolicy.LoopbackOnly && activePolicy.AllowRemoteBind {
		return &FixForwardError{
			Code:     "ERR_POLICY_CONFLICT",
			Message:  "allow_remote_bind=true conflicts with loopback_only=true in BONJOSKI_POLICY_SHADESMAR",
			Hint:     "set allow_remote_bind=false or validate policy with 'shadesmar policy validate --stdin'",
			ExitCode: ExitFailClose,
		}
	}
	return nil
}

func initServeExplainer(repo, providerRaw, model string, activePolicy epvp.Policy, policyActive bool) (*explain.Service, error) {
	if policyActive {
		if err := activePolicy.CheckEgressHost(os.Getenv("OLLAMA_HOST")); err != nil {
			return nil, &FixForwardError{
				Code:     "ERR_EGRESS_DENIED",
				Message:  err.Error(),
				Hint:     "pin OLLAMA_HOST to an allowed loopback address",
				ExitCode: ExitFailClose,
			}
		}
	}
	prov := explain.Provider(strings.TrimSpace(providerRaw))
	if !prov.Valid() {
		return nil, &FixForwardError{
			Code:     "ERR_INVALID_PROVIDER",
			Message:  fmt.Sprintf("invalid explain provider %q", providerRaw),
			Hint:     "allowed values: auto, ollama, mcp",
			ExitCode: ExitUsage,
		}
	}
	expSvc, err := explain.NewService(explain.Options{
		OllamaHost: os.Getenv("OLLAMA_HOST"),
		Model:      model,
		Provider:   prov,
		RepoPath:   repo,
	})
	if err != nil {
		if errors.Is(err, explain.ErrNonLoopbackOllama) {
			return nil, &FixForwardError{
				Code:     "ERR_NON_LOOPBACK_OLLAMA",
				Message:  err.Error(),
				Hint:     "pin OLLAMA_HOST to http://127.0.0.1:11434 or http://[::1]:11434",
				ExitCode: ExitFailClose,
			}
		}
		return nil, &FixForwardError{
			Code:     "ERR_EXPLAIN_INIT",
			Message:  err.Error(),
			ExitCode: ExitFailClose,
		}
	}
	return expSvc, nil
}

func loadServeGraph(ctx context.Context, repo, diffRef string, req extract.Request) (*graph.ArchGraph, *diff.DeltaGraph, error) {
	if diffRef == "" {
		archGraph, err := extractGraph(ctx, repo, req)
		return archGraph, nil, err
	}
	delta, err := diff.Analyze(ctx, diff.Options{
		RepoPath:       repo,
		BaseRef:        diffRef,
		ExtractRequest: req,
	})
	if err != nil {
		if errors.Is(err, diff.ErrInvalidGitRef) {
			return nil, nil, &FixForwardError{
				Code:     "ERR_INVALID_GIT_REF",
				Message:  err.Error(),
				Hint:     "provide a standard branch, tag, or commit ref without leading '-' or '.'",
				ExitCode: ExitUsage,
			}
		}
		return nil, nil, &FixForwardError{
			Code:     "ERR_SERVE_DIFF_FAILED",
			Message:  err.Error(),
			Hint:     "verify --repo is a git repository and --diff ref exists",
			ExitCode: ExitFailClose,
		}
	}
	return delta.Graph, delta, nil
}
