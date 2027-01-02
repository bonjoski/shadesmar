package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bonjoski/kit/ux"
	"github.com/bonjoski/shadesmar/pkg/diff"
	"github.com/bonjoski/shadesmar/pkg/epvp"
	"github.com/bonjoski/shadesmar/pkg/explain"
	"github.com/bonjoski/shadesmar/pkg/extract"
	"github.com/bonjoski/shadesmar/pkg/extract/golang"
	"github.com/bonjoski/shadesmar/pkg/graph"
	"github.com/bonjoski/shadesmar/pkg/version"
)

const (
	ExitOK        = 0
	ExitUsage     = 2
	ExitFailClose = 10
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

// Run executes the shadesmar CLI with the given context, arguments, and IO streams.
//
//nolint:contextcheck // nil caller context falls back to context.Background()
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(args) == 0 {
		printUsage(stdout)
		return ExitOK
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
				ExitCode: ExitFailClose,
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
		_, _ = fmt.Fprintf(stdout, "shadesmar v%s\n", version.Version)
		return ExitOK
	case "help", "--help", "-h":
		printUsage(stdout)
		return ExitOK
	default:
		return handleErr(&FixForwardError{
			Code:     "ERR_UNKNOWN_COMMAND",
			Message:  fmt.Sprintf("unknown command %q", sub),
			Hint:     "run 'shadesmar help' for supported commands",
			ExitCode: ExitUsage,
		}, stderr)
	}
}

func handleErr(err error, stderr io.Writer) int {
	if err == nil {
		return ExitOK
	}
	if ff, ok := errors.AsType[*FixForwardError](err); ok {
		_, _ = fmt.Fprintln(stderr, ff.Error())
		if ff.ExitCode != 0 {
			return ff.ExitCode
		}
		return ExitFailClose
	}
	_, _ = fmt.Fprintln(stderr, err.Error())
	return ExitFailClose
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `shadesmar - Interactive Multi-Layer Production Feature & Security Explorer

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
	_, _ = fmt.Fprintf(w, "Usage:\n  shadesmar %s [flags]\n\nFlags:\n", fs.Name())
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
			ExitCode: ExitUsage,
		}
	}
	if fs.NArg() > 0 {
		return false, &FixForwardError{
			Code:     "ERR_UNEXPECTED_ARGS",
			Message:  fmt.Sprintf("unexpected positional arguments: %v", fs.Args()),
			ExitCode: ExitUsage,
		}
	}
	return false, nil
}

func extractRequestForPolicy(activePolicy epvp.Policy, policyActive bool) extract.Request {
	if !policyActive || activePolicy.MaxFilesPerScan <= 0 {
		return extract.Request{}
	}
	return extract.Request{MaxFiles: activePolicy.MaxFilesPerScan}
}

func extractGraph(ctx context.Context, repo string, req extract.Request) (*graph.ArchGraph, error) {
	reg := extract.NewRegistry()
	if err := reg.Register(golang.New()); err != nil {
		return nil, &FixForwardError{
			Code:     "ERR_EXTRACTOR_INIT",
			Message:  err.Error(),
			ExitCode: ExitFailClose,
		}
	}
	g, err := reg.RunAll(ctx, repo, req)
	if err != nil {
		return nil, &FixForwardError{
			Code:     "ERR_EXTRACT_FAILED",
			Message:  err.Error(),
			Hint:     "verify --repo points to a readable local directory",
			ExitCode: ExitFailClose,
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

func validateCLIReference(ref string) error {
	if err := diff.ValidateGitRef(ref); err != nil {
		return &FixForwardError{
			Code:     "ERR_INVALID_GIT_REF",
			Message:  err.Error(),
			Hint:     "provide a standard branch, tag, or commit ref without leading '-' or '.'",
			ExitCode: ExitUsage,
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
			ExitCode: ExitFailClose,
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
			ExitCode: ExitUsage,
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
