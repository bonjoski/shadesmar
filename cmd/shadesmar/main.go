package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/bonjoski/shadesmar/pkg/diff"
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
	if e.Hint != "" {
		return fmt.Sprintf("[%s] %s (hint: %s)", e.Code, e.Message, e.Hint)
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(runContext(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runContext(context.Background(), args, stdout, stderr)
}

func runContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return exitOK
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "serve":
		return handleErr(runServe(ctx, rest, stdout), stderr)
	case "diff":
		return handleErr(runDiff(rest, stdout), stderr)
	case "export":
		return handleErr(runExport(rest, stdout), stderr)
	case "doctor":
		return handleErr(runDoctor(rest, stdout), stderr)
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
  doctor    Verify Go toolchain, git safety, and loopback OLLAMA_HOST pinning
  version   Print shadesmar version
  help      Show this help message
`)
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return &FixForwardError{
			Code:     "ERR_INVALID_FLAGS",
			Message:  err.Error(),
			Hint:     fmt.Sprintf("run 'shadesmar %s -h' or 'shadesmar help'", fs.Name()),
			ExitCode: exitUsage,
		}
	}
	if fs.NArg() > 0 {
		return &FixForwardError{
			Code:     "ERR_UNEXPECTED_ARGS",
			Message:  fmt.Sprintf("unexpected positional arguments: %v", fs.Args()),
			ExitCode: exitUsage,
		}
	}
	return nil
}

func runServe(ctx context.Context, args []string, stdout io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}

	fs := newFlagSet("serve")
	repo := fs.String("repo", ".", "path to local git repository")
	diffRef := fs.String("diff", "", "optional base git ref for PR diff overlay")
	mode := fs.String("mode", "architecture", "initial explorer mode (architecture|security|diff)")
	explain := fs.Bool("explain", false, "enable optional loopback explainer")
	if err := parseFlags(fs, args); err != nil {
		return err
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
	if *explain {
		if _, err := validateOllamaHost(os.Getenv("OLLAMA_HOST")); err != nil {
			return err
		}
	}

	var (
		archGraph *graph.ArchGraph
		delta     *diff.DeltaGraph
		err       error
	)
	if *diffRef != "" {
		delta, err = diff.Analyze(ctx, diff.Options{
			RepoPath: *repo,
			BaseRef:  *diffRef,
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
		reg := extract.NewRegistry()
		if err := reg.Register(golang.New()); err != nil {
			return &FixForwardError{
				Code:     "ERR_EXTRACTOR_INIT",
				Message:  err.Error(),
				ExitCode: exitFailClose,
			}
		}
		archGraph, err = reg.RunAll(ctx, *repo, extract.Request{})
		if err != nil {
			return &FixForwardError{
				Code:     "ERR_SERVE_EXTRACT_FAILED",
				Message:  err.Error(),
				Hint:     "verify --repo points to a readable local directory",
				ExitCode: exitFailClose,
			}
		}
	}

	srv, err := ui.NewServer(ui.Config{
		Graph:          archGraph,
		Delta:          delta,
		InitialMode:    *mode,
		ExplainEnabled: *explain,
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
		archGraph.RepoName, *mode, len(archGraph.Slices), len(archGraph.Nodes), len(archGraph.Edges), *explain)

	if err := srv.Serve(ctx); err != nil {
		return &FixForwardError{
			Code:     "ERR_UI_SERVER_FAILED",
			Message:  err.Error(),
			ExitCode: exitFailClose,
		}
	}
	return nil
}

func runDiff(args []string, stdout io.Writer) error {
	fs := newFlagSet("diff")
	repo := fs.String("repo", ".", "path to local git repository")
	base := fs.String("base", "", "base git ref to diff against (required)")
	head := fs.String("head", "", "optional head git ref (defaults to working tree)")
	asJSON := fs.Bool("json", false, "emit JSON output")
	failOnUnguarded := fs.Bool("fail-on-unguarded", false, "exit with code 10 if new unguarded paths or removed controls are detected")
	if err := parseFlags(fs, args); err != nil {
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

	delta, err := diff.Analyze(context.Background(), diff.Options{
		RepoPath: *repo,
		BaseRef:  *base,
		HeadRef:  *head,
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

	if *asJSON {
		if err := writeJSON(stdout, delta); err != nil {
			return err
		}
	} else {
		printDiffSummary(stdout, delta)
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

func runExport(args []string, stdout io.Writer) error {
	fs := newFlagSet("export")
	repo := fs.String("repo", ".", "path to local git repository")
	asJSON := fs.Bool("json", true, "emit canonical ArchGraph JSON")
	if err := parseFlags(fs, args); err != nil {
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

	reg := extract.NewRegistry()
	if err := reg.Register(golang.New()); err != nil {
		return &FixForwardError{
			Code:     "ERR_EXTRACTOR_INIT",
			Message:  err.Error(),
			ExitCode: exitFailClose,
		}
	}
	g, err := reg.RunAll(context.Background(), *repo, extract.Request{})
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_EXPORT_FAILED",
			Message:  err.Error(),
			Hint:     "verify --repo points to a readable local directory",
			ExitCode: exitFailClose,
		}
	}
	return writeJSON(stdout, g)
}

type doctorReport struct {
	Version    string `json:"version"`
	GoVersion  string `json:"go_version,omitempty"`
	GitVersion string `json:"git_version,omitempty"`
	OllamaHost string `json:"ollama_host,omitempty"`
	LoopbackOK bool   `json:"loopback_ok"`
	Status     string `json:"status"`
}

func runDoctor(args []string, stdout io.Writer) error {
	fs := newFlagSet("doctor")
	asJSON := fs.Bool("json", false, "emit JSON report")
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	ollamaHost, err := validateOllamaHost(os.Getenv("OLLAMA_HOST"))
	if err != nil {
		return err
	}

	goVer, err := probeToolVersion("go", "version")
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_GO_UNAVAILABLE",
			Message:  fmt.Sprintf("go toolchain check failed: %v", err),
			Hint:     "install Go 1.27+ and ensure 'go' is on PATH",
			ExitCode: exitFailClose,
		}
	}

	gitVer, err := probeToolVersion("git", "--version")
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

func probeToolVersion(name string, arg string) (string, error) {
	out, err := exec.Command(name, arg).CombinedOutput()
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
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "http://127.0.0.1:11434", nil
	}
	if strings.ContainsAny(trimmed, " \t\r\n@\\") {
		return "", &FixForwardError{
			Code:     "ERR_NON_LOOPBACK_OLLAMA",
			Message:  fmt.Sprintf("rejected OLLAMA_HOST %q: disallowed characters or userinfo", raw),
			Hint:     "pin OLLAMA_HOST to http://127.0.0.1:11434 or http://[::1]:11434",
			ExitCode: exitFailClose,
		}
	}

	candidate := trimmed
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return "", &FixForwardError{
			Code:     "ERR_NON_LOOPBACK_OLLAMA",
			Message:  fmt.Sprintf("invalid OLLAMA_HOST %q: %v", raw, err),
			ExitCode: exitFailClose,
		}
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", &FixForwardError{
			Code:     "ERR_NON_LOOPBACK_OLLAMA",
			Message:  fmt.Sprintf("unsupported OLLAMA_HOST scheme %q", u.Scheme),
			ExitCode: exitFailClose,
		}
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", &FixForwardError{
			Code:     "ERR_NON_LOOPBACK_OLLAMA",
			Message:  fmt.Sprintf("rejected OLLAMA_HOST %q: must be bare scheme://loopback[:port]", raw),
			ExitCode: exitFailClose,
		}
	}

	host := u.Hostname()
	if host != "127.0.0.1" && host != "::1" && !strings.EqualFold(host, "localhost") {
		return "", &FixForwardError{
			Code:     "ERR_NON_LOOPBACK_OLLAMA",
			Message:  fmt.Sprintf("non-loopback OLLAMA_HOST %q blocked (fail-closed)", host),
			Hint:     "only 127.0.0.1, ::1, and localhost are permitted",
			ExitCode: exitFailClose,
		}
	}

	if portStr := u.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", &FixForwardError{
				Code:     "ERR_NON_LOOPBACK_OLLAMA",
				Message:  fmt.Sprintf("invalid OLLAMA_HOST port %q", portStr),
				ExitCode: exitFailClose,
			}
		}
	}

	return u.String(), nil
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
