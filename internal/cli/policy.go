package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/bonjoski/shadesmar/pkg/epvp"
)

const exitPolicyInvalid = 1

func runPolicy(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	const usage = `Usage: shadesmar policy <manifest|validate> [flags]

PPMS v1 / EPVP 1.0 policy introspection and delegated validation.

Subcommands:
  manifest [--json]      Print Shadesmar's canonical PPMS v1 policy manifest JSON
  validate --stdin       Validate an EPVP 1.0 policy envelope piped on stdin`

	if len(args) == 0 {
		_, _ = fmt.Fprintln(stdout, usage)
		return ExitUsage
	}

	// #nosec G602 -- len(args) > 0 checked above
	sub, rest := args[0], args[1:]
	switch sub {
	case "help", "--help", "-h":
		_, _ = fmt.Fprintln(stdout, usage)
		return ExitOK
	case "manifest":
		return handleErr(runPolicyManifest(rest, stdout), stderr)
	case "validate":
		return runPolicyValidate(rest, stdin, stdout, stderr)
	default:
		return handleErr(&FixForwardError{
			Code:     "ERR_UNKNOWN_POLICY_COMMAND",
			Message:  fmt.Sprintf("unknown policy subcommand %q", sub),
			Hint:     "run 'shadesmar policy help'",
			ExitCode: ExitUsage,
		}, stderr)
	}
}

func runPolicyManifest(args []string, stdout io.Writer) error {
	fs := newFlagSet("policy manifest")
	asJSON := fs.Bool("json", true, "emit PPMS v1 manifest as JSON")
	if helpShown, err := parseFlags(fs, args, stdout); err != nil {
		return err
	} else if helpShown {
		return nil
	}
	if !*asJSON {
		return &FixForwardError{
			Code:     "ERR_UNSUPPORTED_FORMAT",
			Message:  "shadesmar policy manifest only emits JSON",
			Hint:     "run 'shadesmar policy manifest --json'",
			ExitCode: ExitUsage,
		}
	}
	raw := epvp.ManifestBytes()
	if _, err := stdout.Write(raw); err != nil {
		return err
	}
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		_, _ = fmt.Fprintln(stdout)
	}
	return nil
}

func runPolicyValidate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if stdin == nil {
		stdin = os.Stdin
	}
	fs := newFlagSet("policy validate")
	useStdin := fs.Bool("stdin", false, "read EPVP 1.0 JSON validation envelope from stdin (required)")
	if helpShown, err := parseFlags(fs, args, stdout); err != nil {
		return handleErr(err, stderr)
	} else if helpShown {
		return ExitOK
	}

	// STRIDE Information Disclosure invariant: never accept policy payloads via argv.
	if !*useStdin {
		return handleErr(&FixForwardError{
			Code:     "ERR_POLICY_STDIN_REQUIRED",
			Message:  "shadesmar policy validate requires --stdin with no positional arguments",
			Hint:     "pipe an EPVP 1.0 JSON envelope to 'shadesmar policy validate --stdin'",
			ExitCode: ExitUsage,
		}, stderr)
	}

	resp := epvp.ValidateReader(stdin)
	if err := json.NewEncoder(stdout).Encode(resp); err != nil {
		return handleErr(err, stderr)
	}
	if !resp.Valid {
		return exitPolicyInvalid
	}
	return ExitOK
}
