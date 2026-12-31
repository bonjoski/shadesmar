package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/shadesmar/pkg/epvp"
	"github.com/bonjoski/shadesmar/pkg/version"
)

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
				ExitCode: ExitFailClose,
			}
		}
		if err := activePolicy.CheckEgressHost(os.Getenv("OLLAMA_HOST")); err != nil {
			return &FixForwardError{
				Code:     "ERR_EGRESS_DENIED",
				Message:  err.Error(),
				Hint:     "pin OLLAMA_HOST to an allowed loopback address",
				ExitCode: ExitFailClose,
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
			ExitCode: ExitFailClose,
		}
	}

	gitVer, err := probeToolVersion(ctx, "git", "--version")
	if err != nil {
		return &FixForwardError{
			Code:     "ERR_GIT_UNAVAILABLE",
			Message:  fmt.Sprintf("git check failed: %v", err),
			Hint:     "install git and ensure 'git' is on PATH",
			ExitCode: ExitFailClose,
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
	_, _ = fmt.Fprintf(stdout, "status: %s\nversion: %s\ngo: %s\ngit: %s\nollama_host: %s (loopback_ok=%t)\n",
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
