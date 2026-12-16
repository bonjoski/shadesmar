package shadesmar_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestCI_DocParity enforces zero drift across README.md, llms.txt, AGENTS.md,
// .coppermind.yaml, and docs/use-cases/ guides.
func TestCI_DocParity(t *testing.T) {
	requiredFiles := []string{
		"README.md",
		"AGENTS.md",
		"llms.txt",
		".coppermind.yaml",
		"docs/use-cases/README.md",
		"docs/use-cases/01-interactive-feature-and-security-explorer.md",
		"docs/use-cases/02-pr-diff-and-trust-boundary-review.md",
		"docs/use-cases/03-coppermind-and-dustbringer-export.md",
	}

	contents := make(map[string]string, len(requiredFiles))
	for _, rel := range requiredFiles {
		raw, err := os.ReadFile(filepath.FromSlash(rel))
		if err != nil {
			t.Fatalf("read required doc %s: %v", rel, err)
		}
		if strings.TrimSpace(string(raw)) == "" {
			t.Fatalf("required doc %s is empty", rel)
		}
		contents[rel] = string(raw)
	}

	// 1. .coppermind.yaml declares canonical bonjoski/shadesmar scope.
	if !strings.Contains(contents[".coppermind.yaml"], "scope: bonjoski/shadesmar") {
		t.Errorf(".coppermind.yaml missing 'scope: bonjoski/shadesmar'")
	}

	// 2. llms.txt stays within a compact <600-token budget and covers all CLI commands and use-case guides.
	llms := contents["llms.txt"]
	if estTokens := len(llms) / 4; estTokens > 600 {
		t.Errorf("llms.txt exceeds 600-token ceiling: estimated %d tokens (%d bytes)", estTokens, len(llms))
	}
	for _, cmd := range []string{"shadesmar serve", "shadesmar diff", "shadesmar export", "shadesmar explain", "shadesmar doctor", "shadesmar version", "--trust-tier", "cgo_degraded"} {
		if !strings.Contains(llms, cmd) {
			t.Errorf("llms.txt missing CLI command or v0.2 token %q", cmd)
		}
	}
	for _, link := range []string{
		"README.md",
		"docs/use-cases/01-interactive-feature-and-security-explorer.md",
		"docs/use-cases/02-pr-diff-and-trust-boundary-review.md",
		"docs/use-cases/03-coppermind-and-dustbringer-export.md",
	} {
		if !strings.Contains(llms, link) {
			t.Errorf("llms.txt missing link to %q", link)
		}
	}

	// 3. README.md documents Homebrew install, 4-layer architecture, 6 sink classes, 3 UI modes, and all 3 use-case guides.
	readme := contents["README.md"]
	for _, req := range []string{
		"brew install bonjoski/tap/shadesmar",
		"surface",
		"middleware",
		"domain",
		"sink",
		"sql",
		"exec",
		"fs",
		"ssrf",
		"tls",
		"secret",
		"Architecture",
		"Security & Trust Boundaries",
		"PR Diff",
		"--trust-tier",
		"cgo_degraded",
		"network_http",
		"mcp_tool",
		"local_cli",
		"docs/use-cases/01-interactive-feature-and-security-explorer.md",
		"docs/use-cases/02-pr-diff-and-trust-boundary-review.md",
		"docs/use-cases/03-coppermind-and-dustbringer-export.md",
	} {
		if !strings.Contains(readme, req) {
			t.Errorf("README.md missing required token %q", req)
		}
	}

	// 4. AGENTS.md covers all primary CLI commands and security invariants.
	agents := contents["AGENTS.md"]
	for _, req := range []string{"serve", "diff", "export", "explain", "doctor", "os.OpenRoot", "127.0.0.1:0"} {
		if !strings.Contains(agents, req) {
			t.Errorf("AGENTS.md missing %q", req)
		}
	}

	// 5. Verify all 3 use-case guides follow the 8-part anatomy and have zero broken relative links.
	requiredHeadings := []string{
		"Problem Statement",
		"When to Use This",
		"Architecture / Flow",
		"Prerequisites",
		"Step-by-Step Recipe",
		"Verification & Output",
		"Security Invariants",
		"Troubleshooting",
	}
	for _, guide := range []string{
		"docs/use-cases/01-interactive-feature-and-security-explorer.md",
		"docs/use-cases/02-pr-diff-and-trust-boundary-review.md",
		"docs/use-cases/03-coppermind-and-dustbringer-export.md",
	} {
		for _, heading := range requiredHeadings {
			if !strings.Contains(contents[guide], heading) {
				t.Errorf("%s missing standard section %q", guide, heading)
			}
		}
	}
	for _, kind := range []string{"new_unguarded_path", "removed_control", "weakened_tls", "new_exposed_surface", "--trust-tier"} {
		if !strings.Contains(contents["docs/use-cases/02-pr-diff-and-trust-boundary-review.md"], kind) {
			t.Errorf("docs/use-cases/02-pr-diff-and-trust-boundary-review.md missing canonical token %q", kind)
		}
	}
	for _, tok := range []string{"network_http", "mcp_tool", "local_cli", "cgo_degraded"} {
		if !strings.Contains(contents["docs/use-cases/01-interactive-feature-and-security-explorer.md"], tok) {
			t.Errorf("docs/use-cases/01-interactive-feature-and-security-explorer.md missing v0.2 token %q", tok)
		}
	}

	// 6. Check all relative markdown links across docs resolve to real files in the repository.
	linkRe := regexp.MustCompile(`\]\(([^)]+)\)`)
	for rel, body := range contents {
		if !strings.HasSuffix(rel, ".md") && rel != "llms.txt" {
			continue
		}
		baseDir := filepath.Dir(filepath.FromSlash(rel))
		for _, match := range linkRe.FindAllStringSubmatch(body, -1) {
			target := strings.TrimSpace(match[1])
			if target == "" || strings.HasPrefix(target, "#") ||
				strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
				continue
			}
			targetPath, _, _ := strings.Cut(target, "#")
			if targetPath == "" {
				continue
			}
			resolved := filepath.Clean(filepath.Join(baseDir, filepath.FromSlash(targetPath)))
			if _, err := os.Stat(resolved); err != nil {
				t.Errorf("%s contains broken relative link (%s) -> %s: %v", rel, target, resolved, err)
			}
		}
	}
}
