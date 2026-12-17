# Use Case 02: PR Diff & Trust-Boundary Review (`shadesmar diff`)

## 1. Problem Statement

Line-by-line `git diff` reviews make it easy to miss architectural security regressions hidden across helper calls:

- A refactor removes a `RequireJWT` middleware wrapper on a router group or outer `http.Server{Handler: mw(mux)}` wrapper, leaving a downstream `os/exec.Command` route unauthenticated.
- A new HTTP/gRPC or JSON-RPC MCP handler (`network_http`, `network_grpc`, `mcp_tool`) introduces a reachable SQL, SSRF, or filesystem sink with zero guards while local CLI helpers (`local_cli`) obscure signal in large PRs.
- A `tls.Config` change sets `InsecureSkipVerify: true` even alongside `MinVersion: tls.VersionTLS13` (failing closed as `weakened_tls` and stripping `tls_strict`).

`shadesmar diff --base <ref>` compares base and head Go architecture graphs safely—without executing untrusted `.git/hooks`, `core.fsmonitor`, or diff/filter drivers—and reports added/modified/removed nodes, edges, and prioritized trust-boundary findings.

---

## 2. When to Use This

- **Use `shadesmar diff --base main`** in local pre-commit checks, PR review workflows, or CI scripts to detect `new_unguarded_path`, `removed_control`, `weakened_tls`, `new_exposed_surface`, `new_privileged_sink`, and `expanded_blast_radius` regressions before inspecting raw hunks.
- **Use `shadesmar serve --diff main --mode diff`** when you want to see those exact added/modified/removed nodes and edges visually in the 4-column swimlane.

---

## 3. Architecture / Flow

```mermaid
flowchart TD
    GitRepo["Local Git Repo<br/>(Untrusted .git/hooks & drivers neutralized)"] --> HardenedGit["Hardened Git Reader<br/>(core.fsmonitor=false, hooksPath=/dev/null,<br/>protocol.ext.allow=never, ValidateGitRef)"]
    HardenedGit -->|"Base Commit Blobs via cat-file --batch"| Snap["os.OpenRoot Bounded Snapshot"]
    HardenedGit -->|"Working Tree / Head Ref"| Head["Head ArchGraph"]
    Snap --> Base["Base ArchGraph"]
    Base & Head --> Delta["pkg/diff: DeltaGraph & Trust Analyzer<br/>(new_unguarded_path • removed_control • weakened_tls)"]
    Delta -->|"--fail-on-unguarded"| Exit["Exit 0 (Clean) or Exit 10 (Regression)"]
```

---

## 4. Prerequisites

- `shadesmar` (`brew install bonjoski/tap/shadesmar`).
- Local `git` repository with a valid base branch, tag, or commit SHA (verified via `shadesmar doctor`).

---

## 5. Step-by-Step Recipe

### Step 1: Run a Standard Pre-PR Trust-Boundary Diff (`origin/main`)

Compare your current branch / working tree (or `--head <ref>`) against `origin/main` (or `main`):

```bash
shadesmar diff --base origin/main
```

Compare two committed refs instead of the working tree:

```bash
shadesmar diff --base origin/main --head feat/auth-refactor
```

### Step 2: Gate Local Checks or CI with `--fail-on-unguarded` & `--trust-tier`

Fail closed with exit code `10` (`ERR_TRUST_BOUNDARY_REGRESSION`) whenever the diff introduces new unguarded paths to privileged sinks or strips existing security controls. Combine with `--trust-tier <all|network|mcp|cli>` to isolate high-exposure `network_http`/`network_grpc` and `mcp_tool` surfaces from expected `local_cli` changes:

```bash
# Gate all surface tiers against origin/main before opening a PR
shadesmar diff --base origin/main --fail-on-unguarded

# Gate only network_http and network_grpc entrypoints (ignore expected local_cli file/env ops)
shadesmar diff --base origin/main --trust-tier network --fail-on-unguarded

# Gate zero-dep or SDK MCP tool servers separately
shadesmar diff --base origin/main --trust-tier mcp --fail-on-unguarded

# Audit local_cli surface changes in JSON without failing network gates
shadesmar diff --base main --trust-tier cli --json

# Inspect all diff flags cleanly (exits 0)
shadesmar diff --help
```

### Step 3: Emit Structured `DeltaGraph` JSON for Automation

```bash
shadesmar diff --base main --json
```

### Step 4: Inspect Visual Pre-PR Security & Diff Views in the Interactive Explorer

```bash
# Open directly on the Security & Trust Boundaries posture dashboard with PR diff overlay
shadesmar serve --mode security --diff origin/main

# Or open directly in PR Diff mode
shadesmar serve --diff origin/main --mode diff
```

The **PR Trust Findings** sidebar lists every finding; clicking any finding selects its slice and highlights the affected node and edges on the swimlane.

---

## 6. Verification & Output

Example text output from `shadesmar diff --base main`:

```text
shadesmar diff: demo (main [a1b2c3d4e5f6] -> working)
files changed: 1 | nodes: +2 ~1 -0 | edges: +2 ~0 -0
trust findings: 1 (new_unguarded=1, removed_controls=0)
  [CRITICAL] new_unguarded_path: New unguarded GET /exec -> exec sink path (os/exec.Command) (main.go:18) — Entrypoint GET /exec reaches exec sink os/exec.Command via domain:main.execHandler without active controls
```

When `--fail-on-unguarded` triggers on new unguarded paths or removed controls:

```text
[ERR_TRUST_BOUNDARY_REGRESSION] detected 1 new unguarded path(s) and 0 removed control(s) (hint: inspect findings above or run with --json for full node/edge details)
```

Exit code is `10`. When no new unguarded paths or removed controls exist, exit code is `0`.

---

## 7. Security Invariants

- **Git Hook & Driver Neutralization:** Every `git` invocation passes `--no-pager -c core.fsmonitor=false -c core.hooksPath=/dev/null -c protocol.ext.allow=never -c diff.external= -c core.pager=cat -c core.attributesfile=/dev/null -c submodule.recurse=false`, clears inherited `GIT_*`/`LD_*`/`DYLD_*` env vars, and dynamically neutralizes repository-local `filter.*` and `diff.*` drivers.
- **Ref Flag-Injection Defense:** `ValidateGitRef` enforces a strict ASCII allowlist blocking leading `-`/`.`/`/`, `..`, `@{`, `.lock`, whitespace, and shell metacharacters (`exit 2`).
- **Worktree & Snapshot Containment:** Rejects escaping `core.worktree` and forged external `.git` `gitdir:` pointers (while allowing verified linked git worktrees), skips git tree symlinks (`120000`) and submodules (`160000`), detects case-collision traps, and caps snapshot extraction (`2 MiB` per Go file, `256 KiB` config).
- **Spoof-Proof Hunk Parser:** Line-counted unified diff parsing prevents code lines starting with `+++ b/...` or `@@ ` inside string literals from spoofing changed-file hunks.

---

## 8. Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `[ERR_INVALID_GIT_REF]` (`exit 2`) | `--base` or `--head` contains `..`, `@{`, whitespace, or starts with `-`/`.` | Pass a single branch, tag, or commit SHA (e.g., `--base main` or `--base HEAD~1`). |
| `[ERR_DIFF_FAILED]` (`exit 10`) | Not inside a git repo, missing base ref, or `core.worktree` points outside repo | Verify `git rev-parse --verify main^{commit}` works and `--repo` points to a valid checkout/worktree. |
| `[ERR_INVALID_TRUST_TIER]` (`exit 2`) | `--trust-tier` passed an unsupported tier name | Pass one of `all`, `network`, `mcp`, or `cli`. |
| `[ERR_TRUST_BOUNDARY_REGRESSION]` (`exit 10`) | Intentional when `--fail-on-unguarded` catches new unguarded sinks or removed controls | Add appropriate auth/validation/`os.OpenRoot`/`tls.Config` guards, scope CI checks with `--trust-tier`, or inspect with `shadesmar serve --diff main --mode diff`. |
