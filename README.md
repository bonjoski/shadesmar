# Shadesmar (`bonjoski/shadesmar`)

[![CI](https://github.com/bonjoski/shadesmar/actions/workflows/ci.yml/badge.svg)](https://github.com/bonjoski/shadesmar/actions/workflows/ci.yml)
[![Paved-Road](https://github.com/bonjoski/shadesmar/actions/workflows/paved-road.yml/badge.svg)](https://github.com/bonjoski/shadesmar/actions/workflows/paved-road.yml)
[![CodeQL](https://github.com/bonjoski/shadesmar/actions/workflows/codeql.yml/badge.svg)](https://github.com/bonjoski/shadesmar/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/bonjoski/shadesmar?color=blue)](https://github.com/bonjoski/shadesmar/releases)
[![Go Version](https://img.shields.io/badge/go-1.27%2B-00ADD8.svg?logo=go)](https://golang.org)
[![SLSA 2](https://slsa.dev/images/gh-badge-level2.svg)](https://slsa.dev)
[![Sigstore Cosign](https://img.shields.io/badge/Signed_with-Sigstore_Cosign-blueviolet.svg)](https://docs.sigstore.dev)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Zero-SaaS](https://img.shields.io/badge/SaaS-Zero_(100%25_Local)-blueviolet.svg)](#security--operational-guarantees)

> [!NOTE]
> **Developer Tooling & Safe Harbor Scope:** `shadesmar` is a 100% local, single-developer workstation utility built on standard OS primitives with zero cloud backends, zero network telemetry, and zero enterprise fleet control planes.

## Overview & Architecture

**Shadesmar** maps Go codebases (`net/http`, `chi`, `gin`, `echo`, outer `http.Server{Handler: mw(mux)}` chains, `grpc`, `cobra`/`flag`/`switch os.Args` CLIs, and SDK or zero-dep JSON-RPC `tools/call` MCP servers) into clickable **4-layer vertical feature slices** (`surface → middleware → domain → sink`) tagged by **Surface Trust Boundary** (`network_http`, `network_grpc`, `mcp_tool`, `local_cli`) with a first-class **Security & Trust-Boundary Lens**, **Reverse Blast-Radius Lookup**, hardened **PR Diff Overlays**, optional loopback **Node Explanations**, and deterministic JSON export for [`coppermind`](https://github.com/bonjoski/coppermind) and [`dustbringer`](https://github.com/bonjoski/dustbringer).

```mermaid
flowchart LR
    Repo["Local Git Repo<br/>(os.OpenRoot + Hardened Git)"] --> Extract["pkg/extract: LayerExtractor<br/>(surface, middleware, domain, sink)"]
    Extract --> Graph["pkg/graph: FeatureSlices & Reverse Index<br/>(sql, exec, fs, ssrf, tls, secret)"]
    Graph --> Diff["pkg/diff: Base vs Head DeltaGraph<br/>(new_unguarded_path, removed_control)"]
    Diff --> UI["pkg/ui: Hardened 127.0.0.1:0 SPA<br/>(Architecture | Security & Trust Boundaries | PR Diff)"]
    Diff --> Export["shadesmar export --json<br/>(coppermind • dustbringer)"]
    UI -.->|"--explain"| Explain["pkg/explain: Loopback Ollama / Zero-Key MCP<br/>(&lt;untrusted_artifact&gt; fenced)"]
```

### 4-Layer Feature Slices, 6 Sink Classes & 3 Explorer Modes

| Layer | What Shadesmar Maps |
| :--- | :--- |
| **`1. surface`** | HTTP/gRPC routes (`net/http`, `chi`, `gin`, `echo`, `Register*Server`), Cobra/`flag`/`switch os.Args` CLI subcommands (depth `<= 4`), and MCP tools (`AddTool`/`RegisterTool`/`NewTool` or JSON-RPC `tools/call` switch/map dispatchers), tagged with `trust_boundary` (`network_http`, `network_grpc`, `mcp_tool`, `local_cli`). |
| **`2. middleware`** | Router-group `Use` chains, inline & outer `http.Server.Handler` / `ListenAndServe` wrapper chains (depth `<= 8`), `os.OpenRoot` confinement, fail-closed `tls.Config` checks, and idiomatic guards (`authorize*`, `checkBearerAuth`, `securityMiddleware`, `isSafe*`, `verify*`, `shouldBlock`) producing `auth_jwt`, `auth_rbac`, `input_validation`, `rate_limit`, `open_root`, and `tls_strict` badges. |
| **`3. domain`** | Intra-repo functions/methods traced along call paths with stdlib formatting/logging noise pruned to keep slices focused (10–30 nodes). |
| **`4. sink`** | All 6 privileged sink classes: **`sql`** (`database/sql`, `pgx`, `gorm`, `redis`), **`exec`** (`os/exec` with `missing_context` flag on `Command`, `syscall.Exec`), **`fs`** (`os.*`, confinement-tagged `*os.Root`), **`ssrf`** (receiver-aware `net/http` excluding header/query getters, `net.Dial` with `missing_timeout`/`missing_context`), **`tls`** (`crypto/tls`, stripping `tls_strict` when `InsecureSkipVerify: true`), and **`secret`** (`os.Getenv`/`LookupEnv`). |

Switch instantaneously between **three equal top-bar UI modes** and two slice canvas views (`Swimlane | Call Flow`) in `shadesmar serve`:
- **Architecture:** Explore clean feature slices from entrypoint to sink in either the **4-layer Swimlane** (foreground SVG edges, right-gutter intra-lane routing, full-path causal hover/click highlighting) or the left-to-right topological **Call-Flow DAG** (laid out by BFS depth `0, 1, 2, ...` with `calls` / `guards` / `reads_writes` / `routes_to` edge labels, zoom/pan controls, and zero card-over-line occlusion).
- **Security & Trust Boundaries:** Opens on a repo-wide **Security Posture Dashboard** combining an interactive **Surface × Sink Risk Matrix** (trust-tier grouped, Sink Classes or Individual Sinks) and a filterable/sortable **All-Issues Security Findings** table (`unguarded_path`, `insecure_skip_verify`, `weak_tls`, `missing_timeout`, `missing_context`, and orphan sinks). Click any cell, row, or top KPI (`Unguarded Sinks`, `Security Findings`) to jump straight into the slice (`Swimlane` or `Call Flow`), trace **Reverse Blast Radius**, and review built-in **Remediation & Context** playbooks in the Node/Edge Inspector.
- **PR Diff (`--diff main`):** Overlay added, modified, and removed nodes/edges alongside `new_unguarded_path`, `removed_control`, and `weakened_tls` trust findings across both Swimlane and Call-Flow DAG views.

## Install

```bash
# Official Homebrew tap (macOS / Linux)
brew install bonjoski/tap/shadesmar

# Or build from source (zero CGo, Go 1.27+)
go install github.com/bonjoski/shadesmar/cmd/shadesmar@latest
```

## 💡 Core Use Cases & Recipes

See the full walkthroughs in **[docs/use-cases/](docs/use-cases/README.md)**:
- **[01 — Interactive Feature & Security Explorer](docs/use-cases/01-interactive-feature-and-security-explorer.md)** (`shadesmar serve`, 3 UI modes, Reverse Blast Radius, `.shadesmar.yaml`, `--explain`)
- **[02 — PR Diff & Trust-Boundary Review](docs/use-cases/02-pr-diff-and-trust-boundary-review.md)** (`shadesmar diff --base main --fail-on-unguarded`)
- **[03 — Coppermind & Dustbringer Export](docs/use-cases/03-coppermind-and-dustbringer-export.md)** (`shadesmar export --json` + `shadesmar explain`)

### Quickstart Recipes

1. **Verify local toolchain & loopback safety:**
   ```bash
   shadesmar doctor --json
   ```
2. **Standard Pre-PR Security Review Recipe (`diff --base origin/main` + `serve --mode security`):**
   ```bash
   # Gate branch regressions before opening a PR (exit 10 on new unguarded sinks or removed controls)
   shadesmar diff --base origin/main --fail-on-unguarded
   shadesmar diff --base origin/main --trust-tier network --fail-on-unguarded

   # Launch the hardened 127.0.0.1:0 explorer directly in Security & Trust Boundaries mode with PR diff overlay
   shadesmar serve --mode security --diff origin/main
   # Optional: include --explain for loopback Ollama or zero-key MCP node explanations
   shadesmar serve --mode security --diff origin/main --explain
   ```
3. **Gate a branch/PR on unguarded paths or removed security controls (`exit 10` on regression; optionally scope with `--trust-tier`):**
   ```bash
   shadesmar diff --base main --fail-on-unguarded
   shadesmar diff --base main --trust-tier network --fail-on-unguarded
   ```
4. **Export canonical `shadesmar.graph.v1` JSON (filtered or full) to `coppermind` and `dustbringer`:**
   ```bash
   shadesmar export --repo . --compact --json | coppermind remember --category architecture --scope bonjoski/<repo> -
   shadesmar export --repo . --trust-tier mcp --json | dustbringer check --targets-from -
   ```
5. **Explain a specific sink node locally (loopback Ollama or zero-key MCP prepare/submit) or inspect any subcommand's flags (`-h` / `--help` exits `0`):**
   ```bash
   shadesmar explain --repo . --node "sink:exec:os/exec.Command:main.go:14" --prepare --json
   shadesmar diff --help
   ```

### Optional `.shadesmar.yaml` Rules

```yaml
controls:
  - match: VerifySession
    badge: auth_session
sinks:
  - match: internalDB.ExecRaw
    sink_class: sql
ignore:
  - generated
```

Parsed strictly from repository root inside `os.OpenRoot` (`<= 256 KiB`, `KnownFields(true)`, symlink-refused).

## Security & Operational Guarantees

| Dimension | Guarantee |
| :--- | :--- |
| **Hot-Path Hop Tax** | `0.00ms` — runs strictly on demand with zero background daemon. |
| **$N=8$ Concurrency** | Read-only repo analysis and `127.0.0.1:0` ephemeral ports allow concurrent worktrees without lock or port collisions. |
| **Path & Graph Bounds** | `os.OpenRoot` confinement, symlink refusal, `2 MiB` max file size, `256 KiB` config cap, `2,000` nodes / `5,000` edges per slice (`20,000` / `50,000` total). |
| **Untrusted Repo Safety** | `GOPACKAGESDRIVER=off`, `CGO_ENABLED=0`, `GOTOOLCHAIN=local`, zero `go generate`/`go test` execution, bounded AST-only `cgo_degraded:<pkg>` fallback for CGo packages (plus `no_go_packages` diagnostics on non-Go repos), and `git -c core.fsmonitor=false -c core.hooksPath=/dev/null -c protocol.ext.allow=never` + driver neutralization. |
| **Hardened Local Web UI** | Binds `127.0.0.1:0`, 256-bit CSPRNG token on `/api/*`, strict `Host`/`Origin`/`Sec-Fetch-Site` DNS-rebinding guard, strict CSP (`script-src 'self'; style-src 'self'`), and `textContent` / SVG DOM rendering (zero `innerHTML`, zero inline styles). |
| **Loopback-Pinned `--explain`** | Rejects non-loopback `OLLAMA_HOST` (`exit 10`), disables proxies/redirects, fences untrusted data in `<untrusted_artifact>`, and issues single-use HMAC tickets. |

## License

Apache 2.0 — see [LICENSE](LICENSE).
