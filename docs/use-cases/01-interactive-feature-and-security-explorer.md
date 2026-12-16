# Use Case 01: Interactive Feature & Security Explorer (`shadesmar serve`)

## 1. Problem Statement

Static full-repo call graphs generate thousands of noisy nodes (logging, string formatting, helper boilerplate) that obscure two critical questions when onboarding onto or auditing a Go repository:

1. **What features actually exist** across HTTP/gRPC endpoints (including outer `http.Server{Handler: mw(mux)}` wrappers), Cobra/`flag`/`switch os.Args` CLI subcommands, and SDK or zero-dependency JSON-RPC `tools/call` MCP tool handlers?
2. **Which privileged sinks** (`sql`, `exec`, `fs`, `ssrf`, `tls`, `secret`) are reachable from untrusted network or MCP entrypoints (`network_http`, `network_grpc`, `mcp_tool`) versus expected `local_cli` workflows without security controls (`auth_jwt`, `auth_rbac`, `input_validation`, `rate_limit`, `open_root`, `tls_strict`)?

`shadesmar serve` solves both in one `127.0.0.1:0` loopback Web UI by decomposing the repository into clickable **4-layer vertical feature slices** (`surface → middleware → domain → sink`) with a first-class **Security & Trust-Boundary Lens** and **Reverse Blast-Radius Lookup**.

---

## 2. When to Use This

- **Use `shadesmar serve`** when interactively exploring an unfamiliar Go service, CLI, or MCP server, auditing which entrypoints reach a sensitive sink (`os/exec`, `database/sql`, `os.Getenv`), or visually reviewing PR diffs in a browser.
- **Use [`shadesmar diff`](02-pr-diff-and-trust-boundary-review.md)** for headless terminal or CI script gating before merge.
- **Use [`shadesmar export`](03-coppermind-and-dustbringer-export.md)** to feed canonical graph JSON into `coppermind` or `dustbringer`.

---

## 3. Architecture / Flow

```mermaid
flowchart LR
    Repo["Local Go Repo<br/>(os.OpenRoot, CGO_ENABLED=0 + cgo_degraded AST)"] --> Extract["pkg/extract/golang<br/>(HTTP/gRPC + Outer MW, CLI switch, MCP -> 6 Sink Classes)"]
    Extract --> Slice["pkg/graph<br/>(TrustBoundary FeatureSlices + Reverse Blast Index)"]
    Slice --> Server["Hardened 127.0.0.1:0 HTTP Server<br/>(CSPRNG #token, Host Guard, Strict CSP)"]

    subgraph UI ["Embedded 3-Mode Web UI (Zero innerHTML)"]
        Modes["Top Bar: Architecture | Security & Trust Boundaries | PR Diff"]
        Swimlane["4 Columns: Surface -> Middleware -> Domain -> Sinks"]
        Inspector["Node/Edge Inspector + Optional --explain (Loopback/MCP)"]
    end

    Server --> Modes --> Swimlane --> Inspector
```

---

## 4. Prerequisites

- `shadesmar` installed (`brew install bonjoski/tap/shadesmar`) and on `$PATH`.
- Go `1.27+` installed locally (verified with `shadesmar doctor`).
- Optional: local Ollama running on `127.0.0.1:11434` if using `--explain` with Ollama (or zero-key `--explain-provider mcp` with no local LLM required).

---

## 5. Step-by-Step Recipe

### Step 1: Verify Local Toolchain & Inspect Flags

```bash
shadesmar doctor
shadesmar serve --help
```

### Step 2: Launch the Local Explorer

Run inside any Go repository (or pass `--repo /path/to/repo`):

```bash
# Default Architecture mode
shadesmar serve

# Open directly in Security & Trust Boundaries mode (sorts unguarded slices to top)
shadesmar serve --mode security

# Include PR Diff overlay against main and optional --explain drawer
shadesmar serve --mode security --diff main --explain
```

### Step 3: Open the Authenticated Loopback URL

Copy the printed launch URL containing the 256-bit CSPRNG fragment token:

```text
shadesmar explorer listening on http://127.0.0.1:54321/#token=9f2c...
```

The browser extracts `#token=...` into `sessionStorage`, strips the fragment from the URL bar, and sends it in the `X-Shadesmar-Token` header on `/api/*` requests.

### Step 4: Navigate the 3 Modes & Reverse Blast Radius

1. **Architecture Mode:** Click any slice in **Feature Slices** to inspect its pruned 10–30 node path across `1. Surface`, `2. Middleware / Controls`, `3. Domain / Service`, and `4. Data & Security Sinks`.
2. **Security & Trust Boundaries Mode + Trust-Tier Triage (`network_http` / `mcp_tool` vs `local_cli`):**
   - Use the **Trust Tier** toolbar (`All Tiers`, `Network`, `MCP`, `CLI`) and **Group by Trust Tier** toggle (`ON` by default) to separate high-exposure `network_http` / `network_grpc` / `mcp_tool` slices from expected `local_cli` config or filesystem operations.
   - Slices with `unguarded_sink_count > 0` sort to the top within each exposure tier. Red dashed edges highlight `Untrusted → Sink` paths missing intrinsic controls; green edges highlight guarded paths (`auth_jwt`, `auth_rbac`, `open_root`, or `tls_strict`).
   - Watch for node diagnostic pills on high-risk sinks: `missing_context` (`exec.Command` / `net.Dialer.Dial`), `missing_timeout` (`net.Dial`), and `insecure_skip_verify` (`tls.Config` with `InsecureSkipVerify: true`, which strips `tls_strict` and stays unguarded even behind auth middleware).
3. **Reverse Blast-Radius Click:** Click any sink in the **Sinks & Blast Radius** sidebar (or click any node in Security mode) to highlight **every upstream entrypoint** that can reach that sink and flag which callers arrive unguarded.
4. **Node & Edge Inspector:** Click any card or SVG edge to view `file:line`, active controls, connected edges, and (when `--explain` is passed) synthesize a summary via loopback Ollama or copy a `<untrusted_artifact>`-fenced zero-key MCP prompt.

### Step 5: Optional Repo-Local Controls & Custom Sinks (`.shadesmar.yaml`)

Add an optional `.shadesmar.yaml` (capped at `256 KiB`, parsed strictly with `KnownFields(true)`) at the repo root to teach Shadesmar domain-specific controls or custom internal sinks:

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

---

## 6. Verification & Output

Startup prints the bound loopback URL and summary counts:

```text
shadesmar explorer listening on http://127.0.0.1:54321/#token=<64-hex>
repo=myservice mode=security slices=12 nodes=48 edges=61 explain=false
```

- All `/api/*` endpoints return `401` without `X-Shadesmar-Token` / `Authorization: Bearer` and `403` on non-loopback `Host`, foreign `Origin`, cross-site `Sec-Fetch-Site`, or `?token=` query parameters.
- Press `Ctrl+C` (`SIGINT`/`SIGTERM`) to shut down the server cleanly with exit code `0`.

---

## 7. Security Invariants

- **Loopback & DNS-Rebinding Lock:** Listener binds strictly to `127.0.0.1:0` (never `0.0.0.0`); HTTP middleware validates `Host` (`127.0.0.1:<port>` or `localhost:<port>`) and rejects mismatched `Origin` and `Sec-Fetch-Site: cross-site`.
- **XSS-Safe Rendering:** Strict CSP (`script-src 'self'; object-src 'none'; frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, Go HTML-escaped JSON responses, and zero `innerHTML` usage (`textContent` / SVG DOM construction only).
- **No Untrusted Code Execution:** Extraction sets `GOPACKAGESDRIVER=off`, `CGO_ENABLED=0`, `GOWORK=off`, never executes `go generate` or `go test`, and confines file reads via `os.OpenRoot` (refusing symlinks and files `> 2 MiB`).
- **Loopback-Pinned `--explain`:** Optional `--explain` refuses non-loopback `OLLAMA_HOST` targets (`exit 10`), disables HTTP redirects/proxies, and fences all untrusted code/identifiers inside `<untrusted_artifact>...</untrusted_artifact>`.

---

## 8. Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `Session token rejected (401)` in browser | Opened `http://127.0.0.1:<port>/` without `#token=...` | Open the exact `#token=...` URL printed by `shadesmar serve`, or paste the 64-hex token into the unlock prompt. |
| `403 forbidden host` | Accessing via `0.0.0.0` or custom hostname | Access strictly via `http://127.0.0.1:<port>` or `http://localhost:<port>`. |
| `[ERR_NON_LOOPBACK_OLLAMA]` (`exit 10`) | `OLLAMA_HOST` points to a non-loopback host | Unset `OLLAMA_HOST` or set `OLLAMA_HOST=http://127.0.0.1:11434`. |
| `0 Feature Slices Found` | Non-Go repo, custom dynamic routing, or ignored directories | Inspect `ArchGraph.Warnings` via `shadesmar export --repo . --json` (`no_go_packages` marks non-Go directories; `cgo_degraded:<pkg>` indicates AST-only fallback for CGo packages); map custom wrappers/sinks in `.shadesmar.yaml`. |
