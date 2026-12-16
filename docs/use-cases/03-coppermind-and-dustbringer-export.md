# Use Case 03: Coppermind & Dustbringer Export (`shadesmar export` + `--explain`)

## 1. Problem Statement

Architectural maps and trust-boundary inventories are most valuable when downstream developer tools consume them without manual re-discovery:

1. **AI Coding Agents (`coppermind`):** Agents starting a fresh session waste context tokens scanning files to locate entrypoints, middleware guards, and dangerous sinks.
2. **Counterfactual Security Fuzzers (`dustbringer`):** A diff-only fuzzer needs exact handler entrypoints, active guard badges, and reachable sink classes to prioritize realistic attack payloads.
3. **Zero-Key Node Explanations (`shadesmar explain`):** Developers want concise plain-English explanations of why a node is risky without sending proprietary code to external SaaS APIs.

`shadesmar export --json` emits deterministic `shadesmar.graph.v1` JSON designed directly for `coppermind` and `dustbringer`, while `shadesmar explain` synthesizes node summaries strictly via loopback Ollama or zero-key `<untrusted_artifact>`-fenced MCP prepare/submit.

---

## 2. When to Use This

- **Use `shadesmar export --json`** when persisting repo architecture into `coppermind` memory scopes or targeting handlers/guards in `dustbringer check --targets-from -`.
- **Use `shadesmar explain --prepare`** when asking a host MCP coding assistant to explain a specific node without leaking code outside an `<untrusted_artifact>` boundary or storing API keys.

---

## 3. Architecture / Flow

```mermaid
flowchart LR
    Repo["Local Go Repo"] --> Export["shadesmar export --json [--compact]<br/>(Schema: shadesmar.graph.v1)"]
    Export -->|"--compact | stdin (<=1 MiB)"| Coppermind["coppermind remember<br/>(--category architecture --scope bonjoski/<repo>)"]
    Export -->|"| stdin"| Dustbringer["dustbringer check --targets-from -<br/>(Fuzz mapped entrypoints & guards)"]

    Repo --> Explain["shadesmar explain --node <id>"]
    Explain -->|"--provider ollama (127.0.0.1 / ::1)"| Ollama["Local Ollama API<br/>(<untrusted_artifact> fenced)"]
    Explain -->|"--prepare --json / --submit -"| MCP["Zero-Key Host MCP<br/>(HMAC-SHA256 Single-Use Ticket)"]
```

---

## 4. Prerequisites

- `shadesmar` (`brew install bonjoski/tap/shadesmar`).
- For memory persistence: `coppermind` (`brew install bonjoski/tap/coppermind`).
- For targeted counterfactual fuzzing: `dustbringer` (`brew install bonjoski/tap/dustbringer`).
- Optional for `--explain --provider ollama`: local Ollama listening on `127.0.0.1:11434` (or `[::1]:11434`).

---

## 5. Step-by-Step Recipe

### Step 1: Export Canonical `shadesmar.graph.v1` JSON

Generate deterministic, sorted JSON (pretty-printed or single-line `--compact`):

```bash
# Pretty JSON for inspection or Dustbringer
shadesmar export --repo . --json > archgraph.json

# Compact single-line JSON for Coppermind stdin ingestion
shadesmar export --repo . --json --compact
```

### Step 2: Persist Architecture & Sink Map into `coppermind`

Pipe compact `shadesmar.graph.v1` JSON directly into the repository's hierarchical scope (`bonjoski/<repo>`):

```bash
shadesmar export --repo . --compact --json | \
  coppermind --project github remember --category architecture --scope bonjoski/myservice -
```

Future agent sessions can immediately query `coppermind recall --scope bonjoski/myservice "which HTTP routes reach os/exec"` before touching disk.

### Step 3: Target Mapped Handlers & Guards in `dustbringer`

Pipe Shadesmar's `FeatureSlices` into `dustbringer` so counterfactual fuzzing targets the exact entrypoints, guard wrappers, and sinks mapped across the repo:

```bash
shadesmar export --repo . --json | dustbringer check --targets-from -
```

### Step 4: Explain a High-Risk Node Locally (`ollama` or Zero-Key `mcp`)

Find a node ID in `shadesmar export --json`, then synthesize a bounded explanation:

```bash
# Option A: Loopback Ollama (auto-falls back to zero-key MCP prepare if Ollama is down)
shadesmar explain --repo . --node "sink:exec:os/exec.Command:main.go:14" --json

# Option B: Zero-key MCP prepare/submit workflow
shadesmar explain --repo . --node "sink:exec:os/exec.Command:main.go:14" --prepare --json > bundle.json
# After host model returns JSON matching expected_json_schema:
shadesmar explain --repo . --bundle bundle.json --submit - --json <<'EOF'
{"summary":"Executes os/exec.Command via unauthenticated POST /run.","security_posture":"unguarded","recommended_controls":["RequireJWT"]}
EOF
```

---

## 6. Verification & Output

Canonical `shadesmar.graph.v1` export structure:

```json
{
  "schema_version": "shadesmar.graph.v1",
  "repo_name": "myservice",
  "nodes": [
    {
      "id": "surface:http:GET /public:main.go:10",
      "layer": "surface",
      "kind": "http_route",
      "name": "GET /public",
      "file": "main.go",
      "start_line": 10,
      "end_line": 10
    }
  ],
  "edges": [...],
  "slices": [
    {
      "feature_id": "surface:http:GET /public:main.go:10",
      "entrypoint": { "...": "..." },
      "nodes": [...],
      "edges": [...],
      "unguarded_sink_count": 1
    }
  ]
}
```

- Output is byte-for-byte deterministic across repeated runs on the same repository state.
- `shadesmar explain --prepare` includes `"untrusted_fenced": true` and encloses snippet lines inside `<untrusted_artifact kind="shadesmar_node" ...>...</untrusted_artifact>`.

---

## 7. Security Invariants

- **Strict Loopback Pinning (`--explain`):** `ValidateOllamaHost` and `NewLoopbackHTTPClient` allow strictly `127.0.0.1`, `::1`, or loopback-resolved `localhost`, set `Proxy: nil`, block HTTP redirects (`ErrRedirectBlocked`), and fail closed with exit code `10` on any non-loopback `OLLAMA_HOST`.
- **Prompt Injection Fencing:** `SanitizeUntrusted` strips control bytes and escapes `<`, `>`, `\uFF1C`, `\uFF1E`, `\uFE64`, and `\uFE65` so untrusted comments or identifiers cannot break out of `<untrusted_artifact>`.
- **Bounded `os.OpenRoot` Snippets & Submissions:** Code snippets (`MaxSnippetBytes = 8 KiB`, `MaxSnippetLines = 80`) and `--bundle`/`--submit` files (`MaxSubmitBytes = 64 KiB`) are confined via `os.OpenRoot` with symlink refusal.
- **Single-Use HMAC Tickets:** Web UI `/api/explain/submit` tickets are HMAC-SHA256 signed with a per-process 256-bit key, expire after 15 minutes, and fail closed on replay.

---

## 8. Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `ERR_NON_LOOPBACK_OLLAMA` (`exit 10`) | `OLLAMA_HOST` points to a non-loopback address or includes userinfo/path | Set `OLLAMA_HOST=http://127.0.0.1:11434` or pass `--provider mcp`. |
| `ERR_EXPLAIN_SUBMIT_READ` (`exit 2`) | `--submit` or `--bundle` points to a symlink or file `> 64 KiB` | Pass a regular file or stream via `--submit -`. |
| Export exceeds `coppermind` `1 MiB` stdin limit | Large multi-package repo with many non-essential nodes | Add non-code/generated directories to `ignore:` in `.shadesmar.yaml` and pass `--compact`. |
