# `shadesmar` AI Agent Guidelines

> **Repository:** `bonjoski/shadesmar` (🟢 `PUBLIC_OSS` Safe Harbor)  
> **Scope:** `bonjoski/shadesmar` (`.coppermind.yaml`)

## Architectural Invariants

1. **Zero Cloud / Zero Telemetry:** `shadesmar` runs 100% locally on the developer workstation. Optional `--explain` Ollama calls must pin strictly to loopback (`127.0.0.1` or `::1`), disable proxies/redirects, and fail closed (`exit 10`) on any non-loopback target.
2. **Hardened Local Web UI (`pkg/ui`):** Always bind `127.0.0.1:0` (never `0.0.0.0`), require a per-launch CSPRNG session token on `/api/*`, enforce strict `Host`/`Origin`/`Sec-Fetch-Site` DNS-rebinding validation (`127.0.0.1:<port>` / `localhost:<port>`), apply strict CSP (`script-src 'self'; object-src 'none'; frame-ancestors 'none'`), and use `textContent` / SVG DOM rendering only (zero `innerHTML`).
3. **Untrusted Repo Execution Prevention (`pkg/extract`, `pkg/diff`):** Never execute `go generate`, `go test`, or build scripts while inspecting a repo; pin `GOPACKAGESDRIVER=off`, `CGO_ENABLED=0`, `GOWORK=off`, and `GOTOOLCHAIN=local`. Invoke `git` solely with `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c protocol.ext.allow=never` (plus dynamic `filter.*`/`diff.*` overrides) and validate git refs before passing them to `git`.
4. **Fail-Closed Path & Graph Bounds (`pkg/graph`, `pkg/extract`, `pkg/explain`):** Confine all repository file reads inside `os.OpenRoot` (refusing symlinks, including `go.mod`, `go.sum`, and `.shadesmar.yaml`), cap files at `2 MiB`, cap `.shadesmar.yaml` at `256 KiB` with `KnownFields(true)`, and cap feature slices at `2,000` nodes / `5,000` edges (`20,000` / `50,000` graph total).
5. **Commit, Documentation & Release Discipline:** Keep `README.md`, `llms.txt`, `AGENTS.md`, and `docs/use-cases/*.md` synchronized (`doc_parity_test.go`) with zero private/employer references. Never `git commit` without explicit user approval and the mandatory pre-commit Coppermind lens gate; sign all commits (`git commit -S`, GPG key `7BB5B44244E586B0`); bump `VERSION` + `pkg/version/version.go` and sync `bonjoski/homebrew-tap` on release.

## CLI Commands

- `serve`: Launch hardened `127.0.0.1:0` interactive 3-mode explorer (`--diff`, `--mode`, `--explain`).
- `diff`: Headless feature & trust-boundary diff summary (`--base`, `--head`, `--trust-tier`, `--json`, `--fail-on-unguarded`).
- `export`: Emit canonical `shadesmar.graph.v1` JSON (`--trust-tier`, `--json`, `--compact`).
- `explain`: Synthesize `<untrusted_artifact>`-fenced node summary via loopback Ollama or zero-key MCP (`--node`, `--prepare`, `--bundle`, `--submit`).
- `doctor`: Verify Go toolchain, git availability, and loopback `OLLAMA_HOST` pinning.
- `policy`: Emit PPMS v1 `policy.manifest.json` (`manifest`) or validate EPVP 1.0 envelopes (`validate --stdin`).

## Commands

```bash
go vet ./...
go test -race -count=1 ./...
make build
make vulncheck
```
