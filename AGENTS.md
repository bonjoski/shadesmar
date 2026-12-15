# `shadesmar` AI Agent Guidelines

> **Repository:** `bonjoski/shadesmar` (🟢 `PUBLIC_OSS` Safe Harbor)  
> **Scope:** `bonjoski/shadesmar` (`.coppermind.yaml`)

## Architectural Invariants

1. **Zero Cloud / Zero Telemetry:** `shadesmar` runs 100% locally on the developer workstation. Optional `--explain` Ollama calls must pin strictly to loopback (`127.0.0.1` or `::1`) and fail closed (exit `10`) on any non-loopback target.
2. **Hardened Local Web UI (`pkg/ui`):** Always bind `127.0.0.1:0` (never `0.0.0.0`), require a per-launch CSPRNG session token on `/api/*`, enforce strict `Host` header validation (`127.0.0.1:<port>` / `localhost:<port>`), apply strict CSP (`script-src 'self'; object-src 'none'`), and use `textContent` / SVG `<text>` encoding only (zero `innerHTML`).
3. **Untrusted Repo Execution Prevention (`pkg/extract`, `pkg/diff`):** Never execute `go generate`, `go test`, or build scripts while inspecting a repo; pin `GOPACKAGESDRIVER=off`. Invoke `git` solely with `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c protocol.ext.allow=never` and validate git refs before passing them to `git`.
4. **Fail-Closed Path & Graph Bounds (`pkg/graph`, `pkg/extract`):** Confine all repository file reads inside `os.OpenRoot` (refusing symlinks), cap files at `2 MiB`, cap `.shadesmar.yaml` at `256 KiB` with `KnownFields(true)`, and cap feature slices at `2,000` nodes / `5,000` edges.
5. **Commit & Release Discipline:** Never `git commit` without explicit user approval and the mandatory pre-commit Coppermind lens gate; sign all commits (`git commit -S`, GPG key `7BB5B44244E586B0`); bump `VERSION` + `pkg/version/version.go` and sync `bonjoski/homebrew-tap` on release.

## Commands

```bash
go vet ./...
go test -race -count=1 ./...
make build
```
