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

**Shadesmar** maps Go codebases (HTTP/gRPC services, Cobra/flag CLIs, and MCP servers) into clickable **4-layer vertical feature slices** (`surface → middleware → domain → sink`) with a first-class **Security & Trust-Boundary Lens**, reverse sink-to-entrypoint blast-radius lookup, PR diff overlays, and canonical JSON export for `coppermind` and `dustbringer`.

```mermaid
flowchart LR
    Repo["Local Git Repo<br/>(os.OpenRoot + hardened git)"] --> Extract["pkg/extract: LayerExtractor<br/>(surface, middleware, domain, sink)"]
    Extract --> Graph["pkg/graph: ArchGraph & FeatureSlices<br/>(sql, exec, fs, ssrf, tls, secret)"]
    Graph --> CLI["cmd/shadesmar (UB-CLI-v2)<br/>serve | diff | export | doctor"]
    Graph --> Export["shadesmar export --json<br/>(coppermind • dustbringer)"]
```

## Install

```bash
brew install bonjoski/tap/shadesmar
```

Or build from source (zero CGo, Go 1.27+):

```bash
go install github.com/bonjoski/shadesmar/cmd/shadesmar@latest
```

## 💡 Core Use Cases & Recipes

1. **Verify local toolchain & loopback safety:**
   ```bash
   shadesmar doctor --json
   ```
2. **Export canonical architecture graph JSON:**
   ```bash
   shadesmar export --repo . --json
   ```
3. **Inspect PR trust-boundary changes against `main`:**
   ```bash
   shadesmar diff --base main --json
   ```
4. **Launch the local interactive explorer:**
   ```bash
   shadesmar serve --mode security --diff main
   ```

## Security & Operational Guarantees

| Dimension | Guarantee |
| :--- | :--- |
| **Hot-Path Hop Tax** | `0.00ms` — runs strictly on demand with zero background daemon. |
| **$N=8$ Concurrency** | Read-only repo analysis and `127.0.0.1:0` ephemeral ports allow concurrent worktrees without lock or port collisions. |
| **Path & File Bounds** | `os.OpenRoot` confinement, symlink refusal, `2 MiB` max file size, `256 KiB` config cap, `2,000` nodes / `5,000` edges per slice. |
| **Untrusted Repo Safety** | `GOPACKAGESDRIVER=off`, zero `go generate`/`go test` execution, `git -c core.fsmonitor=false -c core.hooksPath=/dev/null -c protocol.ext.allow=never`. |
| **Loopback Pinning** | Web UI binds `127.0.0.1:0` with CSPRNG token + strict `Host` check; optional Ollama explainer rejects non-loopback `OLLAMA_HOST` (`exit 10`). |

## License

Apache 2.0 — see [LICENSE](LICENSE).
