# Shadesmar End-User Use Case Guides

Task-oriented walkthroughs for mapping Go codebases into 4-layer feature slices, inspecting trust-boundary crossings, reviewing PR diffs, and exporting canonical architecture graphs to `coppermind` and `dustbringer`.

## Guides

1. **[Interactive Feature & Security Explorer](01-interactive-feature-and-security-explorer.md)** — Launch `shadesmar serve`, switch across `Architecture`, `Security & Trust Boundaries`, and `PR Diff` modes, run Reverse Blast Radius lookups from any sink, customize rules in `.shadesmar.yaml`, and optionally synthesize node explanations with `--explain`.
2. **[PR Diff & Trust-Boundary Review](02-pr-diff-and-trust-boundary-review.md)** — Run `shadesmar diff --base main` to catch `new_unguarded_path`, `removed_control`, `weakened_tls`, `new_exposed_surface`, `new_privileged_sink`, and `expanded_blast_radius` regressions before reading raw diffs, and gate reviews with `--fail-on-unguarded`.
3. **[Coppermind & Dustbringer Export](03-coppermind-and-dustbringer-export.md)** — Pipe `shadesmar export --json` (`shadesmar.graph.v1`) into `coppermind remember` for shared agent architectural recall and `dustbringer check --targets-from -` for targeted counterfactual security fuzzing.
