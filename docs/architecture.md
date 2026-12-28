# Architecture

KalaScan is one Rust binary (`src/main.rs`, a thin entry point over the library in `src/lib.rs`) that runs as a CLI scanner, a GitHub Action and an Axum web server, with the same scan pipeline behind all three. This page maps the modules, walks through a scan, and documents the risk score exactly as `score::calculate` in `src/score.rs` computes it.

## Module map (`src/`)

| Area | Module | Role |
|---|---|---|
| Entry points | `lib.rs` | Scan orchestrator (`execute_scan_in`), CLI dispatch; `main.rs` only calls `kalascan::run()` |
| | `server.rs` | Axum routes, auth and security-header middleware, scan queue, upload endpoint |
| | `commands.rs` | The CLI subcommands (`scan`, `user`, `sbom`, `import`, `deps`, `guard`, `installed`, `agent`, `diff`, `rules`, `campaigns`, `audit`) and the text formatter |
| | `watch.rs` | `kalascan watch`: scans what npm or PyPI publishes as it is published (npm's changes feed, PyPI's recent-updates feed) |
| | `cli.rs` | clap definitions: `serve`, `scan`, `user`, `rules`, `sbom`, `installed`, `agent`, `guard`, `deps`, `watch`, `diff`, `import`, `campaigns`, `audit` |
| Target acquisition | `vsix.rs` | Downloads and safely extracts VSIX / Open VSX / JetBrains / CRX / npm / PyPI packages (zip-slip, symlink and size guards; a registry target is never read from a local file); Git URLs are cloned with `git` |
| | `registry.rs` | npm / PyPI registry metadata: manifest confusion, install-script and provenance regressions, lapsed maintainer e-mail domains, AI-vendor repository impersonation |
| | `lockfile.rs` | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `poetry.lock`, `Pipfile.lock`, `uv.lock`, `pdm.lock`, `pylock.toml` and PEP 751's `pylock.<name>.toml`, `requirements.txt`, `Cargo.lock` parsing for `kalascan deps`, with the entries it cannot scan and why; `read_files` reads only the lockfiles one install command uses, and `discover` adds the named PEP 751 files |
| Static analysis | `scanner.rs` | Rule loader (`rules/builtin.toml`, `--rules`, `rules/secrets.toml`), file walker and extension filter, regex pass, per-file `catch_unwind`, 4 MiB read cap (padding collapsed, then head and tail of a larger file) |
| | `yara_engine.rs` | yara-x compiler and scanner; three built-in rules, compiled with the bundled ones once per process; GuardDog `path_include` / `ecosystem` meta; `--yara-dir` |
| | `entropy.rs` | Shannon high-entropy blobs, zero-width characters, Trojan Source bidi controls, Cyrillic homoglyphs |
| | `obfuscator.rs` | Decodes javascript-obfuscator style string tables so the rules see the real strings |
| | `correlate.rs` | Behaviour chains: proximity (4 KB of code, comments left out) and per-package correlation of hard signals |
| | `zipslip.rs` | Variable-level taint tracking from archive entry names to filesystem writes |
| | `workflow.rs` | GitHub Actions checks: pwn request, script injection, unpinned actions |
| | `agent.rs` | AI agent files and MCP server code: hidden text, steering phrases, tool poisoning, hooks that run downloaded code |
| | `agent_audit.rs` | `kalascan agent`: the agent surface beyond the instruction findings — MCP servers (unpinned launchers, insecure remotes, literal secrets, trusted/auto-approved tools), tool descriptors (prompt injection, hidden text, shadowing, sensitive reads, risk-hint mismatches, `Chain: MCP Tool Poisoning`), and permission grants (wildcards, shell/filesystem grants, approval bypasses, `acceptEdits`) from settings, Codex config and frontmatter. Reuses the `agent.rs` checks for instructions and tool text; findings stay on the agent surface and are scored with the same `score::calculate` model |
| | `dataflow.rs` | Variable-level data flow in Python and JS: the whole environment, an SSH key, a `.env` file or a browser store reaching a network call; a download reaching exec. Calls inside a file are followed through per-function summaries, and into a file it imports by a relative path, one import deep |
| | `git_history.rs` | Runs the static pass over earlier revisions of every file (`--git-history`) |
| Context and intel | `cve.rs` | Manifest / lockfile package extraction (`read_manifest`: regular files inside the tree, 8 MiB at most), OSV batch client (`--cve`), offline typo-squat and dependency-confusion checks |
| | `ecosystems.rs` | Root-level manifest parsers for Go (`go.mod`/`go.sum`), Maven (`pom.xml`), NuGet (`packages.lock.json`, `*.csproj`), RubyGems (`Gemfile.lock`) and Composer (`composer.lock`), used by `--cve` and the CycloneDX SBOM; exact versions only, bounded, no symlink escape |
| | `reputation.rs` | Listing spoofing, look-alike publishers, repackaged popular extensions, marketplace statistics |
| | `iocs.rs` | URL / IP extraction and URLhaus lookups (`URLHAUS_AUTH_KEY`) |
| | `attack.rs`, `ttp.rs` | ATT&CK technique tables, the written-out technique list of every finding, and the unified technique / tactic / kill-chain aggregation |
| | `taxonomy.rs` | MBC objectives and supply-chain attack vectors per finding; `kalascan rules --coverage` |
| Scoring | `score.rs` | Risk score models v1 and v2 and the score breakdown |
| Deep passes | `triage.rs` | PE / ELF / Mach-O metadata via goblin, section entropy, packer and import heuristics, optional capa / FLOSS / DIE |
| | `artifact_deep.rs` | Static deep artifact parsing under `--deep-triage`: PE .NET metadata heaps, APK/DEX strings and class descriptors, JVM `.class`/`.jar` constant pools, UPX packing detection; extracts findings and IOCs with strict size/count bounds |
| | `deobfuscate.rs` | Recursive base64 / hex / URL / PowerShell / char-code / ROT13 / XOR / gzip / zlib decoding |
| | `emulate.rs` | Bounded x86 / x64 entry-point emulation with iced-x86: API call tracing, stack strings |
| | `sandbox.rs` | Opt-in Docker runner, strace parser, install-hook tracing with bait credentials |
| | `ai_analyzer.rs` | Ollama / OpenAI / DeepSeek / 9Router / custom endpoint verdicts |
| CI helpers | `baseline.rs` | Finding fingerprints, `--baseline` files, `.kalascanignore` globs |
| | `diff.rs` | Capabilities a new version adds (`kalascan diff`) |
| | `installed.rs` | Discovers IDE and browser extensions on this machine (`kalascan installed`) |
| | `import.rs` | Nessus, Nmap, Burp, ZAP, Nuclei, Qualys and CSV report normalization (`kalascan import`) |
| Server | `auth.rs` | Users, salted token hashes, roles, audit helpers |
| | `db.rs` | SQLite history, migrations (schema v7), bounded retention, audit-log hash chain and verification |
| | `metrics.rs` | Prometheus counters and gauges (atomics) |
| Cross-scan | `campaign.rs` | Campaign correlation over scan history: clusters scans that share IOCs, rule ids, ATT&CK techniques or finding fingerprints (weighted, deterministic, bounded) |
| Output | `export.rs`, `export/html.rs`, `export/pdf.rs` | Markdown, HTML (inline SVG attack graph), PDF, SARIF, CSV, JUnit and GitHub-annotation exporters; the CycloneDX SBOM; risk levels |
| | `export/stix.rs`, `export/osv.rs`, `export/hunting.rs` | STIX 2.1 bundle, OSV malicious-package record, and Sigma / Suricata / KQL / SPL / EQL hunting exports |

Rules are data: `rules/builtin.toml` (116 regex rules), `rules/secrets.toml` (208 gitleaks patterns, opt-in), `rules/yara/` (GuardDog rules), `rules/popular_extensions.tsv`, `rules/popular_packages.tsv` and `rules/weights.toml` (score model v2) are embedded at compile time. See [detection-rules.md](detection-rules.md).

## Runtime MCP gateway (`gateway/`, Python prototype)

The Rust binary is a static auditor: `kalascan agent` reads agent configs, MCP server definitions and tool descriptors without running anything. The runtime gateway is a separate Python component in `gateway/` (Python >= 3.10, standard library only at runtime) that sits on the stdio pipe between an MCP client and one upstream MCP server. It is not compiled into the binary, not part of a release archive, and it changes no rule, score or verdict; `pip install -e gateway` installs it. The guide, policy reference and threat model are in [`gateway/README.md`](../gateway/README.md).

```
MCP client ──stdio JSON-RPC──▶ kalascan-gateway run ──stdio JSON-RPC──▶ upstream MCP server
                                   │
                                   ├─ policy.py     preset + overlay → allow / deny / approval per tool
                                   ├─ injection.py  tools/list text and tools/call result text → findings
                                   ├─ approval.py   request file → wait → consume operator decision
                                   ├─ audit.py      redacted JSONL + SHA-256 hash chain
                                   └─ proxy.py      stdio bridge, per-call worker, id-matched responses
operator terminal ── kalascan-gateway approve ──▶ decisions/<id>.json (HMAC-signed) in the approval directory
```

`initialize`, notifications and server-to-client requests pass through untouched; only `tools/list` responses and `tools/call` requests/responses are inspected (a `tools/call` runs in a worker thread so an approval wait does not block other traffic, and responses are matched by JSON-RPC id). A `deny` glob, an explicit tool action, a tier mapping, an allow glob and `default_action` are checked in that order (first match wins; `deny` is a hard deny). An `approval` call writes a request bound to `SHA-256(server, tool, arguments)`, waits for a decision written by the operator CLI, consumes it by renaming it into `consumed/` and only then forwards the original call unchanged; expiry, timeout, cancellation, a denial or a tampered/mis-signed decision all stop the call. Approval HMAC signing is required by default (`KALASCAN_GATEWAY_APPROVAL_KEY`): `run` fails closed in `approval.mode=wait` and `approve` refuses to write a decision when the key is unset; an explicit `--allow-unsigned-approvals` escape hatch prints a warning and is recorded in the audit log. `tool_call` is audited before forwarding and `tool_result` after, so `audit.fail_closed` can stop a call before the upstream sees it. Prompt-injection findings are flagged by default and can be set to block per stage (`on_tools_list`, `on_tool_result`) at a severity threshold; a blocked descriptor is removed from the list and quarantined for that session.

The gateway reads the same JSON MCP config shapes the static audit does (`mcpServers`, VS Code `servers`, OpenCode `mcp`, `.claude.json` projects, MCP bundles) or a server given with `--command`, and refuses remote transports. It does not replace flare-vm-mcp's own tier/confirm/token policy; the `flare-vm-mcp` preset maps its 18 execute-tier tools to operator approval, and the upstream policy still has to accept the call. The fake MCP server and pytest suite in `gateway/tests/` cover the bridge end to end; CI runs them in the `gateway` job. What the prototype does not protect against (an agent with host shell/file access, a malicious upstream server, exfiltration through an allowed tool, heuristic detection and redaction limits, hash-chain rewrites) is listed in the gateway README.

## Scan pipeline

`execute_scan_in` runs the same phases for the CLI, the API and the Action:

1. **Acquire the target.** A Git URL is cloned, a marketplace id or `npm:` / `pypi:` / `crates:` name is downloaded and extracted, a local directory is scanned in place, a local package file (`.vsix`, `.zip`, `.jar`, `.crx`, `.tgz`, `.tar.gz`, `.whl`) is extracted like a download. Anything cloned, downloaded or uploaded is treated as someone else's code: build directories are scanned and inline `kalascan:ignore` markers are not honoured (`--untrusted` forces this for a local path).
2. **Changed-only filter** (`--changed-only --base-ref`): restrict the file set to the diff.
3. **Static pass** (`scanner.rs`): regex rules by category scope, YARA on every file, entropy and Unicode checks, `--secrets` patterns on scripts and config files. Files are scanned on a work-stealing pool with one YARA scanner per worker; each file runs inside `catch_unwind`, so a panic becomes a `Scanner Error` finding and a file over 4 MiB becomes an `Oversized File` finding instead of being skipped.
4. **Manifest and registry context**: offline typo-squat and dependency-confusion checks, listing identity, marketplace statistics, npm / PyPI registry metadata, IOC extraction (URLhaus when `URLHAUS_AUTH_KEY` is set), OSV advisories (`--cve`; `MAL-*` advisories become critical `Malicious Package` findings). A lookup that fails is named in the result's `warnings`.
5. **Correlation** (`correlate.rs`): current-tree findings are combined into behaviour chains; history hits never complete a chain. After the chains the list is cut to what a report shows: 20 findings of one rule in one file and a `Repeated Finding` notice with the count (not in a scan against a baseline).
6. **Git history** (`--git-history`): the static pass over earlier revisions. Its hits are added after the cut.
7. **Baseline and ignore filtering**: `.kalascanignore` globs, `--baseline --new-only`.
8. **Deep passes**: binary triage and built-in artifact parsing (`--deep-triage`: PE/.NET, APK/DEX, JVM, UPX), deobfuscation (`--deobfuscate`), emulation (`--emulate`), Docker sandbox (`--sandbox`); then TTP aggregation over everything found so far.
9. **AI analysis** (`--ai`): an LLM verdict that can only corroborate, never lower, the score. A failed call, or agent text cut at the prompt budget, is a warning in the result.
10. **Risk score and export.**

`kalascan agent` is a lens over that pipeline, not a second scanner: it runs the same scan (`execute_scan`) and passes the findings to `agent_audit::audit`, which walks the tree for agent files, MCP configs, tool descriptors and permission files. Findings on that surface (agent files, invoked scripts, MCP configs and agent-rule findings in server code) are kept, the audit's own findings are added, and `score::calculate` runs over that list. It adds no rule to `scan` and leaves the ruleset version and detection fingerprint as they are; the new checks are `Agent MCP: …`, `Agent Permission: …`, `Agent Tool: …` and `Chain: MCP Tool Poisoning`, scored by severity like any other finding (a chain or hidden tag text counts as two criticals, as in `scan`). Their ATT&CK/MBC mapping is in `attack.rs` and they are listed in `docs/coverage.md`; moving them into `scan`'s verdict is a ruleset change and needs a measured corpus of agent configs and tool descriptors first.

## Risk model

`score::calculate` (`src/score.rs`) turns the finding list into a 0-100 score and a breakdown of the parts it is the sum of (`score_breakdown` in the JSON result). [scoring.md](scoring.md) has both models in full; in short, for the default (v1):

1. Each `(file, finding name)` pair counts once.
2. A behaviour chain and the few findings with no benign reading count as two criticals; everything else by its severity.
3. Critical findings: one 20, two or more `min(n x 35, 70)`. High `min(n x 5, 15)`, medium `min(n, 5)`.
4. Known vulnerabilities `min(n, 5)`, the deep passes together `min(sum, 20)`, a malicious AI verdict `min(risk / 2, 25)`.
5. The total is capped at 100.

Levels (`export::risk_score_to_level`): 0-29 **safe**, 30-69 **warning**, 70-100 **danger**. `--fail-on-risk N` exits 1 at `score >= N`; the GitHub Action defaults to 60. TTP coverage is reported but not scored, because it is derived from the same findings.

Consequences worth knowing: a single uncorroborated critical rule hit puts a clean repository at 20-40, and two put it at 70 or more. That is why new rules must ship `ignores` examples and pass the clean-corpus gate (`eval/`), and why a signal that only means something next to another one belongs in a chain rather than at `critical`.

`--score-model v2` replaces the tiers with a weight per finding, fitted on the evaluation corpus (`rules/weights.toml`). On the holdout it is level with v1 at the default gate and adds a usable range between 30 and 70; it is opt-in.

Findings are placed in ATT&CK (written out per finding in `src/attack.rs`), in MBC objectives and, where a finding is evidence of how code reached a package, in the supply-chain attack tree of Ladisa et al.: [coverage.md](coverage.md), printed by `kalascan rules --coverage`.

## Output formats

| `--format` | Use | Notes |
|---|---|---|
| `text` | terminal | default |
| `json` | automation | full result: `rule_matches` (each with its `rule_id` and what the rules say of it), `iocs`, `triage`, `ttp`, `risk_score`, ... |
| `sarif` | GitHub Code Scanning | SARIF 2.1.0 with `partialFingerprints` (`kalascan/v2`) that survive line moves |
| `md`, `html` | reports | the HTML report is self-contained: its stylesheet is inline, it has no script and fetches nothing |
| `pdf` | executive report | binary PDF 1.4 (multi-page, built-in Helvetica/Courier, ASCII-sanitised); `-o` writes the file, stdout without `-o` is the raw PDF |
| `csv`, `junit`, `github` | CI systems | CSV cells are formula-safe, the rule id is the last column; `github` prints workflow annotations |
| `stix` | threat-intel platforms | STIX 2.1 bundle: an `indicator` per IOC, an `attack-pattern` per ATT&CK technique, `indicates` only where a finding's own line holds the URL; ids are stable per scan |
| `osv` | malicious-package reports | one OSV record (`x_KALASCAN-<scan id>`, not an assigned `MAL-` id) for an `npm:name@version` / `pypi:name==version` target; refused below the danger level or without an exact version |
| `sigma`, `suricata`, `kql`, `spl`, `eql` | SOC hunting | deterministic, injection-safe rules/queries built from findings, IOCs and ATT&CK; capped per scan; see [hunting-exports.md](hunting-exports.md) |

The web API returns the same JSON (`GET /api/scan/{id}/status`) and serves every format at `/api/report/{id}/{format}`.

## Where things run

- **CLI** and **GitHub Action** (`action.yml`): the release binary at a release tag, a `cargo install` build at any other ref; `kalascan scan`, SARIF upload, `fail_on_risk` gate, job summary.
- **Web server** (`kalascan serve`): async scan queue, SQLite history, RBAC, Prometheus metrics, OpenAPI at `/openapi.yaml`. See [web-ui-security.md](web-ui-security.md).
- **Docker**: `ghcr.io/wahidhendrawan/kalascan` (linux/amd64, linux/arm64) and the optional `sandbox/Dockerfile` strace image.
