# KalaScan Runtime MCP Gateway (prototype)

A stdio proxy between an MCP client (the AI agent) and one MCP server. Every
`tools/list` descriptor and `tools/call` argument/result passes through it, so
the gateway can apply an allow/deny/approval policy, ask a human operator out
of band before a risky tool runs, write a redacted JSONL audit trail and flag
prompt-injection text.

`kalascan agent` audits an agent's MCP configs and tool descriptors **before**
it runs. The gateway is the **runtime** half: it sits on the stdio pipe of a
server that is already configured and enforces a policy on the live
connection. It is a Python component (`gateway/`, Python >= 3.10, standard
library only at runtime); the rest of KalaScan remains a single Rust binary.
The gateway is a prototype: read [Limits and threat model](#limits-and-threat-model)
before relying on it.

## What it does

- **Proxies MCP stdio.** Reads newline-delimited JSON-RPC 2.0 on stdin,
  starts the upstream MCP server from an MCP config (`.mcp.json`,
  `claude_desktop_config.json`, VS Code `servers`, OpenCode `mcp`,
  `.claude.json` projects, an MCP bundle `server.mcp_config`) or from
  `--command`, and bridges both directions. `initialize`, notifications,
  server-to-client requests and client responses are relayed unchanged;
  responses are matched to requests by JSON-RPC id.
- **Enforces a policy.** `allow`, `deny` or `approval` per tool, with tiers
  (`read`, `analyze`, `execute`), glob allow/deny lists, explicit per-tool
  entries and a fail-closed default. Three presets ship: `default`,
  `generic` and `flare-vm-mcp`.
- **Gates risky tools on an operator.** An `approval` call never reaches the
  upstream server until a human runs `kalascan-gateway approve` in a separate
  terminal. Approval is bound to the exact server/tool/arguments digest, is
  single-use, expires, and can be HMAC-signed. An LLM cannot approve through
  tool arguments or a `confirm=true` flag.
- **Audits.** One JSONL record per event (`tool_call`, `tool_result`,
  `tools_list`, `approval_request`, `approval_decision`, `prompt_injection`,
  ...), with arguments and result previews redacted, optional SHA-256 hash
  chain, and a verifier (`kalascan-gateway audit-verify`).
- **Flags or blocks prompt injection.** Scans `tools/list` descriptions and
  input-schema strings and `tools/call` result text for instruction
  overrides, concealment, exfiltration, download-and-execute patterns and
  hidden Unicode. A policy chooses flag-only (default) or block; a blocked
  descriptor is removed from the list and quarantined for that session.

## Architecture

```
 MCP client (Claude Code, Cursor, ...)          operator terminal (separate process)
        │  stdin/stdout JSON-RPC 2.0                 │
        ▼                                            │  kalascan-gateway approve
 ┌───────────────────────────── kalascan-gateway run ─────────────────────────────┐
 │  proxy.py        stdio bridge, per-call worker, id-matched responses, limits    │
 │  policy.py       preset + policy → allow / deny / approval + tier/risk          │
 │  injection.py    tools/list descriptors + tool result/error text → findings    │
 │  approval.py     request file → wait → consume operator decision (HMAC, expiry) │
 │  audit.py        redacted JSONL + SHA-256 hash chain (fail-closed by default)   │
 │  redact.py       key/value redaction for audit args, result previews, snippets  │
 │  cli.py          run | approvals | approve | audit-verify                       │
 └──────────────────────────────────────────────────────────────────────────────────┘
        │  stdin/stdout JSON-RPC 2.0               ▲  request / decision files
        ▼                                          │  ~/.kalascan-gateway/approvals/
 upstream MCP server (e.g. flare-vm-mcp over SSH)  └── operator CLI writes decisions
```

### Lifecycle of a `tools/call`

1. The client sends `tools/call {name, arguments}`.
2. The gateway checks the session quarantine (a tool whose descriptor was
   blocked by `tools/list` is denied here), then evaluates the policy.
3. `deny` → the client gets `isError: true` with the reason; nothing is
   forwarded.
4. `approval` → the gateway writes a request, prints the request id to
   stderr, waits up to `approval.wait_seconds` and consumes a decision written
   by the operator. Timeout, expiry, denial or cancellation all end the call
   without forwarding it.
5. `allow` (or an approved call) → a `tool_call` audit record is written
   **before** forwarding (so a failed audit write stops the call while
   `audit.fail_closed` is on), then the original request is forwarded
   unchanged.
6. The upstream response returns by id. Its text is scanned; with
   `prompt_injection.on_tool_result: "block"` a finding at or above
   `block_at` replaces it with an `isError` result. A `tool_result` audit
   record carries duration, outcome and a redacted preview.

`tools/list` stays in the client's order. `prompt_injection.on_tools_list:
"block"` removes only flagged tools; `"flag"` leaves the list untouched and
records the findings. Calling a quarantined tool after a blocking list is
denied.

## Quickstart

### Install

```bash
# from the repository root; runtime dependencies are none
python3 -m pip install -e gateway
kalascan-gateway --version
```

Without installing, run `python3 -m kalascan_gateway ...` from `gateway/`
(or with `PYTHONPATH=gateway`).

### Guard flare-vm-mcp

The example files in `gateway/examples/` wire the gateway in front of
`flare-vm-mcp`'s SSH stdio server:

| File | Purpose |
|---|---|
| `flare-vm-mcp.upstream.mcp.json` | the original MCP server definition (same shape as `flare-vm-mcp/host/mcp-config.example.json`); edit the host/user/key placeholders |
| `flare-vm-mcp.policy.json` | an example overlay on the `flare-vm-mcp` preset: execute tier still operator-gated, longer approval TTL, suspicious `tools/list` descriptors blocked |
| `flare-vm-mcp.client.mcp.json` | what the MCP client launches instead of the server: `kalascan-gateway run --config ... --server flare-vm-tools` |

1. Copy the upstream config and fill in the host, user, key path and VM
   paths. Keep it outside the client config so the gateway reads the server
   definition, not its own launch line.
2. Install the gateway (`pip install -e gateway`) and adjust the absolute
   paths in `flare-vm-mcp.client.mcp.json`; copy that entry into your MCP
   client config (`.mcp.json`, `claude_desktop_config.json`, ...).
3. When the agent calls an execute-tier tool, the client call blocks and the
   gateway logs:

   ```
   [kalascan-gateway] WARNING approval required: apr-1a2b3c4d5e6f7a8b tool=run_command
   tier=execute; operator: kalascan-gateway approve --dir /path/to/approvals apr-1a2b3c4d5e6f7a8b
   ```

4. In a separate terminal:

   ```bash
   kalascan-gateway approvals --dir /path/to/approvals
   kalascan-gateway approve --dir /path/to/approvals apr-1a2b3c4d5e6f7a8b
   ```

   The CLI shows the server, tool, tier/risk, reason, redacted arguments,
   action digest and expiry, then asks `Approve this exact action? [y/N]`.
   `y`/`yes` allows, anything else records a denial; `--deny` skips the
   prompt. A decision can also carry `--reason "..."`.
5. Verify the audit trail:

   ```bash
   kalascan-gateway audit-verify /path/to/flare-audit.jsonl
   kalascan-gateway audit-verify /path/to/flare-audit.jsonl --json
   ```

The `flare-vm-mcp` preset maps all 43 tools of flare-vm-mcp v1: 19 `read`
and 6 `analyze` tools are allowed; all 18 `execute` tools — `run_command`,
`gui_launch`, the GUI input tools, `procmon_start`/`procmon_stop`,
`tshark_start`/`tshark_stop`, `frida_run`, `x64dbg_open`, `cdb_debug`,
`dump_process` — need an operator approval. An unlisted tool is denied.

> **Layering with flare-vm-mcp's own policy.** The gateway does not change
> tool arguments and does not mint flare-vm-mcp's approval token. For an
> execute call to succeed end to end, the VM-side policy
> (`C:\MCP\policy.json`, schema in `flare-vm-mcp/vm/policy.example.json`) must
> be at `tier: execute` (and `allow_exec: true` for `run_command`/`gui_launch`),
> and the upstream server must accept the call: either the caller supplies
> `confirm=true` plus an operator token as flare-vm-mcp documents, or the
> VM-side policy is set to `approval_mode: "confirm"` and the gateway's
> out-of-band approval is the human step. The gateway gate is an additional
> layer; it never replaces a control the upstream still enforces.

### Guard any other stdio server

```bash
kalascan-gateway run \
  --config ~/.config/my-mcp/mcp.json --server my-server \
  --preset generic \
  --policy ./my-policy.json \
  --audit ~/.kalascan-gateway/audit.jsonl \
  --approval-dir ~/.kalascan-gateway/approvals
```

`generic` requires approval for every tool; add `"allow": ["read_*"]` or
`tools` entries in a policy overlay to let read-only tools through, or use
`--preset default` and list every tool you want in the policy. A server can
also be given directly:

```bash
kalascan-gateway run --preset generic \
  --command python3 --arg /srv/mcp/server.py --arg=--transport --arg=stdio
```

Arguments that start with `-` use the `--arg=--flag` form so argparse does
not read them as gateway options. `--env KEY=VALUE` adds an environment
variable for `--command`.

To try the flow without a real server, the test suite drives the gateway
against `gateway/tests/fake_mcp_server.py`:

```bash
python3 -m venv gateway/.venv
gateway/.venv/bin/python -m pip install -r gateway/requirements-dev.txt
gateway/.venv/bin/python -m pytest gateway
```

## Policy

Policy files are JSON layered over a preset:

```bash
kalascan-gateway run --preset flare-vm-mcp --policy my-policy.json ...
```

A policy file may set `"extends": "flare-vm-mcp"` (built-in name or a JSON
path relative to the policy file); the `--preset` value is then the base for
a file without `extends`. The default preset is always merged first, so a
partial file only states what it changes.

Precedence for one tool name, first match wins:

1. a `deny` glob — hard deny, overrides everything below;
2. an explicit `tools[<name>].action`;
3. an explicit `tools[<name>].tier` mapped through `tiers`;
4. an `allow` glob;
5. `default_action`.

Globs are `fnmatch` patterns on the tool name (`run_*`, `delete_*`). A `deny`
glob overrides an allow entry and a tier; an explicit `action` overrides a
tier and an allow glob; an explicit tier overrides an allow glob.

### Presets

| Preset | Behaviour |
|---|---|
| `default` | Fail-closed baseline: only tools given a tier/action or matched by an allow glob are callable; everything else is denied. |
| `generic` | Every tool requires operator approval (`default_action: approval`); narrow it with a policy overlay. |
| `flare-vm-mcp` | The 43 flare-vm-mcp tools by tier: read/analyze allowed, every execute-tier tool requires approval. |

Built-in presets live in `kalascan_gateway/presets/*.json`. `--preset` also
accepts a preset JSON path.

### Fields

| Field | Meaning |
|---|---|
| `version` | `1` |
| `preset`, `description` | labels for the audit record; no behaviour |
| `extends` | base preset name/path (only in a preset or policy file) |
| `default_action` | `allow`, `deny` or `approval` when nothing matches |
| `tiers` | `{tier: action}`, e.g. `{"read": "allow", "execute": "approval"}` |
| `tier_risk` | `{tier: risk}`, e.g. `{"read": "low", "execute": "high"}` (audit only) |
| `allow`, `deny` | arrays of tool-name globs |
| `tools.<name>` | `{tier, action, note}`; `note` appears in the audit reason and on the approval screen |
| `approval.mode` | `wait` (block for an operator) or `deny` (fail immediately) |
| `approval.ttl_seconds` | how long a request stays valid (default 120; flare preset 300) |
| `approval.wait_seconds` | how long the gateway waits for a decision (default 45; flare preset 60) |
| `approval.dir` | approval state directory, or `null` for `~/.kalascan-gateway/approvals` |
| `approval.key_env` | environment variable holding the HMAC key (default `KALASCAN_GATEWAY_APPROVAL_KEY`) |
| `audit.enabled` | write audit records (default `true`) |
| `audit.path` | JSONL path, or `null` for `~/.kalascan-gateway/audit.jsonl` |
| `audit.hash_chain` | add `prev_hash`/`hash` (default `true`) |
| `audit.max_argument_chars` | cap on serialized redacted arguments (default 2048); larger arguments become `{_truncated, redacted_bytes, preview}` |
| `audit.max_result_chars` | cap on the result summary preview (default 512) |
| `audit.fail_closed` | refuse to start / stop a call when the audit log cannot be written (default `true`) |
| `audit.fsync` | fsync each record (default `true`; tests turn it off for speed) |
| `prompt_injection.enabled` | scan descriptors and results (default `true`) |
| `prompt_injection.on_tools_list` | `flag` or `block` (default `flag`) |
| `prompt_injection.on_tool_result` | `flag` or `block` (default `flag`) |
| `prompt_injection.block_at` | minimum severity that blocks: `low`, `medium`, `high` (default `high`) |
| `prompt_injection.max_scan_chars` | scan at most this many characters per text (default 262144) |
| `prompt_injection.extra_patterns` | `[{id, severity, category, regex, description}]`; a custom pattern replaces a built-in one with the same id |
| `limits.max_message_bytes` | client → gateway message size (default 4 MiB) |
| `limits.max_upstream_message_bytes` | upstream → gateway message size (default 32 MiB) |

`kalascan-gateway run` overrides `--audit`, `--approval-dir`,
`--approval-wait` and `--approval-ttl` on top of the merged policy.

## Approval (out of band)

State layout under the approval directory (mode `0700`; files `0600`):

```
approvals/
  requests/<id>.json      pending; written atomically by the gateway
  decisions/<id>.json     written by `approve`; consumed by the gateway
  consumed/<id>.json      decision after it was used
  resolved/<id>.json      request + resolution (allow/deny/timeout/expired/cancelled)
  rejected/<id>.<ms>.json invalid decision files that were ignored
```

`<id>` is `apr-` plus 16 random hex characters. The request stores the
server, tool, tier, risk, policy reason, a **redacted** argument preview,
timestamps, and `action_sha256 = SHA-256(canonical_json({server, tool,
arguments}))` over the exact arguments. The operator screen shows the
redacted preview and the digest; approving binds the exact call, so a
different command, path or argument needs a new approval. The unredacted
arguments are never written to the approval directory.

Security properties:

- **Not from the model.** Approval is a file written by a separate CLI after
  a human confirms on stdin. Tool arguments, `confirm=true`, or an MCP
  response cannot approve a call.
- **One use.** The gateway claims a decision by atomically renaming it to
  `consumed/` before forwarding. Replaying the same call creates a new
  request id and blocks again; an old decision does not match the new id.
- **Expiry.** A decision after `expires_ts`, or a wait past it, is refused.
- **Exact action binding.** A decision whose `action_sha256` differs from
  the request is rejected and quarantined; the operator can decide again.
- **HMAC (optional).** Set `KALASCAN_GATEWAY_APPROVAL_KEY` (or
  `approval.key_env`) in both the gateway environment and the operator's
  shell. Decisions are then signed with HMAC-SHA256 over every field except
  `hmac`; unsigned or wrongly signed decisions are rejected and quarantined.
  If the gateway has no key, a signed decision is rejected too (mismatched
  configuration is not silently accepted).
- **Cancellation.** A client `notifications/cancelled` for a call waiting on
  approval resolves it as cancelled; no response is sent for the cancelled
  request (JSON-RPC cancellation semantics) and the call is not forwarded.

`audit.fail_closed` makes an unavailable audit log fatal before the call is
forwarded: at startup the gateway exits 2; during a call the client gets an
error and the upstream never sees it. If the approval-request audit write
fails, the pending request is abandoned. For an already-executed call a
failed `tool_result` write is logged, but its side effect cannot be undone.

Operator commands return 0 when a decision was recorded, 1 only from
`audit-verify` on an invalid chain, and 2 for usage/config/expired/unknown
request errors.

## Audit

Records are compact JSON, one per line. `gateway_start` and `gateway_stop`
frame a session. With `hash_chain` on, each record has `seq`, `prev_hash`
(64 zeros for the first) and `hash = sha256(prev_hash + "\n" +
canonical_json(record without hash))`. `audit-verify` recomputes the chain
and reports the first broken line.

| Event | When | Notable fields |
|---|---|---|
| `gateway_start` | session start | `server`, `command_program`, `command_arg_count`, `policy`, `pid` |
| `tool_call` | before forwarding an allowed/approved call; final record for a blocked one | `tool`, `tier`, `risk`, `request_id`, `decision`, `policy_reason`, `policy_matched`, redacted `args`, `approval_id`; blocked calls add `outcome`, `duration_ms`; allowed calls have `status: "forwarding"` |
| `tool_result` | upstream answered a forwarded call | `tool`, `request_id`, `decision`, `duration_ms`, `outcome` (`ok`/`error`/`blocked_injection`/`upstream_unavailable`/`audit_unavailable`), redacted `result_summary`, `injection_flagged`, `injection_blocked` |
| `tools_list` | after inspecting a list | `tool_count`, `tools_returned`, `flagged_tools`, `blocked_tools`, `injection_flagged`, `duration_ms`, `outcome` |
| `approval_request` | request created | `approval_id`, `tool`, `tier`, `risk`, redacted `args`, `reason`, `expires_at` |
| `approval_decision` | operator decision consumed (or timeout/expiry/cancel) | `approval_id`, `decision` (`allow`/`deny`/`timeout`/`expired`/`cancelled`), `reason`, `operator_reason`, `invalid_attempts`, `expires_at` |
| `prompt_injection` | findings in a list descriptor or result | `stage` (`tools_list`/`tool_result`), `action` (`flag`/`block`), `findings` (id, severity, category, field, tool, redacted snippet), `flagged_tools`, `blocked_tools`, `block_at` |
| `message_rejected` | malformed/oversized/unsupported client message | `reason`, `code`, `request_id`, `max_message_bytes` |
| `upstream_error` | upstream EOF or oversized message | `stage`, `message` |
| `gateway_stop` | session end | `reason`, `duration_ms`, `counters` |

For an allowed call the decision record is written first and the result
record second (`request_id`/`tool` correlate them); a blocked call has only a
`tool_call` record with `decision`, `outcome` and `duration_ms`. Arguments
are redacted by key (`password`, `token`, `api_key`, `authorization`, ...;
all values under `env`, `environment`, `headers`, `cookies`, `credentials`)
and by value (PEM blocks, URL credentials, `Bearer`/`Basic`, GitHub/AWS/
OpenAI/Slack/Google/GitLab tokens, JWTs, `key=value`, `--token value`).
Result summaries hold structural metadata and a redacted, truncated preview;
full tool output is not written. Injection findings include a short redacted
snippet as evidence.

Limits: a client message over `limits.max_message_bytes` is drained and
rejected with JSON-RPC `-32600` (id `null` because the line is not parsed) and
the session continues. An upstream message over
`limits.max_upstream_message_bytes` ends the session: pending requests get
`-32603` errors and the gateway exits. Upstream non-JSON lines are forwarded
unchanged with a stderr warning.

The hash chain detects edits and deletions in the middle of a file; it does
not stop someone who can rewrite the whole file and recompute it. Anchor
`last_hash` (printed by `audit-verify`) somewhere else if that matters. A
resumed audit file continues from its last record; a corrupt tail or an
unhashed file refuses to be extended.

## Prompt-injection detection

Scanned text:

- `tools/list`: each descriptor's `description`, its `inputSchema` and
  `outputSchema` string values (tool/property names are identifiers and are
  skipped), from `tools/list`.
- `tools/call` results: `content[*].text`, `content[*].resource.text`,
  `structuredContent` strings, and JSON-RPC `error.message`/`error.data`.
  Image/audio base64 data is not decoded or scanned.
- Text is capped at `max_scan_chars`; findings per field are capped at 40.

Built-in signatures live in `kalascan_gateway/data/injection_patterns.json`
and cover instruction override, new instruction blocks, system-prompt
exfiltration, concealment from the user, exfiltration to a URL, credential
exfiltration, credential-path access, download-and-execute, encoded
execute, jailbreak role, safety/approval bypass, operator override, tool
shadowing, secret-file read directives and external instruction fetch.
Hidden Unicode is checked separately: tag characters (high), bidi controls
(medium) and zero-width characters (low).

`block_at` sets the blocking threshold; `block` mode applies it:

- `on_tools_list: "block"` + at least one finding at/above `block_at` →
  flagged tools are removed from the list and quarantined. A later
  `tools/call` for a quarantined name is denied (`decision:
  "blocked_injection"`) without forwarding. Quarantine lasts for the
  session; it requires the client to have called `tools/list` first.
- `on_tool_result: "block"` + a finding at/above `block_at` → the result (or
  upstream error) is replaced by an `isError` text naming the pattern ids;
  the original text is not delivered to the model.
- `flag` mode records the findings and passes the descriptor/result through
  unchanged. This is the default: security-analysis tools legitimately
  return sample strings and notes that read like injections, and blocking
  them by default would break analysis. Set `on_tools_list` /
  `on_tool_result` to `block` for a stricter deployment.

This is a heuristic, not a guarantee. Paraphrased or split payloads,
base64-encoded text, image content, text past `max_scan_chars`, and
instructions delivered outside `tools/list`/`tools/call` text are not
caught. False positives are possible; review audit findings before treating
a flag as malicious.

## MCP configs read by `--config`

JSON configs in the shapes KalaScan's static audit reads:

- `mcpServers` (Claude Desktop, Claude Code `.mcp.json`, Cursor, Windsurf,
  Cline);
- `servers` (VS Code `.vscode/mcp.json`, `type: "stdio"`);
- `mcp` (OpenCode: `type: "local"` with a command array or `"remote"`);
- `mcp_servers` (snake_case variants);
- `projects.<path>.mcpServers` (`.claude.json`; pass `--project-dir` to pick
  which project's servers are preferred, otherwise all are included);
- `server.mcp_config` (MCP bundle manifests).

`${VAR}` and `${env:VAR}` expand from the environment; `${workspaceFolder}`
from `--project-dir` (default: the config's directory); `${userHome}` from
the home directory. An unset variable is an error. The server's `env` is
merged over the gateway's environment and passed to the child; values are
never logged. A relative `cwd` resolves against the config's directory.
Disabled servers are skipped for auto-selection and refused when named.
`--server` is optional when the config defines exactly one server.

Only stdio is proxied. A server with `url`, `type: "http"`, `"sse"` or
`"remote"` is rejected with a clear error instead of being bypassed. TOML
configs (Codex `config.toml`) and YAML are not parsed; use `--command`.

## CLI

```
kalascan-gateway run       [--config PATH] [--server NAME] [--project-dir PATH]
                           [--command PROGRAM] [--arg=ARG ...] [--env KEY=VALUE ...]
                           [--cwd PATH] [--name NAME]
                           [--preset NAME] [--policy PATH]
                           [--audit PATH] [--approval-dir PATH]
                           [--approval-wait SECONDS] [--approval-ttl SECONDS] [-v]
kalascan-gateway approvals [--dir PATH] [--json]
kalascan-gateway approve   REQUEST_ID [--dir PATH] [--key-env NAME] [--reason TEXT] [--deny]
kalascan-gateway audit-verify PATH [--json]
```

`run` writes JSON-RPC only to stdout; logs, warnings, errors and the operator
request hint go to stderr (`-v` adds detail). Defaults for `--audit` and
`--approval-dir` are under `~/.kalascan-gateway/` (override the base with
`KALASCAN_GATEWAY_STATE_DIR`).

## Tests and CI

`gateway/tests/` drives a fake MCP server subprocess for the end-to-end
flows: initialize, list, allow/deny, approval allow/deny/timeout/cancel,
replay, forged and tampered decisions, HMAC, redaction, truncation, message
limits, prompt-injection flag/block on descriptors and results, audit
fail-closed, config-file launch, and the bidirectional protocol bridge
(notifications and a server→client `roots/list` request). Unit tests cover
config parsing, policy precedence/validation, redaction, injection
signatures, the audit hash chain and the approval state machine.

```bash
python3 -m venv gateway/.venv
gateway/.venv/bin/python -m pip install -r gateway/requirements-dev.txt
gateway/.venv/bin/python -m pytest gateway
```

The `gateway` job in `.github/workflows/ci.yml` runs the same suite on
Ubuntu, then installs the package and checks `kalascan-gateway --version`.

## Limits and threat model

What the gateway is meant to stop: a prompt-injected model calling a risky
tool over this MCP connection without a human decision, calling a tool the
policy denies, or silently consuming injection text in a descriptor/result.
The operator is assumed to be a human at a terminal (or an automation that
the operator controls), and the agent is assumed not to have arbitrary shell
or file-write access on the gateway host.

It does **not** protect against:

- **An agent with host shell/file access.** Such an agent can run
  `kalascan-gateway approve`, write a decision file, or edit the audit log.
  Use HMAC with a key the agent's environment does not contain, and ideally
  run the gateway and operator under a different OS user or container; the
  human approval step still means the agent alone cannot answer the prompt.
- **A malicious or compromised upstream server.** The gateway does not
  sandbox the server; it runs with the caller's privileges and can still do
  whatever its own code does. Policy and approval only decide whether a call
  is forwarded.
- **Other MCP servers or direct network/tool access.** Only calls on this
  proxy session are gated.
- **Data exfiltration through an allowed tool.** An allowed `read_*` tool
  returns data; the gateway does not add a DLP layer. Prompt-injection
  findings in results are flagged by default, not blocked by default.
- **Prompt-injection perfection.** The detector is pattern-based and
  documented as heuristic; obfuscation and novel phrasing can evade it.
- **Redaction perfection.** Redaction is best effort on known key names and
  token shapes; a secret in an unknown shape can reach the audit log. Keep
  the audit file private, and prefer credential helpers over passing secrets
  as tool arguments.
- **A full audit rewrite.** The hash chain detects local edits, not an
  attacker who rewrites the entire file; anchor the last hash elsewhere.
- **Upstream policy.** The gateway does not replace flare-vm-mcp's own
  tier/confirm/token policy (see the layering note above), does not mint
  its tokens, and does not modify arguments.

Other prototype limits:

- Python >= 3.10; no runtime dependencies, but not bundled in the Rust
  binary or release artifacts (`pip install -e gateway` from the checkout).
  CI runs the gateway tests on Linux only; paths, `chmod` and signals are
  guarded for POSIX/Windows, but Windows and macOS runs are not part of the
  CI matrix.
- stdio transport only; remote MCP (HTTP/SSE/WebSocket) is not proxied.
- JSON configs only; TOML/YAML configs need `--command`.
- `tools/call` requests run in threads so approval waits do not block other
  traffic; there is no queue bound or rate limit, so a client can open many
  simultaneous approval requests. Resolved/consumed approval files are not
  pruned automatically.
- A missing `tools/list` before `tools/call` means a poisoned descriptor is
  not known to the gateway; policy still applies, but descriptor
  quarantine does not. A client that caches a list across gateway restarts
  also bypasses the per-session quarantine (calls still hit the policy).
- The operator sees a redacted/truncated argument preview and the exact
  action digest, not raw secret values; approval is bound to the digest.
  Approval state is local to one machine; there is no remote operator UI or
  push notification.
- `tools/list` blocking removes flagged tools but does not rewrite the
  remaining descriptors; a client could call a quarantined name anyway and
  is denied at `tools/call`.
- `tools/list` pagination (`nextCursor`) is passed through but not followed:
  only the page the client asks for is scanned and quarantined. Only
  `tools/list` text and `tools/call` result/error text are scanned;
  `resources/read`, prompt content, sampling messages and tool arguments are
  not prompt-injection scanned (arguments are redacted, not classified).
- JSON-RPC batches are rejected, and non-JSON stdout from upstream is
  forwarded unchanged (with a warning) rather than repaired.
- No built-in OS sandbox, network filtering, or per-tool argument schema
  validation; the upstream server validates its own inputs.

## Files

```
gateway/
├── kalascan_gateway/
│   ├── proxy.py          # MCP stdio bridge, gating, quarantine, limits
│   ├── policy.py         # presets, merge, validation, allow/deny/approval
│   ├── approval.py       # out-of-band requests/decisions, HMAC, expiry
│   ├── audit.py          # JSONL writer, hash chain, verifier
│   ├── injection.py      # descriptor/result detection, hidden Unicode
│   ├── redact.py         # secret redaction and size caps
│   ├── config.py         # MCP config readers and server spec
│   ├── cli.py            # run, approvals, approve, audit-verify
│   ├── data/injection_patterns.json
│   └── presets/{default,generic,flare-vm-mcp}.json
├── examples/             # flare-vm-mcp client/upstream configs + policy overlay
├── tests/                # pytest suite + fake_mcp_server.py + test MCP client
├── pyproject.toml
├── requirements-dev.txt
└── README.md
```

## Relation to KalaScan's static audit

`kalascan agent` answers "what does this agent's MCP surface look like and
what is risky in it" without running anything: unpinned launchers, remote
servers, literal secrets, auto-approved tools, poisoned descriptors and
over-broad permissions. The gateway answers "what is this agent doing right
now": it enforces a policy, blocks risky calls on a human, records what was
asked and what happened, and checks the text that flows back. Run the static
audit to choose the policy, then run the gateway to enforce it.

## License

Same as the repository: GPL-3.0-only. See `../LICENSE`.
