# Hunting and SOC exports

KalaScan can turn one scan into hunting material for a SOC: Sigma rules,
Suricata rules, and KQL, SPL and EQL queries. They are built from the same
`ScanResult` as the other reports: `rule_matches` (rule name, severity, file
and line, matched line), `iocs` (URLs, IPs, sandbox hosts), `ttp` / ATT&CK
mappings, `repo_url`, scan `id`, `timestamp`, `risk_score` and `warnings`.

The exports are **hunting aids, not tuned detections**. Review the log
sources, table names, time ranges and thresholds before deploying them. They
never execute or contact anything.

## Formats

| `--format` | Document | Server content-type | Server filename |
|---|---|---|---|
| `sigma` | Multi-document Sigma YAML (`---` between rules) | `application/yaml; charset=utf-8` | `report.yml` |
| `suricata` | Suricata `alert` rules, one per validated indicator | `text/plain; charset=utf-8` | `report.rules` |
| `kql` | KQL query blocks for Microsoft Defender / Sentinel | `text/plain; charset=utf-8` | `report.kql` |
| `spl` | Splunk SPL search blocks | `text/plain; charset=utf-8` | `report.spl` |
| `eql` | Elastic EQL query blocks | `text/plain; charset=utf-8` | `report.eql` |

All five are accepted by `scan --format` (case-insensitive), by
`format = "..."` in `kalascan.toml`, and by
`GET /api/report/{id}/{format}` on the server. The server sends a
`content-disposition: attachment` filename for the hunting formats.

```sh
kalascan scan ./suspicious --format sigma -o hunt.yml
kalascan scan ./suspicious --format suricata -o hunt.rules
kalascan scan ./suspicious --format kql > hunt.kql
kalascan scan ./suspicious --format spl > hunt.spl
kalascan scan ./suspicious --format eql > hunt.eql

curl -H "Authorization: Bearer $KALASCAN_TOKEN" \
  "http://127.0.0.1:3000/api/report/$SCAN_ID/sigma" -o hunt.yml
```

## What each format contains

Every document starts with comment lines naming the scan: scan id, target,
timestamp, risk score, finding/IOC/ATT&CK counts, and one `Warning:` line per
entry in `warnings`. `ScanResult.duration_ms` and the current clock are not
included, so one `ScanResult` always produces byte-identical output.

### `sigma`

- **Indicator rules** — one per validated IP, host name or http(s) URL:
  - IP: `logsource: {category: network, service: connection}`, selection
    `destination.ip`.
  - Host / sandbox host: `logsource: {category: network, service: dns}`,
    selection `dns.question.name`.
  - URL: `logsource: {category: proxy}`, selection `cs-host` and
    `c-uri|contains` (the path and query).
  - `level` is the highest severity of findings whose matched line mentions
    the indicator; without one it falls back to the scan's risk level.
  - `tags` are `attack.tXXXX` / `attack.<tactic>` for the linked findings'
    ATT&CK techniques, when there are any.
- **Finding rules** — one per rule name (up to 50 per export), grouped by the
  rule name without its value. `logsource: {category: process_creation}` and
  `detection.keywords` hold the matched source lines (up to 6 per rule,
  160 characters each); the rule name is the fallback when a finding has no
  context. `level` is the highest severity of that rule's findings.
- Ids are deterministic UUIDs derived from the scan id and the rule key, so
  re-exporting the same scan keeps the same ids. `date` is included only when
  `timestamp` starts with a valid `YYYY-MM-DD` date.

### `suricata`

- One `alert` rule per validated indicator:
  - IP: `alert ip any any -> <ip> any`.
  - Host / sandbox host: `alert dns ...` with `dns.query; content:"..."; nocase;`.
  - URL: `alert http ...` with `http.host` and, when present, `http.uri`.
- `sid` is local-range and deterministic per scan and indicator
  (`3,000,000 + hash(scan id, indicator) mod 1,000,000,000`, probing upward
  on collision so every rule in an export has a unique SID); `rev:1`.
- `metadata:` carries `kalascan_scan`, `kalascan_risk`, a date token when
  available, and the first linked finding rule id / MITRE technique.
- A scan with no validated network indicator emits only the header and a
  comment saying so; no rule is invented.

### `kql`

Self-contained blocks (each can be run on its own):

1. `let kalascan_ips / kalascan_domains / kalascan_urls = dynamic([...]);`
   and a `DeviceNetworkEvents` query joining those lists.
2. `let kalascan_domains ...;` and a `DnsEvents` query, when domains exist.
3. `let kalascan_finding_keywords = dynamic([...]);` and a
   `DeviceProcessEvents` query on `ProcessCommandLine`, from the finding
   keywords (up to 20), when any exist.

### `spl`

- Indicator search: `index=* earliest=-30d` followed by
  `| search ("..." OR ...)` and a `stats` summary. Up to 100 terms; a comment
  says when the list was truncated.
- Finding-keyword search: the same shape over the matched source lines.
- A scan with neither indicators nor findings emits a harmless
  `| makeresults | ... | where isnull(...)` search so the file stays a valid
  search instead of an empty document. Comments use Splunk's
  ```` ```comment``` ```` syntax.

### `eql`

- One standalone query per validated indicator:
  `network where destination.ip == "..."`,
  `dns where dns.question.name == "..."`, or
  `network where url.full == "..."`.
- One `process where process.command_line : ("*..."*)` query (OR-ed patterns)
  for the finding keywords.

## Input validation and escaping

All finding fields, IOC values, file paths, rule names, warnings and the repo
URL come from scanned (untrusted) code or stored results. Each format treats
them as hostile:

- **Hosts and IPs are validated before use.** An IP must parse as IPv4/IPv6;
  a host must be at most 253 bytes of DNS characters (`a-z`, `0-9`, `-`, `_`
  and dots), with no empty label and no label starting or ending with `-`.
  URLs must parse as `http` or `https`; the host from the parsed URL is used
  for rules. Anything that fails is dropped, not quoted.
- **YAML (Sigma)**: every data field is a double-quoted scalar; `\` and `"`
  are escaped and everything outside printable ASCII becomes `\uXXXX` /
  `\UXXXXXXXX`. Values cannot end a scalar or start a new YAML document.
- **Suricata**: `msg` escapes `\`, `"` and `;`; `content` hex-escapes every
  byte outside a safe printable set as `|XX|` (so `"`, `;`, `\`, `|` and
  control/newline bytes cannot add options). Metadata values are reduced to
  `[A-Za-z0-9._-]` tokens; IPs in the rule header are parsed addresses.
- **KQL / EQL / SPL**: values are double-quoted with `\` and `"` escaped;
  control characters and line breaks are replaced with spaces. Splunk
  backticks become `'` so a value cannot close a triple-backtick comment, and
  EQL keyword patterns drop `*`, `?`, `\` and quotes before being wrapped in
  `*...*`.
- **Header/comment text** (scan id, target, warnings) is reduced to one line
  before the comment prefix is added, so a newline in a repo URL cannot start
  a new rule or query.

Outputs are deterministic: findings are ordered by severity, file, line,
rule and context; indicators by kind and value; keyword lists are sorted and
deduplicated. Reversing `rule_matches` or `iocs` produces the same output,
and an empty `ScanResult` (no findings, no IOCs, no TTP) produces a
header-only document without panicking.

## Limits and caveats

- Sigma finding rules are capped at 50 (with a comment naming the remainder),
  keywords at 6 per rule (160 characters each); KQL/SPL/EQL keywords at 20
  (120 characters each); SPL indicator terms at 100. The full lists remain in
  the scan JSON.
- Sigma `keywords` and Splunk `| search`/EQL wildcard patterns still treat
  their own wildcard characters specially; an IOC or context containing `*`
  or `?` can broaden a match. It cannot break out of the value.
- Field names in `kql`, `spl` and `eql` follow Microsoft Defender/Sentinel and
  Elastic ECS examples; map them to your own schemas before running.
- Matched source lines are included as keywords, as they are in the Markdown
  and CSV reports. A finding whose line contains a secret can therefore carry
  that text into this export; handle the files with the same care as a scan
  report.
- Sigma `date` is omitted when `timestamp` does not start with a valid
  calendar date. `osv`/`stix` timestamp conversion is not involved here, so
  these formats cannot fail on a scan timestamp.
- Unit tests for escaping, injection attempts, empty scans, no-IOC scans and
  determinism live in `src/export/hunting.rs`; end-to-end CLI checks are in
  `tests/hunting.rs`.
