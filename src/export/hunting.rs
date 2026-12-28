//! Hunting / SOC exports from one scan: Sigma rules, Suricata rules, KQL,
//! SPL and EQL queries.
//!
//! Every string that comes from scanned code (file paths, contexts, rule
//! names, IOC values, warnings) is attacker-controlled. Each format escapes
//! its strings with a format-specific escaper, and free-form header and
//! description text goes through `one_line`, so a value can never close a
//! string or a comment, start a new rule, or add executable syntax. Output
//! depends only on the `ScanResult`: no clock, no randomness, no map
//! iteration order.

use crate::attack::AttackTechnique;
use crate::{RuleMatch, ScanResult};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Findings converted into their own Sigma rule; more only bloat the export.
const MAX_FINDING_RULES: usize = 50;
/// Keywords taken from one finding's matched lines.
const MAX_KEYWORDS_PER_RULE: usize = 6;
/// Longest keyword taken from a matched line.
const MAX_KEYWORD_CHARS: usize = 160;
/// Longest IOC value placed in a query or rule.
const MAX_IOC_CHARS: usize = 400;
/// Indicators listed in one SPL search; Splunk has a query length limit.
const MAX_SPL_TERMS: usize = 100;
/// Finding keywords listed in one KQL / SPL / EQL query.
const MAX_QUERY_KEYWORDS: usize = 20;
/// Local Suricata SIDs (1,000,000 and up are reserved for local rules).
const SID_BASE: u64 = 3_000_000;
const SID_SPAN: u64 = 1_000_000_000;

// ── Small shared helpers ─────────────────────────────────────────────────

/// Attacker text reduced to one line: control characters and Unicode line
/// separators become spaces, and the result is capped at `max_chars`.
fn one_line(value: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(value.len().min(max_chars * 4));
    for (i, c) in value.chars().enumerate() {
        if i >= max_chars {
            break;
        }
        let c = if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
            ' '
        } else {
            c
        };
        out.push(c);
    }
    out.trim().to_string()
}

/// SHA-256 of a string, first 64 bits: the basis of deterministic ids.
fn hash64(value: &str) -> u64 {
    let digest = Sha256::digest(value.as_bytes());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(bytes)
}

/// A UUID that is stable for `(scope, key)`, so the same scan always gets
/// the same Sigma rule ids. Layout follows STIX ids: SHA-256 in UUIDv4
/// shape, which Sigma accepts as an id.
fn deterministic_uuid(scope: &str, key: &str) -> String {
    let digest = Sha256::digest(format!("{scope}\0{key}"));
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_random_bytes(bytes)
        .into_uuid()
        .to_string()
}

/// `YYYY-MM-DD` from the scan timestamp, when it has one. Sigma's `date`
/// field takes that shape; a stored scan with another timestamp simply
/// gets no `date` line instead of a broken one.
fn scan_date(result: &ScanResult) -> Option<String> {
    let date = result.timestamp.get(..10)?;
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let number = |range: std::ops::Range<usize>| date.get(range)?.parse::<u32>().ok();
    let year = number(0..4)?;
    let month = u8::try_from(number(5..7)?)
        .ok()
        .and_then(|m| time::Month::try_from(m).ok())?;
    let day = u8::try_from(number(8..10)?).ok()?;
    time::Date::from_calendar_date(year as i32, month, day).ok()?;
    Some(date.to_string())
}

/// Severity of an indicator rule when no finding mentions it: the scan's
/// own risk level, as a conservative guess.
fn risk_level(result: &ScanResult) -> &'static str {
    match super::risk_score_to_level(result.risk_score) {
        "danger" => "high",
        "warning" => "medium",
        _ => "low",
    }
}

/// Header lines every format carries as comments. Values are attacker text,
/// so each is reduced to one line before a comment prefix is added.
fn scan_headlines(result: &ScanResult) -> Vec<String> {
    let techniques = observed_techniques(result);
    let ids: Vec<String> = techniques
        .iter()
        .map(|t| one_line(&t.id, 32))
        .filter(|id| !id.is_empty())
        .collect();
    let mut lines = vec![
        format!("KalaScan scan {}", one_line(&result.id, 120)),
        format!("Target: {}", one_line(&result.repo_url, 300)),
        format!("Timestamp: {}", one_line(&result.timestamp, 60)),
        format!(
            "Risk score: {}/100 ({})",
            result.risk_score,
            super::risk_score_to_level(result.risk_score)
        ),
        format!(
            "Findings: {} | IOCs: {} | ATT&CK: {}",
            result.rule_matches.len(),
            result.iocs.len(),
            if ids.is_empty() {
                "none".to_string()
            } else {
                ids.join(", ")
            }
        ),
    ];
    for warning in &result.warnings {
        lines.push(format!("Warning: {}", one_line(warning, 300)));
    }
    lines
}

/// Every ATT&CK technique the scan reports, through the TTP pass or the
/// finding rule tables, in a deterministic order.
fn observed_techniques(result: &ScanResult) -> Vec<AttackTechnique> {
    let mut by_id: BTreeMap<String, AttackTechnique> = BTreeMap::new();
    if let Some(report) = &result.ttp {
        for technique in &report.techniques {
            by_id
                .entry(technique.id.clone())
                .or_insert_with(|| AttackTechnique {
                    id: technique.id.clone(),
                    name: technique.name.clone(),
                    tactic: technique.tactic.clone(),
                });
        }
    }
    for m in &result.rule_matches {
        for technique in crate::attack::for_finding(&m.matched_pattern) {
            by_id.entry(technique.id.clone()).or_insert(technique);
        }
    }
    by_id.into_values().collect()
}

/// `attack.t1071` and `attack.command_and_control` tags for Sigma.
fn attack_tags<'a>(techniques: impl IntoIterator<Item = &'a AttackTechnique>) -> Vec<String> {
    let mut tags = BTreeSet::new();
    for technique in techniques {
        let id: String = technique
            .id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '.')
            .collect::<String>()
            .to_ascii_lowercase();
        if !id.is_empty() {
            tags.insert(format!("attack.{id}"));
        }
        let tactic = tactic_slug(&technique.tactic);
        if !tactic.is_empty() {
            tags.insert(format!("attack.{tactic}"));
        }
    }
    tags.into_iter().collect()
}

/// `"Command and Control"` -> `"command_and_control"`; only `[a-z0-9_]` can
/// come out, so an unexpected tactic name cannot add YAML syntax.
fn tactic_slug(tactic: &str) -> String {
    let mut slug = String::new();
    for c in tactic.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('_') {
            slug.push('_');
        }
    }
    slug.trim_matches('_').to_string()
}

/// Findings ordered deterministically: severity, file, line, rule, context.
fn sorted_matches(result: &ScanResult) -> Vec<&RuleMatch> {
    let mut matches: Vec<&RuleMatch> = result.rule_matches.iter().collect();
    matches.sort_by(|a, b| {
        super::severity_sort_key(&a.severity)
            .cmp(&super::severity_sort_key(&b.severity))
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line_number.cmp(&b.line_number))
            .then_with(|| a.matched_pattern.cmp(&b.matched_pattern))
            .then_with(|| a.context.cmp(&b.context))
    });
    matches
}

// ── Indicators ───────────────────────────────────────────────────────────
//
// IOC values and hosts are attacker text. Only values that validate as an
// IP address, a host name, or an http(s) URL with a valid host become
// indicators; the rest are dropped.

/// The validated identity of an IOC: an IP, a host name, or a URL with its
/// validated host and path+query.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Indicator {
    Ip(String),
    Host(String),
    Url {
        value: String,
        host: String,
        uri: Option<String>,
    },
}

impl Indicator {
    /// Sort key: IPs, then hosts, then URLs, each by value.
    fn sort_key(&self) -> (u8, String) {
        match self {
            Indicator::Ip(value) => (0, value.clone()),
            Indicator::Host(value) => (1, value.clone()),
            Indicator::Url { value, .. } => (2, value.clone()),
        }
    }

    fn key(&self) -> String {
        let (rank, value) = self.sort_key();
        format!("{rank}\0{value}")
    }

    fn label(&self) -> String {
        match self {
            Indicator::Ip(value) | Indicator::Host(value) => value.clone(),
            Indicator::Url { value, .. } => value.clone(),
        }
    }
}

/// One validated indicator plus the files that referenced it.
struct HuntIndicator {
    indicator: Indicator,
    files: Vec<String>,
}

fn safe_ip(value: &str) -> Option<String> {
    if let Ok(ip) = value.parse::<std::net::Ipv4Addr>() {
        return Some(ip.to_string());
    }
    if let Ok(ip) = value.parse::<std::net::Ipv6Addr>() {
        return Some(ip.to_string());
    }
    None
}

/// A host name safe to put in a rule: DNS characters only, at most 253
/// bytes, no empty label, no label starting or ending with `-`.
fn safe_host(value: &str) -> Option<String> {
    let host = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if safe_ip(&host).is_some() {
        return Some(host);
    }
    let labels: Vec<&str> = host.split('.').collect();
    let valid = labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    });
    valid.then_some(host)
}

/// An http(s) URL as a huntable value: the original (one line, capped) for
/// queries, and its parsed host plus path+query for rules.
fn url_indicator(ioc: &crate::iocs::Ioc) -> Option<Indicator> {
    let raw = one_line(&ioc.value, MAX_IOC_CHARS);
    if raw.is_empty() {
        return None;
    }
    let parsed = url::Url::parse(&ioc.value).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = safe_host(parsed.host_str()?)?;
    let mut path = parsed.path().to_string();
    if let Some(query) = parsed.query() {
        path.push('?');
        path.push_str(query);
    }
    let uri = (path != "/" && !path.is_empty()).then(|| one_line(&path, MAX_IOC_CHARS));
    Some(Indicator::Url {
        value: raw,
        host,
        uri,
    })
}

fn indicator_for_ioc(ioc: &crate::iocs::Ioc) -> Option<Indicator> {
    let kind = ioc.kind.to_ascii_lowercase();
    let host = || safe_host(&ioc.host);
    let indicator = match kind.as_str() {
        "ip" => safe_ip(&ioc.host)
            .or_else(|| safe_ip(&ioc.value))
            .or_else(|| host().and_then(|h| safe_ip(&h)))
            .map(Indicator::Ip)?,
        "url" => match url_indicator(ioc) {
            Some(indicator) => indicator,
            None => Indicator::Host(host()?),
        },
        // `sandbox-host` and anything else: the host name is the indicator.
        _ => Indicator::Host(host().or_else(|| safe_host(&ioc.value))?),
    };
    Some(indicator)
}

/// All IOCs that validate, deduplicated and sorted, with their files.
fn validated_indicators(result: &ScanResult) -> Vec<HuntIndicator> {
    let mut found: BTreeMap<(u8, String), HuntIndicator> = BTreeMap::new();
    for ioc in &result.iocs {
        let Some(indicator) = indicator_for_ioc(ioc) else {
            continue;
        };
        let key = indicator.sort_key();
        found
            .entry(key)
            .and_modify(|existing| existing.files.extend(ioc.files.iter().cloned()))
            .or_insert_with(|| HuntIndicator {
                indicator,
                files: ioc.files.clone(),
            });
    }
    let mut indicators: Vec<HuntIndicator> = found.into_values().collect();
    for item in &mut indicators {
        item.files.sort();
        item.files.dedup();
    }
    indicators
}

/// Strings that identify an indicator inside a finding's matched line.
fn indicator_terms(indicator: &Indicator) -> Vec<String> {
    match indicator {
        Indicator::Ip(value) | Indicator::Host(value) => vec![value.clone()],
        Indicator::Url { value, host, .. } => vec![value.clone(), host.clone()],
    }
}

/// Findings whose matched line mentions the indicator. Used for severity and
/// ATT&CK tags on the indicator's rules; a shared host is not evidence for
/// a specific URL path, so URL rules also accept the host being in the line.
fn linked_matches<'a>(result: &'a ScanResult, indicator: &Indicator) -> Vec<&'a RuleMatch> {
    let terms = indicator_terms(indicator);
    sorted_matches(result)
        .into_iter()
        .filter(|m| {
            let text = crate::baseline::matched_text(&m.context);
            terms
                .iter()
                .any(|term| !term.is_empty() && text.contains(term))
        })
        .collect()
}

fn linked_techniques(result: &ScanResult, indicator: &Indicator) -> Vec<AttackTechnique> {
    let mut by_id: BTreeMap<String, AttackTechnique> = BTreeMap::new();
    for m in linked_matches(result, indicator) {
        for technique in crate::attack::for_finding(&m.matched_pattern) {
            by_id.entry(technique.id.clone()).or_insert(technique);
        }
    }
    by_id.into_values().collect()
}

fn summarize_files(files: &[String], max: usize) -> String {
    if files.is_empty() {
        return "no file recorded".to_string();
    }
    let shown: Vec<String> = files
        .iter()
        .take(max)
        .map(|file| one_line(file, 160))
        .collect();
    let mut out = shown.join(", ");
    if files.len() > max {
        let _ = write!(out, " and {} more", files.len() - max);
    }
    out
}

/// IPs, domains/hosts and URLs for the query formats. A URL's host is also
/// listed with its own kind, so a DNS hunt covers it too.
struct IndicatorLists {
    ips: Vec<String>,
    domains: Vec<String>,
    urls: Vec<String>,
}

fn indicator_lists(indicators: &[HuntIndicator]) -> IndicatorLists {
    let mut lists = IndicatorLists {
        ips: Vec::new(),
        domains: Vec::new(),
        urls: Vec::new(),
    };
    for item in indicators {
        match &item.indicator {
            Indicator::Ip(ip) => lists.ips.push(ip.clone()),
            Indicator::Host(host) => lists.domains.push(host.clone()),
            Indicator::Url { value, host, .. } => {
                lists.urls.push(value.clone());
                if safe_ip(host).is_some() {
                    lists.ips.push(host.clone());
                } else {
                    lists.domains.push(host.clone());
                }
            }
        }
    }
    for list in [&mut lists.ips, &mut lists.domains, &mut lists.urls] {
        list.sort();
        list.dedup();
    }
    lists
}

// ── Findings grouped for Sigma ───────────────────────────────────────────

struct FindingGroup {
    key: String,
    name: String,
    severity: String,
    rule_id: String,
    techniques: Vec<AttackTechnique>,
    files: Vec<String>,
    keywords: Vec<String>,
}

/// One group per rule name (the part before a value the finding carries),
/// with the highest severity, related ATT&CK techniques, files and the
/// matched lines as hunting keywords.
fn finding_groups(result: &ScanResult) -> Vec<FindingGroup> {
    let mut groups: BTreeMap<String, FindingGroup> = BTreeMap::new();
    for m in sorted_matches(result) {
        let base = crate::attack::base_name(&m.matched_pattern);
        let key = if base.is_empty() {
            m.matched_pattern.clone()
        } else {
            base.to_string()
        };
        let group = groups.entry(key.clone()).or_insert_with(|| FindingGroup {
            name: if key.is_empty() {
                "Unnamed finding".to_string()
            } else {
                key.clone()
            },
            key,
            severity: m.severity.clone(),
            rule_id: super::rule_id(&m.matched_pattern),
            techniques: Vec::new(),
            files: Vec::new(),
            keywords: Vec::new(),
        });
        if super::severity_sort_key(&m.severity) < super::severity_sort_key(&group.severity) {
            group.severity = m.severity.clone();
        }
        for technique in crate::attack::for_finding(&m.matched_pattern) {
            if !group.techniques.iter().any(|t| t.id == technique.id) {
                group.techniques.push(technique);
            }
        }
        let location = format!("{}:{}", m.file_path, m.line_number);
        if !group.files.contains(&location) {
            group.files.push(location);
        }
        let text = crate::baseline::matched_text(&m.context);
        if !text.is_empty() {
            group.keywords.push(text);
        }
    }

    let mut groups: Vec<FindingGroup> = groups.into_values().collect();
    for group in &mut groups {
        let mut keywords: Vec<String> = group
            .keywords
            .iter()
            .map(|keyword| one_line(keyword, MAX_KEYWORD_CHARS))
            .filter(|keyword| !keyword.is_empty())
            .collect();
        if keywords.is_empty() {
            // No matched line (hand-made or truncated result): fall back to
            // the rule name so the rule still has a detection.
            let name = one_line(&group.name, MAX_KEYWORD_CHARS);
            if !name.is_empty() {
                keywords.push(name);
            }
        }
        keywords.sort();
        keywords.dedup();
        keywords.truncate(MAX_KEYWORDS_PER_RULE);
        group.keywords = keywords;
        group.files.sort();
        group.files.dedup();
    }
    groups.sort_by(|a, b| {
        super::severity_sort_key(&a.severity)
            .cmp(&super::severity_sort_key(&b.severity))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.key.cmp(&b.key))
    });
    groups
}

/// Keywords from matched finding lines, for the query formats.
fn query_keywords(result: &ScanResult) -> Vec<String> {
    let mut keywords: BTreeSet<String> = BTreeSet::new();
    for group in finding_groups(result) {
        for keyword in group.keywords {
            let keyword = one_line(&keyword, 120);
            if !keyword.is_empty() {
                keywords.insert(keyword);
            }
        }
    }
    keywords.into_iter().take(MAX_QUERY_KEYWORDS).collect()
}

fn group_description(result: &ScanResult, group: &FindingGroup) -> String {
    let description = format!(
        "KalaScan rule '{}' ({}) raised {} finding(s) in {} on scan {} of {} (risk score {}/100).",
        group.name,
        group.rule_id,
        group.files.len(),
        summarize_files(&group.files, 5),
        result.id,
        result.repo_url,
        result.risk_score
    );
    one_line(&description, 800)
}

// ── Sigma ────────────────────────────────────────────────────────────────

/// A YAML double-quoted scalar. Everything outside printable ASCII is
/// escaped (`\uXXXX` / `\UXXXXXXXX`), as are quotes, backslashes and line
/// breaks, so attacker text can never end the scalar or add YAML syntax.
fn yaml_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_graphic() || c == ' ' => out.push(c),
            c => {
                let code = c as u32;
                if code <= 0xFFFF {
                    let _ = write!(out, "\\u{code:04X}");
                } else {
                    let _ = write!(out, "\\U{code:08X}");
                }
            }
        }
    }
    out.push('"');
    out
}

fn sigma_level(severity: &str) -> &'static str {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "high" => "high",
        "medium" => "medium",
        "low" => "low",
        _ => "informational",
    }
}

fn sigma_finding_rule(result: &ScanResult, group: &FindingGroup) -> Option<String> {
    if group.keywords.is_empty() {
        return None;
    }
    let mut rule = String::new();
    let title = one_line(&format!("KalaScan finding: {}", group.name), 200);
    let _ = writeln!(rule, "title: {}", yaml_string(&title));
    let _ = writeln!(
        rule,
        "id: {}",
        deterministic_uuid("sigma", &format!("{}\0finding\0{}", result.id, group.key))
    );
    let _ = writeln!(rule, "status: experimental");
    let _ = writeln!(
        rule,
        "description: {}",
        yaml_string(&group_description(result, group))
    );
    let _ = writeln!(rule, "author: KalaScan");
    if let Some(date) = scan_date(result) {
        let _ = writeln!(rule, "date: {}", yaml_string(&date));
    }
    let tags = attack_tags(&group.techniques);
    if !tags.is_empty() {
        rule.push_str("tags:\n");
        for tag in &tags {
            let _ = writeln!(rule, "  - {}", yaml_string(tag));
        }
    }
    // Sigma requires a logsource; these keyword rules are meant for process
    // command lines and are a hunt starting point, not a tuned detection.
    rule.push_str("logsource:\n  category: process_creation\n");
    rule.push_str("detection:\n  keywords:\n");
    for keyword in &group.keywords {
        let _ = writeln!(rule, "    - {}", yaml_string(keyword));
    }
    rule.push_str("  condition: keywords\n");
    rule.push_str("falsepositives:\n  - \"Legitimate command lines that contain the same text\"\n");
    let _ = writeln!(rule, "level: {}", sigma_level(&group.severity));
    Some(rule)
}

fn sigma_indicator_rule(result: &ScanResult, item: &HuntIndicator) -> String {
    let indicator = &item.indicator;
    let (kind, logsource, selection) = match indicator {
        Indicator::Ip(ip) => (
            "IP address",
            "  category: network\n  service: connection\n".to_string(),
            format!("      destination.ip: {}\n", yaml_string(ip)),
        ),
        Indicator::Host(host) => (
            "domain or host name",
            "  category: network\n  service: dns\n".to_string(),
            format!("      dns.question.name: {}\n", yaml_string(host)),
        ),
        Indicator::Url { host, uri, .. } => {
            let mut selection = format!("      cs-host: {}\n", yaml_string(host));
            if let Some(uri) = uri {
                selection.push_str(&format!("      c-uri|contains: {}\n", yaml_string(uri)));
            }
            ("URL", "  category: proxy\n".to_string(), selection)
        }
    };
    let linked = linked_matches(result, indicator);
    let severity = linked
        .iter()
        .map(|m| m.severity.as_str())
        .min_by_key(|severity| super::severity_sort_key(severity))
        .unwrap_or_else(|| risk_level(result));
    let techniques = linked_techniques(result, indicator);
    let tags = attack_tags(&techniques);
    let description = one_line(
        &format!(
            "{} observed in scan {} of {} (risk score {}/100). Referenced in: {}.",
            kind,
            result.id,
            result.repo_url,
            result.risk_score,
            summarize_files(&item.files, 5)
        ),
        800,
    );

    let mut rule = String::new();
    let title = one_line(&format!("KalaScan indicator: {}", indicator.label()), 300);
    let _ = writeln!(rule, "title: {}", yaml_string(&title));
    let _ = writeln!(
        rule,
        "id: {}",
        deterministic_uuid(
            "sigma",
            &format!("{}\0indicator\0{}", result.id, indicator.key())
        )
    );
    let _ = writeln!(rule, "status: experimental");
    let _ = writeln!(rule, "description: {}", yaml_string(&description));
    let _ = writeln!(rule, "author: KalaScan");
    if let Some(date) = scan_date(result) {
        let _ = writeln!(rule, "date: {}", yaml_string(&date));
    }
    if !tags.is_empty() {
        rule.push_str("tags:\n");
        for tag in &tags {
            let _ = writeln!(rule, "  - {}", yaml_string(tag));
        }
    }
    rule.push_str("logsource:\n");
    rule.push_str(&logsource);
    rule.push_str("detection:\n  selection:\n");
    rule.push_str(&selection);
    rule.push_str("  condition: selection\n");
    rule.push_str("falsepositives:\n");
    match indicator {
        Indicator::Ip(_) => rule
            .push_str("  - \"NAT, shared hosting or a legitimate service on the same address\"\n"),
        Indicator::Host(_) => rule.push_str(
            "  - \"Shared hosting, CDN or a legitimate service on the same host name\"\n",
        ),
        Indicator::Url { .. } => {
            rule.push_str("  - \"Legitimate use of the same host and URL path\"\n")
        }
    }
    let _ = writeln!(rule, "level: {}", sigma_level(severity));
    rule
}

/// Sigma rules for the scan, as YAML documents separated by `---`.
/// Indicator rules map to generic `network`/`dns`/`proxy` logsources; rule
/// findings become keyword hunts. All rules are experimental hunt aids.
pub fn export_sigma(result: &ScanResult) -> String {
    let mut out = String::from("# KalaScan Sigma rules\n");
    for line in &scan_headlines(result) {
        let _ = writeln!(out, "# {}", line);
    }
    let _ = writeln!(
        out,
        "# Generated by KalaScan v{}. Rules are experimental hunt aids; review and tune before deployment.",
        env!("CARGO_PKG_VERSION")
    );

    let groups = finding_groups(result);
    let indicators = validated_indicators(result);
    let mut docs: Vec<String> = Vec::new();
    for group in groups.iter().take(MAX_FINDING_RULES) {
        if let Some(rule) = sigma_finding_rule(result, group) {
            docs.push(rule);
        }
    }
    if groups.len() > MAX_FINDING_RULES {
        let _ = writeln!(
            out,
            "# {} more finding(s) not converted (limit {} per export); see the scan JSON.",
            groups.len() - MAX_FINDING_RULES,
            MAX_FINDING_RULES
        );
    }
    for item in &indicators {
        docs.push(sigma_indicator_rule(result, item));
    }

    if docs.is_empty() {
        out.push_str("# No findings or validated indicators to convert into Sigma rules.\n");
        return out;
    }
    for doc in docs {
        out.push_str("---\n");
        out.push_str(&doc);
    }
    out
}

// ── Suricata ─────────────────────────────────────────────────────────────

/// A `content:"..."` payload. Printable ASCII except `"`, `\`, `;` and `|`
/// is kept; every other byte is a Suricata hex escape `|XX|`, so a value can
/// never end the string or add a rule option.
fn suricata_content(value: &str) -> String {
    let mut out = String::new();
    for &byte in value.as_bytes() {
        if byte == b' ' {
            out.push(' ');
        } else if byte.is_ascii_graphic() && !b"\"\\;|".contains(&byte) {
            out.push(byte as char);
        } else {
            let _ = write!(out, "|{byte:02X}|");
        }
    }
    out
}

/// A `msg:"..."` payload: quotes, backslashes and semicolons are escaped;
/// everything outside printable ASCII becomes a space.
fn suricata_msg(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            ';' => out.push_str("\\;"),
            c if c.is_ascii_graphic() || c == ' ' => out.push(c),
            _ => out.push(' '),
        }
    }
    out
}

/// A token safe inside Suricata `metadata:`: letters, digits, `-`, `_`, `.`.
fn token(value: &str, max_chars: usize) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(max_chars)
        .collect()
}

/// A local SID derived from the scan and indicator. Collisions are resolved
/// by probing upward, so every rule in one export has a unique SID.
fn suricata_sid(result: &ScanResult, key: &str, used: &mut BTreeSet<u64>) -> u64 {
    let mut sid = SID_BASE + (hash64(&format!("{}\0{}", result.id, key)) % SID_SPAN);
    while !used.insert(sid) {
        sid = SID_BASE + ((sid - SID_BASE + 1) % SID_SPAN);
    }
    sid
}

fn suricata_rule(result: &ScanResult, item: &HuntIndicator, used: &mut BTreeSet<u64>) -> String {
    let indicator = &item.indicator;
    let linked = linked_matches(result, indicator);
    let rule_ids: Vec<String> = linked
        .iter()
        .map(|m| token(&super::rule_id(&m.matched_pattern), 64))
        .filter(|id| !id.is_empty())
        .collect();
    let techniques: Vec<String> = linked_techniques(result, indicator)
        .iter()
        .map(|t| token(&t.id, 32))
        .filter(|id| !id.is_empty())
        .collect();

    let scan_id = {
        let id = token(&result.id, 64);
        if id.is_empty() {
            "unknown".to_string()
        } else {
            id
        }
    };
    let mut metadata = format!(
        "kalascan_scan {}, kalascan_risk {}",
        scan_id, result.risk_score
    );
    if let Some(date) = scan_date(result) {
        let _ = write!(metadata, ", kalascan_date {}", date.replace('-', "_"));
    }
    if let Some(rule_id) = rule_ids.first() {
        let _ = write!(metadata, ", kalascan_rule {}", rule_id);
    }
    if let Some(technique) = techniques.first() {
        let _ = write!(metadata, ", mitre_technique {}", technique);
    }

    let (alert, msg, options) = match indicator {
        Indicator::Ip(ip) => (
            format!("alert ip any any -> {} any", ip),
            format!("KalaScan IP indicator {}", ip),
            String::new(),
        ),
        Indicator::Host(host) => (
            "alert dns any any -> any any".to_string(),
            format!("KalaScan domain indicator {}", host),
            format!(
                "dns.query; content:\"{}\"; nocase; ",
                suricata_content(host)
            ),
        ),
        Indicator::Url { value, host, uri } => {
            let mut options = format!(
                "http.host; content:\"{}\"; nocase; ",
                suricata_content(host)
            );
            if let Some(uri) = uri {
                let _ = write!(
                    options,
                    "http.uri; content:\"{}\"; nocase; ",
                    suricata_content(&one_line(uri, 200))
                );
            }
            (
                "alert http any any -> any any".to_string(),
                format!("KalaScan URL indicator {}", one_line(value, 160)),
                options,
            )
        }
    };
    let sid = suricata_sid(result, &indicator.key(), used);
    format!(
        "{} (msg:\"{}\"; {}sid:{}; rev:1; metadata: {};)",
        alert,
        suricata_msg(&msg),
        options,
        sid,
        metadata
    )
}

/// Suricata rules for the scan's validated network indicators. SIDs are
/// deterministic per scan and indicator; no rule is emitted without an IOC.
pub fn export_suricata(result: &ScanResult) -> String {
    let mut out = String::from("# KalaScan Suricata rules\n");
    for line in &scan_headlines(result) {
        let _ = writeln!(out, "# {}", line);
    }
    let _ = writeln!(
        out,
        "# Generated by KalaScan v{}. Local SIDs are deterministic per scan and indicator; review before use.",
        env!("CARGO_PKG_VERSION")
    );

    let indicators = validated_indicators(result);
    if indicators.is_empty() {
        out.push_str("# No validated network indicators in this scan; no rules generated.\n");
        return out;
    }
    let mut used = BTreeSet::new();
    for item in &indicators {
        let _ = writeln!(out, "{}", suricata_rule(result, item, &mut used));
    }
    out
}

// ── KQL ──────────────────────────────────────────────────────────────────

/// A KQL double-quoted string: `\` and `"` are escaped and line breaks and
/// control characters become spaces, so a value stays inside its literal.
fn kql_string(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => out.push(' '),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn kql_list(values: &[String]) -> String {
    values
        .iter()
        .map(|value| kql_string(&one_line(value, MAX_IOC_CHARS)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// KQL hunting queries for Microsoft Defender / Sentinel: one standalone
/// block per query (network connections, DNS lookups, finding keywords).
pub fn export_kql(result: &ScanResult) -> String {
    let mut out = String::from(
        "// KalaScan hunting queries (KQL) for Microsoft Defender and Microsoft Sentinel\n",
    );
    for line in &scan_headlines(result) {
        let _ = writeln!(out, "// {}", line);
    }
    let _ = writeln!(
        out,
        "// Generated by KalaScan v{}. Each block below is a standalone query; review table names, time ranges and thresholds before running.",
        env!("CARGO_PKG_VERSION")
    );
    out.push('\n');

    let indicators = validated_indicators(result);
    let lists = indicator_lists(&indicators);
    let keywords = query_keywords(result);
    let has_indicators =
        !lists.ips.is_empty() || !lists.domains.is_empty() || !lists.urls.is_empty();

    if has_indicators {
        out.push_str("// ---- Network connections to observed indicators ----\n");
        let _ = writeln!(
            out,
            "let kalascan_ips = dynamic([{}]);",
            kql_list(&lists.ips)
        );
        let _ = writeln!(
            out,
            "let kalascan_domains = dynamic([{}]);",
            kql_list(&lists.domains)
        );
        let _ = writeln!(
            out,
            "let kalascan_urls = dynamic([{}]);",
            kql_list(&lists.urls)
        );
        let mut conditions: Vec<&str> = Vec::new();
        if !lists.ips.is_empty() {
            conditions.push("RemoteIP in (kalascan_ips)");
        }
        if !lists.urls.is_empty() {
            conditions.push("RemoteUrl in~ (kalascan_urls)");
        }
        if !lists.domains.is_empty() {
            conditions.push("RemoteUrl has_any (kalascan_domains)");
        }
        out.push_str("DeviceNetworkEvents\n| where Timestamp > ago(30d)\n| where ");
        out.push_str(&conditions.join("\n    or "));
        out.push_str(
            "\n| project Timestamp, DeviceName, ActionType, RemoteIP, RemoteUrl, InitiatingProcessFileName, InitiatingProcessCommandLine\n| order by Timestamp desc\n\n",
        );
    } else {
        out.push_str(
            "// No validated network indicators in this scan; no IOC query was generated.\n\n",
        );
    }

    if !lists.domains.is_empty() {
        out.push_str("// ---- DNS lookups of observed domains and hosts ----\n");
        let _ = writeln!(
            out,
            "let kalascan_domains = dynamic([{}]);",
            kql_list(&lists.domains)
        );
        out.push_str(
            "DnsEvents\n| where TimeGenerated > ago(30d)\n| where Name in~ (kalascan_domains)\n| project TimeGenerated, Computer, Name, QueryType, IPAddresses\n| order by TimeGenerated desc\n\n",
        );
    }

    if !keywords.is_empty() {
        out.push_str("// ---- Finding keywords in process command lines ----\n");
        let _ = writeln!(
            out,
            "let kalascan_finding_keywords = dynamic([{}]);",
            kql_list(&keywords)
        );
        out.push_str(
            "DeviceProcessEvents\n| where Timestamp > ago(30d)\n| where ProcessCommandLine has_any (kalascan_finding_keywords)\n| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine\n| order by Timestamp desc\n\n",
        );
    } else {
        out.push_str("// No finding keywords were derived from this scan; no process query was generated.\n\n");
    }

    if !has_indicators && keywords.is_empty() {
        out.push_str("// This scan has no findings or validated indicators to hunt.\n");
    }
    out
}

// ── SPL ──────────────────────────────────────────────────────────────────

/// A Splunk SPL double-quoted string: `\` and `"` are escaped, backticks
/// (macro and comment delimiters) become `'`, and control characters become
/// spaces, so a value stays inside its literal.
fn spl_quote(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '`' => out.push('\''),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => out.push(' '),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A Splunk comment line: ```` ```text``` ````, with backticks removed from
/// the text so attacker data cannot close the comment early.
fn spl_comment(text: &str) -> String {
    let cleaned: String = one_line(text, 400)
        .chars()
        .map(|c| if c == '`' { '\'' } else { c })
        .collect();
    format!("``` {} ```\n", cleaned)
}

/// SPL hunting searches: an indicator search, a finding-keyword search, and
/// a harmless empty search when a scan has neither.
pub fn export_spl(result: &ScanResult) -> String {
    let mut out = String::new();
    out.push_str(&spl_comment("KalaScan hunting searches (Splunk SPL)"));
    for line in &scan_headlines(result) {
        out.push_str(&spl_comment(line));
    }
    out.push_str(&spl_comment(&format!(
        "Generated by KalaScan v{}. Each block below is a standalone search.",
        env!("CARGO_PKG_VERSION")
    )));
    out.push('\n');

    let indicators = validated_indicators(result);
    let lists = indicator_lists(&indicators);
    let keywords = query_keywords(result);

    let mut terms: Vec<String> = lists
        .ips
        .iter()
        .chain(lists.domains.iter())
        .chain(lists.urls.iter())
        .cloned()
        .collect();
    terms.sort();
    terms.dedup();
    let total_terms = terms.len();
    terms.truncate(MAX_SPL_TERMS);

    if terms.is_empty() {
        out.push_str(&spl_comment(
            "No validated network indicators in this scan; no IOC search was generated.",
        ));
        out.push('\n');
    } else {
        out.push_str(&spl_comment(
            "Indicators observed in the scanned code (and sandbox, where enabled)",
        ));
        if total_terms > terms.len() {
            out.push_str(&spl_comment(&format!(
                "Only the first {} of {} indicators are included; the scan JSON has the full list.",
                terms.len(),
                total_terms
            )));
        }
        out.push_str("index=* earliest=-30d\n");
        let quoted: Vec<String> = terms.iter().map(|term| spl_quote(term)).collect();
        let _ = writeln!(out, "| search ({})", quoted.join(" OR "));
        out.push_str(
            "| stats count min(_time) as first_seen max(_time) as last_seen by index, sourcetype, host\n| sort - count\n\n",
        );
    }

    if keywords.is_empty() {
        out.push_str(&spl_comment(
            "No finding keywords were derived from this scan; no keyword search was generated.",
        ));
        out.push('\n');
    } else {
        out.push_str(&spl_comment(
            "Finding keywords (lines that triggered KalaScan rules) in raw events",
        ));
        out.push_str("index=* earliest=-30d\n");
        let quoted: Vec<String> = keywords
            .iter()
            .map(|keyword| spl_quote(&one_line(keyword, 120)))
            .collect();
        let _ = writeln!(out, "| search ({})", quoted.join(" OR "));
        out.push_str("| stats count by index, sourcetype, host\n| sort - count\n\n");
    }

    if terms.is_empty() && keywords.is_empty() {
        out.push_str(&spl_comment(
            "This scan has no findings or validated indicators to hunt.",
        ));
        out.push_str(
            "| makeresults | eval kalascan_note=\"no hunting terms\" | where isnull(kalascan_note)\n",
        );
    }
    out
}

// ── EQL ──────────────────────────────────────────────────────────────────

/// An EQL double-quoted string: `\` and `"` are escaped and control
/// characters become spaces, so a value stays inside its literal.
fn eql_string(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => out.push(' '),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A keyword safe to sit inside an EQL wildcard pattern: EQL wildcard and
/// escape characters (`*`, `?`, `\`), quotes and non-ASCII are dropped.
fn eql_keyword(value: &str) -> String {
    one_line(value, 120)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || " ._:/()[]{},=@+-$%#!&;<>^~|".contains(*c))
        .collect::<String>()
        .trim()
        .to_string()
}

/// EQL hunting queries for Elastic Security: one standalone query per
/// validated indicator, plus finding keywords in process command lines.
pub fn export_eql(result: &ScanResult) -> String {
    let mut out = String::from("// KalaScan hunting queries (Elastic EQL)\n");
    for line in &scan_headlines(result) {
        let _ = writeln!(out, "// {}", line);
    }
    let _ = writeln!(
        out,
        "// Generated by KalaScan v{}. Each block below is a standalone EQL query; map the fields to your ECS indices.",
        env!("CARGO_PKG_VERSION")
    );
    out.push('\n');

    let indicators = validated_indicators(result);
    let keywords = query_keywords(result);
    if indicators.is_empty() && keywords.is_empty() {
        out.push_str("// This scan has no findings or validated indicators to hunt.\n");
        return out;
    }

    for item in &indicators {
        let label = one_line(&item.indicator.label(), 300);
        let _ = writeln!(out, "// Indicator observed in the scanned code: {}", label);
        let query = match &item.indicator {
            Indicator::Ip(ip) => format!("network where destination.ip == {}", eql_string(ip)),
            Indicator::Host(host) => format!("dns where dns.question.name == {}", eql_string(host)),
            Indicator::Url { value, .. } => format!(
                "network where url.full == {}",
                eql_string(&one_line(value, MAX_IOC_CHARS))
            ),
        };
        let _ = writeln!(out, "{}\n", query);
    }

    if !keywords.is_empty() {
        let conditions: Vec<String> = keywords
            .iter()
            .filter_map(|keyword| {
                let cleaned = eql_keyword(keyword);
                (!cleaned.is_empty()).then(|| {
                    format!(
                        "process.command_line : {}",
                        eql_string(&format!("*{}*", cleaned))
                    )
                })
            })
            .collect();
        if !conditions.is_empty() {
            out.push_str(
                "// Finding keywords in process command lines (wildcards, case-sensitive).\n",
            );
            let _ = writeln!(out, "process where {}", conditions.join("\n  or "));
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::tests::sample_result;
    use crate::iocs::Ioc;

    fn ioc(kind: &str, value: &str, host: &str) -> Ioc {
        Ioc {
            kind: kind.into(),
            value: value.into(),
            host: host.into(),
            files: vec!["src/main.py".into()],
        }
    }

    fn sample_with_iocs() -> ScanResult {
        let mut r = sample_result();
        r.iocs = vec![
            ioc(
                "url",
                "https://discord.com/api/webhooks/123/abc",
                "discord.com",
            ),
            ioc("ip", "http://91.92.242.133/support", "91.92.242.133"),
            ioc("sandbox-host", "c2.example.ru", "c2.example.ru"),
        ];
        r
    }

    fn empty_result() -> ScanResult {
        let mut r = sample_result();
        r.rule_matches.clear();
        r.iocs.clear();
        r.ttp = None;
        r.ai_analysis = None;
        r.triage = None;
        r.deobfuscation = None;
        r.emulation = None;
        r.sandbox = None;
        r.warnings.clear();
        r.total_matches = 0;
        r
    }

    fn sigma_doc_count(out: &str) -> usize {
        out.matches("\n---\n").count()
    }

    #[test]
    fn yaml_strings_are_escaped() {
        assert_eq!(yaml_string("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
        assert_eq!(yaml_string("é"), "\"\\u00E9\"");
        assert_eq!(yaml_string("😀"), "\"\\U0001F600\"");
        assert!(!yaml_string("x\ny").contains('\n'));
        assert!(!yaml_string("x\u{202E}y").contains('\u{202E}'));
    }

    #[test]
    fn hosts_and_ips_are_validated() {
        assert_eq!(safe_host("C2.Example.RU."), Some("c2.example.ru".into()));
        assert_eq!(safe_host("evil.example\"; DROP"), None);
        assert_eq!(safe_host("bad..example"), None);
        assert_eq!(safe_host("bad-.example"), None);
        assert_eq!(safe_host(""), None);
        assert_eq!(safe_host("not a host"), None);
        assert_eq!(safe_ip("91.92.242.133"), Some("91.92.242.133".into()));
        assert_eq!(safe_ip("2001:db8::1"), Some("2001:db8::1".into()));
        assert_eq!(safe_ip("1.2.3.4; DROP"), None);
    }

    #[test]
    fn hostile_iocs_are_dropped() {
        let mut r = sample_result();
        r.iocs = vec![
            ioc(
                "sandbox-host",
                "evil.example\"; DROP",
                "evil.example\"; DROP",
            ),
            ioc("ip", "999.1.1.1", "999.1.1.1"),
            ioc("url", "javascript:alert(1)", "evil.example\nDROP"),
        ];
        assert!(validated_indicators(&r).is_empty());
    }

    #[test]
    fn sigma_rules_are_well_formed_and_deterministic() {
        let r = sample_with_iocs();
        let out = export_sigma(&r);
        assert!(out.starts_with("# KalaScan Sigma rules\n"));
        assert!(out.contains("KalaScan scan test-123"));
        assert!(out.contains("Target: https://github.com/example/repo"));
        assert!(out.contains("Risk score: 75/100 (danger)"));
        // 3 findings + 3 validated indicators.
        assert_eq!(sigma_doc_count(&out), 6, "{}", out);
        assert_eq!(
            out.lines()
                .filter(|line| line.starts_with("title: "))
                .count(),
            6
        );
        let mut ids = BTreeSet::new();
        for line in out.lines().filter(|line| line.starts_with("id: ")) {
            let id = line.trim_start_matches("id: ").trim_matches('"');
            uuid::Uuid::parse_str(id).unwrap();
            assert!(ids.insert(id.to_string()), "duplicate id {}", id);
        }
        assert_eq!(ids.len(), 6);
        // No rule has a stray newline or unquoted scalar from the data.
        assert!(out.contains("title: \"KalaScan finding: Discord Webhook\""));
        assert!(out.contains("title: \"KalaScan indicator: 91.92.242.133\""));
        assert!(out.contains("title: \"KalaScan indicator: c2.example.ru\""));
        assert!(
            out.contains("title: \"KalaScan indicator: https://discord.com/api/webhooks/123/abc\"")
        );
        assert!(out.contains("date: \"2026-07-27\""));
        assert!(out.contains("level: critical"));
        assert!(out.contains("attack.t1567.004"), "{}", out);
        assert!(out.contains("attack.exfiltration"), "{}", out);
        assert!(out.contains("category: process_creation"));
        assert!(out.contains("condition: keywords"));
        assert!(out.contains("category: network\n  service: connection\n"));
        assert!(out.contains("category: network\n  service: dns\n"));
        assert!(out.contains("category: proxy\n"));
        assert!(out.contains("destination.ip: \"91.92.242.133\""));
        assert!(out.contains("dns.question.name: \"c2.example.ru\""));
        assert!(out.contains("cs-host: \"discord.com\""));
        assert!(out.contains("c-uri|contains: \"/api/webhooks/123/abc\""));
        assert_eq!(out, export_sigma(&r));

        // The same set of findings and IOCs in another order gives the same rules.
        let mut shuffled = r.clone();
        shuffled.iocs.reverse();
        shuffled.rule_matches.reverse();
        assert_eq!(out, export_sigma(&shuffled));
    }

    #[test]
    fn sigma_escapes_hostile_data() {
        let mut r = sample_with_iocs();
        r.id = "scan\nid".into();
        r.repo_url = "https://evil.example/\n---\ntitle: Injected\nlogsource:\n".into();
        r.warnings = vec!["warn\n---\ntitle: Injected".into()];
        r.rule_matches[0].matched_pattern = "Discord Webhook\n---\ntitle: Injected".into();
        r.rule_matches[0].file_path = "src/\n---\nmain.py".into();
        r.rule_matches[0].context = "requests.post(\"x\")\n>>> \n---\ntitle: Injected\n".into();
        let out = export_sigma(&r);
        // The injected YAML never starts a line of its own.
        assert!(!out.lines().any(|line| line == "title: Injected"));
        assert!(!out.contains("\n---\ntitle: Injected"));
        assert_eq!(sigma_doc_count(&out), 6, "{}", out);
        assert_eq!(
            out.lines()
                .filter(|line| line.starts_with("title: "))
                .count(),
            6
        );
        assert_eq!(
            out.lines().filter(|line| line.starts_with("id: ")).count(),
            6
        );
        // The warning stays in its header comment.
        assert!(out
            .lines()
            .any(|line| line.starts_with("# Warning: warn --- title: Injected")));
        // Repo target is one comment line too.
        assert!(out
            .lines()
            .any(|line| line.starts_with("# Target: https://evil.example/ --- title: Injected")));
    }

    #[test]
    fn sigma_handles_no_iocs_and_no_findings() {
        // Findings, no IOCs: only finding rules.
        let r = sample_result();
        assert!(r.iocs.is_empty());
        let out = export_sigma(&r);
        assert_eq!(sigma_doc_count(&out), 3);
        assert!(out.contains("KalaScan finding: Discord Webhook"));
        assert!(out.contains("KalaScan finding: eval() Usage"));
        assert!(!out.contains("KalaScan indicator:"));

        // Nothing at all: only the header comment, no rules.
        let out = export_sigma(&empty_result());
        assert!(out.contains("# KalaScan Sigma rules"));
        assert!(out.contains("No findings or validated indicators"));
        assert!(!out.contains("\n---\n"));
        assert!(!out.contains("title:"));
    }

    #[test]
    fn sigma_without_a_parseable_timestamp_has_no_date() {
        let mut r = sample_result();
        r.timestamp = "yesterday".into();
        let out = export_sigma(&r);
        assert!(!out.contains("\ndate: "));
        assert!(out.contains("Timestamp: yesterday"));
        r.timestamp = "2026-02-30T00:00:00Z".into();
        assert!(!export_sigma(&r).contains("\ndate:"));
    }

    #[test]
    fn suricata_content_and_msg_are_escaped() {
        assert_eq!(
            suricata_content("a\"; b\\c|d\n"),
            "a|22||3B| b|5C|c|7C|d|0A|"
        );
        assert_eq!(suricata_msg("a\"; b\\c"), "a\\\"\\; b\\\\c");
        assert!(!suricata_msg("a\nb").contains('\n'));
        assert!(!suricata_msg("é").contains('é'));
    }

    #[test]
    fn suricata_rules_have_unique_deterministic_sids() {
        let r = sample_with_iocs();
        let out = export_suricata(&r);
        assert!(out.starts_with("# KalaScan Suricata rules\n"));
        assert!(out.contains("alert http any any -> any any"));
        assert!(out.contains("http.host; content:\"discord.com\"; nocase;"));
        assert!(out.contains("http.uri; content:\"/api/webhooks/123/abc\"; nocase;"));
        assert!(out.contains("alert dns any any -> any any"));
        assert!(out.contains("dns.query; content:\"c2.example.ru\"; nocase;"));
        assert!(out.contains("rev:1;"));
        assert!(out.contains("metadata: kalascan_scan test-123, kalascan_risk 75"));
        let sids: Vec<u64> = out
            .split("sid:")
            .skip(1)
            .map(|chunk| chunk.split(';').next().unwrap().parse().unwrap())
            .collect();
        assert_eq!(sids.len(), 3);
        let unique: BTreeSet<u64> = sids.iter().copied().collect();
        assert_eq!(unique.len(), sids.len());
        for sid in &sids {
            assert!(*sid >= SID_BASE && *sid < SID_BASE + SID_SPAN, "{}", sid);
        }
        // Deterministic, and independent of the IOC order.
        assert_eq!(out, export_suricata(&r));
        let mut shuffled = r.clone();
        shuffled.iocs.reverse();
        assert_eq!(out, export_suricata(&shuffled));
    }

    #[test]
    fn suricata_rules_escape_hostile_data() {
        let mut r = sample_with_iocs();
        r.id = "scan; sid:9999".into();
        r.repo_url = "https://evil.example/\n# injected rule".into();
        r.rule_matches[0].context = "requests.post('https://evil.example/x')".into();
        r.iocs = vec![ioc(
            "url",
            "https://evil.example/x\"; sid:4242; msg:\"pwn",
            "evil.example",
        )];
        let out = export_suricata(&r);
        // No extra rule and no extra option comes from the data.
        assert!(!out.contains("\n# injected rule"), "{}", out);
        let rules: Vec<&str> = out
            .lines()
            .filter(|line| line.starts_with("alert "))
            .collect();
        assert_eq!(rules.len(), 1, "{}", out);
        let rule = rules[0];
        assert!(rule.ends_with(')'), "{}", rule);
        // The msg literal holds the injected quote and semicolon escaped.
        let (msg, options) = rule
            .split_once("\"; http.host")
            .unwrap_or_else(|| panic!("msg not closed before options: {}", rule));
        assert!(msg.contains(r#"\"\; sid:4242\; msg:\"pwn"#), "{}", msg);
        // Everything after the closed msg is KalaScan's own options only:
        // one sid option, one rev, and the injected `sid`/`msg` text appears
        // at most inside the escaped content string, never as an option.
        assert_eq!(options.matches("; sid:").count(), 1, "{}", options);
        assert!(!options.contains("; sid:4242"), "{}", options);
        assert!(!options.contains("; msg:"), "{}", options);
        assert_eq!(options.matches("rev:1;").count(), 1, "{}", options);
        assert!(options.ends_with(";)"), "{}", options);
    }

    #[test]
    fn suricata_without_iocs_has_only_comments() {
        let r = sample_result();
        let out = export_suricata(&r);
        assert!(out.contains("No validated network indicators"));
        assert!(!out.contains("alert "));
        assert!(!out.contains("sid:"));
        // A scan with nothing at all behaves the same.
        assert!(export_suricata(&empty_result()).contains("No validated network indicators"));
    }

    #[test]
    fn kql_queries_use_validated_indicators_and_escape_data() {
        let r = sample_with_iocs();
        let out = export_kql(&r);
        assert!(out.contains("// KalaScan hunting queries (KQL)"));
        assert!(out.contains("let kalascan_ips = dynamic([\"91.92.242.133\"]);"));
        assert!(
            out.contains("let kalascan_domains = dynamic([\"c2.example.ru\", \"discord.com\"]);")
        );
        assert!(out.contains(
            "let kalascan_urls = dynamic([\"https://discord.com/api/webhooks/123/abc\"]);"
        ));
        assert!(out.contains("RemoteIP in (kalascan_ips)"));
        assert!(out.contains("RemoteUrl in~ (kalascan_urls)"));
        assert!(out.contains("RemoteUrl has_any (kalascan_domains)"));
        assert!(out.contains("DeviceNetworkEvents"));
        assert!(out.contains("DnsEvents"));
        assert!(out.contains("let kalascan_finding_keywords = dynamic(["));
        assert!(out.contains("DeviceProcessEvents"));
        assert_eq!(out, export_kql(&r));

        let mut hostile = r.clone();
        hostile.id = "scan\nid".into();
        hostile.repo_url = "https://evil.example/\nDeviceProcessEvents | where true".into();
        hostile.warnings = vec!["warn\nDeviceProcessEvents | where true".into()];
        hostile.iocs.push(ioc(
            "url",
            "https://evil.example/a\" or true or \"",
            "evil.example",
        ));
        hostile.rule_matches[0].context = "eval(\"x\")\nDeviceProcessEvents | where true".into();
        let out = export_kql(&hostile);
        // Data stays inside comments or double-quoted literals.
        assert!(
            !out.contains("\nDeviceProcessEvents | where true"),
            "{}",
            out
        );
        assert!(!out.contains("a\" or true or \""), "{}", out);
        assert!(out.contains("a\\\" or true or \\\""), "{}", out);
    }

    #[test]
    fn kql_handles_no_iocs_and_empty_scans() {
        let out = export_kql(&sample_result());
        assert!(out.contains("No validated network indicators in this scan"));
        assert!(out.contains("DeviceProcessEvents"));
        assert!(!out.contains("let kalascan_urls"));

        let out = export_kql(&empty_result());
        assert!(out.contains("No validated network indicators in this scan"));
        assert!(out.contains("This scan has no findings or validated indicators to hunt."));
        assert!(!out.contains("DeviceProcessEvents"));
        assert!(!out.contains("DnsEvents"));
    }

    #[test]
    fn spl_escapes_data_and_stays_in_comments() {
        assert_eq!(spl_quote("a\"b\\c`d"), "\"a\\\"b\\\\c'd\"");
        assert_eq!(spl_comment("a\nb`c"), "``` a b'c ```\n");

        let r = sample_with_iocs();
        let out = export_spl(&r);
        assert!(out.contains("``` KalaScan hunting searches (Splunk SPL) ```"));
        assert!(out.contains("index=* earliest=-30d"));
        assert!(out.contains("| search (\"91.92.242.133\" OR \"c2.example.ru\" OR \"discord.com\" OR \"https://discord.com/api/webhooks/123/abc\")"));
        assert!(out.contains("| stats count"));
        assert_eq!(out, export_spl(&r));

        let mut hostile = r.clone();
        hostile.repo_url = "https://evil.example/\nindex=evil".into();
        hostile.warnings = vec!["warn\nindex=evil".into()];
        hostile.rule_matches[0].context = "x``` index=evil".into();
        hostile.iocs.push(ioc(
            "url",
            "https://evil.example/a\" OR index=evil",
            "evil.example",
        ));
        let out = export_spl(&hostile);
        assert!(!out.contains("\nindex=evil"), "{}", out);
        assert!(!out.contains("``` index=evil"), "{}", out);
        assert!(out.contains("\\\""), "{}", out);
    }

    #[test]
    fn spl_handles_no_iocs_and_empty_scans() {
        let out = export_spl(&sample_result());
        assert!(out.contains("No validated network indicators in this scan"));
        assert!(out.contains("Finding keywords"));
        assert!(out.contains("| search ("));
        assert!(!out.contains("makeresults"));

        let out = export_spl(&empty_result());
        assert!(out.contains("This scan has no findings or validated indicators to hunt."));
        assert!(out.contains("| makeresults"));
        assert!(!out.contains("| search ("));
    }

    #[test]
    fn eql_queries_use_validated_indicators_and_escape_data() {
        assert_eq!(eql_string("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(eql_keyword("a*b?c\\d\"e"), "abcde");

        let r = sample_with_iocs();
        let out = export_eql(&r);
        assert!(out.contains("// KalaScan hunting queries (Elastic EQL)"));
        assert!(out.contains("network where destination.ip == \"91.92.242.133\""));
        assert!(out.contains("dns where dns.question.name == \"c2.example.ru\""));
        assert!(
            out.contains("network where url.full == \"https://discord.com/api/webhooks/123/abc\"")
        );
        assert!(out.contains("process where process.command_line : \"*"));
        assert_eq!(out, export_eql(&r));

        let mut hostile = r.clone();
        hostile.repo_url = "https://evil.example/\nnetwork where true".into();
        hostile.warnings = vec!["warn\nnetwork where true".into()];
        hostile.iocs.push(ioc(
            "url",
            "https://evil.example/a\" or true or \"",
            "evil.example",
        ));
        hostile.rule_matches[0].context = "eval(*x?)\\\";\nprocess where true".into();
        let out = export_eql(&hostile);
        assert!(!out.contains("\nnetwork where true"), "{}", out);
        assert!(!out.contains("\nprocess where true"), "{}", out);
        assert!(out.contains("a\\\" or true or \\\""), "{}", out);
    }

    #[test]
    fn eql_handles_no_iocs_and_empty_scans() {
        let out = export_eql(&sample_result());
        assert!(out.contains("process where process.command_line : \"*"));
        assert!(!out.contains("network where"));

        let out = export_eql(&empty_result());
        assert!(out.contains("This scan has no findings or validated indicators to hunt."));
        assert!(!out.contains("process where"));
        assert!(!out.contains("network where"));
    }

    #[test]
    fn warnings_appear_in_every_header() {
        let mut r = sample_result();
        r.warnings = vec!["OSV lookup failed: <timeout>".into()];
        for out in [
            export_sigma(&r),
            export_suricata(&r),
            export_kql(&r),
            export_spl(&r),
            export_eql(&r),
        ] {
            assert!(
                out.contains("Warning: OSV lookup failed: <timeout>"),
                "{}",
                out
            );
        }
    }

    #[test]
    fn every_format_is_deterministic_and_order_independent() {
        let r = sample_with_iocs();
        let mut reversed = r.clone();
        reversed.rule_matches.reverse();
        reversed.iocs.reverse();
        assert_eq!(export_sigma(&r), export_sigma(&reversed));
        assert_eq!(export_suricata(&r), export_suricata(&reversed));
        assert_eq!(export_kql(&r), export_kql(&reversed));
        assert_eq!(export_spl(&r), export_spl(&reversed));
        assert_eq!(export_eql(&r), export_eql(&reversed));
    }
}
