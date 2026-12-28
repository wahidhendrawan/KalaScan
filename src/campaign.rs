//! Cross-scan correlation (campaigns) over finished scan history.
//!
//! A campaign is a connected component of scans that share enough indicators
//! with each other. Indicators are extracted from the stored [`ScanResult`]
//! (never from the raw repository) and typed:
//!
//! | kind | weight | source |
//! |------|--------|--------|
//! | IOC host | 3 | `iocs[].host`, lowercased; public IPs and domains only |
//! | ATT&CK technique | 2 | `ttp.techniques[].id` (and `triage.attack_techniques`) |
//! | rule | 2 | `export::rule_id(matched_pattern)` |
//! | finding fingerprint | 2 | `baseline::fingerprints(rule_matches)` |
//! | file path | 1 | `rule_matches[].file_path`, normalized |
//!
//! Two scans are linked when the total weight of the indicators they share is
//! at least `min_shared` **and** at least one shared indicator is not a bare
//! file path: two unrelated repos both containing `index.js` must not become a
//! campaign. Linking is transitive (union-find), so `A~B` and `B~C` put all
//! three scans in one campaign even when `A` and `C` share nothing directly.
//!
//! Localhost, private/link-local/loopback IPs, reserved placeholder names and
//! the common documentation/registry hosts are ignored as indicators: every
//! codebase links to them, so they say nothing about two scans belonging
//! together. This mirrors `iocs::BENIGN_HOSTS` (private to that module) so old
//! stored IOCs that predate its filtering cannot link unrelated scans either.
//!
//! The report is deterministic. Scans are ordered by timestamp (then id),
//! clusters and indicators are sorted, and a campaign id is the SHA-256 of its
//! sorted shared indicators (`campaign-` + 16 hex chars): the same evidence
//! gives the same id regardless of input order. Adding a scan that introduces
//! a new shared indicator changes the id, which is the intended meaning of
//! "the evidence changed".
//!
//! Output is bounded: at most [`MAX_CAMPAIGNS`] campaigns, [`MAX_SCANS_PER_CAMPAIGN`]
//! scan ids and [`MAX_INDICATORS_PER_KIND`] indicators per kind. The exact
//! counts are kept in `total_campaigns`, `scan_count` and
//! `shared_indicator_count`.

use crate::iocs::Ioc;
use crate::ScanResult;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::IpAddr;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Most recent completed scans loaded from history by default.
pub const DEFAULT_SCAN_LIMIT: u32 = 200;
/// Hard cap on scans fed to one report, whatever the caller asks for.
pub const MAX_SCAN_LIMIT: u32 = 1000;
/// Default minimum shared-indicator weight for linking two scans.
pub const DEFAULT_MIN_SHARED: usize = 2;
/// Most campaigns returned in one report.
pub const MAX_CAMPAIGNS: usize = 100;
/// Most scan ids listed for one campaign (newest kept).
pub const MAX_SCANS_PER_CAMPAIGN: usize = 50;
/// Most shared indicators listed per kind for one campaign.
pub const MAX_INDICATORS_PER_KIND: usize = 25;

/// Documentation / registry hosts that every codebase links to.
///
/// Kept in sync with `iocs::BENIGN_HOSTS` (which is private to `iocs`). The
/// extractor already drops them, but a report over old stored scans should not
/// turn `github.com` into a shared "IOC".
const BENIGN_HOSTS: &[&str] = &[
    "github.com",
    "npmjs.com",
    "npmjs.org",
    "nodejs.org",
    "w3.org",
    "mozilla.org",
    "microsoft.com",
    "visualstudio.com",
    "python.org",
    "pypi.org",
    "apache.org",
    "json-schema.org",
    "schemastore.org",
    "example.com",
    "example.org",
    "example.net",
    "localhost",
    "opensource.org",
    "creativecommons.org",
    "gnu.org",
    "ietf.org",
    "wikipedia.org",
    "stackoverflow.com",
    "readthedocs.io",
    "shields.io",
    "semver.org",
    "spdx.org",
    "unicode.org",
    "tc39.es",
    "whatwg.org",
    "ecma-international.org",
    "googleapis.com",
    "gstatic.com",
    "jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    IocHost,
    Technique,
    Rule,
    Fingerprint,
    File,
}

impl Kind {
    fn key(self) -> &'static str {
        match self {
            Kind::IocHost => "ioc",
            Kind::Technique => "ttp",
            Kind::Rule => "rule",
            Kind::Fingerprint => "finding",
            Kind::File => "file",
        }
    }

    fn weight(self) -> usize {
        match self {
            Kind::IocHost => 3,
            Kind::Technique => 2,
            Kind::Rule => 2,
            Kind::Fingerprint => 2,
            Kind::File => 1,
        }
    }

    /// A path or file name alone is too common to link two scans.
    fn is_strong(self) -> bool {
        !matches!(self, Kind::File)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Indicator {
    kind: Kind,
    value: String,
}

/// One shared indicator and how many scans in the campaign carry it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedIndicator {
    pub value: String,
    pub scans: usize,
}

/// Shared indicators grouped by kind, each list bounded by
/// [`MAX_INDICATORS_PER_KIND`] and sorted by scan count (descending), then value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedIndicators {
    #[serde(default)]
    pub ioc_hosts: Vec<SharedIndicator>,
    #[serde(default)]
    pub techniques: Vec<SharedIndicator>,
    #[serde(default)]
    pub rules: Vec<SharedIndicator>,
    #[serde(default)]
    pub fingerprints: Vec<SharedIndicator>,
    #[serde(default)]
    pub files: Vec<SharedIndicator>,
}

/// A cluster of at least two scans that share indicators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Campaign {
    /// Stable id: SHA-256 of the sorted shared indicators.
    pub id: String,
    /// Number of scans in the cluster, before output truncation.
    pub scan_count: usize,
    /// Scan ids in chronological order, newest [`MAX_SCANS_PER_CAMPAIGN`] kept.
    pub scan_ids: Vec<String>,
    pub scans_truncated: bool,
    /// Highest `risk_score` among the campaign's scans.
    pub max_risk_score: u8,
    /// `safe` (0-29), `warning` (30-69) or `danger` (70-100), as in reports.
    pub risk_level: String,
    pub first_seen: String,
    pub last_seen: String,
    /// Number of distinct indicators shared by at least two scans.
    pub shared_indicator_count: usize,
    pub indicators_truncated: bool,
    /// Sum of the weights of all shared indicators (evidence strength).
    pub shared_weight: usize,
    pub shared: SharedIndicators,
}

/// Result of correlating a set of scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignReport {
    /// Scans actually examined (after the hard input cap).
    pub scans_considered: usize,
    /// Effective minimum shared weight used to link scans.
    pub min_shared: usize,
    /// Campaigns built before [`MAX_CAMPAIGNS`] truncation.
    pub total_campaigns: usize,
    /// Number of scans that belong to at least one campaign.
    pub scans_in_campaigns: usize,
    /// True when `campaigns` was cut to [`MAX_CAMPAIGNS`].
    pub truncated: bool,
    pub campaigns: Vec<Campaign>,
}

/// Cluster `scans` into campaigns.
///
/// `min_shared` is the minimum total *weight* of indicators two scans must
/// share to be linked (see the module table); `0` is treated as `1`. The
/// weights are deliberately coarse so a single shared IOC host (3) or ATT&CK
/// technique (2) is enough at the default threshold of 2, while a shared file
/// path (1) alone never is. At most [`MAX_SCAN_LIMIT`] newest scans are
/// considered; at most [`MAX_CAMPAIGNS`] campaigns are returned.
pub fn build_campaigns(scans: &[ScanResult], min_shared: usize) -> CampaignReport {
    let threshold = min_shared.max(1);

    // Newest MAX_SCAN_LIMIT scans, oldest first. Ties on timestamp are broken
    // by id so the same history always yields the same report.
    let mut ordered: Vec<&ScanResult> = scans.iter().collect();
    ordered.sort_by_cached_key(|scan| scan_sort_key(scan));
    if ordered.len() > MAX_SCAN_LIMIT as usize {
        ordered.drain(..ordered.len() - MAX_SCAN_LIMIT as usize);
    }

    let facts: Vec<BTreeSet<Indicator>> = ordered.iter().map(|scan| indicators_of(scan)).collect();

    let mut components = UnionFind::new(ordered.len());
    for left in 0..ordered.len() {
        for right in (left + 1)..ordered.len() {
            if linked(&facts[left], &facts[right], threshold) {
                components.union(left, right);
            }
        }
    }

    let mut members_by_root: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for index in 0..ordered.len() {
        members_by_root
            .entry(components.find(index))
            .or_default()
            .push(index);
    }

    let mut campaigns = Vec::new();
    let mut scans_in_campaigns = 0usize;
    for members in members_by_root
        .values()
        .filter(|members| members.len() >= 2)
    {
        scans_in_campaigns += members.len();
        campaigns.push(build_campaign(&ordered, &facts, members));
    }

    let total_campaigns = campaigns.len();
    campaigns.sort_by(|left, right| {
        right
            .max_risk_score
            .cmp(&left.max_risk_score)
            .then(right.scan_count.cmp(&left.scan_count))
            .then_with(|| right.last_seen.cmp(&left.last_seen))
            .then_with(|| left.id.cmp(&right.id))
    });
    let truncated = campaigns.len() > MAX_CAMPAIGNS;
    campaigns.truncate(MAX_CAMPAIGNS);

    CampaignReport {
        scans_considered: ordered.len(),
        min_shared: threshold,
        total_campaigns,
        scans_in_campaigns,
        truncated,
        campaigns,
    }
}

/// Load the newest completed scans from the history database (at most `limit`,
/// defaulting to [`DEFAULT_SCAN_LIMIT`] when `limit` is 0, capped at
/// [`MAX_SCAN_LIMIT`]) and correlate them.
pub fn build_campaigns_from_db(limit: u32, min_shared: usize) -> Result<CampaignReport> {
    let limit = if limit == 0 {
        DEFAULT_SCAN_LIMIT
    } else {
        limit.min(MAX_SCAN_LIMIT)
    };
    let scans = crate::db::load_finished_scans(limit)?;
    Ok(build_campaigns(&scans, min_shared))
}

/// Serialize a report as pretty JSON. Deterministic for the same evidence.
pub fn to_json(report: &CampaignReport) -> Result<String> {
    serde_json::to_string_pretty(report).context("Failed to serialize campaign report")
}

impl CampaignReport {
    /// [`to_json`] as a method.
    pub fn to_json(&self) -> Result<String> {
        to_json(self)
    }

    /// [`format_text`] as a method.
    pub fn format_text(&self) -> String {
        format_text(self)
    }
}

/// Human-readable report. Values come from scan data (hosts, rule ids, file
/// paths, timestamps), so control characters are replaced and long values
/// shortened before they reach a terminal.
pub fn format_text(report: &CampaignReport) -> String {
    let mut out = String::new();
    out.push_str("Cross-scan campaign report\n");
    let _ = writeln!(out, "  scans considered: {}", report.scans_considered);
    let _ = writeln!(
        out,
        "  link threshold: shared weight >= {} (ioc host=3, ATT&CK=2, rule=2, finding=2, file=1; file-only never links)",
        report.min_shared
    );
    if report.truncated {
        let _ = writeln!(
            out,
            "  campaigns: {} (showing {}; truncated)",
            report.total_campaigns,
            report.campaigns.len()
        );
    } else {
        let _ = writeln!(out, "  campaigns: {}", report.total_campaigns);
    }
    let _ = writeln!(out, "  linked scans: {}", report.scans_in_campaigns);

    if report.campaigns.is_empty() {
        out.push_str("\nNo cross-scan campaigns found: no two scans shared enough indicators.\n");
        return out;
    }

    for campaign in &report.campaigns {
        out.push('\n');
        let _ = writeln!(
            out,
            "{}  scans={}  max risk={} ({})  first={}  last={}",
            clean(&campaign.id, 80),
            campaign.scan_count,
            campaign.max_risk_score,
            campaign.risk_level,
            clean(&campaign.first_seen, 40),
            clean(&campaign.last_seen, 40)
        );
        let _ = writeln!(
            out,
            "  shared indicators: {} (weight {})",
            campaign.shared_indicator_count, campaign.shared_weight
        );
        indicator_line(
            &mut out,
            "ioc hosts",
            &campaign.shared.ioc_hosts,
            campaign.indicators_truncated,
        );
        indicator_line(
            &mut out,
            "ATT&CK",
            &campaign.shared.techniques,
            campaign.indicators_truncated,
        );
        indicator_line(
            &mut out,
            "rules",
            &campaign.shared.rules,
            campaign.indicators_truncated,
        );
        indicator_line(
            &mut out,
            "findings",
            &campaign.shared.fingerprints,
            campaign.indicators_truncated,
        );
        indicator_line(
            &mut out,
            "files",
            &campaign.shared.files,
            campaign.indicators_truncated,
        );

        let scan_ids: Vec<String> = campaign.scan_ids.iter().map(|id| clean(id, 80)).collect();
        if campaign.scans_truncated {
            let _ = writeln!(
                out,
                "  scans (showing newest {} of {}): {}",
                campaign.scan_ids.len(),
                campaign.scan_count,
                scan_ids.join(", ")
            );
        } else {
            let _ = writeln!(out, "  scans: {}", scan_ids.join(", "));
        }
    }
    out
}

fn indicator_line(out: &mut String, label: &str, items: &[SharedIndicator], truncated: bool) {
    if items.is_empty() {
        return;
    }
    let rendered: Vec<String> = items
        .iter()
        .map(|item| format!("{} ({} scans)", clean(&item.value, 120), item.scans))
        .collect();
    let suffix = if truncated { " [truncated]" } else { "" };
    let _ = writeln!(out, "  {}: {}{}", label, rendered.join(", "), suffix);
}

/// Replace control characters and cap length so a hostile scan value cannot
/// forge extra report lines or flood a terminal.
fn clean(value: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (index, character) in value.chars().enumerate() {
        if index >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(if character.is_control() {
            ' '
        } else {
            character
        });
    }
    out
}

fn build_campaign(
    scans: &[&ScanResult],
    facts: &[BTreeSet<Indicator>],
    members: &[usize],
) -> Campaign {
    let mut members = members.to_vec();
    members.sort_unstable();

    // Indicators carried by at least two scans of this component.
    let mut counts: BTreeMap<Indicator, usize> = BTreeMap::new();
    for &index in &members {
        for indicator in &facts[index] {
            *counts.entry(indicator.clone()).or_insert(0) += 1;
        }
    }
    let shared: Vec<(Indicator, usize)> = counts
        .iter()
        .filter(|(_, count)| **count >= 2)
        .map(|(indicator, count)| (indicator.clone(), *count))
        .collect();
    let shared_weight: usize = shared
        .iter()
        .map(|(indicator, _)| indicator.kind.weight())
        .sum();
    let id = campaign_id(&shared);

    let (ioc_hosts, ioc_truncated) = indicators_for(&shared, Kind::IocHost);
    let (techniques, ttp_truncated) = indicators_for(&shared, Kind::Technique);
    let (rules, rules_truncated) = indicators_for(&shared, Kind::Rule);
    let (fingerprints, findings_truncated) = indicators_for(&shared, Kind::Fingerprint);
    let (files, files_truncated) = indicators_for(&shared, Kind::File);

    let mut scan_ids: Vec<String> = members
        .iter()
        .map(|&index| scans[index].id.clone())
        .collect();
    let scans_truncated = scan_ids.len() > MAX_SCANS_PER_CAMPAIGN;
    if scans_truncated {
        scan_ids.drain(..scan_ids.len() - MAX_SCANS_PER_CAMPAIGN);
    }

    let first_seen = scans[members[0]].timestamp.clone();
    let last_seen = scans[*members.last().expect("a campaign has at least two scans")]
        .timestamp
        .clone();
    let max_risk_score = members
        .iter()
        .map(|&index| scans[index].risk_score)
        .max()
        .unwrap_or(0);

    Campaign {
        id,
        scan_count: members.len(),
        scan_ids,
        scans_truncated,
        max_risk_score,
        risk_level: risk_level(max_risk_score).to_string(),
        first_seen,
        last_seen,
        shared_indicator_count: shared.len(),
        indicators_truncated: ioc_truncated
            || ttp_truncated
            || rules_truncated
            || findings_truncated
            || files_truncated,
        shared_weight,
        shared: SharedIndicators {
            ioc_hosts,
            techniques,
            rules,
            fingerprints,
            files,
        },
    }
}

/// SHA-256 over the sorted shared indicators, independent of scan order.
fn campaign_id(shared: &[(Indicator, usize)]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"kalascan-campaign-v1\n");
    for (indicator, _) in shared {
        hasher.update(indicator.kind.key().as_bytes());
        hasher.update(b"\0");
        hasher.update(indicator.value.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hex::encode(hasher.finalize());
    format!("campaign-{}", &digest[..16])
}

fn indicators_for(shared: &[(Indicator, usize)], kind: Kind) -> (Vec<SharedIndicator>, bool) {
    let mut items: Vec<SharedIndicator> = shared
        .iter()
        .filter(|(indicator, _)| indicator.kind == kind)
        .map(|(indicator, count)| SharedIndicator {
            value: indicator.value.clone(),
            scans: *count,
        })
        .collect();
    items.sort_by(|left, right| {
        right
            .scans
            .cmp(&left.scans)
            .then_with(|| left.value.cmp(&right.value))
    });
    let truncated = items.len() > MAX_INDICATORS_PER_KIND;
    items.truncate(MAX_INDICATORS_PER_KIND);
    (items, truncated)
}

fn linked(left: &BTreeSet<Indicator>, right: &BTreeSet<Indicator>, threshold: usize) -> bool {
    let mut weight = 0usize;
    let mut strong = false;
    for indicator in left.intersection(right) {
        weight += indicator.kind.weight();
        strong |= indicator.kind.is_strong();
    }
    strong && weight >= threshold
}

fn scan_sort_key(scan: &ScanResult) -> (u8, i128, String, String) {
    match OffsetDateTime::parse(&scan.timestamp, &Rfc3339) {
        Ok(timestamp) => (
            0,
            timestamp.unix_timestamp_nanos(),
            scan.timestamp.clone(),
            scan.id.clone(),
        ),
        Err(_) => (1, 0, scan.timestamp.clone(), scan.id.clone()),
    }
}

fn risk_level(score: u8) -> &'static str {
    match score {
        0..=29 => "safe",
        30..=69 => "warning",
        _ => "danger",
    }
}

fn indicators_of(scan: &ScanResult) -> BTreeSet<Indicator> {
    let mut out = BTreeSet::new();

    for ioc in &scan.iocs {
        if let Some(host) = ioc_host(ioc) {
            out.insert(Indicator {
                kind: Kind::IocHost,
                value: host,
            });
        }
    }

    // `ttp` already aggregates the triage/deobfuscation/emulation/sandbox
    // techniques; the triage fallback covers scans stored before `ttp`.
    if let Some(ttp) = &scan.ttp {
        for technique in &ttp.techniques {
            if let Some(id) = normalize_technique(&technique.id) {
                out.insert(Indicator {
                    kind: Kind::Technique,
                    value: id,
                });
            }
        }
    }
    if let Some(triage) = &scan.triage {
        for technique in &triage.attack_techniques {
            if let Some(id) = normalize_technique(&technique.id) {
                out.insert(Indicator {
                    kind: Kind::Technique,
                    value: id,
                });
            }
        }
    }

    for finding in &scan.rule_matches {
        let rule = truncate_chars(&crate::export::rule_id(&finding.matched_pattern), 200);
        if !rule.is_empty() {
            out.insert(Indicator {
                kind: Kind::Rule,
                value: rule,
            });
        }
        if let Some(path) = normalize_path(&finding.file_path) {
            out.insert(Indicator {
                kind: Kind::File,
                value: path,
            });
        }
    }

    for fingerprint in crate::baseline::fingerprints(&scan.rule_matches) {
        if !fingerprint.is_empty() {
            out.insert(Indicator {
                kind: Kind::Fingerprint,
                value: fingerprint,
            });
        }
    }

    out
}

fn ioc_host(ioc: &Ioc) -> Option<String> {
    let host = ioc.host.trim();
    if !host.is_empty() {
        return normalize_host(host);
    }
    // Older/imported rows may only carry the value.
    let parsed = url::Url::parse(ioc.value.trim()).ok()?;
    normalize_host(parsed.host_str()?)
}

fn normalize_host(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let raw = if raw.contains("://") {
        url::Url::parse(raw).ok()?.host_str()?.to_string()
    } else {
        raw.to_string()
    };
    let mut host = raw
        .trim()
        .trim_matches(|character| character == '[' || character == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() || host.len() > 255 {
        return None;
    }
    if host
        .chars()
        .any(|character| character.is_control() || character.is_whitespace())
    {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return (!is_noise_ip(ip)).then(|| ip.to_string());
    }
    if let Some((name, port)) = host.rsplit_once(':') {
        if !name.is_empty() && !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) {
            host = name.trim_end_matches('.').to_string();
            if let Ok(ip) = host.parse::<IpAddr>() {
                return (!is_noise_ip(ip)).then(|| ip.to_string());
            }
        }
    }
    // A single label ("intranet") or malformed leftover cannot be attributed
    // across scans.
    if !host.contains('.') || host.contains(':') || is_noise_host(&host) {
        return None;
    }
    Some(host)
}

fn is_noise_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
        }
        IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || (first & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (first & 0xffc0) == 0xfe80 // link local fe80::/10
        }
    }
}

fn is_noise_host(host: &str) -> bool {
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".test")
        || host.ends_with(".invalid")
        || host.ends_with(".example")
        || host == "example.com"
        || host.ends_with(".example.com")
        || host == "example.org"
        || host.ends_with(".example.org")
        || host == "example.net"
        || host.ends_with(".example.net")
    {
        return true;
    }
    BENIGN_HOSTS
        .iter()
        .any(|benign| host == *benign || host.ends_with(&format!(".{}", benign)))
}

fn normalize_technique(raw: &str) -> Option<String> {
    let id = raw.trim().to_ascii_uppercase();
    let (base, sub) = match id.split_once('.') {
        Some((base, sub)) => (base, Some(sub)),
        None => (id.as_str(), None),
    };
    let digits = base.strip_prefix('T')?;
    if digits.is_empty() || digits.len() > 4 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if let Some(sub) = sub {
        if sub.is_empty() || sub.len() > 3 || !sub.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
    }
    Some(id)
}

fn normalize_path(raw: &str) -> Option<String> {
    let replaced = raw.trim().replace('\\', "/");
    let mut parts = Vec::new();
    for part in replaced.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return None;
    }
    Some(truncate_chars(&parts.join("/"), 512))
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        value.to_string()
    } else {
        value.chars().take(max_chars).collect()
    }
}

struct UnionFind {
    parent: Vec<usize>,
    rank: Vec<u8>,
}

impl UnionFind {
    fn new(size: usize) -> Self {
        Self {
            parent: (0..size).collect(),
            rank: vec![0; size],
        }
    }

    fn find(&mut self, mut node: usize) -> usize {
        while self.parent[node] != node {
            self.parent[node] = self.parent[self.parent[node]];
            node = self.parent[node];
        }
        node
    }

    fn union(&mut self, left: usize, right: usize) {
        let left = self.find(left);
        let right = self.find(right);
        if left == right {
            return;
        }
        match self.rank[left].cmp(&self.rank[right]) {
            std::cmp::Ordering::Less => self.parent[left] = right,
            std::cmp::Ordering::Greater => self.parent[right] = left,
            std::cmp::Ordering::Equal => {
                self.parent[right] = left;
                self.rank[left] += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iocs::Ioc;
    use crate::ttp::{TtpReport, TtpTechnique};
    use crate::{RuleMatch, ScanResult};
    use rusqlite::Connection;

    fn rule(name: &str, file: &str, context: &str) -> RuleMatch {
        RuleMatch {
            file_path: file.to_string(),
            line_number: 1,
            matched_pattern: name.to_string(),
            severity: "high".to_string(),
            context: context.to_string(),
        }
    }

    fn ioc(kind: &str, value: &str, host: &str) -> Ioc {
        Ioc {
            kind: kind.to_string(),
            value: value.to_string(),
            host: host.to_string(),
            files: vec!["index.js".to_string()],
        }
    }

    fn technique(id: &str, name: &str, tactic: &str) -> TtpTechnique {
        TtpTechnique {
            id: id.to_string(),
            name: name.to_string(),
            tactic: tactic.to_string(),
            sources: vec!["rule:test".to_string()],
            observations: 1,
            severity: "high".to_string(),
        }
    }

    /// Built through serde so a new optional `ScanResult` field added by
    /// another module does not break these fixtures.
    fn scan(
        id: &str,
        timestamp: &str,
        repo: &str,
        risk_score: u8,
        rules: Vec<RuleMatch>,
        iocs: Vec<Ioc>,
        techniques: Vec<TtpTechnique>,
    ) -> ScanResult {
        let ttp = if techniques.is_empty() {
            None
        } else {
            Some(TtpReport {
                engine: "test".to_string(),
                techniques,
                ..Default::default()
            })
        };
        serde_json::from_value(serde_json::json!({
            "id": id,
            "repo_url": repo,
            "timestamp": timestamp,
            "total_files": 10,
            "scanned_files": 10,
            "total_matches": rules.len(),
            "risk_score": risk_score,
            "ai_analysis": null,
            "rule_matches": rules,
            "triage": null,
            "deobfuscation": null,
            "emulation": null,
            "ttp": ttp,
            "sandbox": null,
            "status": "completed",
            "duration_ms": null,
            "iocs": iocs,
            "score_breakdown": null,
            "warnings": [],
        }))
        .expect("synthetic ScanResult")
    }

    fn value_of(items: &[SharedIndicator]) -> Vec<(&str, usize)> {
        items
            .iter()
            .map(|item| (item.value.as_str(), item.scans))
            .collect()
    }

    #[test]
    fn shared_domain_ip_and_attack_make_one_campaign() {
        let finding = rule(
            "PowerShell Encoded Command",
            "scripts/install.ps1",
            "powershell -EncodedCommand AAA",
        );
        let first = scan(
            "scan-a",
            "2026-01-02T03:04:05Z",
            "https://github.com/acme/a",
            80,
            vec![finding.clone()],
            vec![
                ioc("url", "https://C2.Bad-C2.ru/gate", "C2.Bad-C2.ru."),
                ioc("ip", "http://91.92.242.133/x", "91.92.242.133"),
                ioc("url", "https://only-a.example.ru/", "only-a.example.ru"),
            ],
            vec![technique("T1059.001", "PowerShell", "Execution")],
        );
        let second = scan(
            "scan-b",
            "2026-01-03T03:04:05Z",
            "https://github.com/acme/b",
            45,
            vec![finding],
            vec![
                ioc("url", "https://c2.bad-c2.ru/other", "c2.bad-c2.ru"),
                ioc("ip", "http://91.92.242.133/y", "91.92.242.133"),
                ioc("url", "https://only-b.example.ru/", "only-b.example.ru"),
            ],
            vec![
                technique("T1059.001", "PowerShell", "Execution"),
                technique("T1105", "Ingress Tool Transfer", "Command and Control"),
            ],
        );

        let report = build_campaigns(&[first, second], DEFAULT_MIN_SHARED);
        assert_eq!(report.campaigns.len(), 1);
        let campaign = &report.campaigns[0];
        assert_eq!(campaign.scan_count, 2);
        assert_eq!(campaign.scan_ids, vec!["scan-a", "scan-b"]);
        assert!(!campaign.scans_truncated);
        assert_eq!(campaign.max_risk_score, 80);
        assert_eq!(campaign.risk_level, "danger");
        assert_eq!(campaign.first_seen, "2026-01-02T03:04:05Z");
        assert_eq!(campaign.last_seen, "2026-01-03T03:04:05Z");
        assert!(campaign.id.starts_with("campaign-"));
        assert_eq!(campaign.id.len(), "campaign-".len() + 16);
        assert_eq!(
            value_of(&campaign.shared.ioc_hosts),
            vec![("91.92.242.133", 2), ("c2.bad-c2.ru", 2)]
        );
        assert_eq!(
            value_of(&campaign.shared.techniques),
            vec![("T1059.001", 2)]
        );
        assert_eq!(
            value_of(&campaign.shared.rules),
            vec![("powershell-encoded-command", 2)]
        );
        assert_eq!(
            value_of(&campaign.shared.files),
            vec![("scripts/install.ps1", 2)]
        );
        assert_eq!(campaign.shared.fingerprints.len(), 1);
        assert_eq!(campaign.shared.fingerprints[0].scans, 2);
        // 2 hosts * 3 + technique 2 + rule 2 + fingerprint 2 + file 1
        assert_eq!(campaign.shared_weight, 13);
        assert_eq!(campaign.shared_indicator_count, 6);
        assert_eq!(report.scans_considered, 2);
        assert_eq!(report.total_campaigns, 1);
        assert_eq!(report.scans_in_campaigns, 2);
        assert!(!report.truncated);
    }

    #[test]
    fn scans_without_a_shared_indicator_stay_separate() {
        // Both scans touch index.js; a shared file path alone (weight 1) is
        // not enough to link them.
        let first = scan(
            "scan-a",
            "2026-01-02T00:00:00Z",
            "repo-a",
            70,
            vec![rule("Dynamic Import/Load", "index.js", "require(x)")],
            vec![ioc("url", "https://one.bad-c2.ru/x", "one.bad-c2.ru")],
            vec![technique("T1059.001", "PowerShell", "Execution")],
        );
        let second = scan(
            "scan-b",
            "2026-01-03T00:00:00Z",
            "repo-b",
            20,
            vec![rule("Discord Webhook", "index.js", "webhook")],
            vec![ioc("url", "https://two.bad-c2.ru/x", "two.bad-c2.ru")],
            vec![technique(
                "T1566.001",
                "Spearphishing Attachment",
                "Initial Access",
            )],
        );
        let report = build_campaigns(&[first, second], DEFAULT_MIN_SHARED);
        assert!(report.campaigns.is_empty());
        assert_eq!(report.total_campaigns, 0);
        assert_eq!(report.scans_considered, 2);
        assert_eq!(report.scans_in_campaigns, 0);
    }

    #[test]
    fn clustering_is_transitive_and_scan_order_independent() {
        let first = scan(
            "scan-a",
            "2026-01-01T00:00:00Z",
            "repo-a",
            10,
            vec![rule("Rule A", "a.js", "a")],
            vec![ioc(
                "url",
                "https://shared-x.bad-c2.ru/",
                "shared-x.bad-c2.ru",
            )],
            vec![],
        );
        let middle = scan(
            "scan-b",
            "2026-01-02T00:00:00Z",
            "repo-b",
            40,
            vec![rule("Rule B", "b.js", "b")],
            vec![ioc(
                "url",
                "https://shared-x.bad-c2.ru/",
                "shared-x.bad-c2.ru",
            )],
            vec![technique(
                "T1105",
                "Ingress Tool Transfer",
                "Command and Control",
            )],
        );
        let last = scan(
            "scan-c",
            "2026-01-03T00:00:00Z",
            "repo-c",
            90,
            vec![rule("Rule C", "c.js", "c")],
            vec![ioc("url", "https://only-c.bad-c2.ru/", "only-c.bad-c2.ru")],
            vec![technique(
                "T1105",
                "Ingress Tool Transfer",
                "Command and Control",
            )],
        );

        // A links to B through the IOC host; B links to C through T1105.
        let report = build_campaigns(
            &[first.clone(), middle.clone(), last.clone()],
            DEFAULT_MIN_SHARED,
        );
        assert_eq!(report.campaigns.len(), 1);
        let campaign = &report.campaigns[0];
        assert_eq!(campaign.scan_count, 3);
        assert_eq!(campaign.scan_ids, vec!["scan-a", "scan-b", "scan-c"]);
        assert_eq!(campaign.max_risk_score, 90);
        assert_eq!(campaign.risk_level, "danger");
        assert_eq!(campaign.first_seen, "2026-01-01T00:00:00Z");
        assert_eq!(campaign.last_seen, "2026-01-03T00:00:00Z");
        assert_eq!(
            value_of(&campaign.shared.ioc_hosts),
            vec![("shared-x.bad-c2.ru", 2)]
        );
        assert_eq!(value_of(&campaign.shared.techniques), vec![("T1105", 2)]);
        // only-c is in one scan only, so it is not a shared indicator.
        assert!(!campaign
            .shared
            .ioc_hosts
            .iter()
            .any(|item| item.value == "only-c.bad-c2.ru"));

        // Determinism: any input order, same JSON and same campaign id.
        let forward = build_campaigns(
            &[first.clone(), middle.clone(), last.clone()],
            DEFAULT_MIN_SHARED,
        );
        let reversed = build_campaigns(
            &[last.clone(), middle.clone(), first.clone()],
            DEFAULT_MIN_SHARED,
        );
        assert_eq!(to_json(&forward).unwrap(), to_json(&reversed).unwrap());
        assert_eq!(forward.campaigns[0].id, reversed.campaigns[0].id);
        // One extra unrelated scan does not change the existing campaign id.
        let unrelated = scan(
            "scan-d",
            "2026-01-04T00:00:00Z",
            "repo-d",
            0,
            vec![rule("Rule D", "d.js", "d")],
            vec![ioc("url", "https://d-only.bad-c2.ru/", "d-only.bad-c2.ru")],
            vec![technique("T1486", "Data Encrypted for Impact", "Impact")],
        );
        let extended = build_campaigns(&[first, middle, last, unrelated], DEFAULT_MIN_SHARED);
        assert_eq!(extended.campaigns.len(), 1);
        assert_eq!(extended.campaigns[0].id, forward.campaigns[0].id);
        assert_eq!(
            extended.campaigns[0].scan_ids,
            forward.campaigns[0].scan_ids
        );
    }

    #[test]
    fn loose_intersections_need_enough_weight_and_a_strong_indicator() {
        let ioc_only_a = scan(
            "only-ioc-a",
            "2026-01-01T00:00:00Z",
            "repo-a",
            10,
            vec![rule("Rule A", "a.js", "a")],
            vec![ioc("url", "https://shared.bad-c2.ru/", "shared.bad-c2.ru")],
            vec![],
        );
        let ioc_only_b = scan(
            "only-ioc-b",
            "2026-01-02T00:00:00Z",
            "repo-b",
            10,
            vec![rule("Rule B", "b.js", "b")],
            vec![ioc("url", "https://shared.bad-c2.ru/", "shared.bad-c2.ru")],
            vec![],
        );
        // One shared IOC host = weight 3: links at 2, not at 4.
        assert_eq!(
            build_campaigns(&[ioc_only_a.clone(), ioc_only_b.clone()], 2)
                .campaigns
                .len(),
            1
        );
        assert!(
            build_campaigns(&[ioc_only_a.clone(), ioc_only_b.clone()], 4)
                .campaigns
                .is_empty()
        );

        // One shared ATT&CK technique = weight 2: links at 2, not at 3.
        let ttp_only_a = scan(
            "only-ttp-a",
            "2026-01-01T00:00:00Z",
            "repo-a",
            10,
            vec![rule("Rule A", "a.js", "a")],
            vec![],
            vec![technique("T1059.001", "PowerShell", "Execution")],
        );
        let ttp_only_b = scan(
            "only-ttp-b",
            "2026-01-02T00:00:00Z",
            "repo-b",
            10,
            vec![rule("Rule B", "b.js", "b")],
            vec![],
            vec![technique("T1059.001", "PowerShell", "Execution")],
        );
        assert_eq!(
            build_campaigns(&[ttp_only_a.clone(), ttp_only_b.clone()], 2)
                .campaigns
                .len(),
            1
        );
        assert!(build_campaigns(&[ttp_only_a, ttp_only_b], 3)
            .campaigns
            .is_empty());

        // Shared files only: never links, even at threshold 1.
        let file_a = scan(
            "file-a",
            "2026-01-01T00:00:00Z",
            "repo-a",
            10,
            vec![rule("Rule A", "index.js", "a")],
            vec![],
            vec![],
        );
        let file_b = scan(
            "file-b",
            "2026-01-02T00:00:00Z",
            "repo-b",
            10,
            vec![rule("Rule B", "index.js", "b")],
            vec![],
            vec![],
        );
        assert!(build_campaigns(&[file_a, file_b], 1).campaigns.is_empty());

        // Zero threshold is treated as 1, not "link everything".
        assert_eq!(build_campaigns(&[ioc_only_a, ioc_only_b], 0).min_shared, 1);
    }

    #[test]
    fn private_and_placeholder_hosts_are_normalized_but_never_link() {
        // Two scans sharing only loopback/private/placeholder/benign hosts and
        // a private IP must stay separate.
        let noise = |id: &str, timestamp: &str, rule_name: &str, file: &str| {
            scan(
                id,
                timestamp,
                "repo",
                10,
                vec![rule(rule_name, file, rule_name)],
                vec![
                    ioc("url", "http://localhost:3000/x", "localhost"),
                    ioc("url", "http://127.0.0.1/x", "127.0.0.1"),
                    ioc("url", "http://192.168.1.4/x", "192.168.1.4"),
                    ioc("url", "https://github.com/x/y", "github.com"),
                    ioc("url", "https://example.com/x", "example.com"),
                    ioc("url", "http://db.internal/x", "db.internal"),
                ],
                vec![],
            )
        };
        let report = build_campaigns(
            &[
                noise("noise-a", "2026-01-01T00:00:00Z", "Rule A", "a.js"),
                noise("noise-b", "2026-01-02T00:00:00Z", "Rule B", "b.js"),
            ],
            DEFAULT_MIN_SHARED,
        );
        assert!(report.campaigns.is_empty());

        // Representation differences of the same public host still link.
        let upper = scan(
            "upper",
            "2026-01-01T00:00:00Z",
            "repo-a",
            10,
            vec![],
            vec![
                ioc("url", "https://EVIL-C2.TOP./x", "EVIL-C2.TOP."),
                ioc("url", "http://EVIL-C2.TOP:8443/x", "EVIL-C2.TOP:8443"),
            ],
            vec![],
        );
        let lower = scan(
            "lower",
            "2026-01-02T00:00:00Z",
            "repo-b",
            10,
            vec![],
            vec![ioc("url", "https://evil-c2.top/y", "evil-c2.top")],
            vec![],
        );
        let report = build_campaigns(&[upper, lower], DEFAULT_MIN_SHARED);
        assert_eq!(report.campaigns.len(), 1);
        assert_eq!(
            value_of(&report.campaigns[0].shared.ioc_hosts),
            vec![("evil-c2.top", 2)]
        );
    }

    #[test]
    fn large_campaign_bounds_output_but_keeps_counts() {
        // 60 scans all referencing the same host: one campaign, 50 newest ids.
        let scans: Vec<ScanResult> = (0..60)
            .map(|index| {
                let day = 1 + index / 24;
                let hour = index % 24;
                scan(
                    &format!("bulk-{:02}", index),
                    &format!("2026-01-{:02}T{:02}:00:00Z", day, hour),
                    &format!("repo-{}", index),
                    (index % 100) as u8,
                    vec![],
                    vec![ioc(
                        "url",
                        "https://campaign-c2.bad-c2.ru/",
                        "campaign-c2.bad-c2.ru",
                    )],
                    vec![],
                )
            })
            .collect();
        let report = build_campaigns(&scans, DEFAULT_MIN_SHARED);
        assert_eq!(report.campaigns.len(), 1);
        let campaign = &report.campaigns[0];
        assert_eq!(campaign.scan_count, 60);
        assert_eq!(campaign.scan_ids.len(), MAX_SCANS_PER_CAMPAIGN);
        assert_eq!(campaign.scan_ids.first().unwrap(), "bulk-10");
        assert_eq!(campaign.scan_ids.last().unwrap(), "bulk-59");
        assert!(campaign.scans_truncated);
        assert_eq!(campaign.first_seen, "2026-01-01T00:00:00Z");
        assert_eq!(campaign.last_seen, "2026-01-03T11:00:00Z");
        // risk_score = index % 100, and the oldest 10 scans are cut off.
        assert_eq!(campaign.max_risk_score, 59);
        assert_eq!(campaign.shared.ioc_hosts[0].scans, 60);
        assert_eq!(report.scans_considered, 60);

        let text = format_text(&report);
        assert!(text.contains("showing newest 50 of 60"));
        assert_eq!(to_json(&report).unwrap(), to_json(&report).unwrap());
    }

    #[test]
    fn text_and_json_reports_render_and_escape_hostile_values() {
        let hostile_rule = rule("Rule\nwith fake line", "src/a\nfake.js", "context");
        let hostile = scan(
            "scan-hostile",
            "2026-01-01T00:00:00Z",
            "repo-a",
            95,
            vec![hostile_rule],
            vec![ioc("url", "https://evil.example.ru/x", "evil.example.ru")],
            vec![technique("T1059.001", "PowerShell", "Execution")],
        );
        let other = scan(
            "scan-other",
            "2026-01-02T00:00:00Z",
            "repo-b",
            50,
            vec![rule("Rule\nwith fake line", "src/a\nfake.js", "context")],
            vec![ioc("url", "https://evil.example.ru/y", "evil.example.ru")],
            vec![technique("T1059.001", "PowerShell", "Execution")],
        );
        let report = build_campaigns(&[hostile, other], DEFAULT_MIN_SHARED);
        assert_eq!(report.campaigns.len(), 1);
        assert_eq!(report.campaigns[0].risk_level, "danger");

        let text = format_text(&report);
        assert!(text.contains("Cross-scan campaign report"));
        assert!(text.contains(&report.campaigns[0].id));
        assert!(text.contains("evil.example.ru (2 scans)"));
        assert!(text.contains("T1059.001 (2 scans)"));
        assert!(text.contains("src/a fake.js (2 scans)"));
        // A newline in a rule name cannot start a forged report line.
        assert_eq!(
            text.lines()
                .filter(|line| line.starts_with("campaign-"))
                .count(),
            1
        );

        let json = to_json(&report).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            parsed["campaigns"][0]["scan_ids"],
            serde_json::json!(["scan-hostile", "scan-other"])
        );
        assert_eq!(parsed["min_shared"], serde_json::json!(DEFAULT_MIN_SHARED));
        assert_eq!(
            parsed["campaigns"][0]["max_risk_score"],
            serde_json::json!(95)
        );
        // JSON round-trips through Deserialize for future API handlers.
        let decoded: CampaignReport = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, report);
    }

    #[test]
    fn empty_history_reports_no_campaigns() {
        let report = build_campaigns(&[], DEFAULT_MIN_SHARED);
        assert!(report.campaigns.is_empty());
        assert_eq!(report.scans_considered, 0);
        assert_eq!(report.total_campaigns, 0);
        let text = format_text(&report);
        assert!(text.contains("No cross-scan campaigns found"));
        let single = scan(
            "solo",
            "2026-01-01T00:00:00Z",
            "repo",
            10,
            vec![rule("Rule", "a.js", "a")],
            vec![ioc("url", "https://only.bad-c2.ru/", "only.bad-c2.ru")],
            vec![technique("T1059.001", "PowerShell", "Execution")],
        );
        assert!(build_campaigns(&[single], DEFAULT_MIN_SHARED)
            .campaigns
            .is_empty());
    }

    #[test]
    fn loads_completed_scans_from_history_and_clusters_them() {
        let conn = Connection::open_in_memory().unwrap();
        crate::db::ensure_schema(&conn).unwrap();

        let finding = rule(
            "PowerShell Encoded Command",
            "scripts/install.ps1",
            "powershell -EncodedCommand AAA",
        );
        let first = scan(
            "db-a",
            "2026-02-01T00:00:00Z",
            "https://github.com/acme/a",
            70,
            vec![finding.clone()],
            vec![
                ioc("url", "https://db-c2.bad-c2.ru/x", "db-c2.bad-c2.ru"),
                ioc("ip", "http://91.92.242.133/x", "91.92.242.133"),
            ],
            vec![technique("T1059.001", "PowerShell", "Execution")],
        );
        let second = scan(
            "db-b",
            "2026-02-02T00:00:00Z",
            "https://github.com/acme/b",
            20,
            vec![finding],
            vec![
                ioc("url", "https://db-c2.bad-c2.ru/y", "db-c2.bad-c2.ru"),
                ioc("ip", "http://91.92.242.133/y", "91.92.242.133"),
            ],
            vec![technique("T1059.001", "PowerShell", "Execution")],
        );
        let unrelated = scan(
            "db-c",
            "2026-02-03T00:00:00Z",
            "https://github.com/acme/c",
            10,
            vec![rule("Other Rule", "other.js", "other")],
            vec![ioc(
                "url",
                "https://unrelated.bad-c2.ru/x",
                "unrelated.bad-c2.ru",
            )],
            vec![],
        );

        for item in [&first, &second, &unrelated] {
            queue_scan(&conn, &item.id, &item.repo_url, &item.timestamp);
            assert!(crate::db::save_scan_on(&conn, item).unwrap());
        }
        // Queued and running rows must not be loaded for correlation.
        queue_scan(&conn, "db-queued", "repo-q", "2026-02-04T00:00:00Z");
        conn.execute(
            "INSERT INTO scan_history (id, repo_url, timestamp, total_files, scanned_files, risk_score, total_matches, status, rule_matches_json)
             VALUES ('db-running', 'repo-r', '2026-02-04T00:00:00Z', 0, 0, 0, 0, 'running', '[]')",
            [],
        )
        .unwrap();
        // A failed scan is finished but not a completed result.
        queue_scan(&conn, "db-failed", "repo-f", "2026-02-04T00:00:00Z");
        conn.execute(
            "UPDATE scan_history SET status = 'failed: clone error' WHERE id = 'db-failed'",
            [],
        )
        .unwrap();

        let loaded = crate::db::load_finished_scans_on(&conn, 200).unwrap();
        assert_eq!(
            loaded
                .iter()
                .map(|item| item.id.as_str())
                .collect::<Vec<_>>(),
            vec!["db-c", "db-b", "db-a"]
        );
        // Round-trip of the JSON columns.
        let loaded_b = loaded.iter().find(|item| item.id == "db-b").unwrap();
        assert_eq!(loaded_b.rule_matches, second.rule_matches);
        assert_eq!(loaded_b.iocs, second.iocs);
        assert_eq!(loaded_b.status, "completed");
        assert_eq!(loaded_b.risk_score, 20);
        assert_eq!(
            loaded_b
                .ttp
                .as_ref()
                .unwrap()
                .techniques
                .iter()
                .map(|item| item.id.as_str())
                .collect::<Vec<_>>(),
            vec!["T1059.001"]
        );

        // Limit keeps the newest completed scans.
        let limited = crate::db::load_finished_scans_on(&conn, 2).unwrap();
        assert_eq!(
            limited
                .iter()
                .map(|item| item.id.as_str())
                .collect::<Vec<_>>(),
            vec!["db-c", "db-b"]
        );

        let report = build_campaigns(&loaded, DEFAULT_MIN_SHARED);
        assert_eq!(report.campaigns.len(), 1);
        let campaign = &report.campaigns[0];
        assert_eq!(campaign.scan_ids, vec!["db-a", "db-b"]);
        assert_eq!(campaign.max_risk_score, 70);
        assert_eq!(campaign.risk_level, "danger");
        assert_eq!(
            value_of(&campaign.shared.ioc_hosts),
            vec![("91.92.242.133", 2), ("db-c2.bad-c2.ru", 2)]
        );
    }

    fn queue_scan(conn: &Connection, id: &str, repo: &str, timestamp: &str) {
        conn.execute(
            "INSERT INTO scan_history (id, repo_url, timestamp, total_files, scanned_files, risk_score, total_matches, status, rule_matches_json)
             VALUES (?1, ?2, ?3, 0, 0, 0, 0, 'queued', '[]')",
            rusqlite::params![id, repo, timestamp],
        )
        .unwrap();
    }
}
