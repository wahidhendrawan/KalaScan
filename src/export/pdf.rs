//! PDF report: one self-contained PDF 1.4 document per scan, built without
//! dependencies. Text is ASCII only, wrapped and escaped, so scanned content
//! cannot break the document or inject PDF operators.

use super::{render_risk_badge, risk_score_to_level, score_parts, severity_sort_key};
use crate::ScanResult;

const PAGE_WIDTH: i32 = 595;
const PAGE_HEIGHT: i32 = 842;
const MARGIN_X: i32 = 44;
const TOP_Y: i32 = 786;
const BOTTOM_Y: i32 = 60;
const WRAP_COLUMNS: usize = 90;
const MAX_FINDINGS: usize = 40;
const MAX_IOCS: usize = 40;
const MAX_TECHNIQUES: usize = 40;
const MAX_CONTEXT_CHARS: usize = 140;
const MAX_TITLE_CHARS: usize = 200;

/// A line style: which built-in font, size and colour it is drawn with.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    Title,
    Heading,
    Body,
    Mono,
    Small,
}

impl Style {
    /// Vertical space the line takes, in points.
    fn height(self) -> i32 {
        match self {
            Style::Title => 28,
            Style::Heading => 22,
            Style::Body => 14,
            Style::Mono => 12,
            Style::Small => 12,
        }
    }

    /// Built-in Type1 font resource: Helvetica, Helvetica-Bold or Courier.
    fn font(self) -> &'static str {
        match self {
            Style::Title | Style::Heading => "F2",
            Style::Body | Style::Small => "F1",
            Style::Mono => "F3",
        }
    }

    fn size(self) -> &'static str {
        match self {
            Style::Title => "20",
            Style::Heading => "12.5",
            Style::Body => "10",
            Style::Mono => "8.5",
            Style::Small => "8",
        }
    }

    fn color(self) -> &'static str {
        match self {
            Style::Title => "0.05 0.1 0.22",
            Style::Heading => "0.08 0.22 0.42",
            Style::Body => "0.1 0.1 0.1",
            Style::Mono => "0.15 0.15 0.15",
            Style::Small => "0.35 0.35 0.35",
        }
    }
}

/// One layout item: text (already clean and wrapped) or vertical space.
enum Item {
    Text(Style, String),
    Gap(i32),
}

/// A line placed on a page, with its baseline.
struct Placed {
    style: Style,
    text: String,
    baseline: i32,
}

/// Render a scan as a multi-page PDF 1.4 document.
///
/// Deterministic: the same result yields the same bytes. The document holds
/// the scan identity and verdict, score breakdown, at most 40 findings, IOCs,
/// ATT&CK techniques and warnings; every page carries a footer.
pub fn export_pdf(result: &ScanResult) -> Vec<u8> {
    let items = build_items(result);
    let pages = paginate(&items);
    render(result, &pages)
}

// ── Text sanitising and wrapping ─────────────────────────────────────────

/// Replace every character that is not printable ASCII. Tabs become spaces
/// and other control or non-ASCII characters become `?`, so the PDF stays
/// ASCII whatever the scanned code (or repo URL, scan id) contains.
fn ascii(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\t' => ' ',
            c if (' '..='~').contains(&c) => c,
            _ => '?',
        })
        .collect()
}

/// Escape the three characters a PDF literal string reserves: `\`, `(`, `)`.
fn escape_pdf(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            c => out.push(c),
        }
    }
    out
}

/// Wrap one cleaned line at `width` columns, breaking words that are longer
/// than the width. Input must already be ASCII (so byte indexes are safe).
fn wrap_line(line: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut out = Vec::new();
    let mut current = String::new();
    for word in line.split_whitespace() {
        if current.is_empty() {
            let mut rest = word;
            while rest.len() > width {
                out.push(rest[..width].to_string());
                rest = &rest[width..];
            }
            current.push_str(rest);
        } else if current.len() + 1 + word.len() <= width {
            current.push(' ');
            current.push_str(word);
        } else {
            out.push(std::mem::take(&mut current));
            let mut rest = word;
            while rest.len() > width {
                out.push(rest[..width].to_string());
                rest = &rest[width..];
            }
            current.push_str(rest);
        }
    }
    out.push(current);
    out
}

/// Clean `text` (line breaks split lines, non-ASCII replaced, wraps applied).
fn wrap_clean(text: &str, width: usize) -> Vec<String> {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = Vec::new();
    for raw in normalized.split('\n') {
        let clean = ascii(raw);
        out.extend(wrap_line(&clean, width));
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

fn truncate_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

// ── Document model ───────────────────────────────────────────────────────

fn push_text(items: &mut Vec<Item>, style: Style, text: &str) {
    for line in wrap_clean(text, WRAP_COLUMNS) {
        items.push(Item::Text(style, line));
    }
}

fn join_limited(values: &[String], max: usize) -> String {
    if values.is_empty() {
        return "-".to_string();
    }
    let shown = values
        .iter()
        .take(max)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if values.len() > max {
        format!("{} (+{} more)", shown, values.len() - max)
    } else {
        shown
    }
}

fn build_items(result: &ScanResult) -> Vec<Item> {
    let mut items: Vec<Item> = Vec::new();
    let level = risk_score_to_level(result.risk_score);
    let (_, badge) = render_risk_badge(result.risk_score);

    push_text(&mut items, Style::Title, "KalaScan Security Report");
    push_text(
        &mut items,
        Style::Small,
        &format!("Generated by KalaScan v{}", env!("CARGO_PKG_VERSION")),
    );
    items.push(Item::Gap(10));

    // ── Scan identity ────────────────────────────────────────────────────
    push_text(&mut items, Style::Heading, "Scan");
    push_text(
        &mut items,
        Style::Body,
        &format!("Repository: {}", result.repo_url),
    );
    push_text(&mut items, Style::Body, &format!("Scan ID: {}", result.id));
    push_text(
        &mut items,
        Style::Body,
        &format!("Timestamp: {}", result.timestamp),
    );
    push_text(
        &mut items,
        Style::Body,
        &format!("Status: {}", result.status),
    );
    push_text(
        &mut items,
        Style::Body,
        &format!(
            "Files: {} total, {} scanned | Findings: {}",
            result.total_files, result.scanned_files, result.total_matches
        ),
    );
    items.push(Item::Gap(10));

    // ── Risk score and verdict ───────────────────────────────────────────
    push_text(&mut items, Style::Heading, "Risk Assessment");
    push_text(
        &mut items,
        Style::Body,
        &format!("Risk Score: {} / 100", result.risk_score),
    );
    push_text(
        &mut items,
        Style::Body,
        &format!("Verdict: {} | Level: {}", badge, level),
    );
    if let Some(breakdown) = &result.score_breakdown {
        if !breakdown.model.is_empty() {
            push_text(
                &mut items,
                Style::Body,
                &format!("Score Model: {}", breakdown.model),
            );
        }
    }
    match score_parts(result) {
        Some(parts) => push_text(
            &mut items,
            Style::Body,
            &format!("Score Breakdown: {}", parts),
        ),
        None => push_text(&mut items, Style::Body, "Score Breakdown: not recorded"),
    }
    items.push(Item::Gap(10));

    // ── AI analysis ──────────────────────────────────────────────────────
    push_text(&mut items, Style::Heading, "AI Deep Analysis");
    match &result.ai_analysis {
        Some(ai) => {
            push_text(
                &mut items,
                Style::Body,
                &format!("Malicious: {}", if ai.is_malicious { "YES" } else { "No" }),
            );
            push_text(
                &mut items,
                Style::Body,
                &format!("Malware Type: {}", ai.malware_type),
            );
            push_text(
                &mut items,
                Style::Body,
                &format!("Threat Summary: {}", ai.threat_summary),
            );
            push_text(
                &mut items,
                Style::Body,
                &format!("Recommendation: {}", ai.recommendation),
            );
            for line in ai.suspicious_lines.iter().take(10) {
                push_text(&mut items, Style::Small, &format!("- {}", line));
            }
        }
        None => push_text(&mut items, Style::Body, "AI analysis was not performed."),
    }
    items.push(Item::Gap(10));

    // ── Findings (highest severity first, at most 40) ────────────────────
    let mut sorted: Vec<&crate::RuleMatch> = result.rule_matches.iter().collect();
    sorted.sort_by_key(|m| severity_sort_key(&m.severity));
    push_text(
        &mut items,
        Style::Heading,
        &format!("Findings ({})", sorted.len()),
    );
    if sorted.is_empty() {
        push_text(&mut items, Style::Body, "No rule matches found.");
    } else {
        let shown = sorted.len().min(MAX_FINDINGS);
        if sorted.len() > shown {
            push_text(
                &mut items,
                Style::Small,
                &format!(
                    "Showing first {} of {} findings; {} more omitted.",
                    shown,
                    sorted.len(),
                    sorted.len() - shown
                ),
            );
        }
        for m in sorted.iter().take(shown) {
            push_text(
                &mut items,
                Style::Mono,
                &format!(
                    "[{}] {} | {}:{}",
                    m.severity.to_uppercase(),
                    m.matched_pattern,
                    m.file_path,
                    m.line_number
                ),
            );
            let context = m.context.trim();
            if !context.is_empty() {
                let context = truncate_chars(context, MAX_CONTEXT_CHARS);
                push_text(&mut items, Style::Small, &format!("    {}", context));
            }
        }
    }
    items.push(Item::Gap(10));

    // ── IOCs ─────────────────────────────────────────────────────────────
    push_text(
        &mut items,
        Style::Heading,
        &format!("Indicators of Compromise ({})", result.iocs.len()),
    );
    if result.iocs.is_empty() {
        push_text(&mut items, Style::Body, "No IOCs recorded.");
    } else {
        let shown = result.iocs.len().min(MAX_IOCS);
        if result.iocs.len() > shown {
            push_text(
                &mut items,
                Style::Small,
                &format!(
                    "Showing first {} of {} IOCs; {} more omitted.",
                    shown,
                    result.iocs.len(),
                    result.iocs.len() - shown
                ),
            );
        }
        for ioc in result.iocs.iter().take(shown) {
            push_text(
                &mut items,
                Style::Mono,
                &format!(
                    "[{}] {} | host: {} | files: {}",
                    ioc.kind,
                    ioc.value,
                    ioc.host,
                    join_limited(&ioc.files, 6)
                ),
            );
        }
    }
    items.push(Item::Gap(10));

    // ── ATT&CK techniques ────────────────────────────────────────────────
    let mut technique_lines: Vec<String> = Vec::new();
    if let Some(ttp) = &result.ttp {
        for technique in &ttp.techniques {
            technique_lines.push(format!(
                "{} | {} | {} | {} | {} obs",
                technique.id,
                technique.name,
                technique.tactic,
                technique.severity,
                technique.observations
            ));
        }
    }
    if technique_lines.is_empty() {
        // No TTP report (or none mapped): what the deep passes observed.
        let mut techniques: Vec<(String, String, String)> = Vec::new();
        let mut add = |technique: &crate::attack::AttackTechnique| {
            if !techniques.iter().any(|(id, _, _)| id == &technique.id) {
                techniques.push((
                    technique.id.clone(),
                    technique.name.clone(),
                    technique.tactic.clone(),
                ));
            }
        };
        if let Some(report) = &result.triage {
            for technique in &report.attack_techniques {
                add(technique);
            }
        }
        if let Some(report) = &result.deobfuscation {
            for technique in &report.attack_techniques {
                add(technique);
            }
        }
        if let Some(report) = &result.emulation {
            for technique in &report.attack_techniques {
                add(technique);
            }
        }
        if let Some(report) = &result.sandbox {
            for technique in &report.attack_techniques {
                add(technique);
            }
        }
        for (id, name, tactic) in techniques {
            technique_lines.push(format!("{} | {} | {}", id, name, tactic));
        }
    }
    push_text(
        &mut items,
        Style::Heading,
        &format!("ATT&CK Techniques ({})", technique_lines.len()),
    );
    if technique_lines.is_empty() {
        push_text(&mut items, Style::Body, "No ATT&CK techniques mapped.");
    } else {
        let shown = technique_lines.len().min(MAX_TECHNIQUES);
        if technique_lines.len() > shown {
            push_text(
                &mut items,
                Style::Small,
                &format!(
                    "Showing first {} of {} techniques; {} more omitted.",
                    shown,
                    technique_lines.len(),
                    technique_lines.len() - shown
                ),
            );
        }
        for line in technique_lines.iter().take(shown) {
            push_text(&mut items, Style::Mono, line);
        }
    }
    items.push(Item::Gap(10));

    // ── Warnings ─────────────────────────────────────────────────────────
    push_text(
        &mut items,
        Style::Heading,
        &format!("Warnings ({})", result.warnings.len()),
    );
    if result.warnings.is_empty() {
        push_text(&mut items, Style::Body, "No warnings recorded.");
    } else {
        for warning in &result.warnings {
            push_text(&mut items, Style::Body, &format!("- {}", warning));
        }
    }

    items
}

/// Split items across pages. A heading needs room for itself and two body
/// lines, so it never ends up alone at the bottom of a page.
fn paginate(items: &[Item]) -> Vec<Vec<Placed>> {
    let mut pages: Vec<Vec<Placed>> = vec![Vec::new()];
    let mut cursor = TOP_Y;
    for item in items {
        match item {
            Item::Gap(height) => {
                cursor = (cursor - height).max(BOTTOM_Y);
            }
            Item::Text(style, text) => {
                let height = style.height();
                let keep = if *style == Style::Heading {
                    height + Style::Body.height() * 2
                } else {
                    height
                };
                let page = pages.last_mut().expect("pages is never empty");
                if !page.is_empty() && cursor - keep < BOTTOM_Y {
                    pages.push(Vec::new());
                    cursor = TOP_Y;
                }
                let baseline = cursor - ((height as f64) * 0.75) as i32;
                pages
                    .last_mut()
                    .expect("pages is never empty")
                    .push(Placed {
                        style: *style,
                        text: text.clone(),
                        baseline,
                    });
                cursor -= height;
            }
        }
    }
    pages
}

// ── PDF objects ──────────────────────────────────────────────────────────

fn font_object(base_font: &str) -> String {
    format!(
        "<< /Type /Font /Subtype /Type1 /BaseFont /{} /Encoding /WinAnsiEncoding >>",
        base_font
    )
}

fn render(result: &ScanResult, pages: &[Vec<Placed>]) -> Vec<u8> {
    let total = pages.len();
    let short_id = truncate_chars(&ascii(&result.id), 40);

    // One content stream per page: drawn lines, a rule and a footer.
    let mut contents: Vec<String> = Vec::with_capacity(total);
    for (index, page) in pages.iter().enumerate() {
        let mut stream = String::new();
        stream.push_str("0.75 0.75 0.75 RG 0.5 w 44 46 m 551 46 l S\n");
        for placed in page {
            let style = placed.style;
            stream.push_str(&format!(
                "{} rg BT /{} {} Tf 1 0 0 1 {} {} Tm ({}) Tj ET\n",
                style.color(),
                style.font(),
                style.size(),
                MARGIN_X,
                placed.baseline,
                escape_pdf(&placed.text)
            ));
        }
        let footer = ascii(&format!(
            "KalaScan v{} | Scan {} | Page {} of {}",
            env!("CARGO_PKG_VERSION"),
            short_id,
            index + 1,
            total
        ));
        stream.push_str(&format!(
            "0.4 0.4 0.4 rg BT /F1 8 Tf 1 0 0 1 {} 28 Tm ({}) Tj ET",
            MARGIN_X,
            escape_pdf(&truncate_chars(&footer, WRAP_COLUMNS))
        ));
        contents.push(stream);
    }

    // Object numbers: 1 catalog, 2 pages, 3-5 fonts, 6 info, then two per
    // page (page object, content stream).
    let kids: Vec<String> = (0..total).map(|i| format!("{} 0 R", 7 + 2 * i)).collect();
    let title = truncate_chars(
        &ascii(&format!("KalaScan Security Report - {}", result.repo_url)),
        MAX_TITLE_CHARS,
    );
    let mut objects: Vec<String> = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kids.join(" "),
            total
        ),
        font_object("Helvetica"),
        font_object("Helvetica-Bold"),
        font_object("Courier"),
        format!(
            "<< /Producer (KalaScan v{}) /Title ({}) >>",
            env!("CARGO_PKG_VERSION"),
            escape_pdf(&title)
        ),
    ];
    for (index, stream) in contents.iter().enumerate() {
        let data = stream.trim_end_matches('\n');
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {} {}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {} 0 R >>",
            PAGE_WIDTH,
            PAGE_HEIGHT,
            8 + 2 * index
        ));
        objects.push(format!(
            "<< /Length {} >>\nstream\n{}\nendstream",
            data.len(),
            data
        ));
    }

    // Serialise: header, objects (recording offsets), xref, trailer, EOF.
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets = Vec::with_capacity(objects.len());
    for (index, object) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
        out.extend_from_slice(object.as_bytes());
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_offset = out.len();
    let size = objects.len() + 1;
    let mut tail = format!("xref\n0 {}\n0000000000 65535 f \n", size);
    for offset in &offsets {
        tail.push_str(&format!("{:010} 00000 n \n", offset));
    }
    tail.push_str(&format!(
        "trailer\n<< /Size {} /Root 1 0 R /Info 6 0 R >>\nstartxref\n{}\n%%EOF\n",
        size, xref_offset
    ));
    out.extend_from_slice(tail.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::tests::sample_result;
    use crate::iocs::Ioc;
    use crate::score::{ScoreBreakdown, ScorePart};
    use crate::RuleMatch;

    /// The PDF is pure ASCII by construction; every helper below can then
    /// index it as bytes/characters.
    fn as_text(pdf: &[u8]) -> String {
        String::from_utf8(pdf.to_vec()).expect("the PDF is ASCII")
    }

    /// Verify the syntax a viewer relies on: header, xref at `startxref`, every
    /// object at its recorded offset, trailer and `%%EOF`.
    fn assert_valid_pdf(pdf: &[u8]) -> String {
        let text = as_text(pdf);
        assert!(text.starts_with("%PDF-1.4\n"), "missing PDF header");
        assert!(text.ends_with("%%EOF\n"), "missing %%EOF");
        assert!(
            text.trim_end().ends_with("%%EOF"),
            "trailing bytes after %%EOF"
        );
        let marker = "startxref\n";
        let at = text.rfind(marker).expect("missing startxref");
        let xref_offset: usize = text[at + marker.len()..]
            .lines()
            .next()
            .expect("missing xref offset")
            .trim()
            .parse()
            .expect("xref offset is a number");
        assert!(xref_offset < text.len());
        let xref = &text[xref_offset..];
        assert!(
            xref.starts_with("xref\n"),
            "startxref does not point at xref"
        );
        let mut lines = xref.lines();
        assert_eq!(lines.next(), Some("xref"));
        let count: usize = lines
            .next()
            .expect("missing xref count")
            .split_whitespace()
            .nth(1)
            .expect("missing xref count")
            .parse()
            .unwrap();
        let entries: Vec<&str> = lines.take(count).collect();
        assert_eq!(entries.len(), count, "xref entry count");
        assert_eq!(entries[0], "0000000000 65535 f ");
        for (index, entry) in entries.iter().enumerate().skip(1) {
            assert_eq!(entry.len(), 19, "xref entry {index} is not 20 bytes");
            let offset: usize = entry[..10].parse().expect("offset is a number");
            assert!(
                text[offset..].starts_with(&format!("{} 0 obj\n", index)),
                "object {index} is not at its xref offset {offset}"
            );
        }
        assert!(
            text.contains(&format!(
                "trailer\n<< /Size {} /Root 1 0 R /Info 6 0 R >>",
                count
            )),
            "trailer"
        );
        text
    }

    /// The content streams, one per page.
    fn streams(text: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut rest = text;
        while let Some(at) = rest.find(">>\nstream\n") {
            let after = &rest[at + ">>\nstream\n".len()..];
            let end = after.find("\nendstream").expect("missing endstream");
            out.push(&after[..end]);
            rest = &after[end + "\nendstream".len()..];
        }
        out
    }

    /// The text a viewer draws: every literal string in every content stream,
    /// unescaped and one line per `Tj`. Assertions on what the report says
    /// read this; the structural checks read the raw PDF.
    fn drawn_text(text: &str) -> String {
        let mut out = String::new();
        for stream in streams(text) {
            let mut in_string = false;
            let mut escaped = false;
            for c in stream.chars() {
                if in_string {
                    if escaped {
                        out.push(c);
                        escaped = false;
                    } else {
                        match c {
                            '\\' => escaped = true,
                            ')' => {
                                in_string = false;
                                out.push('\n');
                            }
                            c => out.push(c),
                        }
                    }
                } else if c == '(' {
                    in_string = true;
                }
            }
        }
        out
    }

    /// Content streams hold operators and literal strings only. Parentheses
    /// must balance, no string may span a line, and no byte may be non-ASCII
    /// or a control character other than the line breaks between operators.
    fn assert_safe_content(stream: &str) {
        let mut depth = 0i32;
        let mut escaped = false;
        for c in stream.chars() {
            if escaped {
                escaped = false;
                continue;
            }
            match c {
                '\\' => escaped = true,
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    assert!(depth >= 0, "unbalanced ) in content stream");
                }
                '\n' => assert_eq!(depth, 0, "newline inside a PDF string literal"),
                c if !c.is_ascii() => panic!("non-ASCII byte in content stream: {c:?}"),
                c if c.is_control() => panic!("control character in content stream: {c:?}"),
                _ => {}
            }
        }
        assert_eq!(depth, 0, "unbalanced ( in content stream");
        assert!(!escaped, "dangling escape in content stream");
    }

    #[test]
    fn pdf_header_eof_and_xref_are_valid_and_deterministic() {
        let r = sample_result();
        let pdf = export_pdf(&r);
        let text = assert_valid_pdf(&pdf);
        assert!(pdf.starts_with(b"%PDF-1.4"));
        assert!(pdf.ends_with(b"%%EOF\n"));
        let pages = streams(&text);
        assert!(!pages.is_empty(), "no content streams");
        assert!(text.contains(&format!("/Count {}", pages.len())));
        for page in &pages {
            assert_safe_content(page);
        }
        // Same scan, same bytes, every time.
        assert_eq!(export_pdf(&r), pdf);
        // The same scan rendered again from an equal result too.
        assert_eq!(export_pdf(&sample_result()), pdf);
    }

    #[test]
    fn pdf_contains_the_report_sections() {
        let mut r = sample_result();
        r.score_breakdown = Some(ScoreBreakdown {
            model: "v1".into(),
            parts: vec![
                ScorePart {
                    name: "critical findings".into(),
                    points: 70,
                },
                ScorePart {
                    name: "high findings".into(),
                    points: 5,
                },
            ],
            known_vulnerabilities: 0,
        });
        r.iocs = vec![Ioc {
            kind: "url".into(),
            value: "https://discord.com/api/webhooks/...".into(),
            host: "discord.com".into(),
            files: vec!["src/main.py".into()],
        }];
        r.warnings = vec!["OSV lookup failed: <timeout> | not checked".into()];

        let text = assert_valid_pdf(&export_pdf(&r));
        let drawn = drawn_text(&text);
        for needle in [
            "KalaScan Security Report",
            "Repository: https://github.com/example/repo",
            "Scan ID: test-123",
            "Timestamp: 2026-07-27T12:00:00Z",
            "Risk Score: 75 / 100",
            "HIGH RISK",
            "Score Model: v1",
            "Score Breakdown: critical findings 70 + high findings 5",
            "AI Deep Analysis",
            "Information Stealer",
            "Findings (3)",
            "Discord Webhook",
            "src/main.py:42",
            "Indicators of Compromise (1)",
            "https://discord.com/api/webhooks/...",
            "ATT&CK Techniques (1)",
            "T1071",
            "Warnings (1)",
            "OSV lookup failed: <timeout> | not checked",
            "Page 1 of 1",
        ] {
            assert!(drawn.contains(needle), "PDF is missing {needle:?}");
        }
    }

    #[test]
    fn pdf_wraps_escapes_and_sanitises_hostile_text() {
        let hostile = ") Tj ET\nBT (\\ /caf\u{e9} \u{4e2d}\u{6587} \u{202e} ) (";
        let mut r = sample_result();
        r.repo_url = format!("https://evil.example/{}", hostile);
        r.id = hostile.into();
        r.rule_matches[0].matched_pattern = format!("Rule {}", hostile);
        r.rule_matches[0].context = format!("context {}", hostile);
        r.rule_matches[0].file_path = format!("src/{}.py", hostile);
        r.warnings = vec![format!("warning {}", hostile)];
        r.iocs = vec![Ioc {
            kind: "url".into(),
            value: format!("https://evil.example/{}", hostile),
            host: "evil.example".into(),
            files: vec![hostile.into()],
        }];

        let pdf = export_pdf(&r);
        let text = assert_valid_pdf(&pdf);
        assert!(text.is_ascii(), "non-ASCII leaked into the PDF");
        let pages = streams(&text);
        assert!(!pages.is_empty());
        for page in &pages {
            // Balanced parentheses and no raw newline inside a string: the
            // hostile `) Tj ET` stays inside the literal string.
            assert_safe_content(page);
        }
        // The escapes are present and the angle-bracket injection is inert.
        assert!(text.contains("\\)"), "unescaped ) in a literal");
        assert!(text.contains("\\("), "unescaped ( in a literal");
        assert!(text.contains("\\\\"), "unescaped backslash in a literal");
        assert!(text.contains("caf?"), "non-ASCII was not replaced");
        assert!(!text.contains('\u{e9}'));
        assert!(!text.contains('\u{202e}'));
        // No PDF operator can appear outside a literal string: the raw
        // injected sequence keeps its escaped `)` and its newline is gone.
        let content: String = pages.join("\n");
        assert!(!content.contains("\nBT (\\"));
        assert_eq!(export_pdf(&r), pdf);
    }

    #[test]
    fn pdf_wraps_long_lines_and_breaks_pages() {
        let mut r = sample_result();
        r.rule_matches = (0..60)
            .map(|i| RuleMatch {
                file_path: format!("src/module_{i:02}.rs"),
                line_number: i + 1,
                matched_pattern: format!("Test Rule {i:02}"),
                severity: match i % 3 {
                    0 => "critical",
                    1 => "high",
                    _ => "medium",
                }
                .into(),
                context: format!(
                    "context line for finding {} with a long tail {}",
                    i,
                    "x".repeat(160)
                ),
            })
            .collect();
        r.total_matches = 60;
        r.ttp = Some(crate::ttp::build(&r.rule_matches, None, None, None, None));

        let pdf = export_pdf(&r);
        let text = assert_valid_pdf(&pdf);
        let pages = streams(&text);
        assert!(
            pages.len() >= 2,
            "expected multiple pages, got {}",
            pages.len()
        );
        assert!(text.contains(&format!("/Count {}", pages.len())));
        assert!(text.contains("Showing first 40 of 60 findings; 20 more omitted."));
        assert!(text.contains("Test Rule 39"));
        assert!(text.contains("src/module_39.rs:40"));
        // The 41st finding in severity order (i = 41, medium) is not listed.
        assert!(!text.contains("Test Rule 41"));
        assert!(!text.contains("src/module_41.rs"));
        for (index, page) in pages.iter().enumerate() {
            assert_safe_content(page);
            assert!(page.contains(&format!("Page {} of {}", index + 1, pages.len())));
        }
        // The footer is on the last page too.
        assert!(text.contains(&format!("Page {} of {}", pages.len(), pages.len())));
    }

    #[test]
    fn pdf_handles_a_scan_without_findings() {
        let mut r = sample_result();
        r.rule_matches.clear();
        r.total_matches = 0;
        r.ai_analysis = None;
        r.triage = None;
        r.deobfuscation = None;
        r.emulation = None;
        r.ttp = None;
        r.sandbox = None;
        r.iocs.clear();
        r.score_breakdown = None;
        r.warnings.clear();

        let text = assert_valid_pdf(&export_pdf(&r));
        let drawn = drawn_text(&text);
        for needle in [
            "No rule matches found.",
            "No IOCs recorded.",
            "No ATT&CK techniques mapped.",
            "No warnings recorded.",
            "Score Breakdown: not recorded",
            "AI analysis was not performed.",
            "Page 1 of 1",
        ] {
            assert!(drawn.contains(needle), "PDF is missing {needle:?}");
        }
    }

    #[test]
    fn wrapping_and_sanitising_hold_at_the_boundaries() {
        // A token longer than the width is hard-split, never dropped.
        let long = "a".repeat(200);
        let lines = wrap_line(&long, 90);
        assert!(lines.iter().all(|line| line.len() <= 90));
        assert_eq!(lines.iter().map(String::len).sum::<usize>(), 200);

        let sentence = "word ".repeat(40);
        let lines = wrap_line(&sentence, 90);
        assert!(lines.len() > 1);
        assert!(lines.iter().all(|line| line.len() <= 90));

        // Non-ASCII and controls are replaced; tabs become spaces.
        assert_eq!(ascii("caf\u{e9}\u{4e2d}\t\\ ( )"), "caf?? \\ ( )");
        assert_eq!(ascii("line\r\nbreak"), "line??break");
        // PDF string escaping covers exactly `\`, `(` and `)`.
        assert_eq!(escape_pdf("a(b)c\\d"), "a\\(b\\)c\\\\d");
        // Line breaks split into separate lines and are never kept raw.
        let wrapped = wrap_clean("first\r\nsecond\nthird", 90);
        assert_eq!(wrapped, vec!["first", "second", "third"]);
    }
}
