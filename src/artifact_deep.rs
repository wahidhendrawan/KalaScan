//! Deep static analysis of binary artifacts: PE/.NET managed assemblies,
//! Android APK/DEX, JVM `.class`/`.jar` and UPX-packed binaries.
//!
//! Runs only under `--deep-triage`; the default scan never calls this pass.
//! Everything is parsed from bytes: no unpacker, no external tool, no .NET,
//! JVM or Dalvik runtime. Every read is bounds-checked, the whole pass is
//! capped (64 MiB/file, 64 binaries, 256 MiB read, bounded strings/findings)
//! and each file is analysed inside `catch_unwind`, so a crafted file can
//! only fail its own analysis.
//!
//! shortcut: suspicious strings are matched by pattern on the metadata heaps
//! and constant pools; there is no IL/Dalvik/JVM bytecode decompilation and
//! no Android binary-XML resource parsing. Findings are leads, not verdicts.

use crate::iocs::Ioc;
use crate::RuleMatch;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Cursor, Read};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use walkdir::WalkDir;
use zip::ZipArchive;

pub const ENGINE: &str = concat!("kalascan-artifact-deep/", env!("CARGO_PKG_VERSION"));

/// Per-file cap; larger artifacts are skipped and named in the report notes.
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Total bytes read across the whole pass.
pub const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Artifact candidates analysed per scan.
pub const MAX_BINARIES: usize = 64;

const MAX_WALKED_FILES: usize = 20_000;
const MAX_STRINGS_PER_ARTIFACT: usize = 60;
const MAX_SUSPICIOUS_PER_ARTIFACT: usize = 24;
const MAX_IOCS_PER_ARTIFACT: usize = 40;
const MAX_CLASS_NAMES: usize = 60;
const MAX_METHOD_NAMES: usize = 60;
const MAX_FINDINGS_PER_ARTIFACT: usize = 24;
const MAX_FINDINGS_PER_RULE: usize = 4;
const MAX_FINDINGS_TOTAL: usize = 240;
const MAX_IOCS_TOTAL: usize = 120;
const MAX_ARTIFACT_NOTES: usize = 8;
const MAX_REPORT_NOTES: usize = 24;
const MAX_SNIPPET_CHARS: usize = 160;
const MAX_CONTEXT_CHARS: usize = 240;
const MAX_VALUE_CHARS: usize = 400;

const MAX_ZIP_ENTRIES: usize = 4_000;
const MAX_ZIP_ENTRY_BYTES: u64 = 32 * 1024 * 1024;
const MAX_ZIP_TOTAL_UNCOMPRESSED: u64 = 96 * 1024 * 1024;
const MAX_APK_DEX: usize = 8;
const MAX_JAR_CLASSES: usize = 16;

const MAX_DEX_STRINGS: usize = 20_000;
const MAX_DEX_STRING_BYTES: usize = 2_048;
const MAX_DEX_TYPES: usize = 5_000;
const MAX_DEX_METHODS: usize = 500;
const MAX_DEX_CLASSES: usize = 60;

const MAX_JVM_UTF8: usize = 2_500;
const MAX_JVM_MEMBER_NAMES: usize = 60;

const MAX_DOTNET_TYPES: usize = 200;
const MAX_DOTNET_STRINGS: usize = 3_000;
const MAX_DOTNET_US: usize = 2_000;

const MAX_RAW_ASCII_STRINGS: usize = 600;
const MAX_RAW_UTF16_STRINGS: usize = 200;
const MAX_MANIFEST_STRINGS: usize = 400;

/// Stable rule names of this pass. The name is the rule id the report, the
/// risk score (`rules/weights.toml` falls back to the severity default) and
/// `export::rule_id` use; do not rename without bumping the ruleset version.
pub const RULE_DOTNET: &str = "Deep Artifact DotNet Assembly";
pub const RULE_APK: &str = "Deep Artifact Android APK";
pub const RULE_DEX: &str = "Deep Artifact DEX Bytecode";
pub const RULE_JVM_CLASS: &str = "Deep Artifact JVM Class";
pub const RULE_JAR: &str = "Deep Artifact JVM JAR";
pub const RULE_UPX: &str = "Deep Artifact UPX Packed Binary";
pub const RULE_SUSPICIOUS_COMMAND: &str = "Deep Artifact Suspicious Command";
pub const RULE_ENCODED_COMMAND: &str = "Deep Artifact Encoded Command";
pub const RULE_ENCODED_PAYLOAD: &str = "Deep Artifact Long Encoded String";
pub const RULE_EXFIL_ENDPOINT: &str = "Deep Artifact Exfiltration Endpoint";
pub const RULE_EMBEDDED_URL: &str = "Deep Artifact Embedded URL";
pub const RULE_SHELL_COMMAND: &str = "Deep Artifact Shell Command";
pub const RULE_CREDENTIAL_ACCESS: &str = "Deep Artifact Credential Access";
pub const RULE_WALLET: &str = "Deep Artifact Crypto Wallet";
pub const RULE_PRIVATE_KEY: &str = "Deep Artifact Private Key or Seed";
pub const RULE_DOTNET_API: &str = "Deep Artifact DotNet Dangerous API";
pub const RULE_JVM_API: &str = "Deep Artifact JVM Dangerous API";
pub const RULE_ANDROID_API: &str = "Deep Artifact Android Sensitive API";
pub const RULE_ANDROID_PERMISSION: &str = "Deep Artifact Android Risky Permission";
pub const RULE_RANSOM_NOTE: &str = "Deep Artifact Ransom Note";

/// Report of the deep artifact pass; stored as `TriageReport::artifact_deep`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactDeepReport {
    pub engine: String,
    #[serde(default)]
    pub files_scanned: usize,
    #[serde(default)]
    pub binaries_scanned: usize,
    #[serde(default)]
    pub findings: usize,
    #[serde(default)]
    pub iocs: usize,
    #[serde(default)]
    pub artifacts: Vec<DeepArtifact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl Default for ArtifactDeepReport {
    fn default() -> Self {
        Self {
            engine: ENGINE.to_string(),
            files_scanned: 0,
            binaries_scanned: 0,
            findings: 0,
            iocs: 0,
            artifacts: Vec::new(),
            notes: Vec::new(),
        }
    }
}

/// What was found in one binary: format tags, extracted strings, derived
/// IOCs and, for each recognized format, the parsed detail.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeepArtifact {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    /// Format tags: `PE`, `.NET`, `APK`, `DEX`, `JAR`, `JVM class`, `ELF`,
    /// `UPX`.
    pub formats: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suspicious: Vec<String>,
    /// IOC values (URLs / IPs) extracted from this artifact.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub iocs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub class_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub method_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dotnet: Option<DotNetInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dex: Option<DexInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk: Option<ApkInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jvm: Option<JvmInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upx: Option<UpxInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DotNetInfo {
    /// BSJB metadata version string, e.g. `v4.0.30319`.
    pub runtime_version: String,
    /// BSJB root version, e.g. `1.1`.
    pub metadata_version: String,
    /// Whether the BSJB metadata root was found and parsed.
    pub bsjb: bool,
    /// COR20 header flags (ILONLY = 0x1).
    pub cli_flags: u32,
    pub il_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub namespaces: Vec<String>,
    /// Sample of the `#Strings` heap.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strings: Vec<String>,
    /// Sample of the `#US` (user string) heap.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_strings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DexInfo {
    pub version: String,
    #[serde(default)]
    pub string_count: usize,
    #[serde(default)]
    pub type_count: usize,
    #[serde(default)]
    pub method_count: usize,
    #[serde(default)]
    pub class_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub class_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub method_names: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApkInfo {
    pub entries: usize,
    pub has_manifest: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dex_entries: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dex: Vec<DexInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manifest_strings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JvmInfo {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<JvmClassInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JvmClassInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub super_name: Option<String>,
    pub major: u16,
    pub minor: u16,
    pub access_flags: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpxInfo {
    pub detected: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub markers: Vec<String>,
}

/// One file's slice of the pass: the report entry plus the findings and IOCs
/// to merge into the scan; the merge applies the global budgets.
#[derive(Debug, Default)]
pub struct ArtifactAnalysis {
    pub artifact: Option<DeepArtifact>,
    pub findings: Vec<RuleMatch>,
    pub iocs: Vec<Ioc>,
}

/// Everything the pass contributes to a scan.
#[derive(Debug, Default)]
pub struct DeepOutput {
    pub report: ArtifactDeepReport,
    pub findings: Vec<RuleMatch>,
    pub iocs: Vec<Ioc>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Hint {
    Apk,
    Dex,
    JvmClass,
    Jar,
    Pe,
    Zip,
    Elf,
}

/// CPU-bound: call from `spawn_blocking`. `existing_iocs` are skipped so the
/// pass does not duplicate what `iocs::extract` already reported.
pub fn analyze_directory(
    dir: &Path,
    tree: crate::scanner::Tree,
    existing_iocs: &[Ioc],
) -> DeepOutput {
    let mut notes: Vec<String> = Vec::new();
    let mut candidates: Vec<(u8, String, PathBuf, u64)> = Vec::new();
    let mut files_scanned = 0usize;
    let mut walked = 0usize;

    for entry in WalkDir::new(dir)
        .follow_links(false)
        // The package's own files first, like triage: `node_modules` must not
        // use up the binary budget.
        .sort_by_key(|entry| entry.file_name() == "node_modules")
        .into_iter()
        .filter_entry(|entry| !crate::scanner::skip_dir(entry, tree))
    {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_file() {
            continue;
        }
        walked += 1;
        if walked > MAX_WALKED_FILES {
            push_note(
                &mut notes,
                format!(
                    "Stopped after {} files to bound deep artifact analysis.",
                    MAX_WALKED_FILES
                ),
            );
            break;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        files_scanned += 1;
        let len = metadata.len();
        if len == 0 {
            continue;
        }
        let rel = rel_path_of(&entry, dir);
        if len > MAX_FILE_BYTES {
            push_note(
                &mut notes,
                format!(
                    "Skipped oversized artifact {} ({} bytes > {} MiB).",
                    rel,
                    len,
                    MAX_FILE_BYTES / (1024 * 1024)
                ),
            );
            continue;
        }
        let mut head = [0u8; 16];
        let read = File::open(entry.path())
            .and_then(|mut file| file.read(&mut head))
            .unwrap_or(0);
        if let Some((priority, _hint)) = hint_for(entry.path(), &head[..read]) {
            candidates.push((priority, rel, entry.path().to_path_buf(), len));
        }
    }

    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut findings: Vec<RuleMatch> = Vec::new();
    let mut iocs: Vec<Ioc> = Vec::new();
    let mut artifacts: Vec<DeepArtifact> = Vec::new();
    let mut seen_iocs: HashSet<(String, String)> = existing_iocs
        .iter()
        .map(|ioc| (ioc.kind.clone(), ioc.value.clone()))
        .collect();
    let mut total_bytes = 0u64;
    let mut binaries_scanned = 0usize;
    let mut budget_noted = false;
    let mut findings_capped = false;

    for (_, rel, abs, size) in candidates {
        if binaries_scanned >= MAX_BINARIES {
            push_note(
                &mut notes,
                format!(
                    "Deep artifact analysis capped at {} binaries.",
                    MAX_BINARIES
                ),
            );
            break;
        }
        if total_bytes.saturating_add(size) > MAX_TOTAL_BYTES {
            if !budget_noted {
                push_note(
                    &mut notes,
                    format!(
                        "Stopped reading artifacts after {} bytes ({} MiB budget); remaining artifacts were skipped.",
                        total_bytes,
                        MAX_TOTAL_BYTES / (1024 * 1024)
                    ),
                );
                budget_noted = true;
            }
            continue;
        }
        let Ok(data) = std::fs::read(&abs) else {
            push_note(&mut notes, format!("Could not read artifact {}.", rel));
            continue;
        };
        let read_len = data.len() as u64;
        // The file may have grown between the metadata check and the read.
        if read_len > MAX_FILE_BYTES || total_bytes.saturating_add(read_len) > MAX_TOTAL_BYTES {
            continue;
        }
        total_bytes = total_bytes.saturating_add(read_len);
        binaries_scanned += 1;

        let analysis = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            analyze_bytes(&rel, &data)
        })) {
            Ok(analysis) => analysis,
            Err(panic) => {
                let why = panic
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| panic.downcast_ref::<&str>().copied())
                    .unwrap_or("panic");
                push_note(
                    &mut notes,
                    format!(
                        "Analysis of {} failed and was skipped: {}",
                        rel,
                        safe_snippet(why, 80)
                    ),
                );
                continue;
            }
        };

        for finding in analysis.findings {
            if findings.len() >= MAX_FINDINGS_TOTAL {
                findings_capped = true;
                break;
            }
            findings.push(finding);
        }
        for ioc in analysis.iocs {
            if iocs.len() >= MAX_IOCS_TOTAL {
                break;
            }
            if seen_iocs.insert((ioc.kind.clone(), ioc.value.clone())) {
                iocs.push(ioc);
            }
        }
        if let Some(artifact) = analysis.artifact {
            artifacts.push(artifact);
        }
    }

    if findings_capped {
        push_note(
            &mut notes,
            format!(
                "Findings capped at {}; further deep artifact findings were omitted.",
                MAX_FINDINGS_TOTAL
            ),
        );
    }
    if iocs.len() >= MAX_IOCS_TOTAL {
        push_note(
            &mut notes,
            format!("IOCs capped at {} for this pass.", MAX_IOCS_TOTAL),
        );
    }

    let report = ArtifactDeepReport {
        engine: ENGINE.to_string(),
        files_scanned,
        binaries_scanned,
        findings: findings.len(),
        iocs: iocs.len(),
        artifacts,
        notes,
    };
    DeepOutput {
        report,
        findings,
        iocs,
    }
}

/// Analyse one artifact from bytes. Public so users of the library can drive
/// the parsers without a filesystem; no global budgets apply here (the
/// directory pass enforces them).
pub fn analyze_bytes(rel_path: &str, data: &[u8]) -> ArtifactAnalysis {
    let mut sink = Sink::new(rel_path);
    let mut signals = ApiSignals::default();
    let mut formats: Vec<&'static str> = Vec::new();
    let mut dotnet = None;
    let mut dex = None;
    let mut apk = None;
    let mut jvm = None;
    let mut upx = None;

    let is_pe = data.len() >= 2 && &data[0..2] == b"MZ";
    let is_elf = data.starts_with(b"\x7fELF");
    let is_zip = data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x07\x08");
    let is_dex = is_dex_magic(data);
    let is_class = is_class_magic(data);

    if is_zip {
        let hint = zip_hint(rel_path);
        analyze_zip(
            data,
            hint,
            &mut sink,
            &mut signals,
            &mut formats,
            &mut apk,
            &mut jvm,
        );
    } else if is_dex {
        let api = ApiContext {
            jvm: true,
            android: true,
            ..Default::default()
        };
        if let Some(info) = analyze_dex(data, &mut sink, "DEX string", api, &mut signals) {
            push_format(&mut formats, "DEX");
            sink.add_finding(
                RULE_DEX,
                "medium",
                format!(
                    "Standalone DEX bytecode ({} string(s), {} type(s), {} method(s))",
                    info.string_count, info.type_count, info.method_count
                ),
            );
            dex = Some(info);
        }
    } else if is_class {
        let api = ApiContext {
            jvm: true,
            ..Default::default()
        };
        if let Some(class) =
            parse_class_file(data, &mut sink, "JVM constant pool", api, &mut signals)
        {
            push_format(&mut formats, "JVM class");
            let name = if class.name.is_empty() {
                "?".to_string()
            } else {
                class.name.clone()
            };
            sink.add_finding(
                RULE_JVM_CLASS,
                "low",
                format!("JVM class file {} (major version {})", name, class.major),
            );
            jvm = Some(JvmInfo {
                classes: vec![class],
            });
        }
    } else if is_pe || is_elf {
        let pe = parse_pe(data);
        let upx_info = if is_pe || is_elf || pe.is_some() {
            detect_upx(data, pe.as_ref())
        } else {
            None
        };
        if let Some(pe_info) = pe.as_ref() {
            if let Some(info) = analyze_dotnet(data, pe_info, &mut sink, &mut signals) {
                push_format(&mut formats, "PE");
                push_format(&mut formats, ".NET");
                sink.add_finding(RULE_DOTNET, "low", dotnet_context(&info));
                dotnet = Some(info);
            }
        }
        if let Some(upx_info) = upx_info {
            if is_pe || pe.is_some() {
                push_format(&mut formats, "PE");
            }
            if is_elf {
                push_format(&mut formats, "ELF");
            }
            push_format(&mut formats, "UPX");
            let markers = upx_info.markers.join(", ");
            sink.add_finding(
                RULE_UPX,
                "medium",
                format!("UPX-packed binary ({})", markers),
            );
            // Packed data is usually compressed; what is not compressed is
            // often plain strings (error messages, URLs, embedded scripts).
            for text in extract_ascii_strings(data, 5, MAX_RAW_ASCII_STRINGS) {
                inspect_string(
                    &mut sink,
                    "UPX raw string",
                    &text,
                    ApiContext::default(),
                    &mut signals,
                );
            }
            for text in extract_utf16le_strings(data, 5, MAX_RAW_UTF16_STRINGS) {
                inspect_string(
                    &mut sink,
                    "UPX raw string",
                    &text,
                    ApiContext::default(),
                    &mut signals,
                );
            }
            upx = Some(upx_info);
        }
    }

    flush_api_signals(&mut sink, &signals, &formats);

    if formats.is_empty() {
        return ArtifactAnalysis::default();
    }
    let artifact = DeepArtifact {
        path: rel_path.to_string(),
        sha256: sha256_hex(data),
        size: data.len() as u64,
        formats: formats.iter().map(|format| (*format).to_string()).collect(),
        strings: sink.strings,
        suspicious: sink.suspicious,
        iocs: sink.iocs.iter().map(|ioc| ioc.value.clone()).collect(),
        class_names: sink.class_names,
        method_names: sink.method_names,
        dotnet,
        dex,
        apk,
        jvm,
        upx,
        notes: sink.notes,
    };
    ArtifactAnalysis {
        artifact: Some(artifact),
        findings: sink.findings,
        iocs: sink.iocs,
    }
}

fn push_format(formats: &mut Vec<&'static str>, format: &'static str) {
    if !formats.contains(&format) {
        formats.push(format);
    }
}

fn push_note(notes: &mut Vec<String>, note: String) {
    if notes.len() < MAX_REPORT_NOTES {
        notes.push(safe_snippet(&note, 240));
    }
}

fn rel_path_of(entry: &walkdir::DirEntry, dir: &Path) -> String {
    entry
        .path()
        .strip_prefix(dir)
        .unwrap_or(entry.path())
        .to_string_lossy()
        .to_string()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn hint_for(path: &Path, head: &[u8]) -> Option<(u8, Hint)> {
    let ext = path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_ascii_lowercase())
        .unwrap_or_default();
    let is_zip = head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08");
    if is_zip {
        return Some(match ext.as_str() {
            "apk" | "xapk" | "apks" | "aar" => (0, Hint::Apk),
            "jar" => (3, Hint::Jar),
            _ => (5, Hint::Zip),
        });
    }
    if is_dex_magic(head) {
        return Some((1, Hint::Dex));
    }
    if is_class_magic(head) {
        return Some((2, Hint::JvmClass));
    }
    if head.starts_with(b"MZ") {
        return Some((4, Hint::Pe));
    }
    if head.starts_with(b"\x7fELF") {
        return Some((7, Hint::Elf));
    }
    // Corrupt or truncated artifacts reached by extension only: lowest
    // priority, after everything whose magic is recognized.
    match ext.as_str() {
        "apk" | "xapk" | "apks" | "aar" => Some((8, Hint::Apk)),
        "dex" => Some((8, Hint::Dex)),
        "class" => Some((8, Hint::JvmClass)),
        "jar" => Some((8, Hint::Jar)),
        "exe" | "dll" | "sys" | "scr" | "cpl" | "ocx" => Some((8, Hint::Pe)),
        "so" | "elf" => Some((8, Hint::Elf)),
        "zip" | "vsix" | "crx" | "nupkg" | "whl" => Some((8, Hint::Zip)),
        _ => None,
    }
}

fn zip_hint(rel_path: &str) -> Option<Hint> {
    let lower = rel_path.to_ascii_lowercase();
    if [".apk", ".xapk", ".apks", ".aar"]
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        Some(Hint::Apk)
    } else if lower.ends_with(".jar") {
        Some(Hint::Jar)
    } else {
        None
    }
}

fn is_dex_magic(data: &[u8]) -> bool {
    data.len() >= 8
        && &data[0..4] == b"dex\n"
        && data[4..7].iter().all(u8::is_ascii_digit)
        && data[7] == 0
}

fn is_class_magic(data: &[u8]) -> bool {
    if data.len() < 8 || data[0..4] != [0xCA, 0xFE, 0xBA, 0xBE] {
        return false;
    }
    let major = u16::from_be_bytes([data[6], data[7]]);
    (45..=100).contains(&major)
}

// ---------------------------------------------------------------------------
// Findings / IOCs collector for one artifact
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct ApiContext {
    dotnet: bool,
    jvm: bool,
    android: bool,
}

#[derive(Default)]
struct ApiSignals {
    assembly: bool,
    loadfrom: bool,
    loadfile: bool,
    runtime: bool,
    exec: bool,
    classloader: bool,
    defineclass: bool,
}

struct Sink {
    rel_path: String,
    findings: Vec<RuleMatch>,
    findings_per_rule: HashMap<&'static str, usize>,
    seen_findings: HashSet<(String, String)>,
    iocs: Vec<Ioc>,
    seen_iocs: HashSet<(String, String)>,
    strings: Vec<String>,
    seen_strings: HashSet<String>,
    suspicious: Vec<String>,
    seen_suspicious: HashSet<String>,
    class_names: Vec<String>,
    seen_classes: HashSet<String>,
    method_names: Vec<String>,
    seen_methods: HashSet<String>,
    notes: Vec<String>,
}

impl Sink {
    fn new(rel_path: &str) -> Self {
        Self {
            rel_path: rel_path.to_string(),
            findings: Vec::new(),
            findings_per_rule: HashMap::new(),
            seen_findings: HashSet::new(),
            iocs: Vec::new(),
            seen_iocs: HashSet::new(),
            strings: Vec::new(),
            seen_strings: HashSet::new(),
            suspicious: Vec::new(),
            seen_suspicious: HashSet::new(),
            class_names: Vec::new(),
            seen_classes: HashSet::new(),
            method_names: Vec::new(),
            seen_methods: HashSet::new(),
            notes: Vec::new(),
        }
    }

    fn reserve_finding(&mut self, rule: &'static str, key: &str) -> bool {
        if self.findings.len() >= MAX_FINDINGS_PER_ARTIFACT {
            return false;
        }
        if *self.findings_per_rule.get(rule).unwrap_or(&0) >= MAX_FINDINGS_PER_RULE {
            return false;
        }
        if !self
            .seen_findings
            .insert((rule.to_string(), key.to_string()))
        {
            return false;
        }
        *self.findings_per_rule.entry(rule).or_insert(0) += 1;
        true
    }

    /// Finding whose context the caller already built.
    fn add_finding(&mut self, rule: &'static str, severity: &'static str, context: String) {
        let context = safe_snippet(&context, MAX_CONTEXT_CHARS);
        if self.reserve_finding(rule, &context) {
            self.findings.push(RuleMatch {
                file_path: self.rel_path.clone(),
                line_number: 1,
                matched_pattern: rule.to_string(),
                severity: severity.to_string(),
                context,
            });
        }
    }

    /// Finding about one extracted string; deduplicated on the string, not
    /// on the heap it came from.
    fn add_string_finding(
        &mut self,
        rule: &'static str,
        severity: &'static str,
        origin: &'static str,
        text: &str,
    ) {
        let snippet = safe_snippet(text, MAX_SNIPPET_CHARS);
        if self.reserve_finding(rule, &snippet) {
            self.findings.push(RuleMatch {
                file_path: self.rel_path.clone(),
                line_number: 1,
                matched_pattern: rule.to_string(),
                severity: severity.to_string(),
                context: safe_snippet(&format!("{}: {}", origin, snippet), MAX_CONTEXT_CHARS),
            });
        }
    }

    fn add_string(&mut self, text: &str) {
        if self.strings.len() >= MAX_STRINGS_PER_ARTIFACT {
            return;
        }
        let value = safe_snippet(text, MAX_VALUE_CHARS);
        if value.trim().len() < 3 || !self.seen_strings.insert(value.clone()) {
            return;
        }
        self.strings.push(value);
    }

    fn add_suspicious(&mut self, text: &str) {
        if self.suspicious.len() >= MAX_SUSPICIOUS_PER_ARTIFACT {
            return;
        }
        let value = safe_snippet(text, MAX_VALUE_CHARS);
        if value.trim().len() < 3 || !self.seen_suspicious.insert(value.clone()) {
            return;
        }
        self.suspicious.push(value);
    }

    fn add_class(&mut self, name: &str) {
        if self.class_names.len() >= MAX_CLASS_NAMES {
            return;
        }
        let value = safe_snippet(name, 200);
        if value.trim().is_empty() || !self.seen_classes.insert(value.clone()) {
            return;
        }
        self.class_names.push(value);
    }

    fn add_method(&mut self, name: &str) {
        if self.method_names.len() >= MAX_METHOD_NAMES {
            return;
        }
        let value = safe_snippet(name, 200);
        if value.trim().is_empty() || !self.seen_methods.insert(value.clone()) {
            return;
        }
        self.method_names.push(value);
    }

    fn add_ioc(&mut self, kind: &str, value: &str, host: &str) {
        if self.iocs.len() >= MAX_IOCS_PER_ARTIFACT {
            return;
        }
        let value = value.trim();
        let host = host.trim().to_ascii_lowercase();
        if value.is_empty() || host.is_empty() || value.len() > 512 {
            return;
        }
        if !self.seen_iocs.insert((kind.to_string(), value.to_string())) {
            return;
        }
        self.iocs.push(Ioc {
            kind: kind.to_string(),
            value: value.to_string(),
            host,
            files: vec![self.rel_path.clone()],
        });
    }

    fn add_note(&mut self, note: String) {
        if self.notes.len() < MAX_ARTIFACT_NOTES {
            self.notes.push(safe_snippet(&note, 200));
        }
    }
}

// ---------------------------------------------------------------------------
// String classification
// ---------------------------------------------------------------------------

static URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:https?|wss?|ftp)://[^\s"'`<>()\[\]{}\\]+"#).expect("static URL regex")
});

static IPV4_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b",
    )
    .expect("static IPv4 regex")
});

/// Hosts that every codebase links to; kept in sync with `iocs.rs`.
const BENIGN_HOSTS: &[&str] = &[
    "github.com",
    "githubusercontent.com",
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
    // Standard Android/JVM tooling namespaces found in ordinary binaries.
    "android.com",
    "oracle.com",
    "jetbrains.com",
    "kotlinlang.org",
    "gradle.org",
    "eclipse.org",
    "spring.io",
    "slf4j.org",
    "junit.org",
    "bouncycastle.org",
];

/// URL fragments of services routinely abused as drop/collection points
/// (matches the existing "Exfiltration Service Endpoint" rule and more).
const EXFIL_URL_FRAGMENTS: &[&str] = &[
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "discord.com/api/v",
    "canary.discord.com/api/webhooks",
    "ptb.discord.com/api/webhooks",
    "api.telegram.org/bot",
    "webhook.site",
    "requestcatcher.com",
    "pipedream.net",
    "interact.sh",
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
    "oastify.com",
    "burpcollaborator.net",
    "canarytokens.com",
    "beeceptor.com",
    "requestbin.net",
    "requestbin.com",
    "hookbin.com",
    "pinggy.link",
    "pinggy.io",
    "ngrok.io",
    "ngrok-free.app",
    "ngrok.app",
    "ngrok.dev",
    "lhr.life",
    "localhost.run",
    "serveo.net",
    "trycloudflare.com",
    "transfer.sh",
    "catbox.moe",
    "bashupload.com",
    "filev2.getsession.org",
    "pastebin.com/raw",
    "paste.ee",
    "tmpfiles.org",
    "gofile.io",
    "anonfiles.com",
    "mediafire.com",
    "mega.nz",
    "/webhook",
    "/gate.php",
    "/c2/",
    ".onion",
];

fn url_host(url: &str) -> Option<String> {
    let rest = url.split("://").nth(1)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?.split(':').next()?;
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty() && (host.contains('.') || host.parse::<Ipv4Addr>().is_ok())).then_some(host)
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240)
}

/// A bare dotted quad is only an IOC when it is the whole string or sits in
/// network-looking context; otherwise every `1.2.3.4` version string would
/// become an IP indicator.
fn ip_has_context(lower: &str, ip: &str) -> bool {
    if lower.trim() == ip
        || lower.contains(&format!("{}:", ip))
        || lower.contains(&format!("{}=", ip))
    {
        return true;
    }
    [
        "host", "server", "connect", "endpoint", "url", "http", "address", " addr", "ip=", "ip:",
        " ip ", "c2=", "c2:", " c2 ",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn is_benign_host(host: &str) -> bool {
    BENIGN_HOSTS
        .iter()
        .any(|benign| host == *benign || host.ends_with(&format!(".{}", benign)))
        || host.parse::<Ipv4Addr>().is_ok_and(|ip| !is_public_ipv4(ip))
}

fn is_exfil_url(url: &str, host: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    EXFIL_URL_FRAGMENTS
        .iter()
        .any(|fragment| lower.contains(fragment))
        || host.ends_with(".onion")
        || host.parse::<Ipv4Addr>().is_ok_and(is_public_ipv4)
}

fn first_needle<'a>(haystack: &str, needles: &'a [&'a str]) -> Option<&'a str> {
    needles
        .iter()
        .copied()
        .find(|needle| haystack.contains(needle))
}

const DOTNET_API_TOKENS: &[&str] = &[
    "frombase64string",
    "downloadstring",
    "downloaddata",
    "downloadfile",
    "csharpcodeprovider",
    "compileassemblyfromsource",
    "compileassemblyfromfile",
    "reflection.emit",
    "dynamicmethod",
    "assembly.load",
    "webclient",
    "httpwebrequest",
    "virtualalloc",
    "createremotethread",
    "writeprocessmemory",
    "getasynckeystate",
    "setwindowshookex",
    "windowshidden",
    "createnowindow",
    "processstartinfo",
    "protecteddata",
    "rijndaelmanaged",
    "aesmanaged",
    "managementobjectsearcher",
    "getmanifestresourcestream",
    "dns.gethost",
    "specialfolder",
    "registrykey",
];

const JVM_API_TOKENS: &[&str] = &[
    "java/lang/processbuilder",
    "urlclassloader",
    "scriptenginemanager",
    "javax/script",
    "templatesimpl",
    "system/load",
    "system/loadlibrary",
];

const ANDROID_API_TOKENS: &[&str] = &[
    "ldalvik/system/dexclassloader",
    "dexclassloader",
    "accessibilityservice",
    "addjavascriptinterface",
    "landroid/content/pm/packageinstaller",
    "installpackage",
    "sendtextmessage",
    "sendmultiparttextmessage",
    "senddatamessage",
    "content://sms",
    "content://call_log",
    "evaluatejavascript",
    "deviceadminreceiver",
];

const ANDROID_RISKY_PERMISSIONS: &[&str] = &[
    "android.permission.send_sms",
    "android.permission.receive_sms",
    "android.permission.read_sms",
    "android.permission.bind_accessibility_service",
    "android.permission.request_install_packages",
    "android.permission.install_packages",
    "android.permission.system_alert_window",
    "android.permission.bind_device_admin",
    "android.permission.process_outgoing_calls",
    "android.permission.read_call_log",
    "android.permission.write_settings",
];

const CREDENTIAL_ACCESS_TOKENS: &[&str] = &[
    "login data",
    "cookies.sqlite",
    "logins.json",
    "key4.db",
    "key3.db",
    "signons.sqlite",
    "cookies.binarycookies",
    "places.sqlite",
    "formhistory.sqlite",
    "leveldb",
    "tdata",
    "telegram desktop",
    "discord\\local storage",
    "discord/local storage",
    "saved passwords",
    "password vault",
    "keepass",
    "lastpass",
    "bitwarden",
    "1password",
    "winscp",
    "filezilla",
    "login.keychain",
    "browser profile",
    "password manager",
];

const WALLET_TOKENS: &[&str] = &[
    "wallet.dat",
    "metamask",
    "nkbihfbeogaeaoehlefnkodbefgpgknn",
    "bfnaelmomeimhlpmgjnjophhpkkoljpa",
    "ejbalbakoplchlghecdalmeeeajnimhm",
    "electrum",
    "exodus.wallet",
    "atomic wallet",
    "coinbase wallet",
    "trust wallet",
    "phantom wallet",
    "ethereum/keystore",
    "ethereum\\keystore",
    ".bitcoin",
    ".electrum",
    "wallet private",
    "xprv",
    "crypto wallet",
];

const PRIVATE_KEY_TOKENS: &[&str] = &[
    "mnemonic",
    "seed phrase",
    "recovery phrase",
    "private key",
    "wallet seed",
    "secret key",
    "keystore",
];

const RANSOM_NOTE_TOKENS: &[&str] = &[
    "your files have been encrypted",
    "your files are encrypted",
    "all your files have been encrypted",
    "your documents are encrypted",
    "your files have been locked",
    "to decrypt your files",
    "decrypt your files",
    "your data is encrypted",
    "your data has been encrypted",
    "send bitcoin",
    "send btc",
    "pay in bitcoin",
    "pay the ransom",
    "ransom note",
    "ransomware note",
    "if you want to restore your files",
    "decryption key will be",
    "do not attempt to recover",
    "do not try to recover",
];

fn is_encoded_command(lower: &str) -> bool {
    if lower.contains("-encodedcommand") {
        return true;
    }
    let powershell = lower.contains("powershell") || lower.contains("pwsh");
    if !powershell {
        return false;
    }
    [
        "-enc",
        "-e ",
        "encodedcommand",
        "frombase64string",
        "downloadstring",
        "invoke-expression",
        "iex ",
        "iex(",
        " -nop",
        "-noprofile",
        "w hidden",
        "windowstyle hidden",
        "executionpolicy bypass",
        "-ep bypass",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn is_suspicious_command(lower: &str) -> bool {
    const STRONG: &[&str] = &[
        "certutil -decode",
        "certutil -urlcache",
        "certutil -encode",
        "certutil.exe -",
        "bitsadmin /transfer",
        "mshta http",
        "mshta https",
        "mshta javascript:",
        "mshta vbscript:",
        "regsvr32 /s /n /u /i:http",
        "regsvr32 /i:http",
        "scrobj.dll",
        "rundll32 javascript:",
        "rundll32 http",
        "wmic process call create",
        "wmic shadowcopy",
        "vssadmin delete shadows",
        "vssadmin delete shadowstorage",
        "vssadmin resize shadowstorage",
        "wbadmin delete catalog",
        "wbadmin delete systemstatebackup",
        "bcdedit /set",
        "recoveryenabled no",
        "bootstatuspolicy ignoreallfailures",
        "wevtutil cl",
        "wevtutil.exe cl",
        "net user /add",
        "net localgroup administrators",
        "currentversion\\run",
        "currentversion/run",
        "runonce\\",
        "mimikatz",
        "sekurlsa",
        "lsass",
        "procdump",
        "comsvcs.dll",
        "minidump",
        "keylogger",
        "getasynckeystate",
        "setwindowshookex",
        "bash -i >& /dev/tcp",
        "/dev/tcp/",
        "nc -e ",
        "ncat -e",
        "socat exec:",
        "wscript.shell",
        "shell.application",
        "invoke-expression",
        "invoke-webrequest",
        "downloadstring",
        "downloaddata",
        "downloadfile",
        "start-process",
        "executionpolicy bypass",
        "-executionpolicy bypass",
    ];
    if STRONG.iter().any(|needle| lower.contains(needle)) {
        return true;
    }
    if lower.contains("certutil")
        && (lower.contains("-decode") || lower.contains("-urlcache") || lower.contains("-encode"))
    {
        return true;
    }
    if lower.contains("reg add") && (lower.contains("currentversion") || lower.contains("runonce"))
    {
        return true;
    }
    if (lower.contains("curl ") || lower.contains("wget "))
        && (lower.contains("| sh")
            || lower.contains("| bash")
            || lower.contains("|sh")
            || lower.contains("|bash"))
    {
        return true;
    }
    if (lower.contains("powershell") || lower.contains("pwsh"))
        && (lower.contains("hidden")
            || lower.contains("bypass")
            || lower.contains("iex")
            || lower.contains("downloadstring")
            || lower.contains("invoke-webrequest")
            || lower.contains("start-process")
            || lower.contains("webclient"))
    {
        return true;
    }
    lower.contains("mshta ") || (lower.contains("regsvr32 ") && lower.contains("/i:http"))
}

fn is_shell_command(lower: &str) -> bool {
    const NEEDLES: &[&str] = &[
        "cmd.exe",
        "cmd /c",
        "cmd /k",
        "powershell",
        "pwsh",
        "/bin/sh",
        "/bin/bash",
        "bash -c",
        "sh -c",
        "os.system",
        "subprocess.",
        "shell=true",
        "wscript",
        "cscript",
        "rundll32",
        "regsvr32",
        "mshta",
        "schtasks",
        "bitsadmin",
        "certutil",
        "wmic ",
        "exec(",
        "eval(",
        "system(",
        "popen(",
        "chmod +x",
        "child_process",
        "execsync",
    ];
    NEEDLES.iter().any(|needle| lower.contains(needle))
}

fn is_credential_access(lower: &str) -> bool {
    if CREDENTIAL_ACCESS_TOKENS
        .iter()
        .any(|needle| lower.contains(needle))
    {
        return true;
    }
    let browser = ["chrome", "chromium", "edge", "brave", "opera", "vivaldi"]
        .iter()
        .any(|name| lower.contains(name));
    if browser && (lower.contains("user data") || lower.contains("local state")) {
        return true;
    }
    lower.contains("mozilla") && lower.contains("profiles")
}

fn is_wallet_string(lower: &str) -> bool {
    WALLET_TOKENS.iter().any(|needle| lower.contains(needle))
}

fn is_private_key_string(lower: &str) -> bool {
    PRIVATE_KEY_TOKENS
        .iter()
        .any(|needle| lower.contains(needle))
}

fn is_ransom_note(lower: &str) -> bool {
    RANSOM_NOTE_TOKENS
        .iter()
        .any(|needle| lower.contains(needle))
}

/// A long, whitespace-free base64/hex-looking blob. Excludes short hashes
/// and ordinary identifiers by requiring mixed case or base64 punctuation.
fn looks_encoded_payload(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.len() < 100 {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let mut padding = 0usize;
    for &byte in bytes {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'-' | b'_' => {}
            b'=' => {
                padding += 1;
                if padding > 2 {
                    return false;
                }
            }
            _ => return false,
        }
    }
    let is_hex = bytes.iter().all(|byte| byte.is_ascii_hexdigit());
    if is_hex {
        return trimmed.len() >= 160;
    }
    // At least two character classes (lower, upper, digit, base64 punctuation):
    // a long plain lowercase identifier or an all-caps constant stays out.
    let classes = [
        bytes.iter().any(|byte| byte.is_ascii_lowercase()),
        bytes.iter().any(|byte| byte.is_ascii_uppercase()),
        bytes.iter().any(|byte| byte.is_ascii_digit()),
        bytes.iter().any(|byte| matches!(byte, b'+' | b'/' | b'=')),
    ]
    .iter()
    .filter(|present| **present)
    .count();
    classes >= 2
}

fn risky_permission(lower: &str) -> Option<&'static str> {
    ANDROID_RISKY_PERMISSIONS
        .iter()
        .copied()
        .find(|permission| lower.contains(permission))
}

/// Inspect one string extracted from a metadata heap / constant pool. Every
/// category is independent, except that the command categories are mutually
/// exclusive (encoded > suspicious > shell) and a wallet hit suppresses the
/// generic private-key finding.
fn inspect_string(
    sink: &mut Sink,
    origin: &'static str,
    text: &str,
    api: ApiContext,
    signals: &mut ApiSignals,
) {
    let trimmed = text.trim();
    if trimmed.len() < 3 {
        return;
    }
    sink.add_string(trimmed);
    let mut suspicious_hit = false;

    // --- IOCs and URL findings -------------------------------------------
    let mut url_ip_hosts: Vec<String> = Vec::new();
    if trimmed.len() >= 8 && trimmed.contains("://") {
        for found in URL_RE.find_iter(trimmed) {
            let url = found.as_str().trim_end_matches(['.', ',', ';', ':', '!']);
            let Some(host) = url_host(url) else {
                continue;
            };
            if host.parse::<Ipv4Addr>().is_ok() {
                url_ip_hosts.push(host.clone());
            }
            if is_benign_host(&host) {
                continue;
            }
            let kind = if host.parse::<Ipv4Addr>().is_ok() {
                "ip"
            } else {
                "url"
            };
            sink.add_ioc(kind, url, &host);
            if is_exfil_url(url, &host) {
                sink.add_string_finding(RULE_EXFIL_ENDPOINT, "high", origin, url);
                suspicious_hit = true;
            } else {
                sink.add_string_finding(RULE_EMBEDDED_URL, "medium", origin, url);
            }
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.contains('.') && trimmed.bytes().any(|byte| byte.is_ascii_digit()) {
        for found in IPV4_RE.find_iter(trimmed) {
            let ip = found.as_str();
            let Ok(parsed) = ip.parse::<Ipv4Addr>() else {
                continue;
            };
            if !is_public_ipv4(parsed)
                || url_ip_hosts.iter().any(|host| host == ip)
                || !ip_has_context(&lower, ip)
            {
                continue;
            }
            sink.add_ioc("ip", ip, ip);
        }
    }

    // --- Command / script categories --------------------------------------
    let command_rule = if is_encoded_command(&lower) {
        Some((RULE_ENCODED_COMMAND, "critical"))
    } else if is_suspicious_command(&lower) {
        Some((RULE_SUSPICIOUS_COMMAND, "high"))
    } else if is_shell_command(&lower) {
        Some((RULE_SHELL_COMMAND, "medium"))
    } else {
        None
    };
    if let Some((rule, severity)) = command_rule {
        sink.add_string_finding(rule, severity, origin, trimmed);
        suspicious_hit = true;
    }

    // --- Credential, wallet, ransom, encoded payload ----------------------
    if is_credential_access(&lower) {
        sink.add_string_finding(RULE_CREDENTIAL_ACCESS, "high", origin, trimmed);
        suspicious_hit = true;
    }
    let wallet = is_wallet_string(&lower);
    if wallet {
        sink.add_string_finding(RULE_WALLET, "high", origin, trimmed);
        suspicious_hit = true;
    } else if is_private_key_string(&lower) {
        sink.add_string_finding(RULE_PRIVATE_KEY, "medium", origin, trimmed);
        suspicious_hit = true;
    }
    if is_ransom_note(&lower) {
        sink.add_string_finding(RULE_RANSOM_NOTE, "high", origin, trimmed);
        suspicious_hit = true;
    }
    if !matches!(command_rule, Some((RULE_ENCODED_COMMAND, _))) && looks_encoded_payload(trimmed) {
        sink.add_string_finding(RULE_ENCODED_PAYLOAD, "medium", origin, trimmed);
        suspicious_hit = true;
    }

    // --- Format-specific dangerous APIs -----------------------------------
    if api.dotnet {
        if let Some(token) = first_needle(&lower, DOTNET_API_TOKENS) {
            sink.add_string_finding(RULE_DOTNET_API, "high", origin, token);
            suspicious_hit = true;
        }
        if lower.contains("assembly") {
            signals.assembly = true;
        }
        if lower.contains("loadfrom") {
            signals.loadfrom = true;
        }
        if lower.contains("loadfile") {
            signals.loadfile = true;
        }
    }
    if api.jvm || api.android {
        let normalized = lower.replace('.', "/");
        if api.jvm {
            if let Some(token) = first_needle(&normalized, JVM_API_TOKENS) {
                sink.add_string_finding(RULE_JVM_API, "high", origin, token);
                suspicious_hit = true;
            }
        }
        if api.android {
            if let Some(token) = first_needle(&normalized, ANDROID_API_TOKENS) {
                sink.add_string_finding(RULE_ANDROID_API, "high", origin, token);
                suspicious_hit = true;
            }
            if let Some(permission) = risky_permission(&lower) {
                sink.add_string_finding(RULE_ANDROID_PERMISSION, "medium", origin, permission);
                suspicious_hit = true;
            }
        }
        if normalized.contains("java/lang/runtime") {
            signals.runtime = true;
        }
        if normalized == "exec" || normalized.contains("runtime;->exec") {
            signals.exec = true;
        }
        if normalized.contains("classloader") {
            signals.classloader = true;
        }
        if normalized.contains("defineclass") {
            signals.defineclass = true;
        }
    }

    if suspicious_hit {
        sink.add_suspicious(trimmed);
    }
}

/// Findings that only exist across strings (e.g. `Runtime` imported in one
/// constant and `exec` in another).
fn flush_api_signals(sink: &mut Sink, signals: &ApiSignals, formats: &[&str]) {
    let android = formats
        .iter()
        .any(|format| matches!(*format, "APK" | "DEX"));
    let jvm = formats
        .iter()
        .any(|format| matches!(*format, "JVM class" | "JAR"));
    let dotnet = formats.contains(&".NET");

    if dotnet {
        if signals.assembly && signals.loadfrom {
            sink.add_finding(
                RULE_DOTNET_API,
                "high",
                "Artifact strings: Assembly.LoadFrom referenced".to_string(),
            );
        }
        if signals.assembly && signals.loadfile {
            sink.add_finding(
                RULE_DOTNET_API,
                "high",
                "Artifact strings: Assembly.LoadFile referenced".to_string(),
            );
        }
    }
    if jvm || android {
        if signals.runtime && signals.exec {
            let rule = if android {
                RULE_ANDROID_API
            } else {
                RULE_JVM_API
            };
            sink.add_finding(
                rule,
                "high",
                "Artifact strings: java/lang/Runtime -> exec".to_string(),
            );
        }
        if signals.classloader && signals.defineclass {
            sink.add_finding(
                RULE_JVM_API,
                "high",
                "Artifact strings: ClassLoader -> defineClass".to_string(),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Generic byte helpers and string heuristics
// ---------------------------------------------------------------------------

fn le_u16(data: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes = data.get(offset..end)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn le_u32(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes = data.get(offset..end)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn le_u64(data: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let bytes = data.get(offset..end)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn be_u16(data: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes = data.get(offset..end)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn be_u32(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes = data.get(offset..end)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Printable single-line snippet; control characters are escaped so context
/// can never inject a newline into a report, terminal or log record.
fn safe_snippet(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (count, ch) in text.chars().enumerate() {
        if count >= max_chars {
            out.push('…');
            break;
        }
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Modified UTF-8 as used by the JVM constant pool and DEX string data, plus
/// plain UTF-8 (4-byte sequences). Invalid bytes become `?`, never a panic.
fn decode_modified_utf8(raw: &[u8]) -> String {
    let mut units: Vec<u16> = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let b0 = raw[i];
        if b0 == 0 {
            break;
        }
        if b0 < 0x80 {
            units.push(b0 as u16);
            i += 1;
        } else if b0 & 0xE0 == 0xC0 {
            if i + 1 < raw.len() && raw[i + 1] & 0xC0 == 0x80 {
                let unit = (((b0 & 0x1F) as u16) << 6) | ((raw[i + 1] & 0x3F) as u16);
                units.push(unit);
                i += 2;
            } else {
                units.push(b'?' as u16);
                i += 1;
            }
        } else if b0 & 0xF0 == 0xE0 {
            if i + 2 < raw.len() && raw[i + 1] & 0xC0 == 0x80 && raw[i + 2] & 0xC0 == 0x80 {
                let unit = (((b0 & 0x0F) as u16) << 12)
                    | (((raw[i + 1] & 0x3F) as u16) << 6)
                    | ((raw[i + 2] & 0x3F) as u16);
                units.push(unit);
                i += 3;
            } else {
                units.push(b'?' as u16);
                i += 1;
            }
        } else if b0 & 0xF8 == 0xF0 {
            if i + 3 < raw.len()
                && raw[i + 1] & 0xC0 == 0x80
                && raw[i + 2] & 0xC0 == 0x80
                && raw[i + 3] & 0xC0 == 0x80
            {
                let cp = (((b0 & 0x07) as u32) << 18)
                    | (((raw[i + 1] & 0x3F) as u32) << 12)
                    | (((raw[i + 2] & 0x3F) as u32) << 6)
                    | ((raw[i + 3] & 0x3F) as u32);
                if let Some(ch) = char::from_u32(cp) {
                    let mut buf = [0u16; 2];
                    for unit in ch.encode_utf16(&mut buf) {
                        units.push(*unit);
                    }
                } else {
                    units.push(b'?' as u16);
                }
                i += 4;
            } else {
                units.push(b'?' as u16);
                i += 1;
            }
        } else {
            units.push(b'?' as u16);
            i += 1;
        }
    }
    char::decode_utf16(units)
        .map(|unit| unit.unwrap_or('\u{FFFD}'))
        .collect()
}

fn decode_utf16le(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_le_bytes(*chunk))
        .collect();
    char::decode_utf16(units)
        .map(|unit| unit.unwrap_or('\u{FFFD}'))
        .collect()
}

fn extract_ascii_strings(data: &[u8], min_len: usize, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    let flush = |current: &mut Vec<u8>, out: &mut Vec<String>| {
        if current.len() >= min_len && out.len() < max {
            out.push(String::from_utf8_lossy(current).into_owned());
        }
        current.clear();
    };
    for &byte in data {
        let printable = (0x20..=0x7e).contains(&byte) || byte == b'\t';
        if printable {
            if current.len() < MAX_VALUE_CHARS {
                current.push(byte);
            }
        } else {
            flush(&mut current, &mut out);
            if out.len() >= max {
                return out;
            }
        }
    }
    flush(&mut current, &mut out);
    out
}

/// Runs of UTF-16LE ASCII characters (`[lo, 0x00]`), tried at both byte
/// alignments (binary-XML string pools are not necessarily 2-aligned relative
/// to the file start).
fn extract_utf16le_strings(data: &[u8], min_len: usize, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    for offset in 0..2usize {
        let slice = data.get(offset..).unwrap_or(&[]);
        let pairs = slice.len() / 2;
        let mut current = String::new();
        let mut rare_ok = 0usize;
        for index in 0..pairs {
            let lo = slice[index * 2];
            let hi = slice[index * 2 + 1];
            let printable = hi == 0
                && ((0x20..=0x7e).contains(&lo) || lo == b'\t' || lo == b'\n' || lo == b'\r');
            if printable {
                rare_ok += 1;
                if current.len() < MAX_VALUE_CHARS {
                    current.push(lo as char);
                }
            } else {
                if rare_ok >= min_len && out.len() < max {
                    out.push(std::mem::take(&mut current));
                } else {
                    current.clear();
                }
                rare_ok = 0;
                if out.len() >= max {
                    return out;
                }
            }
        }
        if rare_ok >= min_len && out.len() < max {
            out.push(current);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// PE / .NET metadata
// ---------------------------------------------------------------------------

struct PeSection {
    name: String,
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
}

struct PeInfo {
    sections: Vec<PeSection>,
    cli_dir: Option<(u32, u32)>,
}

fn parse_pe(data: &[u8]) -> Option<PeInfo> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return None;
    }
    let pe_off = le_u32(data, 0x3c)? as usize;
    let pe_end = pe_off.checked_add(24)?;
    if pe_end > data.len() || data.get(pe_off..pe_off + 4)? != b"PE\0\0" {
        return None;
    }
    let num_sections = le_u16(data, pe_off.checked_add(6)?)? as usize;
    let opt_size = le_u16(data, pe_off.checked_add(20)?)? as usize;
    let opt_off = pe_off.checked_add(24)?;
    let opt_end = opt_off.checked_add(opt_size)?.min(data.len());
    if opt_off.checked_add(2)? > opt_end {
        return None;
    }
    let magic = le_u16(data, opt_off)?;
    let (data_dir_off, num_dirs_off) = match magic {
        0x10b => (opt_off.checked_add(96)?, opt_off.checked_add(92)?),
        0x20b => (opt_off.checked_add(112)?, opt_off.checked_add(108)?),
        _ => return None,
    };
    let mut cli_dir = None;
    if num_dirs_off.checked_add(4)? <= opt_end {
        let num_dirs = le_u32(data, num_dirs_off)? as usize;
        if num_dirs > 14 {
            let dir_off = data_dir_off.checked_add(14 * 8)?;
            if dir_off.checked_add(8)? <= opt_end {
                let rva = le_u32(data, dir_off)?;
                let size = le_u32(data, dir_off.checked_add(4)?)?;
                if rva != 0 || size != 0 {
                    cli_dir = Some((rva, size));
                }
            }
        }
    }
    let section_table = opt_off.checked_add(opt_size)?;
    let count = num_sections.min(96);
    let mut sections = Vec::new();
    if section_table <= data.len() {
        for index in 0..count {
            let offset = section_table.checked_add(index.checked_mul(40)?)?;
            if offset.checked_add(40)? > data.len() {
                break;
            }
            let raw_name = &data[offset..offset + 8];
            let name = raw_name
                .iter()
                .take_while(|&&byte| byte != 0)
                .map(|&byte| {
                    if byte.is_ascii_graphic() || byte == b' ' {
                        byte as char
                    } else {
                        '?'
                    }
                })
                .collect::<String>();
            sections.push(PeSection {
                name,
                virtual_size: le_u32(data, offset.checked_add(8)?)?,
                virtual_address: le_u32(data, offset.checked_add(12)?)?,
                raw_size: le_u32(data, offset.checked_add(16)?)?,
                raw_offset: le_u32(data, offset.checked_add(20)?)?,
            });
        }
    }
    Some(PeInfo { sections, cli_dir })
}

fn pe_rva_to_offset(data_len: usize, pe: &PeInfo, rva: u32) -> Option<usize> {
    let rva = rva as usize;
    for section in &pe.sections {
        let start = section.virtual_address as usize;
        let span = section.virtual_size.max(section.raw_size) as usize;
        if rva >= start && rva < start.saturating_add(span) {
            let delta = rva - start;
            if delta < section.raw_size as usize {
                let offset = (section.raw_offset as usize).checked_add(delta)?;
                if offset < data_len {
                    return Some(offset);
                }
            }
        }
    }
    if pe.sections.is_empty() && rva < data_len {
        Some(rva)
    } else {
        None
    }
}

struct StreamHeader {
    name: String,
    offset: usize,
    size: usize,
}

struct BsjbRoot<'a> {
    metadata_major: u16,
    metadata_minor: u16,
    runtime_version: String,
    streams: Vec<StreamHeader>,
    data: &'a [u8],
}

fn parse_bsjb(meta: &[u8]) -> Option<BsjbRoot<'_>> {
    if meta.len() < 16 || le_u32(meta, 0)? != 0x424A_5342 {
        return None;
    }
    let metadata_major = le_u16(meta, 4)?;
    let metadata_minor = le_u16(meta, 6)?;
    let version_len = le_u32(meta, 12)? as usize;
    if version_len > 256 {
        return None;
    }
    let version_end = 16usize.checked_add(version_len)?;
    let version_bytes = meta.get(16..version_end)?;
    let runtime_version = version_bytes
        .split(|&byte| byte == 0)
        .next()
        .unwrap_or(&[])
        .iter()
        .map(|&byte| {
            if byte.is_ascii_graphic() || byte == b' ' {
                byte as char
            } else {
                '?'
            }
        })
        .collect::<String>();
    let aligned = version_len.checked_add(3)? & !3;
    let mut pos = 16usize.checked_add(aligned)?;
    let _flags = le_u16(meta, pos)?;
    let stream_count = le_u16(meta, pos.checked_add(2)?)? as usize;
    pos = pos.checked_add(4)?;
    let mut streams = Vec::new();
    for _ in 0..stream_count.min(64) {
        let offset = le_u32(meta, pos)? as usize;
        let size = le_u32(meta, pos.checked_add(4)?)? as usize;
        let name_start = pos.checked_add(8)?;
        let rest = meta.get(name_start..)?;
        let nul = rest.iter().take(33).position(|&byte| byte == 0)?;
        let name = String::from_utf8_lossy(&rest[..nul]).to_string();
        let padded = (nul + 1 + 3) & !3;
        streams.push(StreamHeader { name, offset, size });
        pos = name_start.checked_add(padded)?;
        if pos > meta.len() {
            break;
        }
    }
    Some(BsjbRoot {
        metadata_major,
        metadata_minor,
        runtime_version,
        streams,
        data: meta,
    })
}

fn stream_bytes<'a>(root: &'a BsjbRoot<'a>, name: &str) -> Option<&'a [u8]> {
    let stream = root.streams.iter().find(|stream| stream.name == name)?;
    let end = stream.offset.checked_add(stream.size)?;
    root.data.get(stream.offset..end)
}

fn read_cstr(heap: &[u8], index: usize) -> Option<String> {
    if index >= heap.len() {
        return None;
    }
    let rest = &heap[index..];
    let limit = rest.len().min(MAX_VALUE_CHARS);
    let end = rest[..limit]
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(limit);
    Some(String::from_utf8_lossy(&rest[..end]).to_string())
}

fn parse_dotnet_strings_heap(heap: &[u8], max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < heap.len() && out.len() < max {
        let start = pos;
        let mut end = pos;
        while end < heap.len() && heap[end] != 0 {
            end += 1;
        }
        let stored_end = end.min(start.saturating_add(MAX_VALUE_CHARS));
        if stored_end > start {
            out.push(String::from_utf8_lossy(&heap[start..stored_end]).to_string());
        }
        if end >= heap.len() {
            break;
        }
        pos = end + 1;
    }
    out
}

/// ECMA-335 compressed unsigned integer.
fn read_compressed_uint(data: &[u8], pos: usize) -> Option<(u32, usize)> {
    let b0 = *data.get(pos)?;
    if b0 & 0x80 == 0 {
        Some((b0 as u32, 1))
    } else if b0 & 0xC0 == 0x80 {
        let b1 = *data.get(pos.checked_add(1)?)?;
        Some(((((b0 & 0x3F) as u32) << 8) | b1 as u32, 2))
    } else if b0 & 0xE0 == 0xC0 {
        let b1 = *data.get(pos.checked_add(1)?)?;
        let b2 = *data.get(pos.checked_add(2)?)?;
        let b3 = *data.get(pos.checked_add(3)?)?;
        Some((
            (((b0 & 0x1F) as u32) << 24) | ((b1 as u32) << 16) | ((b2 as u32) << 8) | b3 as u32,
            4,
        ))
    } else {
        None
    }
}

/// `#US` heap: blobs of UTF-16LE strings prefixed by a compressed length that
/// includes the trailing flag byte. Falls back to a raw UTF-16LE scan when
/// the heap is malformed.
fn parse_us_heap(heap: &[u8], max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < heap.len() && out.len() < max {
        if heap[pos] == 0 {
            pos += 1;
            continue;
        }
        let Some((len, prefix)) = read_compressed_uint(heap, pos) else {
            break;
        };
        let len = len as usize;
        let Some(start) = pos.checked_add(prefix) else {
            break;
        };
        if len == 0 {
            pos = start;
            continue;
        }
        let Some(end) = start.checked_add(len) else {
            break;
        };
        if end > heap.len() {
            break;
        }
        let data_end = end - 1;
        if data_end > start {
            let text = decode_utf16le(&heap[start..data_end]);
            if !text.is_empty() {
                out.push(text);
            }
        }
        if end <= pos {
            break;
        }
        pos = end;
    }
    if out.is_empty() {
        out = extract_utf16le_strings(heap, 4, max);
    }
    out
}

fn read_index(data: &[u8], offset: usize, size: usize) -> Option<u32> {
    match size {
        2 => le_u16(data, offset).map(u32::from),
        4 => le_u32(data, offset),
        _ => None,
    }
}

/// TypeDef names/namespaces from the `#~`/`#-` tables stream. Only tables
/// Module (0), TypeRef (1) and TypeDef (2) are decoded; everything here is
/// bounds-checked against the untrusted row counts.
fn parse_dotnet_types(tables: &[u8], strings_heap: &[u8]) -> (Vec<String>, Vec<String>) {
    let mut names = Vec::new();
    let mut namespaces = Vec::new();
    if tables.len() < 24 {
        return (names, namespaces);
    }
    let Some(heap_sizes) = tables.get(6).copied() else {
        return (names, namespaces);
    };
    let Some(valid) = le_u64(tables, 8) else {
        return (names, namespaces);
    };
    let mut rows = [0u32; 64];
    let mut pos = 24usize;
    for (table, slot) in rows.iter_mut().enumerate() {
        if valid & (1u64 << table) != 0 {
            let Some(count) = le_u32(tables, pos) else {
                return (names, namespaces);
            };
            *slot = count;
            pos += 4;
        }
    }
    let str_size = if heap_sizes & 0x01 != 0 { 4 } else { 2 };
    let guid_size: usize = if heap_sizes & 0x02 != 0 { 4 } else { 2 };
    let simple_size = |table: usize| -> usize {
        if rows[table] < 0x1_0000 {
            2
        } else {
            4
        }
    };
    let coded_size = |tables_in: &[usize]| -> usize {
        let max_rows = tables_in
            .iter()
            .map(|&table| rows[table])
            .max()
            .unwrap_or(0);
        if max_rows < 0x4000 {
            2
        } else {
            4
        }
    };
    let module_row = 2usize
        .saturating_add(str_size)
        .saturating_add(guid_size.saturating_mul(3));
    let type_ref_row = coded_size(&[0, 26, 35, 1]).saturating_add(str_size.saturating_mul(2));
    let type_def_row = 4usize
        .saturating_add(str_size.saturating_mul(2))
        .saturating_add(coded_size(&[2, 1, 27]))
        .saturating_add(simple_size(4))
        .saturating_add(simple_size(6));

    let advance = |start: usize, count: u32, size: usize| -> Option<usize> {
        let bytes = (count as usize).checked_mul(size)?;
        let end = start.checked_add(bytes)?;
        (end <= tables.len()).then_some(end)
    };
    let Some(pos2) = advance(pos, rows[0], module_row) else {
        return (names, namespaces);
    };
    let Some(mut pos2) = advance(pos2, rows[1], type_ref_row) else {
        return (names, namespaces);
    };
    let count = (rows[2] as usize).min(MAX_DOTNET_TYPES);
    for _ in 0..count {
        let Some(row_end) = pos2.checked_add(type_def_row) else {
            break;
        };
        if row_end > tables.len() {
            break;
        }
        let name_idx = read_index(tables, pos2.saturating_add(4), str_size);
        let ns_idx = read_index(
            tables,
            pos2.saturating_add(4).saturating_add(str_size),
            str_size,
        );
        if let (Some(name_idx), Some(ns_idx)) = (name_idx, ns_idx) {
            let name = read_cstr(strings_heap, name_idx as usize).unwrap_or_default();
            let namespace = read_cstr(strings_heap, ns_idx as usize).unwrap_or_default();
            if !name.is_empty() {
                let full = if namespace.is_empty() {
                    name
                } else {
                    format!("{}.{}", namespace, name)
                };
                if !names.iter().any(|existing| existing == &full) {
                    names.push(full);
                }
                if !namespace.is_empty()
                    && !namespaces.iter().any(|existing| existing == &namespace)
                {
                    namespaces.push(namespace);
                }
            }
        }
        pos2 = row_end;
    }
    (names, namespaces)
}

fn analyze_dotnet(
    data: &[u8],
    pe: &PeInfo,
    sink: &mut Sink,
    signals: &mut ApiSignals,
) -> Option<DotNetInfo> {
    let (cli_rva, _cli_size) = pe.cli_dir?;
    let cli_offset = pe_rva_to_offset(data.len(), pe, cli_rva)?;
    if cli_offset.checked_add(20)? > data.len() {
        return None;
    }
    let metadata_rva = le_u32(data, cli_offset.checked_add(8)?)?;
    let metadata_size = le_u32(data, cli_offset.checked_add(12)?)? as usize;
    let cli_flags = le_u32(data, cli_offset.checked_add(16)?).unwrap_or(0);
    if metadata_rva == 0 || metadata_size == 0 {
        return None;
    }
    let metadata_offset = pe_rva_to_offset(data.len(), pe, metadata_rva)?;
    let metadata_end = metadata_offset.checked_add(metadata_size)?.min(data.len());
    if metadata_end <= metadata_offset {
        return None;
    }
    let meta = &data[metadata_offset..metadata_end];

    let api = ApiContext {
        dotnet: true,
        ..Default::default()
    };
    let mut info = DotNetInfo {
        cli_flags,
        il_only: cli_flags & 0x1 != 0,
        ..Default::default()
    };
    let Some(root) = parse_bsjb(meta) else {
        // A CLI header without readable BSJB metadata is still a managed
        // assembly; report it with no heap strings.
        sink.add_note("CLI header present but BSJB metadata is unreadable".to_string());
        return Some(info);
    };
    info.bsjb = true;
    info.metadata_version = format!("{}.{}", root.metadata_major, root.metadata_minor);
    info.runtime_version = root.runtime_version.clone();

    let strings_heap = stream_bytes(&root, "#Strings").unwrap_or(&[]);
    let us_heap = stream_bytes(&root, "#US").unwrap_or(&[]);
    let tables = stream_bytes(&root, "#~")
        .or_else(|| stream_bytes(&root, "#-"))
        .unwrap_or(&[]);

    let strings = parse_dotnet_strings_heap(strings_heap, MAX_DOTNET_STRINGS);
    for text in &strings {
        inspect_string(sink, ".NET #Strings", text, api, signals);
    }
    let user_strings = parse_us_heap(us_heap, MAX_DOTNET_US);
    for text in &user_strings {
        inspect_string(sink, ".NET #US", text, api, signals);
    }

    let (type_names, namespaces) = parse_dotnet_types(tables, strings_heap);
    for name in &type_names {
        sink.add_class(name);
    }
    let mut seen_types: HashSet<&str> = HashSet::new();
    let mut stored_types = Vec::new();
    for name in &type_names {
        if stored_types.len() >= 60 {
            break;
        }
        if seen_types.insert(name.as_str()) {
            stored_types.push(safe_snippet(name, 200));
        }
    }
    let mut seen_ns: HashSet<&str> = HashSet::new();
    let mut stored_ns = Vec::new();
    for namespace in &namespaces {
        if stored_ns.len() >= 40 {
            break;
        }
        if seen_ns.insert(namespace.as_str()) {
            stored_ns.push(safe_snippet(namespace, 160));
        }
    }
    info.type_names = stored_types;
    info.namespaces = stored_ns;
    info.strings = strings
        .iter()
        .filter(|text| text.trim().len() >= 3)
        .take(40)
        .map(|text| safe_snippet(text, 200))
        .collect();
    info.user_strings = user_strings
        .iter()
        .filter(|text| text.trim().len() >= 3)
        .take(40)
        .map(|text| safe_snippet(text, 200))
        .collect();
    Some(info)
}

fn dotnet_context(info: &DotNetInfo) -> String {
    let version = if info.runtime_version.is_empty() {
        "unknown".to_string()
    } else {
        info.runtime_version.clone()
    };
    format!(
        ".NET assembly (CLI header{}; runtime {}; {} type name(s), {} #Strings, {} #US)",
        if info.bsjb {
            ", BSJB metadata"
        } else {
            ", metadata unreadable"
        },
        version,
        info.type_names.len(),
        info.strings.len(),
        info.user_strings.len()
    )
}

// ---------------------------------------------------------------------------
// DEX
// ---------------------------------------------------------------------------

/// ULEB128 as used by DEX string_data_item.
fn read_uleb128(data: &[u8], pos: usize) -> Option<(u32, usize)> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for index in 0..5usize {
        let byte = *data.get(pos.checked_add(index)?)?;
        result |= ((byte & 0x7F) as u32) << shift;
        if byte & 0x80 == 0 {
            return Some((result, index + 1));
        }
        shift += 7;
    }
    None
}

fn read_dex_string(data: &[u8], offset: usize) -> Option<String> {
    let (_, prefix) = read_uleb128(data, offset)?;
    let start = offset.checked_add(prefix)?;
    let rest = data.get(start..)?;
    let scan = rest.len().min(MAX_DEX_STRING_BYTES);
    let end = rest[..scan]
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(scan);
    Some(decode_modified_utf8(&rest[..end]))
}

fn descriptor_short(descriptor: &str) -> String {
    if descriptor.starts_with('L') && descriptor.ends_with(';') && descriptor.len() > 2 {
        descriptor[1..descriptor.len() - 1].replace('/', ".")
    } else {
        descriptor.to_string()
    }
}

fn analyze_dex(
    data: &[u8],
    sink: &mut Sink,
    origin: &'static str,
    api: ApiContext,
    signals: &mut ApiSignals,
) -> Option<DexInfo> {
    if data.len() < 0x70 || !is_dex_magic(data) {
        return None;
    }
    if le_u32(data, 40)? != 0x1234_5678 {
        return None;
    }
    let version = String::from_utf8_lossy(&data[4..7]).to_string();
    let string_ids_size = le_u32(data, 56)? as usize;
    let string_ids_off = le_u32(data, 60)? as usize;
    let type_ids_size = le_u32(data, 64)? as usize;
    let type_ids_off = le_u32(data, 68)? as usize;
    let method_ids_size = le_u32(data, 88)? as usize;
    let method_ids_off = le_u32(data, 92)? as usize;
    let class_defs_size = le_u32(data, 96)? as usize;
    let class_defs_off = le_u32(data, 100)? as usize;

    // String table: parsed in order so string indices stay aligned; only the
    // first MAX_DEX_STRINGS entries are kept.
    let mut strings: Vec<String> = Vec::new();
    if string_ids_off < data.len() {
        let available = (data.len() - string_ids_off) / 4;
        let count = string_ids_size.min(MAX_DEX_STRINGS).min(available);
        for index in 0..count {
            let Some(entry_off) = string_ids_off.checked_add(index.saturating_mul(4)) else {
                break;
            };
            let text = match le_u32(data, entry_off) {
                Some(offset) if (offset as usize) < data.len() => {
                    read_dex_string(data, offset as usize).unwrap_or_default()
                }
                _ => String::new(),
            };
            if !text.is_empty() {
                inspect_string(sink, origin, &text, api, signals);
            }
            strings.push(text);
        }
    }

    // Type descriptors.
    let mut type_descriptors: Vec<String> = Vec::new();
    if type_ids_off != 0 && type_ids_off < data.len() {
        let available = (data.len() - type_ids_off) / 4;
        let count = type_ids_size.min(MAX_DEX_TYPES).min(available);
        for index in 0..count {
            let Some(entry_off) = type_ids_off.checked_add(index.saturating_mul(4)) else {
                break;
            };
            let descriptor = le_u32(data, entry_off)
                .and_then(|idx| strings.get(idx as usize).cloned())
                .unwrap_or_default();
            type_descriptors.push(descriptor);
        }
    }

    let mut class_names: Vec<String> = Vec::new();
    let mut seen_classes: HashSet<String> = HashSet::new();
    for descriptor in &type_descriptors {
        if descriptor.starts_with('L')
            && descriptor.ends_with(';')
            && descriptor.len() > 2
            && class_names.len() < MAX_DEX_CLASSES
        {
            let short = descriptor_short(descriptor);
            if seen_classes.insert(short.clone()) {
                sink.add_class(&short);
                class_names.push(safe_snippet(&short, 200));
            }
        }
    }
    // Class definitions: descriptor lookup gives the classes the DEX defines
    // (as opposed to types it only references).
    if class_defs_off != 0 && class_defs_off < data.len() {
        let available = (data.len() - class_defs_off) / 32;
        let count = class_defs_size.min(MAX_DEX_CLASSES).min(available);
        for index in 0..count {
            let Some(entry_off) = class_defs_off.checked_add(index.saturating_mul(32)) else {
                break;
            };
            let Some(class_idx) = le_u32(data, entry_off) else {
                break;
            };
            let Some(descriptor) = type_descriptors.get(class_idx as usize) else {
                continue;
            };
            if descriptor.starts_with('L') && descriptor.ends_with(';') && descriptor.len() > 2 {
                let short = descriptor_short(descriptor);
                if class_names.len() < MAX_DEX_CLASSES && seen_classes.insert(short.clone()) {
                    sink.add_class(&short);
                    class_names.push(safe_snippet(&short, 200));
                }
            }
        }
    }

    // Method ids: class descriptor + name.
    let mut method_names: Vec<String> = Vec::new();
    let mut seen_methods: HashSet<String> = HashSet::new();
    if method_ids_off != 0 && method_ids_off < data.len() {
        let available = (data.len() - method_ids_off) / 8;
        let count = method_ids_size.min(MAX_DEX_METHODS).min(available);
        for index in 0..count {
            let Some(entry_off) = method_ids_off.checked_add(index.saturating_mul(8)) else {
                break;
            };
            let class_idx = le_u16(data, entry_off).unwrap_or(0xFFFF) as usize;
            let name = le_u32(data, entry_off.checked_add(4).unwrap_or(entry_off))
                .and_then(|idx| strings.get(idx as usize).cloned())
                .unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let full = match type_descriptors.get(class_idx) {
                Some(descriptor) if !descriptor.is_empty() => {
                    format!("{}->{}", descriptor_short(descriptor), name)
                }
                _ => name,
            };
            if method_names.len() < MAX_METHOD_NAMES && seen_methods.insert(full.clone()) {
                sink.add_method(&full);
                method_names.push(safe_snippet(&full, 200));
            }
        }
    }

    let sample = strings
        .iter()
        .filter(|text| text.trim().len() >= 3)
        .take(40)
        .map(|text| safe_snippet(text, 200))
        .collect();

    Some(DexInfo {
        version,
        string_count: string_ids_size,
        type_count: type_ids_size,
        method_count: method_ids_size,
        class_count: class_defs_size,
        class_names,
        method_names,
        strings: sample,
    })
}

// ---------------------------------------------------------------------------
// JVM class files
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum CpEntry {
    Empty,
    Utf8(String),
    Class(u16),
    Other,
}

fn cp_utf8(cp: &[CpEntry], index: u16) -> Option<String> {
    match cp.get(index as usize) {
        Some(CpEntry::Utf8(text)) => Some(text.clone()),
        _ => None,
    }
}

fn cp_class_name(cp: &[CpEntry], index: u16) -> Option<String> {
    match cp.get(index as usize) {
        Some(CpEntry::Class(name_index)) => cp_utf8(cp, *name_index),
        _ => None,
    }
}

fn skip_attributes(data: &[u8], mut pos: usize, count: usize) -> Option<usize> {
    if pos.checked_add(count.checked_mul(6)?)? > data.len() {
        return None;
    }
    for _ in 0..count {
        let _name_index = be_u16(data, pos)?;
        let length = be_u32(data, pos.checked_add(2)?)? as usize;
        pos = pos.checked_add(6)?.checked_add(length)?;
        if pos > data.len() {
            return None;
        }
    }
    Some(pos)
}

fn parse_class_file(
    data: &[u8],
    sink: &mut Sink,
    origin: &'static str,
    api: ApiContext,
    signals: &mut ApiSignals,
) -> Option<JvmClassInfo> {
    if !is_class_magic(data) {
        return None;
    }
    let minor = be_u16(data, 4)?;
    let major = be_u16(data, 6)?;
    let cp_count = be_u16(data, 8)? as usize;
    if cp_count == 0 {
        return None;
    }
    let mut cp: Vec<CpEntry> = vec![CpEntry::Empty; cp_count];
    let mut pos = 10usize;
    let mut index = 1usize;
    while index < cp_count {
        let tag = *data.get(pos)?;
        pos = pos.checked_add(1)?;
        match tag {
            1 => {
                let length = be_u16(data, pos)? as usize;
                pos = pos.checked_add(2)?;
                let end = pos.checked_add(length)?;
                if end > data.len() {
                    return None;
                }
                cp[index] = CpEntry::Utf8(decode_modified_utf8(&data[pos..end]));
                pos = end;
            }
            3 | 4 => {
                pos = pos.checked_add(4)?;
                if pos > data.len() {
                    return None;
                }
            }
            5 | 6 => {
                pos = pos.checked_add(8)?;
                if pos > data.len() {
                    return None;
                }
                index = index.checked_add(1)?; // long/double take two slots
            }
            7 => {
                let name_index = be_u16(data, pos)?;
                pos = pos.checked_add(2)?;
                cp[index] = CpEntry::Class(name_index);
            }
            8 => {
                pos = pos.checked_add(2)?;
                if pos > data.len() {
                    return None;
                }
            }
            9..=11 => {
                pos = pos.checked_add(4)?;
                if pos > data.len() {
                    return None;
                }
            }
            12 => {
                let _name_index = be_u16(data, pos)?;
                let _descriptor_index = be_u16(data, pos.checked_add(2)?)?;
                pos = pos.checked_add(4)?;
                cp[index] = CpEntry::Other;
            }
            15 => {
                pos = pos.checked_add(3)?;
                if pos > data.len() {
                    return None;
                }
            }
            16 => {
                pos = pos.checked_add(2)?;
                if pos > data.len() {
                    return None;
                }
            }
            17 | 18 => {
                pos = pos.checked_add(4)?;
                if pos > data.len() {
                    return None;
                }
            }
            19 | 20 => {
                pos = pos.checked_add(2)?;
                if pos > data.len() {
                    return None;
                }
            }
            _ => return None,
        }
        index = index.checked_add(1)?;
    }

    let access_flags = be_u16(data, pos)?;
    pos = pos.checked_add(2)?;
    let this_class = be_u16(data, pos)?;
    pos = pos.checked_add(2)?;
    let super_class = be_u16(data, pos)?;
    pos = pos.checked_add(2)?;
    let interfaces_count = be_u16(data, pos)? as usize;
    pos = pos.checked_add(2)?;
    pos = pos.checked_add(interfaces_count.checked_mul(2)?)?;
    if pos > data.len() {
        return None;
    }
    let class_name = cp_class_name(&cp, this_class).unwrap_or_default();
    let super_name = if super_class == 0 {
        None
    } else {
        cp_class_name(&cp, super_class)
    };

    let fields_count = be_u16(data, pos)? as usize;
    pos = pos.checked_add(2)?;
    if pos.checked_add(fields_count.checked_mul(8)?)? > data.len() {
        return None;
    }
    let mut fields = Vec::new();
    for _ in 0..fields_count {
        let name_index = be_u16(data, pos.checked_add(2)?)?;
        let attribute_count = be_u16(data, pos.checked_add(6)?)? as usize;
        pos = pos.checked_add(8)?;
        if let Some(name) = cp_utf8(&cp, name_index) {
            if !name.is_empty() && fields.len() < MAX_JVM_MEMBER_NAMES {
                fields.push(safe_snippet(&name, 200));
            }
        }
        pos = skip_attributes(data, pos, attribute_count)?;
    }

    let methods_count = be_u16(data, pos)? as usize;
    pos = pos.checked_add(2)?;
    if pos.checked_add(methods_count.checked_mul(8)?)? > data.len() {
        return None;
    }
    let mut methods = Vec::new();
    for _ in 0..methods_count {
        let name_index = be_u16(data, pos.checked_add(2)?)?;
        let attribute_count = be_u16(data, pos.checked_add(6)?)? as usize;
        pos = pos.checked_add(8)?;
        if let Some(name) = cp_utf8(&cp, name_index) {
            if !name.is_empty() && methods.len() < MAX_JVM_MEMBER_NAMES {
                methods.push(safe_snippet(&name, 200));
            }
        }
        pos = skip_attributes(data, pos, attribute_count)?;
    }

    // Constant-pool UTF8 strings are the main source of suspicious text.
    let mut inspected = 0usize;
    for entry in cp.iter().skip(1) {
        if let CpEntry::Utf8(text) = entry {
            if text.is_empty() {
                continue;
            }
            if inspected < MAX_JVM_UTF8 {
                inspect_string(sink, origin, text, api, signals);
                inspected += 1;
            }
        }
    }
    if !class_name.is_empty() {
        let normalized = class_name.replace('/', ".");
        sink.add_class(&normalized);
    }
    for method in &methods {
        sink.add_method(method);
    }

    Some(JvmClassInfo {
        name: class_name,
        super_name,
        major,
        minor,
        access_flags,
        methods,
        fields,
    })
}

// ---------------------------------------------------------------------------
// ZIP / APK / JAR
// ---------------------------------------------------------------------------

fn read_zip_entry(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    index: usize,
    entry_cap: u64,
    used: &mut u64,
) -> Option<Vec<u8>> {
    let mut file = archive.by_index(index).ok()?;
    if file.size() > entry_cap {
        return None;
    }
    let remaining = MAX_ZIP_TOTAL_UNCOMPRESSED.saturating_sub(*used);
    if remaining == 0 {
        return None;
    }
    let cap = entry_cap.min(remaining);
    let mut buffer = Vec::new();
    let limit = cap.saturating_add(1);
    (&mut file).take(limit).read_to_end(&mut buffer).ok()?;
    if buffer.len() as u64 > cap {
        return None;
    }
    *used = used.saturating_add(buffer.len() as u64);
    Some(buffer)
}

/// Clean strings out of an Android manifest, plain XML or binary AXML. Raw
/// printable runs of plain XML are one long tag; splitting on XML delimiters
/// yields the attribute values (permissions, package, URLs) that matter.
fn manifest_strings(bytes: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let candidates = extract_ascii_strings(bytes, 4, MAX_MANIFEST_STRINGS)
        .into_iter()
        .chain(extract_utf16le_strings(bytes, 4, MAX_MANIFEST_STRINGS));
    'candidates: for candidate in candidates {
        for token in candidate.split(|ch: char| {
            matches!(
                ch,
                '<' | '>' | '"' | '\'' | '=' | ' ' | '\t' | '\r' | '\n' | '\0'
            )
        }) {
            let token = token.trim_matches(|ch: char| matches!(ch, ';' | ',' | '(' | ')' | '&'));
            if token.len() < 4 {
                continue;
            }
            let value = safe_snippet(token, 300);
            if value.trim().is_empty() {
                continue;
            }
            if seen.insert(value.clone()) {
                out.push(value);
            }
            if out.len() >= MAX_MANIFEST_STRINGS {
                break 'candidates;
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn analyze_zip(
    data: &[u8],
    hint: Option<Hint>,
    sink: &mut Sink,
    signals: &mut ApiSignals,
    formats: &mut Vec<&'static str>,
    apk: &mut Option<ApkInfo>,
    jvm: &mut Option<JvmInfo>,
) {
    let mut archive = match ZipArchive::new(Cursor::new(data)) {
        Ok(archive) => archive,
        Err(_) => return,
    };
    let archive_len = archive.len();
    if archive_len > MAX_ZIP_ENTRIES {
        sink.add_note(format!(
            "Archive lists {} entries; only the first {} were inspected",
            archive_len, MAX_ZIP_ENTRIES
        ));
    }
    let scan_len = archive_len.min(MAX_ZIP_ENTRIES);
    let mut manifest_index = None;
    let mut dex_entries: Vec<(usize, String)> = Vec::new();
    let mut class_entries: Vec<(usize, String)> = Vec::new();
    for index in 0..scan_len {
        let Ok(file) = archive.by_index(index) else {
            continue;
        };
        let name = match file.name() {
            Ok(name) => name.into_owned(),
            Err(_) => continue,
        };
        if name.is_empty() {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        let base = lower.rsplit('/').next().unwrap_or(&lower).to_string();
        if base == "androidmanifest.xml" {
            if manifest_index.is_none() {
                manifest_index = Some(index);
            }
        } else if base.ends_with(".dex") {
            dex_entries.push((index, name));
        } else if base.ends_with(".class") {
            class_entries.push((index, name));
        }
    }
    dex_entries.sort_by(|a, b| a.1.cmp(&b.1));
    class_entries.sort_by(|a, b| a.1.cmp(&b.1));

    let mut zip_used = 0u64;
    let mut manifest_texts: Vec<String> = Vec::new();
    let has_manifest = manifest_index.is_some();
    if let Some(index) = manifest_index {
        match read_zip_entry(&mut archive, index, 4 * 1024 * 1024, &mut zip_used) {
            Some(bytes) => {
                let extracted = manifest_strings(&bytes);
                let api = ApiContext {
                    android: true,
                    ..Default::default()
                };
                for text in &extracted {
                    inspect_string(sink, "APK manifest", text, api, signals);
                }
                manifest_texts = extracted
                    .iter()
                    .filter(|text| text.trim().len() >= 4)
                    .take(40)
                    .map(|text| safe_snippet(text, 200))
                    .collect();
            }
            None => sink.add_note(
                "AndroidManifest.xml could not be read (too large or corrupt)".to_string(),
            ),
        }
    }

    let api_dex = ApiContext {
        jvm: true,
        android: true,
        ..Default::default()
    };
    let mut dex_infos: Vec<DexInfo> = Vec::new();
    for (index, name) in dex_entries.iter().take(MAX_APK_DEX) {
        let Some(bytes) = read_zip_entry(&mut archive, *index, MAX_ZIP_ENTRY_BYTES, &mut zip_used)
        else {
            sink.add_note(format!(
                "Skipped DEX entry {} (too large or unreadable)",
                name
            ));
            continue;
        };
        match analyze_dex(&bytes, sink, "DEX string", api_dex, signals) {
            Some(info) => dex_infos.push(info),
            None => sink.add_note(format!("Invalid DEX entry {}", name)),
        }
    }
    if dex_entries.len() > MAX_APK_DEX {
        sink.add_note(format!(
            "Only the first {} DEX entries were parsed ({} present)",
            MAX_APK_DEX,
            dex_entries.len()
        ));
    }
    let dex_names: Vec<String> = dex_entries
        .iter()
        .take(20)
        .map(|(_, name)| safe_snippet(name, 200))
        .collect();

    let api_jvm = ApiContext {
        jvm: true,
        ..Default::default()
    };
    let mut classes: Vec<JvmClassInfo> = Vec::new();
    for (index, name) in class_entries.iter().take(MAX_JAR_CLASSES) {
        let Some(bytes) = read_zip_entry(&mut archive, *index, MAX_ZIP_ENTRY_BYTES, &mut zip_used)
        else {
            sink.add_note(format!(
                "Skipped class entry {} (too large or unreadable)",
                name
            ));
            continue;
        };
        match parse_class_file(&bytes, sink, "JVM constant pool", api_jvm, signals) {
            Some(class) => classes.push(class),
            None => sink.add_note(format!("Invalid class entry {}", name)),
        }
    }
    if class_entries.len() > MAX_JAR_CLASSES {
        sink.add_note(format!(
            "Only the first {} class entries were parsed ({} present)",
            MAX_JAR_CLASSES,
            class_entries.len()
        ));
    }

    let is_apk = has_manifest || !dex_entries.is_empty() || hint == Some(Hint::Apk);
    let is_jar = !is_apk && (hint == Some(Hint::Jar) || !class_entries.is_empty());

    if is_apk {
        push_format(formats, "APK");
        if !dex_infos.is_empty() {
            push_format(formats, "DEX");
        }
        if !classes.is_empty() {
            push_format(formats, "JVM class");
        }
        sink.add_finding(
            RULE_APK,
            "medium",
            format!(
                "Android APK archive: {} entries, AndroidManifest.xml {}, {} DEX, {} class(es)",
                archive_len,
                if has_manifest { "present" } else { "absent" },
                dex_infos.len(),
                classes.len()
            ),
        );
        *apk = Some(ApkInfo {
            entries: archive_len,
            has_manifest,
            dex_entries: dex_names,
            dex: dex_infos.clone(),
            manifest_strings: manifest_texts,
        });
        if !classes.is_empty() {
            *jvm = Some(JvmInfo { classes });
        }
    } else if is_jar {
        push_format(formats, "JAR");
        if !classes.is_empty() {
            push_format(formats, "JVM class");
        }
        sink.add_finding(
            RULE_JAR,
            "low",
            format!(
                "JVM JAR archive: {} entries, {} class(es) parsed",
                archive_len,
                classes.len()
            ),
        );
        *jvm = Some(JvmInfo { classes });
    }
}

// ---------------------------------------------------------------------------
// UPX
// ---------------------------------------------------------------------------

fn detect_upx(data: &[u8], pe: Option<&PeInfo>) -> Option<UpxInfo> {
    let mut markers: Vec<String> = Vec::new();
    let mut offset = 0usize;
    let mut found = 0usize;
    while found < 4 && offset + 4 <= data.len() {
        let Some(position) = data[offset..]
            .windows(4)
            .position(|window| window == b"UPX!")
        else {
            break;
        };
        let absolute = offset.saturating_add(position);
        markers.push(format!("UPX! marker at offset 0x{:x}", absolute));
        found += 1;
        offset = absolute.saturating_add(4);
    }
    if let Some(pe) = pe {
        for section in &pe.sections {
            let lower = section.name.to_ascii_lowercase();
            if lower.starts_with("upx") || lower.contains(".upx") {
                markers.push(format!("section '{}'", safe_snippet(&section.name, 32)));
            }
        }
    }
    if markers.is_empty() {
        return None;
    }
    Some(UpxInfo {
        detected: true,
        markers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Write as _;

    // ------------------------------------------------------------------
    // Synthetic fixture builders (no real malware, only minimal headers)
    // ------------------------------------------------------------------

    fn put_u16le(buf: &mut [u8], offset: usize, value: u16) {
        buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32le(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn align4(value: usize) -> usize {
        (value + 3) & !3
    }

    fn push_uleb(out: &mut Vec<u8>, mut value: u32) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn push_compressed_uint(out: &mut Vec<u8>, value: u32) {
        if value < 0x80 {
            out.push(value as u8);
        } else if value < 0x4000 {
            out.push(0x80 | ((value >> 8) as u8));
            out.push((value & 0xff) as u8);
        } else {
            out.push(0xC0 | ((value >> 24) as u8));
            out.push(((value >> 16) & 0xff) as u8);
            out.push(((value >> 8) & 0xff) as u8);
            out.push((value & 0xff) as u8);
        }
    }

    /// Minimal PE32 with `section_names` sections and `payload` in the first.
    fn build_pe(section_names: &[&str], payload: &[u8], cli_dir: Option<(u32, u32)>) -> Vec<u8> {
        let pe_off = 0x40usize;
        let opt_size = 224usize;
        let names: Vec<&str> = if section_names.is_empty() {
            vec![".text"]
        } else {
            section_names.to_vec()
        };
        let n = names.len();
        let sec_table = pe_off + 24 + opt_size;
        let raw_start = (sec_table + n * 40).div_ceil(0x200) * 0x200;
        let raw_size = (payload.len().max(1).div_ceil(0x100) * 0x100).max(0x200);
        let total = raw_start + n * raw_size;
        let mut b = vec![0u8; total];
        b[0..2].copy_from_slice(b"MZ");
        put_u32le(&mut b, 0x3c, pe_off as u32);
        b[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        put_u16le(&mut b, pe_off + 4, 0x014c);
        put_u16le(&mut b, pe_off + 6, n as u16);
        put_u16le(&mut b, pe_off + 20, opt_size as u16);
        put_u16le(&mut b, pe_off + 22, 0x0102);
        let opt = pe_off + 24;
        put_u16le(&mut b, opt, 0x10b);
        put_u32le(&mut b, opt + 92, 16);
        if let Some((rva, size)) = cli_dir {
            let dir = opt + 96 + 14 * 8;
            put_u32le(&mut b, dir, rva);
            put_u32le(&mut b, dir + 4, size);
        }
        for (i, name) in names.iter().enumerate() {
            let off = sec_table + i * 40;
            let bytes = name.as_bytes();
            let copy = bytes.len().min(8);
            b[off..off + copy].copy_from_slice(&bytes[..copy]);
            put_u32le(&mut b, off + 8, raw_size as u32);
            put_u32le(&mut b, off + 12, 0x2000 + (i as u32) * 0x1000);
            put_u32le(&mut b, off + 16, raw_size as u32);
            put_u32le(&mut b, off + 20, (raw_start + i * raw_size) as u32);
            put_u32le(&mut b, off + 36, 0x6000_0020);
        }
        b[raw_start..raw_start + payload.len()].copy_from_slice(payload);
        b
    }

    fn add_heap_string(heap: &mut Vec<u8>, index: &mut HashMap<String, u32>, text: &str) -> u32 {
        if let Some(&existing) = index.get(text) {
            return existing;
        }
        let offset = heap.len() as u32;
        heap.extend_from_slice(text.as_bytes());
        heap.push(0);
        index.insert(text.to_string(), offset);
        offset
    }

    /// Minimal PE/.NET: DOS+PE headers, one section holding the COR20 header
    /// and a BSJB root with `#~` (Module + TypeDef), `#Strings` and `#US`.
    fn build_dotnet_pe(
        extra_strings: &[&str],
        user_strings: &[&str],
        types: &[(&str, &str)],
    ) -> Vec<u8> {
        let mut strings_heap = vec![0u8];
        let mut string_index: HashMap<String, u32> = HashMap::new();
        let module_name = add_heap_string(&mut strings_heap, &mut string_index, "TestModule");
        for text in extra_strings {
            add_heap_string(&mut strings_heap, &mut string_index, text);
        }
        let mut type_rows: Vec<(u32, u32)> = Vec::new();
        for (namespace, name) in types {
            let ns_idx = add_heap_string(&mut strings_heap, &mut string_index, namespace);
            let name_idx = add_heap_string(&mut strings_heap, &mut string_index, name);
            type_rows.push((name_idx, ns_idx));
        }

        // #~ tables: Valid = Module (bit 0) | TypeDef (bit 2).
        let mut tables = Vec::new();
        tables.extend_from_slice(&0u32.to_le_bytes());
        tables.extend_from_slice(&[2, 0, 0, 1]);
        tables.extend_from_slice(&0b101u64.to_le_bytes());
        tables.extend_from_slice(&0u64.to_le_bytes());
        tables.extend_from_slice(&1u32.to_le_bytes());
        tables.extend_from_slice(&(type_rows.len() as u32).to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes()); // Module.Generation
        tables.extend_from_slice(&(module_name as u16).to_le_bytes());
        tables.extend_from_slice(&0u16.to_le_bytes()); // Mvid
        tables.extend_from_slice(&0u16.to_le_bytes()); // EncId
        tables.extend_from_slice(&0u16.to_le_bytes()); // EncBaseId
        for (name_idx, ns_idx) in &type_rows {
            tables.extend_from_slice(&0x0010_0001u32.to_le_bytes());
            tables.extend_from_slice(&(*name_idx as u16).to_le_bytes());
            tables.extend_from_slice(&(*ns_idx as u16).to_le_bytes());
            tables.extend_from_slice(&0u16.to_le_bytes());
            tables.extend_from_slice(&0u16.to_le_bytes());
            tables.extend_from_slice(&0u16.to_le_bytes());
        }

        // #US: leading 0x00, then compressed length (UTF-16 bytes + flag) + data.
        let mut us_heap = vec![0u8];
        for text in user_strings {
            let mut blob = Vec::new();
            for unit in text.encode_utf16() {
                blob.extend_from_slice(&unit.to_le_bytes());
            }
            blob.push(0); // terminal flag byte
            push_compressed_uint(&mut us_heap, blob.len() as u32);
            us_heap.extend_from_slice(&blob);
        }

        let version = b"v4.0.30319\0\0";
        let streams: [(&str, &[u8]); 3] = [
            ("#~", &tables),
            ("#Strings", &strings_heap),
            ("#US", &us_heap),
        ];
        let headers_len: usize = streams
            .iter()
            .map(|(name, _)| 8 + ((name.len() + 1 + 3) & !3))
            .sum();
        let mut cursor = 32 + headers_len;
        let mut offsets: Vec<(usize, usize)> = Vec::new();
        for (name, data) in &streams {
            if *name == "#Strings" || *name == "#US" {
                cursor = align4(cursor);
            }
            offsets.push((cursor, data.len()));
            cursor += data.len();
        }
        let mut meta = vec![0u8; cursor];
        put_u32le(&mut meta, 0, 0x424A_5342);
        put_u16le(&mut meta, 4, 1);
        put_u16le(&mut meta, 6, 1);
        put_u32le(&mut meta, 12, version.len() as u32);
        meta[16..16 + version.len()].copy_from_slice(version);
        put_u16le(&mut meta, 28, 0);
        put_u16le(&mut meta, 30, streams.len() as u16);
        let mut pos = 32usize;
        for (index, (name, _)) in streams.iter().enumerate() {
            let (offset, size) = offsets[index];
            put_u32le(&mut meta, pos, offset as u32);
            put_u32le(&mut meta, pos + 4, size as u32);
            let name_bytes = name.as_bytes();
            meta[pos + 8..pos + 8 + name_bytes.len()].copy_from_slice(name_bytes);
            pos += 8 + ((name_bytes.len() + 1 + 3) & !3);
        }
        for (index, (_, data)) in streams.iter().enumerate() {
            let (offset, _) = offsets[index];
            meta[offset..offset + data.len()].copy_from_slice(data);
        }

        let mut payload = vec![0u8; 0x40];
        put_u32le(&mut payload, 0, 72); // COR20 header size
        put_u16le(&mut payload, 4, 2);
        put_u16le(&mut payload, 6, 5);
        put_u32le(&mut payload, 8, 0x2040); // metadata RVA
        put_u32le(&mut payload, 12, meta.len() as u32);
        put_u32le(&mut payload, 16, 1); // COMIMAGE_FLAGS_ILONLY
        put_u32le(&mut payload, 20, 0x0600_0001);
        payload.extend_from_slice(&meta);
        build_pe(&[".text"], &payload, Some((0x2000, 0x48)))
    }

    /// Minimal DEX 035 with `extra` strings, type descriptors and methods.
    fn build_dex(extra: &[&str], descriptors: &[&str], methods: &[(&str, &str)]) -> Vec<u8> {
        let mut strings: Vec<String> = Vec::new();
        let add = |text: &str, strings: &mut Vec<String>| -> u32 {
            if let Some(index) = strings.iter().position(|existing| existing == text) {
                index as u32
            } else {
                strings.push(text.to_string());
                (strings.len() - 1) as u32
            }
        };
        for text in extra {
            add(text, &mut strings);
        }
        let descriptor_indices: Vec<u32> = descriptors
            .iter()
            .map(|descriptor| add(descriptor, &mut strings))
            .collect();
        let method_name_indices: Vec<u32> = methods
            .iter()
            .map(|(_, name)| add(name, &mut strings))
            .collect();

        let string_ids_off = 0x70u32;
        let string_data_off = string_ids_off + (strings.len() as u32) * 4;
        let mut string_data = Vec::new();
        let mut string_offsets = Vec::new();
        for text in &strings {
            string_offsets.push(string_data_off + string_data.len() as u32);
            let units = text.encode_utf16().count() as u32;
            push_uleb(&mut string_data, units);
            string_data.extend_from_slice(text.as_bytes());
            string_data.push(0);
        }
        let type_ids_off = align4((string_data_off as usize) + string_data.len()) as u32;
        let mut type_ids = Vec::new();
        for &idx in &descriptor_indices {
            type_ids.extend_from_slice(&idx.to_le_bytes());
        }
        let method_ids_off = align4((type_ids_off as usize) + type_ids.len()) as u32;
        let mut method_ids = Vec::new();
        for ((class, _), &name_idx) in methods.iter().zip(method_name_indices.iter()) {
            let class_type = descriptors
                .iter()
                .position(|descriptor| descriptor == class)
                .expect("method class must be a descriptor") as u16;
            method_ids.extend_from_slice(&class_type.to_le_bytes());
            method_ids.extend_from_slice(&0u16.to_le_bytes());
            method_ids.extend_from_slice(&name_idx.to_le_bytes());
        }
        let class_defs_off = align4((method_ids_off as usize) + method_ids.len()) as u32;
        let mut class_defs = Vec::new();
        for index in 0..descriptors.len() {
            class_defs.extend_from_slice(&(index as u32).to_le_bytes());
            class_defs.extend_from_slice(&1u32.to_le_bytes());
            class_defs.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            class_defs.extend_from_slice(&0u32.to_le_bytes());
            class_defs.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            class_defs.extend_from_slice(&0u32.to_le_bytes());
            class_defs.extend_from_slice(&0u32.to_le_bytes());
            class_defs.extend_from_slice(&0u32.to_le_bytes());
        }
        let file_size = class_defs_off as usize + class_defs.len();
        let mut out = vec![0u8; file_size];
        out[0..4].copy_from_slice(b"dex\n");
        out[4..7].copy_from_slice(b"035");
        out[7] = 0;
        put_u32le(&mut out, 32, file_size as u32);
        put_u32le(&mut out, 36, 0x70);
        put_u32le(&mut out, 40, 0x1234_5678);
        put_u32le(&mut out, 56, strings.len() as u32);
        put_u32le(&mut out, 60, string_ids_off);
        put_u32le(&mut out, 64, descriptors.len() as u32);
        put_u32le(&mut out, 68, type_ids_off);
        put_u32le(&mut out, 88, methods.len() as u32);
        put_u32le(&mut out, 92, method_ids_off);
        put_u32le(&mut out, 96, descriptors.len() as u32);
        put_u32le(&mut out, 100, class_defs_off);
        let mut write = |offset: u32, data: &[u8]| {
            out[offset as usize..offset as usize + data.len()].copy_from_slice(data);
        };
        let string_id_bytes: Vec<u8> = string_offsets
            .iter()
            .flat_map(|offset| offset.to_le_bytes())
            .collect();
        write(string_ids_off, &string_id_bytes);
        write(string_data_off, &string_data);
        write(type_ids_off, &type_ids);
        write(method_ids_off, &method_ids);
        write(class_defs_off, &class_defs);
        out
    }

    enum CpItem {
        Utf8(String),
        Class(u16),
        String(u16),
        NameAndType(u16, u16),
        Methodref(u16, u16),
    }

    #[derive(Default)]
    struct CpBuilder {
        items: Vec<CpItem>,
        utf8: HashMap<String, u16>,
        classes: HashMap<String, u16>,
    }

    impl CpBuilder {
        fn next_index(&self) -> u16 {
            (self.items.len() + 1) as u16
        }

        fn add_utf8(&mut self, text: &str) -> u16 {
            if let Some(&index) = self.utf8.get(text) {
                return index;
            }
            let index = self.next_index();
            self.items.push(CpItem::Utf8(text.to_string()));
            self.utf8.insert(text.to_string(), index);
            index
        }

        fn add_class(&mut self, name: &str) -> u16 {
            if let Some(&index) = self.classes.get(name) {
                return index;
            }
            let name_index = self.add_utf8(name);
            let index = self.next_index();
            self.items.push(CpItem::Class(name_index));
            self.classes.insert(name.to_string(), index);
            index
        }

        fn add_string(&mut self, text: &str) -> u16 {
            let text_index = self.add_utf8(text);
            let index = self.next_index();
            self.items.push(CpItem::String(text_index));
            index
        }

        fn add_nat(&mut self, name: &str, descriptor: &str) -> u16 {
            let name_index = self.add_utf8(name);
            let descriptor_index = self.add_utf8(descriptor);
            let index = self.next_index();
            self.items
                .push(CpItem::NameAndType(name_index, descriptor_index));
            index
        }

        fn add_methodref(&mut self, class: &str, nat: u16) -> u16 {
            let class_index = self.add_class(class);
            let index = self.next_index();
            self.items.push(CpItem::Methodref(class_index, nat));
            index
        }
    }

    /// Minimal JVM class file (major 52) with methods and extra String
    /// constants, plus a Methodref so tags 7/8/10/12 are all exercised.
    fn build_class(
        class_name: &str,
        super_name: &str,
        methods: &[(&str, &str)],
        extras: &[&str],
    ) -> Vec<u8> {
        let mut cp = CpBuilder::default();
        let this_class = cp.add_class(class_name);
        let super_class = cp.add_class(super_name);
        let mut method_entries: Vec<(u16, u16)> = Vec::new();
        for (name, descriptor) in methods {
            method_entries.push((cp.add_utf8(name), cp.add_utf8(descriptor)));
        }
        for extra in extras {
            cp.add_string(extra);
        }
        let nat = cp.add_nat("run", "()V");
        cp.add_methodref(class_name, nat);

        let mut out = Vec::new();
        out.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
        out.extend_from_slice(&0u16.to_be_bytes()); // minor
        out.extend_from_slice(&52u16.to_be_bytes()); // major
        out.extend_from_slice(&((cp.items.len() + 1) as u16).to_be_bytes());
        for item in &cp.items {
            match item {
                CpItem::Utf8(text) => {
                    out.push(1);
                    out.extend_from_slice(&(text.len() as u16).to_be_bytes());
                    out.extend_from_slice(text.as_bytes());
                }
                CpItem::Class(index) => {
                    out.push(7);
                    out.extend_from_slice(&index.to_be_bytes());
                }
                CpItem::String(index) => {
                    out.push(8);
                    out.extend_from_slice(&index.to_be_bytes());
                }
                CpItem::NameAndType(name, descriptor) => {
                    out.push(12);
                    out.extend_from_slice(&name.to_be_bytes());
                    out.extend_from_slice(&descriptor.to_be_bytes());
                }
                CpItem::Methodref(class, nat) => {
                    out.push(10);
                    out.extend_from_slice(&class.to_be_bytes());
                    out.extend_from_slice(&nat.to_be_bytes());
                }
            }
        }
        out.extend_from_slice(&0x0021u16.to_be_bytes()); // public super
        out.extend_from_slice(&this_class.to_be_bytes());
        out.extend_from_slice(&super_class.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // interfaces
        out.extend_from_slice(&0u16.to_be_bytes()); // fields
        out.extend_from_slice(&(method_entries.len() as u16).to_be_bytes());
        for (name_index, descriptor_index) in &method_entries {
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&name_index.to_be_bytes());
            out.extend_from_slice(&descriptor_index.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
        }
        out.extend_from_slice(&0u16.to_be_bytes()); // class attributes
        out
    }

    fn build_zip_with(entries: &[(&str, &[u8])], method: zip::CompressionMethod) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut cursor);
            for (name, data) in entries {
                let options = zip::write::SimpleFileOptions::default().compression_method(method);
                writer.start_file(*name, options).unwrap();
                writer.write_all(data).unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        build_zip_with(entries, zip::CompressionMethod::Stored)
    }

    fn build_zip_deflated(entries: &[(&str, &[u8])]) -> Vec<u8> {
        build_zip_with(entries, zip::CompressionMethod::Deflated)
    }

    fn rules(findings: &[RuleMatch]) -> Vec<&str> {
        findings
            .iter()
            .map(|finding| finding.matched_pattern.as_str())
            .collect()
    }

    fn has_rule(findings: &[RuleMatch], rule: &str) -> bool {
        findings
            .iter()
            .any(|finding| finding.matched_pattern == rule)
    }

    fn ioc_values(iocs: &[Ioc]) -> Vec<&str> {
        iocs.iter().map(|ioc| ioc.value.as_str()).collect()
    }

    // ------------------------------------------------------------------
    // .NET
    // ------------------------------------------------------------------

    #[test]
    fn dotnet_pe_extracts_metadata_types_strings_and_iocs() {
        let bytes = build_dotnet_pe(
            &[
                "FromBase64String",
                "Assembly",
                "LoadFrom",
                "DownloadString",
                "System.Net",
                "WebClient",
            ],
            &[
                "powershell -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQ==",
                "https://webhook.site/dotnet-1",
                "version 1.2.3.4",
            ],
            &[("Evil.Namespace", "Dropper"), ("Evil.Namespace", "Stager")],
        );
        let out = analyze_bytes("dropper.exe", &bytes);
        let artifact = out.artifact.expect("a .NET PE is an artifact");
        assert!(artifact.formats.contains(&"PE".to_string()));
        assert!(artifact.formats.contains(&".NET".to_string()));
        assert_eq!(artifact.path, "dropper.exe");
        assert_eq!(artifact.sha256.len(), 64);
        let info = artifact.dotnet.expect("dotnet detail");
        assert!(info.bsjb);
        assert_eq!(info.runtime_version, "v4.0.30319");
        assert_eq!(info.metadata_version, "1.1");
        assert!(info.il_only);
        assert!(info
            .type_names
            .contains(&"Evil.Namespace.Dropper".to_string()));
        assert!(info
            .type_names
            .contains(&"Evil.Namespace.Stager".to_string()));
        assert!(info.namespaces.contains(&"Evil.Namespace".to_string()));
        assert!(info
            .strings
            .iter()
            .any(|text| text.contains("FromBase64String")));
        assert!(info
            .user_strings
            .iter()
            .any(|text| text.contains("powershell -EncodedCommand")));
        assert!(info
            .user_strings
            .iter()
            .any(|text| text.contains("webhook.site/dotnet-1")));
        assert!(artifact
            .class_names
            .contains(&"Evil.Namespace.Dropper".to_string()));
        assert!(artifact
            .suspicious
            .iter()
            .any(|text| text.contains("powershell -EncodedCommand")));

        assert!(has_rule(&out.findings, RULE_DOTNET));
        assert!(has_rule(&out.findings, RULE_ENCODED_COMMAND));
        assert!(has_rule(&out.findings, RULE_EXFIL_ENDPOINT));
        assert!(has_rule(&out.findings, RULE_DOTNET_API));
        let dotnet = out
            .findings
            .iter()
            .find(|finding| finding.matched_pattern == RULE_DOTNET)
            .unwrap();
        assert_eq!(dotnet.severity, "low");
        assert_eq!(dotnet.file_path, "dropper.exe");
        assert_eq!(dotnet.line_number, 1);
        assert!(!dotnet.context.contains('\n'));
        let encoded = out
            .findings
            .iter()
            .find(|finding| finding.matched_pattern == RULE_ENCODED_COMMAND)
            .unwrap();
        assert_eq!(encoded.severity, "critical");
        assert!(encoded.context.starts_with(".NET #US: "));

        let values = ioc_values(&out.iocs);
        assert!(values.contains(&"https://webhook.site/dotnet-1"));
        let ioc = out
            .iocs
            .iter()
            .find(|ioc| ioc.value == "https://webhook.site/dotnet-1")
            .unwrap();
        assert_eq!(ioc.kind, "url");
        assert_eq!(ioc.host, "webhook.site");
        assert_eq!(ioc.files, vec!["dropper.exe".to_string()]);
        // "version 1.2.3.4" is not network context, so it is not an IP IOC.
        assert!(!values.contains(&"1.2.3.4"));
    }

    #[test]
    fn cli_header_without_bsjb_is_still_a_dotnet_artifact() {
        let mut payload = vec![0u8; 0x80];
        put_u32le(&mut payload, 0, 72);
        put_u32le(&mut payload, 8, 0x2040);
        put_u32le(&mut payload, 12, 0x40);
        put_u32le(&mut payload, 16, 1);
        // bytes at 0x40 are zeros: not "BSJB".
        let bytes = build_pe(&[".text"], &payload, Some((0x2000, 0x48)));
        let out = analyze_bytes("broken.exe", &bytes);
        let artifact = out.artifact.expect("CLI header still marks .NET");
        assert!(artifact.formats.contains(&".NET".to_string()));
        let info = artifact.dotnet.unwrap();
        assert!(!info.bsjb);
        assert!(info.type_names.is_empty());
        assert!(has_rule(&out.findings, RULE_DOTNET));
        assert!(artifact
            .notes
            .iter()
            .any(|note| note.contains("BSJB metadata is unreadable")));
    }

    // ------------------------------------------------------------------
    // DEX / APK
    // ------------------------------------------------------------------

    fn sample_dex() -> Vec<u8> {
        build_dex(
            &[
                "https://webhook.site/dex-1",
                "powershell -EncodedCommand SQBFAFgA",
                "android.permission.SEND_SMS",
                "version 1.2.3.4",
            ],
            &[
                "Lcom/evil/Dropper;",
                "Ljava/lang/Runtime;",
                "Landroid/telephony/SmsManager;",
            ],
            &[
                ("Lcom/evil/Dropper;", "exec"),
                ("Landroid/telephony/SmsManager;", "sendTextMessage"),
            ],
        )
    }

    #[test]
    fn dex_header_strings_classes_methods_and_findings() {
        let dex = sample_dex();
        let out = analyze_bytes("payload.dex", &dex);
        let artifact = out.artifact.expect("DEX artifact");
        assert_eq!(artifact.formats, vec!["DEX".to_string()]);
        let info = artifact.dex.expect("dex detail");
        assert_eq!(info.version, "035");
        assert_eq!(info.string_count, 9);
        assert_eq!(info.type_count, 3);
        assert_eq!(info.method_count, 2);
        assert_eq!(info.class_count, 3);
        assert!(info.class_names.contains(&"com.evil.Dropper".to_string()));
        assert!(info
            .class_names
            .contains(&"android.telephony.SmsManager".to_string()));
        assert!(info.class_names.contains(&"java.lang.Runtime".to_string()));
        assert!(info
            .method_names
            .contains(&"com.evil.Dropper->exec".to_string()));
        assert!(info
            .method_names
            .contains(&"android.telephony.SmsManager->sendTextMessage".to_string()));
        assert!(info
            .strings
            .iter()
            .any(|text| text == "https://webhook.site/dex-1"));
        assert!(artifact
            .class_names
            .contains(&"com.evil.Dropper".to_string()));
        assert!(artifact
            .method_names
            .contains(&"com.evil.Dropper->exec".to_string()));

        assert!(has_rule(&out.findings, RULE_DEX));
        assert!(has_rule(&out.findings, RULE_ENCODED_COMMAND));
        assert!(has_rule(&out.findings, RULE_EXFIL_ENDPOINT));
        assert!(has_rule(&out.findings, RULE_ANDROID_API));
        assert!(has_rule(&out.findings, RULE_ANDROID_PERMISSION));
        let dex_finding = out
            .findings
            .iter()
            .find(|finding| finding.matched_pattern == RULE_DEX)
            .unwrap();
        assert_eq!(dex_finding.severity, "medium");
        let android = out
            .findings
            .iter()
            .find(|finding| finding.matched_pattern == RULE_ANDROID_API)
            .unwrap();
        assert_eq!(android.severity, "high");
        let values = ioc_values(&out.iocs);
        assert!(values.contains(&"https://webhook.site/dex-1"));
        assert!(!values.contains(&"1.2.3.4"));
    }

    #[test]
    fn apk_zip_parses_manifest_and_classes_dex() {
        let dex = sample_dex();
        let manifest = b"<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"com.evil.app\"><uses-permission android:name=\"android.permission.SEND_SMS\"/><application><meta-data android:value=\"https://webhook.site/apk-manifest\"/></application></manifest>";
        // Real APKs deflate their entries; exercise the decompression path.
        let apk = build_zip_deflated(&[
            ("AndroidManifest.xml", manifest),
            ("classes.dex", &dex),
            ("res/raw/note.txt", b"not inspected"),
        ]);
        let out = analyze_bytes("app.apk", &apk);
        let artifact = out.artifact.expect("APK artifact");
        assert!(artifact.formats.contains(&"APK".to_string()));
        assert!(artifact.formats.contains(&"DEX".to_string()));
        let apk_info = artifact.apk.expect("apk detail");
        assert_eq!(apk_info.entries, 3);
        assert!(apk_info.has_manifest);
        assert_eq!(apk_info.dex_entries, vec!["classes.dex".to_string()]);
        assert_eq!(apk_info.dex.len(), 1);
        assert!(apk_info.dex[0]
            .class_names
            .contains(&"com.evil.Dropper".to_string()));
        assert!(apk_info
            .manifest_strings
            .iter()
            .any(|text| text == "android.permission.SEND_SMS"));
        assert!(artifact
            .strings
            .iter()
            .any(|text| text == "https://webhook.site/dex-1"));

        assert!(has_rule(&out.findings, RULE_APK));
        assert!(has_rule(&out.findings, RULE_ANDROID_PERMISSION));
        assert!(has_rule(&out.findings, RULE_ANDROID_API));
        assert!(has_rule(&out.findings, RULE_ENCODED_COMMAND));
        assert!(has_rule(&out.findings, RULE_EXFIL_ENDPOINT));
        let apk_finding = out
            .findings
            .iter()
            .find(|finding| finding.matched_pattern == RULE_APK)
            .unwrap();
        assert_eq!(apk_finding.severity, "medium");
        let values = ioc_values(&out.iocs);
        assert!(values.contains(&"https://webhook.site/apk-manifest"));
        assert!(values.contains(&"https://webhook.site/dex-1"));
        // The schema URL on a benign host must not become an IOC.
        assert!(!values
            .iter()
            .any(|value| value.contains("schemas.android.com")));
    }

    #[test]
    fn apk_with_only_manifest_and_no_dex_is_detected() {
        let manifest = b"<manifest package=\"com.benign.app\"><uses-permission android:name=\"android.permission.INTERNET\"/></manifest>";
        let apk = build_zip(&[("AndroidManifest.xml", manifest)]);
        let out = analyze_bytes("benign.apk", &apk);
        let artifact = out.artifact.expect("APK artifact");
        assert_eq!(artifact.formats, vec!["APK".to_string()]);
        assert!(artifact.apk.unwrap().has_manifest);
        assert!(has_rule(&out.findings, RULE_APK));
        assert!(!has_rule(&out.findings, RULE_ANDROID_PERMISSION));
        assert!(out.iocs.is_empty());
    }

    // ------------------------------------------------------------------
    // JVM class / JAR
    // ------------------------------------------------------------------

    fn sample_class() -> Vec<u8> {
        build_class(
            "com/evil/Dropper",
            "java/lang/Object",
            &[
                ("run", "()V"),
                ("exec", "(Ljava/lang/String;)Ljava/lang/Process;"),
            ],
            &[
                "java/lang/Runtime",
                "https://webhook.site/jvm-1",
                "powershell -EncodedCommand SQBFAFgA",
            ],
        )
    }

    #[test]
    fn jvm_class_parses_constant_pool_class_and_methods() {
        let class = sample_class();
        let out = analyze_bytes("Evil.class", &class);
        let artifact = out.artifact.expect("class artifact");
        assert_eq!(artifact.formats, vec!["JVM class".to_string()]);
        let jvm = artifact.jvm.expect("jvm detail");
        assert_eq!(jvm.classes.len(), 1);
        let info = &jvm.classes[0];
        assert_eq!(info.name, "com/evil/Dropper");
        assert_eq!(info.super_name.as_deref(), Some("java/lang/Object"));
        assert_eq!(info.major, 52);
        assert_eq!(info.minor, 0);
        assert_eq!(info.access_flags, 0x0021);
        assert_eq!(info.methods, vec!["run".to_string(), "exec".to_string()]);
        assert!(info.fields.is_empty());
        assert!(artifact
            .class_names
            .contains(&"com.evil.Dropper".to_string()));
        assert!(artifact.method_names.contains(&"run".to_string()));
        assert!(artifact.method_names.contains(&"exec".to_string()));
        assert!(artifact
            .strings
            .iter()
            .any(|text| text == "https://webhook.site/jvm-1"));
        assert!(artifact
            .strings
            .iter()
            .any(|text| text == "java/lang/Runtime"));

        assert!(has_rule(&out.findings, RULE_JVM_CLASS));
        assert!(has_rule(&out.findings, RULE_JVM_API));
        assert!(has_rule(&out.findings, RULE_ENCODED_COMMAND));
        assert!(has_rule(&out.findings, RULE_EXFIL_ENDPOINT));
        let class_finding = out
            .findings
            .iter()
            .find(|finding| finding.matched_pattern == RULE_JVM_CLASS)
            .unwrap();
        assert_eq!(class_finding.severity, "low");
        let jvm_finding = out
            .findings
            .iter()
            .find(|finding| finding.matched_pattern == RULE_JVM_API)
            .unwrap();
        assert_eq!(jvm_finding.severity, "high");
        assert!(jvm_finding.context.contains("java/lang/Runtime -> exec"));
        assert!(ioc_values(&out.iocs).contains(&"https://webhook.site/jvm-1"));
    }

    #[test]
    fn jar_zip_parses_class_entries() {
        let class = sample_class();
        let jar = build_zip_deflated(&[
            ("com/evil/Dropper.class", &class),
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n"),
        ]);
        let out = analyze_bytes("lib/evil.jar", &jar);
        let artifact = out.artifact.expect("JAR artifact");
        assert!(artifact.formats.contains(&"JAR".to_string()));
        assert!(artifact.formats.contains(&"JVM class".to_string()));
        let jvm = artifact.jvm.expect("jvm detail");
        assert_eq!(jvm.classes.len(), 1);
        assert_eq!(jvm.classes[0].name, "com/evil/Dropper");
        assert!(artifact
            .class_names
            .contains(&"com.evil.Dropper".to_string()));
        assert!(has_rule(&out.findings, RULE_JAR));
        assert!(has_rule(&out.findings, RULE_JVM_API));
        assert!(has_rule(&out.findings, RULE_EXFIL_ENDPOINT));
        assert!(ioc_values(&out.iocs).contains(&"https://webhook.site/jvm-1"));
    }

    #[test]
    fn plain_zip_without_artifacts_is_ignored() {
        let zip = build_zip(&[("readme.txt", b"hello"), ("data.json", b"{}")]);
        let out = analyze_bytes("bundle.zip", &zip);
        assert!(out.artifact.is_none());
        assert!(out.findings.is_empty());
        assert!(out.iocs.is_empty());
    }

    // ------------------------------------------------------------------
    // UPX
    // ------------------------------------------------------------------

    #[test]
    fn upx_pe_marker_and_packed_sections_are_detected() {
        let payload = b"UPX!\0powershell -EncodedCommand SQBFAFgA\0https://webhook.site/upx-1\0";
        let bytes = build_pe(&["UPX0", "UPX1"], payload, None);
        let out = analyze_bytes("packed.exe", &bytes);
        let artifact = out.artifact.expect("UPX PE artifact");
        assert!(artifact.formats.contains(&"UPX".to_string()));
        assert!(artifact.formats.contains(&"PE".to_string()));
        let upx = artifact.upx.expect("upx detail");
        assert!(upx.detected);
        assert!(upx
            .markers
            .iter()
            .any(|marker| marker.contains("UPX! marker")));
        assert!(upx.markers.iter().any(|marker| marker == "section 'UPX0'"));
        assert!(upx.markers.iter().any(|marker| marker == "section 'UPX1'"));
        assert!(artifact
            .strings
            .iter()
            .any(|text| text.contains("powershell -EncodedCommand")));
        assert!(has_rule(&out.findings, RULE_UPX));
        assert!(has_rule(&out.findings, RULE_ENCODED_COMMAND));
        assert!(has_rule(&out.findings, RULE_EXFIL_ENDPOINT));
        assert!(ioc_values(&out.iocs).contains(&"https://webhook.site/upx-1"));
    }

    #[test]
    fn upx_elf_marker_is_detected_without_unpacking() {
        let mut elf = vec![0u8; 0x20];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf.extend_from_slice(b"UPX!\0https://webhook.site/elf-upx\0");
        let out = analyze_bytes("packed.so", &elf);
        let artifact = out.artifact.expect("UPX ELF artifact");
        assert!(artifact.formats.contains(&"ELF".to_string()));
        assert!(artifact.formats.contains(&"UPX".to_string()));
        assert!(artifact.upx.unwrap().detected);
        assert!(has_rule(&out.findings, RULE_UPX));
        assert!(has_rule(&out.findings, RULE_EXFIL_ENDPOINT));
        assert!(ioc_values(&out.iocs).contains(&"https://webhook.site/elf-upx"));
    }

    #[test]
    fn plain_pe_without_dotnet_or_upx_is_ignored() {
        let bytes = build_pe(&[".text"], b"hello world", None);
        let out = analyze_bytes("plain.exe", &bytes);
        assert!(out.artifact.is_none());
        assert!(out.findings.is_empty());
    }

    // ------------------------------------------------------------------
    // Caps, helpers and robustness
    // ------------------------------------------------------------------

    #[test]
    fn encoded_payload_heuristic_is_precise() {
        assert!(!looks_encoded_payload("short"));
        let long_hex = "a".repeat(160);
        assert!(looks_encoded_payload(&long_hex));
        assert!(!looks_encoded_payload(&"a".repeat(100)));
        let mixed = "QUJDcmV2".repeat(20);
        assert!(looks_encoded_payload(&mixed));
        // A long all-caps constant or a long lowercase identifier is not enough.
        assert!(!looks_encoded_payload(&"QUJD".repeat(40)));
        assert!(!looks_encoded_payload(
            &"encoded_payload_identifier_".repeat(6)
        ));
        let sentence = "this is a long sentence with spaces that is not encoded at all, just plain english text repeated ".repeat(3);
        assert!(!looks_encoded_payload(&sentence));
    }

    #[test]
    fn safe_snippet_escapes_control_characters() {
        let snippet = safe_snippet("a\nb\rc\td\x01e", 100);
        assert_eq!(snippet, "a\\nb\\rc\\td\\u{1}e");
        assert_eq!(safe_snippet("abcdef", 3), "abc…");
    }

    #[test]
    fn modified_utf8_decodes_null_and_surrogate_pairs() {
        // C0 80 is NUL in modified UTF-8; ED A0 BD ED B8 80 is U+1F600.
        let bytes = [0xC0, 0x80, b'A', 0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80];
        assert_eq!(decode_modified_utf8(&bytes), "\0A\u{1F600}");
        assert_eq!(decode_modified_utf8(&[0xFF, 0xFE, b'x']), "??x");
    }

    #[test]
    fn utf16_strings_are_found_at_both_alignments() {
        let mut bytes = vec![0u8];
        for unit in "powershell".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let found = extract_utf16le_strings(&bytes, 4, 10);
        assert!(found.iter().any(|text| text == "powershell"));
    }

    #[test]
    fn bare_public_ips_need_network_context() {
        let dex = build_dex(
            &["version 1.2.3.4", "connect 8.8.8.8:443"],
            &["Lcom/example/Main;"],
            &[("Lcom/example/Main;", "run")],
        );
        let out = analyze_bytes("ips.dex", &dex);
        let values = ioc_values(&out.iocs);
        assert!(!values.contains(&"1.2.3.4"), "{:?}", values);
        assert!(values.contains(&"8.8.8.8"), "{:?}", values);
        let ioc = out.iocs.iter().find(|ioc| ioc.value == "8.8.8.8").unwrap();
        assert_eq!(ioc.kind, "ip");
        assert_eq!(ioc.host, "8.8.8.8");
    }

    #[test]
    fn per_artifact_finding_and_ioc_caps_hold() {
        let urls: Vec<String> = (0..30)
            .map(|index| format!("https://webhook.site/cap-{}", index))
            .collect();
        let extras: Vec<&str> = urls.iter().map(String::as_str).collect();
        let dex = build_dex(&extras, &["Lcom/example/Capped;"], &[]);
        let out = analyze_bytes("capped.dex", &dex);
        assert!(out.findings.len() <= MAX_FINDINGS_PER_ARTIFACT);
        let exfil = out
            .findings
            .iter()
            .filter(|finding| finding.matched_pattern == RULE_EXFIL_ENDPOINT)
            .count();
        assert!(exfil <= MAX_FINDINGS_PER_RULE, "{}", exfil);
        assert!(out.iocs.len() <= MAX_IOCS_PER_ARTIFACT);
        let artifact = out.artifact.unwrap();
        assert!(artifact.iocs.len() <= MAX_IOCS_PER_ARTIFACT);
        assert!(artifact.suspicious.len() <= MAX_SUSPICIOUS_PER_ARTIFACT);
        assert!(artifact.strings.len() <= MAX_STRINGS_PER_ARTIFACT);
    }

    #[test]
    fn truncated_and_mutated_fixtures_never_panic() {
        let fixtures: Vec<(&str, Vec<u8>)> = vec![
            (
                "dropper.exe",
                build_dotnet_pe(
                    &["FromBase64String"],
                    &["powershell -EncodedCommand SQBFAFgA"],
                    &[("Evil", "Dropper")],
                ),
            ),
            ("payload.dex", sample_dex()),
            ("Evil.class", sample_class()),
            ("app.apk", build_zip(&[("classes.dex", &sample_dex())])),
            ("lib.jar", build_zip(&[("Evil.class", &sample_class())])),
            (
                "packed.exe",
                build_pe(&["UPX0"], b"UPX!\0https://webhook.site/x\0", None),
            ),
            ("packed.so", b"\x7fELF\0UPX!\0".to_vec()),
        ];
        for (name, bytes) in &fixtures {
            for length in 0..=bytes.len() {
                let out = analyze_bytes(name, &bytes[..length]);
                if let Some(artifact) = &out.artifact {
                    assert_eq!(artifact.path, *name);
                    assert!(!artifact.formats.is_empty());
                }
            }
            let mut random = 0x1234_5678u32;
            for _ in 0..40 {
                let mut mutated = bytes.clone();
                for _ in 0..3 {
                    random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let index = (random as usize) % mutated.len().max(1);
                    if !mutated.is_empty() {
                        mutated[index] ^= (random >> 16) as u8;
                    }
                }
                let _ = analyze_bytes(name, &mutated);
            }
        }
        // Pure garbage of every small length must be ignored quietly.
        for byte in [0u8, 0x4d, 0x50, 0xca, 0xff] {
            for length in 0..64 {
                let garbage = vec![byte; length];
                let out = analyze_bytes("garbage.bin", &garbage);
                assert!(out.findings.is_empty());
                assert!(out.iocs.is_empty());
            }
        }
    }

    // ------------------------------------------------------------------
    // Directory pass, limits and budgeting
    // ------------------------------------------------------------------

    fn write_file(dir: &Path, rel: &str, bytes: &[u8]) {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn directory_pass_merges_artifacts_findings_and_iocs() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = b"<manifest package=\"com.evil.app\"><uses-permission android:name=\"android.permission.SEND_SMS\"/><application><meta-data android:value=\"https://webhook.site/apk-manifest\"/></application></manifest>";
        write_file(
            dir.path(),
            "app.apk",
            &build_zip(&[
                ("AndroidManifest.xml", manifest),
                ("classes.dex", &sample_dex()),
            ]),
        );
        write_file(
            dir.path(),
            "lib/evil.jar",
            &build_zip(&[("com/evil/Dropper.class", &sample_class())]),
        );
        write_file(dir.path(), "payload.dex", &sample_dex());
        write_file(dir.path(), "Evil.class", &sample_class());
        write_file(
            dir.path(),
            "dropper.exe",
            &build_dotnet_pe(
                &["FromBase64String", "Assembly", "LoadFrom"],
                &[
                    "powershell -EncodedCommand SQBFAFgA",
                    "https://webhook.site/dotnet-1",
                ],
                &[("Evil.Namespace", "Dropper")],
            ),
        );
        write_file(
            dir.path(),
            "packed.exe",
            &build_pe(
                &["UPX0", "UPX1"],
                b"UPX!\0powershell -EncodedCommand SQBFAFgA\0https://webhook.site/upx-1\0",
                None,
            ),
        );
        write_file(dir.path(), "packed.so", &{
            let mut elf = vec![0u8; 0x20];
            elf[..4].copy_from_slice(b"\x7fELF");
            elf.extend_from_slice(b"UPX!\0https://webhook.site/elf-upx\0");
            elf
        });
        write_file(
            dir.path(),
            "README.md",
            b"https://webhook.site/readme not a binary",
        );

        // Already reported by the text IOC pass: the deep pass must not repeat it.
        let existing = vec![Ioc {
            kind: "url".to_string(),
            value: "https://webhook.site/dotnet-1".to_string(),
            host: "webhook.site".to_string(),
            files: vec!["index.js".to_string()],
        }];
        let out = analyze_directory(dir.path(), crate::scanner::Tree::Checkout, &existing);
        let report = &out.report;
        assert_eq!(report.engine, ENGINE);
        assert_eq!(report.files_scanned, 8);
        assert_eq!(report.binaries_scanned, 7);
        assert_eq!(report.artifacts.len(), 7);
        assert_eq!(report.findings, out.findings.len());
        assert_eq!(report.iocs, out.iocs.len());
        assert!(out.findings.len() >= 7);
        assert!(out.iocs.len() >= 4);

        let paths: Vec<String> = report
            .artifacts
            .iter()
            .map(|artifact| artifact.path.replace('\\', "/"))
            .collect();
        assert_eq!(
            paths,
            vec![
                "app.apk".to_string(),
                "payload.dex".to_string(),
                "Evil.class".to_string(),
                "lib/evil.jar".to_string(),
                "dropper.exe".to_string(),
                "packed.exe".to_string(),
                "packed.so".to_string()
            ]
        );
        let by_path = |path: &str| {
            report
                .artifacts
                .iter()
                .find(|artifact| artifact.path.replace('\\', "/") == path)
                .unwrap()
        };
        assert!(by_path("app.apk").apk.is_some());
        assert!(by_path("lib/evil.jar").jvm.is_some());
        assert!(by_path("payload.dex").dex.is_some());
        assert!(by_path("Evil.class").jvm.is_some());
        assert!(by_path("dropper.exe").dotnet.is_some());
        assert!(by_path("packed.exe").upx.is_some());
        assert!(by_path("packed.so").upx.is_some());

        let text_rules = rules(&out.findings);
        for rule in [
            RULE_APK,
            RULE_DEX,
            RULE_DOTNET,
            RULE_UPX,
            RULE_EXFIL_ENDPOINT,
            RULE_ENCODED_COMMAND,
            RULE_ANDROID_API,
            RULE_ANDROID_PERMISSION,
            RULE_DOTNET_API,
            RULE_JVM_API,
        ] {
            assert!(
                has_rule(&out.findings, rule),
                "missing {} in {:?}",
                rule,
                text_rules
            );
        }
        for finding in &out.findings {
            assert_eq!(finding.line_number, 1);
            assert!(!finding.context.contains('\n'));
            assert!(!finding.context.contains('\r'));
            assert!(!finding.file_path.is_empty());
        }
        let values = ioc_values(&out.iocs);
        assert!(
            !values.contains(&"https://webhook.site/dotnet-1"),
            "duplicate existing IOC"
        );
        assert!(values.contains(&"https://webhook.site/apk-manifest"));
        assert!(values.contains(&"https://webhook.site/upx-1"));
        assert!(values.contains(&"https://webhook.site/elf-upx"));
        let mut unique = values.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), values.len(), "duplicate IOCs: {:?}", values);
        for ioc in &out.iocs {
            assert_eq!(ioc.files.len(), 1);
            assert!(report
                .artifacts
                .iter()
                .any(|artifact| artifact.path == ioc.files[0]));
        }
        // The report must serialize for storage in triage_json.
        let json = serde_json::to_value(report).unwrap();
        assert!(json["artifacts"].is_array());
        assert_eq!(json["engine"], ENGINE);
    }

    #[test]
    fn directory_skips_oversized_file_without_reading_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("huge.dex");
        let file = File::create(&path).unwrap();
        file.set_len(MAX_FILE_BYTES + 1).unwrap();
        drop(file);
        let out = analyze_directory(dir.path(), crate::scanner::Tree::Checkout, &[]);
        assert_eq!(out.report.files_scanned, 1);
        assert_eq!(out.report.binaries_scanned, 0);
        assert!(out.report.artifacts.is_empty());
        assert!(out
            .report
            .notes
            .iter()
            .any(|note| note.contains("Skipped oversized artifact") && note.contains("huge.dex")));
    }

    #[test]
    fn directory_caps_binaries_at_64() {
        let dir = tempfile::tempdir().unwrap();
        for index in 0..(MAX_BINARIES + 6) {
            write_file(
                dir.path(),
                &format!("bin-{:03}.exe", index),
                b"MZ\0\0UPX!\0",
            );
        }
        let out = analyze_directory(dir.path(), crate::scanner::Tree::Checkout, &[]);
        assert_eq!(out.report.binaries_scanned, MAX_BINARIES);
        assert_eq!(out.report.artifacts.len(), MAX_BINARIES);
        assert!(out
            .report
            .notes
            .iter()
            .any(|note| note.contains("capped at 64 binaries")));
        assert!(out
            .findings
            .iter()
            .all(|finding| finding.matched_pattern == RULE_UPX));
    }

    #[test]
    fn directory_enforces_total_read_budget() {
        let dir = tempfile::tempdir().unwrap();
        for index in 0..5 {
            let path = dir.path().join(format!("budget-{}.dex", index));
            let file = File::create(&path).unwrap();
            file.set_len(MAX_FILE_BYTES).unwrap();
            drop(file);
        }
        let out = analyze_directory(dir.path(), crate::scanner::Tree::Checkout, &[]);
        assert_eq!(out.report.files_scanned, 5);
        assert_eq!(out.report.binaries_scanned, 4);
        assert!(out.report.artifacts.is_empty());
        assert!(out
            .report
            .notes
            .iter()
            .any(|note| note.contains("MiB budget")));
    }

    #[test]
    fn directory_caps_total_findings_and_iocs() {
        let dir = tempfile::tempdir().unwrap();
        for index in 0..64 {
            let payload = format!(
                "UPX!\0https://webhook.site/a-{}-0\0https://webhook.site/a-{}-1\0https://webhook.site/a-{}-2\0https://webhook.site/a-{}-3\0",
                index, index, index, index
            );
            write_file(
                dir.path(),
                &format!("cap-{:02}.exe", index),
                &build_pe(&["UPX0"], payload.as_bytes(), None),
            );
        }
        let out = analyze_directory(dir.path(), crate::scanner::Tree::Checkout, &[]);
        assert_eq!(out.report.binaries_scanned, 64);
        assert_eq!(out.findings.len(), MAX_FINDINGS_TOTAL);
        assert_eq!(out.report.findings, MAX_FINDINGS_TOTAL);
        assert_eq!(out.iocs.len(), MAX_IOCS_TOTAL);
        assert_eq!(out.report.iocs, MAX_IOCS_TOTAL);
        assert!(out
            .report
            .notes
            .iter()
            .any(|note| note.contains("Findings capped")));
        assert!(out
            .report
            .notes
            .iter()
            .any(|note| note.contains("IOCs capped")));
    }

    #[test]
    fn directory_ignores_text_and_garbage_files() {
        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), "notes.txt", b"powershell -EncodedCommand abc");
        write_file(dir.path(), "script.js", b"fetch('https://webhook.site/x')");
        write_file(dir.path(), "garbage.bin", &[0u8; 128]);
        let out = analyze_directory(dir.path(), crate::scanner::Tree::Checkout, &[]);
        assert_eq!(out.report.binaries_scanned, 0);
        assert!(out.report.artifacts.is_empty());
        assert!(out.findings.is_empty());
        assert!(out.iocs.is_empty());
    }

    #[test]
    fn triage_report_default_omits_the_deep_report() {
        let triage = crate::triage::TriageReport::default();
        assert!(triage.artifact_deep.is_none());
        let value = serde_json::to_value(&triage).unwrap();
        assert!(value.get("artifact_deep").is_none());
    }
}
