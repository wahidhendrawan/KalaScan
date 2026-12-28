//! Dependencies from the manifests and lockfiles of the ecosystems beyond
//! npm, PyPI and crates: Go, Maven, NuGet, RubyGems and Composer.
//!
//! These feed `--cve` and `kalascan sbom` only. The default manifest
//! extraction (`cve::extract_manifest_packages`) and everything that reads it
//! (offline typo-squat and dependency-confusion checks, `deps`, `guard`,
//! `watch`) are deliberately left on npm/PyPI/crates, so a default scan of a
//! repository does not change because it happens to carry a `go.mod`.
//!
//! Every file read is an untrusted input: only regular files inside the
//! scanned root and at most 8 MiB are read (`cve::read_manifest`), the number
//! of files and of entries is bounded, and malformed XML/JSON/text yields
//! nothing instead of panicking. Only exact versions are reported; ranges,
//! unresolved properties, branches, local paths, git sections and project
//! references are skipped because OSV has no single version to ask about.

use quick_xml::events::{BytesRef, BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

pub use crate::cve::DependencyPackage;

/// Largest manifest or lockfile read, as in `cve::read_manifest`.
pub const MAX_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;
/// Files considered under one root: the fixed names plus `*.csproj`.
pub const MAX_MANIFEST_FILES: usize = 32;
/// Packages kept from one manifest. A `go.sum` of a large project can hold
/// tens of thousands of historical versions; a bounded prefix is enough.
pub const MAX_ENTRIES_PER_MANIFEST: usize = 2_000;
/// Packages kept across all manifests of one root.
pub const MAX_ENTRIES: usize = 10_000;
/// Nesting depth of XML elements before a document is refused.
const MAX_XML_DEPTH: usize = 64;

/// Manifests looked for at the root of the scanned tree, in the order they
/// are read (which also decides which `manifest_file` wins when the same
/// package and version appear in two of them, e.g. `go.mod` and `go.sum`).
const ROOT_MANIFESTS: [&str; 6] = [
    "go.mod",
    "go.sum",
    "pom.xml",
    "packages.lock.json",
    "Gemfile.lock",
    "composer.lock",
];

/// Read the ecosystem manifests and lockfiles at `root` and return their
/// packages, deduplicated and sorted by `(ecosystem, name, version)`.
pub fn extract(root: &Path) -> Vec<DependencyPackage> {
    let mut found: BTreeMap<(String, String, String), String> = BTreeMap::new();
    for name in root_manifests(root) {
        let Some(content) = crate::cve::read_manifest(root, &name) else {
            continue;
        };
        for package in parse(&name, &content) {
            if found.len() >= MAX_ENTRIES {
                break;
            }
            found
                .entry((package.ecosystem, package.name, package.version))
                .or_insert(package.manifest_file);
        }
        if found.len() >= MAX_ENTRIES {
            break;
        }
    }
    found
        .into_iter()
        .take(MAX_ENTRIES)
        .map(
            |((ecosystem, name, version), manifest_file)| DependencyPackage {
                name,
                version,
                ecosystem,
                manifest_file,
            },
        )
        .collect()
}

/// The root manifests to read, bounded in number: the fixed names and the
/// lexicographically first `*.csproj` files that fit in `MAX_MANIFEST_FILES`.
/// Root-level only, like `extract_manifest_packages` and `lockfile::discover`.
fn root_manifests(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = ROOT_MANIFESTS.iter().map(|s| (*s).to_string()).collect();
    let budget = MAX_MANIFEST_FILES.saturating_sub(names.len());
    let mut csproj: BTreeSet<String> = BTreeSet::new();
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if !lower.ends_with(".csproj") || lower == ".csproj" {
                continue;
            }
            // Keep the first `budget` names without holding an unbounded list.
            if csproj.len() < budget {
                csproj.insert(name);
            } else if let Some(last) = csproj.last() {
                if name < *last {
                    csproj.pop_last();
                    csproj.insert(name);
                }
            }
        }
    }
    names.extend(csproj);
    names
}

/// Parse one manifest by its file name (`go.mod`, `go.sum`, `pom.xml`,
/// `packages.lock.json`, `*.csproj`, `Gemfile.lock`, `composer.lock`).
/// Unknown names and malformed content yield no packages.
pub fn parse(file_name: &str, content: &str) -> Vec<DependencyPackage> {
    let base = Path::new(file_name)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| file_name.to_string());
    match base.as_str() {
        "go.mod" => parse_go_mod(content, file_name),
        "go.sum" => parse_go_sum(content, file_name),
        "pom.xml" => parse_pom_xml(content, file_name),
        "packages.lock.json" => parse_packages_lock_json(content, file_name),
        "Gemfile.lock" => parse_gemfile_lock(content, file_name),
        "composer.lock" => parse_composer_lock(content, file_name),
        name if name.to_ascii_lowercase().ends_with(".csproj") => parse_csproj(content, file_name),
        _ => Vec::new(),
    }
}

/// Per-manifest collector: `(name, version)` in a `BTreeSet` for a stable
/// order and deduplication, capped at `MAX_ENTRIES_PER_MANIFEST`.
struct Packages {
    ecosystem: &'static str,
    manifest_file: String,
    found: BTreeSet<(String, String)>,
}

impl Packages {
    fn new(ecosystem: &'static str, manifest_file: &str) -> Self {
        Self {
            ecosystem,
            manifest_file: manifest_file.to_string(),
            found: BTreeSet::new(),
        }
    }

    fn insert(&mut self, name: impl Into<String>, version: impl Into<String>) {
        if self.found.len() >= MAX_ENTRIES_PER_MANIFEST {
            return;
        }
        self.found.insert((name.into(), version.into()));
    }

    fn finish(self) -> Vec<DependencyPackage> {
        self.found
            .into_iter()
            .map(|(name, version)| DependencyPackage {
                name,
                version,
                ecosystem: self.ecosystem.to_string(),
                manifest_file: self.manifest_file.clone(),
            })
            .collect()
    }
}

// ── Go: go.mod, go.sum ────────────────────────────────────────────────────

#[derive(Clone)]
enum GoReplacement {
    /// A directory or other replacement without a version: the require line
    /// does not name what gets built, so it is left out.
    Local,
    /// A versioned replacement: the module that is actually installed.
    Module { name: String, version: String },
}

struct GoReplace {
    module: String,
    version: Option<String>,
    target: GoReplacement,
}

/// `require` lines of a `go.mod`, both the single-line and the block form.
/// `replace`, `exclude` and `retract` are not packages; a replaced module is
/// reported as its replacement (or skipped when the replacement is local).
pub fn parse_go_mod(content: &str, file_name: &str) -> Vec<DependencyPackage> {
    let mut requires: Vec<(String, String)> = Vec::new();
    let mut replacements: Vec<GoReplace> = Vec::new();
    let mut in_require = false;
    let mut in_replace = false;
    for raw in content.lines() {
        let line = strip_go_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if in_require {
            if line.starts_with(')') {
                in_require = false;
            } else if let Some(entry) = parse_go_require(line) {
                requires.push(entry);
            }
            continue;
        }
        if in_replace {
            if line.starts_with(')') {
                in_replace = false;
            } else if let Some(rep) = parse_go_replace(line) {
                replacements.push(rep);
            }
            continue;
        }
        let mut words = line.split_whitespace();
        let Some(directive) = words.next() else {
            continue;
        };
        match directive {
            "require" => {
                let rest: Vec<&str> = words.collect();
                if rest == ["("] {
                    in_require = true;
                } else if let Some(entry) = go_require_tokens(&rest) {
                    requires.push(entry);
                }
            }
            "replace" => {
                let rest: Vec<&str> = words.collect();
                if rest == ["("] {
                    in_replace = true;
                } else if let Some(rep) = go_replace_tokens(&rest) {
                    replacements.push(rep);
                }
            }
            _ => {}
        }
    }
    let mut out = Packages::new("Go", file_name);
    for (module, version) in requires {
        let replacement = replacements.iter().find(|r| {
            r.module == module && r.version.as_deref().is_none_or(|v| v == version.as_str())
        });
        match replacement.map(|r| &r.target) {
            Some(GoReplacement::Local) => {}
            Some(GoReplacement::Module { name, version }) => {
                out.insert(name.clone(), version.clone());
            }
            None => out.insert(module, version),
        }
    }
    out.finish()
}

fn strip_go_comment(line: &str) -> &str {
    match line.find("//") {
        Some(i) => &line[..i],
        None => line,
    }
}

fn unquote_go(token: &str) -> &str {
    let bytes = token.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'`' && bytes[bytes.len() - 1] == b'`'))
    {
        &token[1..token.len() - 1]
    } else {
        token
    }
}

fn parse_go_require(line: &str) -> Option<(String, String)> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    go_require_tokens(&tokens)
}

fn go_require_tokens(tokens: &[&str]) -> Option<(String, String)> {
    if tokens.len() < 2 {
        return None;
    }
    let module = unquote_go(tokens[0]);
    let version = unquote_go(tokens[1]);
    (is_go_module_path(module) && is_go_version(version))
        .then(|| (module.to_string(), version.to_string()))
}

fn parse_go_replace(line: &str) -> Option<GoReplace> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    go_replace_tokens(&tokens)
}

fn go_replace_tokens(tokens: &[&str]) -> Option<GoReplace> {
    let arrow = tokens.iter().position(|t| *t == "=>")?;
    let left = &tokens[..arrow];
    let right = &tokens[arrow + 1..];
    if left.is_empty() || right.is_empty() {
        return None;
    }
    let module = unquote_go(left[0]);
    if !is_go_module_path(module) {
        return None;
    }
    // `replace old v1.0.0 => ...` applies to that one version only.
    let version = if left.len() >= 2 {
        let version = unquote_go(left[1]);
        if !is_go_version(version) {
            return None;
        }
        Some(version.to_string())
    } else {
        None
    };
    let target = if right.len() >= 2 {
        let name = unquote_go(right[0]);
        let version = unquote_go(right[1]);
        if is_go_module_path(name) && is_go_version(version) {
            GoReplacement::Module {
                name: name.to_string(),
                version: version.to_string(),
            }
        } else {
            GoReplacement::Local
        }
    } else {
        GoReplacement::Local
    };
    Some(GoReplace {
        module: module.to_string(),
        version,
        target,
    })
}

/// `module version hash` lines of `go.sum`. The `/go.mod` hash row of the
/// same module and version is the duplicate to ignore.
pub fn parse_go_sum(content: &str, file_name: &str) -> Vec<DependencyPackage> {
    let mut out = Packages::new("Go", file_name);
    for line in content.lines() {
        let mut tokens = line.split_whitespace();
        let (Some(module), Some(version)) = (tokens.next(), tokens.next()) else {
            continue;
        };
        if version.ends_with("/go.mod") {
            continue;
        }
        if is_go_module_path(module) && is_go_version(version) {
            out.insert(module.to_string(), version.to_string());
        }
    }
    out.finish()
}

/// A Go module path as it goes into an OSV query: a slash-separated path of
/// letters, digits and `-._~` (plus `!` for escaped uppercase), no `..`.
fn is_go_module_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 512
        && !path.starts_with('/')
        && !path.ends_with('/')
        && !path.contains("//")
        && path.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '!'))
        })
}

/// An exact Go version: `vMAJOR.MINOR.PATCH` with an optional prerelease or
/// `+incompatible`/build suffix, e.g. `v1.2.3`, `v0.0.0-20240101000000-abcdef123456`.
/// Ranges and branch names (`latest`, `>= v1.2.3`) are not exact.
fn is_go_version(version: &str) -> bool {
    let Some(rest) = version.strip_prefix('v') else {
        return false;
    };
    if version.len() > 128 {
        return false;
    }
    let mut parts = rest.splitn(3, '.');
    let major = parts.next().unwrap_or("");
    let minor = parts.next().unwrap_or("");
    let patch_rest = parts.next().unwrap_or("");
    let patch = patch_rest.split(['-', '+']).next().unwrap_or("");
    let suffix = &patch_rest[patch.len()..];
    let digits = |s: &str| !s.is_empty() && s.len() <= 18 && s.bytes().all(|b| b.is_ascii_digit());
    let suffix_ok = suffix.is_empty()
        || (suffix.len() > 1
            && (suffix.starts_with('-') || suffix.starts_with('+'))
            && suffix[1..]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+')));
    digits(major) && digits(minor) && digits(patch) && suffix_ok
}

// ── Maven: pom.xml ────────────────────────────────────────────────────────

#[derive(Default)]
struct MavenCoords {
    group: Option<String>,
    artifact: Option<String>,
    version: Option<String>,
    parent_group: Option<String>,
    parent_version: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DepKind {
    Actual,
    Managed,
    Ignore,
}

struct RawMavenDep {
    kind: DepKind,
    group: String,
    artifact: String,
    version: Option<String>,
    scope: Option<String>,
}

/// A POM's `<dependencies>` (plus `<dependencyManagement>` to resolve versions
/// a dependency leaves out). `<properties>` are resolved, `${project.version}`
/// and the other project coordinates included; a dependency left with an
/// unresolved property or a range is skipped, as are plugin dependencies,
/// profiles, exclusions and `system`-scoped jars.
pub fn parse_pom_xml(content: &str, file_name: &str) -> Vec<DependencyPackage> {
    let mut props: HashMap<String, String> = HashMap::new();
    let mut coords = MavenCoords::default();
    let mut deps: Vec<RawMavenDep> = Vec::new();
    let mut managed: Vec<RawMavenDep> = Vec::new();
    let mut frames: Vec<XmlFrame> = Vec::new();
    let mut current: Option<(usize, RawMavenDep)> = None;
    let mut reader = Reader::from_str(content);
    loop {
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(_) => return Vec::new(),
        };
        match event {
            Event::Start(e) => {
                if frames.len() >= MAX_XML_DEPTH {
                    return Vec::new();
                }
                let name = xml_name(&e);
                if name == "dependency" && current.is_none() {
                    let kind = maven_dep_kind(&frames);
                    if kind != DepKind::Ignore {
                        current = Some((
                            frames.len(),
                            RawMavenDep {
                                kind,
                                group: String::new(),
                                artifact: String::new(),
                                version: None,
                                scope: None,
                            },
                        ));
                    }
                }
                frames.push(XmlFrame::new(name));
            }
            Event::Text(t) => {
                if let Some(frame) = frames.last_mut() {
                    frame.text.push_str(&t.xml10_content());
                }
            }
            Event::CData(t) => {
                if let Some(frame) = frames.last_mut() {
                    frame.text.push_str(&t.xml10_content());
                }
            }
            Event::GeneralRef(r) => {
                if let Some(frame) = frames.last_mut() {
                    push_xml_ref(&mut frame.text, &r);
                }
            }
            Event::End(_) => {
                let Some(frame) = frames.pop() else {
                    return Vec::new();
                };
                if let Some((depth, dep)) = current.as_mut() {
                    if frames.len() == *depth + 1
                        && frames.last().is_some_and(|f| f.name == "dependency")
                    {
                        match frame.name.as_str() {
                            "groupId" => dep.group = frame.text.trim().to_string(),
                            "artifactId" => dep.artifact = frame.text.trim().to_string(),
                            "version" => dep.version = Some(frame.text.trim().to_string()),
                            "scope" => dep.scope = Some(frame.text.trim().to_string()),
                            _ => {}
                        }
                    }
                }
                if frame.name == "dependency"
                    && current
                        .as_ref()
                        .is_some_and(|(depth, _)| *depth == frames.len())
                {
                    if let Some((_, dep)) = current.take() {
                        match dep.kind {
                            DepKind::Actual => deps.push(dep),
                            DepKind::Managed => managed.push(dep),
                            DepKind::Ignore => {}
                        }
                    }
                }
                // <project><properties><name>value</name></properties>
                if frames.last().is_some_and(|f| f.name == "properties")
                    && frames.len() >= 2
                    && frames[frames.len() - 2].name == "project"
                    && is_property_name(&frame.name)
                {
                    props.insert(frame.name.clone(), frame.text.trim().to_string());
                }
                // Direct children of <project> and <parent> are the coordinates.
                if frames.last().is_some_and(|f| f.name == "project") {
                    match frame.name.as_str() {
                        "groupId" => coords.group = Some(frame.text.trim().to_string()),
                        "artifactId" => coords.artifact = Some(frame.text.trim().to_string()),
                        "version" => coords.version = Some(frame.text.trim().to_string()),
                        _ => {}
                    }
                }
                if frames.last().is_some_and(|f| f.name == "parent")
                    && frames.len() >= 2
                    && frames[frames.len() - 2].name == "project"
                {
                    match frame.name.as_str() {
                        "groupId" => coords.parent_group = Some(frame.text.trim().to_string()),
                        "version" => coords.parent_version = Some(frame.text.trim().to_string()),
                        _ => {}
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }

    // Built-in project properties, after the document so declaration order
    // (and a project version defined through a property) does not matter.
    if let Some(version) = coords
        .version
        .as_deref()
        .or(coords.parent_version.as_deref())
    {
        for key in ["project.version", "pom.version", "version"] {
            props
                .entry(key.to_string())
                .or_insert_with(|| version.to_string());
        }
    }
    if let Some(group) = coords.group.as_deref().or(coords.parent_group.as_deref()) {
        for key in ["project.groupId", "pom.groupId", "groupId"] {
            props
                .entry(key.to_string())
                .or_insert_with(|| group.to_string());
        }
    }
    if let Some(artifact) = coords.artifact.as_deref() {
        for key in ["project.artifactId", "pom.artifactId", "artifactId"] {
            props
                .entry(key.to_string())
                .or_insert_with(|| artifact.to_string());
        }
    }
    if let Some(version) = coords.parent_version.as_deref() {
        props
            .entry("project.parent.version".to_string())
            .or_insert_with(|| version.to_string());
    }
    if let Some(group) = coords.parent_group.as_deref() {
        props
            .entry("project.parent.groupId".to_string())
            .or_insert_with(|| group.to_string());
    }

    let mut out = Packages::new("Maven", file_name);
    // Versions declared in <dependencyManagement>, for dependencies that omit
    // their own <version>.
    let mut managed_versions: BTreeMap<(String, String), String> = BTreeMap::new();
    for dep in &managed {
        let Some(group) = resolve_maven_part(&dep.group, &props) else {
            continue;
        };
        let Some(artifact) = resolve_maven_part(&dep.artifact, &props) else {
            continue;
        };
        let Some(version) = dep
            .version
            .as_deref()
            .and_then(|v| resolve_property(v, &props))
            .filter(|v| is_maven_version(v))
        else {
            continue;
        };
        managed_versions.entry((group, artifact)).or_insert(version);
    }
    for dep in &deps {
        // A system-scoped jar is a local file on the build machine.
        if dep
            .scope
            .as_deref()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("system"))
        {
            continue;
        }
        let Some(group) = resolve_maven_part(&dep.group, &props) else {
            continue;
        };
        let Some(artifact) = resolve_maven_part(&dep.artifact, &props) else {
            continue;
        };
        let version = match dep.version.as_deref() {
            Some(raw) => resolve_property(raw, &props),
            None => managed_versions
                .get(&(group.clone(), artifact.clone()))
                .cloned(),
        };
        let Some(version) = version.filter(|v| is_maven_version(v)) else {
            continue;
        };
        let name = format!("{group}:{artifact}");
        if name.len() <= 512 {
            out.insert(name, version);
        }
    }
    out.finish()
}

fn maven_dep_kind(frames: &[XmlFrame]) -> DepKind {
    let ancestor = |name: &str| frames.iter().any(|f| f.name == name);
    if ["build", "plugins", "plugin", "profiles", "profile"]
        .iter()
        .any(|name| ancestor(name))
    {
        return DepKind::Ignore;
    }
    if !frames.last().is_some_and(|f| f.name == "dependencies") {
        return DepKind::Ignore;
    }
    if ancestor("dependencyManagement") {
        DepKind::Managed
    } else {
        DepKind::Actual
    }
}

fn is_property_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Resolve `${property}` references, a few rounds for properties that point
/// at other properties. `None` when a property is undefined or the value
/// nests past the round limit (a cycle).
fn resolve_property(raw: &str, props: &HashMap<String, String>) -> Option<String> {
    let mut current = raw.trim().to_string();
    for _ in 0..8 {
        if !current.contains("${") {
            return Some(current.trim().to_string());
        }
        let mut out = String::with_capacity(current.len());
        let mut rest = current.as_str();
        while let Some(start) = rest.find("${") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let end = after.find('}')?;
            let name = &after[..end];
            if name.is_empty() || name.contains("${") {
                return None;
            }
            out.push_str(props.get(name)?);
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        if out.len() > 4_096 {
            return None;
        }
        current = out;
    }
    None
}

fn resolve_maven_part(raw: &str, props: &HashMap<String, String>) -> Option<String> {
    let value = resolve_property(raw, props)?;
    is_maven_part(&value).then_some(value)
}

fn is_maven_part(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// An exact Maven version: a literal (`1.2.3`, `2.0.0-SNAPSHOT`, `3.1.0.RELEASE`),
/// not `${...}`, a range (`[1.0,2.0)`, `(,1.0]`) or `LATEST`/`RELEASE`.
fn is_maven_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 128
        && starts_like_version(version)
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
}

fn starts_like_version(value: &str) -> bool {
    let mut chars = value.chars();
    match chars.next() {
        Some(c) if c.is_ascii_digit() => true,
        Some('v') | Some('V') => chars.next().is_some_and(|c| c.is_ascii_digit()),
        _ => false,
    }
}

// ── NuGet: packages.lock.json, *.csproj ───────────────────────────────────

/// `resolved` (or `version`) of every package in every target framework of a
/// `packages.lock.json`. `Project` entries are local projects, not packages.
pub fn parse_packages_lock_json(content: &str, file_name: &str) -> Vec<DependencyPackage> {
    let mut out = Packages::new("NuGet", file_name);
    let Ok(root) = serde_json::from_str::<Value>(content) else {
        return out.finish();
    };
    let Some(frameworks) = root.get("dependencies").and_then(Value::as_object) else {
        return out.finish();
    };
    for packages in frameworks.values() {
        let Some(packages) = packages.as_object() else {
            continue;
        };
        for (name, info) in packages {
            let Some(info) = info.as_object() else {
                continue;
            };
            if info.get("type").and_then(Value::as_str).is_some_and(|t| {
                t.eq_ignore_ascii_case("project") || t.eq_ignore_ascii_case("reference")
            }) {
                continue;
            }
            let raw = info
                .get("resolved")
                .and_then(Value::as_str)
                .or_else(|| info.get("version").and_then(Value::as_str));
            let Some(version) = raw.and_then(exact_nuget_version) else {
                continue;
            };
            if is_nuget_name(name) {
                out.insert(name.clone(), version);
            }
        }
    }
    out.finish()
}

/// `<PackageReference Include="…" Version="…"/>` in a `*.csproj`, with the
/// version as an attribute or a child `<Version>`. Ranges, floating versions
/// (`1.*`), unresolved MSBuild properties (`$(…)`), missing versions and
/// references whose name is a property are skipped.
pub fn parse_csproj(content: &str, file_name: &str) -> Vec<DependencyPackage> {
    let mut out = Packages::new("NuGet", file_name);
    let mut frames: Vec<XmlFrame> = Vec::new();
    let mut reader = Reader::from_str(content);
    loop {
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(_) => return Vec::new(),
        };
        match event {
            Event::Start(e) => {
                if frames.len() >= MAX_XML_DEPTH {
                    return Vec::new();
                }
                let name = xml_name(&e);
                let attrs = if name.eq_ignore_ascii_case("PackageReference") {
                    xml_attrs(&e)
                } else {
                    Vec::new()
                };
                frames.push(XmlFrame {
                    name,
                    text: String::new(),
                    attrs,
                    child_version: None,
                });
            }
            Event::Empty(e) => {
                let name = xml_name(&e);
                if name.eq_ignore_ascii_case("PackageReference") {
                    let attrs = xml_attrs(&e);
                    add_package_reference(&mut out, &attrs, None);
                }
            }
            Event::Text(t) => {
                if let Some(frame) = frames.last_mut() {
                    frame.text.push_str(&t.xml10_content());
                }
            }
            Event::CData(t) => {
                if let Some(frame) = frames.last_mut() {
                    frame.text.push_str(&t.xml10_content());
                }
            }
            Event::GeneralRef(r) => {
                if let Some(frame) = frames.last_mut() {
                    push_xml_ref(&mut frame.text, &r);
                }
            }
            Event::End(_) => {
                let Some(frame) = frames.pop() else {
                    return Vec::new();
                };
                if frame.name.eq_ignore_ascii_case("Version") {
                    if let Some(parent) = frames.last_mut() {
                        if parent.name.eq_ignore_ascii_case("PackageReference") {
                            parent.child_version = Some(frame.text.trim().to_string());
                        }
                    }
                } else if frame.name.eq_ignore_ascii_case("PackageReference") {
                    add_package_reference(&mut out, &frame.attrs, frame.child_version.as_deref());
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    out.finish()
}

fn add_package_reference(
    out: &mut Packages,
    attrs: &[(String, String)],
    child_version: Option<&str>,
) {
    let attr = |key: &str| {
        attrs
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    };
    let Some(name) = attr("include").or_else(|| attr("update")) else {
        return;
    };
    let name = name.trim();
    if !is_nuget_name(name) {
        return;
    }
    let version = attr("version")
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .or_else(|| child_version.map(str::trim).filter(|v| !v.is_empty()));
    let Some(version) = version.and_then(exact_nuget_version) else {
        return;
    };
    out.insert(name.to_string(), version);
}

fn is_nuget_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// An exact NuGet version (`1.2.3`, `1.2.3.4`, `1.2.3-beta.1`); a range
/// (`[1.0.0,2.0.0)`), a floating version (`1.*`) or a property is not one.
fn exact_nuget_version(raw: &str) -> Option<String> {
    let version = raw.trim();
    if version.is_empty() || version.len() > 64 {
        return None;
    }
    let core = version.split(['-', '+']).next().unwrap_or("");
    if core.is_empty() {
        return None;
    }
    let parts: Vec<&str> = core.split('.').collect();
    let numeric = |part: &str| {
        !part.is_empty() && part.len() <= 9 && part.bytes().all(|b| b.is_ascii_digit())
    };
    if parts.is_empty() || parts.len() > 4 || !parts.iter().all(|part| numeric(part)) {
        return None;
    }
    let suffix = &version[core.len()..];
    if !suffix.is_empty() {
        if suffix.len() < 2 || !(suffix.starts_with('-') || suffix.starts_with('+')) {
            return None;
        }
        if !suffix[1..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
        {
            return None;
        }
    }
    Some(version.to_string())
}

// ── RubyGems: Gemfile.lock ────────────────────────────────────────────────

/// The `specs:` of the `GEM` sections of a `Gemfile.lock`: registry gems at
/// their version. `GIT` and `PATH` sections (a git ref or a local checkout)
/// and the `DEPENDENCIES` constraints are not exact registry versions.
pub fn parse_gemfile_lock(content: &str, file_name: &str) -> Vec<DependencyPackage> {
    let mut out = Packages::new("RubyGems", file_name);
    let mut in_gem = false;
    let mut in_specs = false;
    for raw in content.lines() {
        let line = raw.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let trimmed = line.trim();
        if indent == 0 {
            in_gem = trimmed == "GEM";
            in_specs = false;
            continue;
        }
        if !in_gem {
            continue;
        }
        if indent == 2 && trimmed == "specs:" {
            in_specs = true;
            continue;
        }
        // Top-level specs are indented four spaces; their dependencies are
        // nested deeper and are not entries of their own.
        if in_specs && indent == 4 {
            if let Some((name, version)) = parse_gem_spec(trimmed) {
                out.insert(name, version);
            }
        }
    }
    out.finish()
}

fn parse_gem_spec(line: &str) -> Option<(String, String)> {
    let open = line.find(" (")?;
    let name = &line[..open];
    let rest = &line[open + 2..];
    let close = rest.rfind(')')?;
    if close + 1 != rest.len() {
        return None;
    }
    let version = strip_gem_platform(&rest[..close]);
    let name_ok = !name.is_empty()
        && name.len() <= 256
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if !name_ok || !is_gem_version(version) {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}

/// `nokogiri (1.16.5-arm64-darwin)`: the platform suffix is not part of the
/// gem version OSV knows. A prerelease suffix that names no platform stays.
fn strip_gem_platform(version: &str) -> &str {
    let Some((base, platform)) = version.split_once('-') else {
        return version;
    };
    const PLATFORMS: [&str; 22] = [
        "x86",
        "x64",
        "arm",
        "aarch",
        "java",
        "jruby",
        "mingw",
        "mswin",
        "universal",
        "darwin",
        "linux",
        "musl",
        "windows",
        "freebsd",
        "solaris",
        "unknown",
        "gnu",
        "android",
        "cygwin",
        "wasm",
        "macos",
        "mswin64",
    ];
    let lower = platform.to_ascii_lowercase();
    if PLATFORMS.iter().any(|known| lower.contains(known)) {
        base
    } else {
        version
    }
}

fn is_gem_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 64
        && version.contains('.')
        && version.chars().next().is_some_and(|c| c.is_ascii_digit())
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
}

// ── Composer: composer.lock ───────────────────────────────────────────────

/// `packages` and `packages-dev` of a `composer.lock`, with the leading `v`
/// of the version stripped as OSV expects. Branch names (`dev-main`,
/// `1.0.x-dev`), local path repositories and malformed names are skipped.
pub fn parse_composer_lock(content: &str, file_name: &str) -> Vec<DependencyPackage> {
    let mut out = Packages::new("Packagist", file_name);
    let Ok(root) = serde_json::from_str::<Value>(content) else {
        return out.finish();
    };
    for section in ["packages", "packages-dev"] {
        let Some(items) = root.get(section).and_then(Value::as_array) else {
            continue;
        };
        for item in items {
            let Some(item) = item.as_object() else {
                continue;
            };
            if composer_entry_is_local(item) {
                continue;
            }
            let Some(name) = item.get("name").and_then(Value::as_str).map(str::trim) else {
                continue;
            };
            let Some(raw) = item.get("version").and_then(Value::as_str) else {
                continue;
            };
            let Some(version) = exact_composer_version(raw) else {
                continue;
            };
            if is_composer_name(name) {
                out.insert(name.to_string(), version);
            }
        }
    }
    out.finish()
}

fn composer_entry_is_local(item: &serde_json::Map<String, Value>) -> bool {
    ["dist", "source"].iter().any(|key| {
        let Some(source) = item.get(*key).and_then(Value::as_object) else {
            return false;
        };
        if source
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case("path") || t.eq_ignore_ascii_case("symlink"))
        {
            return true;
        }
        source
            .get("url")
            .and_then(Value::as_str)
            .is_some_and(|url| {
                let url = url.trim();
                url.starts_with("file:") || url.starts_with('.') || url.starts_with('/')
            })
    })
}

fn is_composer_name(name: &str) -> bool {
    let Some((vendor, package)) = name.split_once('/') else {
        return false;
    };
    let part = |part: &str| {
        !part.is_empty()
            && part.len() <= 128
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    name.len() <= 256 && part(vendor) && part(package)
}

/// An exact Composer version with an optional leading `v`, e.g. `3.5.0` for
/// `v3.5.0`; `dev-main` and `1.0.x-dev` are branches.
fn exact_composer_version(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let version = raw
        .strip_prefix('v')
        .or_else(|| raw.strip_prefix('V'))
        .unwrap_or(raw);
    if version.is_empty()
        || version.len() > 64
        || !version.chars().next()?.is_ascii_digit()
        || !version.contains('.')
    {
        return None;
    }
    if !version
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
    {
        return None;
    }
    let lower = version.to_ascii_lowercase();
    if lower.starts_with("dev-") || lower.contains("-dev") || lower.contains(".x") {
        return None;
    }
    Some(version.to_string())
}

// ── XML helpers ───────────────────────────────────────────────────────────

struct XmlFrame {
    name: String,
    text: String,
    attrs: Vec<(String, String)>,
    child_version: Option<String>,
}

impl XmlFrame {
    fn new(name: String) -> Self {
        Self {
            name,
            text: String::new(),
            attrs: Vec::new(),
            child_version: None,
        }
    }
}

fn xml_name(e: &BytesStart) -> String {
    e.local_name().as_ref().to_string()
}

/// Lowercased attribute names, so MSBuild's case-insensitive `Include` and
/// `Version` are found either way. A malformed attribute is skipped.
fn xml_attrs(e: &BytesStart) -> Vec<(String, String)> {
    e.attributes()
        .filter_map(Result::ok)
        .map(|attr| {
            let value = attr
                .normalized_value(XmlVersion::Implicit1_0)
                .map_or_else(|_| attr.value.to_string(), |value| value.into_owned());
            (attr.key.local_name().as_ref().to_ascii_lowercase(), value)
        })
        .collect()
}

/// Predefined and numeric XML entities become their character; anything else
/// stays as written (quick-xml expands no custom entities and fetches no DTDs).
fn push_xml_ref(buf: &mut String, reference: &BytesRef) {
    match reference.resolve_char_ref() {
        Ok(Some(c)) => buf.push(c),
        _ => match quick_xml::escape::resolve_predefined_entity(reference) {
            Some(s) => buf.push_str(s),
            None => buf.push_str(&format!("&{};", &**reference)),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed(packages: &[DependencyPackage]) -> Vec<String> {
        packages
            .iter()
            .map(|p| {
                format!(
                    "{} {}@{} ({})",
                    p.ecosystem, p.name, p.version, p.manifest_file
                )
            })
            .collect()
    }

    #[test]
    fn go_mod_reads_require_and_replaces_but_skips_local_and_non_versions() {
        let go_mod = r#"
module example.com/app

go 1.22

require (
    github.com/gin-gonic/gin v1.9.1
    golang.org/x/text v0.14.0 // indirect
    github.com/bad/version latest
    github.com/old/mod v1.0.0
    github.com/other/mod v1.1.0
)
require github.com/one/line v1.2.3

replace github.com/old/mod => ../local
replace github.com/other/mod v1.0.0 => ../local-only-for-one-version
replace github.com/fork/mod => github.com/other/fork v2.0.0
replace github.com/old/mod v9.9.9 => github.com/not/used v9.9.9
exclude github.com/excluded/mod v0.1.0
"#;
        let packages = parse_go_mod(go_mod, "go.mod");
        assert_eq!(
            listed(&packages),
            [
                "Go github.com/gin-gonic/gin@v1.9.1 (go.mod)",
                "Go github.com/one/line@v1.2.3 (go.mod)",
                "Go github.com/other/mod@v1.1.0 (go.mod)",
                "Go golang.org/x/text@v0.14.0 (go.mod)",
            ]
        );
        assert!(!packages.iter().any(|p| p.name == "github.com/old/mod"));
        assert!(!packages.iter().any(|p| p.name == "github.com/fork/mod"));
        assert!(!packages.iter().any(|p| p.name == "github.com/bad/version"));
    }

    #[test]
    fn go_sum_keeps_exact_versions_and_ignores_go_mod_rows() {
        let content = "\
github.com/gin-gonic/gin v1.9.1 h1:abc
github.com/gin-gonic/gin v1.9.1/go.mod h1:def
github.com/gin-gonic/gin v1.9.1 h1:abc
golang.org/x/text v0.14.0 h1:ghi
github.com/bad/version latest h1:jkl
";
        let packages = parse_go_sum(content, "go.sum");
        assert_eq!(
            listed(&packages),
            [
                "Go github.com/gin-gonic/gin@v1.9.1 (go.sum)",
                "Go golang.org/x/text@v0.14.0 (go.sum)",
            ]
        );
    }

    #[test]
    fn pom_reads_dependencies_with_properties_management_and_exclusions() {
        let pom = r#"<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>app</artifactId>
  <version>1.2.3</version>
  <properties>
    <spring.version>6.1.4</spring.version>
    <junit.version>5.10.2</junit.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.junit.jupiter</groupId>
        <artifactId>junit-jupiter</artifactId>
        <version>${junit.version}</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
      <version>${spring.version}</version>
    </dependency>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>2.0.12</version>
    </dependency>
    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>self</artifactId>
      <version>${project.version}</version>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>unresolved</artifactId>
      <version>${missing.property}</version>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>ranged</artifactId>
      <version>[1.0,2.0)</version>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>system</artifactId>
      <version>1.0.0</version>
      <scope>system</scope>
    </dependency>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>with-exclusion</artifactId>
      <version>1.1.0</version>
      <exclusions>
        <exclusion>
          <groupId>com.excluded</groupId>
          <artifactId>transitive</artifactId>
        </exclusion>
      </exclusions>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin>
        <groupId>org.apache.maven.plugins</groupId>
        <artifactId>maven-compiler-plugin</artifactId>
        <version>3.13.0</version>
        <dependencies>
          <dependency>
            <groupId>org.example</groupId>
            <artifactId>plugin-dep</artifactId>
            <version>1.0.0</version>
          </dependency>
        </dependencies>
      </plugin>
    </plugins>
  </build>
</project>
"#;
        let packages = parse_pom_xml(pom, "pom.xml");
        assert_eq!(
            listed(&packages),
            [
                "Maven com.example:self@1.2.3 (pom.xml)",
                "Maven org.example:with-exclusion@1.1.0 (pom.xml)",
                "Maven org.junit.jupiter:junit-jupiter@5.10.2 (pom.xml)",
                "Maven org.slf4j:slf4j-api@2.0.12 (pom.xml)",
                "Maven org.springframework:spring-core@6.1.4 (pom.xml)",
            ]
        );
    }

    #[test]
    fn packages_lock_json_reads_resolved_versions_in_every_framework() {
        let lock = r#"{
          "version": 1,
          "dependencies": {
            "net8.0": {
              "Newtonsoft.Json": {"type": "Direct", "requested": "[13.0.1, )", "resolved": "13.0.1"},
              "Serilog": {"type": "Transitive", "resolved": "3.1.1"},
              "Local.Project": {"type": "Project", "resolved": "1.0.0"}
            },
            "net6.0": {
              "Newtonsoft.Json": {"type": "Direct", "resolved": "12.0.3"},
              "Legacy.Pkg": {"type": "Transitive", "version": "1.2.3"}
            }
          }
        }"#;
        assert_eq!(
            listed(&parse_packages_lock_json(lock, "packages.lock.json")),
            [
                "NuGet Legacy.Pkg@1.2.3 (packages.lock.json)",
                "NuGet Newtonsoft.Json@12.0.3 (packages.lock.json)",
                "NuGet Newtonsoft.Json@13.0.1 (packages.lock.json)",
                "NuGet Serilog@3.1.1 (packages.lock.json)",
            ]
        );
    }

    #[test]
    fn csproj_reads_exact_package_references_and_skips_ranges_and_properties() {
        let csproj = r#"<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
    <PackageReference Include="Serilog" Version="3.1.1" PrivateAssets="all" />
    <PackageReference Include="Range.Pkg" Version="[1.0.0,2.0.0)" />
    <PackageReference Include="Wildcard.Pkg" Version="1.*" />
    <PackageReference Include="Property.Pkg" Version="$(PkgVersion)" />
    <PackageReference Include="NoVersion.Pkg" />
    <PackageReference Include="Child.Version">
      <Version>2.3.4</Version>
    </PackageReference>
    <PackageReference Update="Updated.Pkg" Version="4.5.6" />
  </ItemGroup>
</Project>"#;
        assert_eq!(
            listed(&parse_csproj(csproj, "App.csproj")),
            [
                "NuGet Child.Version@2.3.4 (App.csproj)",
                "NuGet Newtonsoft.Json@13.0.1 (App.csproj)",
                "NuGet Serilog@3.1.1 (App.csproj)",
                "NuGet Updated.Pkg@4.5.6 (App.csproj)",
            ]
        );
    }

    #[test]
    fn gemfile_lock_reads_gem_specs_and_skips_git_path_and_dependencies() {
        let lock = r#"GEM
  remote: https://rubygems.org/
  specs:
    actionpack (7.0.4)
      actionview (= 7.0.4)
      rack (~> 2.2)
    nokogiri (1.16.5-arm64-darwin)
    rake (13.0.6)

GIT
  remote: https://github.com/example/gem.git
  revision: abc
  specs:
    git-gem (1.0.0)

PATH
  remote: .
  specs:
    local-gem (2.0.0)

PLATFORMS
  arm64-darwin

DEPENDENCIES
  actionpack (~> 7.0)
  local-gem!

BUNDLED WITH
   2.4.22
"#;
        assert_eq!(
            listed(&parse_gemfile_lock(lock, "Gemfile.lock")),
            [
                "RubyGems actionpack@7.0.4 (Gemfile.lock)",
                "RubyGems nokogiri@1.16.5 (Gemfile.lock)",
                "RubyGems rake@13.0.6 (Gemfile.lock)",
            ]
        );
    }

    #[test]
    fn composer_lock_reads_packages_and_dev_without_v_prefix_or_branches() {
        let lock = r#"{
          "packages": [
            {"name": "monolog/monolog", "version": "v3.5.0", "source": {"type": "git", "url": "https://github.com/Seldaek/monolog.git"}},
            {"name": "guzzlehttp/guzzle", "version": "7.8.1", "dist": {"type": "zip", "url": "https://api.github.com/repos/guzzle/guzzle/zipball/abc"}},
            {"name": "acme/dev", "version": "dev-main"},
            {"name": "acme/local", "version": "1.0.0", "dist": {"type": "path", "url": "../local"}},
            {"name": "acme/branch", "version": "1.0.x-dev"}
          ],
          "packages-dev": [
            {"name": "phpunit/phpunit", "version": "10.5.20"}
          ]
        }"#;
        assert_eq!(
            listed(&parse_composer_lock(lock, "composer.lock")),
            [
                "Packagist guzzlehttp/guzzle@7.8.1 (composer.lock)",
                "Packagist monolog/monolog@3.5.0 (composer.lock)",
                "Packagist phpunit/phpunit@10.5.20 (composer.lock)",
            ]
        );
    }

    #[test]
    fn parse_dispatches_by_file_name() {
        let go_mod = "module example.com/app\nrequire example.com/dep v1.2.3\n";
        assert_eq!(parse("go.mod", go_mod).len(), 1);
        assert_eq!(parse("nested/go.mod", go_mod).len(), 1);
        assert_eq!(parse("go.sum", "example.com/dep v1.2.3 h1:x\n").len(), 1);
        assert_eq!(
            parse(
                "pom.xml",
                "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>1.0.0</version></dependency></dependencies></project>",
            )
            .len(),
            1
        );
        assert_eq!(
            parse(
                "packages.lock.json",
                r#"{"dependencies":{"net8.0":{"A":{"type":"Direct","resolved":"1.0.0"}}}}"#,
            )
            .len(),
            1
        );
        assert_eq!(
            parse("App.csproj", r#"<Project><ItemGroup><PackageReference Include="A" Version="1.0.0" /></ItemGroup></Project>"#).len(),
            1
        );
        assert_eq!(
            parse("Gemfile.lock", "GEM\n  specs:\n    rake (13.0.6)\n",).len(),
            1
        );
        assert_eq!(
            parse(
                "composer.lock",
                r#"{"packages":[{"name":"a/b","version":"1.0.0"}]}"#
            )
            .len(),
            1
        );
        assert!(parse("unknown.txt", go_mod).is_empty());
    }

    #[test]
    fn malformed_inputs_yield_nothing_and_never_panic() {
        let junk = "\u{0}\u{1} not a manifest ".repeat(10);
        let parsers: [fn(&str, &str) -> Vec<DependencyPackage>; 7] = [
            parse_go_mod,
            parse_go_sum,
            parse_pom_xml,
            parse_packages_lock_json,
            parse_csproj,
            parse_gemfile_lock,
            parse_composer_lock,
        ];
        for parser in parsers {
            assert!(parser(&junk, "x").is_empty());
            assert!(parser("", "x").is_empty());
        }
        // Deeply nested XML is refused by the depth bound, not by overflowing
        // the stack.
        let deep = format!(
            "{}{}",
            "<a>".repeat(MAX_XML_DEPTH * 2),
            "</a>".repeat(MAX_XML_DEPTH * 2)
        );
        assert!(parse_pom_xml(&deep, "pom.xml").is_empty());
        assert!(parse_csproj(&deep, "App.csproj").is_empty());
        // Truncated XML and JSON, and JSON of the wrong shape.
        assert!(parse_pom_xml("<project><dependencies><dependency>", "pom.xml").is_empty());
        assert!(parse_packages_lock_json("{\"dependencies\":", "packages.lock.json").is_empty());
        assert!(parse_composer_lock("{\"packages\": [", "composer.lock").is_empty());
        assert!(parse_packages_lock_json("[]", "packages.lock.json").is_empty());
        assert!(parse_composer_lock("[]", "composer.lock").is_empty());
        // An XML entity declaration is not expanded.
        let xxe = r#"<!DOCTYPE project [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><project><dependencies><dependency><groupId>&xxe;</groupId><artifactId>a</artifactId><version>1.0.0</version></dependency></dependencies></project>"#;
        assert!(parse_pom_xml(xxe, "pom.xml").is_empty());
    }

    #[test]
    fn entry_count_is_bounded_per_manifest() {
        let mut sum = String::new();
        for i in 0..(MAX_ENTRIES_PER_MANIFEST + 25) {
            sum.push_str(&format!("example.com/mod{i:05} v1.0.0 h1:x\n"));
        }
        assert_eq!(parse_go_sum(&sum, "go.sum").len(), MAX_ENTRIES_PER_MANIFEST);
    }

    #[test]
    fn extraction_dedups_manifests_and_is_deterministic() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("go.mod"),
            "module example.com/app\nrequire github.com/gin-gonic/gin v1.9.1\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("go.sum"),
            "github.com/gin-gonic/gin v1.9.1 h1:abc\n\
             github.com/gin-gonic/gin v1.9.1/go.mod h1:def\n\
             golang.org/x/text v0.14.0 h1:ghi\n",
        )
        .unwrap();
        let first = extract(dir.path());
        let second = extract(dir.path());
        assert_eq!(listed(&first), listed(&second));
        assert_eq!(
            listed(&first),
            [
                "Go github.com/gin-gonic/gin@v1.9.1 (go.mod)",
                "Go golang.org/x/text@v0.14.0 (go.sum)",
            ]
        );
    }

    #[test]
    fn extraction_reads_only_regular_files_inside_the_tree_and_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("go.mod"),
            "module example.com/app\nrequire github.com/gin-gonic/gin v1.9.1\n",
        )
        .unwrap();
        assert_eq!(
            listed(&extract(dir.path())),
            ["Go github.com/gin-gonic/gin@v1.9.1 (go.mod)"]
        );

        // A manifest over 8 MiB is skipped; the sparse file costs no disk.
        let big = std::fs::File::create(dir.path().join("go.sum")).unwrap();
        big.set_len(MAX_MANIFEST_BYTES + 1).unwrap();
        assert!(extract(dir.path())
            .iter()
            .all(|p| p.manifest_file != "go.sum"));
        std::fs::remove_file(dir.path().join("go.sum")).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let pom = |name: &str| {
                format!(
                    "<project><dependencies><dependency><groupId>org.example</groupId><artifactId>{name}</artifactId><version>1.0.0</version></dependency></dependencies></project>"
                )
            };
            // A link out of the tree is not read; a link to a file of the tree
            // itself is still that tree's manifest.
            let outside = tempfile::tempdir().unwrap();
            std::fs::write(outside.path().join("pom.xml"), pom("outside")).unwrap();
            symlink(outside.path().join("pom.xml"), dir.path().join("pom.xml")).unwrap();
            assert!(extract(dir.path()).iter().all(|p| p.ecosystem != "Maven"));
            std::fs::remove_file(dir.path().join("pom.xml")).unwrap();
            std::fs::create_dir(dir.path().join("inner")).unwrap();
            std::fs::write(dir.path().join("inner/pom.xml"), pom("inside")).unwrap();
            symlink(dir.path().join("inner/pom.xml"), dir.path().join("pom.xml")).unwrap();
            assert!(extract(dir.path())
                .iter()
                .any(|p| p.name == "org.example:inside"));
        }

        // Many csproj files: at most the file budget is read, and which ones
        // is deterministic (the lexicographically first).
        let many = tempfile::tempdir().unwrap();
        let total = MAX_MANIFEST_FILES + 10;
        for i in 0..total {
            std::fs::write(
                many.path().join(format!("p{i:03}.csproj")),
                format!(
                    r#"<Project><ItemGroup><PackageReference Include="Pkg{i:03}" Version="1.0.0" /></ItemGroup></Project>"#
                ),
            )
            .unwrap();
        }
        let found = extract(many.path());
        assert!(found.len() <= MAX_MANIFEST_FILES - ROOT_MANIFESTS.len());
        assert!(found.iter().any(|p| p.name == "Pkg000"));
        assert!(!found
            .iter()
            .any(|p| p.name == format!("Pkg{:03}", total - 1)));
    }
}
