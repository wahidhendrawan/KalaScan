//! Exact dependency versions from lockfiles, for `kalascan deps`.
//!
//! A manifest says `^4.17.0`; what CI installs is the version the lockfile
//! pins, and that is the code worth scanning. npm (`package-lock.json`
//! v1-v3 and `npm-shrinkwrap.json`, the same format), Yarn (`yarn.lock`,
//! classic and Berry), pnpm (`pnpm-lock.yaml`), Bun (`bun.lock`),
//! Poetry (`poetry.lock`), Pipenv (`Pipfile.lock`), uv (`uv.lock`), PDM
//! (`pdm.lock`, `pylock.toml` and PEP 751's `pylock.<name>.toml`), pinned
//! `requirements.txt` lines and Cargo (`Cargo.lock`).
//!
//! Only the public registries are scanned. An entry that comes from somewhere
//! else is kept with the reason in `Locked::skipped`, so a caller can refuse
//! to call the lockfile clean.

use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Locked {
    pub ecosystem: &'static str,
    pub name: String,
    pub version: String,
    pub dev: bool,
    pub source: String,
    /// Why this entry is not scanned, `None` for a package that is. `lodash`
    /// resolved from an Artifactory mirror is not the npmjs package of that
    /// name: scanning that one would report on other code.
    pub skipped: Option<&'static str>,
}

/// A mirror (Artifactory, Verdaccio), a private index, git, a URL or a tarball.
const NOT_PUBLIC: &str = "not from the public registry";
/// `flask>=2`: a range has no single version to scan.
const NOT_PINNED: &str = "no pinned version";
/// `github:x/y#abc` where the version goes: names and versions go into
/// registry URLs.
const NOT_A_NAME: &str = "not a registry name or version";

impl Locked {
    /// The scan target for this package (`npm:name@1.2.3`,
    /// `pypi:name==1.2.3`, `crates:name@1.2.3`).
    pub fn target(&self) -> String {
        match self.ecosystem {
            "npm" => format!("npm:{}@{}", self.name, self.version),
            "crates" => format!("crates:{}@{}", self.name, self.version),
            _ => format!("pypi:{}=={}", self.name, self.version),
        }
    }
}

/// The lockfiles `read` looks for.
pub const LOCKFILES: [&str; 12] = [
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "poetry.lock",
    "Pipfile.lock",
    "uv.lock",
    "pdm.lock",
    "pylock.toml",
    "requirements.txt",
    "Cargo.lock",
];

/// Whether `file` names a PEP 751 lockfile: `pylock.toml`, or one per
/// environment as `pylock.<name>.toml` (letters, digits, `.`, `-`, `_`).
pub fn is_pylock_name(file: &str) -> bool {
    let name = Path::new(file)
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name == "pylock.toml" {
        return true;
    }
    name.strip_prefix("pylock.")
        .and_then(|rest| rest.strip_suffix(".toml"))
        .is_some_and(|stem| {
            !stem.is_empty()
                && stem
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        })
}

/// Whether a `-r` / `--requirement` file is a PEP 751 lockfile: named so, or
/// starting with `lock-version`.
pub fn is_pylock(file: &str, text: &str) -> bool {
    is_pylock_name(file)
        || text
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .is_some_and(|l| l.starts_with("lock-version"))
}

/// The lockfiles read under `root`: the fixed names, plus any PEP 751
/// `pylock.<name>.toml` beside them (one per environment, as PEP 751 allows).
pub fn discover(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = LOCKFILES.iter().map(|s| (*s).to_string()).collect();
    if let Ok(entries) = std::fs::read_dir(root) {
        let mut extra: Vec<String> = entries
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|name| is_pylock_name(name) && !LOCKFILES.contains(&name.as_str()))
            .collect();
        extra.sort();
        names.extend(extra);
    }
    names
}

/// The entries of one lockfile, by its file name, those with a `skipped`
/// reason included. Unknown names and unparsable text yield nothing.
pub fn parse(file_name: &str, text: &str) -> Vec<Locked> {
    let base = Path::new(file_name)
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_else(|| file_name.into());
    match base.as_ref() {
        "package-lock.json" => package_lock(text),
        // The same format, under the name npm also publishes.
        "npm-shrinkwrap.json" => package_lock(text)
            .into_iter()
            .map(|p| Locked {
                source: "npm-shrinkwrap.json".to_string(),
                ..p
            })
            .collect(),
        "yarn.lock" => yarn_lock(text),
        "pnpm-lock.yaml" => pnpm_lock(text),
        "bun.lock" => bun_lock(text),
        "poetry.lock" => poetry_lock(text),
        "Pipfile.lock" => pipfile_lock(text),
        "uv.lock" => registry_toml_lock(text, "pypi", "uv.lock"),
        "pdm.lock" => pdm_lock(text),
        "requirements.txt" => requirements(text),
        "Cargo.lock" => registry_toml_lock(text, "crates", "Cargo.lock"),
        name if is_pylock_name(name) => pylock_lock(text, &base),
        _ => Vec::new(),
    }
}

/// Every locked package under `root`, deduplicated, and the entries that are
/// not scanned (`Locked::skipped` says why). An entry whose name or version
/// is not a valid registry one (the lockfile is someone else's input) is
/// skipped too.
pub fn read(root: &Path, include_dev: bool) -> (Vec<Locked>, Vec<Locked>) {
    let names = discover(root);
    read_selected(include_dev, &names, |name| {
        std::fs::read_to_string(root.join(name)).ok()
    })
}

/// `read` over the given lockfile names only: what one install command reads
/// (`npm ci` reads `package-lock.json` or `npm-shrinkwrap.json`, not a
/// `bun.lock` beside them).
pub fn read_files(
    root: &Path,
    include_dev: bool,
    lockfiles: &[&str],
) -> (Vec<Locked>, Vec<Locked>) {
    let names: Vec<String> = lockfiles.iter().map(|name| (*name).to_string()).collect();
    read_selected(include_dev, &names, |name| {
        std::fs::read_to_string(root.join(name)).ok()
    })
}

/// `read_files` over owned names: a lockfile named on a command line
/// (`pdm install -L pylock.prod.toml`).
pub fn read_named(
    root: &Path,
    include_dev: bool,
    lockfiles: &[String],
) -> (Vec<Locked>, Vec<Locked>) {
    read_selected(include_dev, lockfiles, |name| {
        std::fs::read_to_string(root.join(name)).ok()
    })
}

/// `read`, with `text_of` giving a lockfile's text by its name: a scan reads
/// the lockfiles of someone else's tree the way it reads the manifests
/// (`cve::read_manifest`). `names` is `discover(root)` for that tree.
pub fn read_with(
    include_dev: bool,
    names: &[String],
    text_of: impl Fn(&str) -> Option<String>,
) -> (Vec<Locked>, Vec<Locked>) {
    read_selected(include_dev, names, text_of)
}

fn read_selected(
    include_dev: bool,
    lockfiles: &[String],
    text_of: impl Fn(&str) -> Option<String>,
) -> (Vec<Locked>, Vec<Locked>) {
    let found: Vec<Locked> = lockfiles
        .iter()
        .filter_map(|name| Some(parse(name, &text_of(name)?)))
        .flatten()
        .collect();
    let mut seen = BTreeSet::new();
    found
        .into_iter()
        .filter(|p| include_dev || !p.dev)
        .map(|mut p| {
            if p.skipped.is_none() && crate::vsix::parse_package_target(&p.target()).is_none() {
                p.skipped = Some(NOT_A_NAME);
            }
            p
        })
        .filter(|p| seen.insert((p.ecosystem, p.name.clone(), p.version.clone(), p.skipped)))
        .partition(|p| p.skipped.is_none())
}

/// The (ecosystem, name, version) triples the lockfiles under `root` pinned
/// at `git_ref`: what a pull request's base already installs. A lockfile the
/// ref does not have pins nothing; a ref git does not know is an error.
pub fn pinned_at(
    root: &Path,
    git_ref: &str,
) -> anyhow::Result<BTreeSet<(&'static str, String, String)>> {
    // `git show <ref>:…` would read a ref like `--output=x` as an option.
    if git_ref.starts_with('-') {
        anyhow::bail!("invalid git ref: {git_ref}");
    }
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
    };
    if !git(&[
        "rev-parse",
        "--verify",
        "--quiet",
        &format!("{git_ref}^{{commit}}"),
    ])?
    .status
    .success()
    {
        anyhow::bail!(
            "git ref {git_ref} not found in {} (fetch it, e.g. fetch-depth: 0)",
            root.display()
        );
    }
    let mut pinned = BTreeSet::new();
    let mut names: Vec<String> = LOCKFILES.iter().map(|s| (*s).to_string()).collect();
    // PEP 751 files carry a name of their own: what the ref holds is listed.
    let listed = git(&["ls-tree", "--name-only", git_ref])?;
    if listed.status.success() {
        for name in String::from_utf8_lossy(&listed.stdout).lines() {
            let name = name.trim();
            if is_pylock_name(name) && !names.iter().any(|known| known == name) {
                names.push(name.to_string());
            }
        }
    }
    for name in &names {
        let out = git(&["show", &format!("{git_ref}:./{name}")])?;
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            pinned.extend(
                parse(name, &text)
                    .into_iter()
                    .map(|p| (p.ecosystem, p.name, p.version)),
            );
        }
    }
    Ok(pinned)
}

fn package_lock(text: &str) -> Vec<Locked> {
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let lock = |name: &str, entry: &Value| -> Option<Locked> {
        // A link is a directory of the project itself, not a download.
        if entry["link"].as_bool() == Some(true) {
            return None;
        }
        let elsewhere = entry["resolved"]
            .as_str()
            .is_some_and(|r| !r.starts_with("https://registry.npmjs.org/"));
        Some(Locked {
            ecosystem: "npm",
            name: name.to_string(),
            version: entry["version"].as_str()?.to_string(),
            dev: entry["dev"].as_bool().unwrap_or(false)
                || entry["devOptional"].as_bool().unwrap_or(false),
            source: "package-lock.json".to_string(),
            skipped: elsewhere.then_some(NOT_PUBLIC),
        })
    };
    // v2/v3: flat "packages" keyed by install path.
    if let Some(packages) = doc["packages"].as_object() {
        return packages
            .iter()
            .filter_map(|(path, entry)| {
                let name = path.rsplit_once("node_modules/")?.1;
                lock(name, entry)
            })
            .collect();
    }
    // v1: nested "dependencies".
    fn walk(deps: &Value, out: &mut Vec<(String, Value)>) {
        for (name, entry) in deps.as_object().into_iter().flatten() {
            out.push((name.clone(), entry.clone()));
            walk(&entry["dependencies"], out);
        }
    }
    let mut flat = Vec::new();
    walk(&doc["dependencies"], &mut flat);
    flat.iter().filter_map(|(n, e)| lock(n, e)).collect()
}

/// `name@version` with the `@` that is not the scope's.
fn split_at_version(spec: &str) -> Option<(&str, &str)> {
    let i = spec.rfind('@').filter(|&i| i > 0)?;
    Some((&spec[..i], &spec[i + 1..]))
}

/// yarn.lock, classic (`version "1.0.0"`) and Berry (`version: 1.0.0`). Read
/// line by line: both are a flat list of `header:` blocks with indented
/// fields. The file does not say which packages are dev-only.
fn yarn_lock(text: &str) -> Vec<Locked> {
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut skipped = None;
    let mut local = false;
    let mut flush = |name: &mut Option<String>, version: &mut Option<String>, skipped, local| {
        if let (Some(name), Some(version), false) = (name.take(), version.take(), local) {
            out.push(Locked {
                ecosystem: "npm",
                name,
                version,
                dev: false,
                source: "yarn.lock".to_string(),
                skipped,
            });
        }
    };
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            flush(&mut name, &mut version, skipped, local);
            (skipped, local) = (None, false);
            // `"@scope/x@^1.0.0", "@scope/x@npm:^1.2.0":`: the name is the
            // same in every spec. `__metadata:` has no `@` and is skipped.
            let spec = line.split(',').next().unwrap_or_default();
            let spec = spec.trim_end_matches(':').trim_matches('"');
            name = split_at_version(spec).map(|(n, _)| n.to_string());
            continue;
        }
        // Fields sit at two spaces; deeper lines list dependencies, and one
        // of those may itself be called `version`.
        let Some(field) = line.strip_prefix("  ").filter(|f| !f.starts_with(' ')) else {
            continue;
        };
        let value = |key: &str| {
            let rest = field.strip_prefix(key)?;
            let rest = rest.strip_prefix(':').unwrap_or(rest);
            rest.starts_with(' ').then(|| rest.trim().trim_matches('"'))
        };
        if let Some(v) = value("version") {
            version = Some(v.to_string());
        } else if let Some(url) = value("resolved") {
            // Classic: a mirror, git and tarball dependencies resolve elsewhere.
            let registry = url.starts_with("https://registry.yarnpkg.com/")
                || url.starts_with("https://registry.npmjs.org/");
            skipped = (!registry).then_some(NOT_PUBLIC);
        } else if let Some(r) = value("resolution") {
            // Berry: `name@npm:1.0.0`. The protocol follows the first `@`
            // past a scope's: a patch repeats `left-pad@npm%3A1.3.0` after
            // its own. workspace:, link:, portal: and patch: are the
            // project's own files (the patched package has its own entry);
            // git, URLs and tarballs resolve elsewhere.
            let protocol = r.get(1..).and_then(|s| s.split_once('@'));
            let protocol = protocol.map_or("", |(_, p)| p);
            local = ["workspace:", "link:", "portal:", "patch:"]
                .iter()
                .any(|own| protocol.starts_with(own));
            skipped = (!protocol.starts_with("npm:")).then_some(NOT_PUBLIC);
        }
    }
    flush(&mut name, &mut version, skipped, local);
    out
}

/// pnpm-lock.yaml: the keys of the top-level `packages:` map, read line by
/// line (no YAML parser in the tree). v5 `/name/1.0.0_peers`, v6
/// `/name@1.0.0(peers)`, v9 `name@1.0.0`. Git and tarball keys carry a URL
/// where the version goes and are skipped by `read`'s name check.
fn pnpm_lock(text: &str) -> Vec<Locked> {
    let mut out: Vec<Locked> = Vec::new();
    let mut in_packages = false;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            in_packages = line.trim_end() == "packages:";
            continue;
        }
        if !in_packages {
            continue;
        }
        if line.trim() == "dev: true" {
            if let Some(last) = out.last_mut() {
                last.dev = true;
            }
            continue;
        }
        // Package keys sit at exactly two spaces; their fields are deeper.
        let Some(key) = line.strip_prefix("  ").filter(|k| !k.starts_with(' ')) else {
            continue;
        };
        let Some(key) = key.trim_end().strip_suffix(':') else {
            continue;
        };
        let key = key.trim_matches(['\'', '"']);
        let key = key.split('(').next().unwrap_or_default();
        let key = key.strip_prefix('/').unwrap_or(key);
        // v5 ends in `/<version>[_peers]`; in v6 and v9 the version follows an `@`.
        let v5 = key.rsplit_once('/').and_then(|(name, rest)| {
            let version = rest.split('_').next()?;
            (version.starts_with(|c: char| c.is_ascii_digit()) && !version.contains('@'))
                .then_some((name, version))
        });
        let parsed = v5.or_else(|| split_at_version(key));
        // An unreadable key still starts a new entry: its `dev: true` must
        // not land on the package before it.
        let (name, version) = parsed.unwrap_or((key, ""));
        out.push(Locked {
            ecosystem: "npm",
            name: name.to_string(),
            version: version.to_string(),
            dev: false,
            source: "pnpm-lock.yaml".to_string(),
            skipped: None,
        });
    }
    out
}

/// Remove `//` and `/* */` comments and trailing commas outside strings: the
/// JSONC that `bun.lock` is written in. Every delimiter is ASCII, so removed
/// bytes never split a character.
fn strip_jsonc(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let (mut i, mut in_string, mut escaped) = (0, false, false);
    while i < bytes.len() {
        let ch = bytes[i];
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match ch {
            b'"' => {
                in_string = true;
                out.push(ch);
                i += 1;
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i < bytes.len() && !(bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/')) {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
            }
            _ => {
                out.push(ch);
                i += 1;
            }
        }
    }
    let without_comments = String::from_utf8(out)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    let bytes = without_comments.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let (mut i, mut in_string, mut escaped) = (0, false, false);
    while i < bytes.len() {
        let ch = bytes[i];
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if ch == b'"' {
            in_string = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == b',' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if matches!(bytes.get(j), Some(b'}' | b']')) {
                i += 1;
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// `bun.lock`, Bun's text lockfile: JSONC whose `packages` map holds
/// `["name@version", registry, info, integrity]` per entry (the key can be a
/// nested install path, so the name comes from the resolution). The registry
/// slot is empty for the default npm registry and the tarball URL otherwise.
/// Git, GitHub, tarball, `file:`, `link:` and `workspace:` resolutions carry
/// a protocol where the version goes: the project's own files are not listed
/// and everything else is kept as not scanned. Bun does not mark dev-only
/// packages.
fn bun_lock(text: &str) -> Vec<Locked> {
    let Ok(doc) = serde_json::from_str::<Value>(&strip_jsonc(text)) else {
        return Vec::new();
    };
    doc["packages"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(_, entry)| {
            let fields = entry.as_array()?;
            let resolution = fields.first()?.as_str()?;
            let (name, version) = split_at_version(resolution)?;
            if ["workspace:", "file:", "link:", "root:"]
                .iter()
                .any(|own| version.starts_with(own))
            {
                return None;
            }
            let registry = fields.get(1).and_then(Value::as_str).unwrap_or_default();
            let elsewhere = !registry.is_empty()
                && !registry.starts_with("https://registry.npmjs.org/")
                && !registry.starts_with("http://registry.npmjs.org/");
            let pinned = version.starts_with(|c: char| c.is_ascii_digit())
                && version
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".-+".contains(c));
            Some(Locked {
                ecosystem: "npm",
                name: name.to_string(),
                version: version.to_string(),
                dev: false,
                source: "bun.lock".to_string(),
                skipped: (!pinned || elsewhere).then_some(NOT_PUBLIC),
            })
        })
        .collect()
}

fn poetry_lock(text: &str) -> Vec<Locked> {
    let Ok(doc) = toml::from_str::<toml::Value>(text) else {
        return Vec::new();
    };
    doc.get("package")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
        .filter_map(|p| {
            // Only PyPI packages have no `source.type`: git, file, url and a
            // private index (`legacy`) are skipped, `directory` is the
            // project's own.
            let source = p.get("source").and_then(|s| s.get("type"));
            if source.and_then(|t| t.as_str()) == Some("directory") {
                return None;
            }
            Some(Locked {
                ecosystem: "pypi",
                name: p.get("name")?.as_str()?.to_string(),
                version: p.get("version")?.as_str()?.to_string(),
                dev: p.get("category").and_then(|c| c.as_str()) == Some("dev"),
                source: "poetry.lock".to_string(),
                skipped: source.map(|_| NOT_PUBLIC),
            })
        })
        .collect()
}

/// `pdm.lock`: PDM's TOML lockfile. A registry package has a `name`, a
/// `version` and no local or remote origin; `path`, `url`, `git`/`hg`/`svn`
/// and editable installs are listed with the reason. With `static_urls`,
/// `files[].url` names the index: an artifact off PyPI is not the PyPI
/// package of that name. `groups` marks dev-only packages: one locked only
/// in groups other than `default` is a development dependency. A private
/// index without static URLs records nothing that tells it apart from PyPI.
fn pdm_lock(text: &str) -> Vec<Locked> {
    let Ok(doc) = toml::from_str::<toml::Value>(text) else {
        return Vec::new();
    };
    doc.get("package")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
        .filter_map(|p| {
            let name = p.get("name")?.as_str()?.to_string();
            let version = p.get("version")?.as_str()?.to_string();
            let off_registry = ["path", "url", "git", "hg", "svn"]
                .iter()
                .any(|key| p.get(*key).is_some())
                || p.get("editable").and_then(|v| v.as_bool()) == Some(true)
                || p.get("files")
                    .and_then(|f| f.as_array())
                    .is_some_and(|files| {
                        files.iter().any(|file| {
                            file.get("url").and_then(|u| u.as_str()).is_some_and(|url| {
                                !url.starts_with("https://files.pythonhosted.org/")
                                    && !url.starts_with("https://pypi.org/")
                            })
                        })
                    });
            let dev = p
                .get("groups")
                .and_then(|g| g.as_array())
                .is_some_and(|groups| {
                    !groups.is_empty()
                        && !groups.iter().any(|group| group.as_str() == Some("default"))
                });
            Some(Locked {
                ecosystem: "pypi",
                name,
                version,
                dev,
                source: "pdm.lock".to_string(),
                skipped: off_registry.then_some(NOT_PUBLIC),
            })
        })
        .collect()
}

/// `pylock.toml` / `pylock.<name>.toml`: the PEP 751 lockfile (PDM
/// `lock.format = "pylock"`, `pdm export -f pylock`, pip and uv exports),
/// one per environment when the name says so. `[[packages]]` holds a
/// `name`, its `version` and the files it may install from:
/// `[[packages.wheels]]`, `[packages.sdist]` or `[packages.archive]`. A file
/// off PyPI, a recorded `index` other than PyPI, a `path`, or a `vcs` /
/// `directory` source is not the PyPI package of that name, so it is listed
/// as not scanned. So is a package with no artifact at all.
///
/// shortcut: PEP 751 markers (`marker`, `dependency-groups`, `environments`)
/// are not evaluated, so every package in the file counts as installed (as
/// for `uv.lock`) and none is marked dev-only by this format.
fn pylock_lock(text: &str, source: &str) -> Vec<Locked> {
    const PYPI_FILES: [&str; 2] = ["https://files.pythonhosted.org/", "https://pypi.org/"];
    const PYPI_INDEX: [&str; 2] = ["https://pypi.org/simple", "https://pypi.org/simple/"];
    let Ok(doc) = toml::from_str::<toml::Value>(text) else {
        return Vec::new();
    };
    // `lock-version` is required; PEP 751 refuses a major version it does not
    // know, and so do we: nothing is scanned from a file we cannot read.
    if !doc
        .get("lock-version")
        .and_then(|v| v.as_str())
        .is_some_and(|v| v.starts_with("1."))
    {
        return Vec::new();
    }
    let from_pypi = |url: &str| PYPI_FILES.iter().any(|base| url.starts_with(base));
    let file_off_pypi = |file: &toml::Value| match file.get("url").and_then(|u| u.as_str()) {
        Some(url) => !from_pypi(url),
        // `path`: a file beside the lockfile, not a registry artifact.
        None => true,
    };
    doc.get("packages")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
        .filter_map(|p| {
            let name = p.get("name")?.as_str()?.to_string();
            let version = p
                .get("version")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let direct = ["vcs", "directory"].iter().any(|k| p.get(*k).is_some());
            let has_artifact = ["sdist", "archive"].iter().any(|k| p.get(*k).is_some())
                || p.get("wheels")
                    .and_then(|w| w.as_array())
                    .is_some_and(|wheels| !wheels.is_empty());
            let off_pypi = p
                .get("index")
                .and_then(|i| i.as_str())
                .is_some_and(|i| !PYPI_INDEX.contains(&i))
                || ["sdist", "archive"]
                    .iter()
                    .filter_map(|k| p.get(*k))
                    .any(file_off_pypi)
                || p.get("wheels")
                    .and_then(|w| w.as_array())
                    .is_some_and(|wheels| wheels.iter().any(file_off_pypi));
            let skipped = if direct || off_pypi || !has_artifact {
                Some(NOT_PUBLIC)
            } else if version.is_none() {
                Some(NOT_PINNED)
            } else {
                None
            };
            Some(Locked {
                ecosystem: "pypi",
                name,
                version: version.unwrap_or_default(),
                dev: false,
                source: source.to_string(),
                skipped,
            })
        })
        .collect()
}

/// uv.lock and Cargo.lock: `[[package]]` tables whose `source` names a
/// registry (`{ registry = "https://pypi.org/simple" }`,
/// `"registry+https://github.com/rust-lang/crates.io-index"`). Workspace
/// members and path packages have no source, or a `virtual`, `editable` or
/// `directory` one: the project's own. Git, URL and file sources are skipped.
/// Neither file marks dev-only packages.
fn registry_toml_lock(text: &str, ecosystem: &'static str, source: &str) -> Vec<Locked> {
    let Ok(doc) = toml::from_str::<toml::Value>(text) else {
        return Vec::new();
    };
    doc.get("package")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
        .filter_map(|p| {
            let from_registry = match p.get("source")? {
                toml::Value::String(s) => s.starts_with("registry+"),
                table => {
                    let own = ["virtual", "editable", "directory"];
                    if own.iter().any(|kind| table.get(kind).is_some()) {
                        return None;
                    }
                    table.get("registry").is_some()
                }
            };
            Some(Locked {
                ecosystem,
                name: p.get("name")?.as_str()?.to_string(),
                version: p.get("version")?.as_str()?.to_string(),
                dev: false,
                source: source.to_string(),
                skipped: (!from_registry).then_some(NOT_PUBLIC),
            })
        })
        .collect()
}

fn pipfile_lock(text: &str) -> Vec<Locked> {
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    [("default", false), ("develop", true)]
        .iter()
        .flat_map(|(section, dev)| {
            doc[*section]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(move |(name, entry)| {
                    // PyPI packages pin `==1.2.3`. A git or file entry has
                    // no such version; one with a `path` is the project's own.
                    let version = entry["version"].as_str().and_then(|v| v.strip_prefix("=="));
                    if version.is_none() && !entry["path"].is_null() {
                        return None;
                    }
                    Some(Locked {
                        ecosystem: "pypi",
                        name: name.clone(),
                        version: version.unwrap_or_default().to_string(),
                        dev: *dev,
                        source: "Pipfile.lock".to_string(),
                        skipped: version.is_none().then_some(NOT_PUBLIC),
                    })
                })
        })
        .collect()
}

/// Pinned `name==version` lines; a range (`flask>=2`) has no single version
/// to scan and is skipped.
/// shortcut: option lines are not entries, so what `-r other.txt` includes
/// or `--index-url` redirects is not seen; read them when that matters.
fn requirements(text: &str) -> Vec<Locked> {
    text.lines()
        .filter_map(|line| {
            let line = line.split('#').next()?.trim();
            // `--hash=sha256:…` continues the line before it.
            if line.is_empty() || line.starts_with('-') {
                return None;
            }
            let pinned = line.split_once("==").and_then(|(name, rest)| {
                let version = rest.split([';', ' ', '\\']).next()?.trim();
                let name = name.split('[').next()?.trim();
                (!name.is_empty() && !version.is_empty()).then_some((name, version))
            });
            // `flask>=2`, `x @ https://…`: the name ends where the specifier starts.
            let name_only = || Some((line.split(|c| "=<>!~[;@ ".contains(c)).next()?, ""));
            let (name, version) = pinned.or_else(name_only)?;
            Some(Locked {
                ecosystem: "pypi",
                name: name.to_string(),
                version: version.to_string(),
                dev: false,
                source: "requirements.txt".to_string(),
                skipped: pinned.is_none().then_some(NOT_PINNED),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_at_reads_the_lockfiles_of_a_ref() {
        let dir = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .arg("-C")
                .arg(dir.path())
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(args)
                .output()
                .unwrap();
            assert!(
                ok.status.success(),
                "{}",
                String::from_utf8_lossy(&ok.stderr)
            );
        };
        git(&["init", "-q"]);
        std::fs::write(dir.path().join("requirements.txt"), "requests==2.31.0\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-qm", "base"]);
        std::fs::write(
            dir.path().join("requirements.txt"),
            "requests==2.31.0\nflask==3.0.0\n",
        )
        .unwrap();
        let before = pinned_at(dir.path(), "HEAD").unwrap();
        let (now, _) = read(dir.path(), true);
        let new: Vec<_> = now
            .iter()
            .filter(|p| !before.contains(&(p.ecosystem, p.name.clone(), p.version.clone())))
            .map(|p| p.target())
            .collect();
        assert_eq!(new, ["pypi:flask==3.0.0"]);
        // A named PEP 751 lockfile is read too, and the ref's copy of it
        // counts as already pinned.
        std::fs::write(
            dir.path().join("pylock.prod.toml"),
            "lock-version = \"1.0\"\n[[packages]]\nname = \"starlette\"\nversion = \"0.41.3\"\n\
             wheels = [{name = \"starlette-0.41.3-py3-none-any.whl\", url = \"https://files.pythonhosted.org/packages/s/starlette-0.41.3-py3-none-any.whl\"}]\n",
        )
        .unwrap();
        assert!(!pinned_at(dir.path(), "HEAD")
            .unwrap()
            .iter()
            .any(|(_, name, _)| name == "starlette"));
        git(&["add", "."]);
        git(&["commit", "-qm", "pylock"]);
        assert!(pinned_at(dir.path(), "HEAD")
            .unwrap()
            .iter()
            .any(|(_, name, _)| name == "starlette"));
        assert!(pinned_at(dir.path(), "no-such-ref").is_err());
        assert!(pinned_at(dir.path(), "--output=x").is_err());
    }

    /// PEP 751 names: `pylock.toml`, or `pylock.<name>.toml` where <name> is
    /// a plain file stem. A `-r` file that starts with `lock-version` is one
    /// whatever its name.
    #[test]
    fn pylock_names_and_content_follow_pep_751() {
        for name in [
            "pylock.toml",
            "pylock.prod.toml",
            "pylock.ci-linux_3.toml",
            "a/b/pylock.prod.toml",
            "PYLOCK.Prod.TOML",
        ] {
            assert!(is_pylock_name(name), "{name}");
        }
        for name in [
            "pylock",
            "pylock..toml",
            "pylock.prod.toml.bak",
            "mypylock.toml",
            "pylock/a.toml",
            "pylock.prod.json",
        ] {
            assert!(!is_pylock_name(name), "{name}");
        }
        let lock = "lock-version = \"1.0\"\n[[packages]]\nname = \"x\"\nversion = \"1.0.0\"\n";
        assert!(is_pylock("pylock.toml", ""));
        assert!(is_pylock("requirements.txt", lock));
        assert!(!is_pylock("requirements.txt", "requests==2.32.3\n"));
    }

    /// The packages that are scanned.
    fn targets(v: &[Locked]) -> Vec<String> {
        let scanned = v.iter().filter(|p| p.skipped.is_none());
        scanned.map(Locked::target).collect()
    }

    /// The entries that are not, each with its reason.
    fn skipped(v: &[Locked]) -> Vec<(&str, &str)> {
        v.iter()
            .filter_map(|p| Some((p.name.as_str(), p.skipped?)))
            .collect()
    }

    #[test]
    fn read_reports_what_it_skips_and_why() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package-lock.json"),
            r#"{"lockfileVersion": 3, "packages": {
            "node_modules/lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
            "node_modules/internal": {"version": "1.0.0", "resolved": "https://artifactory.example.com/api/npm/npm/internal/-/internal-1.0.0.tgz"},
            "node_modules/tool": {"version": "2.0.0", "dev": true, "resolved": "https://verdaccio.example.com/tool/-/tool-2.0.0.tgz"}
        }}"#,
        )
        .unwrap();
        let (packages, not_scanned) = read(dir.path(), false);
        assert_eq!(targets(&packages), vec!["npm:lodash@4.17.21"]);
        assert_eq!(not_scanned.len(), 1);
        assert_eq!(not_scanned[0].target(), "npm:internal@1.0.0");
        assert_eq!(not_scanned[0].source, "package-lock.json");
        assert_eq!(not_scanned[0].skipped, Some(NOT_PUBLIC));
        // A skipped development dependency counts only with --include-dev.
        assert_eq!(read(dir.path(), true).1.len(), 2);
        // npm-shrinkwrap.json is the same format under another name.
        std::fs::rename(
            dir.path().join("package-lock.json"),
            dir.path().join("npm-shrinkwrap.json"),
        )
        .unwrap();
        let (packages, not_scanned) = read(dir.path(), false);
        assert_eq!(targets(&packages), vec!["npm:lodash@4.17.21"]);
        assert_eq!(not_scanned[0].source, "npm-shrinkwrap.json");
    }

    #[test]
    fn package_lock_v3_and_v1() {
        let v3 = r#"{"lockfileVersion": 3, "packages": {
            "": {"name": "app"},
            "node_modules/lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
            "node_modules/@scope/x": {"version": "1.0.0"},
            "node_modules/a/node_modules/b": {"version": "2.0.0", "dev": true},
            "node_modules/local": {"version": "0.0.0", "link": true},
            "node_modules/fromgit": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/x/y.git"}
        }}"#;
        let got = package_lock(v3);
        assert_eq!(
            targets(&got),
            vec!["npm:lodash@4.17.21", "npm:@scope/x@1.0.0", "npm:b@2.0.0"]
        );
        assert!(got[2].dev);
        // The workspace link is the project's own; the git dependency is not.
        assert_eq!(skipped(&got), vec![("fromgit", NOT_PUBLIC)]);
        let v1 = r#"{"lockfileVersion": 1, "dependencies": {
            "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}}"#;
        assert_eq!(
            targets(&package_lock(v1)),
            vec!["npm:a@1.0.0", "npm:b@2.0.0"]
        );
    }

    #[test]
    fn yarn_lock_classic_and_berry() {
        let classic = r#"# yarn lockfile v1

"@babel/code-frame@^7.0.0", "@babel/code-frame@^7.8.3":
  version "7.12.11"
  resolved "https://registry.yarnpkg.com/@babel/code-frame/-/code-frame-7.12.11.tgz#f4ad"
  dependencies:
    "@babel/highlight" "^7.10.4"

lodash@^4.17.21:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#679591"

"fromgit@https://github.com/x/y.git":
  version "1.0.0"
  resolved "https://github.com/x/y.git#abc"
"#;
        assert_eq!(
            targets(&yarn_lock(classic)),
            vec!["npm:@babel/code-frame@7.12.11", "npm:lodash@4.17.21"]
        );
        assert_eq!(skipped(&yarn_lock(classic)), vec![("fromgit", NOT_PUBLIC)]);
        let berry = r#"__metadata:
  version: 8
  cacheKey: 10

"@types/node@npm:^20.0.0":
  version: 20.11.5
  resolution: "@types/node@npm:20.11.5"
  dependencies:
    undici-types: "npm:~5.26.4"
  checksum: 10/abc
  languageName: node
  linkType: hard

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."

"left-pad@patch:left-pad@npm%3A1.3.0#./p.patch":
  version: 1.3.0
  resolution: "left-pad@patch:left-pad@npm%3A1.3.0#./p.patch::version=1.3.0"

"fromgit@https://github.com/x/y.git":
  version: 1.0.0
  resolution: "fromgit@https://github.com/x/y.git#commit=abc"
"#;
        assert_eq!(targets(&yarn_lock(berry)), vec!["npm:@types/node@20.11.5"]);
        // The workspace and the patch are the project's own files.
        assert_eq!(skipped(&yarn_lock(berry)), vec![("fromgit", NOT_PUBLIC)]);
    }

    #[test]
    fn pnpm_lock_v5_v6_v9() {
        let v9 = r#"lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      lodash:
        specifier: ^4.17.21
        version: 4.17.21

packages:

  '@babel/core@7.24.0':
    resolution: {integrity: sha512-x}
    engines: {node: '>=6.9.0'}

  lodash@4.17.21:
    resolution: {integrity: sha512-y}

  fromgit@https://codeload.github.com/x/y/tar.gz/abc:
    resolution: {tarball: https://codeload.github.com/x/y/tar.gz/abc}

snapshots:

  '@babel/core@7.24.0(supports-color@8.1.1)':
    dependencies:
      debug: 4.3.4
"#;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("pnpm-lock.yaml"), v9).unwrap();
        let (packages, not_scanned) = read(dir.path(), false);
        assert_eq!(
            targets(&packages),
            vec!["npm:@babel/core@7.24.0", "npm:lodash@4.17.21"]
        );
        assert_eq!(skipped(&not_scanned), vec![("fromgit", NOT_A_NAME)]);
        let v6 = "packages:\n\n  /@babel/core@7.24.0(supports-color@8.1.1):\n    resolution: {integrity: x}\n    dev: false\n\n  /mocha@10.2.0:\n    resolution: {integrity: x}\n    dev: true\n";
        let got = pnpm_lock(v6);
        assert_eq!(
            targets(&got),
            vec!["npm:@babel/core@7.24.0", "npm:mocha@10.2.0"]
        );
        assert!(!got[0].dev && got[1].dev);
        let v5 = "packages:\n\n  /@scope/x/1.0.0:\n    dev: false\n\n  /react-dom/18.2.0_react@18.2.0:\n    dev: false\n";
        assert_eq!(
            targets(&pnpm_lock(v5)),
            vec!["npm:@scope/x@1.0.0", "npm:react-dom@18.2.0"]
        );
    }

    #[test]
    fn bun_lock_text_jsonc_workspaces_and_registries() {
        // The shape Bun writes: JSONC (comments and trailing commas), a
        // nested key for a transitive dependency, a workspace entry, a
        // non-default registry and a GitHub dependency.
        let text = r#"{
  // generated by bun
  "lockfileVersion": 1,
  "configVersion": 0,
  "workspaces": {
    "": {
      "name": "app",
      "dependencies": { "lodash": "^4.17.21", },
    },
    "packages/api": { "name": "api", "dependencies": { "zod": "^3.24.2", }, },
  },
  "packages": {
    "lodash": ["lodash@4.17.21", "", {}, "sha512-abc"],
    "zod": ["zod@3.24.2", "", { "dependencies": { "zod-mini": "1.0.0" } }, "sha512-def"],
    "api/zod-mini": ["zod-mini@1.0.0", "", {}, "sha512-ghi"],
    "api": ["api@workspace:packages/api"],
    "local": ["local@file:../local", {}],
    "linked": ["linked@link:../linked", {}],
    "fromgit": ["fromgit@github:user/repo", {}, "abc"],
    "tarball": ["tarball@https://example.com/p.tar.gz", {}],
    "internal": ["internal@1.0.0", "https://artifactory.example.com/npm/internal/-/internal-1.0.0.tgz", {}, "sha512-x"],
    "mirror": ["mirror@2.0.0", "https://registry.example.com/mirror/-/mirror-2.0.0.tgz", {}, "sha512-y"],
    /* the root package is not a dependency */
    "app": ["app@root:", {}],
  },
}
"#;
        let got = bun_lock(text);
        assert_eq!(
            targets(&got),
            vec!["npm:lodash@4.17.21", "npm:zod@3.24.2", "npm:zod-mini@1.0.0"]
        );
        // The workspace, file and link entries are the project's own files;
        // git, GitHub, tarball and off-registry entries cannot be scanned.
        assert_eq!(
            skipped(&got),
            vec![
                ("fromgit", NOT_PUBLIC),
                ("tarball", NOT_PUBLIC),
                ("internal", NOT_PUBLIC),
                ("mirror", NOT_PUBLIC),
            ]
        );
        // Comments inside a URL string and trailing commas are not mangled.
        let urls = r#"{"packages": {"a": ["a@1.0.0", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", {}, "sha512-//x"],}}"#;
        assert_eq!(targets(&bun_lock(urls)), vec!["npm:a@1.0.0"]);
        assert!(bun_lock("not json").is_empty());
    }

    #[test]
    fn pdm_lock_registry_groups_and_local_entries() {
        let text = r#"# This file is @generated by PDM.

[metadata]
groups = ["default", "dev"]
strategy = ["inherit_metadata", "static_urls"]
lock_version = "4.5.1"

[[package]]
name = "requests"
version = "2.32.3"
groups = ["default"]
files = [
    {url = "https://files.pythonhosted.org/packages/x/requests-2.32.3-py3-none-any.whl", hash = "sha256:a"},
]

[[package]]
name = "pytest"
version = "8.3.4"
groups = ["default", "dev"]
files = [
    {url = "https://files.pythonhosted.org/packages/y/pytest-8.3.4-py3-none-any.whl", hash = "sha256:b"},
]

[[package]]
name = "docs-tool"
version = "1.0.0"
groups = ["docs"]
files = [
    {file = "docs_tool-1.0.0-py3-none-any.whl", hash = "sha256:c"},
]

[[package]]
name = "mine"
version = "0.1.0"
path = "./packages/mine"

[[package]]
name = "editable"
version = "0.2.0"
editable = true
path = "./editable"

[[package]]
name = "fromgit"
version = "1.0.0"
git = "https://github.com/x/y.git"
ref = "abc"

[[package]]
name = "internal"
version = "2.0.0"
groups = ["default"]
files = [
    {url = "https://artifactory.example.com/pypi/internal-2.0.0-py3-none-any.whl", hash = "sha256:d"},
]
"#;
        let got = pdm_lock(text);
        assert_eq!(
            targets(&got),
            vec![
                "pypi:requests==2.32.3",
                "pypi:pytest==8.3.4",
                "pypi:docs-tool==1.0.0",
            ]
        );
        let dev: Vec<&str> = got
            .iter()
            .filter(|p| p.dev)
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(dev, ["docs-tool"]);
        // Local paths, editable installs, VCS entries and an artifact from
        // another index are listed as not from the public registry.
        assert_eq!(
            skipped(&got),
            vec![
                ("mine", NOT_PUBLIC),
                ("editable", NOT_PUBLIC),
                ("fromgit", NOT_PUBLIC),
                ("internal", NOT_PUBLIC),
            ]
        );
        assert!(pdm_lock("not toml").is_empty());
    }

    #[test]
    fn pylock_registry_files_indexes_and_local_sources() {
        // The PEP 751 shape: `[[packages]]` with a wheel array, an sdist, an
        // index and package markers. A lockfile version we do not know is
        // not read.
        let text = r#"lock-version = "1.0"
environments = ["sys_platform == 'linux'"]
requires-python = ">=3.10"
created-by = "pdm"

[[packages]]
name = "requests"
version = "2.32.3"
wheels = [
    {name = "requests-2.32.3-py3-none-any.whl", url = "https://files.pythonhosted.org/packages/x/requests-2.32.3-py3-none-any.whl", hashes = {sha256 = "a"}},
]

[[packages]]
name = "pytest"
version = "8.3.4"
marker = "python_version >= '3.10'"
index = "https://pypi.org/simple"
sdist = {name = "pytest-8.3.4.tar.gz", url = "https://files.pythonhosted.org/packages/y/pytest-8.3.4.tar.gz", hashes = {sha256 = "b"}}

[[packages]]
name = "internal"
version = "2.0.0"
index = "https://artifactory.example.com/pypi/simple"
wheels = [{name = "internal-2.0.0-py3-none-any.whl", url = "https://pypi.org/packages/internal-2.0.0-py3-none-any.whl"}]

[[packages]]
name = "mirror"
version = "1.0.0"
wheels = [{name = "mirror-1.0.0-py3-none-any.whl", url = "https://registry.example.com/mirror-1.0.0-py3-none-any.whl"}]

[[packages]]
name = "local-file"
version = "1.0.0"
wheels = [{name = "local_file-1.0.0-py3-none-any.whl", path = "wheels/local_file-1.0.0-py3-none-any.whl"}]

[[packages]]
name = "fromgit"
vcs = {type = "git", url = "https://github.com/x/y.git", commit-id = "abc"}

[[packages]]
name = "mine"
version = "0.1.0"
directory = {path = "./packages/mine"}

[[packages]]
name = "no-artifact"
version = "1.0.0"

[[packages]]
name = "no-version"
wheels = [{name = "no_version-1.0.0-py3-none-any.whl", url = "https://files.pythonhosted.org/packages/z/no_version-1.0.0-py3-none-any.whl"}]
"#;
        let got = pylock_lock(text, "pylock.toml");
        assert_eq!(
            targets(&got),
            vec!["pypi:requests==2.32.3", "pypi:pytest==8.3.4"]
        );
        assert_eq!(
            skipped(&got),
            vec![
                ("internal", NOT_PUBLIC),
                ("mirror", NOT_PUBLIC),
                ("local-file", NOT_PUBLIC),
                ("fromgit", NOT_PUBLIC),
                ("mine", NOT_PUBLIC),
                ("no-artifact", NOT_PUBLIC),
                ("no-version", NOT_PINNED),
            ]
        );
        assert!(pylock_lock("not toml", "pylock.toml").is_empty());
        // A major version we do not know, and a file without one, are unread.
        assert!(pylock_lock(
            "lock-version = \"2.0\"\n[[packages]]\nname = \"x\"\nversion = \"1.0.0\"\n",
            "pylock.toml",
        )
        .is_empty());
        assert!(pylock_lock(
            "[[packages]]\nname = \"x\"\nversion = \"1.0.0\"\n",
            "pylock.toml"
        )
        .is_empty());
    }

    #[test]
    fn read_files_reads_only_the_named_lockfiles() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("bun.lock"),
            r#"{"packages": {"a": ["a@1.0.0", "", {}, "sha512-x"]}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("pdm.lock"),
            "[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("pylock.toml"),
            "lock-version = \"1.0\"\n[[packages]]\nname = \"flask\"\nversion = \"3.1.0\"\n\
             wheels = [{name = \"flask-3.1.0-py3-none-any.whl\", url = \"https://files.pythonhosted.org/packages/f/flask-3.1.0-py3-none-any.whl\"}]\n",
        )
        .unwrap();
        // PEP 751 allows one lockfile per environment: `pylock.<name>.toml`.
        std::fs::write(
            dir.path().join("pylock.prod.toml"),
            "lock-version = \"1.0\"\n[[packages]]\nname = \"starlette\"\nversion = \"0.41.3\"\n\
             wheels = [{name = \"starlette-0.41.3-py3-none-any.whl\", url = \"https://files.pythonhosted.org/packages/s/starlette-0.41.3-py3-none-any.whl\"}]\n",
        )
        .unwrap();
        let (npm, _) = read_files(dir.path(), false, &["bun.lock"]);
        assert_eq!(targets(&npm), vec!["npm:a@1.0.0"]);
        let (npm, _) = read_files(dir.path(), false, &["package-lock.json"]);
        assert!(npm.is_empty());
        let (pypi, _) = read_files(dir.path(), false, &["pdm.lock"]);
        assert_eq!(targets(&pypi), vec!["pypi:requests==2.32.3"]);
        let (pypi, _) = read_files(dir.path(), false, &["pylock.toml"]);
        assert_eq!(targets(&pypi), vec!["pypi:flask==3.1.0"]);
        let (pypi, _) = read_files(dir.path(), false, &["pylock.prod.toml"]);
        assert_eq!(targets(&pypi), vec!["pypi:starlette==0.41.3"]);
        assert_eq!(pypi[0].source, "pylock.prod.toml");
        // `read` finds the fixed names and the named PEP 751 lockfiles, in
        // a stable order (fixed names first, then the named ones sorted).
        let (all, _) = read(dir.path(), false);
        assert_eq!(
            targets(&all),
            vec![
                "npm:a@1.0.0",
                "pypi:requests==2.32.3",
                "pypi:flask==3.1.0",
                "pypi:starlette==0.41.3"
            ]
        );
    }

    #[test]
    fn uv_and_cargo_locks_keep_registry_packages() {
        let uv = r#"version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "requests"
version = "2.32.3"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "fromgit"
version = "1.0.0"
source = { git = "https://github.com/x/y?rev=abc#abc" }
"#;
        let got = registry_toml_lock(uv, "pypi", "uv.lock");
        assert_eq!(targets(&got), vec!["pypi:requests==2.32.3"]);
        assert_eq!(skipped(&got), vec![("fromgit", NOT_PUBLIC)]);
        let cargo = r#"version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["serde"]

[[package]]
name = "serde"
version = "1.0.203"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[package]]
name = "fromgit"
version = "0.1.0"
source = "git+https://github.com/x/y#abc"
"#;
        let got = registry_toml_lock(cargo, "crates", "Cargo.lock");
        assert_eq!(targets(&got), vec!["crates:serde@1.0.203"]);
        assert_eq!(skipped(&got), vec![("fromgit", NOT_PUBLIC)]);
    }

    #[test]
    fn python_locks() {
        let poetry = "[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\n\n\
                      [[package]]\nname = \"mine\"\nversion = \"0.1.0\"\n[package.source]\ntype = \"git\"\nurl = \"x\"\n";
        assert_eq!(targets(&poetry_lock(poetry)), vec!["pypi:requests==2.32.3"]);
        assert_eq!(skipped(&poetry_lock(poetry)), vec![("mine", NOT_PUBLIC)]);
        let pipfile = r#"{"default": {"flask": {"version": "==3.1.0"}, "app": {"editable": true, "path": "."},
            "fromgit": {"git": "https://github.com/x/y.git", "ref": "abc"}}, "develop": {"pytest": {"version": "==8.0.0"}}}"#;
        let got = pipfile_lock(pipfile);
        assert_eq!(
            targets(&got),
            vec!["pypi:flask==3.1.0", "pypi:pytest==8.0.0"]
        );
        assert!(got.last().unwrap().dev);
        assert_eq!(skipped(&got), vec![("fromgit", NOT_PUBLIC)]);
        let req = "requests==2.31.0 ; python_version >= '3.8'\nflask>=2\nuvicorn[standard]==0.30.0 \\\n  --hash=sha256:x\n# c==1\n";
        let got = requirements(req);
        assert_eq!(
            targets(&got),
            vec!["pypi:requests==2.31.0", "pypi:uvicorn==0.30.0"]
        );
        assert_eq!(skipped(&got), vec![("flask", NOT_PINNED)]);
    }

    #[test]
    fn read_dedups_skips_dev_and_bad_names() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package-lock.json"),
            r#"{"packages": {"node_modules/a": {"version": "1.0.0"}, "node_modules/x/node_modules/a": {"version": "1.0.0"},
                "node_modules/d": {"version": "1.0.0", "dev": true}, "node_modules/bad name": {"version": "1.0.0"}}}"#,
        )
        .unwrap();
        let (packages, not_scanned) = read(dir.path(), false);
        assert_eq!(targets(&packages), vec!["npm:a@1.0.0"]);
        assert_eq!(skipped(&not_scanned), vec![("bad name", NOT_A_NAME)]);
        assert_eq!(read(dir.path(), true).0.len(), 2);
    }
}
