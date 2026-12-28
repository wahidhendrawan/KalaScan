//! The CLI subcommands other than `serve`: `scan`, `user`, `sbom`, `import`,
//! `deps`, `installed`, `agent`, `diff`, `rules`, and the text report.

use crate::*;
use cli::{AuditAction, UserAction};
use std::sync::Arc;

pub(crate) fn run_user_command(action: UserAction) -> anyhow::Result<()> {
    db::init_db()?;
    match action {
        UserAction::Add { name, role } => {
            let role = auth::Role::parse(&role).ok_or_else(|| {
                anyhow::anyhow!("Invalid role '{}'; use viewer, operator or admin", role)
            })?;
            match auth::create_user(&name, role) {
                Ok(token) => {
                    auth::audit("cli", "user.add", Some(&name), None);
                    println!(
                        "User '{}' created ({}).\n\nToken (store it now; it is not shown again):\n\n  {}",
                        name,
                        role.as_str(),
                        token
                    );
                }
                Err(e) => anyhow::bail!("Failed to create user '{}': {}", name, e),
            }
        }
        UserAction::List => {
            let users = auth::list_users()?;
            if users.is_empty() {
                println!("No users yet. Create one with: kalascan user add <name> --role operator");
                return Ok(());
            }
            for u in users {
                println!(
                    "{:8} {} (created {}, last used {})",
                    u.role,
                    u.name,
                    u.created_at,
                    u.last_used_at.as_deref().unwrap_or("never")
                );
            }
        }
        UserAction::Remove { name } => {
            if auth::remove_user(&name)? {
                auth::audit("cli", "user.remove", Some(&name), None);
                println!("User '{}' removed", name);
                if !auth::any_users() {
                    // Easy to miss when revoking a leaked token: the next
                    // start of a loopback server finds no auth configured.
                    eprintln!(
                        "No users left. A running server keeps refusing requests without a \
                         valid token; after a restart a loopback server runs without auth \
                         unless KALASCAN_TOKEN is set or a user is added"
                    );
                }
            } else {
                eprintln!("User '{}' not found", name);
                std::process::exit(2);
            }
        }
    }
    Ok(())
}

/// `kalascan campaigns`: correlate completed scans in the history database.
pub(crate) fn run_campaigns_command(
    limit: u32,
    min_shared: usize,
    format: &str,
) -> anyhow::Result<()> {
    let format_lower = format.to_lowercase();
    if !matches!(format_lower.as_str(), "text" | "json") {
        anyhow::bail!("format must be one of: text, json");
    }
    db::init_db()?;
    let report = campaign::build_campaigns_from_db(limit, min_shared)?;
    if format_lower == "json" {
        println!("{}", campaign::to_json(&report)?);
    } else {
        print!("{}", campaign::format_text(&report));
    }
    Ok(())
}

/// `kalascan audit verify`: recompute the audit hash chain and exit 1 when a
/// row no longer verifies (the existing audit rows are never modified).
pub(crate) fn run_audit_command(action: AuditAction) -> anyhow::Result<()> {
    match action {
        AuditAction::Verify => {
            db::init_db()?;
            let status = db::verify_audit_chain()?;
            println!("{}", status.summary());
            if let Some(head) = &status.head_hash {
                println!("head hash: {}", head);
            }
            if !status.ok {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

pub(crate) fn run_sbom_command(
    path: &std::path::Path,
    output: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    if !path.is_dir() {
        anyhow::bail!("{} is not a directory", path.display());
    }
    let packages = cve::sbom_packages(path);
    let sbom = export::export_cyclonedx(&packages, path);
    match output {
        Some(out) => {
            std::fs::write(out, &sbom)?;
            println!(
                "SBOM written to {} ({} components)",
                out.display(),
                packages.len()
            );
        }
        None => println!("{}", sbom),
    }
    Ok(())
}

/// `kalascan import`: normalize another scanner's report.
pub(crate) fn run_import_command(
    file: &std::path::Path,
    format: &str,
    output: Option<&std::path::Path>,
    fail_on: Option<&str>,
) -> anyhow::Result<()> {
    let imported = import::import(file)?;
    if imported.truncated {
        eprintln!(
            "warning: stopped at {} findings; the rest of {} was not imported",
            import::MAX_FINDINGS,
            file.display()
        );
    }
    let content = match format {
        "json" => import::format_json(&imported, file),
        "sarif" => import::format_sarif(&imported),
        _ => import::format_text(&imported, file),
    };
    match output {
        Some(out) => {
            std::fs::write(out, &content)?;
            println!("Report successfully saved to: {:?}", out);
        }
        None => println!("{}", content),
    }
    if let Some(threshold) = fail_on {
        let limit = import::rank(threshold);
        // Findings past the cap were never read, so they cannot pass the gate.
        if imported.truncated
            || imported
                .findings
                .iter()
                .any(|f| import::rank(f.severity) <= limit)
        {
            eprintln!(
                "Finding at or above '{}' severity, or the report was too large to check",
                threshold
            );
            std::process::exit(1);
        }
    }
    Ok(())
}

/// Critical findings and chains of a result, for one-line summaries.
pub(crate) fn strong_findings(r: &ScanResult) -> Vec<String> {
    let mut names: Vec<String> = r
        .rule_matches
        .iter()
        .filter(|m| {
            m.severity == "critical" || m.matched_pattern.starts_with(correlate::CHAIN_PREFIX)
        })
        .map(|m| m.matched_pattern.clone())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// What `kalascan deps` reports for one package, and what its cache keeps.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct DepResult {
    risk_score: u8,
    critical: Vec<String>,
}

/// Results of earlier `kalascan deps` runs: a published `name@version`
/// never changes, so its scan need not be repeated. One file per KalaScan
/// and ruleset version: new rules must look at every package again.
/// `KALASCAN_CACHE_DIR`, else `~/.cache/kalascan`.
fn deps_cache_path() -> Option<std::path::PathBuf> {
    let dir = std::env::var_os("KALASCAN_CACHE_DIR")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
            Some(std::path::PathBuf::from(home).join(".cache/kalascan"))
        })?;
    Some(dir.join(format!(
        "deps-{}-{}.json",
        env!("CARGO_PKG_VERSION"),
        scanner::RULESET_VERSION
    )))
}

/// The lockfile entries that are not scanned, counted per lockfile and
/// reason: `2 package-lock.json: not from the public registry; 1
/// requirements.txt: no pinned version`.
fn skipped_summary(skipped: &[lockfile::Locked]) -> String {
    let mut counts = std::collections::BTreeMap::new();
    for p in skipped {
        *counts
            .entry((p.source.as_str(), p.skipped.unwrap_or_default()))
            .or_insert(0usize) += 1;
    }
    let counts = counts
        .iter()
        .map(|((source, reason), n)| format!("{n} {source}: {reason}"));
    counts.collect::<Vec<_>>().join("; ")
}

/// `kalascan deps`: download and scan every package a lockfile pins.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_deps_command(
    path: &std::path::Path,
    format: &str,
    include_dev: bool,
    min_risk: u8,
    fail_on_risk: Option<u8>,
    allow_skipped: bool,
    jobs: usize,
    max: usize,
    no_cache: bool,
    base_ref: Option<&str>,
) -> anyhow::Result<()> {
    let (mut locked, mut skipped) = lockfile::read(path, include_dev);
    if locked.is_empty() && !skipped.is_empty() {
        anyhow::bail!(
            "none of the {} lockfile entries in {} can be scanned ({})",
            skipped.len(),
            path.display(),
            skipped_summary(&skipped)
        );
    }
    if locked.is_empty() {
        // A binary `bun.lockb` pins packages the guard does not read; name it
        // rather than say there is no lockfile at all.
        let bun_lockb = if path.join("bun.lockb").is_file() {
            "; bun.lockb is Bun's binary lockfile and is not read: run `bun install \
             --save-text-lockfile --frozen-lockfile --lockfile-only` (or `bun pm migrate`) \
             to write bun.lock"
        } else {
            ""
        };
        anyhow::bail!(
            "no package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, bun.lock, \
             poetry.lock, Pipfile.lock, uv.lock, pdm.lock, pylock.toml or pylock.<name>.toml, \
             pinned requirements.txt or Cargo.lock in {}{bun_lockb}",
            path.display()
        );
    }
    if let Some(git_ref) = base_ref {
        let before = lockfile::pinned_at(path, git_ref)?;
        let all = locked.len();
        let new = |p: &lockfile::Locked| {
            !before.contains(&(p.ecosystem, p.name.clone(), p.version.clone()))
        };
        locked.retain(new);
        // An entry the base could not scan either is not this change's.
        skipped.retain(new);
        eprintln!(
            "{} of {all} locked packages are new since {git_ref}",
            locked.len()
        );
        if locked.is_empty() && skipped.is_empty() {
            return Ok(());
        }
    }
    if !skipped.is_empty() {
        eprintln!(
            "{} lockfile entries not scanned ({})",
            skipped.len(),
            skipped_summary(&skipped)
        );
    }
    let past_max = locked.len().saturating_sub(max);
    if past_max > 0 {
        eprintln!(
            "{} packages locked; scanning the first {} (--max)",
            locked.len(),
            max
        );
    }

    let cache_path = deps_cache_path().filter(|_| !no_cache);
    // An unreadable or damaged cache is an empty one.
    let mut cache: std::collections::BTreeMap<String, DepResult> = cache_path
        .as_ref()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();

    let permits = Arc::new(tokio::sync::Semaphore::new(jobs.max(1)));
    let mut tasks = tokio::task::JoinSet::new();
    let mut rows = Vec::new();
    for pkg in locked.into_iter().take(max) {
        if let Some(known) = cache.get(&pkg.target()) {
            rows.push((pkg, known.clone()));
            continue;
        }
        let permits = permits.clone();
        tasks.spawn(async move {
            let _permit = permits.acquire_owned().await;
            let mut req: ScanRequest = serde_json::from_value(serde_json::json!({
                "repo_url": pkg.target(),
                "check_cve": false,
            }))
            .expect("static request");
            req.third_party = true;
            (pkg, execute_scan(req).await)
        });
    }
    eprintln!(
        "Scanning {} locked packages ({} from the cache)...",
        tasks.len(),
        rows.len()
    );
    let (scanned, mut failed) = (tasks.len(), 0);
    while let Some(joined) = tasks.join_next().await {
        let (pkg, result) = joined?;
        match result {
            Ok(r) => {
                let result = DepResult {
                    risk_score: r.risk_score,
                    critical: strong_findings(&r),
                };
                cache.insert(pkg.target(), result.clone());
                rows.push((pkg, result));
            }
            Err(e) => {
                failed += 1;
                eprintln!("  failed {}: {}", export::inert(&pkg.target()), e);
            }
        }
    }
    if let Some(path) = cache_path.filter(|_| scanned > failed) {
        // Best effort: a read-only home must not fail the audit.
        let saved = path
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|_| std::fs::write(&path, serde_json::to_vec(&cache)?));
        if let Err(e) = saved {
            eprintln!("  cache not saved to {}: {}", path.display(), e);
        }
    }
    rows.sort_by(|a, b| b.1.risk_score.cmp(&a.1.risk_score).then(a.0.cmp(&b.0)));

    let shown: Vec<_> = rows
        .iter()
        .filter(|(_, r)| r.risk_score >= min_risk)
        .collect();
    if format == "json" {
        // A skipped entry has the keys of a scanned one, so a consumer that
        // lists `.package` keeps working; its `risk_score` is null (there is
        // none, and 0 would read as clean) and `skipped` gives the reason.
        // An entry without a version (`flask>=2`) is `pypi:flask`.
        let not_scanned = skipped.iter().map(|p| {
            serde_json::json!({
                "package": p.target().trim_end_matches(['@', '=']),
                "source": p.source,
                "dev": p.dev,
                "risk_score": null,
                "critical": [],
                "skipped": p.skipped,
            })
        });
        let out: Vec<_> = shown
            .iter()
            .map(|(p, r)| {
                serde_json::json!({
                    "package": p.target(),
                    "source": p.source,
                    "dev": p.dev,
                    "risk_score": r.risk_score,
                    "critical": r.critical,
                })
            })
            .chain(not_scanned)
            .collect();
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("{:>4}  {:<56} CRITICAL FINDINGS", "RISK", "PACKAGE");
        for (p, r) in &shown {
            println!(
                "{:>4}  {:<56} {}",
                r.risk_score,
                export::inert(&p.target()),
                r.critical.join(", ")
            );
        }
        eprintln!(
            "{} scanned, {} failed, {} skipped",
            rows.len(),
            failed,
            skipped.len()
        );
    }
    if let Some(threshold) = fail_on_risk {
        // Fail closed: a package that was not scanned is not a pass.
        let skipped = if allow_skipped { 0 } else { skipped.len() };
        if failed > 0 || past_max > 0 || skipped > 0 {
            eprintln!(
                "{} package(s) failed to scan, {} were past --max and {} lockfile entries were \
                 skipped (--allow-skipped accepts those); failing the gate",
                failed, past_max, skipped
            );
            std::process::exit(1);
        }
        if rows.iter().any(|(_, r)| r.risk_score >= threshold) {
            std::process::exit(1);
        }
    }
    Ok(())
}

pub(crate) async fn run_installed_command(
    format: &str,
    min_risk: u8,
    fail_on_risk: Option<u8>,
    jobs: usize,
) -> anyhow::Result<()> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| anyhow::anyhow!("cannot locate the home directory"))?;
    let home = std::path::Path::new(&home);
    let mut found = installed::discover(home);
    // MCP and hook configs are single files: each is scanned in a folder of
    // its own, kept alive until the scans finish.
    let mut folders = Vec::new();
    for cfg in installed::agent_configs(home) {
        let Some(text) = installed::agent_config_text(&cfg.path) else {
            continue;
        };
        let dir = tempfile::tempdir()?;
        let file = dir.path().join(cfg.as_file);
        std::fs::create_dir_all(file.parent().unwrap_or(dir.path()))?;
        std::fs::write(&file, text)?;
        found.push(installed::Installed {
            app: cfg.app,
            name: format!(
                "~/{}",
                cfg.path.strip_prefix(home).unwrap_or(&cfg.path).display()
            ),
            path: dir.path().to_path_buf(),
        });
        folders.push(dir);
    }
    eprintln!(
        "Scanning {} installed extensions and agent configs...",
        found.len()
    );

    let permits = Arc::new(tokio::sync::Semaphore::new(jobs.max(1)));
    let mut tasks = tokio::task::JoinSet::new();
    for ext in found {
        let permits = permits.clone();
        tasks.spawn(async move {
            let _permit = permits.acquire_owned().await;
            // Offline and in place: no OSV calls, nothing copied or executed.
            let mut req: ScanRequest = serde_json::from_value(serde_json::json!({
                "repo_url": ext.path.to_string_lossy(),
                "check_cve": false,
            }))
            .expect("static request");
            req.third_party = true;
            (ext, execute_scan(req).await)
        });
    }
    let mut rows = Vec::new();
    let mut failed = 0;
    while let Some(joined) = tasks.join_next().await {
        let (ext, result) = joined?;
        match result {
            Ok(r) => rows.push((ext, r)),
            Err(e) => {
                failed += 1;
                eprintln!("  failed {}: {}", ext.path.display(), e);
            }
        }
    }
    rows.sort_by(|a, b| {
        b.1.risk_score
            .cmp(&a.1.risk_score)
            .then(a.0.name.cmp(&b.0.name))
    });

    let strong = strong_findings;
    let shown: Vec<_> = rows
        .iter()
        .filter(|(_, r)| r.risk_score >= min_risk)
        .collect();
    if format == "json" {
        let out: Vec<_> = shown
            .iter()
            .map(|(ext, r)| {
                serde_json::json!({
                    "app": ext.app,
                    "extension": ext.name,
                    "path": ext.path,
                    "risk_score": r.risk_score,
                    "critical": strong(r),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "{:>4}  {:<16} {:<48} CRITICAL FINDINGS",
            "RISK", "APP", "EXTENSION"
        );
        for (ext, r) in &shown {
            println!(
                "{:>4}  {:<16} {:<48} {}",
                r.risk_score,
                ext.app,
                ext.name,
                strong(r).join(", ")
            );
        }
    }
    if let Some(threshold) = fail_on_risk {
        // Fail closed: an extension that could not be scanned is not a pass.
        if failed > 0 {
            eprintln!("{} extension(s) failed to scan; failing the gate", failed);
            std::process::exit(1);
        }
        if rows.iter().any(|(_, r)| r.risk_score >= threshold) {
            std::process::exit(1);
        }
    }
    Ok(())
}

/// `kalascan agent`: audit the AI-agent supply chain of a directory. Runs the
/// same scan and keeps the findings on the agent surface, then adds the MCP,
/// tool-descriptor and permission checks of `agent_audit`.
pub(crate) async fn run_agent_command(
    path: &std::path::Path,
    format: &str,
    fail_on_risk: Option<u8>,
) -> anyhow::Result<()> {
    if !path.is_dir() {
        anyhow::bail!("{} is not a directory", path.display());
    }
    let req: ScanRequest = serde_json::from_value(serde_json::json!({
        "repo_url": path.to_string_lossy(),
        "check_cve": false,
    }))?;
    let scan = execute_scan(req).await?;
    let report = crate::agent_audit::audit(path, &scan.rule_matches);
    if format == "json" {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", agent_report_text(&report));
    }
    if let Some(threshold) = fail_on_risk {
        if report.risk_score >= threshold {
            eprintln!(
                "kalascan agent: risk {} is at or above {}; failing the gate",
                report.risk_score, threshold
            );
            std::process::exit(1);
        }
    }
    Ok(())
}

/// The text report of `kalascan agent`.
fn agent_report_text(report: &crate::agent_audit::AuditReport) -> String {
    use std::fmt::Write as _;
    let cut = |text: &str, max: usize| crate::scanner::truncate_on_char(text, max);
    let mut out = String::new();
    let _ = writeln!(out, "AI agent audit: {}", report.root);
    let _ = writeln!(out, "Ruleset: {}", report.ruleset);
    let parts: Vec<String> = report
        .score_breakdown
        .parts
        .iter()
        .map(|p| format!("{} {}", p.name, p.points))
        .collect();
    let _ = write!(out, "Risk: {} ({})", report.risk_score, report.risk_level);
    if !parts.is_empty() {
        let _ = write!(out, "   [{}]", parts.join(" + "));
    }
    out.push('\n');
    let _ = writeln!(
        out,
        "Agent files: {}  MCP servers: {}  Tool descriptors: {}  Permission grants: {}  Findings: {}",
        report.summary.files,
        report.summary.mcp_servers,
        report.summary.tools,
        report.summary.permission_grants,
        report.summary.findings
    );
    if !report.mcp_servers.is_empty() {
        out.push_str("\nMCP SERVERS\n");
        let _ = writeln!(
            out,
            "  {:<24} {:<8} {:<30} {:<7} CONFIG",
            "NAME", "TRANSPORT", "PACKAGE", "PINNED"
        );
        for s in &report.mcp_servers {
            let package = s.package.as_deref().unwrap_or(if s.url.is_some() {
                "(remote)"
            } else {
                "(local)"
            });
            let pinned = match s.pinned {
                Some(true) => "yes",
                Some(false) => "NO",
                None => "-",
            };
            let _ = writeln!(
                out,
                "  {:<24} {:<8} {:<30} {:<7} {}",
                cut(&s.name, 24),
                s.transport,
                cut(package, 30),
                pinned,
                s.file
            );
            for signal in &s.signals {
                let _ = writeln!(out, "    ! {signal}");
            }
        }
    }
    if !report.tools.is_empty() {
        out.push_str("\nTOOL DESCRIPTORS\n");
        let _ = writeln!(out, "  {:<26} {:<30} SIGNALS", "TOOL", "LOCATION");
        for t in &report.tools {
            let at = format!("{}:{}", t.file, t.line);
            let signals = if t.signals.is_empty() {
                "ok".to_string()
            } else {
                t.signals.join("; ")
            };
            let _ = writeln!(
                out,
                "  {:<26} {:<30} {}",
                cut(&t.name, 26),
                cut(&at, 30),
                signals
            );
        }
    }
    if !report.permissions.is_empty() {
        out.push_str("\nPERMISSION GRANTS\n");
        let _ = writeln!(
            out,
            "  {:<14} {:<40} {:<30} SIGNAL",
            "KIND", "VALUE", "FILE"
        );
        for g in &report.permissions {
            let value = match g.subject.as_deref() {
                Some(subject) => format!("{subject}: {}", g.value),
                None => g.value.clone(),
            };
            let _ = writeln!(
                out,
                "  {:<14} {:<40} {:<30} {}",
                g.kind,
                cut(&value, 40),
                cut(&g.file, 30),
                g.finding.as_deref().unwrap_or("")
            );
        }
    }
    if !report.findings.is_empty() {
        out.push_str("\nFINDINGS\n");
        for f in &report.findings {
            let _ = writeln!(
                out,
                "  {:<8} {}:{}  {}\n           {}",
                f.finding.severity.to_uppercase(),
                f.finding.file_path,
                f.finding.line_number,
                f.finding.matched_pattern,
                crate::export::inert(&f.finding.context)
            );
        }
    }
    out
}

/// PDM's verb and its index: `pdm -p dir install` has project flags before it.
fn pdm_verb(args: &[&str]) -> Option<(usize, &'static str)> {
    const VERBS: &[&str] = &[
        "add",
        "build",
        "cache",
        "completion",
        "config",
        "export",
        "fix",
        "import",
        "info",
        "init",
        "install",
        "list",
        "lock",
        "outdated",
        "plugin",
        "publish",
        "python",
        "remove",
        "run",
        "search",
        "self",
        "show",
        "sync",
        "update",
        "venv",
    ];
    let mut skip = false;
    for (i, arg) in args.iter().enumerate() {
        if skip {
            skip = false;
            continue;
        }
        if ["-p", "--project", "-L", "--lockfile"].contains(arg) {
            skip = true;
            continue;
        }
        if let Some(verb) = VERBS.iter().copied().find(|v| v == arg) {
            return Some((i, verb));
        }
    }
    None
}

/// The lockfile a PDM command names with `-L` / `--lockfile` or in
/// `PDM_LOCKFILE`, which PDM reads instead of `pdm.lock`.
fn pdm_custom_lockfile(args: &[&str]) -> Option<String> {
    let mut named = None;
    let mut iter = args.iter().copied();
    while let Some(arg) = iter.next() {
        if arg == "-L" || arg == "--lockfile" {
            named = iter.next().map(str::to_string);
        } else if let Some(value) = arg.strip_prefix("--lockfile=") {
            named = Some(value.to_string());
        } else if let Some(value) = arg.strip_prefix("-L").filter(|v| !v.is_empty()) {
            named = Some(value.to_string());
        }
    }
    named.or_else(|| {
        std::env::var("PDM_LOCKFILE")
            .ok()
            .filter(|value| !value.is_empty())
    })
}

/// `pdm add` package arguments: the flags whose value is not one of them are
/// known, so `-G dev` and `-S static_urls` do not become package names.
fn pdm_positionals<'a>(args: &'a [&'a str]) -> Vec<&'a str> {
    const VALUE_FLAGS: &[&str] = &[
        "-G",
        "--group",
        "-L",
        "--lockfile",
        "-p",
        "--project",
        "-S",
        "--strategy",
        "--exclude-newer",
        "--override",
        "-o",
        "--output",
        "--python",
        "--platform",
        "--implementation",
        "--abi",
        "--venv",
        "--config-setting",
        "-C",
    ];
    let mut out = Vec::new();
    let mut skip = false;
    for arg in args {
        if skip {
            skip = false;
        } else if VALUE_FLAGS.contains(arg) {
            skip = true;
        } else if !arg.starts_with('-') || *arg == "-" {
            out.push(*arg);
        }
    }
    out
}

/// What an install command would fetch, as scan targets, or `None` when the
/// command installs nothing (`npm test`). An empty list means "whatever the
/// command installs nothing (`npm test`). An empty list means "whatever the
/// lockfile says" (`npm ci`, a bare `npm install`). Fails closed: a spec it
/// cannot scan (alias, git, URL, path) or a command that installs something
/// it cannot name (`npm update`, `npx`) is an error, so the guard refuses.
/// For npm the guard then scans the whole tree the install adds
/// (`npm_tree`); for the others the named packages, and a range
/// (`lodash@^4`) scans the latest version.
fn install_targets(command: &[String]) -> anyhow::Result<Option<Vec<String>>> {
    let prog = std::path::Path::new(command.first().map_or("", String::as_str))
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let prog = prog.trim_end_matches(".exe").trim_end_matches(".cmd");
    let args: Vec<&str> = command.iter().skip(1).map(String::as_str).collect();
    // Flags whose value is the next argument, not a package.
    const VALUE_FLAGS: &[&str] = &[
        "--registry",
        "--prefix",
        "--workspace",
        "-w",
        "--tag",
        "--cache",
        "--userconfig",
        "--filter",
        "--dir",
        "-C",
        "-c",
        "--constraint",
        "-i",
        "--index-url",
        "--extra-index-url",
        "-t",
        "--target",
        "--root",
        "-f",
        "--find-links",
        "--platform",
        "--python-version",
        "--python",
        "-p",
        "--group",
        "-r",
        "--requirement",
    ];
    let positional = |from: usize| -> Vec<&str> {
        let mut out = Vec::new();
        let mut skip = false;
        for a in &args[from..] {
            if skip {
                skip = false;
            } else if VALUE_FLAGS.contains(a) {
                skip = true;
            } else if !a.starts_with('-') {
                out.push(*a);
            }
        }
        out
    };
    let verb_at = |verbs: &[&str]| args.iter().position(|a| verbs.contains(a));

    let refuse = || {
        anyhow::anyhow!(
            "kalascan guard cannot tell what `{}` installs, so it is not running it; \
             run it without `kalascan guard --` to install anyway",
            command.join(" ")
        )
    };
    // Every named spec must map to a scan target: one that does not
    // (`x@npm:y`, git, URL, path) would install unscanned.
    let all = |specs: Vec<&str>, map: fn(&str) -> Option<String>| -> anyhow::Result<Vec<String>> {
        specs
            .into_iter()
            .map(|s| map(s).ok_or_else(refuse))
            .collect()
    };

    match prog {
        "npm" | "pnpm" | "yarn" | "bun" => {
            // Install from the lockfile.
            if args.is_empty() && prog != "npm" {
                return Ok(Some(Vec::new()));
            }
            if verb_at(&["install-test", "it", "install-ci-test", "cit"]).is_some() {
                return Ok(Some(Vec::new()));
            }
            // Fetch or run packages the guard cannot name.
            const FETCHES: &[&str] = &[
                "update", "upgrade", "up", "exec", "x", "dlx", "create", "init", "link",
                "rebuild", "import",
            ];
            if args.first().is_some_and(|a| FETCHES.contains(a)) {
                return Err(refuse());
            }
            let Some(at) = verb_at(&["install", "i", "add", "ci"]) else {
                // `npm test`, `npm run x`, `yarn build`: a script, nothing fetched.
                return Ok(None);
            };
            Ok(Some(all(positional(at + 1), npm_target)?))
        }
        "pip" | "pip3" | "uv" | "python" | "python3" => {
            if prog == "uv" && args.first().is_some_and(|a| ["sync", "run"].contains(a)) {
                return Ok(Some(Vec::new())); // installs what uv.lock pins
            }
            // The first verb decides (`pip install wheel` installs `wheel`).
            // `pip download` / `pip wheel` build sdists, which runs setup.py.
            let Some(at) = verb_at(&["install", "add", "download", "wheel", "sync"]) else {
                return Ok(None);
            };
            if !["install", "add"].contains(&args[at]) {
                return Err(refuse());
            }
            let mut targets = all(positional(at + 1), pypi_target)?;
            // -r / --requirement files: one spec per line.
            for (i, a) in args.iter().enumerate() {
                let file = match *a {
                    "-r" | "--requirement" => args.get(i + 1).copied(),
                    _ => a.strip_prefix("--requirement="),
                };
                if let Some(file) = file {
                    let text = std::fs::read_to_string(file)
                        .map_err(|e| anyhow::anyhow!("cannot read {}: {}", file, e))?;
                    // PEP 751: `pip install -r pylock.toml` installs what the
                    // lockfile pins, so audit those entries directly.
                    if lockfile::is_pylock(file, &text) {
                        let entries = lockfile::parse(file, &text);
                        if entries.is_empty() {
                            return Err(anyhow::anyhow!(
                                "kalascan guard cannot audit the pylock file {file}: it holds no \
                                 packages it can read (lock-version must be 1.x); run the command \
                                 without `kalascan guard --` to install anyway"
                            ));
                        }
                        let skipped: Vec<_> = entries
                            .iter()
                            .filter(|p| p.skipped.is_some())
                            .cloned()
                            .collect();
                        if !skipped.is_empty() {
                            return Err(anyhow::anyhow!(
                                "kalascan guard cannot scan {} of the packages in {file} ({}); \
                                 run the command without `kalascan guard --` to install anyway",
                                skipped.len(),
                                skipped_summary(&skipped)
                            ));
                        }
                        targets.extend(
                            entries
                                .iter()
                                .filter(|p| p.skipped.is_none())
                                .map(|p| p.target()),
                        );
                        continue;
                    }
                    let lines: Vec<&str> = text
                        .lines()
                        .map(|l| l.split('#').next().unwrap_or("").trim())
                        .filter(|l| !l.is_empty())
                        .collect();
                    // `-e .`, `--index-url`, a nested `-r`: not scannable here.
                    if lines.iter().any(|l| l.starts_with('-')) {
                        return Err(refuse());
                    }
                    targets.extend(all(lines, pypi_target)?);
                }
            }
            Ok(Some(targets))
        }
        "pdm" => {
            // PDM's install commands: `pdm install` / `pdm sync` read the
            // lockfile (`pdm.lock`, or `pylock.toml` when the project uses the
            // PEP 751 format); `pdm add` resolves and installs the packages it
            // names; `pdm update` re-resolves what the guard cannot name.
            let Some((at, verb)) = pdm_verb(&args) else {
                return Ok(None);
            };
            match verb {
                "install" | "sync" => {
                    // `install --plugins` installs PDM plugins outside any
                    // lockfile. A lockfile named with `-L` / `PDM_LOCKFILE`
                    // is checked by `locked_install`, which audits a PEP 751
                    // `pylock.<name>.toml` and refuses any other name.
                    if verb == "install" && args.contains(&"--plugins") {
                        return Err(anyhow::anyhow!(
                            "kalascan guard cannot audit `{}`: `--plugins` installs PDM plugins \
                             outside the lockfile; run the command without `kalascan guard --` \
                             to install anyway",
                            command.join(" ")
                        ));
                    }
                    Ok(Some(Vec::new()))
                }
                "add" => Ok(Some(all(pdm_positionals(&args[at + 1..]), pypi_target)?)),
                "update" | "self" | "plugin" => Err(refuse()),
                "python" if args.iter().skip(at + 1).any(|a| *a == "install") => Err(refuse()),
                // `pdm lock`, `pdm export`, `pdm run`, `pdm remove`, `pdm
                // build`, `pdm venv create`, `pdm info` …: no package
                // install the guard is meant to stand in front of.
                _ => Ok(None),
            }
        }
        "code" | "code-insiders" | "cursor" | "windsurf" | "codium" => {
            let ids: Vec<String> = args
                .windows(2)
                .filter(|w| w[0] == "--install-extension")
                .map(|w| w[1].to_string())
                .collect();
            Ok(Some(ids).filter(|ids| !ids.is_empty()))
        }
        _ => anyhow::bail!(
            "kalascan guard knows npm, pnpm, yarn, bun, pip, uv, pdm and code / cursor / windsurf, not `{}`",
            prog
        ),
    }
}

/// For `npm install <specs>`: every package the install would add, at the
/// exact version npm picks, dependencies of dependencies included. npm
/// resolves the tree in a scratch copy of the project with
/// `--package-lock-only --ignore-scripts`, which downloads metadata and runs
/// nothing; packages the current lockfile already pins are left out. `None`
/// for other commands and for global installs, which have no lockfile.
/// shortcut: npm and pip (`pip_tree`) only; pnpm, yarn, bun and uv installs
/// still scan the named packages.
async fn npm_tree(command: &[String]) -> anyhow::Result<Option<Vec<String>>> {
    let prog = std::path::Path::new(command.first().map_or("", String::as_str))
        .file_stem()
        .map(|n| n.to_string_lossy().to_ascii_lowercase());
    let args = &command[1.min(command.len())..];
    if prog.as_deref() != Some("npm") || args.iter().any(|a| a == "-g" || a == "--global") {
        return Ok(None);
    }
    let scratch = tempfile::tempdir()?;
    for file in ["package.json", "package-lock.json", ".npmrc"] {
        if std::path::Path::new(file).is_file() {
            std::fs::copy(file, scratch.path().join(file))?;
        }
    }
    if !scratch.path().join("package.json").exists() {
        std::fs::write(scratch.path().join("package.json"), "{}")?;
    }
    let out = tokio::process::Command::new(&command[0])
        .args(args)
        .args([
            "--package-lock-only",
            "--ignore-scripts",
            "--no-audit",
            "--no-fund",
        ])
        .current_dir(scratch.path())
        .output()
        .await?;
    if !out.status.success() {
        anyhow::bail!(
            "kalascan guard could not resolve what `{}` installs (npm: {}); \
             run it without `kalascan guard --` to install anyway",
            command.join(" "),
            String::from_utf8_lossy(&out.stderr)
                .lines()
                .last()
                .unwrap_or("failed")
        );
    }
    let resolved = std::fs::read_to_string(scratch.path().join("package-lock.json"))?;
    tree_additions(&resolved, std::path::Path::new(".")).map(Some)
}

/// The scan targets of the entries in a resolved `package-lock.json` that
/// the lockfiles in `dir` do not pin yet. An addition that cannot be scanned
/// is an error: with a mirror in `.npmrc` every entry resolves there, and
/// "scanning 0" would let the install through.
fn tree_additions(resolved: &str, dir: &std::path::Path) -> anyhow::Result<Vec<String>> {
    let (pinned, skipped) = lockfile::read(dir, true);
    let pinned: std::collections::BTreeSet<_> = pinned
        .into_iter()
        .chain(skipped)
        .map(|p| (p.name, p.version))
        .collect();
    let added: Vec<_> = lockfile::parse("package-lock.json", resolved)
        .into_iter()
        .filter(|p| !pinned.contains(&(p.name.clone(), p.version.clone())))
        .collect();
    let skipped: Vec<_> = added
        .iter()
        .filter(|p| p.skipped.is_some())
        .cloned()
        .collect();
    if !skipped.is_empty() {
        anyhow::bail!(
            "kalascan guard cannot scan {} of the packages this install adds ({}); \
             run the command without `kalascan guard --` to install anyway",
            skipped.len(),
            skipped_summary(&skipped)
        );
    }
    let mut new: Vec<String> = added.iter().map(|p| p.target()).collect();
    new.sort();
    new.dedup();
    Ok(new)
}

/// For `pip install <specs>`: every distribution the install would add, at
/// the version pip picks. `--dry-run --only-binary :all:` resolves from wheel
/// metadata only, so no sdist is built and no setup.py runs; `--report -`
/// lists what is not installed yet. `None` for other commands, and when
/// pip cannot resolve that way (an sdist-only package, pip older than 22.2):
/// the named packages are scanned then, as before.
/// shortcut: a package with an sdist newer than its newest wheel resolves to
/// the wheel here and to the sdist at install; the named package is still
/// scanned at the version given.
async fn pip_tree(command: &[String]) -> anyhow::Result<Option<Vec<String>>> {
    let prog = std::path::Path::new(command.first().map_or("", String::as_str))
        .file_stem()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let args: Vec<&str> = command.iter().skip(1).map(String::as_str).collect();
    let rest = match (prog.as_str(), args.as_slice()) {
        ("pip" | "pip3", ["install", rest @ ..]) => rest,
        ("python" | "python3", ["-m", "pip", "install", rest @ ..]) => rest,
        _ => return Ok(None),
    };
    let verb = command.len() - rest.len();
    let out = tokio::process::Command::new(&command[0])
        .args(&command[1..verb])
        .args([
            "--dry-run",
            "--only-binary",
            ":all:",
            "--report",
            "-",
            "--quiet",
            "--disable-pip-version-check",
        ])
        .args(rest)
        .output()
        .await?;
    if !out.status.success() {
        eprintln!(
            "kalascan guard: pip could not resolve the install from wheels alone; scanning the named packages only"
        );
        return Ok(None);
    }
    Ok(Some(pip_report_targets(&String::from_utf8_lossy(
        &out.stdout,
    ))?))
}

/// `pypi:name==version` for each entry of a `pip install --report` document.
fn pip_report_targets(report: &str) -> anyhow::Result<Vec<String>> {
    let doc: serde_json::Value = serde_json::from_str(report)?;
    let mut out: Vec<String> = doc["install"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|i| {
            let m = &i["metadata"];
            Some(format!(
                "pypi:{}=={}",
                m["name"].as_str()?,
                m["version"].as_str()?
            ))
        })
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

/// `left-pad`, `lodash@4.17.21`, `@scope/pkg@1.0.0`; paths, git and URLs are skipped.
fn npm_target(spec: &str) -> Option<String> {
    if spec.is_empty()
        || spec.starts_with(['.', '/', '~'])
        || spec.contains(':')
        || (spec.contains('/') && !spec.starts_with('@'))
    {
        return None;
    }
    // From the second character on: a leading `@` is the scope's.
    let (name, version) = match spec.char_indices().skip(1).find(|&(_, c)| c == '@') {
        Some((i, _)) => (&spec[..i], &spec[i + 1..]),
        None => (spec, ""),
    };
    // A dist-tag (`latest`, `next`) or a range is resolved by npm, not here.
    let exact = version.starts_with(|c: char| c.is_ascii_digit())
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-+".contains(c));
    Some(if exact {
        format!("npm:{name}@{version}")
    } else {
        format!("npm:{name}")
    })
}

/// `requests`, `requests==2.32.3`, `requests[socks]>=2`; paths and URLs are skipped.
fn pypi_target(spec: &str) -> Option<String> {
    if spec.starts_with(['.', '/', '~']) || spec.contains("://") || spec.ends_with(".whl") {
        return None;
    }
    let name_end = spec
        .find(|c: char| "=<>!~[;@ ".contains(c))
        .unwrap_or(spec.len());
    let name = &spec[..name_end];
    if name.is_empty() {
        return None;
    }
    match spec.split_once("==") {
        Some((_, v)) if !v.contains([',', '*', ';']) => Some(format!("pypi:{name}=={}", v.trim())),
        _ => Some(format!("pypi:{name}")),
    }
}

/// For an install from the lockfile (`npm ci`, a bare `yarn`, `uv sync`):
/// whether the lockfiles the command installs from pin packages to audit
/// first. Only that package manager's own lockfiles count: `npm ci` reads
/// `package-lock.json` or `npm-shrinkwrap.json`, not a `bun.lock` beside
/// them, and `uv sync` reads `uv.lock`, not a `pdm.lock` or `poetry.lock`.
/// An entry of the package manager's own ecosystem that cannot be scanned (a
/// mirror, a git dependency) is an error, so the guard refuses; a
/// `requirements.txt` range does not stop `npm ci`. So is a manifest with
/// dependencies that no lockfile the command reads pins: the package manager
/// would resolve and install them unscanned. `Ok(false)` is a directory
/// with nothing to install.
fn locked_install(command: &[String], dir: &std::path::Path) -> anyhow::Result<bool> {
    let prog = std::path::Path::new(command.first().map_or("", String::as_str))
        .file_stem()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let own = |names: &[&str]| -> Vec<String> { names.iter().map(|n| (*n).to_string()).collect() };
    let npm = "package.json";
    let (ecosystem, manifest, lockfiles, lock) = match prog.as_str() {
        "npm" => (
            "npm",
            npm,
            own(&["package-lock.json", "npm-shrinkwrap.json"]),
            "`npm install --package-lock-only --ignore-scripts` writes package-lock.json",
        ),
        "pnpm" => (
            "npm",
            npm,
            own(&["pnpm-lock.yaml"]),
            "`pnpm install --lockfile-only` writes pnpm-lock.yaml",
        ),
        "yarn" => (
            "npm",
            npm,
            own(&["yarn.lock"]),
            "`yarn install --mode update-lockfile` writes yarn.lock",
        ),
        // Bun migrates a yarn, pnpm or npm lockfile when there is no bun.lock.
        "bun" => (
            "npm",
            npm,
            own(&[
                "bun.lock",
                "yarn.lock",
                "pnpm-lock.yaml",
                "package-lock.json",
                "npm-shrinkwrap.json",
            ]),
            "`bun install --lockfile-only` writes bun.lock",
        ),
        // PDM reads pdm.lock, or pylock.toml when the project selects the
        // PEP 751 format (`[tool.pdm.lock] format = "pylock"`). `-L` /
        // `--lockfile` or PDM_LOCKFILE names another one: a PEP 751
        // `pylock.<name>.toml` in the project directory is audited; any
        // other name is not one the guard can read.
        "pdm" => {
            let mut names = own(&["pdm.lock", "pylock.toml"]);
            let args: Vec<&str> = command.iter().skip(1).map(String::as_str).collect();
            if let Some(path) = pdm_custom_lockfile(&args) {
                let path = std::path::Path::new(&path);
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                let in_root = path
                    .parent()
                    .is_none_or(|p| p.as_os_str().is_empty() || p == std::path::Path::new("."));
                if !in_root || !(name == "pdm.lock" || lockfile::is_pylock_name(&name)) {
                    anyhow::bail!(
                        "kalascan guard cannot audit `{}`: it reads the PDM lockfile `{}` named \
                         with `-L` / `--lockfile` or PDM_LOCKFILE, and the guard can audit only \
                         `pdm.lock`, `pylock.toml` or a PEP 751 `pylock.<name>.toml` in the \
                         project directory; run the command without `kalascan guard --` to \
                         install anyway",
                        command.join(" "),
                        path.display()
                    );
                }
                names = vec![name];
            }
            (
                "pypi",
                "pyproject.toml",
                names,
                "`pdm lock` writes pdm.lock (or `pdm export -f pylock -o pylock.toml`)",
            )
        }
        _ => (
            "pypi",
            "pyproject.toml",
            own(&["uv.lock"]),
            "`uv lock` writes uv.lock",
        ),
    };
    let (locked, mut skipped) = lockfile::read_named(dir, true, &lockfiles);
    skipped.retain(|p| p.ecosystem == ecosystem);
    if !skipped.is_empty() {
        anyhow::bail!(
            "kalascan guard is not installing: {} lockfile entries cannot be scanned ({}); \
             run the command without `kalascan guard --` to install anyway",
            skipped.len(),
            skipped_summary(&skipped)
        );
    }
    // A Cargo.lock beside a package.json pins nothing npm installs.
    if !locked.iter().any(|p| p.ecosystem == ecosystem) && declares_dependencies(dir, manifest) {
        // Bun's binary lockfile is not read: say so instead of asking for a
        // bun.lock as if there were no lockfile at all.
        if prog == "bun" && dir.join("bun.lockb").is_file() && !dir.join("bun.lock").is_file() {
            anyhow::bail!(
                "kalascan guard is not running `{}`: bun.lockb is Bun's binary lockfile, which \
                 kalascan does not read, and no bun.lock pins the dependencies. Run \
                 `bun install --save-text-lockfile --frozen-lockfile --lockfile-only` (or \
                 `bun pm migrate`) to write bun.lock and run the guard again, or run the command \
                 without `kalascan guard --` to install anyway",
                command.join(" ")
            );
        }
        anyhow::bail!(
            "kalascan guard is not running `{}`: {manifest} declares dependencies and no \
             lockfile this command installs from pins them, so they would install unscanned. \
             Create one first ({lock}) and run the guard again, or run the command without \
             `kalascan guard --` to install anyway",
            command.join(" ")
        );
    }
    Ok(!locked.is_empty())
}

/// Whether a `package.json` or `pyproject.toml` in `dir` asks for packages:
/// `"dependencies": {"left-pad": "^1.3.0"}`, workspaces (their members may),
/// `dependencies = ["requests"]`, a dependency group. A manifest that does
/// not parse counts: bun reads a `package.json` with comments.
fn declares_dependencies(dir: &std::path::Path, manifest: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(dir.join(manifest)) else {
        return false;
    };
    if manifest == "package.json" {
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(&text) else {
            return true;
        };
        return !doc["workspaces"].is_null()
            || [
                "dependencies",
                "devDependencies",
                "optionalDependencies",
                "peerDependencies",
            ]
            .iter()
            .any(|kind| doc[*kind].as_object().is_some_and(|deps| !deps.is_empty()));
    }
    let Ok(doc) = toml::from_str::<toml::Value>(&text) else {
        return true;
    };
    let listed =
        |v: Option<&toml::Value>| v.and_then(|v| v.as_array()).is_some_and(|a| !a.is_empty());
    listed(doc.get("project").and_then(|p| p.get("dependencies")))
        || listed(
            doc.get("tool")
                .and_then(|t| t.get("uv")?.get("dev-dependencies")),
        )
        // PDM's own dev groups (`[tool.pdm.dev-dependencies]`), which
        // `pdm install` installs by default, and optional dependencies, which
        // `pdm install -G <extra>` and `uv sync --extra` may add.
        || doc
            .get("tool")
            .and_then(|t| t.get("pdm"))
            .and_then(|p| p.get("dev-dependencies"))
            .and_then(|d| d.as_table())
            .is_some_and(|d| !d.is_empty())
        || doc
            .get("project")
            .and_then(|p| p.get("optional-dependencies"))
            .and_then(|d| d.as_table())
            .is_some_and(|d| !d.is_empty())
        || doc
            .get("dependency-groups")
            .and_then(|g| g.as_table())
            .is_some_and(|g| !g.is_empty())
}

/// `kalascan guard -- npm install x`: scan first, install only if nothing
/// reaches `fail_on_risk`. A package that cannot be scanned blocks the
/// install too: the guard fails closed.
pub(crate) async fn run_guard_command(
    command: &[String],
    fail_on_risk: u8,
    jobs: usize,
) -> anyhow::Result<()> {
    match install_targets(command)? {
        None => {}
        Some(targets) if targets.is_empty() => {
            if !locked_install(command, std::path::Path::new("."))? {
                eprintln!(
                    "kalascan guard: nothing named and no lockfile here, so nothing to check"
                );
            } else {
                // Exits 1 itself when a locked package reaches the threshold.
                run_deps_command(
                    std::path::Path::new("."),
                    "text",
                    true,
                    fail_on_risk,
                    Some(fail_on_risk),
                    true, // `locked_install` refused the skipped entries that count here
                    jobs,
                    usize::MAX, // every locked package: one past a cap would install unscanned
                    false,
                    None,
                )
                .await?;
            }
        }
        Some(named) => {
            let targets = match npm_tree(command).await? {
                Some(tree) => tree,
                None => pip_tree(command).await?.unwrap_or(named),
            };
            eprintln!(
                "kalascan guard: scanning {} before install...",
                targets.len()
            );
            let permits = Arc::new(tokio::sync::Semaphore::new(jobs.max(1)));
            let mut tasks = tokio::task::JoinSet::new();
            for target in targets {
                let permits = permits.clone();
                tasks.spawn(async move {
                    let _permit = permits.acquire_owned().await;
                    let mut req: ScanRequest = serde_json::from_value(serde_json::json!({
                        "repo_url": target,
                        "check_cve": false,
                    }))
                    .expect("static request");
                    req.third_party = true;
                    (target, execute_scan(req).await)
                });
            }
            let mut blocked = false;
            while let Some(joined) = tasks.join_next().await {
                match joined? {
                    (target, Ok(r)) => {
                        let bad = r.risk_score >= fail_on_risk;
                        blocked |= bad;
                        println!(
                            "{:>4}  {:<48} {}",
                            r.risk_score,
                            target,
                            if bad {
                                strong_findings(&r).join(", ")
                            } else {
                                String::new()
                            }
                        );
                    }
                    (target, Err(e)) => {
                        blocked = true;
                        println!("   ?  {:<48} not scanned: {}", target, e);
                    }
                }
            }
            if blocked {
                eprintln!(
                    "\nkalascan guard: not installing. A package reached risk {} or could not be scanned;\nrun the command without `kalascan guard --` to install anyway.",
                    fail_on_risk
                );
                std::process::exit(1);
            }
        }
    }
    let status = std::process::Command::new(&command[0])
        .args(&command[1..])
        .status()
        .map_err(|e| anyhow::anyhow!("cannot run {}: {}", command[0], e))?;
    std::process::exit(status.code().unwrap_or(1));
}

pub(crate) async fn run_diff_command(
    old: &str,
    new: &str,
    format: &str,
    fail_on_new: Option<&str>,
    cve: bool,
) -> anyhow::Result<()> {
    let request = |target: &str| -> anyhow::Result<ScanRequest> {
        let mut req: ScanRequest = serde_json::from_value(serde_json::json!({
            "repo_url": target,
            "check_cve": cve,
        }))?;
        // Both versions are someone else's code, even as local directories.
        req.third_party = true;
        Ok(req)
    };
    // Sequential: both may download from the same registry.
    let old_result = execute_scan(request(old)?).await?;
    let new_result = execute_scan(request(new)?).await?;
    let d = diff::diff(&old_result, &new_result);
    match format {
        "json" => println!("{}", serde_json::to_string_pretty(&d)?),
        _ => print!("{}", diff::format_text(&d)),
    }
    if let Some(threshold) = fail_on_new {
        if !["critical", "high", "medium", "low"].contains(&threshold) {
            anyhow::bail!("--fail-on-new must be critical, high, medium or low");
        }
        let limit = diff::severity_rank(threshold);
        if d.new_capabilities
            .iter()
            .any(|c| diff::severity_rank(&c.severity) <= limit)
        {
            eprintln!("New capability at or above '{}' severity", threshold);
            std::process::exit(1);
        }
    }
    Ok(())
}

pub(crate) fn run_rules_command(name: Option<String>, coverage: bool) -> anyhow::Result<()> {
    if coverage {
        print!("{}", crate::taxonomy::coverage_markdown());
        return Ok(());
    }
    let rules = scanner::build_rules();
    match name {
        Some(query) => {
            let q = query.to_lowercase();
            let matches: Vec<_> = rules
                .iter()
                .filter(|r| r.name.to_lowercase().contains(&q) || r.id.to_lowercase() == q)
                .collect();
            match matches.as_slice() {
                [rule] => {
                    println!(
                        "Rule: {} {}  [{}, {}]",
                        rule.id, rule.name, rule.severity, rule.category
                    );
                    println!("Ruleset: {}", scanner::RULESET_VERSION);
                    println!();
                    println!("{}", rule.description);
                    println!();
                    println!("Pattern: {}", rule.pattern.as_str());
                    let techniques = crate::attack::for_finding(&rule.name);
                    for t in &techniques {
                        let objective = crate::taxonomy::mbc_objective(t)
                            .map(|(id, name)| format!("  [MBC {} {}]", id, name))
                            .unwrap_or_default();
                        println!("ATT&CK: {} {} ({}){}", t.id, t.name, t.tactic, objective);
                    }
                    for vector in crate::taxonomy::vectors_for(&rule.name) {
                        println!("Supply-chain vector: {}", vector);
                    }
                }
                [] => {
                    eprintln!(
                        "Unknown rule '{}'. Use `kalascan rules` to list rules.",
                        query
                    );
                    std::process::exit(2);
                }
                many => {
                    eprintln!("'{}' is ambiguous; matches:", query);
                    for r in many {
                        println!("  {}", r.name);
                    }
                    std::process::exit(2);
                }
            }
        }
        None => {
            println!("Ruleset version: {}", scanner::RULESET_VERSION);
            println!("Detection fingerprint: {}", scanner::DETECTION_FINGERPRINT);
            println!(
                "{:<11} {:8}  {:<34} {:<14} DESCRIPTION",
                "ID", "SEVERITY", "RULE", "CATEGORY"
            );
            for r in rules.iter() {
                let desc = if r.description.len() > 50 {
                    format!("{}…", r.description.chars().take(50).collect::<String>())
                } else {
                    r.description.to_string()
                };
                println!(
                    "{:<11} {:8}  {:<34} {:<14} {}",
                    r.id, r.severity, r.name, r.category, desc
                );
            }
        }
    }
    Ok(())
}

pub(crate) async fn run_cli_scan(
    req: ScanRequest,
    format: String,
    fail_on_risk: Option<u8>,
    output: Option<std::path::PathBuf>,
    baseline_out: Option<std::path::PathBuf>,
) -> anyhow::Result<()> {
    let started = Instant::now();
    let mut result = execute_scan(req).await?;
    result.duration_ms = Some(started.elapsed().as_millis() as u64);

    // `--update-baseline` (exclusive with --new-only, so these are all findings).
    if let Some(path) = baseline_out {
        baseline::save_baseline(&path, &result.rule_matches)?;
        eprintln!(
            "Baseline updated at {} ({} findings)",
            path.display(),
            result.rule_matches.len()
        );
    }

    let format_lower = format.to_lowercase();
    // PDF is a binary report: it goes to the file or stdout as raw bytes,
    // without a UTF-8 round trip or an added newline.
    let is_pdf = format_lower == "pdf";
    let output_bytes = if is_pdf {
        export::export_pdf(&result)
    } else {
        let content = match format_lower.as_str() {
            "json" => serde_json::to_string_pretty(&result)?,
            "md" | "markdown" => export::export_markdown(&result),
            "html" => export::export_html(&result),
            "sarif" => export::export_sarif(&result),
            "csv" => export::export_csv(&result),
            "junit" | "junit.xml" => export::export_junit(&result),
            "github" => export::export_github(&result),
            "stix" => export::export_stix(&result)?,
            "osv" => export::export_osv(&result)?,
            "sigma" => export::export_sigma(&result),
            "suricata" => export::export_suricata(&result),
            "kql" => export::export_kql(&result),
            "spl" => export::export_spl(&result),
            "eql" => export::export_eql(&result),
            _ => format_cli_text(&result),
        };
        content.into_bytes()
    };

    if let Some(out_path) = output {
        std::fs::write(&out_path, &output_bytes)?;
        println!("Report successfully saved to: {:?}", out_path);
        // The report went to the file: the outcome is said here, for a CI
        // log and the job summary the GitHub Action writes.
        println!("{}", outcome_line(&result));
    } else if is_pdf {
        use std::io::Write as _;
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&output_bytes)?;
        stdout.flush()?;
    } else {
        // Every other format is UTF-8 text; `String::from_utf8_lossy` keeps
        // this infallible if that ever stops being true.
        println!("{}", String::from_utf8_lossy(&output_bytes));
    }

    if let Some(threshold) = fail_on_risk {
        if result.risk_score >= threshold {
            eprintln!(
                "\n❌ Quality Gate Failed: Risk score {} >= threshold {}",
                result.risk_score, threshold
            );
            std::process::exit(1);
        }
    }

    Ok(())
}

/// `Risk score: 75 / 100 (danger). Critical findings and chains: Discord Webhook`
fn outcome_line(result: &ScanResult) -> String {
    let strong = strong_findings(result);
    format!(
        "Risk score: {} / 100 ({}). Critical findings and chains: {}",
        result.risk_score,
        export::risk_score_to_level(result.risk_score),
        if strong.is_empty() {
            "none".to_string()
        } else {
            export::inert(&strong.join(", "))
        }
    )
}

fn format_cli_text(result: &ScanResult) -> String {
    use export::inert;
    let mut out = String::new();
    out.push_str("============================================================\n");
    out.push_str("🛡️  KalaScan Security & Malware Audit Report\n");
    out.push_str("============================================================\n");
    out.push_str(&format!("Target:        {}\n", inert(&result.repo_url)));
    out.push_str(&format!("Scan ID:       {}\n", result.id));
    out.push_str(&format!("Timestamp:     {}\n", result.timestamp));
    out.push_str(&format!(
        "Files Scanned: {} / {}\n",
        result.scanned_files, result.total_files
    ));
    out.push_str(&format!("Total Matches: {}\n", result.total_matches));

    let level = match export::risk_score_to_level(result.risk_score) {
        "danger" => "🔴 HIGH RISK (Possible Malware)",
        "warning" => "🟡 WARNING (Suspicious)",
        _ => "🟢 SAFE",
    };
    out.push_str(&format!(
        "Risk Score:    {} / 100 [{}]\n",
        result.risk_score, level
    ));
    if let Some(parts) = export::score_parts(result) {
        out.push_str(&format!("Score Parts:   {}\n", parts));
    }
    for warning in &result.warnings {
        out.push_str(&format!("Warning:       {}\n", inert(warning)));
    }
    out.push_str("------------------------------------------------------------\n");

    if result.rule_matches.is_empty() {
        out.push_str("No malicious patterns or high-risk vulnerabilities detected.\n");
    } else {
        out.push_str("FINDINGS:\n");
        for (i, m) in result.rule_matches.iter().enumerate() {
            out.push_str(&format!(
                "\n[{}] [{}] {}\n     File:    {}:{}\n     Context: {}\n",
                i + 1,
                m.severity.to_uppercase(),
                inert(&m.matched_pattern),
                inert(&m.file_path),
                m.line_number,
                inert(m.context.trim())
            ));
        }
    }

    if let Some(ai) = &result.ai_analysis {
        out.push_str("\n------------------------------------------------------------\n");
        out.push_str("AI DEEP ANALYSIS:\n");
        out.push_str(&format!("Malware Type:   {}\n", inert(&ai.malware_type)));
        out.push_str(&format!("Threat Summary: {}\n", inert(&ai.threat_summary)));
        out.push_str(&format!("Recommendation: {}\n", inert(&ai.recommendation)));
    }

    if let Some(triage) = &result.triage {
        out.push_str("\n------------------------------------------------------------\n");
        out.push_str("DEEP STATIC TRIAGE:\n");
        out.push_str(&format!("Files Analyzed: {}\n", triage.files_scanned));
        out.push_str(&format!("Binaries:       {}\n", triage.binaries.len()));
        out.push_str(&format!("Capabilities:   {}\n", triage.capabilities.len()));
        out.push_str(&format!(
            "ATT&CK Techniques: {}\n",
            triage.attack_techniques.len()
        ));
        if triage.deep {
            let available: Vec<String> = triage
                .tools
                .iter()
                .filter(|tool| tool.available)
                .map(|tool| tool.name.clone())
                .collect();
            out.push_str(&format!(
                "Deep Tools:     {}\n",
                if available.is_empty() {
                    "none available".to_string()
                } else {
                    available.join(", ")
                }
            ));
        }
        for binary in &triage.binaries {
            out.push_str(&format!(
                "\nBinary: {} [{} {}] entropy {:.2}\n",
                inert(&binary.path),
                binary.file_type,
                binary.architecture.as_deref().unwrap_or("unknown"),
                binary.entropy
            ));
            out.push_str(&format!("  SHA-256: {}\n", binary.sha256));
            if let Some(packer) = &binary.packer {
                out.push_str(&format!(
                    "  Packer:  {} ({}) - {}\n",
                    packer.name,
                    packer.confidence,
                    inert(&packer.evidence)
                ));
            }
            if !binary.indicators.is_empty() {
                out.push_str(&format!(
                    "  Indicators: {}\n",
                    inert(&binary.indicators.join("; "))
                ));
            }
        }
        if !triage.attack_techniques.is_empty() {
            out.push_str("\nATT&CK Techniques:\n");
            for technique in &triage.attack_techniques {
                out.push_str(&format!(
                    "  {} {} [{}]\n",
                    technique.id, technique.name, technique.tactic
                ));
            }
        }
    }

    if let Some(deobfuscation) = &result.deobfuscation {
        out.push_str("\n------------------------------------------------------------\n");
        out.push_str("DEOBFUSCATION:\n");
        out.push_str(&format!(
            "Files Analyzed: {}\n",
            deobfuscation.files_scanned
        ));
        out.push_str(&format!(
            "Artifacts:      {}\n",
            deobfuscation.artifacts.len()
        ));
        for artifact in &deobfuscation.artifacts {
            out.push_str(&format!(
                "\n[{}] {}:{} ({})\n",
                artifact.confidence.to_uppercase(),
                inert(&artifact.file_path),
                artifact.line_number,
                artifact.encoding
            ));
            out.push_str(&format!(
                "  Decoded: {}\n",
                inert(&artifact.decoded.replace('\n', " "))
            ));
            if !artifact.indicators.is_empty() {
                out.push_str(&format!(
                    "  Indicators: {}\n",
                    inert(&artifact.indicators.join("; "))
                ));
            }
        }
    }

    if let Some(emulation) = &result.emulation {
        out.push_str("\n------------------------------------------------------------\n");
        out.push_str("SAFE STATIC EMULATION:\n");
        out.push_str(&format!("Files Analyzed: {}\n", emulation.files_scanned));
        out.push_str(&format!("Traces:         {}\n", emulation.traces.len()));
        for trace in &emulation.traces {
            out.push_str(&format!(
                "\n{} [{}] entry {} instructions {}\n",
                inert(&trace.file_path),
                trace.architecture,
                trace.entrypoint,
                trace.instructions
            ));
            out.push_str(&format!("  Stopped: {}\n", inert(&trace.stopped_reason)));
            if !trace.api_calls.is_empty() {
                out.push_str(&format!(
                    "  API Calls: {}\n",
                    inert(&trace.api_calls.join(", "))
                ));
            }
            if !trace.recovered_strings.is_empty() {
                out.push_str(&format!(
                    "  Recovered Strings: {}\n",
                    inert(&trace.recovered_strings.join(" | "))
                ));
            }
            if !trace.indicators.is_empty() {
                out.push_str(&format!(
                    "  Indicators: {}\n",
                    inert(&trace.indicators.join("; "))
                ));
            }
        }
    }

    if let Some(sandbox) = &result.sandbox {
        out.push_str("\n------------------------------------------------------------\n");
        out.push_str("DOCKER SANDBOX:\n");
        out.push_str(&format!(
            "Available:      {}\n",
            if sandbox.available { "yes" } else { "no" }
        ));
        out.push_str(&format!("Image:          {}\n", sandbox.image));
        out.push_str(&format!("Files Analyzed: {}\n", sandbox.files_analyzed));
        out.push_str(&format!("Executions:     {}\n", sandbox.executions.len()));
        for execution in &sandbox.executions {
            out.push_str(&format!(
                "\n{} [{}] exit {:?} in {}ms ({} syscalls)\n",
                inert(&execution.file_path),
                execution.architecture,
                execution.exit_code,
                execution.duration_ms,
                execution.syscalls
            ));
            if execution.timed_out {
                out.push_str("  Timed out: yes\n");
            }
            if !execution.processes.is_empty() {
                out.push_str(&format!(
                    "  Processes: {}\n",
                    inert(&execution.processes.join(", "))
                ));
            }
            if !execution.network_attempts.is_empty() {
                out.push_str(&format!(
                    "  Network Attempts: {}\n",
                    inert(&execution.network_attempts.join(" | "))
                ));
            }
            if !execution.file_accesses.is_empty() {
                out.push_str(&format!(
                    "  Sensitive Files: {}\n",
                    inert(&execution.file_accesses.join(" | "))
                ));
            }
            if !execution.indicators.is_empty() {
                out.push_str(&format!(
                    "  Indicators: {}\n",
                    inert(&execution.indicators.join("; "))
                ));
            }
        }
        for note in &sandbox.notes {
            out.push_str(&format!("  Note: {}\n", inert(note)));
        }
    }

    if let Some(ttp) = &result.ttp {
        out.push_str("\n------------------------------------------------------------\n");
        out.push_str("TTP / ATT&CK COVERAGE:\n");
        out.push_str(&format!(
            "Techniques:     {}\nTactics:        {}\nCoverage:       {}%\n",
            ttp.techniques.len(),
            ttp.tactics.len(),
            ttp.coverage_score
        ));
        for technique in &ttp.techniques {
            out.push_str(&format!(
                "\n[{}] {} {} [{}] ({} observations)\n",
                technique.severity.to_uppercase(),
                technique.id,
                technique.name,
                technique.tactic,
                technique.observations
            ));
            out.push_str(&format!(
                "  Sources: {}\n",
                inert(&technique.sources.join(", "))
            ));
        }
        if !ttp.tactics.is_empty() {
            out.push_str("\nKill Chain:\n");
            for tactic in &ttp.tactics {
                out.push_str(&format!(
                    "  {}: {}\n",
                    tactic.tactic,
                    tactic.techniques.join(", ")
                ));
            }
        }
    }

    if !result.iocs.is_empty() {
        out.push_str("------------------------------------------------------------\n");
        out.push_str(&format!(
            "INDICATORS ({} external URLs / IPs):\n",
            result.iocs.len()
        ));
        for ioc in result.iocs.iter().take(30) {
            out.push_str(&format!(
                "  [{}] {}  ({})\n",
                ioc.kind,
                inert(&ioc.value),
                inert(&ioc.files.join(", "))
            ));
        }
        if result.iocs.len() > 30 {
            out.push_str("  … see --format json for the full list\n");
        }
    }

    out.push_str("============================================================\n");
    export::no_workflow_commands(&out)
}

#[cfg(test)]
mod text_report_tests {
    use super::*;

    #[test]
    fn scanned_content_is_printed_inert() {
        let result: ScanResult = serde_json::from_value(serde_json::json!({
            "id": "x", "repo_url": "fx", "timestamp": "t", "status": "completed",
            "total_files": 1, "scanned_files": 1, "total_matches": 1, "risk_score": 10,
            "ai_analysis": null,
            "rule_matches": [{
                "file_path": "c\n::error::y", "line_number": 1, "severity": "high",
                "matched_pattern": "eval() Usage",
                "context": "\u{1b}[2K\n::warning::x\r>>> eval( <<<"
            }],
            "iocs": [{
                "kind": "url", "value": "http://x.invalid/\u{7}", "host": "x.invalid",
                "files": ["c\n::error::y"]
            }]
        }))
        .unwrap();
        let text = format_cli_text(&result);
        assert!(!text.contains(['\u{1b}', '\r', '\u{7}']), "{:?}", text);
        assert!(
            text.lines().all(|l| !l.trim_start().starts_with("::")),
            "{}",
            text
        );
        assert!(
            text.contains("     | ::warning::x\\r>>> eval( <<<"),
            "{}",
            text
        );
    }

    #[test]
    fn outcome_line_gives_the_score_and_the_strong_findings() {
        let mut result: ScanResult = serde_json::from_value(serde_json::json!({
            "id": "x", "repo_url": "fx", "timestamp": "t", "status": "completed",
            "total_files": 1, "scanned_files": 1, "total_matches": 2, "risk_score": 75,
            "ai_analysis": null,
            "rule_matches": [
                { "file_path": "a.js", "line_number": 1, "severity": "critical",
                  "matched_pattern": "Typo-squat Suspect: a\r::error::b", "context": "" },
                { "file_path": "a.js", "line_number": 2, "severity": "high",
                  "matched_pattern": "eval() Usage", "context": "" }
            ]
        }))
        .unwrap();
        assert_eq!(
            outcome_line(&result),
            "Risk score: 75 / 100 (danger). Critical findings and chains: \
             Typo-squat Suspect: a\\r::error::b"
        );
        result.rule_matches.clear();
        result.risk_score = 0;
        assert_eq!(
            outcome_line(&result),
            "Risk score: 0 / 100 (safe). Critical findings and chains: none"
        );
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;

    fn targets(cmd: &str) -> Option<Vec<String>> {
        let argv: Vec<String> = cmd.split_whitespace().map(String::from).collect();
        install_targets(&argv).unwrap()
    }

    #[test]
    fn install_commands_become_scan_targets() {
        assert_eq!(
            targets(
                "npm install --save-dev left-pad lodash@4.17.21 @scope/pkg@1.0.0 react@^19 -w app"
            ),
            Some(vec![
                "npm:left-pad".to_string(),
                "npm:lodash@4.17.21".to_string(),
                "npm:@scope/pkg@1.0.0".to_string(),
                "npm:react".to_string(),
            ])
        );
        assert_eq!(
            targets("pnpm add zod@latest"),
            Some(vec!["npm:zod".to_string()])
        );
        assert_eq!(targets("npm ci"), Some(vec![]));
        assert_eq!(targets("npm test"), None);
        assert_eq!(
            targets("/usr/bin/pip3 install -i https://pypi.org/simple requests==2.32.3 rich[jupyter]>=13"),
            Some(vec!["pypi:requests==2.32.3".to_string(), "pypi:rich".to_string()])
        );
        assert_eq!(
            targets("uv add httpx"),
            Some(vec!["pypi:httpx".to_string()])
        );
        assert_eq!(
            targets("cursor --install-extension ms-python.python --install-extension ./evil.vsix"),
            Some(vec![
                "ms-python.python".to_string(),
                "./evil.vsix".to_string()
            ])
        );
        assert_eq!(targets("code --list-extensions"), None);
        assert!(install_targets(&["cargo".to_string(), "install".to_string()]).is_err());
    }

    #[test]
    fn requirement_files_are_read() {
        let dir = tempfile::tempdir().unwrap();
        let req = dir.path().join("requirements.txt");
        std::fs::write(&req, "# deps\nflask==3.1.0  # web\nrequests>=2\n\n").unwrap();
        let cmd = format!("pip install -r {}", req.display());
        assert_eq!(
            targets(&cmd),
            Some(vec![
                "pypi:flask==3.1.0".to_string(),
                "pypi:requests".to_string()
            ])
        );
        // An option line installs something the guard cannot scan.
        std::fs::write(&req, "flask==3.1.0\n-e .\n").unwrap();
        assert!(
            install_targets(&cmd.split_whitespace().map(String::from).collect::<Vec<_>>()).is_err()
        );
    }

    fn refused(cmd: &str) -> bool {
        let argv: Vec<String> = cmd.split_whitespace().map(String::from).collect();
        install_targets(&argv).is_err()
    }

    #[test]
    fn unscannable_installs_are_refused() {
        // Specs that cannot become a scan target would install unscanned.
        assert!(refused("npm install lodash@npm:evil-pkg@1.0.0"));
        assert!(refused("npm install ./local"));
        assert!(refused("npm install git+https://x/y.git"));
        assert!(refused("pip install ./dist/x.whl"));
        assert!(refused("pip install https://evil.example/x.tar.gz"));
        // Commands that fetch or run packages the guard cannot name.
        for cmd in [
            "npm update",
            "npm exec evil-pkg",
            "pnpm dlx x",
            "yarn create x",
            "pip download x",
            "uv pip sync r.txt",
        ] {
            assert!(refused(cmd), "{cmd}");
        }
        // Lockfile installs go through the lockfile audit.
        for cmd in [
            "yarn",
            "pnpm",
            "bun",
            "npm install-test",
            "npm cit",
            "uv sync",
            "uv run app.py",
        ] {
            assert_eq!(targets(cmd), Some(vec![]), "{cmd}");
        }
        // Scripts and queries fetch nothing; `pip install wheel` installs `wheel`.
        assert_eq!(targets("npm run build"), None);
        assert_eq!(targets("yarn build"), None);
        assert_eq!(targets("pip list"), None);
        assert_eq!(
            targets("pip install wheel"),
            Some(vec!["pypi:wheel".to_string()])
        );
    }

    #[test]
    fn pdm_and_pylock_installs_become_scan_targets() {
        // `pdm install` / `pdm sync` audit the lockfile; `pdm add` scans the
        // packages it names; `pdm update` re-resolves what the guard cannot
        // name; the rest installs no package.
        assert_eq!(targets("pdm install"), Some(vec![]));
        assert_eq!(targets("pdm -p app install -G:all"), Some(vec![]));
        assert_eq!(targets("pdm sync --clean"), Some(vec![]));
        assert_eq!(
            targets("pdm add -G dev requests==2.32.3 rich"),
            Some(vec![
                "pypi:requests==2.32.3".to_string(),
                "pypi:rich".to_string()
            ])
        );
        assert_eq!(targets("pdm lock"), None);
        assert_eq!(targets("pdm export -f pylock -o pylock.toml"), None);
        assert_eq!(targets("pdm run test"), None);
        assert_eq!(targets("pdm --version"), None);
        for cmd in [
            "pdm update",
            "pdm self update",
            "pdm plugin add pdm-plugin",
            "pdm add ./local",
            "pdm add -e .",
            "pdm install --plugins",
            "pdm python install 3.12",
        ] {
            assert!(refused(cmd), "{cmd}");
        }
        // A named PDM lockfile is checked by `locked_install`, which audits a
        // PEP 751 `pylock.<name>.toml` and refuses any other name.
        assert_eq!(targets("pdm install -L pylock.prod.toml"), Some(vec![]));
        assert_eq!(targets("pdm sync --lockfile=other.lock"), Some(vec![]));
        // `pip install -r pylock.toml` audits the packages the lockfile pins.
        let dir = tempfile::tempdir().unwrap();
        let pylock = dir.path().join("pylock.toml");
        std::fs::write(
            &pylock,
            "lock-version = \"1.0\"\n\
             [[packages]]\nname = \"requests\"\nversion = \"2.32.3\"\n\
             wheels = [{name = \"requests-2.32.3-py3-none-any.whl\", url = \"https://files.pythonhosted.org/packages/x/requests-2.32.3-py3-none-any.whl\"}]\n\
             [[packages]]\nname = \"pytest\"\nversion = \"8.3.4\"\n\
             wheels = [{name = \"pytest-8.3.4-py3-none-any.whl\", url = \"https://files.pythonhosted.org/packages/y/pytest-8.3.4-py3-none-any.whl\"}]\n",
        )
        .unwrap();
        let cmd = format!("pip install -r {}", pylock.display());
        assert_eq!(
            targets(&cmd),
            Some(vec![
                "pypi:requests==2.32.3".to_string(),
                "pypi:pytest==8.3.4".to_string()
            ])
        );
        // An entry the lockfile pins but the guard cannot scan refuses it.
        std::fs::write(
            &pylock,
            "lock-version = \"1.0\"\n\
             [[packages]]\nname = \"internal\"\nversion = \"1.0.0\"\n\
             wheels = [{name = \"internal-1.0.0-py3-none-any.whl\", url = \"https://artifactory.example.com/internal-1.0.0-py3-none-any.whl\"}]\n",
        )
        .unwrap();
        let argv: Vec<String> = cmd.split_whitespace().map(String::from).collect();
        let refused = install_targets(&argv).unwrap_err().to_string();
        assert!(
            refused.contains("not from the public registry"),
            "{refused}"
        );
    }

    #[test]
    fn pdm_guard_reads_pdm_lock_and_pylock_and_refuses_without_one() {
        let argv =
            |cmd: &str| -> Vec<String> { cmd.split_whitespace().map(String::from).collect() };
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
        write(
            "pyproject.toml",
            "[project]\nname = \"app\"\ndependencies = [\"requests\"]\n",
        );
        // Without a lockfile PDM resolves and installs in one step.
        let refused = locked_install(&argv("pdm install"), dir.path())
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("`pdm lock` writes pdm.lock")
                && refused.contains("pdm export -f pylock -o pylock.toml"),
            "{refused}"
        );
        write(
            "pdm.lock",
            "[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\n",
        );
        assert!(locked_install(&argv("pdm install"), dir.path()).unwrap());
        assert!(locked_install(&argv("pdm sync"), dir.path()).unwrap());
        // A pylock.toml pins it too: the PEP 751 format PDM writes when
        // `[tool.pdm.lock] format = "pylock"` is set.
        std::fs::remove_file(dir.path().join("pdm.lock")).unwrap();
        write(
            "pylock.toml",
            "lock-version = \"1.0\"\n[[packages]]\nname = \"flask\"\nversion = \"3.1.0\"\n\
             wheels = [{name = \"flask-3.1.0-py3-none-any.whl\", url = \"https://files.pythonhosted.org/packages/f/flask-3.1.0-py3-none-any.whl\"}]\n",
        );
        assert!(locked_install(&argv("pdm sync"), dir.path()).unwrap());
        // An off-PyPI entry in it refuses the install.
        write(
            "pylock.toml",
            "lock-version = \"1.0\"\n[[packages]]\nname = \"internal\"\nversion = \"1.0.0\"\n\
             wheels = [{name = \"internal-1.0.0-py3-none-any.whl\", url = \"https://artifactory.example.com/internal-1.0.0-py3-none-any.whl\"}]\n",
        );
        assert!(locked_install(&argv("pdm install"), dir.path()).is_err());
        // Optional dependencies and PDM's own dev groups need a lockfile too.
        std::fs::remove_file(dir.path().join("pylock.toml")).unwrap();
        write(
            "pyproject.toml",
            "[project]\nname = \"app\"\n[project.optional-dependencies]\ndocs = [\"sphinx\"]\n",
        );
        assert!(locked_install(&argv("pdm install"), dir.path()).is_err());
        write(
            "pyproject.toml",
            "[tool.pdm.dev-dependencies]\ntest = [\"pytest\"]\n",
        );
        assert!(locked_install(&argv("pdm install"), dir.path()).is_err());
        // PDM reads a lockfile named with `-L` / `--lockfile`: a PEP 751
        // `pylock.<name>.toml` in the project directory is audited.
        write(
            "pylock.prod.toml",
            "lock-version = \"1.0\"\n[[packages]]\nname = \"pytest\"\nversion = \"8.3.4\"\n\
             wheels = [{name = \"pytest-8.3.4-py3-none-any.whl\", url = \"https://files.pythonhosted.org/packages/p/pytest-8.3.4-py3-none-any.whl\"}]\n",
        );
        for cmd in [
            "pdm sync -L pylock.prod.toml",
            "pdm install --lockfile pylock.prod.toml",
            "pdm install --lockfile=pylock.prod.toml",
            "pdm -p app install -Lpylock.prod.toml",
        ] {
            assert!(locked_install(&argv(cmd), dir.path()).unwrap(), "{cmd}");
        }
        // A named PEP 751 file outside the project directory is not audited,
        // and neither is a custom PDM lockfile of another name.
        let outside = tempfile::tempdir().unwrap();
        let outside_pylock = outside.path().join("pylock.prod.toml");
        std::fs::copy(dir.path().join("pylock.prod.toml"), &outside_pylock).unwrap();
        let refused = locked_install(
            &argv(&format!("pdm install -L {}", outside_pylock.display())),
            dir.path(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            refused.contains("cannot audit") && refused.contains("pylock.prod.toml"),
            "{refused}"
        );
        write(
            "pdm.prod.lock",
            "[[package]]\nname = \"pytest\"\nversion = \"8.3.4\"\n",
        );
        let refused = locked_install(&argv("pdm install -L pdm.prod.lock"), dir.path())
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("cannot audit") && refused.contains("pdm.prod.lock"),
            "{refused}"
        );
    }

    #[test]
    fn bun_lockb_is_refused_with_a_conversion_hint() {
        let argv =
            |cmd: &str| -> Vec<String> { cmd.split_whitespace().map(String::from).collect() };
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"dependencies": {"left-pad": "^1.3.0"}}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("bun.lockb"), b"#!/usr/bin/env bun\n").unwrap();
        // Bun's binary lockfile is not read: the guard says how to convert it
        // instead of treating the project as having no lockfile.
        let refused = locked_install(&argv("bun install"), dir.path())
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("bun.lockb") && refused.contains("--save-text-lockfile"),
            "{refused}"
        );
        // With bun.lock beside it, Bun reads the text lockfile and the guard
        // audits that one.
        std::fs::write(
            dir.path().join("bun.lock"),
            r#"{"packages": {"left-pad": ["left-pad@1.3.0", "", {}, "sha512-x"]}}"#,
        )
        .unwrap();
        assert!(locked_install(&argv("bun install"), dir.path()).unwrap());
    }

    #[test]
    fn lockfile_entries_that_cannot_be_scanned_refuse_the_install() {
        let argv =
            |cmd: &str| -> Vec<String> { cmd.split_whitespace().map(String::from).collect() };
        let lodash = r#""node_modules/lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"}"#;
        let internal = r#""node_modules/internal": {"version": "1.0.0", "resolved": "https://artifactory.example.com/api/npm/npm/internal/-/internal-1.0.0.tgz"}"#;
        let lock = |entries: &[&str]| format!(r#"{{"packages": {{{}}}}}"#, entries.join(", "));
        let dir = tempfile::tempdir().unwrap();
        assert!(!locked_install(&argv("npm ci"), dir.path()).unwrap());
        std::fs::write(dir.path().join("package-lock.json"), lock(&[lodash])).unwrap();
        // A range in requirements.txt is not what npm installs.
        std::fs::write(dir.path().join("requirements.txt"), "flask>=2\n").unwrap();
        assert!(locked_install(&argv("npm ci"), dir.path()).unwrap());
        // `uv sync` reads uv.lock only: here there is nothing for it to audit.
        assert!(!locked_install(&argv("uv sync"), dir.path()).unwrap());
        // `npm install express` here adds a package from npmjs and one from a mirror.
        let express = r#""node_modules/express": {"version": "5.1.0"}"#;
        assert_eq!(
            tree_additions(&lock(&[lodash, express]), dir.path()).unwrap(),
            ["npm:express@5.1.0"]
        );
        let refused = tree_additions(&lock(&[lodash, express, internal]), dir.path());
        let refused = refused.unwrap_err().to_string();
        assert!(
            refused.contains("not from the public registry"),
            "{refused}"
        );
        // Pinned from the mirror already: the lockfile install is what refuses.
        std::fs::write(
            dir.path().join("package-lock.json"),
            lock(&[lodash, internal]),
        )
        .unwrap();
        assert!(tree_additions(&lock(&[lodash, internal]), dir.path())
            .unwrap()
            .is_empty());
        assert!(locked_install(&argv("npm ci"), dir.path()).is_err());
    }

    #[test]
    fn dependencies_without_a_lockfile_refuse_the_install() {
        let argv =
            |cmd: &str| -> Vec<String> { cmd.split_whitespace().map(String::from).collect() };
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
        // Nothing to install: the guard lets the command run.
        write("package.json", r#"{"name": "app", "dependencies": {}}"#);
        assert!(!locked_install(&argv("npm install"), dir.path()).unwrap());
        write(
            "package.json",
            r#"{"dependencies": {"left-pad": "^1.3.0"}}"#,
        );
        let refused = locked_install(&argv("npm install"), dir.path()).unwrap_err();
        let refused = refused.to_string();
        assert!(
            refused.contains("package.json declares dependencies")
                && refused.contains("--package-lock-only")
                && refused.contains("without `kalascan guard --`"),
            "{refused}"
        );
        // A lockfile that is empty, and one of another ecosystem, pin nothing here.
        write("bun.lock", r#"{"lockfileVersion": 1}"#);
        write(
            "Cargo.lock",
            "[[package]]\nname = \"serde\"\nversion = \"1.0.203\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        );
        assert!(locked_install(&argv("bun install"), dir.path()).is_err());
        // A bun.lock with a package pins what `bun install` runs, and only
        // that command: npm ci does not read bun.lock.
        write(
            "bun.lock",
            r#"{"packages": {"left-pad": ["left-pad@1.3.0", "", {}, "sha512-x"]}}"#,
        );
        assert!(locked_install(&argv("bun install"), dir.path()).unwrap());
        assert!(locked_install(&argv("npm ci"), dir.path()).is_err());
        write(
            "npm-shrinkwrap.json",
            r#"{"packages": {"node_modules/left-pad": {"version": "1.3.0"}}}"#,
        );
        assert!(locked_install(&argv("npm ci"), dir.path()).unwrap());
        // Without uv.lock, `uv sync` resolves and installs in one step; a
        // pdm.lock here is not what uv reads.
        write(
            "pyproject.toml",
            "[project]\nname = \"app\"\ndependencies = [\"requests\"]\n",
        );
        write(
            "pdm.lock",
            "[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\n",
        );
        assert!(locked_install(&argv("uv sync"), dir.path()).is_err());
        write(
            "uv.lock",
            "[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        );
        assert!(locked_install(&argv("uv sync"), dir.path()).unwrap());
        // A lockfile of another package manager is not read for the hint.
        let refused = locked_install(&argv("pnpm install"), dir.path()).unwrap_err();
        assert!(
            refused.to_string().contains("pnpm install --lockfile-only"),
            "{refused}"
        );
    }

    #[test]
    fn pip_report_lists_what_the_install_adds() {
        let report = r#"{"version": "1", "install": [
            {"download_info": {}, "metadata": {"name": "requests", "version": "2.32.3"}},
            {"metadata": {"name": "urllib3", "version": "2.2.3"}},
            {"metadata": {"name": "broken"}}]}"#;
        assert_eq!(
            super::pip_report_targets(report).unwrap(),
            ["pypi:requests==2.32.3", "pypi:urllib3==2.2.3"]
        );
        assert!(super::pip_report_targets("not json").is_err());
    }
}
