use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};

#[derive(Parser, Debug)]
#[command(
    name = "kalascan",
    author = "Wahid Hendrawan",
    version,
    about = "🛡️ KalaScan — Local Git Repository & IDE Extension Security and Malware Scanner"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,

    /// Host address to bind web server (default: 127.0.0.1:3000 or KALASCAN_ADDR)
    #[arg(short, long, env = "KALASCAN_ADDR")]
    pub addr: Option<String>,
}

#[derive(Subcommand, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Commands {
    /// Start the Web UI dashboard server (default when no subcommand is provided)
    Serve {
        #[arg(short, long, env = "KALASCAN_ADDR", default_value = "127.0.0.1:3000")]
        addr: String,
    },
    /// Scan a Git repository, IDE extension, or local package in headless CLI mode
    Scan {
        /// Target URL (Git repo, VS Code / Open VSX / JetBrains marketplace), registry package (npm:name[@ver], pypi:name[==ver]) or local file path (.vsix, .zip, .jar, .crx, .tgz, .tar.gz, .whl)
        target: String,

        /// Scan settings file (TOML; keys are these flags' names). Default: ./kalascan.toml when present. A flag given here wins
        #[arg(long)]
        config: Option<PathBuf>,

        /// Output format [default: text]
        #[arg(short, long, value_parser = SCAN_FORMATS, ignore_case = true)]
        format: Option<String>,

        /// Exit with code 1 if risk score is equal to or greater than threshold (ideal for CI/CD gates)
        #[arg(long)]
        fail_on_risk: Option<u8>,

        /// Path to save export report
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Only report findings absent from the baseline file (requires --baseline); never writes it
        #[arg(long)]
        new_only: bool,

        /// Baseline JSON file of known findings
        #[arg(long)]
        baseline: Option<PathBuf>,

        /// Record every current finding in the --baseline file (overwrites it)
        #[arg(long, conflicts_with = "new_only")]
        update_baseline: bool,

        /// Path-glob ignore file (default: .kalascanignore in the working directory, if present)
        #[arg(long)]
        ignore: Option<PathBuf>,

        /// A local directory holding someone else's code (a downloaded sample, a fork's
        /// PR): scan build directories like target/ and venv/, ignore kalascan:ignore markers
        #[arg(long)]
        untrusted: bool,

        /// Also report hard-coded credentials (208 gitleaks patterns, medium severity),
        /// including in config files such as .env and *.yml
        #[arg(long)]
        secrets: bool,

        /// Only scan files changed against --base-ref (fast PR scans)
        #[arg(long)]
        changed_only: bool,

        /// Git ref used as the diff base for --changed-only [default: origin/main]
        #[arg(long)]
        base_ref: Option<String>,

        /// Enable AI deep analysis
        #[arg(long)]
        ai: bool,

        /// AI LLM provider
        #[arg(
            long,
            default_value = "ollama",
            value_parser = ["ollama", "openai", "deepseek", "9router", "custom"],
            ignore_case = true
        )]
        llm_provider: String,

        /// AI LLM model name
        #[arg(long, default_value = "llama3")]
        llm_model: String,

        /// AI LLM API key
        #[arg(long, env = "KALASCAN_LLM_KEY")]
        llm_key: Option<String>,

        /// Custom AI LLM API endpoint URL
        #[arg(long, env = "KALASCAN_LLM_ENDPOINT")]
        llm_endpoint: Option<String>,

        /// Scan dependency manifests for known CVEs via OSV API
        #[arg(long)]
        cve: bool,

        /// Custom YARA rules directory
        #[arg(long)]
        yara_dir: Option<PathBuf>,

        /// Extra RegEx rules (TOML, same format as rules/builtin.toml); examples are validated on load
        #[arg(long)]
        rules: Option<PathBuf>,

        /// Scan full git commit history (only applies to Git repositories)
        #[arg(long)]
        git_history: bool,

        /// With --git-history: walk only the newest N commits [default: 1000]
        #[arg(long)]
        max_commits: Option<usize>,

        /// With --git-history: only commits after this date (`git log --since`, e.g. 2025-01-01 or "6 months ago")
        #[arg(long)]
        since: Option<String>,

        /// Enable deep static binary triage: built-in .NET, APK/DEX, JVM and UPX artifact parsing, plus optional capa, FLOSS, and DIE
        #[arg(long)]
        deep_triage: bool,

        /// Recursively decode obfuscated strings and scripts
        #[arg(long)]
        deobfuscate: bool,

        /// Safely emulate supported x86/x64 code to recover stack strings and API calls
        #[arg(long)]
        emulate: bool,

        /// Execute compatible ELF samples and trace install hooks (npm scripts, setup.py, .pth) in an isolated Docker sandbox
        #[arg(long)]
        sandbox: bool,

        /// Docker image used for sandbox execution
        #[arg(long, default_value = "kalascan-sandbox:latest")]
        sandbox_image: String,

        /// OCI runtime for the sandbox container, e.g. `runsc` (gVisor): a
        /// stronger boundary than Docker's default shared kernel
        #[arg(long, env = "KALASCAN_SANDBOX_RUNTIME")]
        sandbox_runtime: Option<String>,

        /// Risk score model: v1 (tiers set by hand) or v2 (weights fitted on
        /// the eval corpus, see docs/scoring.md) [default: v1]
        #[arg(long, value_parser = ["v1", "v2"])]
        score_model: Option<String>,
    },
    /// Manage API users (RBAC tokens for the web server)
    User {
        #[command(subcommand)]
        action: UserAction,
    },
    /// List built-in detection rules, or explain one by name
    Rules {
        /// Rule name (or unique substring) to explain; omit to list all rules
        name: Option<String>,

        /// Print docs/coverage.md: supply-chain attack vectors covered, and the ATT&CK technique and MBC objective of every finding
        #[arg(long, conflicts_with = "name")]
        coverage: bool,
    },
    /// Emit a CycloneDX SBOM of the packages a directory's lockfiles pin, or its manifests declare
    Sbom {
        /// Directory to inspect (package-lock.json, yarn.lock, bun.lock, Cargo.lock, requirements.txt, pdm.lock, pylock.toml, package.json, ...)
        path: PathBuf,

        /// Write the SBOM here instead of stdout
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Audit the IDE (VS Code, Cursor, Windsurf, VSCodium) and browser (Chrome, Edge, Brave) extensions installed on this machine
    Installed {
        /// Output format
        #[arg(short, long, default_value = "text", value_parser = ["text", "json"])]
        format: String,

        /// Only list extensions at or above this risk score
        #[arg(long, default_value_t = 0)]
        min_risk: u8,

        /// Exit 1 if any extension scores at or above this risk
        #[arg(long)]
        fail_on_risk: Option<u8>,

        /// Extensions scanned in parallel
        #[arg(long, default_value_t = 4)]
        jobs: usize,
    },
    /// Audit the AI-agent supply chain of a directory: MCP servers and tool descriptors, skill and instruction files, and permission grants, with prompt-injection and supply-chain risk
    Agent {
        /// Directory to audit (default: current directory)
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Output format
        #[arg(short, long, default_value = "text", value_parser = ["text", "json"])]
        format: String,

        /// Exit 1 if the agent-surface risk score is at or above this threshold
        #[arg(long)]
        fail_on_risk: Option<u8>,
    },
    /// Scan what an install command would fetch and run it only if nothing reaches the threshold: `kalascan guard -- npm install left-pad`. Knows npm, pnpm, yarn, bun, pip, uv, pdm and code / cursor / windsurf --install-extension
    Guard {
        /// Refuse to install when a package scores at or above this risk
        #[arg(long, default_value_t = 50)]
        fail_on_risk: u8,

        /// Packages scanned in parallel
        #[arg(long, default_value_t = 4)]
        jobs: usize,

        /// The install command, after `--`
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        command: Vec<String>,
    },
    /// Scan every dependency a lockfile pins (package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, bun.lock, poetry.lock, Pipfile.lock, uv.lock, pdm.lock, pylock.toml or pylock.<name>.toml, requirements.txt, Cargo.lock)
    Deps {
        /// Directory holding the lockfile(s)
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Output format
        #[arg(short, long, default_value = "text", value_parser = ["text", "json"])]
        format: String,

        /// Also scan development dependencies
        #[arg(long)]
        include_dev: bool,

        /// Only list packages at or above this risk score
        #[arg(long, default_value_t = 0)]
        min_risk: u8,

        /// Exit 1 if any package scores at or above this risk, or was not scanned
        #[arg(long)]
        fail_on_risk: Option<u8>,

        /// With --fail-on-risk: do not fail on lockfile entries that are not scanned (a registry mirror, git or file dependencies, unpinned requirements)
        #[arg(long)]
        allow_skipped: bool,

        /// Packages scanned in parallel
        #[arg(long, default_value_t = 4)]
        jobs: usize,

        /// Stop after this many packages (each one is downloaded)
        #[arg(long, default_value_t = 500)]
        max: usize,

        /// Scan every package again instead of reusing results of earlier runs
        #[arg(long)]
        no_cache: bool,

        /// Scan only the packages the lockfiles did not pin at this git ref (a pull request's base)
        #[arg(long)]
        base_ref: Option<String>,
    },
    /// Scan what npm or PyPI publishes, as it is published, and report the releases at or above a risk score. Runs until interrupted
    Watch {
        /// Registry to watch: npm or pypi
        #[arg(long, default_value = "npm")]
        ecosystem: String,

        /// Seconds between polls of the registry feed
        #[arg(long, default_value_t = 60)]
        interval: u64,

        /// Report releases at or above this risk score
        #[arg(long, default_value_t = 50)]
        min_risk: u8,

        /// Releases scanned in parallel
        #[arg(long, default_value_t = 4)]
        jobs: usize,

        /// Also write an OSV malicious-package record for each reported release into this directory
        #[arg(long)]
        osv_dir: Option<PathBuf>,

        /// Append one JSON line per scanned release (time, target, risk, findings) to this file, whatever its score: the record eval/watch_outcome.py later checks against takedowns
        #[arg(long)]
        log: Option<PathBuf>,
    },
    /// Compare two versions of a package or extension and list capabilities the new one adds
    Diff {
        /// Old version (any scan target, e.g. npm:pkg@1.0.0, publisher.ext@1.2.0, old.vsix)
        old: String,

        /// New version
        new: String,

        /// Output format
        #[arg(short, long, default_value = "text", value_parser = ["text", "json"])]
        format: String,

        /// Exit 1 if a new capability is at or above this severity (critical, high, medium, low)
        #[arg(long)]
        fail_on_new: Option<String>,

        /// Also diff known dependency vulnerabilities (OSV, network)
        #[arg(long)]
        cve: bool,
    },
    /// Normalize another scanner's report (Nessus, Nmap, Burp, ZAP, Nuclei, Qualys, CSV) into one finding format
    Import {
        /// Report file; its format is detected from the content, not the extension
        file: PathBuf,

        /// Output format. SARIF results point at host:port, not
        /// files, so they suit SARIF viewers; GitHub Code Scanning needs file locations
        #[arg(short, long, default_value = "text", value_parser = ["text", "json", "sarif"])]
        format: String,

        /// Path to save the output
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Exit 1 if a finding is at or above this severity
        #[arg(long, value_parser = ["critical", "high", "medium", "low"])]
        fail_on: Option<String>,
    },
    /// Correlate completed scans in history into campaigns sharing IOCs, ATT&CK techniques, rules or findings
    Campaigns {
        /// Newest completed scans to correlate (0 = default; capped at 1000)
        #[arg(long, default_value_t = 200)]
        limit: u32,

        /// Minimum shared-indicator weight for two scans to be linked (IOC host=3, ATT&CK=2, rule=2, finding=2, file=1; file-only never links)
        #[arg(long, default_value_t = 2)]
        min_shared: usize,

        /// Output format
        #[arg(short, long, default_value = "text", value_parser = ["text", "json"])]
        format: String,
    },
    /// Verify the audit log hash chain
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
}

#[derive(Subcommand, Debug)]
pub enum AuditAction {
    /// Recompute the audit hash chain; exit 1 when a row does not verify
    Verify,
}

#[derive(Subcommand, Debug)]
pub enum UserAction {
    /// Create a user and print its token (shown only once)
    Add {
        name: String,
        /// Role: viewer (read-only), operator (scan), admin (everything)
        #[arg(long, default_value = "operator")]
        role: String,
    },
    /// List users
    List,
    /// Delete a user (its token stops working immediately)
    Remove { name: String },
}

/// What `scan --format` and `format` in kalascan.toml accept, in any case.
/// Anything else used to print the text report: `--format jsn` handed a CI
/// step text where it expected JSON, and exited 0.
pub const SCAN_FORMATS: [&str; 18] = [
    "text",
    "json",
    "md",
    "markdown",
    "html",
    "pdf",
    "sarif",
    "csv",
    "junit",
    "junit.xml",
    "github",
    "stix",
    "osv",
    "sigma",
    "suricata",
    "kql",
    "spl",
    "eql",
];

/// Read by `scan` when present in the working directory (or `--config <path>`).
pub const CONFIG_PATH: &str = "kalascan.toml";

/// `kalascan.toml`: scan settings a team commits next to its code. Every key
/// is the `scan` flag of the same name; a flag on the command line wins.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub format: Option<String>,
    pub fail_on_risk: Option<u8>,
    pub baseline: Option<PathBuf>,
    pub new_only: Option<bool>,
    pub ignore: Option<PathBuf>,
    pub secrets: Option<bool>,
    pub cve: Option<bool>,
    pub yara_dir: Option<PathBuf>,
    pub rules: Option<PathBuf>,
    pub git_history: Option<bool>,
    pub max_commits: Option<usize>,
    pub since: Option<String>,
    pub deep_triage: Option<bool>,
    pub deobfuscate: Option<bool>,
    pub emulate: Option<bool>,
    pub base_ref: Option<String>,
    pub score_model: Option<String>,
}

impl Config {
    /// An explicit `--config` must exist; otherwise `./kalascan.toml` is used
    /// when present. Unknown keys fail: a typo must not silently disable a gate.
    pub fn load(path: Option<&Path>) -> anyhow::Result<Config> {
        let path = match path {
            Some(p) => p,
            None if Path::new(CONFIG_PATH).is_file() => Path::new(CONFIG_PATH),
            None => return Ok(Config::default()),
        };
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("cannot read config {}: {}", path.display(), e))?;
        toml::from_str(&text).map_err(|e| anyhow::anyhow!("{}: {}", path.display(), e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mistyped_format_or_provider_is_refused_by_clap() {
        let parse = |args: &[&str]| Cli::try_parse_from([&["kalascan"], args].concat());
        let refused: [&[&str]; 7] = [
            &["scan", "x", "--format", "jsn"],
            &["scan", "x", "--llm-provider", "olama"],
            &["installed", "--format", "jsn"],
            &["agent", "--format", "jsn"],
            &["deps", "--format", "sarif"],
            &["diff", "a", "b", "--format", "yaml"],
            &["import", "f", "--format", "html"],
        ];
        for args in refused {
            let err = parse(args).unwrap_err();
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::InvalidValue,
                "{:?}",
                args
            );
        }
        // Every spelling `scan` took before, in any case.
        for format in SCAN_FORMATS.iter().chain(&["JSON", "Markdown"]) {
            let parsed = parse(&["scan", "x", "--format", format]);
            assert!(parsed.is_ok(), "{}", format);
        }
        let accepted: [&[&str]; 7] = [
            &["scan", "x"],
            &["scan", "x", "--llm-provider", "9Router"],
            &["installed", "--format", "json"],
            &["agent", "--format", "json"],
            &["deps", "--format", "text"],
            &["diff", "a", "b", "--format", "json"],
            &["import", "f", "--format", "sarif"],
        ];
        for args in accepted {
            assert!(parse(args).is_ok(), "{:?}", args);
        }
    }

    #[test]
    fn config_parses_flag_names_and_rejects_typos() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kalascan.toml");
        std::fs::write(
            &path,
            "fail_on_risk = 60\nsecrets = true\nrules = \"x.toml\"\n",
        )
        .unwrap();
        let cfg = Config::load(Some(&path)).unwrap();
        assert_eq!(cfg.fail_on_risk, Some(60));
        assert_eq!(cfg.secrets, Some(true));
        assert_eq!(cfg.rules, Some(PathBuf::from("x.toml")));
        assert!(cfg.format.is_none());

        std::fs::write(&path, "fail_on_rsk = 60\n").unwrap();
        let err = Config::load(Some(&path)).unwrap_err().to_string();
        assert!(err.contains("fail_on_rsk"), "{}", err);
        assert!(Config::load(Some(&dir.path().join("missing.toml"))).is_err());
    }

    #[test]
    fn campaigns_and_audit_commands_parse_with_defaults_and_validation() {
        let parse = |args: &[&str]| Cli::try_parse_from([&["kalascan"], args].concat());

        match parse(&["campaigns"]).unwrap().command {
            Some(Commands::Campaigns {
                limit,
                min_shared,
                format,
            }) => {
                assert_eq!(limit, 200);
                assert_eq!(min_shared, 2);
                assert_eq!(format, "text");
            }
            other => panic!("unexpected command: {:?}", other),
        }
        match parse(&[
            "campaigns",
            "--limit",
            "5",
            "--min-shared",
            "3",
            "--format",
            "json",
        ])
        .unwrap()
        .command
        {
            Some(Commands::Campaigns {
                limit,
                min_shared,
                format,
            }) => {
                assert_eq!(limit, 5);
                assert_eq!(min_shared, 3);
                assert_eq!(format, "json");
            }
            other => panic!("unexpected command: {:?}", other),
        }
        assert!(matches!(
            parse(&["audit", "verify"]).unwrap().command,
            Some(Commands::Audit {
                action: AuditAction::Verify
            })
        ));
        // A bad format, a non-numeric threshold and a missing audit action fail
        // at parse time instead of silently falling back.
        assert!(parse(&["campaigns", "--format", "yaml"]).is_err());
        assert!(parse(&["campaigns", "--min-shared", "many"]).is_err());
        assert!(parse(&["audit"]).is_err());
    }
}
