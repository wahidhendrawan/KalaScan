//! End-to-end checks for cross-scan campaigns and audit-chain verification.
//!
//! Everything runs offline on synthetic rows in a temporary history database:
//! the `campaigns` and `audit verify` commands, and the `/api/campaigns` and
//! `/api/audit/verify` HTTP endpoints (including worker/viewer/admin roles and
//! a tampered audit row). No real malware or network is involved.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};

fn kalascan(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kalascan"))
        .current_dir(cwd)
        .env_remove("KALASCAN_HOME")
        .env_remove("KALASCAN_TOKEN")
        .args(args)
        .output()
        .expect("kalascan runs")
}

fn stdout(run: &Output) -> String {
    String::from_utf8_lossy(&run.stdout).to_string()
}

fn stderr(run: &Output) -> String {
    String::from_utf8_lossy(&run.stderr).to_string()
}

fn ok_json(run: &Output) -> Value {
    assert!(
        run.status.success(),
        "command failed: {}\n{}",
        stdout(run),
        stderr(run)
    );
    serde_json::from_slice(&run.stdout).expect("valid JSON on stdout")
}

fn create_user(cwd: &Path, name: &str, role: &str) -> String {
    let run = kalascan(cwd, &["user", "add", name, "--role", role]);
    assert!(run.status.success(), "user add failed: {}", stderr(&run));
    stdout(&run)
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("ks_"))
        .expect("the new token is printed once")
        .to_string()
}

/// Insert two scans sharing an IOC host, an ATT&CK technique, a rule, a
/// finding fingerprint and a file, one unrelated completed scan, and one queued
/// scan that must be ignored. The first `campaigns` call creates the schema.
fn seed_campaign_history(cwd: &Path) {
    let init = kalascan(cwd, &["campaigns", "--format", "json"]);
    let report = ok_json(&init);
    assert_eq!(report["campaigns"], json!([]));

    let db = rusqlite::Connection::open(cwd.join("kalascan.db")).unwrap();
    let shared_rules = r#"[{"file_path":"extension/a.js","line_number":1,"matched_pattern":"eval() Usage","severity":"high","context":"eval(atob('YWxlcnQoMSk='))"}]"#;
    let shared_iocs = r#"[{"kind":"url","value":"https://campaign-c2.bad-c2.ru/gate","host":"campaign-c2.bad-c2.ru","files":["extension/a.js"]}]"#;
    let shared_ttp = r#"{"engine":"test","techniques":[{"id":"T1059","name":"Command and Scripting Interpreter","tactic":"Execution","sources":["rule:eval() Usage"],"observations":1,"severity":"high"}],"tactics":[],"coverage_score":0,"notes":[]}"#;
    let unrelated_rules = r#"[{"file_path":"extension/b.js","line_number":1,"matched_pattern":"Discord Webhook","severity":"high","context":"https://discord.com/api/webhooks/x"}]"#;
    let unrelated_iocs = r#"[{"kind":"url","value":"https://discord.com/api/webhooks/x","host":"discord.com","files":["extension/b.js"]}]"#;
    let unrelated_ttp = r#"{"engine":"test","techniques":[{"id":"T1567.004","name":"Exfiltration Over Web Service","tactic":"Exfiltration","sources":["rule:Discord Webhook"],"observations":1,"severity":"high"}],"tactics":[],"coverage_score":0,"notes":[]}"#;

    let insert = |id: &str,
                  timestamp: &str,
                  risk: u8,
                  status: &str,
                  rules: &str,
                  iocs: &str,
                  ttp: Option<&str>| {
        db.execute(
            "INSERT INTO scan_history
                (id, repo_url, timestamp, total_files, scanned_files, risk_score,
                 total_matches, status, rule_matches_json, ttp_json, iocs_json, warnings_json)
             VALUES (?1, ?2, ?3, 1, 1, ?4, 1, ?5, ?6, ?7, ?8, '[]')",
            rusqlite::params![
                id,
                format!("https://github.com/acme/{id}"),
                timestamp,
                risk as i64,
                status,
                rules,
                ttp,
                iocs,
            ],
        )
        .unwrap();
    };

    insert(
        "scan-a",
        "2026-01-01T00:00:00Z",
        70,
        "completed",
        shared_rules,
        shared_iocs,
        Some(shared_ttp),
    );
    insert(
        "scan-b",
        "2026-01-02T00:00:00Z",
        35,
        "completed",
        shared_rules,
        shared_iocs,
        Some(shared_ttp),
    );
    insert(
        "scan-c",
        "2026-01-03T00:00:00Z",
        10,
        "completed",
        unrelated_rules,
        unrelated_iocs,
        Some(unrelated_ttp),
    );
    insert(
        "scan-queued",
        "2026-01-04T00:00:00Z",
        0,
        "queued",
        "[]",
        "[]",
        None,
    );
}

#[test]
fn cli_campaigns_correlates_synthetic_history() {
    let dir = tempfile::tempdir().unwrap();
    seed_campaign_history(dir.path());

    let run = kalascan(dir.path(), &["campaigns", "--format", "json"]);
    let report = ok_json(&run);
    assert_eq!(report["scans_considered"], 3);
    assert_eq!(report["min_shared"], 2);
    assert_eq!(report["total_campaigns"], 1);
    assert_eq!(report["scans_in_campaigns"], 2);
    assert_eq!(report["truncated"], false);

    let campaigns = report["campaigns"].as_array().unwrap();
    assert_eq!(campaigns.len(), 1);
    let campaign = &campaigns[0];
    let id = campaign["id"].as_str().unwrap();
    assert!(id.starts_with("campaign-"), "{}", id);
    assert_eq!(id.len(), "campaign-".len() + 16);
    assert_eq!(campaign["scan_count"], 2);
    assert_eq!(campaign["scan_ids"], json!(["scan-a", "scan-b"]));
    assert_eq!(campaign["max_risk_score"], 70);
    assert_eq!(campaign["risk_level"], "danger");
    assert_eq!(campaign["first_seen"], "2026-01-01T00:00:00Z");
    assert_eq!(campaign["last_seen"], "2026-01-02T00:00:00Z");
    let shared = &campaign["shared"];
    assert_eq!(
        shared["ioc_hosts"][0],
        json!({ "value": "campaign-c2.bad-c2.ru", "scans": 2 })
    );
    assert_eq!(
        shared["techniques"][0],
        json!({ "value": "T1059", "scans": 2 })
    );
    assert_eq!(
        shared["rules"][0],
        json!({ "value": "eval---usage", "scans": 2 })
    );
    assert_eq!(
        shared["files"][0],
        json!({ "value": "extension/a.js", "scans": 2 })
    );
    assert_eq!(shared["fingerprints"].as_array().unwrap().len(), 1);

    // Text report names the campaign and its strongest shared indicators.
    let text_run = kalascan(dir.path(), &["campaigns"]);
    assert!(text_run.status.success(), "{}", stderr(&text_run));
    let text = stdout(&text_run);
    assert!(text.contains("Cross-scan campaign report"), "{}", text);
    assert!(text.contains(id), "{}", text);
    assert!(text.contains("campaign-c2.bad-c2.ru (2 scans)"), "{}", text);
    assert!(text.contains("T1059 (2 scans)"), "{}", text);
    assert!(text.contains("scan-a, scan-b"), "{}", text);

    // `--limit` keeps the newest completed scans: only scan-c remains.
    let limited = ok_json(&kalascan(
        dir.path(),
        &["campaigns", "--format", "json", "--limit", "1"],
    ));
    assert_eq!(limited["scans_considered"], 1);
    assert_eq!(limited["campaigns"], json!([]));

    // The threshold is the shared-indicator weight, not a scan count.
    let strict = ok_json(&kalascan(
        dir.path(),
        &["campaigns", "--format", "json", "--min-shared", "100"],
    ));
    assert_eq!(strict["campaigns"], json!([]));

    // The report is deterministic for the same history.
    let repeat = kalascan(dir.path(), &["campaigns", "--format", "json"]);
    assert_eq!(run.stdout, repeat.stdout);

    // Malformed options are refused by clap before touching the database.
    let bad_threshold = kalascan(dir.path(), &["campaigns", "--min-shared", "many"]);
    assert_eq!(bad_threshold.status.code(), Some(2));
    let bad_format = kalascan(dir.path(), &["campaigns", "--format", "yaml"]);
    assert_eq!(bad_format.status.code(), Some(2));
}

#[test]
fn cli_audit_verify_accepts_a_fresh_chain_and_fails_after_tampering() {
    let dir = tempfile::tempdir().unwrap();

    // Empty database: nothing to verify, exit 0 and no head hash.
    let empty = kalascan(dir.path(), &["audit", "verify"]);
    assert!(empty.status.success(), "{}", stderr(&empty));
    let output = stdout(&empty);
    assert!(
        output.contains("audit chain OK: 0 rows verified"),
        "{}",
        output
    );
    assert!(!output.contains("head hash"), "{}", output);

    // Two CLI actions append two chained rows.
    create_user(dir.path(), "alice", "admin");
    create_user(dir.path(), "bob", "viewer");
    let verify = kalascan(dir.path(), &["audit", "verify"]);
    assert!(verify.status.success(), "{}", stderr(&verify));
    let output = stdout(&verify);
    assert!(
        output.contains("audit chain OK: 2 rows verified"),
        "{}",
        output
    );
    assert!(output.contains("head hash: "), "{}", output);

    // Edit a stored row directly in SQLite; verification must fail with exit 1.
    let db = rusqlite::Connection::open(dir.path().join("kalascan.db")).unwrap();
    db.execute("UPDATE audit_log SET detail = 'tampered' WHERE id = 2", [])
        .unwrap();
    let broken = kalascan(dir.path(), &["audit", "verify"]);
    assert_eq!(
        broken.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        stdout(&broken),
        stderr(&broken)
    );
    let output = stdout(&broken);
    assert!(output.contains("audit chain BROKEN at row 2"), "{}", output);
    assert!(output.contains("hash mismatch"), "{}", output);
}

/// `kalascan serve` on a free loopback port, killed when the test ends.
struct Server {
    child: Child,
    base: String,
    cwd: tempfile::TempDir,
}

impl Server {
    async fn start_in(cwd: tempfile::TempDir) -> Server {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let child = Command::new(env!("CARGO_BIN_EXE_kalascan"))
            .current_dir(cwd.path())
            .env_remove("KALASCAN_HOME")
            .env_remove("KALASCAN_TOKEN")
            .env("RUST_LOG", "off")
            .args(["serve", "--addr", &format!("127.0.0.1:{}", port)])
            .spawn()
            .unwrap();
        let server = Server {
            child,
            base: format!("http://127.0.0.1:{}", port),
            cwd,
        };
        for _ in 0..100 {
            if reqwest::get(format!("{}/healthz", server.base))
                .await
                .is_ok()
            {
                return server;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("server did not come up on {}", server.base);
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn db_path(server: &Server) -> PathBuf {
    server.cwd.path().join("kalascan.db")
}

#[tokio::test]
async fn api_campaigns_and_audit_verify_enforce_roles_and_report_tampering() {
    let dir = tempfile::tempdir().unwrap();
    seed_campaign_history(dir.path());
    let admin = create_user(dir.path(), "alice", "admin");
    let viewer = create_user(dir.path(), "bob", "viewer");
    let server = Server::start_in(dir).await;
    let http = reqwest::Client::new();

    // Under auth, reads need a token even for /api/campaigns.
    let response = http
        .get(format!("{}/api/campaigns", server.base))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 401);

    // A viewer may read campaigns, same access as /api/history.
    let response = http
        .get(format!(
            "{}/api/campaigns?limit=200&min_shared=2",
            server.base
        ))
        .bearer_auth(&viewer)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let report: Value = response.json().await.unwrap();
    assert_eq!(report["scans_considered"], 3);
    assert_eq!(report["total_campaigns"], 1);
    assert_eq!(
        report["campaigns"][0]["scan_ids"],
        json!(["scan-a", "scan-b"])
    );
    assert_eq!(report["campaigns"][0]["max_risk_score"], 70);
    assert_eq!(
        report["campaigns"][0]["shared"]["techniques"][0]["value"],
        "T1059"
    );

    // Query parameters reach the correlation, and malformed ones are a 400.
    let one: Value = http
        .get(format!("{}/api/campaigns?limit=1", server.base))
        .bearer_auth(&viewer)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(one["scans_considered"], 1);
    assert_eq!(one["campaigns"], json!([]));
    let bad = http
        .get(format!("{}/api/campaigns?min_shared=abc", server.base))
        .bearer_auth(&viewer)
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);

    // The old /api/audit shape is unchanged: no hash columns appear in entries.
    let forbidden = http
        .get(format!("{}/api/audit", server.base))
        .bearer_auth(&viewer)
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), 403);
    let audit: Value = http
        .get(format!("{}/api/audit", server.base))
        .bearer_auth(&admin)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(audit["success"], true);
    let first = &audit["entries"][0];
    assert!(first["action"].is_string(), "{}", first);
    assert!(first.get("hash").is_none(), "{}", first);
    assert!(first.get("prev_hash").is_none(), "{}", first);

    // /api/audit/verify is admin-only; the chain built so far verifies.
    let forbidden = http
        .get(format!("{}/api/audit/verify", server.base))
        .bearer_auth(&viewer)
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), 403);
    let status: Value = http
        .get(format!("{}/api/audit/verify", server.base))
        .bearer_auth(&admin)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["ok"], true, "{}", status);
    assert!(status["count"].as_u64().unwrap() >= 2, "{}", status);
    assert_eq!(status["first_broken_id"], Value::Null);
    assert!(status["head_hash"].is_string(), "{}", status);

    // Tamper the first audit row while the server runs; both the API and the
    // CLI report the same first broken row and the CLI exits non-zero.
    let db = rusqlite::Connection::open(db_path(&server)).unwrap();
    db.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
    db.execute("UPDATE audit_log SET actor = 'mallory' WHERE id = 1", [])
        .unwrap();
    let status: Value = http
        .get(format!("{}/api/audit/verify", server.base))
        .bearer_auth(&admin)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["ok"], false, "{}", status);
    assert_eq!(status["first_broken_id"], 1);
    assert!(
        status["reason"].as_str().unwrap().contains("hash mismatch"),
        "{}",
        status
    );
    let cli = kalascan(server.cwd.path(), &["audit", "verify"]);
    assert_eq!(
        cli.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        stdout(&cli),
        stderr(&cli)
    );
    assert!(
        stdout(&cli).contains("audit chain BROKEN at row 1"),
        "{}",
        stdout(&cli)
    );
}
