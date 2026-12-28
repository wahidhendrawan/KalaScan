use crate::{ScanRequest, ScanResult};
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

const DB_FILENAME: &str = "kalascan.db";

fn db_path() -> PathBuf {
    let mut path = dirs_or_cwd();
    path.push(DB_FILENAME);
    path
}

/// `KALASCAN_HOME`, else the working directory. Opened by `serve` and `user`
/// only: a CLI scan keeps no history and leaves no file behind.
fn dirs_or_cwd() -> PathBuf {
    if let Some(home) = std::env::var_os("KALASCAN_HOME") {
        PathBuf::from(home)
    } else {
        std::env::current_dir().unwrap_or_default()
    }
}

pub(crate) fn open_db() -> Result<Connection> {
    let conn = Connection::open(db_path())
        .with_context(|| format!("Failed to open database at {:?}", db_path()))?;
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;")
        .context("Failed to set pragmas")?;
    Ok(conn)
}

/// Schema version applied by `migrate`. Bump when adding a migration step.
const SCHEMA_VERSION: i64 = 7;

pub fn init_db() -> Result<()> {
    let conn = open_db()?;
    ensure_schema(&conn)?;
    migrate(&conn)
}

/// Apply incremental migrations keyed on `PRAGMA user_version`.
///
/// Version 1 legacy databases were built by `CREATE TABLE IF NOT EXISTS` with
/// per-column `ALTER`s, so they report `user_version = 0` while already having
/// most columns. Step 1 therefore only adds missing columns, then stamps 1.
fn migrate(conn: &Connection) -> Result<()> {
    let current: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if current >= SCHEMA_VERSION {
        return Ok(());
    }

    if current < 1 {
        // Older versions created the table once and never migrated it, so
        // legacy DBs can be missing columns added in later releases.
        const LEGACY_COLUMNS: &[(&str, &str)] = &[
            ("status", "TEXT NOT NULL DEFAULT 'completed'"),
            ("ai_analysis_json", "TEXT"),
            ("rule_matches_json", "TEXT DEFAULT '[]'"),
            ("triage_json", "TEXT"),
            ("deobfuscation_json", "TEXT"),
            ("emulation_json", "TEXT"),
            ("ttp_json", "TEXT"),
            ("sandbox_json", "TEXT"),
        ];
        for (column, decl) in LEGACY_COLUMNS {
            if !column_exists(conn, "scan_history", column)? {
                conn.execute(
                    &format!("ALTER TABLE scan_history ADD COLUMN {} {}", column, decl),
                    [],
                )
                .with_context(|| format!("Failed to add {} column", column))?;
            }
        }
        conn.execute_batch("PRAGMA user_version = 1")?;
    }

    if current < 2 {
        // Scans are now enqueued before they start; index the status column so
        // `list_scans` and queue lookups stay cheap as history grows.
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scan_history_status ON scan_history(status)",
            [],
        )
        .context("Failed to create status index")?;
        conn.execute_batch("PRAGMA user_version = 2")?;
    }

    if current < 3 {
        // v3: multi-user auth + audit log + scan worker persistence.
        if !column_exists(conn, "scan_history", "request_json")? {
            conn.execute("ALTER TABLE scan_history ADD COLUMN request_json TEXT", [])
                .context("Failed to add request_json column")?;
        }
        if !column_exists(conn, "scan_history", "duration_ms")? {
            conn.execute(
                "ALTER TABLE scan_history ADD COLUMN duration_ms INTEGER",
                [],
            )
            .context("Failed to add duration_ms column")?;
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL,
                token_prefix TEXT NOT NULL UNIQUE,
                token_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT,
                detail TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log(timestamp);",
        )
        .context("Failed to create users/audit_log tables")?;
        conn.execute_batch("PRAGMA user_version = 3")?;
    }

    if current < 4 {
        // v4: indicators of compromise extracted per scan.
        if !column_exists(conn, "scan_history", "iocs_json")? {
            conn.execute("ALTER TABLE scan_history ADD COLUMN iocs_json TEXT", [])
                .context("Failed to add iocs_json column")?;
        }
        conn.execute_batch("PRAGMA user_version = 4")?;
    }

    if current < 5 {
        // v5: how the risk score was put together.
        if !column_exists(conn, "scan_history", "score_json")? {
            conn.execute("ALTER TABLE scan_history ADD COLUMN score_json TEXT", [])
                .context("Failed to add score_json column")?;
        }
        conn.execute_batch("PRAGMA user_version = 5")?;
    }

    if current < 6 {
        // v6: requested passes that failed or were cut short.
        if !column_exists(conn, "scan_history", "warnings_json")? {
            conn.execute("ALTER TABLE scan_history ADD COLUMN warnings_json TEXT", [])
                .context("Failed to add warnings_json column")?;
        }
        conn.execute_batch("PRAGMA user_version = 6")?;
    }

    if current < 7 {
        // v7: tamper-evident audit log. Every row commits to the previous
        // row's hash and to its own stored columns; existing rows are
        // backfilled once, in id order.
        for (column, decl) in [("prev_hash", "TEXT"), ("hash", "TEXT")] {
            if !column_exists(conn, "audit_log", column)? {
                conn.execute(
                    &format!("ALTER TABLE audit_log ADD COLUMN {} {}", column, decl),
                    [],
                )
                .with_context(|| format!("Failed to add audit_log.{} column", column))?;
            }
        }
        backfill_audit_chain(conn).context("Failed to backfill audit hash chain")?;
        conn.execute_batch("PRAGMA user_version = 7")?;
    }

    Ok(())
}

pub(crate) fn ensure_schema(conn: &Connection) -> Result<()> {
    conn.execute(
        "CREATE TABLE IF NOT EXISTS scan_history (
            id TEXT PRIMARY KEY,
            repo_url TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            total_files INTEGER NOT NULL,
            scanned_files INTEGER NOT NULL,
            risk_score INTEGER NOT NULL,
            total_matches INTEGER NOT NULL,
            status TEXT NOT NULL,
            ai_analysis_json TEXT,
            rule_matches_json TEXT,
            triage_json TEXT,
            deobfuscation_json TEXT,
            emulation_json TEXT,
            ttp_json TEXT,
            sandbox_json TEXT
        )",
        [],
    )
    .context("Failed to create scan_history table")?;

    migrate(conn)
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({})", table))
        .context("Failed to inspect table schema")?;
    let columns = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .context("Failed to read table schema")?;
    for name in columns {
        if name? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Record a finished scan over its pending row. `Ok(false)`: the row is gone
/// (deleted while the scan ran), and nothing was written.
pub fn save_scan(result: &ScanResult) -> Result<bool> {
    let conn = open_db()?;
    ensure_schema(&conn)?;
    save_scan_on(&conn, result)
}

/// [`save_scan`] on an already-open connection; used by tests and the
/// campaign history loader.
pub(crate) fn save_scan_on(conn: &Connection, result: &ScanResult) -> Result<bool> {
    let ai_json = result
        .ai_analysis
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let rules_json = serde_json::to_string(&result.rule_matches)?;
    let triage_json = result
        .triage
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let deobfuscation_json = result
        .deobfuscation
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let emulation_json = result
        .emulation
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let ttp_json = result.ttp.as_ref().map(serde_json::to_string).transpose()?;
    let sandbox_json = result
        .sandbox
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let iocs_json = serde_json::to_string(&result.iocs)?;
    let score_json = result
        .score_breakdown
        .as_ref()
        .map(serde_json::to_string)
        .transpose()?;
    let warnings_json = serde_json::to_string(&result.warnings)?;

    let updated = conn
        .execute(
            "UPDATE scan_history SET
            status = ?2,
            total_files = ?3,
            scanned_files = ?4,
            risk_score = ?5,
            total_matches = ?6,
            ai_analysis_json = ?7,
            rule_matches_json = ?8,
            triage_json = ?9,
            deobfuscation_json = ?10,
            emulation_json = ?11,
            ttp_json = ?12,
            sandbox_json = ?13,
            iocs_json = ?14,
            duration_ms = COALESCE(?15, duration_ms),
            score_json = ?16,
            warnings_json = ?17
         WHERE id = ?1",
            rusqlite::params![
                result.id,
                result.status,
                result.total_files as i64,
                result.scanned_files as i64,
                result.risk_score as i64,
                result.total_matches as i64,
                ai_json,
                rules_json,
                triage_json,
                deobfuscation_json,
                emulation_json,
                ttp_json,
                sandbox_json,
                iocs_json,
                result.duration_ms.map(|d| d as i64),
                score_json,
                warnings_json,
            ],
        )
        .context("Failed to save scan result")?;

    Ok(updated > 0)
}

/// Persist a queued scan together with the request needed to resume it.
///
/// Scan workers live in-process, so a restart loses unstarted work; storing the
/// request lets the next boot requeue it (`pending_scans`).
pub fn save_pending(id: &str, req: &ScanRequest, timestamp: &str) -> Result<()> {
    let conn = open_db()?;
    ensure_schema(&conn)?;
    // Never persist secrets with the queued request. A repo URL that carried
    // a token is stored without it, so a requeued private clone fails
    // instead of the token sitting in the history table.
    let mut safe = req.clone();
    safe.llm_api_key = None;
    safe.repo_url = crate::redact_credentials(&req.repo_url);
    let request_json = serde_json::to_string(&safe)?;
    conn.execute(
        "INSERT INTO scan_history (id, repo_url, timestamp, total_files, scanned_files, risk_score, total_matches, status, rule_matches_json, request_json)
         VALUES (?1, ?2, ?3, 0, 0, 0, 0, 'queued', '[]', ?4)
         ON CONFLICT(id) DO UPDATE SET status = 'queued', request_json = excluded.request_json",
        rusqlite::params![id, safe.repo_url, timestamp, request_json],
    )
    .context("Failed to insert pending scan")?;
    Ok(())
}

/// Scans that were queued or running when the process stopped.
pub fn pending_scans(limit: u32) -> Result<Vec<(String, ScanRequest)>> {
    let conn = open_db()?;
    let mut stmt = conn
        .prepare(
            "SELECT id, request_json FROM scan_history
             WHERE status IN ('queued', 'running') AND request_json IS NOT NULL
             ORDER BY timestamp ASC LIMIT ?1",
        )
        .context("Failed to prepare pending_scans statement")?;
    let rows = stmt
        .query_map(rusqlite::params![limit], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .context("Failed to query pending scans")?;
    let mut out = Vec::new();
    for row in rows {
        let (id, json) = row.context("Failed to read pending scan")?;
        match serde_json::from_str::<ScanRequest>(&json) {
            Ok(req) => out.push((id, req)),
            // An unreadable request can never be resumed; drop it so the queue
            // does not retry it forever.
            Err(e) => {
                eprintln!("Discarding unresumable scan {}: {}", id, e);
                let _ = delete_scan(&id);
            }
        }
    }
    Ok(out)
}

/// Delete all but the newest `keep` finished scans. Used to bound DB growth.
pub fn prune_scans(keep: u32) -> Result<usize> {
    let conn = open_db()?;
    let affected = conn
        .execute(
            "DELETE FROM scan_history WHERE id NOT IN (
                SELECT id FROM scan_history ORDER BY timestamp DESC LIMIT ?1
             ) AND status NOT IN ('queued', 'running')",
            rusqlite::params![keep],
        )
        .context("Failed to prune scan history")?;
    Ok(affected)
}

/// Columns [`scan_from_row`] expects, in its exact order. Shared by `get_scan`
/// and the campaign history loader so the two can never drift apart.
const SCAN_COLUMNS: &str = "id, repo_url, timestamp, total_files, scanned_files, risk_score, total_matches, status, ai_analysis_json, rule_matches_json, triage_json, deobfuscation_json, emulation_json, ttp_json, sandbox_json, duration_ms, iocs_json, score_json, warnings_json";

fn scan_from_row(row: &rusqlite::Row<'_>) -> Result<ScanResult> {
    let ai_json: Option<String> = row.get(8)?;
    let rules_json: String = row.get(9)?;
    let triage_json: Option<String> = row.get(10)?;
    let deobfuscation_json: Option<String> = row.get(11)?;
    let emulation_json: Option<String> = row.get(12)?;
    let ttp_json: Option<String> = row.get(13)?;
    let sandbox_json: Option<String> = row.get(14)?;

    let ai_analysis = match ai_json {
        Some(s) if !s.is_empty() => serde_json::from_str(&s).ok(),
        _ => None,
    };
    let rule_matches =
        serde_json::from_str(&rules_json).context("Failed to deserialize rule_matches from DB")?;
    let triage = match triage_json {
        Some(s) if !s.is_empty() => serde_json::from_str(&s).ok(),
        _ => None,
    };
    let deobfuscation = match deobfuscation_json {
        Some(s) if !s.is_empty() => serde_json::from_str(&s).ok(),
        _ => None,
    };
    let emulation = match emulation_json {
        Some(s) if !s.is_empty() => serde_json::from_str(&s).ok(),
        _ => None,
    };
    let ttp = match ttp_json {
        Some(s) if !s.is_empty() => serde_json::from_str(&s).ok(),
        _ => None,
    };
    let sandbox = match sandbox_json {
        Some(s) if !s.is_empty() => serde_json::from_str(&s).ok(),
        _ => None,
    };
    let duration_ms: Option<i64> = row.get(15)?;
    let iocs: Vec<crate::iocs::Ioc> = row
        .get::<_, Option<String>>(16)?
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default();
    let score_breakdown = row
        .get::<_, Option<String>>(17)?
        .and_then(|j| serde_json::from_str(&j).ok());
    let warnings: Vec<String> = row
        .get::<_, Option<String>>(18)?
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default();

    Ok(ScanResult {
        id: row.get(0)?,
        repo_url: row.get(1)?,
        timestamp: row.get(2)?,
        total_files: row.get::<_, i64>(3)? as usize,
        scanned_files: row.get::<_, i64>(4)? as usize,
        risk_score: row.get::<_, i64>(5)? as u8,
        total_matches: row.get::<_, i64>(6)? as usize,
        status: row.get(7)?,
        ai_analysis,
        rule_matches,
        triage,
        deobfuscation,
        emulation,
        ttp,
        sandbox,
        duration_ms: duration_ms.map(|d| d as u64),
        iocs,
        score_breakdown,
        warnings,
    })
}

pub fn get_scan(id: &str) -> Result<Option<ScanResult>> {
    let conn = open_db()?;
    ensure_schema(&conn)?;
    get_scan_on(&conn, id)
}

fn get_scan_on(conn: &Connection, id: &str) -> Result<Option<ScanResult>> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {} FROM scan_history WHERE id = ?1",
            SCAN_COLUMNS
        ))
        .context("Failed to prepare get_scan statement")?;

    let mut rows = stmt.query(rusqlite::params![id])?;
    match rows.next()? {
        Some(row) => Ok(Some(scan_from_row(row)?)),
        None => Ok(None),
    }
}

/// Load the newest `limit` completed scans with every JSON column parsed, for
/// cross-scan correlation. Queued, running and failed scans are skipped: only
/// a completed result is evidence a campaign can be built from.
pub fn load_finished_scans(limit: u32) -> Result<Vec<ScanResult>> {
    let conn = open_db()?;
    ensure_schema(&conn)?;
    load_finished_scans_on(&conn, limit)
}

pub(crate) fn load_finished_scans_on(conn: &Connection, limit: u32) -> Result<Vec<ScanResult>> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {} FROM scan_history
             WHERE status = 'completed'
             ORDER BY timestamp DESC, id DESC
             LIMIT ?1",
            SCAN_COLUMNS
        ))
        .context("Failed to prepare load_finished_scans statement")?;
    let mut rows = stmt.query(rusqlite::params![limit])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(scan_from_row(row).context("Failed to read completed scan from DB")?);
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResultSummary {
    pub id: String,
    pub repo_url: String,
    pub timestamp: String,
    pub risk_score: u8,
    pub total_matches: usize,
    pub status: String,
}

pub fn list_scans(limit: u32) -> Result<Vec<ScanResultSummary>> {
    let conn = open_db()?;
    let mut stmt = conn
        .prepare(
            "SELECT id, repo_url, timestamp, risk_score, total_matches, status
             FROM scan_history
             ORDER BY timestamp DESC
             LIMIT ?1",
        )
        .context("Failed to prepare list_scans statement")?;

    let rows = stmt
        .query_map(rusqlite::params![limit], |row| {
            Ok(ScanResultSummary {
                id: row.get(0)?,
                repo_url: row.get(1)?,
                timestamp: row.get(2)?,
                risk_score: row.get::<_, i64>(3)? as u8,
                total_matches: row.get::<_, i64>(4)? as usize,
                status: row.get(5)?,
            })
        })
        .context("Failed to query scan list")?;

    let mut results = Vec::new();
    for row in rows {
        results.push(row.context("Failed to read scan row")?);
    }
    Ok(results)
}

pub fn delete_scan(id: &str) -> Result<()> {
    let conn = open_db()?;
    let affected = conn
        .execute(
            "DELETE FROM scan_history WHERE id = ?1",
            rusqlite::params![id],
        )
        .context("Failed to delete scan")?;
    if affected == 0 {
        anyhow::bail!("Scan with id '{}' not found", id);
    }
    Ok(())
}

/// Open a connection with the schema guaranteed to exist (used by auth).
pub(crate) fn ready_conn() -> Result<Connection> {
    let conn = open_db()?;
    ensure_schema(&conn)?;
    Ok(conn)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: String,
    pub actor: String,
    pub action: String,
    pub target: Option<String>,
    pub detail: Option<String>,
}

/// Previous-hash value committed to by the first row of the audit chain.
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Result of walking `audit_log` and recomputing its SHA-256 hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainStatus {
    pub ok: bool,
    /// Rows walked: every row when `ok`, otherwise up to and including the
    /// first broken row.
    pub count: usize,
    /// Id of the first row whose `prev_hash` or payload/hash does not verify.
    pub first_broken_id: Option<i64>,
    /// Why that row failed, for operators; `None` when `ok`.
    pub reason: Option<String>,
    /// Hash of the last verified row (the chain head when `ok`). Store it
    /// outside the database if deletion of the newest rows must be detectable;
    /// a plain chain cannot see its own tail being removed.
    pub head_hash: Option<String>,
}

impl AuditChainStatus {
    /// One-line summary for logs and CLI output.
    pub fn summary(&self) -> String {
        if self.ok {
            format!("audit chain OK: {} rows verified", self.count)
        } else {
            format!(
                "audit chain BROKEN at row {}: {} ({} rows walked)",
                self.first_broken_id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| "?".to_string()),
                self.reason.as_deref().unwrap_or("unknown reason"),
                self.count
            )
        }
    }
}

/// What an audit row's hash commits to: its stored columns (detail already
/// truncated by [`audit_insert`]) as a JSON array, so field boundaries and
/// escaping are unambiguous.
fn audit_payload(
    timestamp: &str,
    actor: &str,
    action: &str,
    target: Option<&str>,
    detail: Option<&str>,
) -> String {
    serde_json::to_string(&(timestamp, actor, action, target, detail))
        .expect("serializing audit columns to JSON cannot fail")
}

/// SHA-256 over `prev_hash`, a separator, and the canonical payload.
fn audit_chain_hash(prev_hash: &str, payload: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"\n");
    hasher.update(payload.as_bytes());
    hex::encode(hasher.finalize())
}

/// Compute `prev_hash`/`hash` for every existing audit row, in id order.
///
/// v7 is the first version with chain columns, so this runs once against rows
/// written by older binaries. Recomputing from the current head each time also
/// makes an interrupted migration safe to retry. The old columns are only
/// read, never rewritten.
type AuditBackfillRow = (i64, String, String, String, Option<String>, Option<String>);

fn backfill_audit_chain(conn: &Connection) -> Result<()> {
    let rows: Vec<AuditBackfillRow> = {
        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp, actor, action, target, detail
                 FROM audit_log ORDER BY id ASC",
            )
            .context("Failed to prepare audit backfill statement")?;
        let mapped = stmt
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            })
            .context("Failed to query audit rows for backfill")?;
        let mut rows = Vec::new();
        for row in mapped {
            rows.push(row.context("Failed to read audit row for backfill")?);
        }
        rows
    };

    let tx = conn
        .unchecked_transaction()
        .context("Failed to start audit backfill transaction")?;
    let mut prev_hash = AUDIT_GENESIS_HASH.to_string();
    for (id, timestamp, actor, action, target, detail) in rows {
        let payload = audit_payload(
            &timestamp,
            &actor,
            &action,
            target.as_deref(),
            detail.as_deref(),
        );
        let hash = audit_chain_hash(&prev_hash, &payload);
        tx.execute(
            "UPDATE audit_log SET prev_hash = ?1, hash = ?2 WHERE id = ?3",
            rusqlite::params![prev_hash, hash, id],
        )
        .with_context(|| format!("Failed to backfill audit row {}", id))?;
        prev_hash = hash;
    }
    tx.commit().context("Failed to commit audit backfill")?;
    Ok(())
}

pub fn audit_insert(
    actor: &str,
    action: &str,
    target: Option<&str>,
    detail: Option<&str>,
) -> Result<()> {
    let conn = ready_conn()?;
    audit_insert_on(&conn, actor, action, target, detail)
}

fn audit_insert_on(
    conn: &Connection,
    actor: &str,
    action: &str,
    target: Option<&str>,
    detail: Option<&str>,
) -> Result<()> {
    audit_insert_at(conn, &crate::now_rfc3339(), actor, action, target, detail)
}

fn audit_insert_at(
    conn: &Connection,
    timestamp: &str,
    actor: &str,
    action: &str,
    target: Option<&str>,
    detail: Option<&str>,
) -> Result<()> {
    // A denied request logs its path, up to the HTTP parser's 64 KB. The hash
    // commits to what is stored, so truncation happens before hashing.
    let detail = detail.map(|d| d.chars().take(512).collect::<String>());

    // BEGIN IMMEDIATE takes the write lock before the previous hash is read:
    // two concurrent audit writes then cannot both build on the same head and
    // fork the chain. The transaction rolls back on early return.
    let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)
        .context("Failed to start audit chain transaction")?;
    let prev_hash: Option<String> = tx
        .query_row(
            "SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()
        .context("Failed to read audit chain head")?
        .flatten();
    let prev_hash = prev_hash.unwrap_or_else(|| AUDIT_GENESIS_HASH.to_string());
    let payload = audit_payload(timestamp, actor, action, target, detail.as_deref());
    let hash = audit_chain_hash(&prev_hash, &payload);
    tx.execute(
        "INSERT INTO audit_log (timestamp, actor, action, target, detail, prev_hash, hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        rusqlite::params![timestamp, actor, action, target, detail, prev_hash, hash],
    )
    .context("Failed to write audit log")?;
    tx.commit().context("Failed to commit audit log")?;
    Ok(())
}

/// Walk the audit log in id order and recompute every hash.
///
/// Detects edited or deleted rows (except deleting the newest tail, which
/// needs [`AuditChainStatus::head_hash`] anchored elsewhere) and rows written
/// without going through [`audit_insert`].
pub fn verify_audit_chain() -> Result<AuditChainStatus> {
    verify_audit_chain_on(&ready_conn()?)
}

fn audit_broken(
    count: usize,
    id: i64,
    reason: String,
    head_hash: Option<String>,
) -> AuditChainStatus {
    AuditChainStatus {
        ok: false,
        count,
        first_broken_id: Some(id),
        reason: Some(reason),
        head_hash,
    }
}

fn verify_audit_chain_on(conn: &Connection) -> Result<AuditChainStatus> {
    let mut stmt = conn
        .prepare(
            "SELECT id, timestamp, actor, action, target, detail, prev_hash, hash
             FROM audit_log ORDER BY id ASC",
        )
        .context("Failed to prepare audit verification statement")?;
    let mut rows = stmt
        .query([])
        .context("Failed to query audit log for verification")?;
    let mut count = 0usize;
    let mut expected_prev = AUDIT_GENESIS_HASH.to_string();
    let mut head_hash: Option<String> = None;
    while let Some(row) = rows.next().context("Failed to read audit row")? {
        count += 1;
        let id: i64 = row.get(0)?;
        let timestamp: String = row.get(1)?;
        let actor: String = row.get(2)?;
        let action: String = row.get(3)?;
        let target: Option<String> = row.get(4)?;
        let detail: Option<String> = row.get(5)?;
        let stored_prev: Option<String> = row.get(6)?;
        let stored_hash: Option<String> = row.get(7)?;

        match stored_prev.as_deref() {
            None => {
                return Ok(audit_broken(
                    count,
                    id,
                    "prev_hash is missing (row was not written through audit_insert)".to_string(),
                    head_hash,
                ));
            }
            Some(prev) if prev != expected_prev => {
                return Ok(audit_broken(
                    count,
                    id,
                    format!(
                        "prev_hash mismatch: expected {}, found {}",
                        expected_prev, prev
                    ),
                    head_hash,
                ));
            }
            Some(_) => {}
        }
        let Some(stored_hash) = stored_hash else {
            return Ok(audit_broken(
                count,
                id,
                "hash is missing (row was not written through audit_insert)".to_string(),
                head_hash,
            ));
        };
        let payload = audit_payload(
            &timestamp,
            &actor,
            &action,
            target.as_deref(),
            detail.as_deref(),
        );
        let computed = audit_chain_hash(&expected_prev, &payload);
        if computed != stored_hash {
            return Ok(audit_broken(
                count,
                id,
                "hash mismatch: row payload or hash was modified".to_string(),
                head_hash,
            ));
        }
        expected_prev = computed;
        head_hash = Some(expected_prev.clone());
    }
    Ok(AuditChainStatus {
        ok: true,
        count,
        first_broken_id: None,
        reason: None,
        head_hash,
    })
}

/// The newest `limit` actions plus the newest `limit` denied requests.
/// Denials are counted apart: anyone can cause them without credentials, so
/// 200 of them used to push every real action out of the admin's view.
pub fn audit_list(limit: u32) -> Result<Vec<AuditEntry>> {
    audit_list_from(&ready_conn()?, limit)
}

fn audit_list_from(conn: &Connection, limit: u32) -> Result<Vec<AuditEntry>> {
    let mut stmt = conn
        .prepare(
            "SELECT timestamp, actor, action, target, detail FROM audit_log
             WHERE id IN (SELECT id FROM audit_log WHERE action != 'auth.denied'
                          ORDER BY id DESC LIMIT ?1)
                OR id IN (SELECT id FROM audit_log WHERE action = 'auth.denied'
                          ORDER BY id DESC LIMIT ?1)
             ORDER BY id DESC",
        )
        .context("Failed to prepare audit_list statement")?;
    let rows = stmt
        .query_map(rusqlite::params![limit], |row| {
            Ok(AuditEntry {
                timestamp: row.get(0)?,
                actor: row.get(1)?,
                action: row.get(2)?,
                target: row.get(3)?,
                detail: row.get(4)?,
            })
        })
        .context("Failed to query audit log")?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.context("Failed to read audit row")?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrates_legacy_table_and_stamps_version() {
        let conn = Connection::open_in_memory().unwrap();
        // v1.2-era schema: only the core columns, no JSON report columns.
        conn.execute_batch(
            "CREATE TABLE scan_history (
                id TEXT PRIMARY KEY,
                repo_url TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                total_files INTEGER NOT NULL,
                scanned_files INTEGER NOT NULL,
                risk_score INTEGER NOT NULL,
                total_matches INTEGER NOT NULL
            );",
        )
        .unwrap();

        ensure_schema(&conn).unwrap();

        for column in [
            "status",
            "ai_analysis_json",
            "triage_json",
            "deobfuscation_json",
            "emulation_json",
            "ttp_json",
            "sandbox_json",
        ] {
            assert!(
                column_exists(&conn, "scan_history", column).unwrap(),
                "missing column {}",
                column
            );
        }
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);

        // Running again must be a no-op.
        ensure_schema(&conn).unwrap();
    }

    #[test]
    fn denied_requests_do_not_push_actions_out_of_the_audit_view() {
        let conn = Connection::open_in_memory().unwrap();
        ensure_schema(&conn).unwrap();
        let insert = |actor: &str, action: &str| {
            audit_insert_at(&conn, "t", actor, action, None, None).unwrap();
        };
        insert("dummy-op", "scan.delete");
        for _ in 0..250 {
            insert("anonymous", "auth.denied");
        }
        let entries = audit_list_from(&conn, 200).unwrap();
        let count = |action: &str| entries.iter().filter(|e| e.action == action).count();
        assert_eq!(count("scan.delete"), 1);
        assert_eq!(count("auth.denied"), 200);
        assert_eq!(entries[0].action, "auth.denied");
    }

    #[test]
    fn fresh_database_gets_current_version() {
        let conn = Connection::open_in_memory().unwrap();
        ensure_schema(&conn).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        assert!(column_exists(&conn, "scan_history", "status").unwrap());
        // v3 additions
        assert!(column_exists(&conn, "scan_history", "request_json").unwrap());
        assert!(column_exists(&conn, "scan_history", "duration_ms").unwrap());
        assert!(column_exists(&conn, "scan_history", "iocs_json").unwrap());
        assert!(column_exists(&conn, "scan_history", "score_json").unwrap());
        assert!(column_exists(&conn, "scan_history", "warnings_json").unwrap());
        let users: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='users'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(users, 1);
        let audit: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='audit_log'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audit, 1);
        // v7 additions
        assert!(column_exists(&conn, "audit_log", "prev_hash").unwrap());
        assert!(column_exists(&conn, "audit_log", "hash").unwrap());
        let empty = verify_audit_chain_on(&conn).unwrap();
        assert!(empty.ok);
        assert_eq!(empty.count, 0);
    }

    #[test]
    fn migrates_legacy_audit_rows_into_a_valid_hash_chain() {
        let conn = Connection::open_in_memory().unwrap();
        // v6 audit_log: no hash chain yet, with rows already written by the
        // old binary (and therefore no hashes to preserve).
        conn.execute_batch(
            "CREATE TABLE audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT,
                detail TEXT
            );
            INSERT INTO audit_log (timestamp, actor, action, target, detail) VALUES
                ('2025-01-01T00:00:00Z', 'alice', 'user.add', 'bob', NULL),
                ('2025-01-01T00:00:01Z', 'bob', 'scan.create', 'repo', 'detail'),
                ('2025-01-01T00:00:02Z', 'bob', 'auth.denied', NULL, 'path');
            PRAGMA user_version = 6;",
        )
        .unwrap();
        assert!(!column_exists(&conn, "audit_log", "prev_hash").unwrap());
        assert!(!column_exists(&conn, "audit_log", "hash").unwrap());

        ensure_schema(&conn).unwrap();

        assert!(column_exists(&conn, "audit_log", "prev_hash").unwrap());
        assert!(column_exists(&conn, "audit_log", "hash").unwrap());
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);

        let status = verify_audit_chain_on(&conn).unwrap();
        assert!(status.ok, "{}", status.summary());
        assert_eq!(status.count, 3);
        assert_eq!(status.first_broken_id, None);
        assert!(status.head_hash.is_some());

        // Old columns are untouched and the existing API still serves them.
        let entries = audit_list_from(&conn, 10).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].action, "auth.denied");
        assert_eq!(entries[1].detail.as_deref(), Some("detail"));

        // Rows link by id: each prev_hash is the previous row's hash, and the
        // first row starts at the genesis anchor.
        let mut stmt = conn
            .prepare("SELECT prev_hash, hash FROM audit_log ORDER BY id ASC")
            .unwrap();
        let rows: Vec<(Option<String>, Option<String>)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        assert_eq!(rows[0].0.as_deref(), Some(AUDIT_GENESIS_HASH));
        assert_eq!(rows[1].0, rows[0].1);
        assert_eq!(rows[2].0, rows[1].1);
        assert_eq!(status.head_hash, rows[2].1);
        for (_, hash) in &rows {
            assert_eq!(hash.as_deref().map(str::len), Some(64));
        }

        // Re-running the schema setup is a no-op and does not rewrite hashes.
        ensure_schema(&conn).unwrap();
        assert_eq!(verify_audit_chain_on(&conn).unwrap(), status);
    }

    fn chained_db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        ensure_schema(&conn).unwrap();
        let rows = [
            (
                "2026-01-01T00:00:00Z",
                "alice",
                "user.add",
                Some("bob"),
                None,
            ),
            (
                "2026-01-02T00:00:00Z",
                "bob",
                "scan.create",
                Some("repo"),
                Some("detail"),
            ),
            (
                "2026-01-03T00:00:00Z",
                "carol",
                "scan.delete",
                Some("repo"),
                Some("why"),
            ),
        ];
        for (timestamp, actor, action, target, detail) in rows {
            audit_insert_at(&conn, timestamp, actor, action, target, detail).unwrap();
        }
        conn
    }

    #[test]
    fn audit_hash_commits_to_previous_hash_and_stored_columns() {
        let conn = chained_db();
        let (timestamp, actor, action, target, detail, prev, hash): (
            String,
            String,
            String,
            Option<String>,
            Option<String>,
            String,
            String,
        ) = conn
            .query_row(
                "SELECT timestamp, actor, action, target, detail, prev_hash, hash
                 FROM audit_log WHERE id = 2",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .unwrap();
        let payload = audit_payload(
            &timestamp,
            &actor,
            &action,
            target.as_deref(),
            detail.as_deref(),
        );
        assert_eq!(hash, audit_chain_hash(&prev, &payload));
        // The previous hash is part of the input, not just the payload.
        assert_ne!(
            hash,
            audit_chain_hash(AUDIT_GENESIS_HASH, &payload),
            "hash must depend on prev_hash"
        );
        // Changing any committed column changes the payload, hence the hash.
        let edited = audit_payload(
            &timestamp,
            "mallory",
            &action,
            target.as_deref(),
            detail.as_deref(),
        );
        assert_ne!(payload, edited);
        assert_ne!(hash, audit_chain_hash(&prev, &edited));
    }

    #[test]
    fn audit_chain_detects_modified_payloads() {
        let conn = chained_db();
        let status = verify_audit_chain_on(&conn).unwrap();
        assert!(status.ok, "{}", status.summary());
        assert_eq!(status.count, 3);
        assert_eq!(status.first_broken_id, None);
        assert_eq!(status.reason, None);
        let head: String = conn
            .query_row(
                "SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(status.head_hash.as_deref(), Some(head.as_str()));

        // Editing a middle row's actor breaks the chain at that row.
        conn.execute("UPDATE audit_log SET actor = 'mallory' WHERE id = 2", [])
            .unwrap();
        let status = verify_audit_chain_on(&conn).unwrap();
        assert!(!status.ok);
        assert_eq!(status.count, 2);
        assert_eq!(status.first_broken_id, Some(2));
        assert!(
            status.reason.as_deref().unwrap().contains("hash mismatch"),
            "{:?}",
            status
        );
        assert!(status.summary().contains("BROKEN at row 2"));
        // The head reported on failure is the last hash verified before the break.
        let first_hash: String = conn
            .query_row("SELECT hash FROM audit_log WHERE id = 1", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(status.head_hash.as_deref(), Some(first_hash.as_str()));

        // Rewriting the stored hash of the newest row is also detected.
        let conn = chained_db();
        conn.execute("UPDATE audit_log SET hash = 'deadbeef' WHERE id = 3", [])
            .unwrap();
        let status = verify_audit_chain_on(&conn).unwrap();
        assert!(!status.ok);
        assert_eq!(status.first_broken_id, Some(3));
        assert!(status.reason.unwrap().contains("hash mismatch"));

        // Editing the first row is detected without needing a predecessor.
        let conn = chained_db();
        conn.execute(
            "UPDATE audit_log SET timestamp = '1999-01-01T00:00:00Z' WHERE id = 1",
            [],
        )
        .unwrap();
        let status = verify_audit_chain_on(&conn).unwrap();
        assert!(!status.ok);
        assert_eq!(status.count, 1);
        assert_eq!(status.first_broken_id, Some(1));
        assert!(status.reason.unwrap().contains("hash mismatch"));
    }

    #[test]
    fn audit_chain_detects_deleted_and_relinked_rows() {
        // Deleting a middle row: the next row's prev_hash no longer matches.
        let conn = chained_db();
        conn.execute("DELETE FROM audit_log WHERE id = 2", [])
            .unwrap();
        let status = verify_audit_chain_on(&conn).unwrap();
        assert!(!status.ok);
        assert_eq!(status.count, 2);
        assert_eq!(status.first_broken_id, Some(3));
        let reason = status.reason.unwrap();
        assert!(reason.contains("prev_hash mismatch"), "{}", reason);

        // Deleting the first row: the new first row no longer starts at genesis.
        let conn = chained_db();
        conn.execute("DELETE FROM audit_log WHERE id = 1", [])
            .unwrap();
        let status = verify_audit_chain_on(&conn).unwrap();
        assert!(!status.ok);
        assert_eq!(status.count, 1);
        assert_eq!(status.first_broken_id, Some(2));
        assert!(status.reason.unwrap().contains("prev_hash mismatch"));

        // Relinking a row to the wrong predecessor.
        let conn = chained_db();
        conn.execute(
            "UPDATE audit_log SET prev_hash = ?1 WHERE id = 3",
            rusqlite::params![AUDIT_GENESIS_HASH],
        )
        .unwrap();
        let status = verify_audit_chain_on(&conn).unwrap();
        assert!(!status.ok);
        assert_eq!(status.first_broken_id, Some(3));
        assert!(status.reason.unwrap().contains("prev_hash mismatch"));
    }

    #[test]
    fn audit_chain_flags_rows_written_outside_audit_insert() {
        let conn = Connection::open_in_memory().unwrap();
        ensure_schema(&conn).unwrap();
        let empty = verify_audit_chain_on(&conn).unwrap();
        assert!(empty.ok);
        assert_eq!(empty.count, 0);
        assert_eq!(empty.head_hash, None);

        conn.execute(
            "INSERT INTO audit_log (timestamp, actor, action) VALUES ('t', 'raw', 'manual')",
            [],
        )
        .unwrap();
        let status = verify_audit_chain_on(&conn).unwrap();
        assert!(!status.ok);
        assert_eq!(status.count, 1);
        assert_eq!(status.first_broken_id, Some(1));
        assert!(status.reason.unwrap().contains("prev_hash is missing"));
    }

    #[test]
    fn audit_detail_is_truncated_before_hashing_and_still_verifies() {
        let conn = Connection::open_in_memory().unwrap();
        ensure_schema(&conn).unwrap();
        let long = "x".repeat(2000);
        audit_insert_at(
            &conn,
            "2026-01-01T00:00:00Z",
            "actor",
            "action",
            None,
            Some(&long),
        )
        .unwrap();
        let stored: String = conn
            .query_row("SELECT detail FROM audit_log WHERE id = 1", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(stored.chars().count(), 512);
        let status = verify_audit_chain_on(&conn).unwrap();
        assert!(status.ok, "{}", status.summary());
        assert_eq!(status.count, 1);
    }

    #[test]
    fn concurrent_audit_inserts_build_one_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("PRAGMA journal_mode=WAL;").unwrap();
            ensure_schema(&conn).unwrap();
        }
        let mut handles = Vec::new();
        for worker in 0..4u32 {
            let path = path.clone();
            handles.push(std::thread::spawn(move || {
                let conn = Connection::open(&path).unwrap();
                conn.execute_batch("PRAGMA busy_timeout=5000;").unwrap();
                for index in 0..8u32 {
                    audit_insert_at(
                        &conn,
                        &format!("2026-01-01T00:00:{:02}Z", index),
                        &format!("worker-{}", worker),
                        "scan.create",
                        Some("target"),
                        Some(&format!("event-{}-{}", worker, index)),
                    )
                    .unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let conn = Connection::open(&path).unwrap();
        let status = verify_audit_chain_on(&conn).unwrap();
        assert!(status.ok, "{}", status.summary());
        assert_eq!(status.count, 32);
    }
}
