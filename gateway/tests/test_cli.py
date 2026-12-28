"""CLI behaviour: argument errors, operator commands and audit verification."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from conftest import (
    ALLOW_UNSIGNED_ENV,
    APPROVAL_KEY_ENV,
    FAKE_SERVER,
    TEST_APPROVAL_KEY,
    write_json,
)
from mcp_client import run_cli

from kalascan_gateway.approval import ApprovalManager
from kalascan_gateway.audit import AuditLog


def test_version_and_help() -> None:
    version = run_cli(["--version"])
    assert version.returncode == 0
    assert version.stdout.strip() == "kalascan-gateway 0.1.0"
    help_run = run_cli(["run", "--help"])
    assert help_run.returncode == 0
    assert "--approval-dir" in help_run.stdout
    assert "--preset" in help_run.stdout
    assert "--allow-unsigned-approvals" in help_run.stdout
    approve_help = run_cli(["approve", "--help"])
    assert approve_help.returncode == 0
    assert "--allow-unsigned-approvals" in approve_help.stdout


def test_run_refuses_to_start_without_an_approval_key(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    result = run_cli(
        [
            "run",
            "--preset",
            "default",
            "--audit",
            str(audit_path),
            "--approval-dir",
            str(tmp_path / "approvals"),
            "--command",
            sys.executable,
            f"--arg={FAKE_SERVER}",
        ],
        env={APPROVAL_KEY_ENV: ""},
    )
    assert result.returncode == 2
    assert APPROVAL_KEY_ENV in result.stderr
    assert "approval" in result.stderr
    assert "--allow-unsigned-approvals" in result.stderr
    assert "Traceback" not in result.stderr
    # Fails before opening the upstream or the audit log.
    assert not audit_path.exists()


def test_approve_refuses_without_a_key_and_escape_hatch_warns(tmp_path: Path) -> None:
    approvals = tmp_path / "approvals"
    manager = ApprovalManager(approvals, ttl_seconds=30)

    def new_request() -> str:
        request = manager.create_request(
            server="fake",
            tool="run_command",
            arguments={"command": "whoami"},
            tier="execute",
            risk="high",
            reason="tier 'execute' maps to 'approval'",
            args_preview={"command": "whoami"},
        )
        return request.id

    # No key and no hatch: refused before prompting, no decision written.
    closed_id = new_request()
    closed = run_cli(
        ["approve", "--dir", str(approvals), closed_id],
        input_text="y\n",
        env={APPROVAL_KEY_ENV: ""},
    )
    assert closed.returncode == 2
    assert "approval signing key is not set" in closed.stderr
    assert APPROVAL_KEY_ENV in closed.stderr
    assert "--allow-unsigned-approvals" in closed.stderr
    assert "Traceback" not in closed.stderr
    assert not (approvals / "decisions" / f"{closed_id}.json").exists()

    # The CLI flag is an explicit, loud escape hatch.
    open_id = new_request()
    opened = run_cli(
        ["approve", "--dir", str(approvals), open_id, "--allow-unsigned-approvals"],
        input_text="y\n",
        env={APPROVAL_KEY_ENV: ""},
    )
    assert opened.returncode == 0, opened.stderr
    assert f"allow {open_id}" in opened.stdout
    assert "warning" in opened.stderr.lower()
    assert "NOT be signed" in opened.stderr
    decision = json.loads((approvals / "decisions" / f"{open_id}.json").read_text(encoding="utf-8"))
    assert decision["decision"] == "allow"
    assert "hmac" not in decision

    # The env var does the same and still warns.
    env_id = new_request()
    env_open = run_cli(
        ["approve", "--dir", str(approvals), env_id],
        input_text="n\n",
        env={APPROVAL_KEY_ENV: "", ALLOW_UNSIGNED_ENV: "1"},
    )
    assert env_open.returncode == 0, env_open.stderr
    assert f"deny {env_id}" in env_open.stdout
    assert "warning" in env_open.stderr.lower()
    decision = json.loads((approvals / "decisions" / f"{env_id}.json").read_text(encoding="utf-8"))
    assert decision["decision"] == "deny"
    assert "hmac" not in decision

    # With a key, the decision is signed; the configured test key is not echoed.
    signed_id = new_request()
    signed = run_cli(["approve", "--dir", str(approvals), signed_id], input_text="y\n")
    assert signed.returncode == 0, signed.stderr
    decision = json.loads((approvals / "decisions" / f"{signed_id}.json").read_text(encoding="utf-8"))
    assert decision["hmac"].startswith("hmac-sha256=")
    assert TEST_APPROVAL_KEY not in signed.stdout and TEST_APPROVAL_KEY not in signed.stderr


def test_run_argument_errors(tmp_path: Path) -> None:
    assert run_cli(["run"]).returncode == 2

    config = write_json(
        tmp_path / ".mcp.json",
        {"mcpServers": {"fake": {"command": sys.executable, "args": [str(FAKE_SERVER)]}}},
    )
    both = run_cli(["run", "--config", str(config), "--command", sys.executable])
    assert both.returncode == 2
    assert "mutually exclusive" in both.stderr

    extra = run_cli(["run", "--config", str(config), "--arg", "x"])
    assert extra.returncode == 2
    assert "--arg" in extra.stderr

    missing = run_cli(["run", "--config", str(tmp_path / "missing.json")])
    assert missing.returncode == 2
    assert "not found" in missing.stderr

    toml = tmp_path / "config.toml"
    toml.write_text("[mcp_servers.fake]\ncommand = 'x'\n", encoding="utf-8")
    toml_run = run_cli(["run", "--config", str(toml)])
    assert toml_run.returncode == 2
    assert "TOML" in toml_run.stderr

    remote = write_json(
        tmp_path / "remote.json",
        {"mcpServers": {"remote": {"type": "http", "url": "https://example.invalid/mcp"}}},
    )
    remote_run = run_cli(["run", "--config", str(remote)])
    assert remote_run.returncode == 2
    assert "remote transport" in remote_run.stderr

    unknown_preset = run_cli(["run", "--preset", "no-such-preset", "--command", sys.executable])
    assert unknown_preset.returncode == 2
    assert "unknown preset" in unknown_preset.stderr

    bad_policy = write_json(tmp_path / "bad-policy.json", {"default_action": "maybe"})
    bad_policy_run = run_cli(
        ["run", "--policy", str(bad_policy), "--command", sys.executable]
    )
    assert bad_policy_run.returncode == 2
    assert "default_action" in bad_policy_run.stderr

    bad_extra = write_json(
        tmp_path / "bad-extra.json",
        {"prompt_injection": {"extra_patterns": [{"id": "x", "severity": "high", "regex": "("}]}},
    )
    bad_extra_run = run_cli(
        ["run", "--policy", str(bad_extra), "--command", sys.executable]
    )
    assert bad_extra_run.returncode == 2
    assert "regex is invalid" in bad_extra_run.stderr

    no_binary = run_cli(
        [
            "run",
            "--audit",
            str(tmp_path / "audit.jsonl"),
            "--approval-dir",
            str(tmp_path / "approvals"),
            "--command",
            str(tmp_path / "no-such-binary"),
        ]
    )
    assert no_binary.returncode == 2
    assert "cannot start MCP server" in no_binary.stderr


def test_approvals_listing_and_statuses(tmp_path: Path) -> None:
    approvals = tmp_path / "approvals"
    manager = ApprovalManager(approvals, ttl_seconds=0.05)
    first = manager.create_request(
        server="fake",
        tool="run_command",
        arguments={"command": "whoami"},
        tier="execute",
        risk="high",
        reason="tier 'execute' maps to 'approval'",
        args_preview={"command": "whoami"},
    )
    long_lived = ApprovalManager(approvals, ttl_seconds=500)
    second = long_lived.create_request(
        server="fake",
        tool="frida_run",
        arguments={"script": "x"},
        tier="execute",
        risk="high",
        reason="tier 'execute' maps to 'approval'",
        args_preview={"script": "x"},
    )
    time.sleep(0.15)

    listing = run_cli(["approvals", "--dir", str(approvals), "--json"])
    assert listing.returncode == 0
    items = {item["id"]: item for item in json.loads(listing.stdout)}
    assert items[first.id]["status"] == "expired"
    assert items[second.id]["status"] == "pending"
    assert items[second.id]["tool"] == "frida_run"

    text = run_cli(["approvals", "--dir", str(approvals)])
    assert text.returncode == 0
    assert first.id in text.stdout and second.id in text.stdout
    assert "expired" in text.stdout and "pending" in text.stdout

    empty = run_cli(["approvals", "--dir", str(tmp_path / "no-approvals")])
    assert empty.returncode == 0
    assert "no pending approval requests" in empty.stdout


def test_approve_prompt_paths(tmp_path: Path) -> None:
    approvals = tmp_path / "approvals"
    manager = ApprovalManager(approvals, ttl_seconds=30)

    def new_request(tool: str = "run_command"):
        return manager.create_request(
            server="fake",
            tool=tool,
            arguments={"command": "whoami"},
            tier="execute",
            risk="high",
            reason="tier 'execute' maps to 'approval'",
            args_preview={"command": "whoami"},
        )

    request = new_request()
    approved = run_cli(
        ["approve", "--dir", str(approvals), request.id], input_text="y\n"
    )
    assert approved.returncode == 0, approved.stderr
    assert "Approval request" in approved.stdout
    assert "run_command" in approved.stdout
    assert f"allow {request.id}" in approved.stdout
    assert "Approve this exact action?" in approved.stderr
    decision = json.loads((approvals / "decisions" / f"{request.id}.json").read_text(encoding="utf-8"))
    assert decision["decision"] == "allow"
    assert "approved" in decision["reason"]

    declined_request = new_request()
    declined = run_cli(
        ["approve", "--dir", str(approvals), declined_request.id], input_text="n\n"
    )
    assert declined.returncode == 0
    assert f"deny {declined_request.id}" in declined.stdout
    decision = json.loads(
        (approvals / "decisions" / f"{declined_request.id}.json").read_text(encoding="utf-8")
    )
    assert decision["decision"] == "deny"
    assert "declined" in decision["reason"]

    forced_request = new_request()
    forced = run_cli(
        ["approve", "--dir", str(approvals), forced_request.id, "--deny", "--reason", "not in scope"]
    )
    assert forced.returncode == 0
    decision = json.loads(
        (approvals / "decisions" / f"{forced_request.id}.json").read_text(encoding="utf-8")
    )
    assert decision["decision"] == "deny"
    assert decision["reason"] == "not in scope"

    no_input_request = new_request()
    no_input = run_cli(["approve", "--dir", str(approvals), no_input_request.id], input_text="")
    assert no_input.returncode == 2
    assert "no decision given" in no_input.stderr
    assert not (approvals / "decisions" / f"{no_input_request.id}.json").exists()

    unknown = run_cli(["approve", "--dir", str(approvals), "apr-doesnotexist"], input_text="y\n")
    assert unknown.returncode == 2
    assert "no pending approval request" in unknown.stderr

    twice = run_cli(["approve", "--dir", str(approvals), request.id], input_text="y\n")
    assert twice.returncode == 2
    assert "already has a decision" in twice.stderr


def test_approve_refuses_an_expired_request(tmp_path: Path) -> None:
    approvals = tmp_path / "approvals"
    manager = ApprovalManager(approvals, ttl_seconds=0.05)
    request = manager.create_request(
        server="fake",
        tool="run_command",
        arguments={"command": "whoami"},
        tier="execute",
        risk="high",
        reason="tier 'execute' maps to 'approval'",
        args_preview={"command": "whoami"},
    )
    time.sleep(0.15)
    expired = run_cli(["approve", "--dir", str(approvals), request.id], input_text="y\n")
    assert expired.returncode == 2
    assert "expired" in expired.stderr
    assert not (approvals / "decisions" / f"{request.id}.json").exists()


def test_audit_verify_cli(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    log = AuditLog(audit_path, hash_chain=True, fsync=False)
    log.append("gateway_start", server="fake")
    log.append("tool_call", tool="echo", decision="allow")
    log.close()

    valid = run_cli(["audit-verify", str(audit_path)])
    assert valid.returncode == 0
    assert "valid: 2 records" in valid.stdout
    valid_json = run_cli(["audit-verify", str(audit_path), "--json"])
    payload = json.loads(valid_json.stdout)
    assert payload["valid"] is True
    assert payload["entries"] == 2

    lines = audit_path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[1])
    record["decision"] = "deny"
    audit_path.write_text("\n".join([lines[0], json.dumps(record)]) + "\n", encoding="utf-8")
    invalid = run_cli(["audit-verify", str(audit_path)])
    assert invalid.returncode == 1
    assert "invalid at line 2" in invalid.stdout
    invalid_json = run_cli(["audit-verify", str(audit_path), "--json"])
    assert json.loads(invalid_json.stdout)["valid"] is False

    missing = run_cli(["audit-verify", str(tmp_path / "missing.jsonl")])
    assert missing.returncode == 1
    assert "cannot read" in missing.stdout
