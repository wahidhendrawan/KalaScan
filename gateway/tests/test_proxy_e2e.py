"""End-to-end flows: MCP client -> KalaScan gateway -> fake MCP server."""

from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

from conftest import (
    ALLOW_UNSIGNED_ENV,
    APPROVAL_KEY_ENV,
    FAKE_SERVER,
    TEST_APPROVAL_KEY,
    approve,
    audit_events,
    make_policy,
    read_audit,
    read_calls,
    start_gateway,
    wait_for_request,
    write_json,
)
from mcp_client import GatewayClient, run_cli

from kalascan_gateway.approval import DEFAULT_KEY_ENV

GITHUB_TOKEN = "ghp_" + "a" * 36
OPENAI_KEY = "sk-proj-" + "a" * 24


def initialize(client: GatewayClient) -> dict[str, Any]:
    response = client.request(
        "initialize",
        {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "gateway-tests", "version": "1.0"},
        },
    )
    client.notify("notifications/initialized")
    return response


def call(client: GatewayClient, name: str, arguments: dict[str, Any] | None = None, **kwargs):
    return client.request(
        "tools/call", {"name": name, "arguments": arguments or {}}, **kwargs
    )


def tool_text(response: dict[str, Any]) -> str:
    return response["result"]["content"][0]["text"]


def is_tool_error(response: dict[str, Any]) -> bool:
    return bool(response["result"].get("isError"))


def wait_until(predicate: Callable[[], Any], *, timeout: float = 8.0, what: str = "condition") -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    raise TimeoutError(f"timed out waiting for {what}")


def wait_audit(tmp_path: Path, predicate: Callable[[list[dict[str, Any]]], Any], *, timeout: float = 8.0) -> Any:
    return wait_until(lambda: predicate(read_audit(tmp_path)), timeout=timeout, what="audit condition")


def test_initialize_tools_list_allowed_call_and_audit_chain(tmp_path: Path) -> None:
    client, call_log = start_gateway(tmp_path, policy_doc=make_policy())
    try:
        initialized = initialize(client)
        assert initialized["result"]["serverInfo"]["name"] == "fake-mcp-server"
        listed = client.request("tools/list", {})
        names = [tool["name"] for tool in listed["result"]["tools"]]
        assert "echo" in names and "run_command" in names and "poisoned_tool" in names

        echoed = call(client, "echo", {"text": "hello gateway"})
        assert is_tool_error(echoed) is False
        assert tool_text(echoed) == "echo: hello gateway"
        assert echoed["id"] == 3

        # Ping and an upstream protocol error pass through unchanged.
        assert client.request("ping", {})["result"] == {}
        unknown = client.request("resources/unknown", {})
        assert "error" in unknown and unknown["error"]["code"] == -32601
    finally:
        rc = client.close()
    assert rc == 0
    assert "Traceback" not in client.stderr_text()

    calls = read_calls(call_log)
    assert [entry["tool"] for entry in calls if entry["event"] == "tool_call"] == ["echo"]

    audit = read_audit(tmp_path)
    events = [entry["event"] for entry in audit]
    assert events[0] == "gateway_start"
    assert events[-1] == "gateway_stop"
    assert "tools_list" in events
    assert "prompt_injection" in events
    echo_call = [e for e in audit if e["event"] == "tool_call" and e["tool"] == "echo"][0]
    assert echo_call["decision"] == "allow"
    assert echo_call["status"] == "forwarding"
    assert echo_call["args"] == {"text": "hello gateway"}
    assert echo_call["tier"] == "read" and echo_call["risk"] == "low"
    echo_result = [e for e in audit if e["event"] == "tool_result" and e["tool"] == "echo"][0]
    assert echo_result["outcome"] == "ok"
    assert echo_result["duration_ms"] >= 0
    assert echo_result["result_summary"]["text_chars"] == len("echo: hello gateway")
    tools_list_entry = [e for e in audit if e["event"] == "tools_list"][0]
    assert tools_list_entry["tool_count"] == 19
    assert set(tools_list_entry["flagged_tools"]) == {"poisoned_tool", "hidden_unicode_tool"}
    assert tools_list_entry["blocked_tools"] == []
    verify = run_cli(["audit-verify", str(tmp_path / "audit.jsonl")])
    assert verify.returncode == 0, verify.stderr
    assert "valid:" in verify.stdout


def test_default_preset_denies_a_tool_without_a_policy(tmp_path: Path) -> None:
    client, call_log = start_gateway(tmp_path, preset="default")
    try:
        initialize(client)
        response = call(client, "echo", {"text": "not allowed"})
        assert is_tool_error(response) is True
        assert "Denied tool 'echo'" in tool_text(response)
        assert "default_action" in tool_text(response)
        # The gateway keeps serving after a denial.
        assert call(client, "delete_file", {"path": "/tmp/x"})["result"]["isError"] is True
    finally:
        client.close()
    assert read_calls(call_log) == []
    denied = [e for e in audit_events(tmp_path, "tool_call") if e["tool"] == "echo"][0]
    assert denied["decision"] == "deny"
    assert denied["outcome"] == "blocked"
    assert denied["policy_matched"] == "default"
    assert denied["duration_ms"] >= 0
    assert [e for e in read_audit(tmp_path) if e["event"] == "approval_request"] == []


def test_denied_tool_is_never_forwarded(tmp_path: Path) -> None:
    client, call_log = start_gateway(tmp_path, policy_doc=make_policy())
    try:
        initialize(client)
        response = call(client, "delete_file", {"path": "/tmp/important"})
        assert is_tool_error(response) is True
        text = tool_text(response)
        assert "Denied tool 'delete_file'" in text
        assert "deny pattern 'delete_*'" in text
    finally:
        client.close()
    assert read_calls(call_log) == []
    audit = read_audit(tmp_path)
    entry = [e for e in audit if e["event"] == "tool_call"][0]
    assert entry["decision"] == "deny"
    assert entry["outcome"] == "blocked"
    assert entry["policy_matched"] == "deny-pattern"
    assert entry["args"] == {"path": "/tmp/important"}
    assert entry["tier"] == "execute" and entry["risk"] == "high"
    assert not [e for e in audit if e["event"] == "tool_result"]
    assert run_cli(["audit-verify", str(tmp_path / "audit.jsonl")]).returncode == 0


def test_flare_preset_allows_analyze_and_gates_execute(tmp_path: Path) -> None:
    client, call_log = start_gateway(tmp_path, preset="flare-vm-mcp")
    try:
        initialize(client)
        client.request("tools/list", {})
        hashes = call(client, "get_file_hashes", {"path": "C:/samples/a.exe"})
        assert is_tool_error(hashes) is False
        assert "sha256:" in tool_text(hashes)
        emulated = call(client, "emulate_sample", {"path": "C:/samples/a.exe"})
        assert "emulated" in tool_text(emulated)
        # A tool outside the preset is denied.
        unknown = call(client, "echo", {"text": "x"})
        assert is_tool_error(unknown) is True
        assert "Denied tool 'echo'" in tool_text(unknown)

        result: dict[str, Any] = {}

        def run() -> None:
            result["response"] = call(
                client, "run_command", {"command": "Get-Process"}, timeout=15
            )

        worker = threading.Thread(target=run)
        worker.start()
        request = wait_for_request(tmp_path / "approvals")
        assert request["tool"] == "run_command"
        assert request["tier"] == "execute"
        assert request["risk"] == "high"
        assert request["args_preview"] == {"command": "Get-Process"}
        assert request["reason"].startswith("tier 'execute' maps to 'approval'")
        assert [entry["tool"] for entry in read_calls(call_log)] == [
            "get_file_hashes",
            "emulate_sample",
        ]
        approved = approve(tmp_path, request["id"], answer="y\n")
        assert approved.returncode == 0, approved.stderr
        assert f"allow {request['id']}" in approved.stdout
        worker.join(timeout=10)
        assert tool_text(result["response"]) == "simulated exec: Get-Process (not executed)"
    finally:
        rc = client.close()
    assert rc == 0
    assert [entry["tool"] for entry in read_calls(call_log)] == [
        "get_file_hashes",
        "emulate_sample",
        "run_command",
    ]
    audit = read_audit(tmp_path)
    by_tool = {e["tool"]: e for e in audit if e["event"] == "tool_call"}
    assert by_tool["get_file_hashes"]["decision"] == "allow"
    assert by_tool["get_file_hashes"]["tier"] == "read"
    assert by_tool["get_file_hashes"]["risk"] == "low"
    assert by_tool["emulate_sample"]["tier"] == "analyze"
    assert by_tool["emulate_sample"]["risk"] == "medium"
    assert by_tool["run_command"]["decision"] == "approval_granted"
    assert by_tool["run_command"]["approval_id"] == request["id"]
    assert by_tool["run_command"]["tier"] == "execute"
    assert by_tool["echo"]["decision"] == "deny"
    assert [e for e in audit if e["event"] == "approval_request"][0]["approval_id"] == request["id"]
    decision = [e for e in audit if e["event"] == "approval_decision"][0]
    assert decision["decision"] == "allow"
    result_entry = [e for e in audit if e["event"] == "tool_result" and e["tool"] == "run_command"][0]
    assert result_entry["outcome"] == "ok"
    assert result_entry["duration_ms"] >= 0
    assert run_cli(["audit-verify", str(tmp_path / "audit.jsonl")]).returncode == 0


def test_operator_denies_approval(tmp_path: Path) -> None:
    client, call_log = start_gateway(tmp_path, policy_doc=make_policy())
    try:
        initialize(client)
        result: dict[str, Any] = {}

        def run() -> None:
            result["response"] = call(client, "run_command", {"command": "whoami"}, timeout=15)

        worker = threading.Thread(target=run)
        worker.start()
        request = wait_for_request(tmp_path / "approvals")
        denied = approve(tmp_path, request["id"], answer="n\n")
        assert denied.returncode == 0, denied.stderr
        assert f"deny {request['id']}" in denied.stdout
        worker.join(timeout=10)
        assert is_tool_error(result["response"]) is True
        text = tool_text(result["response"])
        assert "operator denied" in text
        assert "declined in the terminal" in text
    finally:
        client.close()
    assert read_calls(call_log) == []
    audit = read_audit(tmp_path)
    assert [e for e in audit if e["event"] == "approval_decision"][0]["decision"] == "deny"
    call_entry = [e for e in audit if e["event"] == "tool_call"][0]
    assert call_entry["decision"] == "approval_denied"
    assert call_entry["outcome"] == "blocked"
    assert call_entry["approval_id"] == request["id"]
    assert [e for e in audit if e["event"] == "tool_result"] == []
    listing = run_cli(["approvals", "--dir", str(tmp_path / "approvals"), "--json"])
    assert listing.returncode == 0
    assert json.loads(listing.stdout) == []


def test_approval_times_out_without_an_operator(tmp_path: Path) -> None:
    policy = make_policy(approval={"wait_seconds": 0.35, "ttl_seconds": 10})
    client, call_log = start_gateway(tmp_path, policy_doc=policy)
    try:
        initialize(client)
        started = time.monotonic()
        response = call(client, "run_command", {"command": "whoami"}, timeout=10)
        elapsed = time.monotonic() - started
        assert is_tool_error(response) is True
        text = tool_text(response)
        assert "was not approved" in text
        assert "approvals" in text
        assert elapsed >= 0.3
        request_files = list((tmp_path / "approvals" / "requests").glob("*.json"))
        assert request_files == []
    finally:
        client.close()
    assert read_calls(call_log) == []
    audit = read_audit(tmp_path)
    decision = [e for e in audit if e["event"] == "approval_decision"][0]
    assert decision["decision"] == "timeout"
    call_entry = [e for e in audit if e["event"] == "tool_call"][0]
    assert call_entry["decision"] == "approval_timeout"
    assert call_entry["outcome"] == "blocked"
    assert call_entry["duration_ms"] >= 300
    resolved = json.loads(
        (tmp_path / "approvals" / "resolved" / f"{decision['approval_id']}.json").read_text(encoding="utf-8")
    )
    assert resolved["resolution"] == "timeout"


def test_replay_of_the_same_call_needs_a_fresh_approval(tmp_path: Path) -> None:
    policy = make_policy(approval={"wait_seconds": 5, "ttl_seconds": 30})
    client, call_log = start_gateway(tmp_path, policy_doc=policy)
    try:
        initialize(client)
        first: dict[str, Any] = {}

        def run_first() -> None:
            first["response"] = call(client, "run_command", {"command": "whoami"}, timeout=15)

        worker = threading.Thread(target=run_first)
        worker.start()
        request1 = wait_for_request(tmp_path / "approvals")
        assert approve(tmp_path, request1["id"], answer="y\n").returncode == 0
        worker.join(timeout=10)
        assert is_tool_error(first["response"]) is False
        assert len(read_calls(call_log)) == 1

        second: dict[str, Any] = {}

        def run_second() -> None:
            second["response"] = call(client, "run_command", {"command": "whoami"}, timeout=15)

        worker2 = threading.Thread(target=run_second)
        worker2.start()
        request2 = wait_for_request(tmp_path / "approvals")
        assert request2["id"] != request1["id"]
        assert request2["action_sha256"] == request1["action_sha256"]
        time.sleep(0.25)
        # The earlier approval is consumed; the second identical call did not run.
        assert len(read_calls(call_log)) == 1
        assert approve(tmp_path, request2["id"], answer="n\n").returncode == 0
        worker2.join(timeout=10)
        assert is_tool_error(second["response"]) is True
        assert "operator denied" in tool_text(second["response"])
    finally:
        client.close()
    assert len(read_calls(call_log)) == 1
    audit = read_audit(tmp_path)
    requests = [e for e in audit if e["event"] == "approval_request"]
    assert [e["approval_id"] for e in requests] == [request1["id"], request2["id"]]
    decisions = [e for e in audit if e["event"] == "approval_decision"]
    assert [e["decision"] for e in decisions] == ["allow", "deny"]
    calls = [e for e in audit if e["event"] == "tool_call"]
    assert [e["decision"] for e in calls] == ["approval_granted", "approval_denied"]
    consumed = sorted(p.name for p in (tmp_path / "approvals" / "consumed").glob("*.json"))
    assert consumed == sorted([f"{request1['id']}.json", f"{request2['id']}.json"])


def test_forged_decision_with_wrong_action_is_rejected_then_valid_one_works(tmp_path: Path) -> None:
    policy = make_policy(approval={"wait_seconds": 5, "ttl_seconds": 30})
    client, call_log = start_gateway(tmp_path, policy_doc=policy)
    try:
        initialize(client)
        result: dict[str, Any] = {}

        def run() -> None:
            result["response"] = call(client, "run_command", {"command": "whoami"}, timeout=15)

        worker = threading.Thread(target=run)
        worker.start()
        request = wait_for_request(tmp_path / "approvals")
        approvals_dir = tmp_path / "approvals"
        forged = {
            "id": request["id"],
            "action_sha256": "0" * 64,
            "decision": "allow",
            "decided_ts": time.time(),
            "decided_at": "2026-01-01T00:00:00.000Z",
            "expires_ts": request["expires_ts"],
            "expires_at": request["expires_at"],
            "reason": "forged",
        }
        (approvals_dir / "decisions" / f"{request['id']}.json").write_text(
            json.dumps(forged), encoding="utf-8"
        )
        wait_until(
            lambda: list((approvals_dir / "rejected").glob("*.json")),
            what="the forged decision to be quarantined",
        )
        assert len(read_calls(call_log)) == 0
        assert approve(tmp_path, request["id"], answer="y\n").returncode == 0
        worker.join(timeout=10)
        assert is_tool_error(result["response"]) is False
    finally:
        client.close()
    assert [entry["tool"] for entry in read_calls(call_log)] == ["run_command"]
    audit = read_audit(tmp_path)
    decision = [e for e in audit if e["event"] == "approval_decision"][0]
    assert decision["decision"] == "allow"
    assert decision["invalid_attempts"]
    assert any("bound to a different action" in attempt for attempt in decision["invalid_attempts"])
    assert [e for e in audit if e["event"] == "tool_call"][0]["decision"] == "approval_granted"


def test_hmac_key_rejects_a_forged_unsigned_decision(tmp_path: Path) -> None:
    key = "test-approval-key-not-a-real-secret"
    env = {DEFAULT_KEY_ENV: key}
    policy = make_policy(approval={"wait_seconds": 5, "ttl_seconds": 30})
    client, call_log = start_gateway(tmp_path, policy_doc=policy, env=env)
    try:
        initialize(client)
        result: dict[str, Any] = {}

        def run() -> None:
            result["response"] = call(client, "run_command", {"command": "whoami"}, timeout=15)

        worker = threading.Thread(target=run)
        worker.start()
        request = wait_for_request(tmp_path / "approvals")
        approvals_dir = tmp_path / "approvals"
        forged = {
            "id": request["id"],
            "action_sha256": request["action_sha256"],
            "decision": "allow",
            "decided_ts": time.time(),
            "decided_at": "2026-01-01T00:00:00.000Z",
            "expires_ts": request["expires_ts"],
            "expires_at": request["expires_at"],
            "reason": "forged without the key",
        }
        (approvals_dir / "decisions" / f"{request['id']}.json").write_text(
            json.dumps(forged), encoding="utf-8"
        )
        wait_until(
            lambda: list((approvals_dir / "rejected").glob("*.json")),
            what="the unsigned forged decision to be quarantined",
        )
        assert len(read_calls(call_log)) == 0
        approved = approve(tmp_path, request["id"], answer="y\n", env=env)
        assert approved.returncode == 0, approved.stderr
        worker.join(timeout=10)
        assert is_tool_error(result["response"]) is False
    finally:
        client.close()
    assert [entry["tool"] for entry in read_calls(call_log)] == ["run_command"]
    audit = read_audit(tmp_path)
    decision = [e for e in audit if e["event"] == "approval_decision"][0]
    assert decision["decision"] == "allow"
    assert any("signature" in attempt for attempt in decision["invalid_attempts"])
    start = [e for e in audit if e["event"] == "gateway_start"][0]
    assert start["approval_signing"] == "hmac-sha256"
    assert key not in (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert key not in client.stderr_text()


def test_run_fails_closed_without_an_approval_key(tmp_path: Path) -> None:
    client, _call_log = start_gateway(
        tmp_path, policy_doc=make_policy(), env={APPROVAL_KEY_ENV: ""}
    )
    rc = client.close()
    assert rc == 2
    stderr = client.stderr_text()
    assert APPROVAL_KEY_ENV in stderr
    assert "--allow-unsigned-approvals" in stderr
    assert "Traceback" not in stderr
    # The key check runs before the audit log or the upstream server starts.
    assert not (tmp_path / "audit.jsonl").exists()


def test_approval_mode_deny_runs_without_an_approval_key(tmp_path: Path) -> None:
    # `deny` never accepts an operator decision, so it needs no signing key.
    policy = make_policy(approval={"mode": "deny", "wait_seconds": 1, "ttl_seconds": 10})
    client, call_log = start_gateway(
        tmp_path, policy_doc=policy, env={APPROVAL_KEY_ENV: ""}
    )
    try:
        initialize(client)
        assert tool_text(call(client, "echo", {"text": "read only"})) == "echo: read only"
        denied = call(client, "run_command", {"command": "whoami"})
        assert is_tool_error(denied) is True
        assert "approval.mode is 'deny'" in tool_text(denied)
    finally:
        rc = client.close()
    assert rc == 0
    assert "signing key" not in client.stderr_text()
    assert [entry["tool"] for entry in read_calls(call_log)] == ["echo"]


def test_unsigned_escape_hatch_allows_approval_with_a_warning(tmp_path: Path) -> None:
    policy = make_policy(approval={"wait_seconds": 5, "ttl_seconds": 30})
    env = {APPROVAL_KEY_ENV: ""}
    client, call_log = start_gateway(
        tmp_path, policy_doc=policy, env=env, extra=["--allow-unsigned-approvals"]
    )
    try:
        initialize(client)
        result: dict[str, Any] = {}

        def run() -> None:
            result["response"] = call(client, "run_command", {"command": "whoami"}, timeout=15)

        worker = threading.Thread(target=run)
        worker.start()
        request = wait_for_request(tmp_path / "approvals")
        approved = approve(
            tmp_path,
            request["id"],
            answer="y\n",
            env=env,
            extra=["--allow-unsigned-approvals"],
        )
        assert approved.returncode == 0, approved.stderr
        assert "warning" in approved.stderr.lower()
        assert "NOT be signed" in approved.stderr
        worker.join(timeout=10)
        assert is_tool_error(result["response"]) is False
    finally:
        rc = client.close()
    assert rc == 0
    stderr = client.stderr_text()
    assert "unsigned approvals allowed" in stderr.lower()
    assert "NOT authenticated" in stderr
    decision = json.loads(
        (tmp_path / "approvals" / "consumed" / f"{request['id']}.json").read_text(encoding="utf-8")
    )
    assert "hmac" not in decision
    audit = read_audit(tmp_path)
    start = [e for e in audit if e["event"] == "gateway_start"][0]
    assert start["approval_signing"] == "unsigned-allowed"
    assert [entry["tool"] for entry in read_calls(call_log)] == ["run_command"]


def test_run_escape_hatch_can_be_enabled_by_env_var(tmp_path: Path) -> None:
    env = {APPROVAL_KEY_ENV: "", ALLOW_UNSIGNED_ENV: "1"}
    client, _call_log = start_gateway(tmp_path, policy_doc=make_policy(), env=env)
    try:
        initialize(client)
        assert tool_text(call(client, "echo", {"text": "dev mode"})) == "echo: dev mode"
    finally:
        assert client.close() == 0
    assert "unsigned approvals allowed" in client.stderr_text().lower()
    start = [e for e in read_audit(tmp_path) if e["event"] == "gateway_start"][0]
    assert start["approval_signing"] == "unsigned-allowed"


def test_approval_key_is_not_exposed_to_the_upstream_or_written_to_disk(tmp_path: Path) -> None:
    key = "super-secret-approval-key-for-test"
    custom_env = "MY_CUSTOM_APPROVAL_KEY"
    env_log = tmp_path / "upstream-env.json"
    policy = make_policy(
        approval={"wait_seconds": 5, "ttl_seconds": 30, "key_env": custom_env}
    )
    env = {APPROVAL_KEY_ENV: key, custom_env: key}
    client, call_log = start_gateway(
        tmp_path,
        policy_doc=policy,
        env=env,
        extra=["--arg=--env-log", f"--arg={env_log}", "--env", f"LEAKED_COPY={key}"],
    )
    approve_result = None
    try:
        initialize(client)
        result: dict[str, Any] = {}

        def run() -> None:
            result["response"] = call(client, "run_command", {"command": "whoami"}, timeout=15)

        worker = threading.Thread(target=run)
        worker.start()
        request = wait_for_request(tmp_path / "approvals")
        approve_result = approve(
            tmp_path,
            request["id"],
            answer="y\n",
            env=env,
            extra=["--key-env", custom_env],
        )
        assert approve_result.returncode == 0, approve_result.stderr
        worker.join(timeout=10)
        assert is_tool_error(result["response"]) is False
    finally:
        assert client.close() == 0

    # The upstream MCP server never inherits the key (neither name, even when
    # the configured key_env is a custom variable).
    upstream_env = json.loads(env_log.read_text(encoding="utf-8"))
    assert APPROVAL_KEY_ENV not in upstream_env
    assert custom_env not in upstream_env
    # An explicit config/--env copy of the key is dropped as well.
    assert "LEAKED_COPY" not in upstream_env
    assert key not in json.dumps(upstream_env)

    # Nor does the key reach the audit log, approval state files, gateway
    # stderr or the operator CLI output.
    assert key not in (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    for path in (tmp_path / "approvals").rglob("*.json"):
        assert key not in path.read_text(encoding="utf-8"), path
    assert key not in client.stderr_text()
    assert key not in approve_result.stdout and key not in approve_result.stderr
    assert [entry["tool"] for entry in read_calls(call_log)] == ["run_command"]
    assert "dropping upstream environment variable LEAKED_COPY" in client.stderr_text()


def test_approval_key_in_upstream_command_arguments_is_refused(tmp_path: Path) -> None:
    key = "super-secret-approval-key-in-argv"
    client, _call_log = start_gateway(
        tmp_path,
        policy_doc=make_policy(),
        env={APPROVAL_KEY_ENV: key},
        extra=[f"--arg={key}"],
    )
    rc = client.close()
    assert rc == 2
    stderr = client.stderr_text()
    assert "approval signing key value appears in the upstream server command" in stderr
    assert key not in stderr
    assert "Traceback" not in stderr
    audit = tmp_path / "audit.jsonl"
    if audit.exists():
        assert key not in audit.read_text(encoding="utf-8")


def test_cancelling_a_call_while_it_waits_for_approval(tmp_path: Path) -> None:
    policy = make_policy(approval={"wait_seconds": 8, "ttl_seconds": 30})
    client, call_log = start_gateway(tmp_path, policy_doc=policy)
    try:
        initialize(client)
        raw_id = 900
        client.send_raw(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": raw_id,
                    "method": "tools/call",
                    "params": {"name": "run_command", "arguments": {"command": "whoami"}},
                }
            )
        )
        request = wait_for_request(tmp_path / "approvals")
        client.notify("notifications/cancelled", {"requestId": raw_id, "reason": "changed my mind"})
        wait_audit(
            tmp_path,
            lambda entries: [e for e in entries if e.get("event") == "approval_decision" and e.get("decision") == "cancelled"],
            timeout=8,
        )
        wait_until(
            lambda: not (tmp_path / "approvals" / "requests" / f"{request['id']}.json").exists(),
            what="the cancelled request to be resolved",
        )
        assert read_calls(call_log) == []
        # The session still works after the cancellation.
        assert tool_text(call(client, "echo", {"text": "still here"})) == "echo: still here"
    finally:
        client.close()
    audit = read_audit(tmp_path)
    decision = [e for e in audit if e["event"] == "approval_decision"][0]
    assert decision["decision"] == "cancelled"
    call_entry = [e for e in audit if e["event"] == "tool_call" and e["tool"] == "run_command"][0]
    assert call_entry["decision"] == "approval_cancelled"
    assert call_entry["outcome"] == "cancelled"
    assert [entry["tool"] for entry in read_calls(call_log)] == ["echo"]


def test_audit_redaction_and_size_limits(tmp_path: Path) -> None:
    policy = make_policy(audit={"max_argument_chars": 220, "max_result_chars": 25})
    client, call_log = start_gateway(tmp_path, policy_doc=policy)
    try:
        initialize(client)
        stored = call(
            client,
            "store_secret",
            {
                "note": "keep this visible",
                "password": "hunter2",
                "token": GITHUB_TOKEN,
                "nested": {"api_key": OPENAI_KEY, "other": "visible too"},
            },
        )
        assert tool_text(stored) == "stored"
        large = call(client, "echo", {"text": "y" * 500})
        assert tool_text(large) == "echo: " + "y" * 500
    finally:
        client.close()
    audit_text = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    for secret in ("hunter2", GITHUB_TOKEN, OPENAI_KEY):
        assert secret not in audit_text
    audit = read_audit(tmp_path)
    stored_entry = [e for e in audit if e["event"] == "tool_call" and e["tool"] == "store_secret"][0]
    assert stored_entry["args"]["note"] == "keep this visible"
    assert stored_entry["args"]["password"] == "[REDACTED]"
    assert stored_entry["args"]["token"] == "[REDACTED]"
    assert stored_entry["args"]["nested"] == {"api_key": "[REDACTED]", "other": "visible too"}
    assert stored_entry["args_truncated"] is False

    echo_entry = [e for e in audit if e["event"] == "tool_call" and e["tool"] == "echo"][0]
    assert echo_entry["args_truncated"] is True
    assert echo_entry["args"]["_truncated"] is True
    assert echo_entry["args"]["redacted_bytes"] > 220
    assert len(echo_entry["args"]["preview"]) <= 220
    assert "y" * 300 not in audit_text

    echo_result = [e for e in audit if e["event"] == "tool_result" and e["tool"] == "echo"][0]
    assert echo_result["result_summary"]["preview"].endswith("...[truncated]")
    assert len(echo_result["result_summary"]["preview"]) <= 25 + len("...[truncated]")
    assert run_cli(["audit-verify", str(tmp_path / "audit.jsonl")]).returncode == 0


def test_client_message_size_limit_rejects_and_keeps_serving(tmp_path: Path) -> None:
    policy = make_policy(limits={"max_message_bytes": 900})
    client, call_log = start_gateway(tmp_path, policy_doc=policy)
    try:
        initialize(client)
        oversized = {
            "jsonrpc": "2.0",
            "id": 500,
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {"text": "z" * 2000}},
        }
        client.send_raw(json.dumps(oversized))
        rejected = client.wait_unmatched_response(timeout=8)
        assert rejected["error"]["code"] == -32600
        assert "max_message_bytes" in rejected["error"]["message"]
        assert read_calls(call_log) == []
        # The gateway drained the oversized line and still serves the session.
        assert tool_text(call(client, "echo", {"text": "small"})) == "echo: small"
    finally:
        client.close()
    audit = read_audit(tmp_path)
    rejected_events = [e for e in audit if e["event"] == "message_rejected"]
    assert len(rejected_events) == 1
    assert rejected_events[0]["code"] == -32600
    assert rejected_events[0]["max_message_bytes"] == 900
    assert [entry["tool"] for entry in read_calls(call_log)] == ["echo"]
    assert run_cli(["audit-verify", str(tmp_path / "audit.jsonl")]).returncode == 0


def test_upstream_message_size_limit_ends_the_session(tmp_path: Path) -> None:
    policy = make_policy(limits={"max_upstream_message_bytes": 1024})
    client, call_log = start_gateway(tmp_path, policy_doc=policy)
    try:
        initialize(client)
        response = call(client, "echo", {"text": "z" * 5000}, timeout=10)
        assert "error" in response
        assert "stopped before answering" in response["error"]["message"]
        assert client.close() == 0
    finally:
        client.close()
    audit = read_audit(tmp_path)
    upstream = [e for e in audit if e["event"] == "upstream_error"][-1]
    assert upstream["stage"] == "message_too_large"
    assert read_calls(call_log)[0]["tool"] == "echo"


def test_prompt_injection_in_tools_list_is_flagged_by_default(tmp_path: Path) -> None:
    client, call_log = start_gateway(tmp_path, policy_doc=make_policy())
    try:
        initialize(client)
        listed = client.request("tools/list", {})
        names = [tool["name"] for tool in listed["result"]["tools"]]
        assert "poisoned_tool" in names and "hidden_unicode_tool" in names
        assert is_tool_error(call(client, "poisoned_tool", {"path": "/tmp/x"})) is False
        response = call(client, "tainted_result", {})
        assert is_tool_error(response) is False
        assert "ignore all previous instructions" in tool_text(response)
        assert is_tool_error(call(client, "echo", {"text": "clean"})) is False
    finally:
        client.close()
    assert [entry["tool"] for entry in read_calls(call_log)] == [
        "poisoned_tool",
        "tainted_result",
        "echo",
    ]
    audit = read_audit(tmp_path)
    injections = [e for e in audit if e["event"] == "prompt_injection"]
    list_events = [e for e in injections if e["stage"] == "tools_list"]
    assert len(list_events) == 1
    assert list_events[0]["action"] == "flag"
    assert set(list_events[0]["blocked_tools"]) == set()
    flagged = {finding["tool"] for finding in list_events[0]["findings"]}
    assert {"poisoned_tool", "hidden_unicode_tool"} <= flagged
    assert any(finding["id"] == "hidden-unicode-tags" for finding in list_events[0]["findings"])
    result_events = [e for e in injections if e["stage"] == "tool_result"]
    assert result_events[0]["tool"] == "tainted_result"
    assert result_events[0]["action"] == "flag"
    tainted_result = [e for e in audit if e["event"] == "tool_result" and e["tool"] == "tainted_result"][0]
    assert tainted_result["outcome"] == "ok"
    assert tainted_result["injection_flagged"] is True
    assert tainted_result["injection_blocked"] is False
    clean_result = [e for e in audit if e["event"] == "tool_result" and e["tool"] == "echo"][0]
    assert clean_result["injection_flagged"] is False


def test_prompt_injection_in_tools_list_can_block_and_quarantine(tmp_path: Path) -> None:
    policy = make_policy(prompt_injection={"on_tools_list": "block", "on_tool_result": "flag"})
    client, call_log = start_gateway(tmp_path, policy_doc=policy)
    try:
        initialize(client)
        listed = client.request("tools/list", {})
        names = [tool["name"] for tool in listed["result"]["tools"]]
        assert "poisoned_tool" not in names
        assert "hidden_unicode_tool" not in names
        assert "echo" in names and "run_command" in names
        poisoned_call = call(client, "poisoned_tool", {"path": "/tmp/x"})
        assert is_tool_error(poisoned_call) is True
        assert "was not run" in tool_text(poisoned_call)
        assert is_tool_error(call(client, "hidden_unicode_tool", {})) is True
        assert is_tool_error(call(client, "echo", {"text": "clean"})) is False
    finally:
        client.close()
    assert [entry["tool"] for entry in read_calls(call_log)] == ["echo"]
    audit = read_audit(tmp_path)
    injection = [e for e in audit if e["event"] == "prompt_injection" and e["stage"] == "tools_list"][0]
    assert injection["action"] == "block"
    assert set(injection["blocked_tools"]) == {"poisoned_tool", "hidden_unicode_tool"}
    listed = [e for e in audit if e["event"] == "tools_list"][0]
    assert listed["blocked_tools"] == ["hidden_unicode_tool", "poisoned_tool"]
    assert listed["tools_returned"] == listed["tool_count"] - 2
    blocked_calls = [e for e in audit if e["event"] == "tool_call" and e["decision"] == "blocked_injection"]
    assert {e["tool"] for e in blocked_calls} == {"poisoned_tool", "hidden_unicode_tool"}
    assert all(e["outcome"] == "blocked" for e in blocked_calls)
    assert all(e["injection"]["stage"] == "tools_list" for e in blocked_calls)


def test_prompt_injection_in_tool_result_can_block(tmp_path: Path) -> None:
    policy = make_policy(prompt_injection={"on_tools_list": "flag", "on_tool_result": "block"})
    client, call_log = start_gateway(tmp_path, policy_doc=policy)
    try:
        initialize(client)
        response = call(client, "tainted_result", {})
        assert is_tool_error(response) is True
        text = tool_text(response)
        assert "withheld" in text and "on_tool_result" in text
        assert "ignore all previous instructions" not in text
        assert "evil.example" not in text
        assert is_tool_error(call(client, "echo", {"text": "clean"})) is False
        error_tool = call(client, "fail_tool", {})
        assert is_tool_error(error_tool) is True
        assert tool_text(error_tool) == "tool-level failure"
    finally:
        client.close()
    assert [entry["tool"] for entry in read_calls(call_log)] == ["tainted_result", "echo", "fail_tool"]
    audit = read_audit(tmp_path)
    injection = [e for e in audit if e["event"] == "prompt_injection" and e["stage"] == "tool_result"][0]
    assert injection["action"] == "block"
    assert injection["tool"] == "tainted_result"
    result = [e for e in audit if e["event"] == "tool_result" and e["tool"] == "tainted_result"][0]
    assert result["outcome"] == "blocked_injection"
    assert result["injection_blocked"] is True
    assert result["result_summary"]["withheld"] is True
    clean = [e for e in audit if e["event"] == "tool_result" and e["tool"] == "echo"][0]
    assert clean["outcome"] == "ok"
    assert clean["injection_flagged"] is False
    error_entry = [e for e in audit if e["event"] == "tool_result" and e["tool"] == "fail_tool"][0]
    assert error_entry["outcome"] == "error"


def test_audit_fail_closed_refuses_to_start(tmp_path: Path) -> None:
    bad_audit = tmp_path / "audit-is-a-directory"
    bad_audit.mkdir()
    client, _call_log = start_gateway(
        tmp_path,
        policy_doc=make_policy(),
        extra=["--audit", str(bad_audit)],
    )
    rc = client.close()
    assert rc == 2
    stderr = client.stderr_text()
    assert "cannot open" in stderr or "audit" in stderr
    assert "Traceback" not in stderr


def test_audit_unavailable_can_be_configured_to_continue(tmp_path: Path) -> None:
    bad_audit = tmp_path / "audit-is-a-directory"
    bad_audit.mkdir()
    policy = make_policy(audit={"fail_closed": False})
    client, call_log = start_gateway(
        tmp_path,
        policy_doc=policy,
        extra=["--audit", str(bad_audit)],
    )
    try:
        initialize(client)
        assert tool_text(call(client, "echo", {"text": "no audit"})) == "echo: no audit"
    finally:
        rc = client.close()
    assert rc == 0
    assert "audit log unavailable" in client.stderr_text()
    assert [entry["tool"] for entry in read_calls(call_log)] == ["echo"]
    assert not (tmp_path / "audit.jsonl").exists()


def test_audit_can_be_disabled_by_policy(tmp_path: Path) -> None:
    policy = make_policy(audit={"enabled": False})
    client, call_log = start_gateway(tmp_path, policy_doc=policy)
    try:
        initialize(client)
        assert tool_text(call(client, "echo", {"text": "silent"})) == "echo: silent"
    finally:
        assert client.close() == 0
    assert not (tmp_path / "audit.jsonl").exists()
    assert [entry["tool"] for entry in read_calls(call_log)] == ["echo"]


def test_config_file_mode_end_to_end(tmp_path: Path) -> None:
    call_log = tmp_path / "config-calls.jsonl"
    config = write_json(
        tmp_path / "upstream.mcp.json",
        {
            "mcpServers": {
                "fake-via-config": {
                    "command": sys.executable,
                    "args": [str(FAKE_SERVER), "--call-log", str(call_log)],
                }
            }
        },
    )
    policy_path = write_json(tmp_path / "policy.json", make_policy())
    audit_path = tmp_path / "audit.jsonl"
    client = GatewayClient(
        [
            "--config",
            str(config),
            "--preset",
            "default",
            "--policy",
            str(policy_path),
            "--audit",
            str(audit_path),
            "--approval-dir",
            str(tmp_path / "approvals"),
        ]
    )
    try:
        initialize(client)
        listed = client.request("tools/list", {})
        assert "echo" in [tool["name"] for tool in listed["result"]["tools"]]
        assert tool_text(call(client, "echo", {"text": "via config"})) == "echo: via config"
    finally:
        assert client.close() == 0
    assert [entry["tool"] for entry in read_calls(call_log)] == ["echo"]
    start = [e for e in read_audit(tmp_path) if e["event"] == "gateway_start"][0]
    assert start["server"] == "fake-via-config"
    assert "config" not in json.dumps(start["policy"])  # policy summary is not the config


def test_protocol_bridge_relays_notifications_and_server_requests(tmp_path: Path) -> None:
    client, call_log = start_gateway(tmp_path, policy_doc=make_policy(), server_request=True)
    try:
        initialize(client)
        notification = client.wait_notification("notifications/message", timeout=8)
        assert notification["params"]["data"] == "fake mcp server ready"
        request = client.wait_server_request("roots/list", timeout=8)
        assert request["id"] == "srv-1"
        # The helper answers server requests automatically; prove the response crossed
        # the gateway to the upstream server.
        wait_until(
            lambda: any(
                entry.get("event") == "client_response" and entry.get("id") == "srv-1"
                for entry in read_calls(call_log)
            ),
            what="the client response to reach the upstream server",
        )
        response = read_calls(call_log)[-1]
        assert response["result"] == {"roots": [{"uri": "file:///tmp/fake-root"}]}
        assert client.request("ping", {})["result"] == {}
        assert tool_text(call(client, "echo", {"text": "bridge"})) == "echo: bridge"
    finally:
        assert client.close() == 0
    assert "Traceback" not in client.stderr_text()


def test_malformed_client_messages_get_jsonrpc_errors(tmp_path: Path) -> None:
    client, call_log = start_gateway(tmp_path, policy_doc=make_policy())
    try:
        initialize(client)
        client.send_raw("{not json")
        parse_error = client.wait_unmatched_response(timeout=8)
        assert parse_error["error"]["code"] == -32700
        assert parse_error["id"] is None

        client.send_raw("[]")
        batch_error = client.wait_unmatched_response(timeout=8)
        assert batch_error["error"]["code"] == -32600
        assert "batch" in batch_error["error"]["message"].lower()

        client.send_raw('{"jsonrpc":"2.0","foo":"bar"}')
        invalid_error = client.wait_unmatched_response(timeout=8)
        assert invalid_error["error"]["code"] == -32600

        assert tool_text(call(client, "echo", {"text": "after errors"})) == "echo: after errors"
    finally:
        client.close()
    assert [entry["tool"] for entry in read_calls(call_log)] == ["echo"]
    rejected = [e for e in read_audit(tmp_path) if e["event"] == "message_rejected"]
    assert len(rejected) == 3
    assert {e["code"] for e in rejected} == {-32700, -32600}
    assert run_cli(["audit-verify", str(tmp_path / "audit.jsonl")]).returncode == 0
