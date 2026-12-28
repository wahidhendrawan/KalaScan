"""Shared fixtures and builders for the gateway test suite."""

from __future__ import annotations

import copy
import json
import sys
import time
from pathlib import Path
from typing import Any

import pytest

GATEWAY_ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = Path(__file__).resolve().parent
if str(GATEWAY_ROOT) not in sys.path:
    sys.path.insert(0, str(GATEWAY_ROOT))
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from mcp_client import (  # noqa: E402
    ALLOW_UNSIGNED_ENV,
    APPROVAL_KEY_ENV,
    FAKE_SERVER,
    TEST_APPROVAL_KEY,
    GatewayClient,
    run_cli,
)

TEST_TOOLS: dict[str, dict[str, Any]] = {
    "echo": {"tier": "read"},
    "get_file_hashes": {"tier": "read"},
    "store_secret": {"tier": "read"},
    "tainted_result": {"tier": "read"},
    "poisoned_tool": {"tier": "read"},
    "hidden_unicode_tool": {"tier": "read"},
    "slow_echo": {"tier": "read"},
    "fail_tool": {"tier": "read"},
    "delete_file": {"tier": "execute"},
    "run_command": {"tier": "execute"},
    "gui_launch": {"tier": "execute"},
    "frida_run": {"tier": "execute"},
    "gui_click": {"tier": "execute"},
    "x64dbg_open": {"tier": "execute"},
    "cdb_debug": {"tier": "execute"},
    "dump_process": {"tier": "execute"},
    "procmon_start": {"tier": "execute"},
    "tshark_start": {"tier": "execute"},
}


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def make_policy(**overrides: Any) -> dict[str, Any]:
    """A test policy: read/analyze allowed, execute approval, delete_* hard-denied."""

    base: dict[str, Any] = {
        "tools": copy.deepcopy(TEST_TOOLS),
        "deny": ["delete_*"],
        "approval": {"wait_seconds": 8, "ttl_seconds": 30},
        "prompt_injection": {"on_tools_list": "flag", "on_tool_result": "flag"},
    }
    return deep_merge(base, overrides)


def write_json(path: Path, data: Any) -> Path:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def read_audit(tmp_path: Path) -> list[dict[str, Any]]:
    return read_jsonl(tmp_path / "audit.jsonl")


def audit_events(tmp_path: Path, event: str) -> list[dict[str, Any]]:
    return [entry for entry in read_audit(tmp_path) if entry.get("event") == event]


def read_calls(call_log: Path) -> list[dict[str, Any]]:
    return read_jsonl(call_log)


def gateway_args(
    tmp_path: Path,
    *,
    policy_doc: dict[str, Any] | None = None,
    preset: str = "default",
    call_log: Path | None = None,
    server_request: bool = False,
    extra: list[str] | None = None,
) -> tuple[list[str], Path]:
    if call_log is None:
        call_log = tmp_path / "calls.jsonl"
    args: list[str] = [
        "--preset",
        preset,
        "--audit",
        str(tmp_path / "audit.jsonl"),
        "--approval-dir",
        str(tmp_path / "approvals"),
    ]
    if policy_doc is not None:
        policy_path = write_json(tmp_path / "policy.json", policy_doc)
        args.extend(["--policy", str(policy_path)])
    args.extend(
        [
            "--command",
            sys.executable,
            f"--arg={FAKE_SERVER}",
            "--arg=--call-log",
            f"--arg={call_log}",
        ]
    )
    if server_request:
        args.append("--arg=--server-request")
    args.extend(["--name", "fake"])
    args.extend(extra or [])
    return args, call_log


def start_gateway(
    tmp_path: Path,
    *,
    policy_doc: dict[str, Any] | None = None,
    preset: str = "default",
    call_log: Path | None = None,
    server_request: bool = False,
    env: dict[str, str] | None = None,
    extra: list[str] | None = None,
    timeout: float = 20.0,
) -> tuple[GatewayClient, Path]:
    args, call_log = gateway_args(
        tmp_path,
        policy_doc=policy_doc,
        preset=preset,
        call_log=call_log,
        server_request=server_request,
        extra=extra,
    )
    return GatewayClient(args, env=env, timeout=timeout), call_log


def wait_for_request(approval_dir: Path, *, timeout: float = 8.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if approval_dir.is_dir():
            pending = sorted((approval_dir / "requests").glob("*.json"))
            if pending:
                try:
                    return json.loads(pending[0].read_text(encoding="utf-8"))
                except ValueError:
                    pass
        time.sleep(0.02)
    raise TimeoutError(f"no approval request appeared under {approval_dir}")


def approve(
    tmp_path: Path,
    request_id: str,
    *,
    answer: str = "y\n",
    env: dict[str, str] | None = None,
    extra: list[str] | None = None,
):
    args = [
        "approve",
        "--dir",
        str(tmp_path / "approvals"),
        request_id,
        *(extra or []),
    ]
    return run_cli(args, input_text=answer, env=env)


@pytest.fixture
def fake_mcp_env() -> dict[str, str]:
    return {}
