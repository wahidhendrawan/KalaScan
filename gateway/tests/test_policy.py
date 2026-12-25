"""Presets, precedence and policy validation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kalascan_gateway.policy import PolicyError, load_policy, load_preset

FLARE_EXECUTE = {
    "run_command",
    "gui_launch",
    "gui_click",
    "gui_drag",
    "gui_scroll",
    "gui_type",
    "gui_hotkey",
    "gui_window",
    "gui_click_control",
    "gui_set_text",
    "procmon_start",
    "procmon_stop",
    "tshark_start",
    "tshark_stop",
    "frida_run",
    "x64dbg_open",
    "cdb_debug",
    "dump_process",
}


def write_policy(path: Path, data: object) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_default_preset_is_fail_closed() -> None:
    policy = load_policy("default")
    assert policy.preset == "default"
    decision = policy.evaluate("echo")
    assert decision.action == "deny"
    assert decision.matched == "default"
    assert decision.tier is None
    assert policy.audit["fail_closed"] is True
    assert policy.audit["hash_chain"] is True
    assert policy.approval["mode"] == "wait"
    assert policy.prompt_injection["on_tools_list"] == "flag"
    assert policy.prompt_injection["on_tool_result"] == "flag"


def test_generic_preset_requires_approval_for_every_tool() -> None:
    policy = load_policy("generic")
    decision = policy.evaluate("anything")
    assert decision.action == "approval"
    assert decision.matched == "default"


def test_flare_preset_maps_all_tools_and_tiers() -> None:
    policy = load_policy("flare-vm-mcp")
    assert len(policy.tools) == 43
    assert policy.evaluate("get_file_hashes").action == "allow"
    assert policy.evaluate("analyze_pe_headers").action == "allow"
    assert policy.evaluate("emulate_sample").action == "allow"
    assert policy.evaluate("download_sample").action == "allow"
    for name in FLARE_EXECUTE:
        decision = policy.evaluate(name)
        assert decision.action == "approval", name
        assert decision.tier == "execute"
        assert decision.risk == "high"
        assert decision.matched == "tool-tier"
    # The 18 execute tools above plus 19 read and 6 analyze are the 43 in flare-vm-mcp.
    assert len(FLARE_EXECUTE) == 18
    read_or_analyze = {
        name for name, entry in policy.tools.items() if entry.tier in ("read", "analyze")
    }
    assert len(read_or_analyze) == 25
    assert read_or_analyze | FLARE_EXECUTE == set(policy.tools)
    # A tool the preset does not know is denied.
    assert policy.evaluate("delete_file").action == "deny"
    assert policy.evaluate("echo").action == "deny"
    # Run-command has a note used in the audit reason.
    assert "PowerShell" in policy.evaluate("run_command").reason


def test_precedence_deny_action_tier_allow_default(tmp_path: Path) -> None:
    policy_path = write_policy(
        tmp_path / "policy.json",
        {
            "default_action": "deny",
            "deny": ["blocked_*", "run_command"],
            "allow": ["read_*", "specific_tool"],
            "tools": {
                "blocked_by_deny": {"tier": "read", "action": "allow"},
                "run_command": {"tier": "read", "action": "allow"},
                "explicit_deny": {"tier": "read", "action": "deny"},
                "explicit_allow": {"tier": "execute", "action": "allow"},
                "tierdeny": {"tier": "execute"},
                "tierallow": {"tier": "read"},
            },
            "tiers": {"execute": "deny", "read": "allow"},
        },
    )
    policy = load_policy("default", str(policy_path))
    assert policy.evaluate("blocked_by_deny").action == "deny"
    assert policy.evaluate("blocked_by_deny").matched == "deny-pattern"
    # A deny pattern beats an explicit allow action.
    assert policy.evaluate("run_command").action == "deny"
    assert policy.evaluate("run_command").matched == "deny-pattern"
    assert policy.evaluate("explicit_deny").action == "deny"
    assert policy.evaluate("explicit_deny").matched == "tool-action"
    # An explicit action beats an explicit tier.
    assert policy.evaluate("explicit_allow").action == "allow"
    assert policy.evaluate("explicit_allow").matched == "tool-action"
    # An explicit tier beats an allow glob.
    decision = policy.evaluate("tierdeny")
    assert decision.action == "deny"
    assert decision.matched == "tool-tier"
    assert policy.evaluate("tierallow").action == "allow"
    # Allow globs cover tools without an entry; unknown tools fall to default_action.
    decision = policy.evaluate("read_anything")
    assert decision.action == "allow"
    assert decision.matched == "allow-pattern"
    assert decision.risk == "unclassified"
    assert policy.evaluate("mystery").action == "deny"
    assert policy.evaluate("mystery").matched == "default"


def test_policy_file_layered_over_flare_preset(tmp_path: Path) -> None:
    policy_path = write_policy(
        tmp_path / "override.json",
        {
            "preset": "flare-plus",
            "tools": {
                "run_command": {"action": "deny", "note": "never in this lab"},
                "get_file_hashes": {"tier": "read"},
            },
            "allow": ["list_*"],
            "approval": {"wait_seconds": 3.5, "ttl_seconds": 60},
        },
    )
    policy = load_policy("flare-vm-mcp", str(policy_path))
    assert policy.preset == "flare-plus"
    run = policy.evaluate("run_command")
    assert run.action == "deny"
    assert run.matched == "tool-action"
    assert "never in this lab" in run.reason
    # Preset tools survive the merge.
    assert policy.evaluate("frida_run").action == "approval"
    assert policy.evaluate("get_file_hashes").action == "allow"
    assert policy.evaluate("list_something").action == "allow"
    assert policy.evaluate("list_something").matched == "allow-pattern"
    assert policy.approval["wait_seconds"] == 3.5
    assert policy.approval["ttl_seconds"] == 60


def test_policy_file_extends_preset(tmp_path: Path) -> None:
    policy_path = write_policy(
        tmp_path / "extends.json",
        {"extends": "flare-vm-mcp", "tools": {"run_command": {"action": "deny"}}},
    )
    policy = load_policy("default", str(policy_path))
    assert policy.evaluate("frida_run").action == "approval"
    assert policy.evaluate("run_command").action == "deny"
    assert policy.preset == "flare-vm-mcp"


def test_custom_preset_and_cli_overrides(tmp_path: Path) -> None:
    preset_path = write_policy(
        tmp_path / "custom-preset.json",
        {
            "preset": "custom",
            "tools": {"my_tool": {"tier": "high"}},
            "tiers": {"high": "approval"},
            "tier_risk": {"high": "high"},
        },
    )
    policy = load_policy(
        str(preset_path),
        overrides={
            "audit": {"path": str(tmp_path / "a.jsonl"), "hash_chain": False},
            "approval": {"wait_seconds": 1.0, "ttl_seconds": 2.0},
        },
    )
    decision = policy.evaluate("my_tool")
    assert (decision.action, decision.tier, decision.risk) == ("approval", "high", "high")
    assert policy.audit["path"] == str(tmp_path / "a.jsonl")
    assert policy.audit["hash_chain"] is False
    assert policy.approval["wait_seconds"] == 1.0


def test_preset_extends_cycle_and_unknown_preset(tmp_path: Path) -> None:
    a = write_policy(tmp_path / "a.json", {"extends": "b"})
    write_policy(tmp_path / "b.json", {"extends": "a"})
    with pytest.raises(PolicyError, match="cycle"):
        load_preset(str(a))
    with pytest.raises(PolicyError, match="unknown preset"):
        load_preset("no-such-preset")
    with pytest.raises(PolicyError, match="not found"):
        load_policy("default", str(tmp_path / "missing.json"))


@pytest.mark.parametrize(
    "override, message",
    [
        ({"default_action": "maybe"}, "default_action"),
        ({"tiers": {"read": "sometimes"}}, "tiers"),
        ({"tools": {"x": {"action": "yolo"}}}, "tools.x.action"),
        ({"tools": {"x": {"tier": ""}}}, "tools.x.tier"),
        ({"allow": ["a", 3]}, "allow"),
        ({"deny": "not-a-list"}, "deny"),
        ({"approval": {"mode": "auto"}}, "approval.mode"),
        ({"approval": {"wait_seconds": 0}}, "approval.wait_seconds"),
        ({"approval": {"ttl_seconds": -1}}, "approval.ttl_seconds"),
        ({"audit": {"hash_chain": "yes"}}, "audit.hash_chain"),
        ({"audit": {"max_argument_chars": 0}}, "audit.max_argument_chars"),
        ({"audit": {"fail_closed": "no"}}, "audit.fail_closed"),
        ({"prompt_injection": {"on_tools_list": "ignore"}}, "prompt_injection.on_tools_list"),
        ({"prompt_injection": {"on_tool_result": "ignore"}}, "prompt_injection.on_tool_result"),
        ({"prompt_injection": {"block_at": "critical"}}, "prompt_injection.block_at"),
        ({"prompt_injection": {"max_scan_chars": 0}}, "prompt_injection.max_scan_chars"),
        (
            {"prompt_injection": {"extra_patterns": [{"id": "x", "severity": "high", "regex": "("}]}},
            "regex is invalid",
        ),
        (
            {"prompt_injection": {"extra_patterns": [{"id": "x", "severity": "nope", "regex": "a"}]}},
            "severity",
        ),
        ({"limits": {"max_message_bytes": 0}}, "limits.max_message_bytes"),
        ({"version": 2}, "unsupported policy version"),
    ],
)
def test_invalid_policies_are_rejected(tmp_path: Path, override: dict, message: str) -> None:
    path = write_policy(tmp_path / "bad.json", override)
    with pytest.raises(PolicyError, match=message):
        load_policy("default", str(path))


def test_describe_contains_no_secrets() -> None:
    described = load_policy("flare-vm-mcp").describe()
    assert described["preset"] == "flare-vm-mcp"
    assert described["tools"] == 43
    assert described["approval_mode"] == "wait"
    assert "KALASCAN_GATEWAY_APPROVAL_KEY" not in json.dumps(described)
