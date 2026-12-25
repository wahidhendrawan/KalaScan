"""Allow / deny / approval policy for MCP tool calls.

A policy is JSON, layered over a preset:

    kalascan-gateway run --preset flare-vm-mcp --policy my-policy.json ...

Precedence for one tool name, first match wins:

1. a ``deny`` glob (hard deny, overrides everything below);
2. an explicit ``tools[<name>].action``;
3. an explicit ``tools[<name>].tier`` mapped through ``tiers``;
4. an ``allow`` glob;
5. ``default_action`` (``deny`` in the default preset, so an unlisted tool
   is denied).

Globs are ``fnmatch`` patterns on the tool name (``run_*``, ``delete_*``).
Actions are ``allow``, ``deny`` and ``approval``: ``approval`` never runs the
tool until the operator confirms out of band (see ``approval.py``).

Presets shipped with the gateway:

- ``default`` — fail-closed baseline, every tool unlisted is denied;
- ``generic`` — every tool requires approval;
- ``flare-vm-mcp`` — the 43 flare-vm-mcp tools: read and analyze tiers allowed,
  all 18 execute-tier tools (``run_command``, ``gui_launch``, ``gui_click``,
  ``frida_run``, ``x64dbg_open``, ``cdb_debug``, ``dump_process``, Procmon and
  tshark, ...) require approval.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from fnmatch import fnmatchcase
from importlib import resources
from pathlib import Path
from typing import Any

ACTIONS = ("allow", "deny", "approval")
PRESET_NAMES = ("default", "generic", "flare-vm-mcp")


class PolicyError(ValueError):
    """A preset or policy file is unreadable or invalid."""


@dataclass(frozen=True)
class ToolPolicy:
    tier: str | None = None
    action: str | None = None
    note: str | None = None


@dataclass(frozen=True)
class PolicyDecision:
    action: str
    reason: str
    tier: str | None
    risk: str
    matched: str


def _deep_merge(base: Any, override: Any) -> Any:
    if isinstance(base, dict) and isinstance(override, dict):
        merged = dict(base)
        for key, value in override.items():
            if key in merged:
                merged[key] = _deep_merge(merged[key], value)
            else:
                merged[key] = value
        return merged
    return override


def _read_json(path: Path, what: str) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise PolicyError(f"cannot read {what} {path}: {exc}") from exc
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise PolicyError(f"{what} {path} is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise PolicyError(f"{what} {path} must be a JSON object")
    return doc


def _builtin_preset(name: str) -> dict[str, Any]:
    try:
        raw = resources.files("kalascan_gateway").joinpath(f"presets/{name}.json").read_text(
            encoding="utf-8"
        )
    except (FileNotFoundError, ModuleNotFoundError) as exc:
        raise PolicyError(f"built-in preset {name!r} is missing") from exc
    doc = json.loads(raw)
    if not isinstance(doc, dict):
        raise PolicyError(f"built-in preset {name!r} is not a JSON object")
    return doc


def _resolve_or_builtin(name: str) -> tuple[dict[str, Any], Path | None]:
    candidate = Path(name).expanduser()
    if candidate.is_file():
        return _read_json(candidate, "preset"), candidate
    if name in PRESET_NAMES:
        return _builtin_preset(name), None
    raise PolicyError(
        f"unknown preset {name!r}; available built-ins: {', '.join(PRESET_NAMES)} (or a JSON file path)"
    )


def load_preset(name_or_path: str, _seen: tuple[str, ...] = ()) -> dict[str, Any]:
    """Load a built-in preset or a JSON file, resolving its ``extends`` chain."""

    if name_or_path in _seen:
        raise PolicyError(f"preset extends cycle: {' -> '.join((*_seen, name_or_path))}")
    doc, file_path = _resolve_or_builtin(name_or_path)
    extends = doc.get("extends")
    if extends is not None:
        if not isinstance(extends, str) or not extends:
            raise PolicyError(f"preset {name_or_path!r}: extends must be a preset name or path")
        resolved_extends = extends
        if file_path is not None:
            for sibling in (
                (file_path.parent / extends).expanduser(),
                (file_path.parent / f"{extends}.json").expanduser(),
            ):
                if sibling.is_file():
                    resolved_extends = str(sibling)
                    break
        base = load_preset(resolved_extends, (*_seen, name_or_path))
        overlay = {key: value for key, value in doc.items() if key != "extends"}
        return _deep_merge(base, overlay)
    return doc


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate_policy(doc: dict[str, Any]) -> None:
    """Raise ``PolicyError`` with a precise message when the merged policy is invalid."""

    if not isinstance(doc, dict):
        raise PolicyError("policy must be a JSON object")
    if "version" in doc and doc["version"] != 1:
        raise PolicyError(f"unsupported policy version {doc['version']!r} (this gateway reads version 1)")
    default_action = doc.get("default_action")
    if default_action not in ACTIONS:
        raise PolicyError(f"default_action must be one of {ACTIONS}, got {default_action!r}")

    tiers = doc.get("tiers")
    if not isinstance(tiers, dict):
        raise PolicyError("tiers must be an object mapping a tier name to an action")
    for tier, action in tiers.items():
        if not isinstance(tier, str) or action not in ACTIONS:
            raise PolicyError(f"tiers.{tier}: action must be one of {ACTIONS}, got {action!r}")
    tier_risk = doc.get("tier_risk", {})
    if not isinstance(tier_risk, dict) or not all(
        isinstance(key, str) and isinstance(value, str) for key, value in tier_risk.items()
    ):
        raise PolicyError("tier_risk must map tier names to risk labels")

    for key in ("allow", "deny"):
        value = doc.get(key, [])
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            raise PolicyError(f"{key} must be an array of non-empty glob strings")

    tools = doc.get("tools", {})
    if not isinstance(tools, dict):
        raise PolicyError("tools must be an object keyed by tool name")
    for name, entry in tools.items():
        if not isinstance(name, str) or not name:
            raise PolicyError("tools keys must be non-empty strings")
        if not isinstance(entry, dict):
            raise PolicyError(f"tools.{name} must be an object")
        if "tier" in entry and (not isinstance(entry["tier"], str) or not entry["tier"]):
            raise PolicyError(f"tools.{name}.tier must be a non-empty string")
        if "action" in entry and entry["action"] not in ACTIONS:
            raise PolicyError(f"tools.{name}.action must be one of {ACTIONS}, got {entry['action']!r}")
        if "note" in entry and not isinstance(entry["note"], str):
            raise PolicyError(f"tools.{name}.note must be a string")

    approval = doc.get("approval")
    if not isinstance(approval, dict):
        raise PolicyError("approval must be an object")
    if approval.get("mode") not in ("wait", "deny"):
        raise PolicyError("approval.mode must be 'wait' or 'deny'")
    for key in ("ttl_seconds", "wait_seconds"):
        if not _is_number(approval.get(key)) or approval[key] <= 0:
            raise PolicyError(f"approval.{key} must be a positive number")
    if approval.get("dir") is not None and not isinstance(approval["dir"], str):
        raise PolicyError("approval.dir must be a path string or null")
    if not isinstance(approval.get("key_env"), str) or not approval["key_env"]:
        raise PolicyError("approval.key_env must be an environment variable name")

    audit = doc.get("audit")
    if not isinstance(audit, dict):
        raise PolicyError("audit must be an object")
    if not isinstance(audit.get("enabled"), bool):
        raise PolicyError("audit.enabled must be true or false")
    if audit.get("path") is not None and not isinstance(audit["path"], str):
        raise PolicyError("audit.path must be a path string or null")
    if not isinstance(audit.get("hash_chain"), bool):
        raise PolicyError("audit.hash_chain must be true or false")
    if not isinstance(audit.get("fail_closed"), bool):
        raise PolicyError("audit.fail_closed must be true or false")
    if not isinstance(audit.get("fsync"), bool):
        raise PolicyError("audit.fsync must be true or false")
    for key in ("max_argument_chars", "max_result_chars"):
        if not isinstance(audit.get(key), int) or isinstance(audit[key], bool) or audit[key] <= 0:
            raise PolicyError(f"audit.{key} must be a positive integer")

    injection = doc.get("prompt_injection")
    if not isinstance(injection, dict):
        raise PolicyError("prompt_injection must be an object")
    if not isinstance(injection.get("enabled"), bool):
        raise PolicyError("prompt_injection.enabled must be true or false")
    for key in ("on_tools_list", "on_tool_result"):
        if injection.get(key) not in ("flag", "block"):
            raise PolicyError(f"prompt_injection.{key} must be 'flag' or 'block'")
    if injection.get("block_at") not in ("low", "medium", "high"):
        raise PolicyError("prompt_injection.block_at must be 'low', 'medium' or 'high'")
    if (
        not isinstance(injection.get("max_scan_chars"), int)
        or isinstance(injection.get("max_scan_chars"), bool)
        or injection["max_scan_chars"] <= 0
    ):
        raise PolicyError("prompt_injection.max_scan_chars must be a positive integer")
    extra = injection.get("extra_patterns", [])
    if not isinstance(extra, list):
        raise PolicyError("prompt_injection.extra_patterns must be an array")
    for index, entry in enumerate(extra):
        if not isinstance(entry, dict):
            raise PolicyError(f"prompt_injection.extra_patterns[{index}] must be an object")
        if not isinstance(entry.get("id"), str) or not entry["id"]:
            raise PolicyError(f"prompt_injection.extra_patterns[{index}].id must be a non-empty string")
        if entry.get("severity") not in ("low", "medium", "high"):
            raise PolicyError(
                f"prompt_injection.extra_patterns[{index}].severity must be low, medium or high"
            )
        regex = entry.get("regex")
        if not isinstance(regex, str) or not regex:
            raise PolicyError(f"prompt_injection.extra_patterns[{index}].regex must be a string")
        try:
            re.compile(regex)
        except re.error as exc:
            raise PolicyError(
                f"prompt_injection.extra_patterns[{index}].regex is invalid: {exc}"
            ) from exc

    limits = doc.get("limits")
    if not isinstance(limits, dict):
        raise PolicyError("limits must be an object")
    for key in ("max_message_bytes", "max_upstream_message_bytes"):
        if not isinstance(limits.get(key), int) or isinstance(limits[key], bool) or limits[key] <= 0:
            raise PolicyError(f"limits.{key} must be a positive integer")


class Policy:
    """A validated policy document with the allow/deny/approval decision."""

    def __init__(self, doc: dict[str, Any], *, source: str = ""):
        validate_policy(doc)
        self.doc = doc
        self.source = source
        self.preset = str(doc.get("preset", "default"))
        self.default_action = str(doc["default_action"])
        self.tiers: dict[str, str] = dict(doc["tiers"])
        self.tier_risk: dict[str, str] = dict(doc.get("tier_risk", {}))
        self.allow: list[str] = list(doc.get("allow", []))
        self.deny: list[str] = list(doc.get("deny", []))
        self.tools: dict[str, ToolPolicy] = {
            name: ToolPolicy(
                tier=entry.get("tier"), action=entry.get("action"), note=entry.get("note")
            )
            for name, entry in doc.get("tools", {}).items()
        }

    @property
    def approval(self) -> dict[str, Any]:
        return self.doc["approval"]

    @property
    def audit(self) -> dict[str, Any]:
        return self.doc["audit"]

    @property
    def prompt_injection(self) -> dict[str, Any]:
        return self.doc["prompt_injection"]

    @property
    def limits(self) -> dict[str, Any]:
        return self.doc["limits"]

    def evaluate(self, tool: str) -> PolicyDecision:
        entry = self.tools.get(tool)
        tier = entry.tier if entry else None
        risk = self.tier_risk.get(tier, "unclassified") if tier else "unclassified"

        for pattern in self.deny:
            if fnmatchcase(tool, pattern):
                return PolicyDecision(
                    action="deny",
                    reason=f"tool matches deny pattern {pattern!r}",
                    tier=tier,
                    risk=risk,
                    matched="deny-pattern",
                )
        if entry is not None and entry.action is not None:
            reason = f"explicit action {entry.action!r}"
            if entry.note:
                reason = f"{reason} ({entry.note})"
            return PolicyDecision(entry.action, reason, tier, risk, "tool-action")
        if entry is not None and entry.tier is not None and entry.tier in self.tiers:
            action = self.tiers[entry.tier]
            reason = f"tier {entry.tier!r} maps to {action!r}"
            if entry.note:
                reason = f"{reason} ({entry.note})"
            return PolicyDecision(action, reason, tier, risk, "tool-tier")
        for pattern in self.allow:
            if fnmatchcase(tool, pattern):
                return PolicyDecision(
                    action="allow",
                    reason=f"tool matches allow pattern {pattern!r}",
                    tier=tier,
                    risk=risk,
                    matched="allow-pattern",
                )
        return PolicyDecision(
            action=self.default_action,
            reason=f"no policy match; default_action is {self.default_action!r}",
            tier=tier,
            risk=risk,
            matched="default",
        )

    def describe(self) -> dict[str, Any]:
        """A small, secret-free summary for the ``gateway_start`` audit record."""

        return {
            "preset": self.preset,
            "default_action": self.default_action,
            "tiers": dict(self.tiers),
            "allow": list(self.allow),
            "deny": list(self.deny),
            "tools": len(self.tools),
            "approval_mode": self.approval["mode"],
            "approval_ttl_seconds": self.approval["ttl_seconds"],
            "audit_hash_chain": self.audit["hash_chain"],
            "injection_on_tools_list": self.prompt_injection["on_tools_list"],
            "injection_on_tool_result": self.prompt_injection["on_tool_result"],
            "injection_block_at": self.prompt_injection["block_at"],
        }


def load_policy(
    preset: str = "default",
    policy_path: str | None = None,
    *,
    overrides: dict[str, Any] | None = None,
) -> Policy:
    """Merge the default preset, the selected preset, an optional policy file and CLI overrides."""

    defaults = _builtin_preset("default")
    user: dict[str, Any] | None = None
    if policy_path:
        path = Path(policy_path).expanduser()
        if not path.is_file():
            raise PolicyError(f"policy file not found: {path}")
        user = _read_json(path, "policy")
        extends = user.get("extends")
        overlay_name = extends if isinstance(extends, str) and extends else preset
        if isinstance(extends, str) and extends:
            for candidate in (path.parent / extends, path.parent / f"{extends}.json"):
                if candidate.is_file():
                    overlay_name = str(candidate)
                    break
    else:
        overlay_name = preset
    overlay = load_preset(overlay_name)
    merged = _deep_merge(defaults, overlay)
    label = overlay.get("preset", overlay_name)
    if user is not None:
        merged = _deep_merge(merged, {key: value for key, value in user.items() if key != "extends"})
        if isinstance(user.get("preset"), str) and user["preset"]:
            label = user["preset"]
        elif user.get("extends"):
            label = overlay.get("preset", overlay_name)
        elif preset == "default":
            label = "custom"
    if overrides:
        merged = _deep_merge(merged, overrides)
    merged["preset"] = label
    validate_policy(merged)
    source = str(Path(policy_path).expanduser()) if policy_path else f"preset:{overlay_name}"
    return Policy(merged, source=source)
