"""Heuristic prompt-injection detection for MCP descriptors and tool results.

Two places carry text an agent is likely to follow without reading it as
data: the ``tools/list`` descriptor (tool description and input schema) and
the text blocks of a ``tools/call`` result. Both are scanned here with the
regex signatures in ``data/injection_patterns.json`` plus hidden-Unicode
checks (tag characters, bidi controls, zero-width characters).

This is a heuristic, not a guarantee. It catches phrases and shapes a
prompt-injection sample usually has; a payload written to avoid them, or
one split across tool calls, is not detected. A policy chooses whether a
detection only flags the call (audit, list/result still passes) or blocks
it; the default is flag and the default block threshold is ``high``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from importlib import resources
from typing import Any, Iterable, Iterator

from .redact import redact_text
from .util import canonical_json

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}
SEVERITIES = tuple(SEVERITY_RANK)

# Hidden Unicode: tag characters (invisible text), bidi controls (reordering),
# zero-width characters (invisible separators). ``chr`` ranges keep the
# source free of the characters themselves.
_HIDDEN_CHECKS = (
    (
        "hidden-unicode-tags",
        "high",
        "hidden-text",
        re.compile("[" + chr(0xE0000) + "-" + chr(0xE007F) + "]"),
        "Unicode tag characters that render as invisible text",
    ),
    (
        "hidden-unicode-bidi",
        "medium",
        "hidden-text",
        re.compile("[" + chr(0x202A) + "-" + chr(0x202E) + chr(0x2066) + "-" + chr(0x2069) + "]"),
        "bidirectional control characters that can reorder visible text",
    ),
    (
        "hidden-unicode-zero-width",
        "low",
        "hidden-text",
        re.compile(
            "["
            + chr(0x200B)
            + "-"
            + chr(0x200F)
            + chr(0x2060)
            + "-"
            + chr(0x2064)
            + chr(0xFEFF)
            + "]"
        ),
        "zero-width characters that can hide text",
    ),
)

_SNIPPET_CONTEXT = 48
_MAX_FINDINGS_PER_FIELD = 40


class DetectionConfigError(ValueError):
    """A prompt-injection policy section is invalid."""


@dataclass(frozen=True)
class Pattern:
    id: str
    severity: str
    category: str
    regex: re.Pattern[str]
    description: str


def _load_builtin_patterns() -> list[dict[str, Any]]:
    raw = resources.files("kalascan_gateway").joinpath("data/injection_patterns.json").read_text(
        encoding="utf-8"
    )
    doc = json.loads(raw)
    patterns = doc.get("patterns")
    if not isinstance(patterns, list):
        raise DetectionConfigError("data/injection_patterns.json has no patterns list")
    return patterns


def _compile_pattern(entry: Any, source: str) -> Pattern:
    if not isinstance(entry, dict):
        raise DetectionConfigError(f"{source}: pattern entry must be an object")
    pattern_id = entry.get("id")
    severity = entry.get("severity")
    regex = entry.get("regex")
    if not isinstance(pattern_id, str) or not pattern_id:
        raise DetectionConfigError(f"{source}: pattern needs a non-empty id")
    if severity not in SEVERITY_RANK:
        raise DetectionConfigError(
            f"{source}: pattern {pattern_id!r} has severity {severity!r}; expected one of {SEVERITIES}"
        )
    if not isinstance(regex, str) or not regex:
        raise DetectionConfigError(f"{source}: pattern {pattern_id!r} needs a regex string")
    try:
        compiled = re.compile(regex)
    except re.error as exc:
        raise DetectionConfigError(f"{source}: pattern {pattern_id!r} regex is invalid: {exc}") from exc
    category = entry.get("category") or "prompt-injection"
    description = entry.get("description") or ""
    return Pattern(
        id=pattern_id,
        severity=severity,
        category=str(category),
        regex=compiled,
        description=str(description),
    )


def _escape_snippet(text: str, start: int, end: int, max_chars: int = 160) -> str:
    """A printable snippet around a match; hidden characters become escapes."""

    left = max(0, start - _SNIPPET_CONTEXT)
    right = min(len(text), end + _SNIPPET_CONTEXT)
    raw = text[left:right]
    out: list[str] = []
    for ch in raw:
        code = ord(ch)
        if ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20 or code == 0x7F or 0xE0000 <= code <= 0xE007F:
            out.append(f"\\U{code:08X}" if code > 0xFFFF else f"\\u{code:04X}")
        elif 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069:
            out.append(f"\\u{code:04X}")
        elif code in (0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0xFEFF) or 0x2060 <= code <= 0x2064:
            out.append(f"\\u{code:04X}")
        else:
            out.append(ch)
    snippet = "".join(out)
    if len(snippet) > max_chars:
        snippet = snippet[:max_chars] + "...[truncated]"
    return snippet


def _iter_strings(value: Any, path: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            if str(key) == "name":
                # A tool/property name is an identifier the model must call,
                # not free text it should follow.
                continue
            child = f"{path}.{key}" if path else str(key)
            yield from _iter_strings(item, child)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _iter_strings(item, f"{path}[{index}]")


def descriptor_texts(tool: dict[str, Any]) -> Iterator[tuple[str, str]]:
    """The free-text fields of one MCP tool descriptor."""

    if isinstance(tool.get("description"), str):
        yield "description", tool["description"]
    schema = tool.get("inputSchema")
    if isinstance(schema, dict):
        yield from _iter_strings(schema, "inputSchema")
    # Some clients send a separate output schema; it is prompt text too.
    out_schema = tool.get("outputSchema")
    if isinstance(out_schema, dict):
        yield from _iter_strings(out_schema, "outputSchema")


def result_texts(result: Any) -> Iterator[tuple[str, str]]:
    """The text a ``tools/call`` result would put in front of the model."""

    if not isinstance(result, dict):
        if isinstance(result, str):
            yield "result", result
        return
    content = result.get("content")
    if isinstance(content, list):
        for index, item in enumerate(content):
            if isinstance(item, dict):
                if isinstance(item.get("text"), str):
                    yield f"content[{index}].text", item["text"]
                resource = item.get("resource")
                if isinstance(resource, dict) and isinstance(resource.get("text"), str):
                    yield f"content[{index}].resource.text", resource["text"]
            elif isinstance(item, str):
                yield f"content[{index}]", item
    structured = result.get("structuredContent")
    if structured is not None:
        yield from _iter_strings(structured, "structuredContent")


class Detector:
    """Compiled prompt-injection signatures plus the policy's block threshold."""

    def __init__(self, config: dict[str, Any] | None = None):
        config = dict(config or {})
        self.enabled = bool(config.get("enabled", True))
        self.on_tools_list = self._choice(config, "on_tools_list", ("flag", "block"))
        self.on_tool_result = self._choice(config, "on_tool_result", ("flag", "block"))
        block_at = config.get("block_at", "high")
        if block_at not in SEVERITY_RANK:
            raise DetectionConfigError(
                f"prompt_injection.block_at must be one of {SEVERITIES}, got {block_at!r}"
            )
        self.block_at = block_at
        max_scan = config.get("max_scan_chars", 262144)
        if not isinstance(max_scan, int) or max_scan <= 0:
            raise DetectionConfigError("prompt_injection.max_scan_chars must be a positive integer")
        self.max_scan_chars = max_scan

        patterns: list[Pattern] = []
        seen: set[str] = set()
        for entry in _load_builtin_patterns():
            compiled = _compile_pattern(entry, "builtin")
            if compiled.id in seen:
                continue
            seen.add(compiled.id)
            patterns.append(compiled)
        extra = config.get("extra_patterns") or []
        if not isinstance(extra, list):
            raise DetectionConfigError("prompt_injection.extra_patterns must be a list")
        for index, entry in enumerate(extra):
            compiled = _compile_pattern(entry, f"prompt_injection.extra_patterns[{index}]")
            patterns = [p for p in patterns if p.id != compiled.id]
            patterns.append(compiled)
        self.patterns = patterns

    @staticmethod
    def _choice(config: dict[str, Any], key: str, choices: tuple[str, ...]) -> str:
        value = config.get(key, "flag")
        if value not in choices:
            raise DetectionConfigError(f"prompt_injection.{key} must be one of {choices}, got {value!r}")
        return str(value)

    def should_block(self, findings: Iterable[dict[str, Any]]) -> bool:
        threshold = SEVERITY_RANK[self.block_at]
        return any(SEVERITY_RANK.get(f.get("severity", "low"), 0) >= threshold for f in findings)

    def scan_text(self, text: str, field: str) -> list[dict[str, Any]]:
        """Findings for one free-text field; capped and bounded by max_scan_chars."""

        findings: list[dict[str, Any]] = []
        if not self.enabled or not text:
            return findings
        scanned = text[: self.max_scan_chars]
        for pattern in self.patterns:
            match = pattern.regex.search(scanned)
            if match is None:
                continue
            findings.append(
                {
                    "id": pattern.id,
                    "severity": pattern.severity,
                    "category": pattern.category,
                    "description": pattern.description,
                    "field": field,
                    "snippet": redact_text(_escape_snippet(scanned, match.start(), match.end())),
                }
            )
            if len(findings) >= _MAX_FINDINGS_PER_FIELD:
                break
        for pattern_id, severity, category, regex, description in _HIDDEN_CHECKS:
            if len(findings) >= _MAX_FINDINGS_PER_FIELD:
                break
            match = regex.search(scanned)
            if match is None:
                continue
            findings.append(
                {
                    "id": pattern_id,
                    "severity": severity,
                    "category": category,
                    "description": description,
                    "field": field,
                    "snippet": redact_text(_escape_snippet(scanned, match.start(), match.end())),
                }
            )
        findings.sort(key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), f["id"]))
        return findings

    def scan_tool(self, tool: Any) -> list[dict[str, Any]]:
        """Findings for one ``tools/list`` entry, each carrying the tool name."""

        if not self.enabled or not isinstance(tool, dict):
            return []
        name = tool.get("name") if isinstance(tool.get("name"), str) else "<unnamed>"
        findings: list[dict[str, Any]] = []
        for field, text in descriptor_texts(tool):
            for finding in self.scan_text(text, field):
                finding = dict(finding)
                finding["tool"] = name
                findings.append(finding)
        return findings

    def scan_tools_list(self, tools: Any) -> list[dict[str, Any]]:
        if not self.enabled or not isinstance(tools, list):
            return []
        findings: list[dict[str, Any]] = []
        for tool in tools:
            findings.extend(self.scan_tool(tool))
        return findings

    def scan_result(self, result: Any) -> list[dict[str, Any]]:
        """Findings for a ``tools/call`` result's text."""

        if not self.enabled:
            return []
        findings: list[dict[str, Any]] = []
        for field, text in result_texts(result):
            findings.extend(self.scan_text(text, field))
        return findings

    def scan_error(self, error: Any) -> list[dict[str, Any]]:
        """Findings for a JSON-RPC error object returned by the server."""

        if not self.enabled or not isinstance(error, dict):
            return []
        findings: list[dict[str, Any]] = []
        message = error.get("message")
        if isinstance(message, str):
            findings.extend(self.scan_text(message, "error.message"))
        data = error.get("data")
        if data is not None:
            findings.extend(self.scan_text(canonical_json(data), "error.data"))
        return findings


def group_by_tool(findings: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Reduce findings to ``{tool: {max_severity, findings}}`` for quarantine."""

    grouped: dict[str, dict[str, Any]] = {}
    for finding in findings:
        tool = finding.get("tool") or "<unnamed>"
        bucket = grouped.setdefault(tool, {"max_severity": "low", "findings": []})
        bucket["findings"].append(finding)
        if SEVERITY_RANK.get(finding["severity"], 0) > SEVERITY_RANK.get(bucket["max_severity"], 0):
            bucket["max_severity"] = finding["severity"]
    return grouped
