"""Redaction of secrets before arguments and summaries reach the audit log.

The gateway forwards the original call to the MCP server; redaction only
applies to what the gateway itself writes (audit entries, approval previews,
operator output). Both key-based and value-based signals are used:

- dictionary keys that name a credential (``password``, ``token``,
  ``api_key``, ``authorization``, ...) lose their value entirely, and every
  value under ``env``, ``environment``, ``headers``, ``cookies`` or
  ``credentials`` is masked;
- strings are rewritten for private-key blocks, URL credentials, bearer
  tokens, well-known token prefixes, JWTs, ``key=value`` pairs and
  ``--token value`` style flags.

This is best effort. A secret in a shape none of these rules know is
written to the audit log as-is, so keep the audit file private and do not
pass credentials through tool arguments when a credential helper can hold
them instead.
"""

from __future__ import annotations

import re
from typing import Any

from .util import canonical_json

MASK = "[REDACTED]"

_SECRET_CONTAINER_KEYS = frozenset(
    {"env", "environment", "headers", "cookies", "credentials", "secrets", "variables"}
)

_SENSITIVE_KEY = re.compile(
    r"(?i)(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|authorization|auth[_-]?token|session[_-]?(?:id|key|token)|"
    r"cookie|credential|client[_-]?secret|refresh[_-]?token|id[_-]?token|hmac|signature)"
)
_SENSITIVE_SHORT_KEYS = frozenset({"key", "auth", "sig", "pass", "pin"})

_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_URL_CREDENTIALS = re.compile(r"([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@", re.IGNORECASE)
_AUTH_SCHEME = re.compile(
    r"\b(Bearer|Basic|Digest|Token)\s+([A-Za-z0-9._~+/=-]{8,})", re.IGNORECASE
)
_TOKEN_PATTERNS = (
    # GitHub: classic, fine-grained, OAuth and app tokens.
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    # AWS access key ids.
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    # OpenAI / Anthropic style secret keys.
    re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}\b"),
    # Slack.
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    # Google API keys.
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    # GitLab personal access tokens.
    re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b"),
    # JSON Web Tokens.
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
)
_KEY_VALUE = re.compile(
    r"(?i)\b(password|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"client[_-]?secret|private[_-]?key|authorization|auth)\b\s*[:=]\s*"
    r"(\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_CLI_FLAG = re.compile(
    r"(?i)(--?(?:password|passwd|passphrase|pwd|secret|token|api[-_]?key|access[-_]?key|"
    r"auth|authorization)[ =])(\"[^\"]*\"|'[^']*'|\S+)"
)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.strip().lower()
    if lowered in _SENSITIVE_SHORT_KEYS:
        return True
    return bool(_SENSITIVE_KEY.search(lowered))


def redact_text(text: str) -> str:
    """Mask secret-looking values inside a free-form string."""

    result = _PEM_BLOCK.sub("[REDACTED_PRIVATE_KEY]", text)
    result = _URL_CREDENTIALS.sub(r"\1[REDACTED]@", result)
    result = _AUTH_SCHEME.sub(r"\1 [REDACTED]", result)
    for pattern in _TOKEN_PATTERNS:
        result = pattern.sub(MASK, result)
    result = _KEY_VALUE.sub(r"\1=[REDACTED]", result)
    result = _CLI_FLAG.sub(r"\1[REDACTED]", result)
    return result


def _walk(value: Any, key: str | None, force_mask: bool) -> Any:
    if isinstance(value, dict):
        container_secret = force_mask or (key is not None and key.lower() in _SECRET_CONTAINER_KEYS)
        return {str(k): _walk(v, str(k), container_secret) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_walk(item, key, force_mask) for item in value]
    if isinstance(value, str):
        if force_mask or (key is not None and _is_sensitive_key(key)):
            return MASK
        return redact_text(value)
    if key is not None and _is_sensitive_key(key):
        return MASK
    return value


def redact_value(value: Any, *, key: str | None = None) -> Any:
    """Return a deep copy of ``value`` with secret-looking parts masked."""

    return _walk(value, key, False)


def redact_arguments(arguments: Any, max_chars: int) -> tuple[Any, bool]:
    """Redact a tool's arguments and bound the audit copy to ``max_chars``.

    Returns ``(redacted, truncated)``. When the serialized redacted arguments
    are larger than the limit they become a small object with a preview, the
    redacted byte count and a marker, so the audit log cannot grow without
    bound through one tool call.
    """

    redacted = redact_value(arguments)
    serialized = canonical_json(redacted)
    if max_chars <= 0 or len(serialized) <= max_chars:
        return redacted, False
    preview = serialized[:max_chars]
    return (
        {
            "_truncated": True,
            "redacted_bytes": len(serialized),
            "preview": preview,
        },
        True,
    )


def summarize_result(result: Any, max_chars: int) -> dict[str, Any]:
    """A short, redacted description of a ``tools/call`` result for the audit log.

    Full tool output stays out of the audit file: it can be large and can
    carry file contents or credentials. The preview is the first text block
    after redaction, cut to ``max_chars``.
    """

    if not isinstance(result, dict):
        preview = redact_text(canonical_json(result))[: max(0, max_chars)]
        return {"is_error": False, "content_blocks": 0, "preview": preview}

    content = result.get("content")
    texts: list[str] = []
    blocks = 0
    if isinstance(content, list):
        for item in content:
            blocks += 1
            if isinstance(item, dict):
                text = item.get("text")
                if isinstance(text, str):
                    texts.append(text)
            elif isinstance(item, str):
                texts.append(item)
    joined = "\n".join(texts)
    redacted = redact_text(joined)
    limit = max(0, max_chars)
    preview = redacted[:limit]
    if len(redacted) > limit:
        preview = preview + "...[truncated]"
    return {
        "is_error": bool(result.get("isError")),
        "content_blocks": blocks,
        "text_chars": len(joined),
        "preview": preview,
    }
