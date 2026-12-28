"""Out-of-band operator approval for risky MCP tool calls.

An approval-required call never reaches the upstream server until a human
operator confirms it from a separate process::

    kalascan-gateway approvals --dir ~/.kalascan-gateway/approvals
    kalascan-gateway approve --dir ~/.kalascan-gateway/approvals apr-...

The gateway writes the request (tool, tier, reason, redacted arguments and a
SHA-256 digest of the exact server/tool/arguments) into ``requests/`` and
waits. The operator confirms on stdin; only then does the CLI write
``decisions/<id>.json``. Approval is bound to that digest, one use only, and
expires with the request. The gateway consumes the decision by renaming it
into ``consumed/`` before forwarding the call, so replaying the same call
asks the operator again, and replaying an old decision file cannot approve
anything.

The LLM can neither approve through tool arguments nor through a
``confirm=true`` flag: the decision is a file written by the operator's CLI.
Because the agent may share the gateway host's filesystem, decisions are
**fail-closed**: an approval key (``KALASCAN_GATEWAY_APPROVAL_KEY`` or
``approval.key_env``) is required to run in ``wait`` mode and to record a
decision, and every decision must carry a valid HMAC-SHA256 signature.
Unsigned, wrongly signed or tampered decisions are rejected and quarantined.
Run the gateway under a different OS user/container from the agent so the key
is not in the agent's environment. ``allow_unsigned`` (CLI flag
``--allow-unsigned-approvals`` or ``KALASCAN_GATEWAY_ALLOW_UNSIGNED_APPROVALS``)
exists only as a loud, developer-only escape hatch for tests and local
demos. The threat model is in ``gateway/README.md``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .util import atomic_write_json, canonical_json, ensure_private_dir, sha256_hex, utc_now_iso

DEFAULT_KEY_ENV = "KALASCAN_GATEWAY_APPROVAL_KEY"
ALLOW_UNSIGNED_ENV = "KALASCAN_GATEWAY_ALLOW_UNSIGNED_APPROVALS"
SIGNATURE_PREFIX = "hmac-sha256="
DEFAULT_POLL_SECONDS = 0.05
_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_TRUTHY = frozenset({"1", "true", "yes", "on"})


class ApprovalError(RuntimeError):
    """An approval request or decision is invalid, expired or unusable."""


def action_digest(server: str, tool: str, arguments: Any) -> str:
    """Bind an approval to the exact server, tool and arguments it was shown for."""

    return sha256_hex(canonical_json({"server": server, "tool": tool, "arguments": arguments}))


def _sorted_payload(record: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in record.items() if key != "hmac"}


def allow_unsigned_from_env(env: dict[str, str] | None = None) -> bool:
    """Whether the explicit, developer-only unsigned-approval escape hatch is on."""

    value = (env if env is not None else os.environ).get(ALLOW_UNSIGNED_ENV, "")
    return value.strip().lower() in _TRUTHY


def sign_decision(record: dict[str, Any], key: str | None) -> dict[str, Any]:
    """Attach an HMAC when a key is configured; never leave a stale signature."""

    record.pop("hmac", None)
    if key:
        digest = hmac.new(
            key.encode("utf-8"), canonical_json(_sorted_payload(record)).encode("utf-8"), hashlib.sha256
        ).hexdigest()
        record["hmac"] = SIGNATURE_PREFIX + digest
    return record


def verify_decision_signature(
    record: dict[str, Any], key: str | None, *, allow_unsigned: bool = False
) -> bool:
    """Verify a decision's HMAC; fail closed on a missing key or unsigned record.

    With no key configured an unsigned decision is accepted only when the
    caller explicitly opted into the developer-only escape hatch
    (``allow_unsigned=True``); when a key is configured a valid signature is
    always required, even with the escape hatch on.
    """

    signature = record.get("hmac")
    if not key:
        return bool(allow_unsigned) and signature in (None, "")
    if not isinstance(signature, str) or not signature.startswith(SIGNATURE_PREFIX):
        return False
    expected = hmac.new(
        key.encode("utf-8"), canonical_json(_sorted_payload(record)).encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(signature[len(SIGNATURE_PREFIX) :], expected)


@dataclass(frozen=True)
class ApprovalRequest:
    id: str
    server: str
    tool: str
    tier: str | None
    risk: str
    reason: str
    action_sha256: str
    args_preview: Any
    created_ts: float
    expires_ts: float

    @property
    def created_at(self) -> str:
        return utc_now_iso(self.created_ts)

    @property
    def expires_at(self) -> str:
        return utc_now_iso(self.expires_ts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "server": self.server,
            "tool": self.tool,
            "tier": self.tier,
            "risk": self.risk,
            "reason": self.reason,
            "action_sha256": self.action_sha256,
            "args_preview": self.args_preview,
            "created_ts": self.created_ts,
            "created_at": self.created_at,
            "expires_ts": self.expires_ts,
            "expires_at": self.expires_at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "ApprovalRequest":
        if not isinstance(data, dict):
            raise ApprovalError("approval request is not a JSON object")
        try:
            request = cls(
                id=str(data["id"]),
                server=str(data["server"]),
                tool=str(data["tool"]),
                tier=None if data.get("tier") is None else str(data["tier"]),
                risk=str(data.get("risk", "unclassified")),
                reason=str(data.get("reason", "")),
                action_sha256=str(data["action_sha256"]),
                args_preview=data.get("args_preview"),
                created_ts=float(data["created_ts"]),
                expires_ts=float(data["expires_ts"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ApprovalError(f"approval request is incomplete or malformed: {exc}") from exc
        return request


@dataclass(frozen=True)
class ApprovalOutcome:
    decision: str  # allow | deny | expired | timeout | cancelled
    reason: str
    operator_reason: str | None = None
    decision_record: dict[str, Any] | None = None
    invalid_attempts: tuple[str, ...] = ()


def _write_exclusive_json(path: Path, data: Any) -> None:
    """Write a file that must not exist yet; fail with ApprovalError otherwise."""

    ensure_private_dir(path.parent)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise ApprovalError(f"{path.name} already exists") from exc
    except OSError as exc:
        raise ApprovalError(f"cannot create {path}: {exc}") from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        try:
            path.unlink()
        except OSError:
            pass
        raise ApprovalError(f"cannot write {path}: {exc}") from exc


class ApprovalManager:
    """Works with the requests/decisions/consumed/resolved directories."""

    def __init__(
        self,
        directory: str | os.PathLike[str],
        *,
        ttl_seconds: float = 120.0,
        wait_seconds: float = 45.0,
        mode: str = "wait",
        key_env: str = DEFAULT_KEY_ENV,
        allow_unsigned: bool = False,
        poll_interval: float = DEFAULT_POLL_SECONDS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if mode not in ("wait", "deny"):
            raise ApprovalError(f"approval.mode must be 'wait' or 'deny', got {mode!r}")
        if ttl_seconds <= 0:
            raise ApprovalError("approval.ttl_seconds must be positive")
        if wait_seconds <= 0:
            raise ApprovalError("approval.wait_seconds must be positive")
        self.directory = Path(directory).expanduser()
        self.ttl_seconds = float(ttl_seconds)
        self.wait_seconds = float(wait_seconds)
        self.mode = mode
        self.key_env = key_env
        self.key = os.environ.get(key_env) or None
        self.allow_unsigned = bool(allow_unsigned)
        self.poll_interval = float(poll_interval)
        self._clock = clock
        self._stop = threading.Event()
        base = self.directory
        self.requests_dir = base / "requests"
        self.decisions_dir = base / "decisions"
        self.consumed_dir = base / "consumed"
        self.resolved_dir = base / "resolved"
        self.rejected_dir = base / "rejected"

    @property
    def signing_mode(self) -> str:
        """Secret-free description of the decision signing mode for audit records."""

        if self.key:
            return "hmac-sha256"
        return "unsigned-allowed" if self.allow_unsigned else "missing-key"

    # -- layout ---------------------------------------------------------
    def _ensure_dirs(self) -> None:
        for path in (
            self.directory,
            self.requests_dir,
            self.decisions_dir,
            self.consumed_dir,
            self.resolved_dir,
            self.rejected_dir,
        ):
            ensure_private_dir(path)

    def request_path(self, request_id: str) -> Path:
        return self.requests_dir / f"{self._check_id(request_id)}.json"

    def decision_path(self, request_id: str) -> Path:
        return self.decisions_dir / f"{self._check_id(request_id)}.json"

    @staticmethod
    def _check_id(request_id: str) -> str:
        if not isinstance(request_id, str) or not _ID_RE.match(request_id):
            raise ApprovalError(f"invalid approval request id: {request_id!r}")
        return request_id

    def stop(self) -> None:
        """Wake every waiter; pending requests resolve as cancelled."""

        self._stop.set()

    def _stopping(self) -> bool:
        return self._stop.is_set()

    # -- gateway side ---------------------------------------------------
    def create_request(
        self,
        *,
        server: str,
        tool: str,
        arguments: Any,
        tier: str | None,
        risk: str,
        reason: str,
        args_preview: Any,
    ) -> ApprovalRequest:
        self._ensure_dirs()
        now = self._clock()
        request = ApprovalRequest(
            id="apr-" + secrets.token_hex(8),
            server=server,
            tool=tool,
            tier=tier,
            risk=risk,
            reason=reason,
            action_sha256=action_digest(server, tool, arguments),
            args_preview=args_preview,
            created_ts=now,
            expires_ts=now + self.ttl_seconds,
        )
        atomic_write_json(self.request_path(request.id), request.to_dict(), 0o600)
        return request

    def wait_for_decision(
        self, request: ApprovalRequest, cancel_event: threading.Event | None = None
    ) -> ApprovalOutcome:
        """Block until the operator decides, the request expires or the gateway stops."""

        self._ensure_dirs()
        deadline = min(self._clock() + self.wait_seconds, request.expires_ts)
        invalid_attempts: list[str] = []
        while True:
            if cancel_event is not None and cancel_event.is_set():
                return self._resolve(request, "cancelled", "client cancelled the request", invalid_attempts)
            if self._stopping():
                return self._resolve(request, "cancelled", "gateway is shutting down", invalid_attempts)
            now = self._clock()
            if now > request.expires_ts:
                return self._resolve(
                    request,
                    "expired",
                    f"approval request expired at {utc_now_iso(request.expires_ts)}",
                    invalid_attempts,
                )
            if now > deadline:
                return self._resolve(
                    request,
                    "timeout",
                    f"no operator decision within {self.wait_seconds:g}s",
                    invalid_attempts,
                )
            path = self.decision_path(request.id)
            if path.exists():
                try:
                    raw = json.loads(path.read_text(encoding="utf-8"))
                    self._validate_decision(request, raw)
                except (OSError, ValueError, ApprovalError) as exc:
                    invalid_attempts.append(str(exc))
                    self._quarantine(path)
                    continue
                try:
                    os.replace(path, self.consumed_dir / f"{request.id}.json")
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    return self._resolve(
                        request,
                        "deny",
                        f"could not consume approval decision: {exc}",
                        invalid_attempts,
                    )
                decision = "allow" if raw.get("decision") == "allow" else "deny"
                operator_reason = raw.get("reason")
                label = "approved" if decision == "allow" else "denied"
                return self._resolve(
                    request,
                    decision,
                    f"operator {label} the action",
                    invalid_attempts,
                    operator_reason=str(operator_reason) if operator_reason else None,
                    decision_record=raw,
                )
            time.sleep(self.poll_interval)

    def _validate_decision(self, request: ApprovalRequest, raw: Any) -> None:
        if not isinstance(raw, dict):
            raise ApprovalError("decision is not a JSON object")
        if raw.get("id") != request.id:
            raise ApprovalError("decision id does not match the request")
        if raw.get("action_sha256") != request.action_sha256:
            raise ApprovalError("decision is bound to a different action")
        if raw.get("decision") not in ("allow", "deny"):
            raise ApprovalError("decision must be 'allow' or 'deny'")
        now = self._clock()
        if now > request.expires_ts:
            raise ApprovalError("approval request has expired")
        expiry = raw.get("expires_ts", request.expires_ts)
        if not isinstance(expiry, (int, float)) or isinstance(expiry, bool):
            raise ApprovalError("decision has no valid expiry")
        if now > float(expiry):
            raise ApprovalError("approval decision has expired")
        if self.key is None and not self.allow_unsigned:
            raise ApprovalError(
                "gateway has no approval signing key configured; the decision signature cannot "
                "be verified"
            )
        if not verify_decision_signature(raw, self.key, allow_unsigned=self.allow_unsigned):
            raise ApprovalError("approval decision signature is missing or invalid")

    def _quarantine(self, path: Path) -> None:
        try:
            target = self.rejected_dir / f"{path.stem}.{int(self._clock() * 1000)}.json"
            os.replace(path, target)
        except OSError:
            try:
                path.unlink()
            except OSError:
                pass

    def _resolve(
        self,
        request: ApprovalRequest,
        decision: str,
        reason: str,
        invalid_attempts: list[str],
        *,
        operator_reason: str | None = None,
        decision_record: dict[str, Any] | None = None,
    ) -> ApprovalOutcome:
        resolved = request.to_dict()
        resolved.update(
            {
                "resolution": decision,
                "resolution_reason": reason,
                "resolved_at": utc_now_iso(self._clock()),
            }
        )
        if invalid_attempts:
            resolved["invalid_decisions"] = invalid_attempts[-5:]
        try:
            atomic_write_json(self.resolved_dir / f"{request.id}.json", resolved, 0o600)
        except OSError:
            pass
        try:
            self.request_path(request.id).unlink()
        except OSError:
            pass
        return ApprovalOutcome(
            decision=decision,
            reason=reason,
            operator_reason=operator_reason,
            decision_record=decision_record,
            invalid_attempts=tuple(invalid_attempts),
        )

    def abandon_request(self, request: ApprovalRequest, reason: str) -> ApprovalOutcome:
        """Resolve a request that will never be shown to an operator."""

        return self._resolve(request, "cancelled", reason, [])

    # -- operator side --------------------------------------------------
    def load_request(self, request_id: str) -> ApprovalRequest:
        path = self.request_path(request_id)
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ApprovalError(f"no pending approval request {request_id!r}") from exc
        except (OSError, ValueError) as exc:
            raise ApprovalError(f"cannot read approval request {request_id!r}: {exc}") from exc
        return ApprovalRequest.from_dict(raw)

    def pending_requests(self) -> list[dict[str, Any]]:
        if not self.requests_dir.is_dir():
            return []
        now = self._clock()
        items: list[dict[str, Any]] = []
        for path in sorted(self.requests_dir.glob("*.json")):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                request = ApprovalRequest.from_dict(raw)
            except (OSError, ValueError, ApprovalError):
                continue
            entry = request.to_dict()
            entry["status"] = "expired" if now > request.expires_ts else "pending"
            entry["decision_present"] = self.decision_path(request.id).exists()
            items.append(entry)
        items.sort(key=lambda item: item["created_ts"])
        return items

    def write_decision(
        self,
        request: ApprovalRequest,
        decision: str,
        *,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Record an operator decision; the request must still be valid and undecided."""

        if decision not in ("allow", "deny"):
            raise ApprovalError("decision must be 'allow' or 'deny'")
        if self.key is None and not self.allow_unsigned:
            raise ApprovalError(
                f"approval signing key is not set: export {self.key_env} (the gateway and the "
                "operator must share the same value), or pass --allow-unsigned-approvals for "
                "development only"
            )
        self._ensure_dirs()
        now = self._clock()
        if now > request.expires_ts:
            raise ApprovalError(
                f"approval request {request.id} expired at {utc_now_iso(request.expires_ts)}"
            )
        record: dict[str, Any] = {
            "id": request.id,
            "action_sha256": request.action_sha256,
            "decision": decision,
            "decided_ts": now,
            "decided_at": utc_now_iso(now),
            "expires_ts": request.expires_ts,
            "expires_at": utc_now_iso(request.expires_ts),
            "reason": reason
            or ("operator approved the exact action" if decision == "allow" else "operator denied the action"),
        }
        sign_decision(record, self.key)
        _write_exclusive_json(self.decision_path(request.id), record)
        return record
