"""The MCP stdio bridge: client stdin/stdout <-> gateway <-> upstream server.

Messages are newline-delimited JSON-RPC 2.0, as MCP's stdio transport
defines. The gateway parses, inspects and re-serializes what it gates
(``tools/list`` responses, ``tools/call`` requests and their responses); all
other traffic (``initialize``, notifications, server-to-client requests,
client responses) is relayed as it is, so the session protocol is unchanged.

``tools/call`` is handled in a worker thread so a call waiting for operator
approval does not block other traffic. Responses are matched to requests by
JSON-RPC id, never by arrival order.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, BinaryIO

from . import __version__
from .approval import DEFAULT_KEY_ENV, ApprovalError, ApprovalManager
from .audit import AuditError, AuditLog
from .config import ServerSpec
from .injection import Detector, group_by_tool
from .policy import Policy, PolicyDecision
from .redact import redact_arguments, redact_text, summarize_result

LOGGER_NAME = "kalascan_gateway"


class GatewayError(RuntimeError):
    """The gateway could not start or run."""


class _UpstreamGone(RuntimeError):
    """Writing to the upstream server failed."""


def _id_key(request_id: Any) -> str:
    try:
        return json.dumps(request_id, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        return repr(request_id)


def read_bounded_line(stream: BinaryIO, limit: int) -> tuple[bytes | None, bool]:
    """Read one newline-terminated message of at most ``limit`` bytes.

    Returns ``(line, oversized)``: a line (possibly the final partial line at
    EOF), or ``(None, True)`` after draining a message that is too large.
    """

    chunk = stream.readline(limit + 1)
    if not chunk:
        return None, False
    if len(chunk) > limit:
        if not chunk.endswith(b"\n"):
            while True:
                more = stream.readline(65536)
                if not more or more.endswith(b"\n"):
                    break
        return None, True
    return chunk, False


def _finding_ids(findings: list[dict[str, Any]]) -> list[str]:
    return sorted({str(finding.get("id", "unknown")) for finding in findings})


def _summarize_error(error: Any, max_chars: int) -> dict[str, Any]:
    if not isinstance(error, dict):
        return {"code": None, "message_preview": redact_text(str(error))[:max_chars]}
    message = error.get("message")
    preview = redact_text(message) if isinstance(message, str) else ""
    return {"code": error.get("code"), "message_preview": preview[:max_chars]}


@dataclass
class PendingCall:
    kind: str  # "tools/call" | "tools/list"
    tool: str
    request_id: Any
    request_key: str
    start: float
    decision: str
    tier: str | None
    risk: str
    approval_id: str | None = None


class Gateway:
    """One proxy session for one upstream MCP server."""

    def __init__(
        self,
        spec: ServerSpec,
        policy: Policy,
        audit: AuditLog,
        detector: Detector,
        approval: ApprovalManager,
        *,
        stdin: BinaryIO | None = None,
        stdout: BinaryIO | None = None,
        log: logging.Logger | None = None,
        shutdown_timeout: float = 5.0,
    ) -> None:
        self.spec = spec
        self.policy = policy
        self.audit = audit
        self.detector = detector
        self.approval = approval
        self.stdin = stdin if stdin is not None else sys.stdin.buffer
        self.stdout = stdout if stdout is not None else sys.stdout.buffer
        self.log = log or logging.getLogger(LOGGER_NAME)
        self.shutdown_timeout = shutdown_timeout
        self.max_client_bytes = int(policy.limits["max_message_bytes"])
        self.max_upstream_bytes = int(policy.limits["max_upstream_message_bytes"])

        self._proc: subprocess.Popen[bytes] | None = None
        self._threads: list[threading.Thread] = []
        self._workers: list[threading.Thread] = []
        self._lock = threading.RLock()
        self._write_lock = threading.Lock()
        self._upstream_lock = threading.Lock()
        self._pending: dict[str, PendingCall] = {}
        self._active_ids: set[str] = set()
        self._approval_waits: dict[str, threading.Event] = {}
        self._quarantined: dict[str, list[dict[str, Any]]] = {}
        self._counters: dict[str, int] = {}
        self._done = threading.Event()
        self._closing = threading.Event()
        self._stop_reason: str | None = None
        self._started_at = time.monotonic()

    # ------------------------------------------------------------------ run
    def run(self) -> int:
        self._started_at = time.monotonic()
        try:
            self._audit(
                "gateway_start",
                server=self.spec.name,
                command_program=os.path.basename(self.spec.command[0]),
                command_arg_count=max(0, len(self.spec.command) - 1),
                cwd=self.spec.cwd,
                policy=self.policy.describe(),
                approval_signing=self.approval.signing_mode,
                gateway_version=__version__,
                pid=os.getpid(),
            )
        except AuditError as exc:
            if self.policy.audit["fail_closed"]:
                raise GatewayError(f"cannot write the audit log: {exc}") from exc
            self.log.error("audit write failed at startup: %s", exc)
        self._start_upstream()
        self._threads = [
            threading.Thread(target=self._client_loop, name="gateway-client-reader", daemon=True),
            threading.Thread(target=self._upstream_loop, name="gateway-upstream-reader", daemon=True),
        ]
        for thread in self._threads:
            thread.start()
        try:
            self._done.wait()
        except KeyboardInterrupt:
            self._finish("interrupted")
        reason = self._stop_reason or "shutdown"
        self._teardown(reason)
        return 130 if reason == "interrupted" else 0

    def _start_upstream(self) -> None:
        key = self.approval.key
        if key and any(key in part for part in self.spec.command):
            raise GatewayError(
                "the approval signing key value appears in the upstream server command "
                "arguments; do not pass the approval key to the upstream MCP server"
            )
        try:
            self._proc = subprocess.Popen(
                self.spec.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=None,
                cwd=self.spec.cwd,
                env=self._upstream_env(),
                close_fds=(os.name != "nt"),
            )
        except (OSError, ValueError) as exc:
            raise GatewayError(
                f"cannot start MCP server {self.spec.name!r} ({self.spec.command[0]}): {exc}"
            ) from exc

    def _upstream_env(self) -> dict[str, str]:
        """The child server's environment: the approval key is never passed on.

        ``spec.env`` is built from the gateway's own environment (plus the
        config or ``--env`` overrides), so without this the upstream MCP
        server would inherit ``KALASCAN_GATEWAY_APPROVAL_KEY``. The key is for
        the gateway and the operator CLI only; strip both the configured key
        variable and the default name before spawning the child, and drop any
        other variable whose value contains the key (a config placeholder such
        as ``${KALASCAN_GATEWAY_APPROVAL_KEY}`` would otherwise expand into it).
        """

        env = dict(self.spec.env)
        for name in {DEFAULT_KEY_ENV, self.approval.key_env}:
            env.pop(name, None)
        key = self.approval.key
        if key:
            for name, value in list(env.items()):
                if key in value:
                    env.pop(name)
                    self.log.warning(
                        "dropping upstream environment variable %s: its value contains the "
                        "approval signing key",
                        name,
                    )
        return env

    def _teardown(self, reason: str) -> None:
        self._closing.set()
        self.approval.stop()
        with self._lock:
            waits = list(self._approval_waits.values())
            workers = [worker for worker in self._workers if worker.is_alive()]
        for event in waits:
            event.set()
        proc = self._proc
        if proc is not None:
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except OSError:
                pass
            try:
                proc.wait(timeout=self.shutdown_timeout)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass
        deadline = time.monotonic() + 3.0
        for worker in workers:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            worker.join(timeout=remaining)
        for thread in self._threads:
            if thread is not threading.current_thread():
                thread.join(timeout=0.5)
        try:
            self._audit(
                "gateway_stop",
                server=self.spec.name,
                reason=reason,
                duration_ms=round((time.monotonic() - self._started_at) * 1000.0, 3),
                counters=self._snapshot_counters(),
            )
        except AuditError as exc:
            self.log.error("audit write failed for gateway_stop: %s", exc)
        self.audit.close()

    def _finish(self, reason: str) -> None:
        with self._lock:
            if self._stop_reason is None:
                self._stop_reason = reason
        self._done.set()

    # ------------------------------------------------------------- plumbing
    def _audit(self, event: str, **fields: Any) -> dict[str, Any]:
        return self.audit.append(event, **fields)

    def _bump(self, name: str, amount: int = 1) -> None:
        with self._lock:
            self._counters[name] = self._counters.get(name, 0) + amount

    def _snapshot_counters(self) -> dict[str, int]:
        with self._lock:
            return dict(self._counters)

    def _write_client_raw(self, data: bytes) -> bool:
        with self._write_lock:
            try:
                self.stdout.write(data)
                self.stdout.flush()
                return True
            except (BrokenPipeError, OSError, ValueError) as exc:
                self.log.warning("client stream closed: %s", exc)
                self._finish("client_stream_closed")
                return False

    def _write_client_obj(self, message: Any) -> bool:
        data = (json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        return self._write_client_raw(data)

    def _send_tool_error(self, request_id: Any, message: str) -> None:
        self._write_client_obj(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {"content": [{"type": "text", "text": message}], "isError": True},
            }
        )

    def _send_jsonrpc_error(self, request_id: Any, code: int, message: str) -> None:
        self._write_client_obj(
            {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}
        )

    def _forward_raw(self, message: Any) -> None:
        data = (json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        with self._upstream_lock:
            proc = self._proc
            if proc is None or proc.stdin is None or proc.poll() is not None:
                raise _UpstreamGone("upstream server is not running")
            try:
                proc.stdin.write(data)
                proc.stdin.flush()
            except (BrokenPipeError, OSError, ValueError) as exc:
                raise _UpstreamGone(str(exc)) from exc

    def _reject(self, reason: str, *, code: int, request_id: Any = None) -> None:
        self._bump("messages_rejected")
        try:
            self._audit(
                "message_rejected",
                server=self.spec.name,
                reason=reason,
                code=code,
                request_id=request_id,
                max_message_bytes=self.max_client_bytes,
            )
        except AuditError as exc:
            self.log.error("audit write failed for message_rejected: %s", exc)
        self._send_jsonrpc_error(request_id, code, f"[kalascan-gateway] {reason}")

    # ---------------------------------------------------------- client side
    def _client_loop(self) -> None:
        while not self._closing.is_set():
            try:
                line, oversized = read_bounded_line(self.stdin, self.max_client_bytes)
            except (OSError, ValueError) as exc:
                self._finish(f"client_stream_error: {exc}")
                return
            if line is None and not oversized:
                self._finish("client_eof")
                return
            if oversized:
                self._reject(
                    f"message exceeds limits.max_message_bytes ({self.max_client_bytes} bytes) and was not processed",
                    code=-32600,
                )
                continue
            if not line.strip():
                continue
            try:
                self._handle_client_line(line)
            except _UpstreamGone as exc:
                self.log.warning("upstream write failed: %s", exc)
                self._finish("upstream_write_failed")
                return
            except Exception:  # keep serving other requests; the traceback goes to stderr
                self.log.exception("unexpected error while handling a client message")

    def _handle_client_line(self, line: bytes) -> None:
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError:
            self._reject("message is not valid UTF-8", code=-32700)
            return
        try:
            message = json.loads(text)
        except ValueError:
            self._reject("message is not valid JSON", code=-32700)
            return
        if isinstance(message, list):
            self._reject("JSON-RPC batches are not supported by this gateway", code=-32600)
            return
        if not isinstance(message, dict):
            self._reject("JSON-RPC message must be an object", code=-32600)
            return
        if "method" in message:
            method = message.get("method")
            if not isinstance(method, str) or not method:
                self._reject("method must be a non-empty string", code=-32600, request_id=message.get("id"))
                return
            if method == "tools/call":
                self._spawn_call(message)
                return
            if method == "tools/list":
                self._forward_list(message)
                return
            if method == "notifications/cancelled":
                self._handle_cancel(message)
            self._forward_raw(message)
            return
        if "id" in message:
            # A response to a server-initiated request (roots/list, sampling, ...).
            self._forward_raw(message)
            return
        self._reject("JSON-RPC message has neither method nor id", code=-32600)

    def _handle_cancel(self, message: dict[str, Any]) -> None:
        params = message.get("params")
        if not isinstance(params, dict):
            return
        target = params.get("requestId")
        if target is None:
            return
        key = _id_key(target)
        with self._lock:
            event = self._approval_waits.get(key)
        if event is not None:
            event.set()

    # ---------------------------------------------------------- upstream side
    def _upstream_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            self._finish("upstream_missing")
            return
        stream = proc.stdout
        while not self._closing.is_set():
            try:
                line, oversized = read_bounded_line(stream, self.max_upstream_bytes)
            except (OSError, ValueError) as exc:
                self._on_upstream_eof(str(exc))
                return
            if line is None and not oversized:
                self._on_upstream_eof()
                return
            if oversized:
                self._on_upstream_oversized()
                return
            if not line.strip():
                continue
            try:
                self._handle_upstream_line(line)
            except Exception:
                self.log.exception("unexpected error while handling an upstream message")
        return

    def _handle_upstream_line(self, line: bytes) -> None:
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError:
            self.log.warning("upstream emitted non-UTF-8 bytes; forwarding unchanged")
            self._write_client_raw(line if line.endswith(b"\n") else line + b"\n")
            return
        try:
            message = json.loads(text)
        except ValueError:
            self.log.warning("upstream emitted a non-JSON line; forwarding unchanged")
            self._write_client_raw(line if line.endswith(b"\n") else line + b"\n")
            return
        if isinstance(message, dict):
            if "id" in message and "method" not in message and ("result" in message or "error" in message):
                key = _id_key(message["id"])
                with self._lock:
                    pending = self._pending.pop(key, None)
                if pending is not None:
                    if pending.kind == "tools/list":
                        self._finish_tools_list(message, pending)
                        return
                    if pending.kind == "tools/call":
                        self._finish_tool_call(message, pending)
                        return
            self._write_client_obj(message)
            return
        self._write_client_raw(line if line.endswith(b"\n") else line + b"\n")

    def _fail_pending(self, message: str, audit_message: str) -> None:
        with self._lock:
            pending_items = list(self._pending.items())
            self._pending.clear()
        for _key, pending in pending_items:
            if pending.kind == "tools/call":
                duration = round((time.monotonic() - pending.start) * 1000.0, 3)
                self._record_result(
                    pending,
                    pending.request_id,
                    duration,
                    "upstream_unavailable",
                    {"error": audit_message},
                )
            self._send_jsonrpc_error(
                pending.request_id,
                -32603,
                f"[kalascan-gateway] The upstream MCP server stopped before answering request {pending.request_id}.",
            )

    def _on_upstream_eof(self, error: str | None = None) -> None:
        if self._closing.is_set():
            return
        self.log.warning("upstream MCP server closed its output%s", f" ({error})" if error else "")
        self._fail_pending("upstream exited", "upstream server exited before answering")
        try:
            self._audit(
                "upstream_error",
                stage="eof",
                server=self.spec.name,
                message=error or "upstream stdout closed",
            )
        except AuditError as exc:
            self.log.error("audit write failed for upstream_error: %s", exc)
        self._finish("upstream_eof")

    def _on_upstream_oversized(self) -> None:
        if self._closing.is_set():
            return
        message = f"upstream message exceeds limits.max_upstream_message_bytes ({self.max_upstream_bytes} bytes)"
        self.log.error("%s; closing the session", message)
        self._fail_pending(message, "upstream message too large")
        try:
            self._audit(
                "upstream_error",
                stage="message_too_large",
                server=self.spec.name,
                message=message,
                max_upstream_message_bytes=self.max_upstream_bytes,
            )
        except AuditError as exc:
            self.log.error("audit write failed for upstream_error: %s", exc)
        self._finish("upstream_message_too_large")

    # -------------------------------------------------------- tools/call path
    def _spawn_call(self, message: dict[str, Any]) -> None:
        request_id = message.get("id")
        if request_id is None:
            self._reject("a tools/call request needs an id", code=-32600)
            return
        key = _id_key(request_id)
        with self._lock:
            duplicate = key in self._pending or key in self._active_ids
            if not duplicate:
                self._active_ids.add(key)
        if duplicate:
            self._reject(f"duplicate request id {request_id!r}", code=-32600, request_id=request_id)
            return
        self._workers = [worker for worker in self._workers if worker.is_alive()]
        worker = threading.Thread(
            target=self._run_call, args=(message, key), name=f"tools-call-{key}", daemon=True
        )
        self._workers.append(worker)
        worker.start()

    def _run_call(self, message: dict[str, Any], key: str) -> None:
        try:
            self._process_call(message, key)
        except Exception:
            self.log.exception("unexpected error while handling a tools/call request")
            with self._lock:
                forwarded = key in self._pending
            if not forwarded:
                self._send_tool_error(
                    message.get("id"),
                    "[kalascan-gateway] Internal error while handling the call; it was not "
                    "forwarded to the MCP server.",
                )
        finally:
            with self._lock:
                self._active_ids.discard(key)

    @staticmethod
    def _audit_base(
        server: str,
        tool: str,
        tier: str | None,
        risk: str,
        request_id: Any,
        decision: PolicyDecision,
        redacted_args: Any,
        args_truncated: bool,
    ) -> dict[str, Any]:
        return {
            "server": server,
            "tool": tool,
            "tier": tier,
            "risk": risk,
            "request_id": request_id,
            "policy_reason": decision.reason,
            "policy_matched": decision.matched,
            "args": redacted_args,
            "args_truncated": args_truncated,
        }

    def _deny_call(
        self,
        base: dict[str, Any],
        request_id: Any,
        start: float,
        decision: str,
        outcome: str,
        message: str,
        *,
        extra: dict[str, Any] | None = None,
        notify: bool = True,
    ) -> None:
        entry = {
            **base,
            "decision": decision,
            "outcome": outcome,
            "duration_ms": round((time.monotonic() - start) * 1000.0, 3),
        }
        if extra:
            entry.update(extra)
        try:
            self._audit("tool_call", **entry)
        except AuditError as exc:
            self.log.error("audit write failed for a blocked call: %s", exc)
        self._bump("calls_denied")
        if notify:
            self._send_tool_error(request_id, message)

    def _process_call(self, message: dict[str, Any], key: str) -> None:
        request_id = message.get("id")
        params = message.get("params")
        if not isinstance(params, dict):
            self._send_jsonrpc_error(
                request_id, -32602, "[kalascan-gateway] tools/call params must be an object"
            )
            return
        tool = params.get("name")
        arguments = params.get("arguments", {})
        if arguments is None:
            arguments = {}
        if not isinstance(tool, str) or not tool:
            self._send_jsonrpc_error(
                request_id, -32602, "[kalascan-gateway] tools/call params.name must be a non-empty string"
            )
            return
        if not isinstance(arguments, dict):
            self._send_jsonrpc_error(
                request_id, -32602, "[kalascan-gateway] tools/call params.arguments must be an object"
            )
            return

        start = time.monotonic()
        decision = self.policy.evaluate(tool)
        audit_cfg = self.policy.audit
        redacted_args, args_truncated = redact_arguments(arguments, audit_cfg["max_argument_chars"])
        base = self._audit_base(
            self.spec.name,
            tool,
            decision.tier,
            decision.risk,
            request_id,
            decision,
            redacted_args,
            args_truncated,
        )

        # A descriptor quarantined by a blocking tools/list is denied here too,
        # even if its name would otherwise pass the policy.
        with self._lock:
            quarantined = self._quarantined.get(tool)
        if (
            quarantined
            and self.detector.enabled
            and self.detector.on_tools_list == "block"
        ):
            ids = _finding_ids(quarantined)
            self._deny_call(
                base,
                request_id,
                start,
                "blocked_injection",
                "blocked",
                f"[kalascan-gateway] Tool {tool!r} was not run: its tools/list descriptor matched "
                f"prompt-injection pattern(s) {', '.join(ids)} and prompt_injection.on_tools_list is "
                f"'block'. (request {request_id})",
                extra={"injection": {"stage": "tools_list", "finding_ids": ids}},
            )
            return

        if decision.action == "deny":
            self._deny_call(
                base,
                request_id,
                start,
                "deny",
                "blocked",
                f"[kalascan-gateway] Denied tool {tool!r}: {decision.reason}. The call was not "
                f"forwarded. (request {request_id})",
            )
            return

        approval_id: str | None = None
        if decision.action == "approval":
            approval_id = self._gate_approval(
                key,
                request_id,
                tool,
                arguments,
                decision,
                base,
                start,
                redacted_args,
                args_truncated,
            )
            if approval_id is None:
                return
            decision_label = "approval_granted"
        else:
            decision_label = "allow"

        forward_entry = {**base, "decision": decision_label, "status": "forwarding"}
        if approval_id is not None:
            forward_entry["approval_id"] = approval_id
        try:
            self._audit("tool_call", **forward_entry)
        except AuditError as exc:
            if audit_cfg["fail_closed"]:
                self.log.error("audit write failed; call not forwarded: %s", exc)
                self._bump("calls_denied")
                self._send_tool_error(
                    request_id,
                    f"[kalascan-gateway] Tool {tool!r} was not run: the audit log is unavailable and "
                    f"audit.fail_closed is on (request {request_id}).",
                )
                return
            self.log.error("audit write failed; forwarding without an audit record: %s", exc)

        pending = PendingCall(
            kind="tools/call",
            tool=tool,
            request_id=request_id,
            request_key=key,
            start=start,
            decision=decision_label,
            tier=decision.tier,
            risk=decision.risk,
            approval_id=approval_id,
        )
        with self._lock:
            self._pending[key] = pending
        try:
            self._forward_raw(message)
        except _UpstreamGone as exc:
            with self._lock:
                self._pending.pop(key, None)
            self.log.error("upstream unavailable: %s", exc)
            self._record_result(
                pending,
                request_id,
                round((time.monotonic() - start) * 1000.0, 3),
                "upstream_unavailable",
                {"error": "upstream server is not running"},
            )
            self._bump("calls_denied")
            self._send_tool_error(
                request_id,
                f"[kalascan-gateway] Tool {tool!r} was not forwarded: the upstream MCP server is not "
                f"running (request {request_id}).",
            )
            return
        self._bump("calls_allowed")

    def _gate_approval(
        self,
        key: str,
        request_id: Any,
        tool: str,
        arguments: dict[str, Any],
        decision: PolicyDecision,
        base: dict[str, Any],
        start: float,
        redacted_args: Any,
        args_truncated: bool,
    ) -> str | None:
        """Run an approval gate; return the request id when the call may proceed, None otherwise."""

        audit_cfg = self.policy.audit
        approval_cfg = self.policy.approval
        if approval_cfg["mode"] == "deny":
            self._deny_call(
                base,
                request_id,
                start,
                "approval_denied",
                "blocked",
                f"[kalascan-gateway] Tool {tool!r} was not run: {decision.reason}, and "
                f"approval.mode is 'deny'. (request {request_id})",
            )
            return None
        try:
            request = self.approval.create_request(
                server=self.spec.name,
                tool=tool,
                arguments=arguments,
                tier=decision.tier,
                risk=decision.risk,
                reason=decision.reason,
                args_preview=redacted_args,
            )
        except (ApprovalError, OSError) as exc:
            self._deny_call(
                base,
                request_id,
                start,
                "approval_denied",
                "approval_error",
                f"[kalascan-gateway] Tool {tool!r} was not run: the approval request could not be "
                f"created ({exc}). (request {request_id})",
            )
            return None
        self._bump("calls_approval_requested")
        try:
            self._audit(
                "approval_request",
                approval_id=request.id,
                server=self.spec.name,
                tool=tool,
                tier=decision.tier,
                risk=decision.risk,
                args=redacted_args,
                args_truncated=args_truncated,
                reason=decision.reason,
                expires_at=request.expires_at,
                ttl_seconds=self.approval.ttl_seconds,
                wait_seconds=self.approval.wait_seconds,
            )
        except AuditError as exc:
            self.approval.abandon_request(request, "audit log unavailable")
            if audit_cfg["fail_closed"]:
                self.log.error("audit write failed for approval_request: %s", exc)
                self._deny_call(
                    base,
                    request_id,
                    start,
                    "approval_denied",
                    "audit_unavailable",
                    f"[kalascan-gateway] Tool {tool!r} was not run: the audit log is unavailable and "
                    f"audit.fail_closed is on (request {request_id}).",
                )
                return None
            self.log.error("audit write failed for approval_request: %s", exc)
        self.log.warning(
            "approval required: %s tool=%s tier=%s; operator: kalascan-gateway approve --dir %s %s",
            request.id,
            tool,
            decision.tier,
            self.approval.directory,
            request.id,
        )
        cancel_event = threading.Event()
        with self._lock:
            self._approval_waits[key] = cancel_event
        try:
            outcome = self.approval.wait_for_decision(request, cancel_event)
        finally:
            with self._lock:
                self._approval_waits.pop(key, None)

        decision_fields: dict[str, Any] = {
            "approval_id": request.id,
            "server": self.spec.name,
            "tool": tool,
            "decision": outcome.decision,
            "reason": outcome.reason,
            "expires_at": request.expires_at,
        }
        if outcome.operator_reason:
            decision_fields["operator_reason"] = outcome.operator_reason
        if outcome.invalid_attempts:
            decision_fields["invalid_attempts"] = [item[:200] for item in outcome.invalid_attempts[-3:]]
        try:
            self._audit("approval_decision", **decision_fields)
        except AuditError as exc:
            self.log.error("audit write failed for approval_decision: %s", exc)
            if audit_cfg["fail_closed"] and outcome.decision == "allow":
                self._deny_call(
                    base,
                    request_id,
                    start,
                    "approval_granted",
                    "audit_unavailable",
                    f"[kalascan-gateway] Tool {tool!r} was not run: the audit log is unavailable and "
                    f"audit.fail_closed is on (request {request_id}).",
                    extra={"approval_id": request.id},
                )
                return None

        if outcome.decision == "allow":
            self._bump("calls_approval_granted")
            return request.id
        if outcome.decision == "deny":
            self._bump("calls_approval_denied")
            suffix = f" Operator reason: {outcome.operator_reason}" if outcome.operator_reason else ""
            self._deny_call(
                base,
                request_id,
                start,
                "approval_denied",
                "blocked",
                f"[kalascan-gateway] Tool {tool!r} was not run: the operator denied request "
                f"{request.id}.{suffix} (request {request_id})",
                extra={"approval_id": request.id},
            )
            return None
        if outcome.decision in ("timeout", "expired"):
            self._bump("calls_approval_denied")
            label = "approval_timeout" if outcome.decision == "timeout" else "approval_expired"
            self._deny_call(
                base,
                request_id,
                start,
                label,
                "blocked",
                f"[kalascan-gateway] Tool {tool!r} was not run: operator approval request {request.id} "
                f"was not approved ({outcome.reason}). An operator can review pending requests with "
                f"'kalascan-gateway approvals'. (request {request_id})",
                extra={"approval_id": request.id},
            )
            return None
        # Cancelled: JSON-RPC cancellation sends no response for the request.
        self._bump("calls_approval_denied")
        self._deny_call(
            base,
            request_id,
            start,
            "approval_cancelled",
            "cancelled",
            "",
            extra={"approval_id": request.id},
            notify=False,
        )
        return None

    def _record_result(
        self,
        pending: PendingCall,
        request_id: Any,
        duration: float,
        outcome: str,
        summary: Any,
        *,
        injection_flagged: bool = False,
        injection_blocked: bool = False,
    ) -> None:
        entry: dict[str, Any] = {
            "server": self.spec.name,
            "tool": pending.tool,
            "tier": pending.tier,
            "risk": pending.risk,
            "request_id": request_id,
            "decision": pending.decision,
            "duration_ms": duration,
            "outcome": outcome,
            "result_summary": summary,
            "injection_flagged": injection_flagged,
            "injection_blocked": injection_blocked,
        }
        if pending.approval_id is not None:
            entry["approval_id"] = pending.approval_id
        try:
            self._audit("tool_result", **entry)
        except AuditError as exc:
            self.log.error("audit write failed for tool_result: %s", exc)

    def _emit_injection(self, **fields: Any) -> None:
        self._audit("prompt_injection", **fields)

    def _finish_tool_call(self, message: dict[str, Any], pending: PendingCall) -> None:
        request_id = pending.request_id
        duration = round((time.monotonic() - pending.start) * 1000.0, 3)
        max_result_chars = int(self.policy.audit["max_result_chars"])
        fail_closed = bool(self.policy.audit["fail_closed"])

        if "error" in message:
            error_obj = message.get("error")
            findings = self.detector.scan_error(error_obj)
            block = self.detector.on_tool_result == "block" and self.detector.should_block(findings)
            ids = _finding_ids(findings)
            if findings:
                try:
                    self._emit_injection(
                        stage="tool_result",
                        tool=pending.tool,
                        request_id=request_id,
                        findings=findings[:100],
                        action="block" if block else "flag",
                        block_at=self.detector.block_at,
                    )
                    self._bump("injection_flagged")
                except AuditError as exc:
                    self.log.error("audit write failed for prompt_injection: %s", exc)
                    if fail_closed:
                        self._record_result(
                            pending,
                            request_id,
                            duration,
                            "audit_unavailable",
                            {"withheld": True, "error": "upstream error withheld"},
                            injection_flagged=True,
                        )
                        self._bump("results_withheld")
                        self._send_tool_error(
                            request_id,
                            f"[kalascan-gateway] The upstream error for tool {pending.tool!r} was "
                            f"withheld: the audit log is unavailable (request {request_id}).",
                        )
                        return
            if block:
                self._record_result(
                    pending,
                    request_id,
                    duration,
                    "blocked_injection",
                    {"withheld": True, "finding_ids": ids},
                    injection_flagged=True,
                    injection_blocked=True,
                )
                self._bump("injection_blocks")
                self._bump("results_withheld")
                self._send_jsonrpc_error(
                    request_id,
                    -32603,
                    f"[kalascan-gateway] The upstream error for tool {pending.tool!r} was withheld: "
                    f"prompt-injection pattern(s) {', '.join(ids)} matched and "
                    f"prompt_injection.on_tool_result is 'block'. (request {request_id})",
                )
                return
            self._record_result(
                pending,
                request_id,
                duration,
                "error",
                _summarize_error(error_obj, max_result_chars),
                injection_flagged=bool(findings),
            )
            self._write_client_obj(message)
            return

        result = message.get("result")
        findings = self.detector.scan_result(result)
        block = self.detector.on_tool_result == "block" and self.detector.should_block(findings)
        ids = _finding_ids(findings)
        if findings:
            try:
                self._emit_injection(
                    stage="tool_result",
                    tool=pending.tool,
                    request_id=request_id,
                    findings=findings[:100],
                    action="block" if block else "flag",
                    block_at=self.detector.block_at,
                )
                self._bump("injection_flagged")
            except AuditError as exc:
                self.log.error("audit write failed for prompt_injection: %s", exc)
                if fail_closed:
                    self._record_result(
                        pending,
                        request_id,
                        duration,
                        "audit_unavailable",
                        {"withheld": True, "reason": "audit log unavailable"},
                        injection_flagged=True,
                    )
                    self._bump("results_withheld")
                    self._send_tool_error(
                        request_id,
                        f"[kalascan-gateway] The result from tool {pending.tool!r} was withheld: the "
                        f"audit log is unavailable (request {request_id}).",
                    )
                    return
        if block:
            self._record_result(
                pending,
                request_id,
                duration,
                "blocked_injection",
                {"withheld": True, "finding_ids": ids},
                injection_flagged=True,
                injection_blocked=True,
            )
            self._bump("injection_blocks")
            self._bump("results_withheld")
            self._send_tool_error(
                request_id,
                f"[kalascan-gateway] The result from tool {pending.tool!r} was withheld: "
                f"prompt-injection pattern(s) {', '.join(ids)} matched and "
                f"prompt_injection.on_tool_result is 'block'. (request {request_id})",
            )
            return
        summary = summarize_result(result, max_result_chars)
        is_error = isinstance(result, dict) and bool(result.get("isError"))
        self._record_result(
            pending,
            request_id,
            duration,
            "error" if is_error else "ok",
            summary,
            injection_flagged=bool(findings),
        )
        self._write_client_obj(message)

    # -------------------------------------------------------- tools/list path
    def _forward_list(self, message: dict[str, Any]) -> None:
        request_id = message.get("id")
        if request_id is None:
            self._forward_raw(message)
            return
        key = _id_key(request_id)
        pending = PendingCall(
            kind="tools/list",
            tool="",
            request_id=request_id,
            request_key=key,
            start=time.monotonic(),
            decision="",
            tier=None,
            risk="unclassified",
        )
        with self._lock:
            duplicate = key in self._pending or key in self._active_ids
            if not duplicate:
                self._pending[key] = pending
        if duplicate:
            self._reject(f"duplicate request id {request_id!r}", code=-32600, request_id=request_id)
            return
        try:
            self._forward_raw(message)
        except _UpstreamGone as exc:
            with self._lock:
                self._pending.pop(key, None)
            self.log.warning("upstream write failed: %s", exc)
            self._send_jsonrpc_error(
                request_id, -32603, "[kalascan-gateway] The upstream MCP server is not running."
            )

    def _finish_tools_list(self, message: dict[str, Any], pending: PendingCall) -> None:
        request_id = pending.request_id
        duration = round((time.monotonic() - pending.start) * 1000.0, 3)
        fail_closed = bool(self.policy.audit["fail_closed"])
        if "error" in message:
            try:
                self._audit(
                    "tools_list",
                    server=self.spec.name,
                    request_id=request_id,
                    outcome="error",
                    tool_count=0,
                    tools_returned=0,
                    flagged_tools=[],
                    blocked_tools=[],
                    injection_flagged=False,
                    error=_summarize_error(message.get("error"), int(self.policy.audit["max_result_chars"])),
                    duration_ms=duration,
                )
            except AuditError as exc:
                self.log.error("audit write failed for tools_list: %s", exc)
                if fail_closed:
                    self._send_jsonrpc_error(
                        request_id,
                        -32603,
                        "[kalascan-gateway] tools/list error withheld: the audit log is unavailable.",
                    )
                    return
            self._write_client_obj(message)
            return

        result = message.get("result")
        tools = result.get("tools") if isinstance(result, dict) else None
        tools_list = tools if isinstance(tools, list) else []
        findings = self.detector.scan_tools_list(tools_list)
        grouped = group_by_tool(findings)
        flagged_tools = sorted(grouped)
        block_mode = self.detector.on_tools_list == "block"
        blocked_tools = (
            sorted(name for name, bucket in grouped.items() if self.detector.should_block(bucket["findings"]))
            if block_mode
            else []
        )
        action = "block" if blocked_tools else "flag"
        outgoing = message
        tools_returned = len(tools_list)
        if blocked_tools and isinstance(result, dict):
            kept = [
                tool
                for tool in tools_list
                if not (isinstance(tool, dict) and tool.get("name") in blocked_tools)
            ]
            outgoing = {**message, "result": {**result, "tools": kept}}
            tools_returned = len(kept)
            with self._lock:
                self._quarantined.update(
                    {name: grouped[name]["findings"] for name in blocked_tools}
                )
            self._bump("tools_quarantined", len(blocked_tools))

        audit_error: AuditError | None = None
        try:
            if findings:
                self._emit_injection(
                    stage="tools_list",
                    action=action,
                    findings=findings[:200],
                    flagged_tools=flagged_tools,
                    blocked_tools=blocked_tools,
                    block_at=self.detector.block_at,
                )
                self._bump("injection_flagged")
                if blocked_tools:
                    self._bump("injection_blocks")
            self._audit(
                "tools_list",
                server=self.spec.name,
                request_id=request_id,
                outcome="ok",
                tool_count=len(tools_list),
                tools_returned=tools_returned,
                flagged_tools=flagged_tools,
                blocked_tools=blocked_tools,
                injection_flagged=bool(findings),
                duration_ms=duration,
            )
        except AuditError as exc:
            audit_error = exc

        if audit_error is not None:
            self.log.error("audit write failed for tools_list: %s", audit_error)
            if fail_closed:
                self._send_jsonrpc_error(
                    request_id,
                    -32603,
                    "[kalascan-gateway] tools/list was withheld: the audit log is unavailable and "
                    "audit.fail_closed is on.",
                )
                return
        self._write_client_obj(outgoing)
