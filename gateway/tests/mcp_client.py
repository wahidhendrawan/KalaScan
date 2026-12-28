"""Test MCP client that drives the gateway over stdio and records what comes back."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from queue import Empty, Queue
from typing import Any, Callable, Iterable

GATEWAY_ROOT = Path(__file__).resolve().parents[1]
FAKE_SERVER = Path(__file__).resolve().parent / "fake_mcp_server.py"
APPROVAL_KEY_ENV = "KALASCAN_GATEWAY_APPROVAL_KEY"
ALLOW_UNSIGNED_ENV = "KALASCAN_GATEWAY_ALLOW_UNSIGNED_APPROVALS"
# Every gateway/approve subprocess in the tests shares this test-only key; the
# approval flow is fail-closed, so tests that expect normal approvals need a
# key. A test that checks the no-key failure passes {"...": ""} as `env`.
TEST_APPROVAL_KEY = "gateway-test-approval-key-not-a-real-secret"


def gateway_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(GATEWAY_ROOT) + (os.pathsep + existing if existing else "")
    env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    env[APPROVAL_KEY_ENV] = TEST_APPROVAL_KEY
    env.pop(ALLOW_UNSIGNED_ENV, None)
    for key, value in (extra or {}).items():
        env[key] = str(value)
    return env


def run_cli(
    args: Iterable[str],
    *,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    cwd: str | os.PathLike[str] | None = None,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "kalascan_gateway", *args],
        cwd=str(cwd or GATEWAY_ROOT),
        env=gateway_env(env),
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _key(request_id: Any) -> str:
    return json.dumps(request_id, sort_keys=True, separators=(",", ":"))


class GatewayClient:
    """Spawns ``kalascan-gateway run`` and speaks newline-delimited JSON-RPC to it."""

    def __init__(
        self,
        gateway_args: Iterable[str],
        *,
        env: dict[str, str] | None = None,
        cwd: str | os.PathLike[str] | None = None,
        timeout: float = 20.0,
        server_response: Callable[[dict[str, Any]], Any] | None = None,
    ) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "kalascan_gateway", "run", *gateway_args],
            cwd=str(cwd or GATEWAY_ROOT),
            env=gateway_env(env),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self.timeout = timeout
        self._write_lock = threading.Lock()
        self._cond = threading.Condition()
        self._id_queues: dict[str, Queue[dict[str, Any]]] = {}
        self.unmatched_responses: list[dict[str, Any]] = []
        self.notifications: list[dict[str, Any]] = []
        self.server_requests: list[dict[str, Any]] = []
        self.raw_lines: list[str] = []
        self.stderr_lines: list[str] = []
        self.returncode: int | None = None
        self._next_id = 0
        self.server_response = server_response or self._default_server_response
        self._stdout_thread = threading.Thread(target=self._read_stdout, daemon=True)
        self._stderr_thread = threading.Thread(target=self._read_stderr, daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()

    @staticmethod
    def _default_server_response(message: dict[str, Any]) -> Any:
        if message.get("method") == "roots/list":
            return {"roots": [{"uri": "file:///tmp/fake-root"}]}
        if message.get("method") == "sampling/createMessage":
            return {"role": "assistant", "content": {"type": "text", "text": "fake"}}
        return {}

    # -- reading --------------------------------------------------------
    def _read_stdout(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                message = json.loads(stripped)
            except ValueError:
                with self._cond:
                    self.raw_lines.append(stripped)
                    self._cond.notify_all()
                continue
            if not isinstance(message, dict):
                with self._cond:
                    self.raw_lines.append(stripped)
                    self._cond.notify_all()
                continue
            if "method" in message:
                if "id" in message:
                    with self._cond:
                        self.server_requests.append(message)
                        self._cond.notify_all()
                    response = self.server_response(message)
                    self._write({"jsonrpc": "2.0", "id": message["id"], "result": response})
                else:
                    with self._cond:
                        self.notifications.append(message)
                        self._cond.notify_all()
                continue
            key = _key(message.get("id"))
            with self._cond:
                queue = self._id_queues.get(key)
                if queue is not None:
                    queue.put(message)
                else:
                    self.unmatched_responses.append(message)
                self._cond.notify_all()

    def _read_stderr(self) -> None:
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            with self._cond:
                self.stderr_lines.append(line.rstrip("\n"))
                self._cond.notify_all()

    # -- writing --------------------------------------------------------
    def _write(self, message: Any) -> None:
        line = json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n"
        self.send_raw(line, newline=False)

    def send_raw(self, text: str, *, newline: bool = True) -> None:
        assert self.proc.stdin is not None
        with self._write_lock:
            self.proc.stdin.write(text + ("\n" if newline else ""))
            self.proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any] | None = None, *, timeout: float | None = None) -> dict[str, Any]:
        self._next_id += 1
        request_id = self._next_id
        key = _key(request_id)
        queue: Queue[dict[str, Any]] = Queue()
        with self._cond:
            self._id_queues[key] = queue
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        self._write(message)
        try:
            return queue.get(timeout=timeout if timeout is not None else self.timeout)
        except Empty as exc:
            raise TimeoutError(
                f"no response for {method} (id={request_id}); stderr:\n{self.stderr_text()}"
            ) from exc
        finally:
            with self._cond:
                self._id_queues.pop(key, None)

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        self._write(message)

    # -- waiting --------------------------------------------------------
    def wait_until(self, predicate: Callable[[], Any], *, timeout: float | None = None, what: str = "condition") -> Any:
        deadline = time.monotonic() + (timeout if timeout is not None else self.timeout)
        with self._cond:
            while True:
                value = predicate()
                if value:
                    return value
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"timed out waiting for {what}; stderr:\n{self.stderr_text()}")
                self._cond.wait(remaining)

    def wait_notification(self, method: str | None = None, *, timeout: float | None = None) -> dict[str, Any]:
        return self.wait_until(
            lambda: next(
                (n for n in self.notifications if method is None or n.get("method") == method), None
            ),
            timeout=timeout,
            what=f"notification {method or 'any'}",
        )

    def wait_server_request(self, method: str | None = None, *, timeout: float | None = None) -> dict[str, Any]:
        return self.wait_until(
            lambda: next(
                (n for n in self.server_requests if method is None or n.get("method") == method), None
            ),
            timeout=timeout,
            what=f"server request {method or 'any'}",
        )

    def wait_stderr(self, substring: str, *, timeout: float | None = None) -> str:
        return self.wait_until(
            lambda: next((line for line in self.stderr_lines if substring in line), None),
            timeout=timeout,
            what=f"stderr containing {substring!r}",
        )

    def wait_unmatched_response(self, *, timeout: float | None = None) -> dict[str, Any]:
        return self.wait_until(
            lambda: self.unmatched_responses.pop(0) if self.unmatched_responses else None,
            timeout=timeout,
            what="an unmatched response",
        )

    def stderr_text(self) -> str:
        with self._cond:
            return "\n".join(self.stderr_lines)

    # -- lifecycle ------------------------------------------------------
    def close(self, *, timeout: float = 10.0) -> int:
        if self.returncode is not None:
            return self.returncode
        try:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.returncode = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.returncode = self.proc.wait()
        self._stdout_thread.join(timeout=2.0)
        self._stderr_thread.join(timeout=2.0)
        return self.returncode

    def __enter__(self) -> "GatewayClient":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
