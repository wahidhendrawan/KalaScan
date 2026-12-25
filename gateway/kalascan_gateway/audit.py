"""Append-only JSONL audit log with an optional SHA-256 hash chain.

Every record is one JSON object on one line. With ``hash_chain`` on (the
default) each record carries ``prev_hash`` (the previous record's hash, or
64 zeros for the first) and ``hash``, the SHA-256 of the previous hash, a
newline and the record without ``hash``. Editing or removing a record
breaks the chain from that point on, which ``audit-verify`` reports; it
does not stop someone who can rewrite the whole file, so anchor the latest
hash elsewhere if that matters.

The gateway writes a decision record before it forwards a tool call
(``tool_call``) and a result record after the server answered
(``tool_result``). That split lets a failed audit write stop the call
before the upstream server ever sees it.
"""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .util import canonical_json, sha256_hex, utc_now_iso

GENESIS_HASH = "0" * 64


class AuditError(RuntimeError):
    """The audit log could not be read, verified or written."""


@dataclass(frozen=True)
class AuditVerification:
    valid: bool
    entries: int
    line: int | None = None
    error: str | None = None
    last_hash: str | None = None


class AuditLog:
    """A process-safe-enough append-only writer for one gateway process."""

    def __init__(
        self,
        path: str | os.PathLike[str] | None,
        *,
        hash_chain: bool = True,
        fsync: bool = True,
        enabled: bool = True,
    ) -> None:
        self.path: Path | None = Path(path) if path is not None else None
        self.enabled = bool(enabled) and self.path is not None
        self.hash_chain = hash_chain
        self.fsync = fsync
        self._lock = threading.Lock()
        self._handle: Any = None
        self._last_hash = GENESIS_HASH
        self._seq = 0
        if not self.enabled:
            return
        assert self.path is not None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._resume_chain()
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            self._handle = os.fdopen(fd, "w", encoding="utf-8")
        except OSError as exc:
            raise AuditError(f"cannot open audit log {self.path}: {exc}") from exc

    def _resume_chain(self) -> None:
        assert self.path is not None
        if not self.path.exists():
            return
        if self.path.is_dir():
            raise AuditError(f"audit path {self.path} is a directory")
        last: str | None = None
        try:
            with self.path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    if line.strip():
                        last = line
        except OSError as exc:
            raise AuditError(f"cannot read audit log {self.path}: {exc}") from exc
        if last is None:
            return
        try:
            entry = json.loads(last)
        except ValueError as exc:
            raise AuditError(
                f"audit log {self.path} ends with an unreadable record; refusing to extend it"
            ) from exc
        if not isinstance(entry, dict):
            raise AuditError(f"audit log {self.path} ends with a non-object record")
        if self.hash_chain:
            if not isinstance(entry.get("hash"), str):
                raise AuditError(
                    f"audit log {self.path} has records without hashes; refusing to extend its chain"
                )
            self._last_hash = entry["hash"]
        seq = entry.get("seq")
        if isinstance(seq, int) and seq > 0:
            self._seq = seq

    @property
    def last_hash(self) -> str:
        return self._last_hash

    @property
    def seq(self) -> int:
        return self._seq

    def append(self, event: str, **fields: Any) -> dict[str, Any]:
        """Append one record; raises ``AuditError`` and leaves the chain intact on failure."""

        if not self.enabled:
            return {}
        record: dict[str, Any] = {"ts": utc_now_iso(), "event": event}
        record.update(fields)
        with self._lock:
            record["seq"] = self._seq + 1
            if self.hash_chain:
                record["prev_hash"] = self._last_hash
                record["hash"] = sha256_hex(self._last_hash + "\n" + canonical_json(record))
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
            if self._handle is None:
                raise AuditError("audit log is closed")
            try:
                self._handle.write(line)
                self._handle.flush()
                if self.fsync:
                    os.fsync(self._handle.fileno())
            except (OSError, ValueError) as exc:
                raise AuditError(f"cannot write audit log {self.path}: {exc}") from exc
            self._seq = record["seq"]
            if self.hash_chain:
                self._last_hash = record["hash"]
            return record

    def close(self) -> None:
        with self._lock:
            if self._handle is not None:
                try:
                    self._handle.flush()
                    if self.fsync:
                        os.fsync(self._handle.fileno())
                except (OSError, ValueError):
                    pass
                try:
                    self._handle.close()
                finally:
                    self._handle = None


def verify_audit_file(path: str | os.PathLike[str]) -> AuditVerification:
    """Check the hash chain of an audit file from its first record."""

    path = Path(path)
    try:
        handle = path.open("r", encoding="utf-8")
    except OSError as exc:
        return AuditVerification(False, 0, None, f"cannot read {path}: {exc}")
    previous = GENESIS_HASH
    count = 0
    with handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                return AuditVerification(False, count, line_number, "line is not valid JSON", previous)
            if not isinstance(entry, dict):
                return AuditVerification(False, count, line_number, "record is not a JSON object", previous)
            recorded_hash = entry.get("hash")
            if not isinstance(recorded_hash, str):
                return AuditVerification(
                    False,
                    count,
                    line_number,
                    "record has no hash (written with hash_chain disabled, or truncated)",
                    previous,
                )
            if entry.get("prev_hash") != previous:
                return AuditVerification(
                    False,
                    count,
                    line_number,
                    "prev_hash does not match the previous record's hash",
                    previous,
                )
            body = {key: value for key, value in entry.items() if key != "hash"}
            expected = sha256_hex(previous + "\n" + canonical_json(body))
            if recorded_hash != expected:
                return AuditVerification(
                    False, count, line_number, "hash does not match the record contents", previous
                )
            previous = recorded_hash
            count += 1
    return AuditVerification(True, count, None, None, previous)
