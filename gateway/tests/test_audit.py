"""JSONL audit log, hash chain and verification."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from kalascan_gateway.audit import AuditError, AuditLog, GENESIS_HASH, verify_audit_file


def test_append_creates_chained_jsonl(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, hash_chain=True, fsync=True)
    first = log.append("gateway_start", server="fake")
    second = log.append("tool_call", tool="echo", decision="allow", args={"text": "hi"})
    log.close()

    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    parsed = [json.loads(line) for line in lines]
    assert parsed[0]["event"] == "gateway_start"
    assert parsed[0]["prev_hash"] == GENESIS_HASH
    assert parsed[0]["seq"] == 1
    assert parsed[1]["prev_hash"] == parsed[0]["hash"]
    assert parsed[1]["seq"] == 2
    assert parsed[1]["tool"] == "echo"
    assert parsed[1]["ts"].endswith("Z")
    assert first["hash"] == parsed[0]["hash"]
    assert second["hash"] == parsed[1]["hash"]
    verification = verify_audit_file(path)
    assert verification.valid is True
    assert verification.entries == 2
    assert verification.last_hash == parsed[1]["hash"]


def test_verification_detects_tampering_and_deletion(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, hash_chain=True, fsync=False)
    log.append("one", value=1)
    log.append("two", value=2)
    log.append("three", value=3)
    log.close()
    original = path.read_text(encoding="utf-8").splitlines()

    tampered = [json.loads(line) for line in original]
    tampered[1]["value"] = 99
    tampered_path = tmp_path / "tampered.jsonl"
    tampered_path.write_text("\n".join(json.dumps(item) for item in tampered) + "\n", encoding="utf-8")
    result = verify_audit_file(tampered_path)
    assert result.valid is False
    assert result.line == 2
    assert result.entries == 1
    assert "hash does not match" in (result.error or "")

    deleted_path = tmp_path / "deleted.jsonl"
    deleted_path.write_text("\n".join(original[1:]) + "\n", encoding="utf-8")
    deleted = verify_audit_file(deleted_path)
    assert deleted.valid is False
    assert deleted.line == 1
    assert "prev_hash" in (deleted.error or "")

    edited_hash_path = tmp_path / "edited-hash.jsonl"
    edited = [json.loads(line) for line in original]
    edited[0]["hash"] = "f" * 64
    edited_hash_path.write_text("\n".join(json.dumps(item) for item in edited) + "\n", encoding="utf-8")
    assert verify_audit_file(edited_hash_path).valid is False


def test_resume_continues_the_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    first = AuditLog(path, hash_chain=True, fsync=False)
    first.append("one", n=1)
    first.append("two", n=2)
    first.close()

    resumed = AuditLog(path, hash_chain=True, fsync=False)
    assert resumed.last_hash != GENESIS_HASH
    record = resumed.append("three", n=3)
    resumed.close()
    assert record["seq"] == 3
    verification = verify_audit_file(path)
    assert verification.valid is True
    assert verification.entries == 3


def test_hash_chain_can_be_disabled(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, hash_chain=False, fsync=False)
    record = log.append("one", n=1)
    log.close()
    assert "hash" not in record and "prev_hash" not in record
    assert record["seq"] == 1
    result = verify_audit_file(path)
    assert result.valid is False
    assert "no hash" in (result.error or "")


def test_bad_audit_paths_and_corrupt_tails(tmp_path: Path) -> None:
    with pytest.raises(AuditError, match="directory"):
        AuditLog(tmp_path, hash_chain=True)

    corrupt = tmp_path / "corrupt.jsonl"
    corrupt.write_text('{"event":"one"}\n{not json\n', encoding="utf-8")
    with pytest.raises(AuditError, match="unreadable"):
        AuditLog(corrupt, hash_chain=True)

    unhashed = tmp_path / "unhashed.jsonl"
    unhashed.write_text('{"event":"one","seq":1}\n', encoding="utf-8")
    with pytest.raises(AuditError, match="without hashes"):
        AuditLog(unhashed, hash_chain=True)

    # A directory path is also an error for verification, not an exception.
    result = verify_audit_file(tmp_path)
    assert result.valid is False
    assert "cannot read" in (result.error or "")
    missing = verify_audit_file(tmp_path / "missing.jsonl")
    assert missing.valid is False


def test_closed_log_refuses_writes(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl", hash_chain=True, fsync=False)
    log.append("one")
    log.close()
    with pytest.raises(AuditError, match="closed"):
        log.append("two")


def test_concurrent_appends_keep_a_valid_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, hash_chain=True, fsync=False)
    errors: list[BaseException] = []

    def worker(worker_id: int) -> None:
        try:
            for index in range(10):
                log.append("work", worker=worker_id, index=index)
        except BaseException as exc:  # pragma: no cover - assertion below reports it
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    log.close()
    assert not errors
    verification = verify_audit_file(path)
    assert verification.valid is True
    assert verification.entries == 40
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert [record["seq"] for record in records] == list(range(1, 41))


def test_disabled_log_is_a_noop(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl", enabled=False)
    assert log.append("anything") == {}
    log.close()
    assert not (tmp_path / "audit.jsonl").exists()
