"""Out-of-band approval requests, decisions, HMAC, expiry and replay."""

from __future__ import annotations

import json
import os
import stat
import threading
import time
from pathlib import Path

import pytest

from kalascan_gateway.approval import (
    ALLOW_UNSIGNED_ENV,
    DEFAULT_KEY_ENV,
    ApprovalError,
    ApprovalManager,
    action_digest,
    allow_unsigned_from_env,
    sign_decision,
    verify_decision_signature,
)

TEST_KEY = "unit-test-approval-key"


@pytest.fixture(autouse=True)
def _default_approval_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Decisions are fail-closed, so every test starts with a shared key.

    Tests that exercise the no-key path delete the variable explicitly.
    """

    monkeypatch.setenv(DEFAULT_KEY_ENV, TEST_KEY)


def make_manager(tmp_path: Path, **kwargs) -> ApprovalManager:
    return ApprovalManager(tmp_path / "approvals", **kwargs)


def create_request(manager: ApprovalManager, **kwargs):
    params = {
        "server": "fake",
        "tool": "run_command",
        "arguments": {"command": "whoami"},
        "tier": "execute",
        "risk": "high",
        "reason": "tier 'execute' maps to 'approval'",
        "args_preview": {"command": "whoami"},
    }
    params.update(kwargs)
    return manager.create_request(**params)


def test_action_digest_binds_server_tool_and_arguments() -> None:
    base = action_digest("fake", "run_command", {"command": "whoami", "cwd": "/tmp"})
    reordered = action_digest("fake", "run_command", {"cwd": "/tmp", "command": "whoami"})
    assert base == reordered
    assert base != action_digest("fake", "run_command", {"command": "whoami"})
    assert base != action_digest("fake", "gui_launch", {"command": "whoami"})
    assert base != action_digest("other", "run_command", {"command": "whoami"})


def test_create_request_files_and_operator_allow(tmp_path: Path) -> None:
    manager = make_manager(tmp_path, ttl_seconds=10, wait_seconds=5)
    request = create_request(manager)
    request_path = manager.request_path(request.id)
    assert request_path.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(request_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(manager.requests_dir.stat().st_mode) == 0o700
    stored = json.loads(request_path.read_text(encoding="utf-8"))
    assert stored["id"] == request.id
    assert stored["action_sha256"] == action_digest("fake", "run_command", {"command": "whoami"})
    assert stored["expires_at"].endswith("Z")
    assert stored["created_at"].endswith("Z")
    assert stored["args_preview"] == {"command": "whoami"}

    operator = make_manager(tmp_path)
    loaded = operator.load_request(request.id)
    assert loaded.action_sha256 == request.action_sha256
    decision = operator.write_decision(loaded, "allow", reason="looks fine")
    assert decision["decision"] == "allow"
    assert decision["hmac"].startswith("hmac-sha256=")
    assert TEST_KEY not in json.dumps(decision)

    outcome = manager.wait_for_decision(request)
    assert outcome.decision == "allow"
    assert outcome.operator_reason == "looks fine"
    assert outcome.decision_record is not None
    # The decision is consumed and the request moved to resolved/.
    assert not manager.decision_path(request.id).exists()
    assert (manager.consumed_dir / f"{request.id}.json").is_file()
    assert not manager.request_path(request.id).exists()
    resolved = json.loads((manager.resolved_dir / f"{request.id}.json").read_text(encoding="utf-8"))
    assert resolved["resolution"] == "allow"
    assert resolved["resolution_reason"] == "operator approved the action"
    assert manager.pending_requests() == []


def test_operator_deny(tmp_path: Path) -> None:
    manager = make_manager(tmp_path, ttl_seconds=10, wait_seconds=5)
    request = create_request(manager)
    operator = make_manager(tmp_path)
    operator.write_decision(operator.load_request(request.id), "deny", reason="not now")
    outcome = manager.wait_for_decision(request)
    assert outcome.decision == "deny"
    assert outcome.operator_reason == "not now"
    assert "denied" in outcome.reason
    assert (manager.consumed_dir / f"{request.id}.json").is_file()


def test_timeout_resolves_request(tmp_path: Path) -> None:
    manager = make_manager(tmp_path, ttl_seconds=10, wait_seconds=0.15, poll_interval=0.02)
    request = create_request(manager)
    started = time.monotonic()
    outcome = manager.wait_for_decision(request)
    elapsed = time.monotonic() - started
    assert outcome.decision == "timeout"
    assert "no operator decision" in outcome.reason
    assert elapsed < 2.0
    assert not manager.request_path(request.id).exists()
    resolved = json.loads((manager.resolved_dir / f"{request.id}.json").read_text(encoding="utf-8"))
    assert resolved["resolution"] == "timeout"
    assert operator_cannot_decide(manager, request.id)


def operator_cannot_decide(manager: ApprovalManager, request_id: str) -> bool:
    try:
        manager.load_request(request_id)
    except ApprovalError:
        return True
    return False


def test_request_expiry_with_injected_clock(tmp_path: Path) -> None:
    now = [1000.0]
    manager = make_manager(
        tmp_path,
        ttl_seconds=10,
        wait_seconds=60,
        clock=lambda: now[0],
        poll_interval=0.01,
    )
    request = create_request(manager)
    assert request.expires_ts == 1010.0
    now[0] = 1011.0
    outcome = manager.wait_for_decision(request)
    assert outcome.decision == "expired"
    assert "expired" in outcome.reason

    request2 = create_request(manager)
    now[0] = 1022.0
    with pytest.raises(ApprovalError, match="expired"):
        manager.write_decision(request2, "allow")


def test_hmac_signing_roundtrip_and_tamper_retry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(DEFAULT_KEY_ENV, "correct-horse-battery-staple")
    manager = make_manager(tmp_path, ttl_seconds=10, wait_seconds=0.6, poll_interval=0.02)
    request = create_request(manager)
    operator = make_manager(tmp_path)
    assert operator.key == "correct-horse-battery-staple"
    operator.write_decision(operator.load_request(request.id), "allow", reason="approved")
    decision_path = manager.decision_path(request.id)
    decision = json.loads(decision_path.read_text(encoding="utf-8"))
    assert decision["hmac"].startswith("hmac-sha256=")
    assert verify_decision_signature(decision, "correct-horse-battery-staple") is True
    assert verify_decision_signature(decision, "other-key") is False

    # Tamper with the decision after signing: the gateway rejects it, quarantines it,
    # and keeps waiting for a valid decision.
    decision["decision"] = "deny"
    decision_path.write_text(json.dumps(decision), encoding="utf-8")
    outcome = manager.wait_for_decision(request)
    # The invalid file was rejected, so the wait ended in timeout rather than deny.
    assert outcome.decision == "timeout"
    assert any("signature" in attempt for attempt in outcome.invalid_attempts)
    assert list(manager.rejected_dir.glob(f"{request.id}.*.json"))
    assert not manager.decision_path(request.id).exists()

    # A fresh request still accepts a properly signed decision.
    request2 = create_request(manager)
    operator.write_decision(operator.load_request(request2.id), "allow")
    outcome2 = manager.wait_for_decision(request2)
    assert outcome2.decision == "allow"


def test_hmac_wrong_key_and_missing_key_are_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(DEFAULT_KEY_ENV, "gateway-key")
    manager = make_manager(tmp_path, ttl_seconds=10, wait_seconds=0.25, poll_interval=0.02)
    request = create_request(manager)
    # Operator signs with a different key.
    monkeypatch.setenv(DEFAULT_KEY_ENV, "other-key")
    operator = make_manager(tmp_path)
    operator.write_decision(operator.load_request(request.id), "allow")
    outcome = manager.wait_for_decision(request)
    assert outcome.decision == "timeout"
    assert any("signature" in attempt for attempt in outcome.invalid_attempts)

    # Gateway has no key, operator signs: a signed decision is not accepted.
    monkeypatch.delenv(DEFAULT_KEY_ENV, raising=False)
    manager2 = make_manager(tmp_path / "no-key", ttl_seconds=10, wait_seconds=0.25, poll_interval=0.02)
    request2 = create_request(manager2)
    monkeypatch.setenv(DEFAULT_KEY_ENV, "some-key")
    operator2 = make_manager(tmp_path / "no-key")
    operator2.write_decision(operator2.load_request(request2.id), "allow")
    outcome2 = manager2.wait_for_decision(request2)
    assert outcome2.decision == "timeout"
    assert any("signature" in attempt for attempt in outcome2.invalid_attempts)

    # Gateway has a key, operator writes an unsigned decision: rejected.
    monkeypatch.setenv(DEFAULT_KEY_ENV, "gateway-key")
    manager3 = make_manager(tmp_path / "unsigned", ttl_seconds=10, wait_seconds=0.25, poll_interval=0.02)
    request3 = create_request(manager3)
    monkeypatch.delenv(DEFAULT_KEY_ENV, raising=False)
    # The operator uses the explicit hatch, so the written decision is unsigned;
    # a gateway that has a key still rejects it.
    operator3 = make_manager(tmp_path / "unsigned", allow_unsigned=True)
    operator3.write_decision(operator3.load_request(request3.id), "allow")
    outcome3 = manager3.wait_for_decision(request3)
    assert outcome3.decision == "timeout"
    assert any("signature" in attempt for attempt in outcome3.invalid_attempts)


def test_no_key_is_fail_closed_and_escape_hatch_is_explicit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(DEFAULT_KEY_ENV, raising=False)

    # `approve` cannot record a decision without a key ...
    closed = make_manager(tmp_path / "closed", ttl_seconds=10, wait_seconds=0.25, poll_interval=0.02)
    assert closed.signing_mode == "missing-key"
    request = create_request(closed)
    operator = make_manager(tmp_path / "closed")
    with pytest.raises(ApprovalError, match="approval signing key is not set"):
        operator.write_decision(operator.load_request(request.id), "allow")
    assert not operator.decision_path(request.id).exists()

    # ... and a gateway without one rejects even a decision file written by the
    # escape-hatch operator: unsigned is not accepted silently.
    operator_open = make_manager(tmp_path / "closed", allow_unsigned=True)
    assert operator_open.signing_mode == "unsigned-allowed"
    unsigned = operator_open.write_decision(operator_open.load_request(request.id), "allow")
    assert "hmac" not in unsigned
    outcome = closed.wait_for_decision(request)
    assert outcome.decision == "timeout"
    assert any("signature" in attempt or "signing key" in attempt for attempt in outcome.invalid_attempts)
    assert list(closed.rejected_dir.glob(f"{request.id}.*.json"))

    # Escape hatch on both sides: the unsigned decision is accepted, explicitly.
    open_gateway = make_manager(
        tmp_path / "open", ttl_seconds=10, wait_seconds=10, allow_unsigned=True
    )
    request2 = create_request(open_gateway)
    operator2 = make_manager(tmp_path / "open", allow_unsigned=True)
    decision = operator2.write_decision(operator2.load_request(request2.id), "allow", reason="dev")
    assert "hmac" not in decision
    assert open_gateway.wait_for_decision(request2).decision == "allow"


def test_escape_hatch_does_not_weaken_a_configured_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(DEFAULT_KEY_ENV, "real-key")
    manager = make_manager(
        tmp_path, ttl_seconds=10, wait_seconds=0.25, poll_interval=0.02, allow_unsigned=True
    )
    assert manager.signing_mode == "hmac-sha256"
    request = create_request(manager)
    operator = make_manager(tmp_path, allow_unsigned=True)
    operator.write_decision(operator.load_request(request.id), "allow")
    path = manager.decision_path(request.id)
    unsigned = json.loads(path.read_text(encoding="utf-8"))
    unsigned.pop("hmac")
    path.write_text(json.dumps(unsigned), encoding="utf-8")
    outcome = manager.wait_for_decision(request)
    assert outcome.decision == "timeout"
    assert any("signature" in attempt for attempt in outcome.invalid_attempts)

    # A properly signed decision is still accepted with the hatch on.
    request2 = create_request(manager)
    operator.write_decision(operator.load_request(request2.id), "allow")
    assert manager.wait_for_decision(request2).decision == "allow"


def test_allow_unsigned_env_is_parsed_strictly() -> None:
    assert ALLOW_UNSIGNED_ENV == "KALASCAN_GATEWAY_ALLOW_UNSIGNED_APPROVALS"
    assert allow_unsigned_from_env({}) is False
    for value in ("1", "true", "TRUE", "yes", "on"):
        assert allow_unsigned_from_env({ALLOW_UNSIGNED_ENV: value}) is True
    for value in ("", "0", "false", "no", "off", "maybe"):
        assert allow_unsigned_from_env({ALLOW_UNSIGNED_ENV: value}) is False


def test_tampered_action_binding_is_rejected(tmp_path: Path) -> None:
    manager = make_manager(tmp_path, ttl_seconds=10, wait_seconds=0.2, poll_interval=0.02)
    request = create_request(manager)
    operator = make_manager(tmp_path)
    operator.write_decision(operator.load_request(request.id), "allow")
    decision_path = manager.decision_path(request.id)
    decision = json.loads(decision_path.read_text(encoding="utf-8"))
    decision["action_sha256"] = action_digest("fake", "run_command", {"command": "rm -rf /"})
    decision_path.write_text(json.dumps(decision), encoding="utf-8")
    outcome = manager.wait_for_decision(request)
    assert outcome.decision == "timeout"
    assert any("bound to a different action" in attempt for attempt in outcome.invalid_attempts)
    # No decision was consumed and the request was resolved as a timeout.
    assert not (manager.consumed_dir / f"{request.id}.json").exists()
    assert (manager.resolved_dir / f"{request.id}.json").is_file()


def test_decision_for_another_request_or_action_is_rejected(tmp_path: Path) -> None:
    manager = make_manager(tmp_path, ttl_seconds=10, wait_seconds=0.2, poll_interval=0.02)
    request = create_request(manager)
    other = create_request(manager, arguments={"command": "different"})
    operator = make_manager(tmp_path)
    operator.write_decision(operator.load_request(other.id), "allow")
    # Move the decision for `other` onto `request`: its id and digest do not match.
    source = manager.decision_path(other.id)
    source.replace(manager.decision_path(request.id))
    outcome = manager.wait_for_decision(request)
    assert outcome.decision == "timeout"
    assert any("does not match" in attempt or "different action" in attempt for attempt in outcome.invalid_attempts)


def test_consumed_decision_and_replay_are_not_reused(tmp_path: Path) -> None:
    manager = make_manager(tmp_path, ttl_seconds=10, wait_seconds=0.2, poll_interval=0.02)
    request = create_request(manager)
    operator = make_manager(tmp_path)
    operator.write_decision(operator.load_request(request.id), "allow")
    assert manager.wait_for_decision(request).decision == "allow"
    consumed = manager.consumed_dir / f"{request.id}.json"
    assert consumed.is_file()

    # Replaying the consumed decision for the same request id is not possible:
    # a second waiter finds no decision and times out.
    with pytest.raises(ApprovalError):
        manager.load_request(request.id)
    again = manager.wait_for_decision(request)
    assert again.decision == "timeout"

    # Replaying the old decision file against a new request for the same action
    # is rejected: its id belongs to the old request.
    request2 = create_request(manager)
    assert request2.id != request.id
    assert request2.action_sha256 == request.action_sha256
    manager.decision_path(request2.id).write_text(consumed.read_text(encoding="utf-8"), encoding="utf-8")
    replay = manager.wait_for_decision(request2)
    assert replay.decision == "timeout"
    assert any("does not match" in attempt for attempt in replay.invalid_attempts)
    assert (manager.resolved_dir / f"{request2.id}.json").is_file()


def test_cancel_and_stop(tmp_path: Path) -> None:
    manager = make_manager(tmp_path, ttl_seconds=10, wait_seconds=5, poll_interval=0.02)
    request = create_request(manager)
    cancel = threading.Event()
    cancel.set()
    outcome = manager.wait_for_decision(request, cancel)
    assert outcome.decision == "cancelled"
    assert "cancelled" in outcome.reason
    assert not manager.request_path(request.id).exists()

    request2 = create_request(manager)
    manager.stop()
    outcome2 = manager.wait_for_decision(request2)
    assert outcome2.decision == "cancelled"
    assert "shutting down" in outcome2.reason


def test_abandon_request(tmp_path: Path) -> None:
    manager = make_manager(tmp_path)
    request = create_request(manager)
    outcome = manager.abandon_request(request, "audit log unavailable")
    assert outcome.decision == "cancelled"
    assert manager.pending_requests() == []
    resolved = json.loads((manager.resolved_dir / f"{request.id}.json").read_text(encoding="utf-8"))
    assert resolved["resolution_reason"] == "audit log unavailable"


def test_pending_requests_and_bad_ids(tmp_path: Path) -> None:
    now = [2000.0]
    manager = make_manager(tmp_path, ttl_seconds=5, clock=lambda: now[0])
    first = create_request(manager)
    long_lived = make_manager(tmp_path, ttl_seconds=500, clock=lambda: now[0])
    second = create_request(long_lived)
    now[0] = 2010.0
    pending = {item["id"]: item for item in manager.pending_requests()}
    assert pending[first.id]["status"] == "expired"
    assert pending[second.id]["status"] == "pending"
    assert pending[second.id]["decision_present"] is False

    with pytest.raises(ApprovalError, match="invalid approval request id"):
        manager.load_request("../escape")
    with pytest.raises(ApprovalError, match="invalid approval request id"):
        manager.request_path("bad/id")
    with pytest.raises(ApprovalError, match="no pending approval request"):
        manager.load_request("apr-doesnotexist")
    with pytest.raises(ApprovalError, match="already exists"):
        long_lived.write_decision(manager.load_request(second.id), "allow")
        long_lived.write_decision(manager.load_request(second.id), "allow")


def test_sign_decision_without_key_clears_signature() -> None:
    record = {"id": "apr-1", "decision": "allow", "hmac": "stale"}
    signed = sign_decision(record, None)
    assert "hmac" not in signed
    # Fail closed: unsigned decisions are not accepted without the explicit hatch.
    assert verify_decision_signature(signed, None) is False
    assert verify_decision_signature(signed, None, allow_unsigned=True) is True
    assert verify_decision_signature(signed, "key") is False
    # A signed record cannot be verified without the key, hatch or not.
    signed_record = sign_decision({"id": "apr-1", "decision": "allow"}, "key")
    assert verify_decision_signature(signed_record, None) is False
    assert verify_decision_signature(signed_record, None, allow_unsigned=True) is False
    assert verify_decision_signature(signed_record, "key") is True
    assert verify_decision_signature(signed_record, "wrong-key") is False
