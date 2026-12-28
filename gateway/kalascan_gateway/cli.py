"""Command line entry point: ``run``, ``approve``, ``approvals``, ``audit-verify``."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .approval import (
    ALLOW_UNSIGNED_ENV,
    DEFAULT_KEY_ENV,
    ApprovalError,
    ApprovalManager,
    allow_unsigned_from_env,
)
from .audit import AuditError, AuditLog, verify_audit_file
from .config import (
    ConfigError,
    build_command_spec,
    load_server,
    parse_env_pairs,
)
from .injection import DetectionConfigError, Detector
from .policy import PolicyError, load_policy
from .proxy import Gateway, GatewayError

LOG = logging.getLogger("kalascan_gateway")
STATE_DIR_ENV = "KALASCAN_GATEWAY_STATE_DIR"


def _state_dir() -> Path:
    return Path(os.environ.get(STATE_DIR_ENV) or (Path.home() / ".kalascan-gateway")).expanduser()


def _absolute(path: str | os.PathLike[str]) -> str:
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = Path.cwd() / candidate
    return str(candidate.resolve())


def _configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.DEBUG if verbose else logging.WARNING,
        format="[kalascan-gateway] %(levelname)s %(message)s",
        force=True,
    )


def _policy_overrides(args: argparse.Namespace) -> dict[str, Any]:
    overrides: dict[str, Any] = {}
    approval: dict[str, Any] = {}
    if args.approval_dir:
        approval["dir"] = _absolute(args.approval_dir)
    if args.approval_wait is not None:
        approval["wait_seconds"] = args.approval_wait
    if args.approval_ttl is not None:
        approval["ttl_seconds"] = args.approval_ttl
    if approval:
        overrides["approval"] = approval
    if args.audit:
        overrides["audit"] = {"path": _absolute(args.audit)}
    return overrides


def _allow_unsigned(args: argparse.Namespace) -> bool:
    """The explicit developer escape hatch, from the CLI flag or its env var."""

    return bool(getattr(args, "allow_unsigned_approvals", False)) or allow_unsigned_from_env()


def _server_spec(args: argparse.Namespace):
    if args.config and args.command:
        raise ConfigError("--config and --command are mutually exclusive")
    if args.config:
        if args.arg or args.env or args.cwd or args.name:
            raise ConfigError("--arg, --env, --cwd and --name apply to --command, not --config")
        return load_server(args.config, args.server, project_dir=args.project_dir)
    if not args.command:
        raise ConfigError("pass --config PATH [--server NAME] or --command PROGRAM [--arg ARG ...]")
    return build_command_spec(
        args.command,
        args.arg,
        env_overrides=parse_env_pairs(args.env),
        cwd=args.cwd,
        name=args.name,
    )


def cmd_run(args: argparse.Namespace) -> int:
    _configure_logging(args.verbose)
    spec = _server_spec(args)
    policy = load_policy(args.preset, args.policy, overrides=_policy_overrides(args))
    state = _state_dir()

    approval_dir = (
        Path(policy.approval["dir"]).expanduser()
        if policy.approval["dir"]
        else state / "approvals"
    )
    approval = ApprovalManager(
        _absolute(approval_dir),
        ttl_seconds=float(policy.approval["ttl_seconds"]),
        wait_seconds=float(policy.approval["wait_seconds"]),
        mode=str(policy.approval["mode"]),
        key_env=str(policy.approval["key_env"]),
        allow_unsigned=_allow_unsigned(args),
    )
    if policy.approval["mode"] == "wait" and not approval.key and not approval.allow_unsigned:
        raise GatewayError(
            f"approval.mode is 'wait' but the approval signing key is not set: export "
            f"{approval.key_env} in the gateway environment (and use the same value with "
            f"'kalascan-gateway approve'). For development only, pass "
            f"--allow-unsigned-approvals or set {ALLOW_UNSIGNED_ENV}=1"
        )
    if approval.allow_unsigned and not approval.key:
        LOG.warning(
            "unsigned approvals allowed by --allow-unsigned-approvals/%s: decisions are NOT "
            "authenticated; use only for development or tests",
            ALLOW_UNSIGNED_ENV,
        )

    audit_enabled = bool(policy.audit["enabled"])
    audit_path = (
        Path(policy.audit["path"]).expanduser()
        if policy.audit["path"]
        else state / "audit.jsonl"
    )
    audit_path = Path(_absolute(audit_path))
    audit: AuditLog
    if audit_enabled:
        try:
            audit = AuditLog(
                audit_path,
                hash_chain=bool(policy.audit["hash_chain"]),
                fsync=bool(policy.audit["fsync"]),
                enabled=True,
            )
        except AuditError as exc:
            if policy.audit["fail_closed"]:
                raise GatewayError(f"cannot open the audit log: {exc}") from exc
            LOG.error("audit log unavailable (%s); continuing because audit.fail_closed is off", exc)
            audit = AuditLog(None, enabled=False)
    else:
        audit = AuditLog(None, enabled=False)

    detector = Detector(policy.prompt_injection)
    LOG.info(
        "proxying server %s (preset %s, policy %s); audit %s; approvals %s",
        spec.name,
        policy.preset,
        policy.source,
        audit_path if audit_enabled else "disabled",
        approval.directory,
    )
    gateway = Gateway(spec, policy, audit, detector, approval)
    try:
        return gateway.run()
    except KeyboardInterrupt:
        return 130


def _approval_dir(args: argparse.Namespace) -> Path:
    if getattr(args, "dir", None):
        return Path(_absolute(args.dir))
    return Path(_absolute(_state_dir() / "approvals"))


def cmd_approvals(args: argparse.Namespace) -> int:
    manager = ApprovalManager(_approval_dir(args))
    pending = manager.pending_requests()
    if args.json:
        json.dump(pending, sys.stdout, ensure_ascii=False, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0
    if not pending:
        print("no pending approval requests")
        return 0
    print(f"{'ID':<22} {'STATUS':<8} {'TOOL':<20} {'TIER':<9} {'EXPIRES':<24} ARGS")
    for item in pending:
        args_text = json.dumps(item.get("args_preview"), ensure_ascii=False, separators=(",", ":"))
        if len(args_text) > 120:
            args_text = args_text[:117] + "..."
        print(
            f"{item['id']:<22} {item['status']:<8} {str(item['tool'])[:20]:<20} "
            f"{str(item.get('tier') or '-'):<9} {str(item['expires_at']):<24} {args_text}"
        )
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    manager = ApprovalManager(
        _approval_dir(args),
        key_env=args.key_env,
        allow_unsigned=_allow_unsigned(args),
    )
    if manager.key is None and not manager.allow_unsigned:
        print(
            f"kalascan-gateway: error: approval signing key is not set: export {args.key_env} "
            "in this shell (the gateway must use the same value), or pass "
            "--allow-unsigned-approvals for development only",
            file=sys.stderr,
        )
        return 2
    if manager.allow_unsigned and manager.key is None:
        print(
            f"warning: --allow-unsigned-approvals/{ALLOW_UNSIGNED_ENV} is active: this decision "
            "will NOT be signed and any process on this host can forge one; development use only",
            file=sys.stderr,
        )
    try:
        request = manager.load_request(args.request_id)
    except ApprovalError as exc:
        print(f"kalascan-gateway: error: {exc}", file=sys.stderr)
        return 2
    if manager.decision_path(request.id).exists():
        print(
            f"kalascan-gateway: error: approval request {request.id} already has a decision; "
            "wait for the gateway to consume it or ask for a new request",
            file=sys.stderr,
        )
        return 2
    print(f"Approval request {request.id}")
    print(f"  Server:  {request.server}")
    print(f"  Tool:    {request.tool}")
    print(f"  Tier:    {request.tier or '-'} (risk: {request.risk})")
    print(f"  Reason:  {request.reason}")
    print(f"  Args:    {json.dumps(request.args_preview, ensure_ascii=False, sort_keys=True)}")
    print(f"  Action:  sha256:{request.action_sha256}")
    print(f"  Expires: {request.expires_at}")
    if args.deny:
        decision = "deny"
        reason = args.reason or "operator denied the action"
    else:
        sys.stderr.write("Approve this exact action? [y/N]: ")
        sys.stderr.flush()
        answer = sys.stdin.readline()
        if not answer:
            print("kalascan-gateway: no decision given", file=sys.stderr)
            return 2
        if answer.strip().lower() in ("y", "yes"):
            decision = "allow"
            reason = args.reason or "operator approved the exact action in the terminal"
        else:
            decision = "deny"
            reason = args.reason or "operator declined in the terminal"
    try:
        record = manager.write_decision(request, decision, reason=reason)
    except ApprovalError as exc:
        print(f"kalascan-gateway: error: {exc}", file=sys.stderr)
        return 2
    print(f"{record['decision']} {request.id}")
    return 0


def cmd_audit_verify(args: argparse.Namespace) -> int:
    result = verify_audit_file(args.path)
    if args.json:
        payload = {
            "valid": result.valid,
            "entries": result.entries,
            "line": result.line,
            "error": result.error,
            "last_hash": result.last_hash,
        }
        json.dump(payload, sys.stdout, ensure_ascii=False, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    elif result.valid:
        print(f"valid: {result.entries} records, last hash {result.last_hash}")
    else:
        print(f"invalid at line {result.line}: {result.error} ({result.entries} records before it)")
    return 0 if result.valid else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kalascan-gateway",
        description=(
            "Runtime MCP stdio gateway: allow/deny/approval policy, out-of-band operator "
            "approval, redacted JSONL audit and prompt-injection checks for AI agent tool calls."
        ),
    )
    parser.add_argument("--version", action="version", version=f"kalascan-gateway {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser(
        "run",
        help="proxy an upstream MCP stdio server (reads newline-delimited JSON-RPC on stdin/stdout)",
        description=(
            "Proxy one stdio MCP server. Use --config/--server with an MCP config (the shape "
            ".mcp.json, claude_desktop_config.json and friends use) or --command/--arg for a "
            "server given directly. The gateway writes to stderr only, never to stdout, so the "
            "MCP stream stays intact."
        ),
    )
    run.add_argument("--config", "--upstream-config", dest="config", metavar="PATH", help="MCP config file (JSON)")
    run.add_argument("--server", metavar="NAME", help="server name in the config; optional when it defines one")
    run.add_argument(
        "--project-dir",
        metavar="PATH",
        help="directory for ${workspaceFolder} and .claude.json project matching",
    )
    run.add_argument("--command", metavar="PROGRAM", help="upstream MCP server executable instead of --config")
    run.add_argument("--arg", action="append", default=[], metavar="ARG", help="argument for --command (repeatable)")
    run.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="environment override for --command (repeatable)",
    )
    run.add_argument("--cwd", metavar="PATH", help="working directory for --command")
    run.add_argument("--name", metavar="NAME", help="server name shown in the audit log for --command")
    run.add_argument(
        "--preset",
        default="default",
        metavar="NAME",
        help="policy preset: default, generic, flare-vm-mcp, or a preset JSON path (default: default)",
    )
    run.add_argument("--policy", metavar="PATH", help="policy JSON layered over the preset")
    run.add_argument("--audit", metavar="PATH", help="audit JSONL path (default: ~/.kalascan-gateway/audit.jsonl)")
    run.add_argument(
        "--approval-dir",
        metavar="PATH",
        help="approval state directory (default: ~/.kalascan-gateway/approvals)",
    )
    run.add_argument(
        "--approval-wait",
        type=float,
        metavar="SECONDS",
        help="seconds the gateway waits for an operator decision (policy: approval.wait_seconds)",
    )
    run.add_argument(
        "--approval-ttl",
        type=float,
        metavar="SECONDS",
        help="seconds an approval request stays valid (policy: approval.ttl_seconds)",
    )
    run.add_argument(
        "--allow-unsigned-approvals",
        action="store_true",
        help=(
            "DEVELOPMENT ONLY: accept approval decisions without an HMAC signature when no "
            f"approval key is set (or set {ALLOW_UNSIGNED_ENV}=1); prints a warning"
        ),
    )
    run.add_argument("-v", "--verbose", action="store_true", help="log details to stderr")
    run.set_defaults(func=cmd_run)

    approvals = sub.add_parser("approvals", help="list pending approval requests")
    approvals.add_argument("--dir", metavar="PATH", help="approval state directory")
    approvals.add_argument("--json", action="store_true", help="print JSON")
    approvals.set_defaults(func=cmd_approvals)

    approve = sub.add_parser(
        "approve",
        help="approve or deny one pending request from the operator's terminal",
        description=(
            "Show the exact action bound to a pending approval request and read a confirmation "
            "from standard input. Run this in a separate terminal from the agent; the gateway "
            "never accepts approval from tool arguments."
        ),
    )
    approve.add_argument("request_id", metavar="REQUEST_ID", help="approval request id (apr-...)")
    approve.add_argument("--dir", metavar="PATH", help="approval state directory")
    approve.add_argument(
        "--key-env",
        default=DEFAULT_KEY_ENV,
        metavar="NAME",
        help=f"environment variable holding the approval HMAC key (default: {DEFAULT_KEY_ENV})",
    )
    approve.add_argument("--reason", metavar="TEXT", help="operator note recorded with the decision")
    approve.add_argument("--deny", action="store_true", help="record a denial without prompting")
    approve.add_argument(
        "--allow-unsigned-approvals",
        action="store_true",
        help=(
            "DEVELOPMENT ONLY: write an unsigned decision when no approval key is set "
            f"(or set {ALLOW_UNSIGNED_ENV}=1); prints a warning"
        ),
    )
    approve.set_defaults(func=cmd_approve)

    verify = sub.add_parser("audit-verify", help="verify the hash chain of an audit JSONL file")
    verify.add_argument("path", metavar="PATH", help="audit file written by `run`")
    verify.add_argument("--json", action="store_true", help="print JSON")
    verify.set_defaults(func=cmd_audit_verify)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (
        ConfigError,
        PolicyError,
        ApprovalError,
        DetectionConfigError,
        GatewayError,
        AuditError,
    ) as exc:
        print(f"kalascan-gateway: error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("kalascan-gateway: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
