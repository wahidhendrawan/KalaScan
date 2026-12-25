"""Read MCP server configs in the formats KalaScan's static audit reads.

Supported JSON shapes (a config file may combine several):

- ``mcpServers`` — Claude Desktop, Claude Code ``.mcp.json``, Cursor,
  Windsurf, Cline;
- ``servers`` — VS Code ``.vscode/mcp.json``;
- ``mcp`` — OpenCode (``type: "local"`` with a command array, or
  ``"remote"``);
- ``mcp_servers`` — snake_case variants;
- ``projects.<path>.mcpServers`` — Claude Code ``.claude.json``;
- ``server.mcp_config`` — MCP bundle manifests.

Only stdio servers can be proxied: a remote (``url``/``http``/``sse``)
server is rejected with a message instead of being silently passed through.
``${VAR}`` and ``${env:VAR}`` are expanded from the environment and
``${workspaceFolder}`` from ``--project-dir`` (or the config's directory);
an undefined placeholder is an error. Environment values are never logged.

TOML configs (Codex ``config.toml``) and YAML are not parsed here; use
``--command`` for a server defined there.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

_PLACEHOLDER = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$\{env:([A-Za-z_][A-Za-z0-9_]*)\}")
_REMOTE_TYPES = frozenset({"http", "sse", "streamable-http", "streamable_http", "remote", "websocket", "ws"})
_LOCAL_TYPES = frozenset({"stdio", "local", "process", "command"})


class ConfigError(ValueError):
    """An MCP config or server selection is invalid."""


class UnsupportedTransportError(ConfigError):
    """The selected server is not a stdio server, which this prototype cannot proxy."""


@dataclass(frozen=True)
class ServerSpec:
    name: str
    command: list[str]
    env: dict[str, str]
    cwd: str | None = None
    transport: str = "stdio"
    source: str = ""
    disabled: bool = False


def _read_doc(path: Path) -> dict[str, Any]:
    if path.suffix.lower() == ".toml":
        raise ConfigError(
            f"{path} is TOML; this prototype reads JSON MCP configs. "
            "Pass the server with --command/--arg instead."
        )
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ConfigError(f"cannot read MCP config {path}: {exc}") from exc
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise ConfigError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise ConfigError(f"{path} must contain a JSON object at the top level")
    return doc


def _expand(text: str, env: Mapping[str, str], workspace: str | None, where: str) -> str:
    def replace(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        if name == "workspaceFolder":
            if not workspace:
                raise ConfigError(f"{where}: ${{workspaceFolder}} is not set; pass --project-dir")
            return workspace
        if name == "userHome":
            return str(Path.home())
        if name in env:
            return env[name]
        raise ConfigError(f"{where}: environment variable {name} used in a placeholder is not set")

    return _PLACEHOLDER.sub(replace, text)


def _expand_value(value: Any, env: Mapping[str, str], workspace: str | None, where: str) -> Any:
    if isinstance(value, str):
        return _expand(value, env, workspace, where)
    if isinstance(value, list):
        return [_expand_value(item, env, workspace, where) for item in value]
    if isinstance(value, dict):
        return {
            str(key): _expand_value(item, env, workspace, f"{where}.{key}")
            for key, item in value.items()
        }
    return value


def _paths_equal(left: str, right: str) -> bool:
    try:
        return os.path.normcase(os.path.realpath(os.path.expanduser(left))) == os.path.normcase(
            os.path.realpath(os.path.expanduser(right))
        )
    except OSError:
        return False


def _iter_entries(doc: dict[str, Any], project_dir: str | None) -> list[tuple[str, Any]]:
    """Server entries from every supported shape, later layers overriding earlier names."""

    entries: list[tuple[str, Any]] = []
    for key in ("mcpServers", "servers", "mcp", "mcp_servers"):
        value = doc.get(key)
        if isinstance(value, dict):
            entries.extend((str(name), entry) for name, entry in value.items())
    projects = doc.get("projects")
    if isinstance(projects, dict):
        matched: list[tuple[str, Any]] = []
        others: list[tuple[str, Any]] = []
        for project_path, project in projects.items():
            if not isinstance(project, dict):
                continue
            servers = project.get("mcpServers")
            if not isinstance(servers, dict):
                continue
            target = matched if project_dir and _paths_equal(str(project_path), project_dir) else others
            target.extend((str(name), entry) for name, entry in servers.items())
        entries.extend(matched)
        entries.extend(others)
    bundle = doc.get("server")
    if isinstance(bundle, dict) and isinstance(bundle.get("mcp_config"), dict):
        mcp_config = bundle["mcp_config"]
        if isinstance(mcp_config.get("mcpServers"), dict):
            entries.extend((str(name), entry) for name, entry in mcp_config["mcpServers"].items())
        else:
            name = doc.get("name") if isinstance(doc.get("name"), str) else "server"
            entries.append((name, mcp_config))
    return entries


def _entry_to_spec(
    name: str,
    entry: Any,
    *,
    path: Path,
    base_env: Mapping[str, str],
    project_dir: str | None,
) -> ServerSpec:
    if not isinstance(entry, dict):
        raise ConfigError(f"{path}: server {name!r} must be a JSON object")
    workspace = project_dir or str(path.parent)
    disabled = entry.get("disabled") is True or entry.get("enabled") is False

    raw_type = entry.get("type") or entry.get("transport") or entry.get("transportType")
    transport_type = str(raw_type).lower() if raw_type is not None else ""
    has_url = bool(entry.get("url") or entry.get("serverUrl"))
    if transport_type in _REMOTE_TYPES or (has_url and not entry.get("command")):
        transport = "remote"
    elif transport_type and transport_type not in _LOCAL_TYPES:
        raise ConfigError(
            f"{path}: server {name!r} has unsupported transport {raw_type!r}; only stdio can be proxied"
        )
    else:
        transport = "stdio"

    command_value = entry.get("command")
    if command_value is None:
        command: list[str] = []
    elif isinstance(command_value, str):
        command = [command_value]
    elif isinstance(command_value, list) and all(isinstance(item, str) for item in command_value):
        command = list(command_value)
    else:
        raise ConfigError(f"{path}: server {name!r} command must be a string or an array of strings")

    args_value = entry.get("args") or []
    if not isinstance(args_value, list) or not all(isinstance(item, str) for item in args_value):
        raise ConfigError(f"{path}: server {name!r} args must be an array of strings")
    if command:
        command.extend(args_value)
    if transport == "stdio" and not command:
        raise ConfigError(f"{path}: server {name!r} has no command")

    raw_env = entry.get("env") or entry.get("environment") or {}
    if not isinstance(raw_env, dict):
        raise ConfigError(f"{path}: server {name!r} env must be an object")
    expanded_command: list[str] = []
    for index, part in enumerate(command):
        expanded_command.append(_expand(part, base_env, workspace, f"{name}.command[{index}]"))
    expanded_env: dict[str, str] = {}
    for key, value in raw_env.items():
        expanded = _expand_value(value, base_env, workspace, f"{name}.env.{key}")
        if expanded is None:
            expanded_env[str(key)] = ""
        elif isinstance(expanded, str):
            expanded_env[str(key)] = expanded
        else:
            expanded_env[str(key)] = json.dumps(expanded, ensure_ascii=False)
    cwd_value = entry.get("cwd") or entry.get("workingDirectory") or entry.get("working_directory")
    cwd: str | None = None
    if isinstance(cwd_value, str):
        cwd = _expand(cwd_value, base_env, workspace, f"{name}.cwd")
        if not os.path.isabs(cwd):
            cwd = str((path.parent / cwd).resolve())
    elif cwd_value is not None:
        raise ConfigError(f"{path}: server {name!r} cwd must be a string")
    return ServerSpec(
        name=name,
        command=expanded_command,
        env={**base_env, **expanded_env},
        cwd=cwd,
        transport=transport,
        source=str(path),
        disabled=disabled,
    )


def extract_servers(
    path: str | os.PathLike[str],
    *,
    project_dir: str | os.PathLike[str] | None = None,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, ServerSpec]:
    """Every server a config defines, keyed by name, with env values expanded."""

    config_path = Path(path).expanduser()
    if not config_path.is_file():
        raise ConfigError(f"MCP config not found: {config_path}")
    doc = _read_doc(config_path)
    environment = dict(base_env if base_env is not None else os.environ)
    project = str(Path(project_dir).expanduser().resolve()) if project_dir is not None else None
    servers: dict[str, ServerSpec] = {}
    for name, entry in _iter_entries(doc, project):
        servers[name] = _entry_to_spec(
            name, entry, path=config_path, base_env=environment, project_dir=project
        )
    if not servers:
        raise ConfigError(
            f"{config_path} defines no MCP servers (looked for mcpServers, servers, mcp, "
            "mcp_servers, projects.*.mcpServers and server.mcp_config)"
        )
    return servers


def select_server(
    servers: Mapping[str, ServerSpec], name: str | None
) -> ServerSpec:
    if name is not None:
        if name not in servers:
            available = ", ".join(sorted(servers)) or "(none)"
            raise ConfigError(f"server {name!r} not found in config; available: {available}")
        spec = servers[name]
    else:
        if len(servers) == 1:
            spec = next(iter(servers.values()))
        elif not servers:
            raise ConfigError("the config defines no MCP servers")
        else:
            available = ", ".join(sorted(servers))
            raise ConfigError(f"the config defines several servers ({available}); pass --server")
    if spec.disabled:
        raise ConfigError(f"server {spec.name!r} is disabled in the config")
    if spec.transport != "stdio":
        raise UnsupportedTransportError(
            f"server {spec.name!r} uses a remote transport ({spec.transport}); "
            "this prototype proxies stdio servers only"
        )
    return spec


def load_server(
    config_path: str | os.PathLike[str],
    server_name: str | None = None,
    *,
    project_dir: str | os.PathLike[str] | None = None,
    base_env: Mapping[str, str] | None = None,
) -> ServerSpec:
    servers = extract_servers(config_path, project_dir=project_dir, base_env=base_env)
    return select_server(servers, server_name)


def parse_env_pairs(pairs: list[str] | None) -> dict[str, str]:
    """Parse repeated ``--env KEY=VALUE`` options."""

    result: dict[str, str] = {}
    for pair in pairs or []:
        if "=" not in pair:
            raise ConfigError(f"--env expects KEY=VALUE, got {pair!r}")
        key, value = pair.split("=", 1)
        key = key.strip()
        if not key:
            raise ConfigError(f"--env expects KEY=VALUE with a name, got {pair!r}")
        result[key] = value
    return result


def build_command_spec(
    program: str,
    args: list[str] | None = None,
    *,
    env_overrides: Mapping[str, str] | None = None,
    cwd: str | None = None,
    name: str | None = None,
    base_env: Mapping[str, str] | None = None,
) -> ServerSpec:
    """A server given directly with ``--command`` / ``--arg`` instead of a config."""

    if not program:
        raise ConfigError("--command needs a program")
    environment = dict(base_env if base_env is not None else os.environ)
    environment.update(env_overrides or {})
    resolved_cwd = None
    if cwd:
        resolved_cwd = str(Path(cwd).expanduser().resolve())
    return ServerSpec(
        name=name or Path(program).name or "server",
        command=[program, *(args or [])],
        env=environment,
        cwd=resolved_cwd,
        transport="stdio",
        source="command line",
    )
