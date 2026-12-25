"""Reading MCP server configs and building a server spec."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kalascan_gateway.config import (
    ConfigError,
    UnsupportedTransportError,
    build_command_spec,
    extract_servers,
    load_server,
    parse_env_pairs,
    select_server,
)


def write(path: Path, data: object) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_mcp_json_mcp_servers_with_env_args_and_cwd(tmp_path: Path) -> None:
    config = write(
        tmp_path / ".mcp.json",
        {
            "mcpServers": {
                "flare": {
                    "command": "ssh",
                    "args": ["-i", "key", "vm", "python", "server.py"],
                    "env": {"FLARE_MCP_TIER": "execute", "EMPTY": None},
                    "cwd": "work",
                }
            }
        },
    )
    spec = load_server(config, base_env={"PATH": "/usr/bin", "HOME": "/home/x"})
    assert spec.name == "flare"
    assert spec.command == ["ssh", "-i", "key", "vm", "python", "server.py"]
    assert spec.transport == "stdio"
    assert spec.env["FLARE_MCP_TIER"] == "execute"
    assert spec.env["EMPTY"] == ""
    assert spec.env["PATH"] == "/usr/bin"
    assert spec.cwd == str((tmp_path / "work").resolve())
    assert spec.disabled is False


def test_placeholder_expansion_and_workspace(tmp_path: Path) -> None:
    config = write(
        tmp_path / "claude_desktop_config.json",
        {
            "mcpServers": {
                "demo": {
                    "command": "${env:PYTHON}",
                    "args": ["${workspaceFolder}/server.py", "--token=${TOKEN}"],
                    "env": {"TOKEN": "${TOKEN}"},
                }
            }
        },
    )
    spec = load_server(
        config,
        project_dir=tmp_path / "project",
        base_env={"PYTHON": "/usr/bin/python3", "TOKEN": "value-not-for-logs"},
    )
    assert spec.command == ["/usr/bin/python3", str(tmp_path / "project" / "server.py"), "--token=value-not-for-logs"]
    assert spec.env["TOKEN"] == "value-not-for-logs"


def test_undefined_placeholder_is_an_error(tmp_path: Path) -> None:
    config = write(
        tmp_path / ".mcp.json",
        {"mcpServers": {"demo": {"command": "python", "args": ["${MISSING_VAR}"]}}},
    )
    with pytest.raises(ConfigError, match="MISSING_VAR"):
        load_server(config, base_env={})


def test_vscode_servers_shape(tmp_path: Path) -> None:
    config = write(
        tmp_path / "mcp.json",
        {
            "servers": {
                "vm": {"type": "stdio", "command": "python", "args": ["server.py"], "env": {"A": "1"}},
                "remote": {"type": "http", "url": "https://example.invalid/mcp"},
            }
        },
    )
    servers = extract_servers(config, base_env={})
    assert servers["vm"].command == ["python", "server.py"]
    assert servers["remote"].transport == "remote"
    with pytest.raises(UnsupportedTransportError, match="remote transport"):
        select_server(servers, "remote")


def test_opencode_mcp_local_shape(tmp_path: Path) -> None:
    config = write(
        tmp_path / "opencode.json",
        {
            "mcp": {
                "tools": {
                    "type": "local",
                    "command": ["python", "server.py", "--mode", "safe"],
                    "environment": {"MODE": "safe"},
                }
            }
        },
    )
    spec = load_server(config, base_env={})
    assert spec.command == ["python", "server.py", "--mode", "safe"]
    assert spec.env["MODE"] == "safe"


def test_claude_projects_selection(tmp_path: Path) -> None:
    project_a = tmp_path / "a"
    project_b = tmp_path / "b"
    config = write(
        tmp_path / ".claude.json",
        {
            "mcpServers": {"top": {"command": "top-server"}},
            "projects": {
                str(project_a): {"mcpServers": {"a-server": {"command": "a"}}},
                str(project_b): {"mcpServers": {"b-server": {"command": "b"}}},
            },
        },
    )
    servers_a = extract_servers(config, project_dir=project_a, base_env={})
    assert set(servers_a) == {"top", "a-server", "b-server"}
    servers_b = extract_servers(config, project_dir=project_b, base_env={})
    assert "b-server" in servers_b
    # With several servers and no --server, selection is ambiguous.
    with pytest.raises(ConfigError, match="defines several servers"):
        load_server(config, project_dir=project_a, base_env={})
    spec = load_server(config, "a-server", project_dir=project_a, base_env={})
    assert spec.command == ["a"]


def test_mcp_bundle_manifest_server_config(tmp_path: Path) -> None:
    config = write(
        tmp_path / "bundle.json",
        {
            "name": "bundle-server",
            "server": {"mcp_config": {"mcpServers": {"b": {"command": "bundle-cmd", "args": ["x"]}}}},
        },
    )
    spec = load_server(config, base_env={})
    assert spec.name == "b"
    assert spec.command == ["bundle-cmd", "x"]

    single = write(
        tmp_path / "bundle2.json",
        {"name": "one", "server": {"mcp_config": {"command": "one-cmd"}}},
    )
    spec2 = load_server(single, base_env={})
    assert spec2.name == "one"
    assert spec2.command == ["one-cmd"]


def test_disabled_server_and_unknown_server(tmp_path: Path) -> None:
    config = write(
        tmp_path / ".mcp.json",
        {"mcpServers": {"off": {"command": "x", "disabled": True}, "on": {"command": "y"}}},
    )
    with pytest.raises(ConfigError, match="disabled"):
        load_server(config, "off", base_env={})
    with pytest.raises(ConfigError, match="not found") as excinfo:
        load_server(config, "missing", base_env={})
    assert "off" in str(excinfo.value) and "on" in str(excinfo.value)


def test_errors_for_unreadable_invalid_and_empty_configs(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_server(tmp_path / "nope.json", base_env={})
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(ConfigError, match="not valid JSON"):
        load_server(bad, base_env={})
    array = write(tmp_path / "array.json", [{"command": "x"}])
    with pytest.raises(ConfigError, match="JSON object"):
        load_server(array, base_env={})
    empty = write(tmp_path / "empty.json", {"something": "else"})
    with pytest.raises(ConfigError, match="no MCP servers"):
        load_server(empty, base_env={})
    missing_command = write(tmp_path / "nocmd.json", {"mcpServers": {"x": {"args": ["a"]}}})
    with pytest.raises(ConfigError, match="no command"):
        load_server(missing_command, base_env={})
    toml = tmp_path / "config.toml"
    toml.write_text("[mcp_servers.x]\ncommand = 'x'\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="TOML"):
        load_server(toml, base_env={})


def test_command_spec_and_env_pairs() -> None:
    spec = build_command_spec(
        "python3",
        ["server.py", "--x"],
        env_overrides={"A": "1"},
        cwd="/tmp",
        name="direct",
        base_env={"PATH": "/usr/bin"},
    )
    assert spec.name == "direct"
    assert spec.command == ["python3", "server.py", "--x"]
    assert spec.env == {"PATH": "/usr/bin", "A": "1"}
    assert spec.source == "command line"
    with pytest.raises(ConfigError, match="KEY=VALUE"):
        parse_env_pairs(["NOPE"])
    with pytest.raises(ConfigError, match="KEY=VALUE"):
        parse_env_pairs(["=value"])
    assert parse_env_pairs(["A=1", "B=x=y"]) == {"A": "1", "B": "x=y"}
    with pytest.raises(ConfigError, match="program"):
        build_command_spec("")
