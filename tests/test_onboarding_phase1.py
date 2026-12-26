"""Focused tests for Zero-Friction Onboarding Phase 1.

Covers preset grant bundles, ``dna grant add --preset`` behavior, the built-in
client config registry, custom client persistence, and safe JSON config
merge/remove helpers.
"""

import json
import re
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from projectdna import cli_connect
from projectdna.cli import app
from projectdna.db.connection import get_ro_connection, get_rw_connection
from projectdna.db.repository import ProjectRepository
from projectdna.db.schema import init_schema
from projectdna.security import (
    GRANT_PRESETS,
    Permission,
    RedactionPolicy,
    expand_grant_preset,
    expand_preset,
    get_preset,
    list_grants,
)
from projectdna.service.daemon import ProjectDNAService

runner = CliRunner()


def _combined_output(result) -> str:
    stderr = getattr(result, "stderr", "") or ""
    return (result.stdout or "") + stderr


# ---------------------------------------------------------------------------
# Preset definitions and expansion
# ---------------------------------------------------------------------------


def test_grant_presets_define_expected_permissions_and_redaction():
    readonly = get_preset("readonly")
    assert readonly.permissions == (
        Permission.PROJECT_DISCOVERY,
        Permission.PROJECT_STATUS,
        Permission.CODE_SEARCH,
        Permission.SYMBOL_SEARCH,
        Permission.FILE_CONTEXT,
    )
    assert readonly.default_redaction == RedactionPolicy.REDACT

    search_only = get_preset("search-only")
    assert search_only.permissions == (
        Permission.PROJECT_DISCOVERY,
        Permission.PROJECT_STATUS,
        Permission.CODE_SEARCH,
        Permission.SYMBOL_SEARCH,
    )
    assert search_only.default_redaction == RedactionPolicy.REDACT
    assert set(GRANT_PRESETS) == {"readonly", "search-only"}


def test_expand_preset_returns_permission_tuples_and_honors_override():
    readonly_expanded = expand_preset("readonly")
    assert readonly_expanded == [
        (Permission.PROJECT_DISCOVERY, RedactionPolicy.REDACT),
        (Permission.PROJECT_STATUS, RedactionPolicy.REDACT),
        (Permission.CODE_SEARCH, RedactionPolicy.REDACT),
        (Permission.SYMBOL_SEARCH, RedactionPolicy.REDACT),
        (Permission.FILE_CONTEXT, RedactionPolicy.REDACT),
    ]
    # Descriptive alias behaves identically and supports case/whitespace.
    assert expand_grant_preset(" Search-Only ") == [
        (Permission.PROJECT_DISCOVERY, RedactionPolicy.REDACT),
        (Permission.PROJECT_STATUS, RedactionPolicy.REDACT),
        (Permission.CODE_SEARCH, RedactionPolicy.REDACT),
        (Permission.SYMBOL_SEARCH, RedactionPolicy.REDACT),
    ]
    assert expand_preset("search-only", redaction_policy="block") == [
        (Permission.PROJECT_DISCOVERY, RedactionPolicy.BLOCK),
        (Permission.PROJECT_STATUS, RedactionPolicy.BLOCK),
        (Permission.CODE_SEARCH, RedactionPolicy.BLOCK),
        (Permission.SYMBOL_SEARCH, RedactionPolicy.BLOCK),
    ]

    with pytest.raises(ValueError, match="Unknown preset"):
        expand_preset("does-not-exist")
    with pytest.raises(ValueError, match="Unknown redaction"):
        expand_preset("readonly", redaction_policy="nope")


# ---------------------------------------------------------------------------
# CLI --preset behavior
# ---------------------------------------------------------------------------


def test_cli_grant_add_preset_expands_to_ipc_grant_creates(monkeypatch):
    calls = {"ensure": 0, "ipc": []}
    next_id = {"value": 10}

    def fake_ensure():
        calls["ensure"] += 1

    def fake_send(action, payload=None, **_kwargs):
        assert action == "grant.create"
        next_id["value"] += 1
        calls["ipc"].append((action, payload))
        return {
            "id": next_id["value"],
            "client_id": payload["client_id"],
            "project_id": 3,
            "permission": payload["permission"],
            "path_pattern": payload.get("path_pattern"),
            "destination": payload.get("destination"),
            "redaction_policy": payload["redaction_policy"],
            "expires_at": payload.get("expires_at"),
        }

    def forbidden_db(*_args, **_kwargs):
        raise AssertionError("grant writes must not open the database directly")

    monkeypatch.setattr("projectdna.cli.ensure_service_running", fake_ensure)
    monkeypatch.setattr("projectdna.cli.send_ipc_request", fake_send)
    monkeypatch.setattr("projectdna.cli.get_ro_connection", forbidden_db)

    result = runner.invoke(
        app,
        [
            "grant",
            "add",
            "--client",
            "1",
            "--project",
            "my-proj",
            "--preset",
            "readonly",
        ],
    )
    assert result.exit_code == 0, _combined_output(result)
    assert result.stdout.count("Grant created") == 5
    for permission in (
        "PROJECT_DISCOVERY",
        "PROJECT_STATUS",
        "CODE_SEARCH",
        "SYMBOL_SEARCH",
        "FILE_CONTEXT",
    ):
        assert permission in result.stdout
    assert calls["ensure"] == 5
    assert [payload["permission"] for _, payload in calls["ipc"]] == [
        "PROJECT_DISCOVERY",
        "PROJECT_STATUS",
        "CODE_SEARCH",
        "SYMBOL_SEARCH",
        "FILE_CONTEXT",
    ]
    for _, payload in calls["ipc"]:
        assert payload == {
            "client_id": 1,
            "permission": payload["permission"],
            "redaction_policy": "redact",
            "project": "my-proj",
        }


def test_cli_grant_add_preset_supports_explicit_redaction_and_scope(monkeypatch):
    captured = []

    def fake_ensure():
        return None

    def fake_send(action, payload=None, **_kwargs):
        captured.append(payload)
        return {
            "id": len(captured),
            "client_id": payload["client_id"],
            "project_id": 3,
            "permission": payload["permission"],
            "path_pattern": payload.get("path_pattern"),
            "destination": payload.get("destination"),
            "redaction_policy": payload["redaction_policy"],
            "expires_at": payload.get("expires_at"),
        }

    monkeypatch.setattr("projectdna.cli.ensure_service_running", fake_ensure)
    monkeypatch.setattr("projectdna.cli.send_ipc_request", fake_send)

    result = runner.invoke(
        app,
        [
            "grant",
            "add",
            "--client",
            "2",
            "--preset",
            "search-only",
            "--project",
            "proj",
            "--path",
            "src/**",
            "--redaction",
            "block",
            "--expires",
            "2035-01-01T00:00:00Z",
        ],
    )
    assert result.exit_code == 0, _combined_output(result)
    assert len(captured) == 4
    for payload in captured:
        assert payload["redaction_policy"] == "block"
        assert payload["path_pattern"] == "src/**"
        assert payload["project"] == "proj"
        assert payload["expires_at"] == "2035-01-01T00:00:00Z"


def test_cli_grant_add_rejects_preset_and_permission_together(monkeypatch):
    def forbidden_ipc(*_args, **_kwargs):
        raise AssertionError("IPC must not be called for invalid CLI input")

    monkeypatch.setattr("projectdna.cli.ensure_service_running", forbidden_ipc)
    monkeypatch.setattr("projectdna.cli.send_ipc_request", forbidden_ipc)

    result = runner.invoke(
        app,
        [
            "grant",
            "add",
            "--client",
            "1",
            "--permission",
            "CODE_SEARCH",
            "--preset",
            "readonly",
        ],
    )
    assert result.exit_code == 1
    output = _combined_output(result)
    assert "--preset" in output and "--permission" in output
    assert "Cannot use" in output


def test_cli_grant_add_requires_permission_or_preset_and_validates_preset(monkeypatch):
    def forbidden_ipc(*_args, **_kwargs):
        raise AssertionError("IPC must not be called for invalid CLI input")

    monkeypatch.setattr("projectdna.cli.ensure_service_running", forbidden_ipc)
    monkeypatch.setattr("projectdna.cli.send_ipc_request", forbidden_ipc)

    missing = runner.invoke(app, ["grant", "add", "--client", "1"])
    assert missing.exit_code == 1
    assert "Provide either --permission or --preset" in _combined_output(missing)

    unknown = runner.invoke(
        app, ["grant", "add", "--client", "1", "--preset", "unknown"]
    )
    assert unknown.exit_code == 1
    output = _combined_output(unknown)
    assert "Unknown preset" in output
    assert "readonly" in output


def test_cli_grant_add_permission_remains_backward_compatible(monkeypatch):
    captured = []

    def fake_ensure():
        return None

    def fake_send(action, payload=None, **_kwargs):
        captured.append(payload)
        return {
            "id": 99,
            "client_id": payload["client_id"],
            "project_id": None,
            "permission": payload["permission"],
            "path_pattern": None,
            "destination": None,
            "redaction_policy": payload["redaction_policy"],
            "expires_at": None,
        }

    monkeypatch.setattr("projectdna.cli.ensure_service_running", fake_ensure)
    monkeypatch.setattr("projectdna.cli.send_ipc_request", fake_send)

    default = runner.invoke(
        app,
        [
            "grant",
            "add",
            "--client",
            "1",
            "--permission",
            "CODE_SEARCH",
        ],
    )
    assert default.exit_code == 0, _combined_output(default)
    assert captured[-1]["redaction_policy"] == "block"

    explicit = runner.invoke(
        app,
        [
            "grant",
            "add",
            "--client",
            "1",
            "--permission",
            "CODE_SEARCH",
            "--redaction",
            "allow",
        ],
    )
    assert explicit.exit_code == 0, _combined_output(explicit)
    assert captured[-1]["redaction_policy"] == "allow"


def test_cli_grant_add_preset_end_to_end_with_running_service(
    monkeypatch, tmp_path: Path
):
    data_dir = tmp_path / "preset_service_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    conn = get_rw_connection(data_dir / "dna.db")
    init_schema(conn)
    try:
        ProjectRepository.create_project(
            conn, "PresetProject", (tmp_path / "preset_project").as_posix()
        )
    finally:
        conn.close()

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)
    try:
        added = runner.invoke(app, ["client", "add", "preset-client"])
        assert added.exit_code == 0, _combined_output(added)
        client_match = re.search(r"ID:\s*(\d+)", added.stdout)
        assert client_match is not None
        client_id = int(client_match.group(1))

        added_grants = runner.invoke(
            app,
            [
                "grant",
                "add",
                "--client",
                str(client_id),
                "--project",
                "PresetProject",
                "--preset",
                "readonly",
            ],
        )
        assert added_grants.exit_code == 0, _combined_output(added_grants)
        assert added_grants.stdout.count("Grant created") == 5
        assert "FILE_CONTEXT" in added_grants.stdout

        ro_conn = get_ro_connection(data_dir / "dna.db")
        try:
            grants = list_grants(ro_conn, client_id=client_id)
        finally:
            ro_conn.close()
        assert len(grants) == 5
        assert {grant.permission for grant in grants} == {
            "PROJECT_DISCOVERY",
            "PROJECT_STATUS",
            "CODE_SEARCH",
            "SYMBOL_SEARCH",
            "FILE_CONTEXT",
        }
        assert all(grant.redaction_policy == "redact" for grant in grants)
        assert all(grant.project_id is not None for grant in grants)
    finally:
        service.stop()


# ---------------------------------------------------------------------------
# Built-in client config registry
# ---------------------------------------------------------------------------


def test_builtin_registry_paths_by_platform(tmp_path: Path):
    home = tmp_path / "home"
    windows = cli_connect.get_builtin_clients(
        platform="win32",
        home=home,
        env={"APPDATA": str(tmp_path / "AppData" / "Roaming")},
    )
    assert windows["agy"] == home / ".gemini" / "config" / "mcp_config.json"
    assert windows["gemini"] == home / ".gemini" / "settings.json"
    assert windows["claude"] == (
        tmp_path
        / "AppData"
        / "Roaming"
        / "Claude"
        / "claude_desktop_config.json"
    )
    assert windows["opencode"] == home / ".config" / "opencode" / "opencode.json"

    macos = cli_connect.get_builtin_clients(
        platform="darwin", home=home, env={}
    )
    assert macos["claude"] == (
        home
        / "Library"
        / "Application Support"
        / "Claude"
        / "claude_desktop_config.json"
    )
    assert macos["agy"] == windows["agy"]
    assert macos["gemini"] == windows["gemini"]
    assert macos["opencode"] == windows["opencode"]

    linux = cli_connect.get_builtin_clients(
        platform="linux", home=home, env={}
    )
    assert linux["claude"] == (
        home / ".config" / "Claude" / "claude_desktop_config.json"
    )
    assert linux["opencode"] == home / ".config" / "opencode" / "opencode.json"


def test_builtin_path_lookup_and_manual_override(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path / "data"))

    agy = cli_connect.resolve_client_config_path(
        "agy", home=tmp_path / "home", platform="linux", env={}
    )
    assert agy == tmp_path / "home" / ".gemini" / "config" / "mcp_config.json"

    override = tmp_path / "override" / "custom-config.json"
    resolved = cli_connect.resolve_client_config_path(
        "not-a-builtin",
        config_path=override,
        data_dir=tmp_path / "data",
    )
    assert resolved == override

    with pytest.raises(cli_connect.UnknownClientError):
        cli_connect.resolve_client_config_path(
            "missing-client",
            home=tmp_path / "home",
            platform="linux",
            env={},
            data_dir=tmp_path / "data",
        )


def test_custom_client_persistence_and_resolution(monkeypatch, tmp_path: Path):
    data_dir = tmp_path / "data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))

    custom_path = tmp_path / "my-client" / "config.json"
    returned = cli_connect.register_custom_client("MyTool", custom_path)
    assert returned == custom_path

    registry_path = data_dir / "custom_clients.json"
    assert registry_path.exists()
    persisted = json.loads(registry_path.read_text(encoding="utf-8"))
    assert persisted == {"mytool": str(custom_path)}

    loaded = cli_connect.load_custom_clients()
    assert loaded == {"mytool": custom_path}
    assert (
        cli_connect.resolve_client_config_path("mytool", data_dir=data_dir)
        == custom_path
    )

    # Existing aliases are preserved when adding another one.
    second_path = tmp_path / "second" / "settings.json"
    cli_connect.register_custom_client("second-tool", second_path, data_dir=data_dir)
    assert cli_connect.load_custom_clients(data_dir) == {
        "mytool": custom_path,
        "second-tool": second_path,
    }

    with pytest.raises(ValueError, match="built-in"):
        cli_connect.register_custom_client("claude", custom_path, data_dir=data_dir)

    assert cli_connect.unregister_custom_client("MYTOOL", data_dir=data_dir) is True
    assert cli_connect.unregister_custom_client("mytool", data_dir=data_dir) is False
    assert cli_connect.load_custom_clients(data_dir) == {
        "second-tool": second_path
    }


# ---------------------------------------------------------------------------
# Safe JSON config helpers
# ---------------------------------------------------------------------------


def test_read_json_file_handles_missing_empty_and_whitespace(tmp_path: Path):
    missing = tmp_path / "missing.json"
    assert cli_connect.read_json_file(missing) == {}

    zero_byte = tmp_path / "zero.json"
    zero_byte.write_bytes(b"")
    assert cli_connect.read_json_file(zero_byte) == {}

    whitespace = tmp_path / "whitespace.json"
    whitespace.write_text(" \n\t\r\n", encoding="utf-8")
    assert cli_connect.read_json_file(whitespace) == {}

    invalid = tmp_path / "invalid.json"
    invalid.write_text("{not json", encoding="utf-8")
    with pytest.raises(cli_connect.ClientConfigError, match="Invalid JSON"):
        cli_connect.read_json_file(invalid)

    non_object = tmp_path / "array.json"
    non_object.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(cli_connect.ClientConfigError, match="JSON object"):
        cli_connect.read_json_file(non_object)


def test_server_entry_and_json_snippet(tmp_path: Path):
    entry = cli_connect.build_server_entry("secret-token")
    assert entry == {
        "command": sys.executable,
        "args": ["-m", "projectdna.cli", "serve"],
        "env": {"PROJECTDNA_CLIENT_TOKEN": "secret-token"},
    }

    snippet = json.loads(cli_connect.render_json_snippet("secret-token"))
    assert snippet == {
        "mcpServers": {"projectdna": entry},
    }
    placeholder_snippet = json.loads(cli_connect.render_json_snippet())
    assert (
        placeholder_snippet["mcpServers"]["projectdna"]["env"][
            "PROJECTDNA_CLIENT_TOKEN"
        ]
        == cli_connect.TOKEN_PLACEHOLDER
    )


def test_merge_and_remove_preserve_existing_servers_and_create_parents(
    tmp_path: Path,
):
    config_path = tmp_path / "new" / "nested" / "mcp_config.json"
    entry = cli_connect.build_server_entry("token-1")

    merged = cli_connect.merge_server_into_file(config_path, entry)
    assert config_path.exists()
    assert merged == {"mcpServers": {"projectdna": entry}}
    assert json.loads(config_path.read_text(encoding="utf-8")) == merged

    # Existing servers and unrelated top-level keys must be preserved.
    config_path.write_text(
        json.dumps(
            {
                "theme": "dark",
                "mcpServers": {
                    "other-server": {"command": "other", "args": ["run"]},
                    "projectdna": {
                        "command": "old",
                        "args": [],
                        "env": {"PROJECTDNA_CLIENT_TOKEN": "old-token"},
                    },
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    updated_entry = cli_connect.build_server_entry("token-2")
    merged_again = cli_connect.merge_server_into_file(config_path, updated_entry)
    assert merged_again["theme"] == "dark"
    assert merged_again["mcpServers"]["other-server"] == {
        "command": "other",
        "args": ["run"],
    }
    assert merged_again["mcpServers"]["projectdna"] == updated_entry

    # Removing only touches mcpServers.projectdna.
    remaining = cli_connect.remove_server_from_file(config_path)
    assert remaining == {
        "theme": "dark",
        "mcpServers": {"other-server": {"command": "other", "args": ["run"]}},
    }
    assert json.loads(config_path.read_text(encoding="utf-8")) == remaining

    # Removing when the entry is already absent leaves other servers intact.
    assert cli_connect.remove_server_from_file(config_path) == remaining

    # 0-byte and missing files are safe for merge/remove.
    zero_path = tmp_path / "zero-client.json"
    zero_path.write_bytes(b"")
    zero_merged = cli_connect.merge_server_into_file(zero_path, entry)
    assert zero_merged == {"mcpServers": {"projectdna": entry}}

    zero_path.write_bytes(b"")
    assert cli_connect.remove_server_from_file(zero_path) == {}
    assert zero_path.read_bytes() == b""

    missing_remove = tmp_path / "does-not-exist.json"
    assert cli_connect.remove_server_from_file(missing_remove) == {}
    assert not missing_remove.exists()


def test_merge_rejects_non_object_mcp_servers_without_overwriting(tmp_path: Path):
    config_path = tmp_path / "broken.json"
    original = {"mcpServers": ["not", "an", "object"]}
    config_path.write_text(json.dumps(original), encoding="utf-8")

    with pytest.raises(cli_connect.ClientConfigError, match="mcpServers"):
        cli_connect.merge_server_into_file(
            config_path, cli_connect.build_server_entry("token")
        )
    assert json.loads(config_path.read_text(encoding="utf-8")) == original
