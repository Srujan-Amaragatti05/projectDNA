"""Focused tests for Zero-Friction Onboarding Phase 2.

Covers single-command `dna connect` / `dna disconnect`, custom client alias
registration/reuse, `--print-json`, safe config mutation, and stale service
state cleanup.
"""

import json
import os
import sqlite3
import sys
from pathlib import Path

from typer.testing import CliRunner

from projectdna import cli_connect
from projectdna.cli import app
from projectdna.db.connection import get_ro_connection
from projectdna.db.repository import ProjectRepository, normalize_path
from projectdna.security import hash_client_token, list_clients, list_grants
from projectdna.service.daemon import ProjectDNAService
from projectdna.service.manager import cleanup_stale_service_state

runner = CliRunner()


def _combined_output(result) -> str:
    stderr = getattr(result, "stderr", "") or ""
    return (result.stdout or "") + stderr


def _make_project(tmp_path: Path) -> Path:
    project_dir = tmp_path / "sample_project"
    project_dir.mkdir()
    (project_dir / "app.py").write_text(
        "def greet():\n    return 'hello'\n", encoding="utf-8"
    )
    return project_dir


def test_dna_connect_end_to_end_creates_client_grants_and_config(
    monkeypatch, tmp_path: Path
):
    data_dir = tmp_path / "connect_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    project_dir = _make_project(tmp_path)
    config_path = tmp_path / "client_configs" / "nested" / "claude.json"

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)
    try:
        result = runner.invoke(
            app,
            [
                "connect",
                "claude",
                str(project_dir),
                "--config-path",
                str(config_path),
            ],
        )
        assert result.exit_code == 0, _combined_output(result)
        combined = _combined_output(result)
        assert "/mcp" in combined
        assert "readonly" in combined

        assert config_path.exists()
        config = json.loads(config_path.read_text(encoding="utf-8"))
        entry = config["mcpServers"]["projectdna"]
        assert entry["command"] == sys.executable
        assert entry["args"] == ["-m", "projectdna.cli", "serve"]
        token = entry["env"]["PROJECTDNA_CLIENT_TOKEN"]
        assert isinstance(token, str) and token

        # The one-time plaintext token must live only in the config file.
        assert token not in result.stdout
        assert token not in combined

        db_path = data_dir / "dna.db"
        raw_conn = sqlite3.connect(str(db_path))
        raw_conn.row_factory = sqlite3.Row
        try:
            row = raw_conn.execute(
                "SELECT id, name, token_hash FROM clients WHERE name = ? ORDER BY id DESC LIMIT 1",
                ("claude",),
            ).fetchone()
        finally:
            raw_conn.close()
        assert row is not None
        assert row["token_hash"] == hash_client_token(token)
        client_id = int(row["id"])

        ro_conn = get_ro_connection(db_path)
        try:
            projects = ProjectRepository.list_projects(ro_conn)
            project = next(
                p for p in projects if p.root_path == normalize_path(str(project_dir))
            )
            grants = list_grants(ro_conn, client_id=client_id)
        finally:
            ro_conn.close()

        assert {grant.permission for grant in grants} == {
            "PROJECT_DISCOVERY",
            "PROJECT_STATUS",
            "CODE_SEARCH",
            "SYMBOL_SEARCH",
            "FILE_CONTEXT",
        }
        assert all(grant.redaction_policy == "redact" for grant in grants)
        assert all(grant.project_id == project.id for grant in grants)
    finally:
        service.stop()


def test_dna_connect_manual_override_and_register_client_reuse(
    monkeypatch, tmp_path: Path
):
    data_dir = tmp_path / "register_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    project_dir = _make_project(tmp_path)

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)
    try:
        # Manual override works even for a client name not in any registry.
        override_path = tmp_path / "override" / "config.json"
        override = runner.invoke(
            app,
            [
                "connect",
                "unregistered-tool",
                str(project_dir),
                "--config-path",
                str(override_path),
                "--preset",
                "search-only",
            ],
        )
        assert override.exit_code == 0, _combined_output(override)
        assert "mcpServers" in json.loads(override_path.read_text(encoding="utf-8"))
        assert not (data_dir / "custom_clients.json").exists()

        # Register a custom alias while connecting, then reuse it without --config-path.
        custom_path = tmp_path / "custom_tool" / "mcp.json"
        first = runner.invoke(
            app,
            [
                "connect",
                "my-custom-tool",
                str(project_dir),
                "--config-path",
                str(custom_path),
                "--register-client",
            ],
        )
        assert first.exit_code == 0, _combined_output(first)
        assert "saved as custom client" in first.stdout
        custom_registry = data_dir / "custom_clients.json"
        assert custom_registry.exists()
        persisted = json.loads(custom_registry.read_text(encoding="utf-8"))
        assert persisted == {"my-custom-tool": str(custom_path)}

        # Registering requires --config-path.
        missing_path = runner.invoke(
            app,
            ["connect", "another-tool", str(project_dir), "--register-client"],
        )
        assert missing_path.exit_code == 1
        assert "--config-path" in _combined_output(missing_path)

        # Reuse persisted alias without supplying --config-path.
        custom_path.write_text(
            json.dumps({"mcpServers": {"other": {"command": "other"}}}),
            encoding="utf-8",
        )
        reused = runner.invoke(
            app,
            ["connect", "my-custom-tool", str(project_dir)],
        )
        assert reused.exit_code == 0, _combined_output(reused)
        reused_config = json.loads(custom_path.read_text(encoding="utf-8"))
        assert reused_config["mcpServers"]["other"] == {"command": "other"}
        assert "projectdna" in reused_config["mcpServers"]

        # Disconnect also reuses the persisted alias path.
        disconnected = runner.invoke(app, ["disconnect", "my-custom-tool"])
        assert disconnected.exit_code == 0, _combined_output(disconnected)
        final_config = json.loads(custom_path.read_text(encoding="utf-8"))
        assert final_config["mcpServers"] == {"other": {"command": "other"}}
    finally:
        service.stop()


def test_dna_connect_print_json_does_not_touch_config_file(
    monkeypatch, tmp_path: Path
):
    data_dir = tmp_path / "print_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    project_dir = _make_project(tmp_path)
    config_path = tmp_path / "untouched" / "config.json"

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)
    try:
        result = runner.invoke(
            app,
            [
                "connect",
                "claude",
                str(project_dir),
                "--config-path",
                str(config_path),
                "--print-json",
            ],
        )
        assert result.exit_code == 0, _combined_output(result)
        assert not config_path.exists()
        assert not config_path.parent.exists()

        # stdout must be a ready-to-paste JSON snippet with a placeholder token.
        snippet = json.loads(result.stdout)
        entry = snippet["mcpServers"]["projectdna"]
        assert entry["command"] == sys.executable
        assert entry["args"] == ["-m", "projectdna.cli", "serve"]
        assert (
            entry["env"]["PROJECTDNA_CLIENT_TOKEN"]
            == cli_connect.TOKEN_PLACEHOLDER
        )
        combined = _combined_output(result)
        assert "Token omitted" in combined
        assert "/mcp" in combined

        # Backend onboarding still happened through the service.
        ro_conn = get_ro_connection(data_dir / "dna.db")
        try:
            clients = [c for c in list_clients(ro_conn) if c.name == "claude"]
            assert clients
            grants = list_grants(ro_conn, client_id=clients[-1].id)
        finally:
            ro_conn.close()
        assert len(grants) == 5

        conflict = runner.invoke(
            app,
            [
                "connect",
                "claude",
                str(project_dir),
                "--config-path",
                str(config_path),
                "--print-json",
                "--register-client",
            ],
        )
        assert conflict.exit_code == 1
        assert "cannot be combined" in _combined_output(conflict)
    finally:
        service.stop()


def test_dna_disconnect_revokes_client_and_preserves_other_servers(
    monkeypatch, tmp_path: Path
):
    data_dir = tmp_path / "disconnect_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    project_dir = _make_project(tmp_path)
    config_path = tmp_path / "disconnect_config.json"
    original = {
        "theme": "dark",
        "mcpServers": {
            "other-server": {"command": "other", "args": ["run"]},
        },
    }
    config_path.write_text(json.dumps(original, indent=2), encoding="utf-8")

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)
    try:
        connected = runner.invoke(
            app,
            [
                "connect",
                "claude",
                str(project_dir),
                "--config-path",
                str(config_path),
            ],
        )
        assert connected.exit_code == 0, _combined_output(connected)
        connected_config = json.loads(config_path.read_text(encoding="utf-8"))
        assert set(connected_config["mcpServers"]) == {
            "other-server",
            "projectdna",
        }

        disconnected = runner.invoke(
            app,
            ["disconnect", "claude", "--config-path", str(config_path)],
        )
        assert disconnected.exit_code == 0, _combined_output(disconnected)
        assert "Client revoked" in disconnected.stdout
        assert "Removed ProjectDNA MCP entry" in disconnected.stdout

        remaining = json.loads(config_path.read_text(encoding="utf-8"))
        assert remaining == original

        ro_conn = get_ro_connection(data_dir / "dna.db")
        try:
            clients = [c for c in list_clients(ro_conn) if c.name == "claude"]
        finally:
            ro_conn.close()
        assert len(clients) == 1
        assert clients[0].enabled is False
        assert clients[0].revoked_at is not None

        # Second disconnect is clean and reports already revoked.
        again = runner.invoke(
            app,
            ["disconnect", "claude", "--config-path", str(config_path)],
        )
        assert again.exit_code == 0, _combined_output(again)
        assert "already revoked" in again.stdout

        # Unknown client is reported cleanly and does not disturb other servers.
        missing = runner.invoke(
            app,
            ["disconnect", "ghost", "--config-path", str(config_path)],
        )
        assert missing.exit_code == 1
        assert "Client not found" in _combined_output(missing)
        assert json.loads(config_path.read_text(encoding="utf-8")) == original
    finally:
        service.stop()


def test_dna_connect_cleans_stale_service_state_before_starting(
    monkeypatch, tmp_path: Path
):
    data_dir = tmp_path / "stale_data"
    data_dir.mkdir()
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    project_dir = _make_project(tmp_path)
    config_path = tmp_path / "stale_config.json"
    state_path = data_dir / "service.json"

    # A live PID must never cause the state file to be removed.
    state_path.write_text(
        json.dumps(
            {
                "host": "127.0.0.1",
                "port": 50000,
                "token": "live-token",
                "pid": os.getpid(),
            }
        ),
        encoding="utf-8",
    )
    assert cleanup_stale_service_state() is False
    assert state_path.exists()

    # A dead PID is cleaned before ensure_service_running is called.
    state_path.write_text(
        json.dumps(
            {
                "host": "127.0.0.1",
                "port": 59999,
                "token": "stale-token",
                "pid": 999999999,
            }
        ),
        encoding="utf-8",
    )

    observed = {"state_exists_at_ensure": None, "actions": []}

    def fake_ensure():
        observed["state_exists_at_ensure"] = state_path.exists()

    def fake_send(action, payload=None, **_kwargs):
        observed["actions"].append(action)
        if action == "add_project":
            return {"project_id": 5, "name": "stale_project", "root_path": str(project_dir), "indexing": {}}
        if action == "client.create":
            return {"client_id": 9, "name": payload["name"], "token": "super-secret-token"}
        if action == "grant.create":
            return {
                "id": len(observed["actions"]),
                "client_id": payload["client_id"],
                "project_id": payload.get("project_id"),
                "permission": payload["permission"],
                "path_pattern": None,
                "destination": None,
                "redaction_policy": payload["redaction_policy"],
                "expires_at": None,
            }
        raise AssertionError(f"unexpected action: {action}")

    monkeypatch.setattr("projectdna.cli.ensure_service_running", fake_ensure)
    monkeypatch.setattr("projectdna.cli.send_ipc_request", fake_send)

    result = runner.invoke(
        app,
        [
            "connect",
            "claude",
            str(project_dir),
            "--config-path",
            str(config_path),
        ],
    )
    assert result.exit_code == 0, _combined_output(result)
    assert observed["state_exists_at_ensure"] is False
    assert not state_path.exists()
    assert observed["actions"] == (
        ["add_project", "client.create"]
        + ["grant.create"] * 5
    )
    assert "super-secret-token" not in result.stdout
    config = json.loads(config_path.read_text(encoding="utf-8"))
    assert (
        config["mcpServers"]["projectdna"]["env"]["PROJECTDNA_CLIENT_TOKEN"]
        == "super-secret-token"
    )
