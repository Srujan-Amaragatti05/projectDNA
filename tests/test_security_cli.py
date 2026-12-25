"""CLI tests for CEA Phase 3 security management commands."""

import re
import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from projectdna.cli import app
from projectdna.db.connection import get_rw_connection
from projectdna.db.repository import ProjectRepository
from projectdna.db.schema import init_schema
from projectdna.security import (
    Permission,
    create_client,
    create_grant,
    hash_client_token,
    record_audit_log,
    revoke_client,
    revoke_grant,
)
from projectdna.service.daemon import ProjectDNAService
from projectdna.service.ipc import ServiceUnavailableError

runner = CliRunner()


def _combined_output(result) -> str:
    stderr = getattr(result, "stderr", "") or ""
    return (result.stdout or "") + stderr


def _init_db(db_path: Path):
    conn = get_rw_connection(db_path)
    init_schema(conn)
    return conn


def _set_schema_version(db_path: Path, version: int):
    raw = sqlite3.connect(str(db_path))
    try:
        raw.execute(f"PRAGMA user_version = {int(version)}")
        raw.commit()
    finally:
        raw.close()


def test_cli_security_read_commands_handle_missing_database(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path / "no_db_here"))

    for args in (
        ["client", "list"],
        ["grant", "list"],
        ["audit"],
    ):
        result = runner.invoke(app, args)
        assert result.exit_code == 0
        assert "No ProjectDNA database found" in result.stdout


def test_cli_security_read_commands_handle_schema_version_error(
    monkeypatch, tmp_path: Path
):
    data_dir = tmp_path / "bad_schema_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    db_path = data_dir / "dna.db"
    conn = _init_db(db_path)
    conn.close()
    _set_schema_version(db_path, 999)

    for args in (
        ["client", "list"],
        ["grant", "list"],
        ["audit"],
    ):
        result = runner.invoke(app, args)
        assert result.exit_code == 1
        output = _combined_output(result)
        assert "schema version" in output.lower()


def test_cli_client_and_grant_list_and_audit_read_only(monkeypatch, tmp_path: Path):
    data_dir = tmp_path / "read_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    db_path = data_dir / "dna.db"
    conn = _init_db(db_path)
    try:
        project = ProjectRepository.create_project(
            conn, "CLIProject", (tmp_path / "cli_project").as_posix()
        )
        client_a = create_client(
            conn, "cli-reader", token="plain-token-never-print", notes="Alpha notes"
        )
        client_b = create_client(conn, "revoked-reader")
        revoke_client(conn, client_b.client_id)
        grant_a = create_grant(
            conn,
            client_id=client_a.client_id,
            permission=Permission.CODE_SEARCH,
            project_id=project.id,
            path_pattern="src/**",
            destination="local",
            redaction_policy="redact",
            expires_at="2035-01-01T00:00:00Z",
        )
        grant_b = create_grant(
            conn,
            client_id=client_b.client_id,
            permission=Permission.SYMBOL_SEARCH,
        )
        revoke_grant(conn, grant_b.id)

        raw = conn.execute(
            """
            INSERT INTO audit_logs (client_id, action, decision, reason, target_path)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                client_a.client_id,
                "LEGACY_ACTION",
                "deny",
                "denied",
                "token=ghp_abcdefghijklmnopqrstuvwxyz123456",
            ),
        )
        raw_id = int(raw.lastrowid)
        record_audit_log(
            conn,
            client_id=client_a.client_id,
            action="A_ONE",
            allowed=True,
            reason="allowed",
            project_id=project.id,
            target_path="src/a.py",
        )
        record_audit_log(
            conn,
            client_id=client_b.client_id,
            action="B_ONE",
            allowed=False,
            reason="no_matching_grant",
            target_path="src/b.py",
        )
        record_audit_log(
            conn,
            client_id=client_a.client_id,
            action="A_TWO",
            allowed=False,
            reason="path_restriction_violation",
            target_path="src/c.py",
        )
    finally:
        conn.close()

    # client list
    result = runner.invoke(app, ["client", "list"])
    assert result.exit_code == 0
    assert "cli-reader" in result.stdout
    assert "revoked-reader" in result.stdout
    assert "enabled" in result.stdout
    assert "revoked" in result.stdout
    assert "Alpha notes" in result.stdout
    assert "token_hash" not in result.stdout
    assert "sha256$" not in result.stdout
    assert "plain-token-never-print" not in result.stdout

    # grant list (all and filtered)
    result = runner.invoke(app, ["grant", "list"])
    assert result.exit_code == 0
    assert "CODE_SEARCH" in result.stdout
    assert "SYMBOL_SEARCH" in result.stdout
    assert "src/**" in result.stdout
    assert "redact" in result.stdout
    assert "2035-01-01T00:00:00Z" in result.stdout
    assert "active" in result.stdout
    assert "revoked" in result.stdout
    assert "token_hash" not in result.stdout

    result_filtered = runner.invoke(
        app, ["grant", "list", "--client", str(client_a.client_id)]
    )
    assert result_filtered.exit_code == 0
    assert "CODE_SEARCH" in result_filtered.stdout
    assert "SYMBOL_SEARCH" not in result_filtered.stdout
    assert str(grant_a.id) in result_filtered.stdout

    # audit default listing (newest-first) includes raw legacy row sanitized.
    result = runner.invoke(app, ["audit"])
    assert result.exit_code == 0
    assert "A_TWO" in result.stdout
    assert "B_ONE" in result.stdout
    assert "A_ONE" in result.stdout
    assert "LEGACY_ACTION" in result.stdout
    assert "[REDACTED:github_token]" in result.stdout
    assert "ghp_abcdefghijklmnopqrstuvwxyz123456" not in result.stdout
    assert str(raw_id) in result.stdout

    # audit limit returns only the newest N events.
    result_limited = runner.invoke(app, ["audit", "--limit", "2"])
    assert result_limited.exit_code == 0
    assert "A_TWO" in result_limited.stdout
    assert "B_ONE" in result_limited.stdout
    assert "A_ONE" not in result_limited.stdout
    assert "LEGACY_ACTION" not in result_limited.stdout

    # audit filter by client.
    result_client = runner.invoke(
        app, ["audit", "--client", str(client_a.client_id)]
    )
    assert result_client.exit_code == 0
    assert "A_TWO" in result_client.stdout
    assert "A_ONE" in result_client.stdout
    assert "B_ONE" not in result_client.stdout

    # invalid limits/flags fail cleanly.
    assert runner.invoke(app, ["audit", "--limit", "0"]).exit_code == 1
    assert (
        runner.invoke(app, ["audit", "--client", "0"]).exit_code == 1
    )
    assert (
        runner.invoke(app, ["grant", "list", "--client", "-3"]).exit_code == 1
    )


def test_cli_security_write_commands_route_only_through_service_ipc(monkeypatch):
    calls = {"ensure": 0, "ipc": []}

    def fake_ensure():
        calls["ensure"] += 1

    def fake_send(action, payload=None, **_kwargs):
        calls["ipc"].append((action, payload))
        if action == "client.create":
            return {"client_id": 7, "name": payload["name"], "token": "one-time-token"}
        if action == "client.revoke":
            return {
                "client_id": payload["client_id"],
                "revoked": True,
                "status": "revoked",
                "already_revoked": False,
            }
        if action == "grant.create":
            return {
                "id": 11,
                "client_id": payload["client_id"],
                "project_id": 3,
                "permission": payload["permission"],
                "path_pattern": payload.get("path_pattern"),
                "destination": payload.get("destination"),
                "redaction_policy": payload["redaction_policy"],
                "expires_at": payload.get("expires_at"),
            }
        if action == "grant.revoke":
            return {
                "grant_id": payload["grant_id"],
                "revoked": True,
                "status": "revoked",
                "already_revoked": False,
            }
        raise AssertionError(f"unexpected IPC action: {action}")

    def forbidden_direct_db(*_args, **_kwargs):
        raise AssertionError("write commands must not open the database directly")

    monkeypatch.setattr("projectdna.cli.ensure_service_running", fake_ensure)
    monkeypatch.setattr("projectdna.cli.send_ipc_request", fake_send)
    monkeypatch.setattr("projectdna.cli.get_ro_connection", forbidden_direct_db)

    result = runner.invoke(app, ["client", "add", "svc-client", "--notes", "note"])
    assert result.exit_code == 0
    assert "one-time-token" in result.stdout
    assert "shown only once" in result.stdout
    assert "token_hash" not in result.stdout

    result = runner.invoke(app, ["client", "revoke", "7"])
    assert result.exit_code == 0
    assert "Client revoked" in result.stdout

    result = runner.invoke(
        app,
        [
            "grant",
            "add",
            "--client",
            "7",
            "--permission",
            "CODE_SEARCH",
            "--project",
            "CLIProject",
            "--path",
            "src/**",
            "--destination",
            "local",
            "--redaction",
            "redact",
            "--expires",
            "2035-01-01T00:00:00Z",
        ],
    )
    assert result.exit_code == 0
    assert "Grant created" in result.stdout
    assert "11" in result.stdout
    assert "CODE_SEARCH" in result.stdout
    assert "src/**" in result.stdout
    assert "redact" in result.stdout

    result = runner.invoke(app, ["grant", "revoke", "11"])
    assert result.exit_code == 0
    assert "Grant revoked" in result.stdout

    assert calls["ensure"] == 4
    assert [action for action, _ in calls["ipc"]] == [
        "client.create",
        "client.revoke",
        "grant.create",
        "grant.revoke",
    ]
    assert calls["ipc"][0][1] == {"name": "svc-client", "notes": "note"}
    assert calls["ipc"][1][1] == {"client_id": 7}
    assert calls["ipc"][2][1] == {
        "client_id": 7,
        "permission": "CODE_SEARCH",
        "redaction_policy": "redact",
        "project": "CLIProject",
        "path_pattern": "src/**",
        "destination": "local",
        "expires_at": "2035-01-01T00:00:00Z",
    }
    assert calls["ipc"][3][1] == {"grant_id": 11}


def test_cli_grant_add_preserves_glob_path_pattern_from_real_argv(
    monkeypatch, tmp_path: Path
):
    """Glob-valued --path options must not be expanded by Click's Windows argv handling."""
    matching_dir = tmp_path / "projectdna" / "security"
    matching_dir.mkdir(parents=True)
    (matching_dir / "policy.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    captured = {}

    def fake_ensure():
        return None

    def fake_send(action, payload=None, **_kwargs):
        captured["action"] = action
        captured["payload"] = payload
        return {
            "id": 11,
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
    monkeypatch.setattr(
        "sys.argv",
        [
            "dna",
            "grant",
            "add",
            "--client",
            "7",
            "--permission",
            "CODE_SEARCH",
            "--project",
            "CLIProject",
            "--path",
            "projectdna/security/**",
        ],
    )

    with pytest.raises(SystemExit) as exc_info:
        app()

    assert exc_info.value.code == 0
    assert captured["action"] == "grant.create"
    assert captured["payload"]["path_pattern"] == "projectdna/security/**"


def test_cli_security_write_commands_fail_cleanly_when_service_unavailable(
    monkeypatch,
):
    def no_service():
        raise ServiceUnavailableError("service state file not found")

    def forbidden_ipc(*_args, **_kwargs):
        raise AssertionError("IPC should not be attempted when ensure fails")

    def forbidden_db(*_args, **_kwargs):
        raise AssertionError("write commands must not open the database directly")

    monkeypatch.setattr("projectdna.cli.ensure_service_running", no_service)
    monkeypatch.setattr("projectdna.cli.send_ipc_request", forbidden_ipc)
    monkeypatch.setattr("projectdna.cli.get_ro_connection", forbidden_db)

    invocations = (
        ["client", "add", "svc-client"],
        ["client", "revoke", "1"],
        [
            "grant",
            "add",
            "--client",
            "1",
            "--permission",
            "CODE_SEARCH",
        ],
        ["grant", "revoke", "1"],
    )
    for args in invocations:
        result = runner.invoke(app, args)
        assert result.exit_code == 1
        output = _combined_output(result)
        assert "Service Error" in output
        assert "dna service start" in output


def test_cli_security_end_to_end_with_running_service(monkeypatch, tmp_path: Path):
    data_dir = tmp_path / "service_cli_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    db_path = data_dir / "dna.db"
    conn = _init_db(db_path)
    try:
        project = ProjectRepository.create_project(
            conn, "ServiceCLIProject", (tmp_path / "service_cli_project").as_posix()
        )
    finally:
        conn.close()

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)
    try:
        added = runner.invoke(app, ["client", "add", "e2e-client", "--notes", "e2e"])
        assert added.exit_code == 0
        assert "shown only once" in added.stdout
        assert "token_hash" not in added.stdout
        token_match = re.search(r"\b([A-Za-z0-9_-]{43})\b", added.stdout)
        assert token_match is not None
        token = token_match.group(1)
        id_match = re.search(r"ID:\s*(\d+)", added.stdout)
        assert id_match is not None
        client_id = int(id_match.group(1))

        raw_conn = sqlite3.connect(str(db_path))
        raw_conn.row_factory = sqlite3.Row
        try:
            row = raw_conn.execute(
                "SELECT token_hash FROM clients WHERE id = ?", (client_id,)
            ).fetchone()
        finally:
            raw_conn.close()
        assert row["token_hash"] == hash_client_token(token)
        assert token not in row["token_hash"]

        listed = runner.invoke(app, ["client", "list"])
        assert listed.exit_code == 0
        assert "e2e-client" in listed.stdout
        assert token not in listed.stdout
        assert row["token_hash"] not in listed.stdout

        grant_add = runner.invoke(
            app,
            [
                "grant",
                "add",
                "--client",
                str(client_id),
                "--permission",
                "CODE_SEARCH",
                "--project",
                "ServiceCLIProject",
                "--path",
                "src/**",
                "--destination",
                "local",
                "--redaction",
                "redact",
                "--expires",
                "2035-01-01T00:00:00Z",
            ],
        )
        assert grant_add.exit_code == 0
        grant_match = re.search(r"Grant created:\s*ID\s*(\d+)", grant_add.stdout)
        assert grant_match is not None
        grant_id = int(grant_match.group(1))
        assert str(project.id) in grant_add.stdout

        grant_list = runner.invoke(
            app, ["grant", "list", "--client", str(client_id)]
        )
        assert grant_list.exit_code == 0
        assert "CODE_SEARCH" in grant_list.stdout
        assert "src/**" in grant_list.stdout
        assert str(grant_id) in grant_list.stdout

        bad_grant = runner.invoke(
            app,
            [
                "grant",
                "add",
                "--client",
                str(client_id),
                "--permission",
                "NOT_A_PERMISSION",
            ],
        )
        assert bad_grant.exit_code == 1
        assert "BAD_REQUEST" in _combined_output(bad_grant)

        missing_grant = runner.invoke(app, ["grant", "revoke", "999999"])
        assert missing_grant.exit_code == 1
        assert "GRANT_NOT_FOUND" in _combined_output(missing_grant)

        revoked_grant = runner.invoke(app, ["grant", "revoke", str(grant_id)])
        assert revoked_grant.exit_code == 0
        assert "Grant revoked" in revoked_grant.stdout
        assert "already revoked" not in revoked_grant.stdout

        revoked_again = runner.invoke(app, ["grant", "revoke", str(grant_id)])
        assert revoked_again.exit_code == 0
        assert "already revoked" in revoked_again.stdout

        revoked_client = runner.invoke(app, ["client", "revoke", str(client_id)])
        assert revoked_client.exit_code == 0
        assert "Client revoked" in revoked_client.stdout

        missing_client = runner.invoke(app, ["client", "revoke", "999999"])
        assert missing_client.exit_code == 1
        assert "CLIENT_NOT_FOUND" in _combined_output(missing_client)
    finally:
        service.stop()
