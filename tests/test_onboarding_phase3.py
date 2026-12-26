"""Focused tests for Zero-Friction Onboarding Phase 3 (`dna doctor`)."""

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import socket
import sqlite3
import sys

from typer.testing import CliRunner

from projectdna.cli import app
from projectdna.db.connection import get_rw_connection
from projectdna.db.migration import FileLock
from projectdna.db.repository import ProjectRepository
from projectdna.db.schema import init_schema
from projectdna.security import (
    Permission,
    create_client,
    create_grant,
    revoke_client,
)
from projectdna.service.daemon import ProjectDNAService
from projectdna.service.ipc import write_service_state

runner = CliRunner()


def _combined_output(result) -> str:
    stderr = getattr(result, "stderr", "") or ""
    return (result.stdout or "") + stderr


def test_dna_doctor_missing_dna_on_path_prints_fallback(monkeypatch, tmp_path: Path):
    data_dir = tmp_path / "doctor_path_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    monkeypatch.setattr("projectdna.doctor.shutil.which", lambda _name: None)

    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0, _combined_output(result)
    output = _combined_output(result)
    assert "dna is not on PATH" in output
    assert "Fallback command" in output
    assert f"{sys.executable} -m projectdna.cli" in output
    assert "Start the service" in output or "dna service start" in output
    # Read-only diagnostics must not create the data directory.
    assert not data_dir.exists()


def test_dna_doctor_detects_stale_service_json_and_fixes_safely(
    monkeypatch, tmp_path: Path
):
    data_dir = tmp_path / "doctor_stale_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    monkeypatch.setattr(
        "projectdna.doctor.shutil.which", lambda _name: str(tmp_path / "dna")
    )

    dead_pid = 999999999
    secret_token = "stale-ipc-secret-token"
    write_service_state(port=59999, token=secret_token, pid=dead_pid)
    state_path = data_dir / "service.json"
    assert state_path.exists()

    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0, _combined_output(result)
    output = _combined_output(result)
    assert "Stale service.json" in output
    assert str(dead_pid) in output
    assert "not alive" in output
    assert "dna doctor --fix" in output
    assert secret_token not in output
    # Default doctor invocation is read-only and leaves stale state for --fix.
    assert state_path.exists()

    fixed = runner.invoke(app, ["doctor", "--fix"])
    assert fixed.exit_code == 0, _combined_output(fixed)
    fixed_output = _combined_output(fixed)
    assert "Removed stale service state file" in fixed_output
    assert not state_path.exists()
    assert secret_token not in fixed_output

    # A held writer.lock prevents --fix from removing stale state.
    with FileLock(data_dir / "writer.lock", timeout=1.0):
        write_service_state(port=59999, token=secret_token, pid=dead_pid)
        assert state_path.exists()
        blocked = runner.invoke(app, ["doctor", "--fix"])
        assert blocked.exit_code == 0, _combined_output(blocked)
        blocked_output = _combined_output(blocked)
        assert state_path.exists()
        assert "not removed" in blocked_output.lower()
        assert "writer.lock" in blocked_output
        assert "stale service state" in blocked_output.lower()


def test_dna_doctor_distinguishes_healthy_stopped_and_hung_daemon(
    monkeypatch, tmp_path: Path
):
    data_dir = tmp_path / "doctor_service_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    monkeypatch.setattr(
        "projectdna.doctor.shutil.which", lambda _name: str(tmp_path / "dna")
    )

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)
    try:
        healthy = runner.invoke(app, ["doctor"])
        assert healthy.exit_code == 0, _combined_output(healthy)
        healthy_output = _combined_output(healthy)
        assert "Healthy" in healthy_output
        assert "IPC ping" in healthy_output
        assert str(os.getpid()) in healthy_output
        assert "writer.lock: held" in healthy_output
    finally:
        service.stop()

    stopped = runner.invoke(app, ["doctor"])
    assert stopped.exit_code == 0, _combined_output(stopped)
    stopped_output = _combined_output(stopped)
    assert "Cleanly stopped" in stopped_output
    assert "writer.lock is not held" in stopped_output

    # Live PID + accepting-but-silent socket => IPC ping times out => hung.
    silent = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    silent.bind(("127.0.0.1", 0))
    silent.listen(4)
    hung_token = "hung-ipc-secret-token"
    try:
        port = silent.getsockname()[1]
        write_service_state(port=port, token=hung_token, pid=os.getpid())
        state_path = data_dir / "service.json"

        hung = runner.invoke(app, ["doctor"])
        assert hung.exit_code == 0, _combined_output(hung)
        hung_output = _combined_output(hung)
        assert "Hung daemon" in hung_output
        assert "recorded PID" in hung_output
        assert "is alive" in hung_output
        assert "IPC ping: failed" in hung_output
        assert "timed out" in hung_output.lower()
        assert "dna service stop" in hung_output
        assert hung_token not in hung_output
        # Transient timeout/hung ping must never remove service.json.
        assert state_path.exists()
    finally:
        silent.close()
        state_path = data_dir / "service.json"
        if state_path.exists():
            state_path.unlink()


def test_dna_doctor_reports_schema_and_client_grant_summary(
    monkeypatch, tmp_path: Path
):
    data_dir = tmp_path / "doctor_db_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    monkeypatch.setattr(
        "projectdna.doctor.shutil.which", lambda _name: str(tmp_path / "dna")
    )

    db_path = data_dir / "dna.db"
    conn = get_rw_connection(db_path)
    try:
        init_schema(conn)
        ProjectRepository.create_project(
            conn, "DoctorAlpha", (tmp_path / "alpha").as_posix()
        )
        ProjectRepository.create_project(
            conn, "DoctorBeta", (tmp_path / "beta").as_posix()
        )
        covered = create_client(conn, "covered-client")
        uncovered = create_client(conn, "needs-grant")
        revoked = create_client(conn, "revoked-client")
        revoke_client(conn, revoked.client_id)

        create_grant(
            conn,
            client_id=covered.client_id,
            permission=Permission.CODE_SEARCH,
        )
        expired_at = (
            datetime.now(timezone.utc) - timedelta(days=1)
        ).isoformat()
        create_grant(
            conn,
            client_id=uncovered.client_id,
            permission=Permission.SYMBOL_SEARCH,
            expires_at=expired_at,
        )
        create_grant(
            conn,
            client_id=revoked.client_id,
            permission=Permission.CODE_SEARCH,
        )
    finally:
        conn.close()

    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0, _combined_output(result)
    output = _combined_output(result)
    assert "Schema version: 3" in output
    assert "PRAGMA user_version=3" in output
    assert "supported=3" in output
    assert "Projects: 2 registered" in output
    assert "Clients: 3 registered (2 active, 1 revoked)" in output
    assert "Active grants: 1" in output
    assert "Client grant coverage" in output
    assert "1 of 2 active client(s) have no active grants" in output
    assert "needs-grant" in output
    assert "covered-client" not in output
    assert "dna grant add --preset readonly" in output


def test_dna_doctor_reports_incompatible_schema_without_mutating_db(
    monkeypatch, tmp_path: Path
):
    data_dir = tmp_path / "doctor_bad_schema"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    monkeypatch.setattr(
        "projectdna.doctor.shutil.which", lambda _name: str(tmp_path / "dna")
    )

    db_path = data_dir / "dna.db"
    conn = get_rw_connection(db_path)
    try:
        init_schema(conn)
    finally:
        conn.close()

    raw = sqlite3.connect(str(db_path))
    try:
        raw.execute("PRAGMA user_version = 99")
        raw.commit()
    finally:
        raw.close()

    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0, _combined_output(result)
    output = _combined_output(result)
    assert "Schema version: 99" in output
    assert "supported: 3" in output
    assert "incompatible" in output
    assert "Upgrade ProjectDNA" in output

    verify = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
    try:
        version = verify.execute("PRAGMA user_version").fetchone()[0]
    finally:
        verify.close()
    assert version == 99
