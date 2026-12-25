"""Tests for ProjectDNA background service daemon, continuous single-writer lock, and live watcher."""

import json
import os
import socket
import sqlite3
import threading
import time
from pathlib import Path
from unittest.mock import patch
import pytest

from projectdna.db.connection import get_rw_connection, get_ro_connection
from projectdna.db.repository import ProjectRepository, IndexRepository
from projectdna.db.schema import init_schema
from projectdna.indexer.pipeline import IndexingPipeline
from projectdna.service.daemon import ProjectDNAService
from projectdna.service.ipc import (
    IPCServer,
    is_writer_lock_held,
    remove_service_state,
    send_ipc_request,
)


def test_service_single_writer_lock_mutual_exclusion(monkeypatch, tmp_path: Path):
    """A running service holds writer.lock continuously; competing writers cannot start."""
    data_dir = tmp_path / "data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))

    service1 = ProjectDNAService(data_dir=data_dir)
    service1.start(reconcile_on_start=False)

    try:
        service2 = ProjectDNAService(data_dir=data_dir)
        with pytest.raises(RuntimeError) as exc_info:
            service2.start(reconcile_on_start=False)
        assert "already running" in str(exc_info.value)
    finally:
        service1.stop()


def test_service_ipc_mutations_and_source_safety(monkeypatch, tmp_path: Path):
    """add_project, scan_project, and remove_project execute via IPC without touching source files."""
    data_dir = tmp_path / "data_mutations"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))

    # Setup a sample project
    proj_dir = tmp_path / "sample_app"
    proj_dir.mkdir()
    source_file = proj_dir / "main.py"
    source_file.write_text("def run(): pass\n", encoding="utf-8")

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)

    try:
        # 1. Register project via IPC
        add_res = send_ipc_request("add_project", {"path": str(proj_dir)})
        proj_id = add_res["project_id"]
        assert add_res["name"] == "sample_app"
        assert add_res["indexing"]["added"] == 1

        # Verify in read-only DB
        conn = get_ro_connection(data_dir / "dna.db")
        projects = ProjectRepository.list_projects(conn)
        assert len(projects) == 1
        files = IndexRepository.get_files_by_project(conn, proj_id)
        assert "main.py" in files
        conn.close()

        # 2. Modify source file and request manual scan via IPC
        time.sleep(0.01)
        source_file.write_text("def run(): pass\ndef new_func(): pass\n", encoding="utf-8")
        scan_res = send_ipc_request("scan_project", {"identifier": str(proj_id)})
        assert scan_res["changes"]["modified"] == 1

        # 3. Remove project via IPC
        rem_res = send_ipc_request("remove_project", {"identifier": str(proj_id)})
        assert rem_res["removed"] is True

        # Verify removed from database
        conn = get_ro_connection(data_dir / "dna.db")
        assert len(ProjectRepository.list_projects(conn)) == 0
        conn.close()

        # Critical constraint: Original source files must NOT be deleted!
        assert source_file.exists()
        assert "new_func" in source_file.read_text(encoding="utf-8")
    finally:
        service.stop()


def test_service_live_watchdog_monitoring(monkeypatch, tmp_path: Path):
    """Watchdog observer automatically detects and indexes new/modified/deleted files with debouncing."""
    data_dir = tmp_path / "data_watch"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))

    proj_dir = tmp_path / "watched_proj"
    proj_dir.mkdir()

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)

    try:
        # Register project
        add_res = send_ipc_request("add_project", {"path": str(proj_dir)})
        proj_id = add_res["project_id"]

        # Create a new file in watched directory
        new_file = proj_dir / "worker.py"
        new_file.write_text(
            '''def perform_task(x: int) -> int:
    """Worker task."""
    return x * 10
''',
            encoding="utf-8",
        )

        # Wait for debounce timer (0.5s) to fire and index
        deadline = time.time() + 3.0
        indexed = False
        while time.time() < deadline:
            conn = get_ro_connection(data_dir / "dna.db")
            files = IndexRepository.get_files_by_project(conn, proj_id)
            conn.close()
            if "worker.py" in files:
                indexed = True
                break
            time.sleep(0.2)

        assert indexed, "worker.py was not indexed automatically by watchdog"

        # Check symbol was extracted
        conn = get_ro_connection(data_dir / "dna.db")
        syms = IndexRepository.search_symbols(conn, "perform_task", project_id=proj_id)
        conn.close()
        assert len(syms) == 1
        assert syms[0]["name"] == "perform_task"

        # Now delete the file and verify automatic removal from index
        new_file.unlink()
        deadline = time.time() + 3.0
        deleted_from_index = False
        while time.time() < deadline:
            conn = get_ro_connection(data_dir / "dna.db")
            files = IndexRepository.get_files_by_project(conn, proj_id)
            conn.close()
            if "worker.py" not in files:
                deleted_from_index = True
                break
            time.sleep(0.2)

        assert deleted_from_index, "worker.py was not removed from index after deletion"

    finally:
        service.stop()


def test_service_simultaneous_ipc_database_operations(monkeypatch, tmp_path: Path):
    """Multiple concurrent IPC client threads performing database operations run safely without conflicts."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    data_dir = tmp_path / "data_concurrency"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))

    # Setup projects
    p1 = tmp_path / "proj1"
    p1.mkdir()
    (p1 / "mod1.py").write_text("def f1(): return 1\n", encoding="utf-8")

    p2 = tmp_path / "proj2"
    p2.mkdir()
    (p2 / "mod2.py").write_text("def f2(): return 2\n", encoding="utf-8")

    p3 = tmp_path / "proj3"
    p3.mkdir()
    (p3 / "mod3.py").write_text("def f3(): return 3\n", encoding="utf-8")

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)

    try:
        # Register p1 and p2 initially
        r1 = send_ipc_request("add_project", {"path": str(p1)})
        r2 = send_ipc_request("add_project", {"path": str(p2)})
        assert r1["project_id"] is not None
        assert r2["project_id"] is not None

        # Build list of concurrent tasks
        def _task(action: str, payload: dict):
            return send_ipc_request(action, payload)

        tasks = []
        with ThreadPoolExecutor(max_workers=8) as executor:
            # Dispatch multiple scan_project, status, and add_project calls simultaneously
            futures = [
                executor.submit(_task, "status", {}),
                executor.submit(_task, "scan_project", {"identifier": "proj1"}),
                executor.submit(_task, "status", {}),
                executor.submit(_task, "scan_project", {"identifier": "proj2"}),
                executor.submit(_task, "add_project", {"path": str(p3)}),
                executor.submit(_task, "status", {}),
                executor.submit(_task, "scan_project", {"identifier": "proj1"}),
                executor.submit(_task, "scan_project", {"identifier": "proj2"}),
                executor.submit(_task, "status", {}),
                executor.submit(_task, "scan_project", {"identifier": "proj3"}),
            ]

            results = []
            for f in as_completed(futures):
                res = f.result()
                results.append(res)

        assert len(results) == len(futures)

        # Verify DB integrity and project state via read-only connection
        conn = get_ro_connection(data_dir / "dna.db")
        projects = ProjectRepository.list_projects(conn)
        assert len(projects) == 3
        proj_names = {p.name for p in projects}
        assert proj_names == {"proj1", "proj2", "proj3"}

        # Verify search works across the concurrently indexed projects
        syms1 = IndexRepository.search_symbols(conn, "f1")
        syms2 = IndexRepository.search_symbols(conn, "f2")
        syms3 = IndexRepository.search_symbols(conn, "f3")
        conn.close()

        assert len(syms1) == 1
        assert len(syms2) == 1
        assert len(syms3) == 1

    finally:
        service.stop()


# ---------------------------------------------------------------------------
# Finding B: IPC shutdown lifecycle
# ---------------------------------------------------------------------------

def _start_service_with_project(tmp_path: Path, monkeypatch, name: str = "shutdown_proj"):
    data_dir = tmp_path / "data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)

    proj_dir = tmp_path / name
    proj_dir.mkdir()
    (proj_dir / "a.py").write_text("def a(): return 1\n", encoding="utf-8")
    (proj_dir / "b.py").write_text("def b(): return 2\n", encoding="utf-8")

    add_res = send_ipc_request("add_project", {"path": str(proj_dir)})
    return service, proj_dir, add_res["project_id"]


def test_ipc_slow_loris_client_shutdown_bounded(tmp_path: Path, monkeypatch):
    """Shutdown must complete boundedly even with a slow-loris client holding a connection."""
    service, proj_dir, proj_id = _start_service_with_project(tmp_path, monkeypatch)
    try:
        server = service.ipc_server
        assert server is not None

        # Connect a client and send only part of a request (no terminating newline),
        # keeping the connection open like a slow-loris client.
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2.0)
        sock.connect((server.host, server.port))
        partial = json.dumps({"token": server.token, "action": "ping", "payload": {}})[:20]
        sock.sendall(partial.encode("utf-8"))

        # Shutdown must not block indefinitely on the slow client.
        result = service.stop(timeout=3.0)
        assert result is True, "shutdown should complete despite slow-loris client"
        assert service.lock is None
        assert service.conn is None
        assert server.shutdown_complete is True
        report = service.shutdown_report()
        assert report["writer_lock_held"] is False
        assert report["connection_open"] is False
        assert report["active_db_workers"] == 0

        try:
            sock.close()
        except OSError:
            pass
    finally:
        try:
            service.stop(timeout=3.0)
        except Exception:
            pass


def test_ipc_cooperative_indexing_cancellation(tmp_path: Path, monkeypatch):
    """IndexingPipeline.index_project must honor a cancel_event between files."""
    data_dir = tmp_path / "data_cancel"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    db_path = data_dir / "dna.db"
    conn = get_rw_connection(db_path)
    init_schema(conn)
    try:
        proj_dir = tmp_path / "cancel_proj"
        (proj_dir / "pkg").mkdir(parents=True)
        (proj_dir / "pkg" / "a.py").write_text("def a(): return 1\n", encoding="utf-8")
        (proj_dir / "pkg" / "b.py").write_text("def b(): return 2\n", encoding="utf-8")

        proj = ProjectRepository.create_project(conn, "CancelProj", proj_dir.as_posix())

        # Cancel before any file is processed: nothing should be indexed.
        cancel_event = threading.Event()
        cancel_event.set()
        summary = IndexingPipeline.index_project(conn, proj.id, proj_dir, cancel_event=cancel_event)
        assert summary["cancelled"] is True
        assert summary["added"] == 0

        # last_scanned_at must not be advanced for a cancelled run.
        proj_after = ProjectRepository.get_project_by_id(conn, proj.id)
        assert proj_after.last_scanned_at is None

        # Without cancellation the same project indexes fully.
        summary2 = IndexingPipeline.index_project(conn, proj.id, proj_dir)
        assert summary2["cancelled"] is False
        assert summary2["added"] == 2

        # Cancel between files: first file is indexed, then the run stops.
        delete_res = ProjectRepository.delete_project(conn, proj.id)
        assert delete_res is True
        proj = ProjectRepository.create_project(conn, "CancelProj2", proj_dir.as_posix())
        cancel_after_first = threading.Event()
        original_parse = __import__(
            "projectdna.indexer.pipeline", fromlist=["parse_python_file"]
        ).parse_python_file
        calls = {"n": 0}

        def parse_then_cancel(path, rel_path=None, root_path=None):
            parsed = original_parse(path, rel_path=rel_path, root_path=root_path)
            calls["n"] += 1
            if calls["n"] == 1:
                cancel_after_first.set()
            return parsed

        with patch(
            "projectdna.indexer.pipeline.parse_python_file", side_effect=parse_then_cancel
        ):
            partial = IndexingPipeline.index_project(
                conn, proj.id, proj_dir, cancel_event=cancel_after_first
            )
        assert partial["cancelled"] is True
        assert partial["added"] == 1
        assert calls["n"] == 1
        indexed = IndexRepository.get_files_by_project(conn, proj.id)
        assert len(indexed) == 1
        proj_partial = ProjectRepository.get_project_by_id(conn, proj.id)
        assert proj_partial.last_scanned_at is None
    finally:
        conn.close()


def test_ipc_worker_beyond_shutdown_deadline_preserves_lock_and_conn(
    tmp_path: Path, monkeypatch
):
    """A worker active beyond the deadline must not release writer.lock or close the DB."""
    service, proj_dir, proj_id = _start_service_with_project(tmp_path, monkeypatch)
    try:
        release = threading.Event()

        def blocking_index(conn, project_id, root_path, cancel_event=None):
            release.wait(timeout=5.0)
            return {
                "added": 0,
                "modified": 0,
                "deleted": 0,
                "unchanged": 0,
                "cancelled": False,
            }

        with patch.object(IndexingPipeline, "index_project", blocking_index):
            scan_done = threading.Event()

            def _run_scan():
                try:
                    send_ipc_request(
                        "scan_project", {"identifier": str(proj_id)}, timeout=20.0
                    )
                except Exception:
                    pass
                scan_done.set()

            t = threading.Thread(target=_run_scan)
            t.start()

            # Wait for the worker to become active.
            deadline = time.time() + 5.0
            while service._db_worker_count == 0 and time.time() < deadline:
                time.sleep(0.02)
            assert service._db_worker_count >= 1, "indexing worker did not become active"

            # Shutdown with a short deadline must not complete while the worker is active.
            result = service.stop(timeout=0.5)
            assert result is False, "shutdown must not complete while a worker is active"

            # Critical invariant: writer.lock and DB connection are preserved.
            assert service.lock is not None, "writer.lock must not be released while worker active"
            assert service.conn is not None, "DB connection must not be closed while worker active"
            assert is_writer_lock_held(service.lock_path) is True
            report = service.shutdown_report()
            assert report["writer_lock_held"] is True
            assert report["connection_open"] is True
            assert report["active_db_workers"] >= 1
            assert report["stopping"] is True
            assert len(report["pending_ipc_servers"]) == 1
            assert report["pending_ipc_servers"][0]["complete"] is False
            assert report["pending_ipc_servers"][0]["pending_workers"] >= 1

            # Release the worker and allow it to finish.
            release.set()
            t.join(timeout=10.0)
            assert scan_done.is_set()

        # Connection is still usable after the worker finished, before final cleanup.
        assert service.conn.execute("SELECT 1").fetchone()[0] == 1

        # Clean stop now that no worker is active.
        result2 = service.stop(timeout=5.0)
        assert result2 is True
        assert service.lock is None
        assert service.conn is None
        assert is_writer_lock_held(service.data_dir / "writer.lock") is False
        final_report = service.shutdown_report()
        assert final_report["writer_lock_held"] is False
        assert final_report["connection_open"] is False
        assert final_report["active_db_workers"] == 0
        assert final_report["pending_ipc_servers"] == []
    finally:
        try:
            service.stop(timeout=3.0)
        except Exception:
            pass


def test_ipc_concurrent_service_stop_calls(tmp_path: Path, monkeypatch):
    """Concurrent stop() calls must be serialized and not crash or double-release."""
    service, proj_dir, proj_id = _start_service_with_project(tmp_path, monkeypatch)
    try:
        results = []
        errors = []

        def _call_stop():
            try:
                results.append(service.stop(timeout=3.0))
            except Exception as exc:  # pragma: no cover - defensive
                errors.append(exc)

        threads = [threading.Thread(target=_call_stop) for _ in range(5)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=10.0)

        assert not errors, f"concurrent stop raised: {errors}"
        # Exactly one shutdown should have completed; the rest observe it.
        assert any(r is True for r in results), results
        assert service.lock is None
        assert service.conn is None
    finally:
        try:
            service.stop(timeout=3.0)
        except Exception:
            pass
