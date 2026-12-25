"""Focused regression tests for CEA Phase 0 pre-security hardening."""

import json
import os
import socket
import sys
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from projectdna.cli import app
from projectdna.db.connection import get_rw_connection
from projectdna.db.migration import FileLock
from projectdna.db.repository import IndexRepository, ProjectRepository
from projectdna.db.schema import init_schema
from projectdna.indexer.exclusions import (
    is_indexable_python_file,
    is_indexed_entry_allowed,
    is_path_excluded,
    resolve_within_root,
)
from projectdna.indexer.pipeline import IndexingPipeline
from projectdna.indexer.scanner import DirectoryScanner
from projectdna.mcp.server import create_mcp_server
from projectdna.models import ScanChangeSet
from projectdna.security import Permission, create_client, create_grant
from projectdna.service.daemon import ProjectDNAService
from projectdna.service.ipc import (
    IPCAuthenticationError,
    IPCClientError,
    IPCServer,
    ServiceStateSecurityError,
    ServiceUnavailableError,
    read_service_state,
    remove_service_state,
    restrict_file_permissions,
    send_ipc_request,
    write_service_state,
)
from projectdna.service.manager import is_service_running
from projectdna.service.watcher import DebouncedChangeHandler


def _extract_mcp_dict(result) -> dict:
    if hasattr(result, "content") and result.content:
        first = result.content[0]
        if hasattr(first, "text"):
            return json.loads(first.text)
    if isinstance(result, dict):
        return result
    raise ValueError(f"Could not extract dict from MCP result: {result}")


def _try_symlink(link_path: Path, target_path: Path) -> bool:
    """Create a symlink if the OS permits it; return False if privilege is unavailable."""
    try:
        os.symlink(target_path, link_path)
        return True
    except (OSError, NotImplementedError):
        return False


# ---------------------------------------------------------------------------
# 1. Filesystem Boundary Hardening
# ---------------------------------------------------------------------------

def test_symlink_outside_root_rejected(tmp_path: Path):
    """Symlinked .py file pointing outside the project root must never be indexed."""
    proj_dir = tmp_path / "project"
    proj_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()

    valid_file = proj_dir / "valid.py"
    valid_file.write_text("def ok(): return 1\n", encoding="utf-8")

    outside_file = outside_dir / "secret_mod.py"
    outside_file.write_text("SECRET = 'outside_value'\n", encoding="utf-8")

    escape_link = proj_dir / "escape.py"
    if not _try_symlink(escape_link, outside_file):
        pytest.skip("OS does not permit unprivileged symlink creation in this environment.")

    with pytest.raises(ValueError):
        resolve_within_root(escape_link, proj_dir)

    assert is_path_excluded(escape_link, root_path=proj_dir) is True
    assert is_indexable_python_file(escape_link, root_path=proj_dir) is False

    scanned = DirectoryScanner.scan_project_files(proj_dir)
    assert "valid.py" in scanned
    assert "escape.py" not in scanned

    db_path = tmp_path / "dna.db"
    conn = get_rw_connection(db_path)
    init_schema(conn)
    try:
        proj = ProjectRepository.create_project(conn, "Proj", proj_dir.as_posix())
        IndexingPipeline.index_project(conn, proj.id, proj_dir)
        files = IndexRepository.get_files_by_project(conn, proj.id)
        assert "valid.py" in files
        assert "escape.py" not in files
        assert not IndexingPipeline.index_single_file(conn, proj.id, proj_dir, escape_link)
        assert IndexRepository.search_code(conn, "outside_value") == []
    finally:
        conn.close()


def test_symlink_to_excluded_file_inside_root_rejected(tmp_path: Path):
    """A .py symlink pointing to an excluded file inside root must be rejected."""
    proj_dir = tmp_path / "project"
    proj_dir.mkdir()
    env_file = proj_dir / ".env"
    env_file.write_text("API_KEY=do_not_index\n", encoding="utf-8")

    alias_link = proj_dir / "alias.py"
    if not _try_symlink(alias_link, env_file):
        pytest.skip("OS does not permit unprivileged symlink creation in this environment.")

    assert is_path_excluded(alias_link, root_path=proj_dir) is True
    assert is_indexable_python_file(alias_link, root_path=proj_dir) is False
    assert "alias.py" not in DirectoryScanner.scan_project_files(proj_dir)


def test_simulated_escape_and_index_project_validation(tmp_path: Path):
    """Escape checks fail closed even when symlink creation is unavailable."""
    proj_dir = tmp_path / "project"
    proj_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()

    valid_py = proj_dir / "app.py"
    valid_py.write_text("def hello(): return 'hi'\n", encoding="utf-8")
    valid_pyw = proj_dir / "gui.pyw"
    valid_pyw.write_text("def launch(): pass\n", encoding="utf-8")
    outside_py = outside_dir / "escaped.py"
    outside_py.write_text("TOKEN = 'escaped_secret'\n", encoding="utf-8")

    # Direct outside path must fail closed (no parts fallback).
    assert is_path_excluded(outside_py, root_path=proj_dir) is True
    assert is_indexable_python_file(outside_py, root_path=proj_dir) is False
    assert is_indexed_entry_allowed(outside_py, "escaped.py", proj_dir) is False

    # Force index_project to encounter an escaping entry in changes.added.
    db_path = tmp_path / "dna.db"
    conn = get_rw_connection(db_path)
    init_schema(conn)
    try:
        proj = ProjectRepository.create_project(conn, "SimProj", proj_dir.as_posix())
        forced_changes = ScanChangeSet(
            added=["app.py", "gui.pyw", "../outside/escaped.py"],
        )
        with patch.object(DirectoryScanner, "compute_changes", return_value=forced_changes):
            IndexingPipeline.index_project(conn, proj.id, proj_dir)

        files = IndexRepository.get_files_by_project(conn, proj.id)
        assert set(files.keys()) == {"app.py", "gui.pyw"}
        assert IndexRepository.search_code(conn, "escaped_secret") == []
    finally:
        conn.close()


def test_path_resolution_failure_fails_closed(tmp_path: Path):
    """Any OSError/RuntimeError during path resolution must deny access and skip indexing."""
    proj_dir = tmp_path / "project"
    proj_dir.mkdir()
    sample = proj_dir / "mod.py"
    sample.write_text("x = 1\n", encoding="utf-8")

    def _boom(self, *args, **kwargs):
        raise RuntimeError("simulated symlink loop")

    handler = DebouncedChangeHandler(
        project_id=1,
        root_path=proj_dir,
        change_callback=lambda *a: None,
    )

    with patch.object(Path, "resolve", _boom):
        with pytest.raises(ValueError):
            resolve_within_root(sample, proj_dir)
        assert is_path_excluded(sample, root_path=proj_dir) is True
        assert is_indexable_python_file(sample, root_path=proj_dir) is False
        assert is_indexed_entry_allowed(sample, "mod.py", proj_dir) is False
        assert handler._should_handle(str(sample)) is False


def test_empty_root_and_null_bytes_fail_closed(tmp_path: Path):
    """Empty roots and null bytes must never validate or pass exclusions."""
    assert is_path_excluded("app.py", root_path="") is True
    assert is_indexable_python_file("app.py", root_path="") is False
    assert is_indexed_entry_allowed(str(tmp_path / "app.py"), "app.py", "") is False
    assert is_indexed_entry_allowed(str(tmp_path / "app.py"), "app.py\0.txt", str(tmp_path)) is False
    assert is_indexed_entry_allowed(str(tmp_path / "app.py"), "../app.py", str(tmp_path)) is False


def test_normal_valid_python_files_still_index(tmp_path: Path):
    """Normal .py and .pyw files continue to index cleanly while non-Python stays excluded."""
    proj_dir = tmp_path / "normal_proj"
    (proj_dir / "pkg").mkdir(parents=True)
    (proj_dir / "pkg" / "mod.py").write_text("def compute(): return 42\n", encoding="utf-8")
    (proj_dir / "runner.pyw").write_text("def run(): pass\n", encoding="utf-8")
    (proj_dir / "notes.txt").write_text("ignore me\n", encoding="utf-8")
    (proj_dir / ".env").write_text("SECRET=1\n", encoding="utf-8")

    db_path = tmp_path / "dna.db"
    conn = get_rw_connection(db_path)
    init_schema(conn)
    try:
        proj = ProjectRepository.create_project(conn, "NormalProj", proj_dir.as_posix())
        summary = IndexingPipeline.index_project(conn, proj.id, proj_dir)
        assert summary["added"] == 2
        files = IndexRepository.get_files_by_project(conn, proj.id)
        assert set(files.keys()) == {"pkg/mod.py", "runner.pyw"}
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 2. Exclusion Enforcement (Missing Root & Stale FTS Entries in MCP + CLI)
# ---------------------------------------------------------------------------

def _seed_project_with_stale_excluded_fts(data_dir: Path, proj_dir: Path, outside_dir: Path):
    """Seed a DB containing one valid file, one lingering .env FTS entry, and one escaped entry."""
    proj_dir.mkdir(parents=True, exist_ok=True)
    outside_dir.mkdir(parents=True, exist_ok=True)

    valid_py = proj_dir / "clean.py"
    valid_py.write_text('def clean_func():\n    """shared_marker docstring"""\n    return "shared_marker"\n', encoding="utf-8")

    env_file = proj_dir / ".env"
    env_file.write_text("SECRET=shared_marker\n", encoding="utf-8")

    outside_py = outside_dir / "outside.py"
    outside_py.write_text("def leaked_func():\n    return 'shared_marker'\n", encoding="utf-8")

    db_path = data_dir / "dna.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = get_rw_connection(db_path)
    init_schema(conn)
    proj = ProjectRepository.create_project(conn, "ExclProj", proj_dir.as_posix())
    IndexingPipeline.index_project(conn, proj.id, proj_dir)

    cur = conn.cursor()
    for rel_p, abs_p, sym_name in (
        (".env", env_file.as_posix(), "env_secret_sym"),
        ("outside_alias.py", outside_py.as_posix(), "outside_secret_sym"),
    ):
        cur.execute(
            """INSERT INTO files (project_id, rel_path, abs_path, mtime, size, sha256, last_indexed_at)
               VALUES (?, ?, ?, 1.0, 10, 'deadbeef', CURRENT_TIMESTAMP)""",
            (proj.id, rel_p, abs_p),
        )
        fid = cur.lastrowid
        cur.execute("INSERT INTO code_fts (file_id, content) VALUES (?, ?)", (fid, "shared_marker leak_token"))
        cur.execute(
            "INSERT INTO symbols (file_id, name, kind, start_line, end_line, docstring) VALUES (?, ?, 'function', 1, 1, ?)",
            (fid, sym_name, "shared_marker leak_token"),
        )
        sid = cur.lastrowid
        cur.execute(
            "INSERT INTO symbol_fts (symbol_id, file_id, name, kind, docstring) VALUES (?, ?, ?, 'function', ?)",
            (sid, fid, sym_name, "shared_marker leak_token"),
        )
    conn.commit()
    conn.close()
    return proj.id, valid_py, env_file


@pytest.mark.anyio
async def test_missing_root_still_enforces_exclusions_in_mcp_and_cli(monkeypatch, tmp_path: Path):
    """Deleting the project root must never bypass exclusion checks in MCP or CLI search."""
    data_dir = tmp_path / "data"
    proj_dir = tmp_path / "missing_root_proj"
    outside_dir = tmp_path / "outside"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))

    _, valid_py, env_file = _seed_project_with_stale_excluded_fts(data_dir, proj_dir, outside_dir)

    # Remove the entire project root directory after indexing.
    valid_py.unlink()
    env_file.unlink()
    proj_dir.rmdir()
    assert not proj_dir.exists()

    token = "phase0-mcp-authorized-token"
    conn = get_rw_connection(data_dir / "dna.db")
    client = create_client(conn, "phase0-mcp-client", token=token)
    for permission in (Permission.CODE_SEARCH, Permission.SYMBOL_SEARCH):
        create_grant(conn, client_id=client.client_id, permission=permission)
    conn.close()
    monkeypatch.setenv("PROJECTDNA_CLIENT_TOKEN", token)

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)
    try:
        server = create_mcp_server()

        code_res = _extract_mcp_dict(await server.call_tool("search_code", {"query": "shared_marker"}))
        code_paths = [r["rel_path"] for r in code_res["results"]]
        assert "clean.py" in code_paths
        assert ".env" not in code_paths
        assert "outside_alias.py" not in code_paths
        assert code_res["results"][0]["freshness"] == "deleted_on_disk"

        sym_res = _extract_mcp_dict(await server.call_tool("search_symbols", {"query": "shared_marker"}))
        sym_names = [s["name"] for s in sym_res["symbols"]]
        assert "clean_func" in sym_names
        assert "env_secret_sym" not in sym_names
        assert "outside_secret_sym" not in sym_names
    finally:
        service.stop()

    # CLI search must apply the exact same exclusion and containment policy.
    runner = CliRunner()
    cli_res = runner.invoke(app, ["search", "shared_marker"])
    assert cli_res.exit_code == 0
    assert "clean.py" in cli_res.stdout
    assert ".env" not in cli_res.stdout
    assert "outside_alias.py" not in cli_res.stdout
    assert "env_secret_sym" not in cli_res.stdout
    assert "outside_secret_sym" not in cli_res.stdout


@pytest.mark.anyio
async def test_mcp_list_projects_does_not_delete_service_state(monkeypatch, tmp_path: Path):
    """Read-only MCP list_projects must not delete service.json on probe timeout."""
    data_dir = tmp_path / "mcp_ro_state"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    data_dir.mkdir(parents=True, exist_ok=True)

    # Initialize an authenticated client so list_projects reaches the probe.
    conn = get_rw_connection(data_dir / "dna.db")
    init_schema(conn)
    token = "phase0-service-state-token"
    client = create_client(conn, "phase0-service-state-client", token=token)
    create_grant(
        conn, client_id=client.client_id, permission=Permission.PROJECT_DISCOVERY
    )
    conn.close()
    monkeypatch.setenv("PROJECTDNA_CLIENT_TOKEN", token)

    # The audit IPC is stubbed as recorded; the service probe itself still
    # targets a silent socket and must leave service.json untouched.
    monkeypatch.setattr(
        "projectdna.mcp.server.send_ipc_request",
        lambda action, payload=None, **kwargs: {"audit_id": 1, "recorded": True},
    )

    # Bind an accepting socket that never replies so probe times out.
    silent = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    silent.bind(("127.0.0.1", 0))
    silent.listen(4)
    port = silent.getsockname()[1]

    try:
        write_service_state(port=port, token="test-token-value", pid=os.getpid())
        state_path = data_dir / "service.json"
        assert state_path.exists()

        server = create_mcp_server()
        res = _extract_mcp_dict(await server.call_tool("list_projects", {}))
        assert res["count"] == 0
        assert res["service_running"] is False
        assert state_path.exists()
    finally:
        silent.close()
        remove_service_state()


# ---------------------------------------------------------------------------
# 3. IPC Lifecycle, Bounded Workers, and Sanitized Errors
# ---------------------------------------------------------------------------

def test_ipc_timeout_and_auth_failure_preserve_service_state(monkeypatch, tmp_path: Path):
    """Transient timeouts and authentication failures must never delete service.json."""
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path))
    state_path = tmp_path / "service.json"

    # 1. Authentication failure preserves service.json.
    server = IPCServer(handler=lambda a, p: {"ok": True})
    server.start()
    try:
        write_service_state(port=server.port, token="wrong-token", pid=os.getpid())
        with pytest.raises(IPCAuthenticationError):
            send_ipc_request("ping", timeout=1.0)
        assert state_path.exists()
        assert is_service_running(probe_timeout=0.5) is False
        assert state_path.exists()
    finally:
        server.stop()

    # 2. Transient timeout preserves service.json.
    def _slow_handler(action: str, payload: dict) -> dict:
        time.sleep(0.8)
        return {"message": "pong"}

    slow_server = IPCServer(handler=_slow_handler)
    slow_server.start()
    try:
        write_service_state(port=slow_server.port, token=slow_server.token, pid=os.getpid())
        with pytest.raises(ServiceUnavailableError):
            send_ipc_request("ping", timeout=0.15)
        assert state_path.exists()
    finally:
        slow_server.stop()
        remove_service_state()


def test_ipc_connection_refused_respects_writer_lock(monkeypatch, tmp_path: Path):
    """service.json is removed on ConnectionRefusedError only when writer.lock is not held."""
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path))
    state_path = tmp_path / "service.json"
    lock_path = tmp_path / "writer.lock"

    write_service_state(port=59997, token="abc", pid=99999)
    with FileLock(lock_path, timeout=1.0):
        with pytest.raises(ServiceUnavailableError):
            send_ipc_request("ping", timeout=5.0)
        assert state_path.exists(), "service.json must not be deleted while writer.lock is held"

    # Once writer.lock is released, ConnectionRefusedError confirms stopped state.
    with pytest.raises(ServiceUnavailableError):
        send_ipc_request("ping", timeout=5.0)
    assert not state_path.exists()


def test_ipc_invalid_host_state_rejected_without_connect(monkeypatch, tmp_path: Path):
    """Non-loopback host in service.json is treated as invalid and never connected to."""
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path))
    state_path = tmp_path / "service.json"
    state_path.write_text(
        json.dumps({"host": "example.com", "port": 12345, "token": "tok", "pid": 1}),
        encoding="utf-8",
    )
    with patch.object(socket.socket, "connect") as mock_connect:
        with pytest.raises(ServiceUnavailableError):
            send_ipc_request("ping")
        mock_connect.assert_not_called()
    assert not state_path.exists()


def test_ipc_bounded_workers_reject_excess_connections(monkeypatch, tmp_path: Path):
    """IPCServer caps concurrent workers and returns SERVICE_BUSY under saturation."""
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path))
    entered = threading.Event()
    release = threading.Event()

    def _blocking_handler(action: str, payload: dict) -> dict:
        entered.set()
        release.wait(timeout=3.0)
        return {"ok": True}

    server = IPCServer(handler=_blocking_handler, max_workers=1)
    server.start()
    write_service_state(port=server.port, token=server.token, pid=os.getpid())

    def _raw_request():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2.0)
        sock.connect((server.host, server.port))
        try:
            msg = json.dumps({"token": server.token, "action": "hold", "payload": {}}).encode("utf-8") + b"\n"
            sock.sendall(msg)
            data = bytearray()
            while b"\n" not in data:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data.extend(chunk)
            return json.loads(data.split(b"\n")[0].decode("utf-8"))
        finally:
            sock.close()

    holder_result = {}

    def _run_holder():
        holder_result["resp"] = _raw_request()

    try:
        t = threading.Thread(target=_run_holder)
        t.start()
        assert entered.wait(timeout=2.0)

        busy_resp = _raw_request()
        assert busy_resp["status"] == "error"
        assert busy_resp["code"] == "SERVICE_BUSY"

        release.set()
        t.join(timeout=3.0)
        assert holder_result["resp"]["status"] == "ok"
    finally:
        release.set()
        server.stop()
        remove_service_state()


def test_ipc_handler_error_sanitized(monkeypatch, tmp_path: Path):
    """Unexpected handler exceptions never leak internal details or paths."""
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path))

    def _handler(action: str, payload: dict) -> dict:
        if action == "boom":
            raise RuntimeError(r"C:\secret\internal\db.sqlite failed: sensitive_token_123")
        raise IPCClientError("Project not found.", code="NOT_FOUND")

    server = IPCServer(handler=_handler)
    server.start()
    write_service_state(port=server.port, token=server.token, pid=os.getpid())

    try:
        with pytest.raises(RuntimeError) as exc_boom:
            send_ipc_request("boom")
        assert str(exc_boom.value) == "Internal service error"
        assert "secret" not in str(exc_boom.value).lower()
        assert "sensitive_token_123" not in str(exc_boom.value)

        with pytest.raises(RuntimeError) as exc_client:
            send_ipc_request("missing")
        assert str(exc_client.value) == "Project not found."
    finally:
        server.stop()
        remove_service_state()


def test_daemon_error_responses_omit_filesystem_paths(monkeypatch, tmp_path: Path):
    """ProjectDNAService IPC errors must not expose absolute filesystem paths."""
    data_dir = tmp_path / "svc_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)
    try:
        missing_dir = tmp_path / "does_not_exist_secret_folder"
        with pytest.raises(RuntimeError) as exc:
            send_ipc_request("add_project", {"path": str(missing_dir)})
        assert str(missing_dir) not in str(exc.value)
        assert "does_not_exist_secret_folder" not in str(exc.value)
    finally:
        service.stop()


# ---------------------------------------------------------------------------
# 4. Windows NTFS ACL Security for service.json
# ---------------------------------------------------------------------------

def test_restrict_file_permissions_unsupported_platform_fails_closed(tmp_path: Path):
    """Unsupported platforms must fail safely with ServiceStateSecurityError."""
    target = tmp_path / "service.json"
    target.write_text("{}", encoding="utf-8")
    with patch("projectdna.service.ipc.sys.platform", "plan9"), patch(
        "projectdna.service.ipc.os.name", "unknown"
    ):
        with pytest.raises(ServiceStateSecurityError):
            restrict_file_permissions(target)


def test_write_service_state_cleans_temp_on_acl_failure(monkeypatch, tmp_path: Path):
    """If ACL enforcement fails, write_service_state aborts and removes temp file."""
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path))
    with patch(
        "projectdna.service.ipc.restrict_file_permissions",
        side_effect=ServiceStateSecurityError("ACL failure"),
    ):
        with pytest.raises(ServiceStateSecurityError):
            write_service_state(port=12345, token="secret-tok", pid=os.getpid())

    assert not (tmp_path / "service.json").exists()
    assert not (tmp_path / "service.json.tmp").exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows NTFS ACL verification test")
def test_windows_service_state_protected_ntfs_acl(monkeypatch, tmp_path: Path):
    """On Windows, service.json gets a protected DACL for current user + SYSTEM + Administrators."""
    import ntsecuritycon
    import win32api
    import win32security

    def _assert_protected_acl(path: Path) -> None:
        sd = win32security.GetNamedSecurityInfo(
            str(path),
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION,
        )
        control, _ = sd.GetSecurityDescriptorControl()
        assert bool(control & win32security.SE_DACL_PROTECTED), "DACL must block inherited ACEs"

        dacl = sd.GetSecurityDescriptorDacl()
        assert dacl is not None and dacl.GetAceCount() >= 1

        tok = win32security.OpenProcessToken(
            win32api.GetCurrentProcess(), win32security.TOKEN_QUERY
        )
        try:
            user_sid = win32security.GetTokenInformation(tok, win32security.TokenUser)[0]
        finally:
            win32api.CloseHandle(tok)

        user_sid_str = win32security.ConvertSidToStringSid(user_sid)
        allowed_sids = {
            user_sid_str,
            win32security.ConvertSidToStringSid(
                win32security.CreateWellKnownSid(win32security.WinLocalSystemSid)
            ),
            win32security.ConvertSidToStringSid(
                win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)
            ),
        }
        broad_sids = {
            win32security.ConvertSidToStringSid(
                win32security.CreateWellKnownSid(win32security.WinWorldSid)
            ),
            win32security.ConvertSidToStringSid(
                win32security.CreateWellKnownSid(win32security.WinBuiltinUsersSid)
            ),
            win32security.ConvertSidToStringSid(
                win32security.CreateWellKnownSid(win32security.WinAuthenticatedUserSid)
            ),
        }

        actual_sids = []
        for i in range(dacl.GetAceCount()):
            ace = dacl.GetAce(i)
            (ace_type, ace_flags), access_mask, ace_sid = ace
            sid_str = win32security.ConvertSidToStringSid(ace_sid)
            assert ace_type == win32security.ACCESS_ALLOWED_ACE_TYPE, (
                f"Unexpected ACE type {ace_type} for {sid_str}"
            )
            assert not (ace_flags & win32security.INHERITED_ACE), (
                f"Inherited ACE present for {sid_str}: flags={ace_flags}"
            )
            assert access_mask == ntsecuritycon.FILE_ALL_ACCESS, (
                f"Unexpected access mask {access_mask} for {sid_str}"
            )
            actual_sids.append(sid_str)

        assert len(actual_sids) == len(set(actual_sids)), "Duplicate ACEs in DACL"
        assert set(actual_sids) == allowed_sids, (
            f"DACL SID set mismatch: {set(actual_sids)} != {allowed_sids}"
        )
        assert user_sid_str in actual_sids
        assert not (set(actual_sids) & broad_sids), (
            f"Broad principals present in DACL: {set(actual_sids) & broad_sids}"
        )

    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path))
    state_path = tmp_path / "service.json"

    write_service_state(port=23456, token="acl-test-token", pid=os.getpid())
    assert state_path.exists()
    assert not (tmp_path / "service.json.tmp").exists()
    _assert_protected_acl(state_path)

    # Ensure current user is NOT locked out: read, atomic replace, and delete must work.
    assert read_service_state()["port"] == 23456

    # Atomic replacement must preserve the exact protected ACL, not inherit parent rights.
    write_service_state(port=23457, token="acl-test-token-2", pid=os.getpid())
    assert not (tmp_path / "service.json.tmp").exists()
    assert read_service_state()["port"] == 23457
    _assert_protected_acl(state_path)

    write_service_state(port=23458, token="acl-test-token-3", pid=os.getpid())
    assert read_service_state()["port"] == 23458
    _assert_protected_acl(state_path)

    remove_service_state()
    assert not state_path.exists()
