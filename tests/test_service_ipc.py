"""Unit and integration tests for localhost TCP IPC server and client."""

import json
import os
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import pytest

from projectdna.service.ipc import (
    IPCServer,
    send_ipc_request,
    write_service_state,
    remove_service_state,
    read_service_state,
    ServiceUnavailableError,
    IPCAuthenticationError,
    IPCProtocolError,
    MAX_PAYLOAD_SIZE,
    is_writer_lock_held,
)
from projectdna.db.migration import FileLock


def test_ipc_roundtrip(monkeypatch, tmp_path: Path):
    """Authenticated IPC roundtrip request and response."""
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path))

    def dummy_handler(action: str, payload: dict) -> dict:
        if action == "echo":
            return {"echoed": payload.get("text")}
        raise ValueError(f"Unknown action {action}")

    server = IPCServer(handler=dummy_handler)
    server.start()

    write_service_state(port=server.port, token=server.token, pid=1234)

    try:
        response = send_ipc_request("echo", {"text": "hello_projectdna"})
        assert response.get("echoed") == "hello_projectdna"
    finally:
        server.stop()
        remove_service_state()


def test_ipc_authentication_rejection(monkeypatch, tmp_path: Path):
    """Requests with invalid authentication tokens are rejected."""
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path))

    server = IPCServer(handler=lambda a, p: {"status": "ok"})
    server.start()

    # Write wrong token in service.json
    write_service_state(port=server.port, token="invalid_token_hex_string", pid=1234)

    try:
        with pytest.raises(IPCAuthenticationError) as exc_info:
            send_ipc_request("ping")
        assert "Authentication" in str(exc_info.value)
    finally:
        server.stop()
        remove_service_state()


def test_ipc_service_unavailable(monkeypatch, tmp_path: Path):
    """When service is not running or port is unreachable, ServiceUnavailableError is raised."""
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path))

    # Case 1: No service.json
    remove_service_state()
    with pytest.raises(ServiceUnavailableError):
        send_ipc_request("ping")

    # Case 2: Dead port - raises ServiceUnavailableError and unlinks stale state file
    write_service_state(port=59999, token="abc", pid=99999)
    state_file = tmp_path / "service.json"
    assert state_file.exists()
    with pytest.raises(ServiceUnavailableError):
        send_ipc_request("ping")
    assert not state_file.exists(), "Stale service state file was not unlinked on connection failure"


def test_ipc_payload_size_limit(monkeypatch, tmp_path: Path):
    """Oversized payloads exceeding MAX_PAYLOAD_SIZE are rejected."""
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path))

    server = IPCServer(handler=lambda a, p: {})
    server.start()
    write_service_state(port=server.port, token=server.token, pid=1234)

    try:
        huge_payload = {"data": "x" * (MAX_PAYLOAD_SIZE + 100)}
        with pytest.raises(IPCProtocolError) as exc_info:
            send_ipc_request("huge", huge_payload)
        assert "exceeds max limit" in str(exc_info.value)
    finally:
        server.stop()
        remove_service_state()


def test_ipc_malformed_and_unauthenticated_requests(monkeypatch, tmp_path: Path):
    """Server rejects unauthenticated, malformed JSON, and non-object requests."""
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path))

    server = IPCServer(handler=lambda a, p: {"result": "ok"})
    server.start()

    def _send_raw(raw_bytes: bytes) -> dict:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2.0)
        sock.connect((server.host, server.port))
        try:
            sock.sendall(raw_bytes)
            res = bytearray()
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                res.extend(chunk)
                if b"\n" in res:
                    break
            line = res.split(b"\n")[0].decode("utf-8")
            return json.loads(line)
        finally:
            sock.close()

    try:
        # 1. Malformed JSON
        r1 = _send_raw(b"this is not json\n")
        assert r1["status"] == "error"
        assert r1["code"] == "BAD_REQUEST"

        # 2. Non-dict JSON (e.g. array or primitive)
        r2 = _send_raw(b"[1, 2, 3]\n")
        assert r2["status"] == "error"
        assert r2["code"] == "BAD_REQUEST"

        # 3. Missing/invalid token
        r3 = _send_raw(json.dumps({"token": "wrong_token", "action": "ping"}).encode("utf-8") + b"\n")
        assert r3["status"] == "error"
        assert r3["code"] == "AUTH_FAILED"

        # 4. Valid token but invalid schema (action is integer)
        r4 = _send_raw(json.dumps({"token": server.token, "action": 12345}).encode("utf-8") + b"\n")
        assert r4["status"] == "error"
        assert r4["code"] == "BAD_SCHEMA"

        # 5. Valid request succeeds
        r5 = _send_raw(json.dumps({"token": server.token, "action": "test", "payload": {}}).encode("utf-8") + b"\n")
        assert r5["status"] == "ok"
        assert r5["data"]["result"] == "ok"

    finally:
        server.stop()


def test_service_state_atomic_write_and_read(monkeypatch, tmp_path: Path):
    """write_service_state writes atomically and read_service_state reads valid state."""
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path))

    state_file = tmp_path / "service.json"
    assert not state_file.exists()

    write_service_state(port=12345, token="tok123", pid=9876)
    assert state_file.exists()

    state = read_service_state()
    assert state is not None
    assert state["port"] == 12345
    assert state["token"] == "tok123"
    assert state["pid"] == 9876

    remove_service_state()
    assert not state_file.exists()


def test_ipc_request_total_deadline_is_monotonic(monkeypatch, tmp_path: Path):
    """Trickled bytes must not extend the total per-request deadline."""
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path))

    server = IPCServer(
        handler=lambda a, p: {"ok": True},
        request_timeout=0.35,
        shutdown_timeout=2.0,
    )
    server.start()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(2.0)
        sock.connect((server.host, server.port))
        stop_trickle = threading.Event()

        def _trickle():
            for _ in range(20):
                if stop_trickle.wait(0.08):
                    break
                try:
                    sock.sendall(b"x")
                except OSError:
                    break

        sock.sendall(b"{")
        trickle_thread = threading.Thread(target=_trickle)
        start = time.monotonic()
        trickle_thread.start()
        try:
            data = sock.recv(4096)
        except socket.timeout:
            data = b"<client-timeout>"
        elapsed = time.monotonic() - start
        stop_trickle.set()
        trickle_thread.join(timeout=2.0)

        # Total deadline is 0.35s; trickling lasts ~1.6s, so the server must have
        # rejected/closed well before trickling would finish.
        assert elapsed < 0.9, f"server waited {elapsed:.2f}s despite total request deadline"
        assert data == b"" or b"REQUEST_TIMEOUT" in data, data
    finally:
        try:
            sock.close()
        except OSError:
            pass
        assert server.stop(timeout=2.0) is True


# ---------------------------------------------------------------------------
# Finding C: writer-lock correctness
# ---------------------------------------------------------------------------

def _hold_lock_in_subprocess(lock_path: str, ready: str, hold_seconds: float) -> None:
    """Child entry point: acquire writer.lock, signal ready, then hold it."""
    import time as _time
    from projectdna.db.migration import FileLock

    fl = FileLock(Path(lock_path), timeout=5.0)
    fl.acquire()
    try:
        Path(ready).write_text("ready", encoding="utf-8")
        _time.sleep(hold_seconds)
    finally:
        fl.release()


def test_writer_lock_empty_locked_file_detection(tmp_path: Path):
    """An empty writer.lock that is currently locked must be detected as held."""
    lock_path = tmp_path / "writer.lock"
    lock_path.write_bytes(b"")

    fl = FileLock(lock_path, timeout=1.0)
    fl.acquire()
    try:
        assert is_writer_lock_held(lock_path) is True, "locked empty file must probe as held"
    finally:
        fl.release()

    assert is_writer_lock_held(lock_path) is False, "unlocked empty file must probe as not held"


def test_writer_lock_cross_process_detection(tmp_path: Path, monkeypatch):
    """A lock held by another process must be detected cross-process."""
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(tmp_path))
    lock_path = tmp_path / "writer.lock"
    lock_path.write_bytes(b"")
    ready = tmp_path / "child_ready.txt"

    proc = subprocess.Popen(
        [sys.executable, "-c", f"import sys; sys.path.insert(0, r'{os.getcwd()}'); " +
         f"from tests.test_service_ipc import _hold_lock_in_subprocess; " +
         f"_hold_lock_in_subprocess(r'{lock_path}', r'{ready}', 2.0)"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.time() + 5.0
        while not ready.exists() and time.time() < deadline:
            time.sleep(0.05)
        assert ready.exists(), "child did not acquire the lock in time"
        assert is_writer_lock_held(lock_path) is True, "cross-process held lock must probe as held"
    finally:
        proc.wait(timeout=5)


def test_writer_lock_concurrent_probes(tmp_path: Path):
    """Concurrent non-blocking probes must not observe each other's probe lock."""
    lock_path = tmp_path / "writer.lock"
    lock_path.write_bytes(b"")

    with ThreadPoolExecutor(max_workers=16) as executor:
        results = list(executor.map(lambda _: is_writer_lock_held(lock_path), range(200)))

    # No process holds the lock, so every probe must report not-held.
    assert all(r is False for r in results), results


def test_writer_lock_missing_lockfile(tmp_path: Path):
    """A missing lockfile probes as not-held and is not created by the probe."""
    monkeypatch_dir = tmp_path
    lock_path = monkeypatch_dir / "writer.lock"
    assert not lock_path.exists()

    assert is_writer_lock_held(lock_path) is False
    assert not lock_path.exists(), "read-only probe must not create the lockfile"

    # Using the default configured path also must not create a file.
    default_path = Path("nonexistent_writer.lock_probe")
    assert is_writer_lock_held(default_path) is False
    assert not default_path.exists()


def test_writer_lock_custom_data_dir_default_path(tmp_path: Path, monkeypatch):
    """Default probe path follows PROJECTDNA_DATA_DIR and stays read-only."""
    custom = tmp_path / "custom_data"
    custom.mkdir()
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(custom))
    lock_path = custom / "writer.lock"

    assert is_writer_lock_held() is False
    assert not lock_path.exists(), "probe must not create lockfile in custom data dir"

    fl = FileLock(lock_path, timeout=1.0)
    fl.acquire()
    try:
        assert is_writer_lock_held() is True
    finally:
        fl.release()
    assert is_writer_lock_held() is False


def test_writer_lock_pid_metadata_is_not_proof_of_ownership(tmp_path: Path):
    """A live PID recorded in an unlocked lockfile must not count as ownership."""
    lock_path = tmp_path / "writer.lock"
    # Record this live process's PID in the file while no OS lock is held.
    lock_path.write_text(f"pid={os.getpid()}\ntime=0\n", encoding="utf-8")
    assert is_writer_lock_held(lock_path) is False

    # Conversely, an empty file that is genuinely locked is detected.
    lock_path.write_bytes(b"")
    fl = FileLock(lock_path, timeout=1.0)
    fl.acquire()
    try:
        assert is_writer_lock_held(lock_path) is True
    finally:
        fl.release()
    assert is_writer_lock_held(lock_path) is False
