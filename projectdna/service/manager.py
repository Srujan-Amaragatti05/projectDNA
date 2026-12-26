"""Service lifecycle manager for starting, stopping, and probing the background service."""

import os
import subprocess
import sys
import time
from typing import Optional

from projectdna.service.ipc import (
    IPCAuthenticationError,
    ServiceUnavailableError,
    is_writer_lock_held,
    read_service_state,
    remove_service_state,
    send_ipc_request,
)


def _pid_is_alive(pid: int) -> bool:
    """Return True if ``pid`` refers to a live process (fail-safe on uncertainty)."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False

    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetExitCodeProcess.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        process_query_limited_information = 0x1000
        still_active = 259
        error_invalid_parameter = 87
        error_access_denied = 5

        handle = kernel32.OpenProcess(
            process_query_limited_information, False, int(pid)
        )
        if not handle:
            error = ctypes.get_last_error()
            if error == error_invalid_parameter:
                return False
            if error == error_access_denied:
                return True
            # Fail safe: only treat a PID as dead when conclusively absent.
            return True
        try:
            exit_code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return True
            return exit_code.value == still_active
        finally:
            kernel32.CloseHandle(handle)

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def pid_is_alive(pid: int) -> bool:
    """Public wrapper around the cross-platform PID liveness probe."""
    return _pid_is_alive(pid)


def cleanup_stale_service_state() -> bool:
    """Remove ``service.json`` only when its recorded PID is dead and no writer holds the lock.

    This is intentionally conservative: PID metadata is never used to remove state
    for a live process, and the writer lock must be unheld so an active service is
    never disrupted. Returns True when a stale state file was removed.
    """
    state = read_service_state()
    if not isinstance(state, dict):
        return False
    pid = state.get("pid")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    if pid_is_alive(pid):
        return False
    if is_writer_lock_held():
        return False
    remove_service_state()
    return True


def is_service_running(probe_timeout: float = 1.0, cleanup_stale: bool = True) -> bool:
    """
    Check if the background service is actively running and responding to authenticated IPC.

    Does not delete ``service.json`` on authentication failure, transient timeouts,
    or while ``writer.lock`` indicates an active service process.
    """
    state = read_service_state()
    if state is None:
        return False

    try:
        data = send_ipc_request("ping", timeout=probe_timeout, cleanup_stale=cleanup_stale)
        return data.get("message") == "pong"
    except IPCAuthenticationError:
        return False
    except ServiceUnavailableError:
        return False
    except Exception:
        return False


def start_service_detached(timeout: float = 5.0) -> bool:
    """
    Spawn the background service daemon as an independent detached process.
    Waits up to timeout seconds for the service to become ready.
    """
    if is_service_running():
        return True

    cmd = [sys.executable, "-m", "projectdna.service.daemon"]

    creationflags = 0
    if sys.platform == "win32":
        creationflags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP

    # Run detached in background
    subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        creationflags=creationflags,
    )

    # Poll until ready
    deadline = time.time() + timeout
    while time.time() < deadline:
        if is_service_running(probe_timeout=0.5):
            return True
        time.sleep(0.2)

    return False


def stop_service(timeout: float = 5.0) -> bool:
    """
    Gracefully stop the running background service via IPC.
    Waits up to timeout seconds for termination.
    """
    if not is_service_running():
        if not is_writer_lock_held():
            remove_service_state()
        return True

    try:
        send_ipc_request("stop", timeout=2.0, cleanup_stale=False)
    except Exception:
        pass

    deadline = time.time() + timeout
    while time.time() < deadline:
        if not is_service_running(probe_timeout=0.5):
            return True
        time.sleep(0.2)

    if not is_writer_lock_held():
        remove_service_state()
    return False


def ensure_service_running(timeout: float = 5.0) -> None:
    """
    Ensure the background service is running; spawn detached if needed.
    Raises ServiceUnavailableError if the service fails to start.
    """
    if not is_service_running():
        success = start_service_detached(timeout=timeout)
        if not success:
            raise ServiceUnavailableError(
                "ProjectDNA background service could not be started. "
                "Ensure no orphaned writer lock exists and try again."
            )
