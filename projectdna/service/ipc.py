"""Localhost TCP IPC server and client for ProjectDNA."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
import secrets
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from projectdna.config import get_lock_path, get_service_state_path

MAX_PAYLOAD_SIZE = 1024 * 1024  # 1 MB max payload
MAX_IPC_WORKERS = 16
DEFAULT_IPC_TIMEOUT = 10.0
ALLOWED_IPC_HOSTS = frozenset({"127.0.0.1"})


class ServiceUnavailableError(Exception):
    """Raised when the ProjectDNA background service is unreachable or not running."""
    pass


class IPCAuthenticationError(Exception):
    """Raised when an IPC request fails authentication."""
    pass


class IPCProtocolError(Exception):
    """Raised when an IPC request or response violates protocol specifications."""
    pass


class IPCClientError(Exception):
    """Explicit client-safe error whose message may be returned over IPC."""

    def __init__(self, message: str, code: str = "REQUEST_ERROR"):
        super().__init__(message)
        self.message = message
        self.code = code


class ServiceStateSecurityError(RuntimeError):
    """Raised when secure ACL/permission enforcement on service.json fails."""
    pass


def _validate_service_state(state: Any) -> Optional[Dict[str, Any]]:
    """Return state dict if structurally valid and loopback-bound, else None."""
    if not isinstance(state, dict):
        return None
    host = state.get("host", "127.0.0.1")
    port = state.get("port")
    token = state.get("token")
    if not isinstance(host, str) or host not in ALLOWED_IPC_HOSTS:
        return None
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        return None
    if not isinstance(token, str) or not token:
        return None
    return state


def is_writer_lock_held(lock_path: Optional[Path] = None) -> bool:
    """
    Non-blockingly probe whether another process/handle holds ``writer.lock``.

    Never creates the lock file. Returns ``True`` if locked or if lock state
    cannot be determined (fail-safe against deleting active service state).
    """
    target = Path(lock_path) if lock_path is not None else get_lock_path()
    if not target.exists():
        return False

    try:
        fh = open(target, "r+b")
    except PermissionError:
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True

    acquired = False
    try:
        if sys.platform == "win32":
            import msvcrt

            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        acquired = True
        return False
    except (OSError, IOError):
        return True
    finally:
        if acquired:
            try:
                if sys.platform == "win32":
                    import msvcrt

                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except (OSError, IOError):
                pass
        try:
            fh.close()
        except (OSError, IOError):
            pass


def _restrict_file_permissions_windows(path: Path) -> None:
    """
    Apply a protected NTFS DACL granting access only to the current user,
    LOCAL SYSTEM, and BUILTIN Administrators (removing inherited ACEs).
    """
    try:
        import ntsecuritycon
        import win32api
        import win32security
    except ImportError as exc:
        raise ServiceStateSecurityError(
            "pywin32 is required to enforce Windows NTFS ACLs on service.json."
        ) from exc

    token_handle = None
    try:
        token_handle = win32security.OpenProcessToken(
            win32api.GetCurrentProcess(), win32security.TOKEN_QUERY
        )
        user_sid = win32security.GetTokenInformation(token_handle, win32security.TokenUser)[0]
        system_sid = win32security.CreateWellKnownSid(win32security.WinLocalSystemSid)
        admins_sid = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid)

        dacl = win32security.ACL()
        seen_sids = set()
        for sid in (user_sid, system_sid, admins_sid):
            sid_str = win32security.ConvertSidToStringSid(sid)
            if sid_str not in seen_sids:
                seen_sids.add(sid_str)
                dacl.AddAccessAllowedAce(
                    win32security.ACL_REVISION,
                    ntsecuritycon.FILE_ALL_ACCESS,
                    sid,
                )

        # PROTECTED_DACL_SECURITY_INFORMATION blocks inheritance from parent dirs
        # so tokens remain private even under a custom PROJECTDNA_DATA_DIR.
        win32security.SetNamedSecurityInfo(
            str(path),
            win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION
            | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            dacl,
            None,
        )
    except Exception as exc:
        if isinstance(exc, ServiceStateSecurityError):
            raise
        raise ServiceStateSecurityError(
            f"Failed to enforce Windows NTFS ACL on '{path}'."
        ) from exc
    finally:
        if token_handle is not None:
            try:
                win32api.CloseHandle(token_handle)
            except Exception:
                pass


def restrict_file_permissions(path: Path) -> None:
    """
    Restrict ``path`` to the current user (and required system principals on Windows).

    Fails closed by raising ``ServiceStateSecurityError`` on unsupported platforms
    or when secure ACL/permission enforcement fails.
    """
    if sys.platform == "win32":
        _restrict_file_permissions_windows(path)
    elif sys.platform in ("linux", "darwin") or os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError as exc:
            raise ServiceStateSecurityError(
                f"Failed to enforce POSIX 0600 permissions on '{path}'."
            ) from exc
    else:
        raise ServiceStateSecurityError(
            f"Secure service-state file permissions are not supported on platform '{sys.platform}'."
        )


def read_service_state() -> Optional[Dict[str, Any]]:
    """Read service state file if it exists and is valid JSON."""
    state_path = get_service_state_path()
    if not state_path.exists():
        return None
    try:
        content = state_path.read_text(encoding="utf-8")
        if not content.strip():
            return None
        return json.loads(content)
    except Exception:
        return None


def write_service_state(port: int, token: str, pid: int) -> None:
    """Write service state to service.json with atomic replacement and restricted ACLs."""
    state_path = get_service_state_path()
    state_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = state_path.with_suffix(".json.tmp")

    state_data = {
        "host": "127.0.0.1",
        "port": port,
        "token": token,
        "pid": pid,
        "started_at": time.time(),
    }
    encoded = json.dumps(state_data, indent=2).encode("utf-8")

    # Create temp file empty and restrict ACL/mode BEFORE writing the IPC token.
    flags = os.O_CREAT | os.O_WRONLY | os.O_TRUNC
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(str(temp_path), flags, 0o600)
    try:
        os.close(fd)
        fd = -1
        restrict_file_permissions(temp_path)
        with open(temp_path, "wb") as fh:
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temp_path, state_path)
        restrict_file_permissions(state_path)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass
        raise


def remove_service_state() -> None:
    """Safely remove service state file."""
    state_path = get_service_state_path()
    if state_path.exists():
        try:
            state_path.unlink()
        except OSError:
            pass


def _remove_state_if_stopped() -> bool:
    """Remove service.json only when writer.lock confirms no active service holds it."""
    if not is_writer_lock_held():
        remove_service_state()
        return True
    return False


def send_ipc_request(
    action: str,
    payload: Optional[Dict[str, Any]] = None,
    timeout: float = DEFAULT_IPC_TIMEOUT,
    cleanup_stale: bool = True,
) -> Dict[str, Any]:
    """
    Send an authenticated request to the running background service via localhost TCP.
    Returns the parsed response dictionary or raises ServiceUnavailableError / IPCAuthenticationError.

    Security invariant: transient timeouts and authentication failures never delete
    ``service.json``. Stale state is removed only when ``cleanup_stale`` is True and
    the service is independently confirmed stopped (``writer.lock`` not held) or the
    state file is conclusively invalid.
    """
    state_path = get_service_state_path()
    if not state_path.exists():
        raise ServiceUnavailableError(
            "ProjectDNA background service is not running (service state file not found)."
        )

    raw_state = read_service_state()
    state = _validate_service_state(raw_state)
    if state is None:
        if cleanup_stale:
            _remove_state_if_stopped()
        raise ServiceUnavailableError("Invalid or corrupted ProjectDNA service state file.")

    host = state["host"]
    port = state["port"]
    token = state["token"]

    request_data = {
        "token": token,
        "action": action,
        "payload": payload or {},
    }
    encoded = json.dumps(request_data).encode("utf-8") + b"\n"
    if len(encoded) > MAX_PAYLOAD_SIZE:
        raise IPCProtocolError(f"Request payload exceeds max limit of {MAX_PAYLOAD_SIZE} bytes.")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        sock.sendall(encoded)

        # Read response line
        response_bytes = bytearray()
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response_bytes.extend(chunk)
            if b"\n" in response_bytes or len(response_bytes) > MAX_PAYLOAD_SIZE:
                break

        if not response_bytes:
            raise ServiceUnavailableError("Service closed connection without returning a response.")

        line = response_bytes.split(b"\n")[0].decode("utf-8", errors="replace")
        response = json.loads(line)
    except ConnectionRefusedError as e:
        if cleanup_stale:
            _remove_state_if_stopped()
        raise ServiceUnavailableError(f"Could not connect to ProjectDNA service at {host}:{port}: {e}")
    except (TimeoutError, socket.timeout) as e:
        # Transient timeout does not prove the service exited; preserve service.json.
        raise ServiceUnavailableError(f"IPC request timed out connecting to ProjectDNA service at {host}:{port}: {e}")
    except json.JSONDecodeError as e:
        raise IPCProtocolError(f"Malformed response from service: {e}")
    finally:
        try:
            sock.close()
        except OSError:
            pass

    if not isinstance(response, dict):
        raise IPCProtocolError("Malformed response from service: expected JSON object.")

    status = response.get("status")
    if status == "error":
        err_msg = response.get("message", "Unknown service error")
        code = response.get("code")
        if code == "AUTH_FAILED":
            raise IPCAuthenticationError(f"Authentication rejected by service: {err_msg}")
        raise RuntimeError(err_msg)

    return response.get("data", {})


class IPCServer:
    """
    Bounded-concurrency localhost TCP server managing IPC request dispatching with token validation.
    """

    def __init__(
        self,
        handler: Callable[[str, Dict[str, Any]], Dict[str, Any]],
        host: str = "127.0.0.1",
        token: Optional[str] = None,
        max_workers: int = MAX_IPC_WORKERS,
    ):
        if max_workers < 1:
            raise ValueError("max_workers must be at least 1.")
        self.host = host
        self.token = token or secrets.token_hex(32)
        self.handler = handler
        self.max_workers = max_workers

        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((self.host, 0))
        self._server_sock.listen(16)
        self._server_sock.settimeout(1.0)  # Allows checking self._running periodically
        self.port = self._server_sock.getsockname()[1]

        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._worker_slots = threading.BoundedSemaphore(self.max_workers)
        self._executor: Optional[ThreadPoolExecutor] = None

    def start(self) -> None:
        """Start the IPC server in a background thread."""
        self._running = True
        self._executor = ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix="ProjectDNA-IPC-Worker",
        )
        self._thread = threading.Thread(target=self._serve, name="ProjectDNA-IPC-Server", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop the IPC server, reject new work, and close listening socket."""
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        if self._executor is not None:
            self._executor.shutdown(wait=True, cancel_futures=True)
            self._executor = None
        try:
            self._server_sock.close()
        except OSError:
            pass

    def _serve(self) -> None:
        while self._running:
            try:
                client_sock, _ = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            if not self._worker_slots.acquire(blocking=False):
                self._reject_busy(client_sock)
                continue

            if self._executor is None:
                self._worker_slots.release()
                try:
                    client_sock.close()
                except OSError:
                    pass
                break

            try:
                self._executor.submit(self._handle_client_slot, client_sock)
            except RuntimeError:
                self._worker_slots.release()
                try:
                    client_sock.close()
                except OSError:
                    pass

    def _reject_busy(self, client_sock: socket.socket) -> None:
        try:
            client_sock.settimeout(0.1)
            # Drain any already-sent request bytes briefly so Windows does not
            # issue TCP RST before the client reads SERVICE_BUSY.
            try:
                client_sock.recv(4096)
            except OSError:
                pass
            resp = {"status": "error", "message": "Service busy", "code": "SERVICE_BUSY"}
            client_sock.sendall(json.dumps(resp).encode("utf-8") + b"\n")
            try:
                client_sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        except OSError:
            pass
        finally:
            try:
                client_sock.close()
            except OSError:
                pass

    def _handle_client_slot(self, client_sock: socket.socket) -> None:
        try:
            self._handle_client(client_sock)
        finally:
            self._worker_slots.release()

    def _handle_client(self, client_sock: socket.socket) -> None:
        client_sock.settimeout(5.0)
        try:
            raw_data = bytearray()
            while True:
                chunk = client_sock.recv(4096)
                if not chunk:
                    break
                raw_data.extend(chunk)
                if b"\n" in raw_data or len(raw_data) > MAX_PAYLOAD_SIZE:
                    break

            if not raw_data:
                return

            if len(raw_data) > MAX_PAYLOAD_SIZE:
                resp = {"status": "error", "message": "Payload exceeds maximum limit", "code": "PAYLOAD_TOO_LARGE"}
                client_sock.sendall(json.dumps(resp).encode("utf-8") + b"\n")
                return

            line = raw_data.split(b"\n")[0].decode("utf-8", errors="replace")
            try:
                req = json.loads(line)
            except json.JSONDecodeError:
                resp = {"status": "error", "message": "Malformed JSON request", "code": "BAD_REQUEST"}
                client_sock.sendall(json.dumps(resp).encode("utf-8") + b"\n")
                return

            if not isinstance(req, dict):
                resp = {"status": "error", "message": "Request must be a JSON object", "code": "BAD_REQUEST"}
                client_sock.sendall(json.dumps(resp).encode("utf-8") + b"\n")
                return

            # Validate authentication token using constant-time comparison
            req_token = req.get("token", "")
            if not isinstance(req_token, str) or not secrets.compare_digest(req_token, self.token):
                resp = {"status": "error", "message": "Authentication failed", "code": "AUTH_FAILED"}
                client_sock.sendall(json.dumps(resp).encode("utf-8") + b"\n")
                return

            action = req.get("action")
            payload = req.get("payload", {})
            if not isinstance(action, str) or not isinstance(payload, dict):
                resp = {"status": "error", "message": "Invalid request schema", "code": "BAD_SCHEMA"}
                client_sock.sendall(json.dumps(resp).encode("utf-8") + b"\n")
                return

            # Dispatch action; never leak raw internal exceptions or filesystem paths.
            try:
                data = self.handler(action, payload)
                resp = {"status": "ok", "data": data}
            except IPCClientError as e:
                resp = {"status": "error", "message": e.message, "code": e.code}
            except Exception:
                resp = {"status": "error", "message": "Internal service error", "code": "HANDLER_ERROR"}

            client_sock.sendall(json.dumps(resp).encode("utf-8") + b"\n")
        except Exception:
            pass
        finally:
            try:
                client_sock.close()
            except OSError:
                pass
