"""ProjectDNA background service daemon owning database writes, indexing, and IPC."""

import os
import signal
import sqlite3
import sys
import threading
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional

from projectdna.config import (
    get_data_dir,
    get_db_path,
    get_lock_path,
    ensure_data_dir,
)
from projectdna.db.connection import get_rw_connection
from projectdna.db.migration import FileLock
from projectdna.db.repository import ProjectRepository, IndexRepository, normalize_path
from projectdna.db.schema import init_schema
from projectdna.indexer.pipeline import IndexingPipeline
from projectdna.models import ProjectRecord
from projectdna.security import (
    DEFAULT_AUDIT_LIMIT,
    MAX_AUDIT_LIMIT,
    AuditLogRecord,
    ClientIdentity,
    GrantRecord,
    create_client,
    create_grant,
    get_client,
    get_grant,
    list_clients,
    list_grants,
    list_recent_audit_logs,
    record_audit_log,
    revoke_client,
    revoke_grant,
)
from projectdna.security.permissions import (
    parse_permission,
    parse_redaction_policy,
)
from projectdna.service.ipc import (
    IPCClientError,
    IPCServer,
    remove_service_state,
    write_service_state,
)
from projectdna.service.watcher import ProjectWatcherManager


def _parse_positive_int(value: Any, *, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise IPCClientError(
            f"'{field_name}' must be a positive integer.", code="BAD_REQUEST"
        )
    return value


def _optional_positive_int(payload: Dict[str, Any], field_name: str) -> Optional[int]:
    value = payload.get(field_name)
    if value is None:
        return None
    return _parse_positive_int(value, field_name=field_name)


def _optional_nonempty_string(payload: Dict[str, Any], field_name: str) -> Optional[str]:
    value = payload.get(field_name)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise IPCClientError(
            f"'{field_name}' must be a non-empty string when provided.",
            code="BAD_REQUEST",
        )
    return value.strip()


def _optional_text(payload: Dict[str, Any], field_name: str) -> Optional[str]:
    value = payload.get(field_name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise IPCClientError(
            f"'{field_name}' must be a string when provided.",
            code="BAD_REQUEST",
        )
    stripped = value.strip()
    return stripped or None


def _validate_iso_expiry(value: Any) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise IPCClientError(
            "'expires_at' must be an ISO 8601 timestamp string when provided.",
            code="BAD_REQUEST",
        )
    raw = value.strip()
    candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        datetime.fromisoformat(candidate)
    except ValueError:
        raise IPCClientError(
            "'expires_at' must be a valid ISO 8601 timestamp.",
            code="BAD_REQUEST",
        ) from None
    return raw


def _serialize_client(client: ClientIdentity) -> Dict[str, Any]:
    if client.revoked_at is not None:
        status = "revoked"
    elif client.enabled:
        status = "enabled"
    else:
        status = "disabled"
    return {
        "id": client.id,
        "name": client.name,
        "enabled": client.enabled,
        "status": status,
        "created_at": client.created_at,
        "revoked_at": client.revoked_at,
        "notes": client.notes,
    }


def _serialize_grant(grant: GrantRecord) -> Dict[str, Any]:
    return {
        "id": grant.id,
        "client_id": grant.client_id,
        "project_id": grant.project_id,
        "permission": grant.permission,
        "path_pattern": grant.path_pattern,
        "destination": grant.destination,
        "redaction_policy": grant.redaction_policy,
        "expires_at": grant.expires_at,
        "created_at": grant.created_at,
        "revoked_at": grant.revoked_at,
        "status": "revoked" if grant.revoked_at is not None else "active",
    }


def _serialize_audit(record: AuditLogRecord) -> Dict[str, Any]:
    return {
        "id": record.id,
        "timestamp": record.timestamp,
        "client_id": record.client_id,
        "action": record.action,
        "project_id": record.project_id,
        "target_path": record.target_path,
        "decision": record.decision,
        "reason": record.reason,
        "redacted_count": record.redacted_count,
        "destination": record.destination,
    }


def _resolve_grant_project(
    conn: sqlite3.Connection, payload: Dict[str, Any]
) -> Optional[int]:
    supplied = [
        key
        for key in ("project_id", "project_name", "project")
        if payload.get(key) is not None
    ]
    if len(supplied) > 1:
        raise IPCClientError(
            "Specify only one of 'project_id', 'project_name', or 'project'.",
            code="BAD_REQUEST",
        )
    if not supplied:
        return None

    key = supplied[0]
    value = payload.get(key)
    if key == "project_id":
        project_id = _parse_positive_int(value, field_name="project_id")
        if ProjectRepository.get_project_by_id(conn, project_id) is None:
            raise IPCClientError("Project not found.", code="PROJECT_NOT_FOUND")
        return project_id

    if not isinstance(value, str) or not value.strip():
        raise IPCClientError(
            f"'{key}' must be a non-empty string.", code="BAD_REQUEST"
        )
    identifier = value.strip()

    if key == "project_name":
        matches = [
            project
            for project in ProjectRepository.list_projects(conn)
            if project.name.lower() == identifier.lower()
        ]
        if not matches:
            raise IPCClientError("Project not found.", code="PROJECT_NOT_FOUND")
        if len(matches) > 1:
            raise IPCClientError(
                "Multiple projects match that name. Specify project ID or root path.",
                code="AMBIGUOUS_PROJECT",
            )
        return matches[0].id

    try:
        project = ProjectRepository.resolve_project(conn, identifier)
    except ValueError:
        raise IPCClientError(
            "Multiple projects match that name. Specify project ID or root path.",
            code="AMBIGUOUS_PROJECT",
        ) from None
    if project is None:
        raise IPCClientError("Project not found.", code="PROJECT_NOT_FOUND")
    return project.id


class ProjectDNAService:
    """
    Background service owning single-writer database access, live watchers, and IPC.
    """

    def __init__(self, data_dir: Optional[Path] = None):
        self.data_dir = (data_dir or get_data_dir()).resolve()
        self.lock_path = self.data_dir / "writer.lock"
        self.db_path = self.data_dir / "dna.db"

        self.lock: Optional[FileLock] = None
        self.conn: Optional[sqlite3.Connection] = None
        self.ipc_server: Optional[IPCServer] = None
        self.watcher: Optional[ProjectWatcherManager] = None

        self._running = False
        self._started_at = 0.0
        # _db_lock serializes all database access. A condition variable bound to it
        # lets stop() wait for active indexing workers without releasing writer.lock
        # or closing the database connection underneath them.
        self._db_lock = threading.RLock()
        self._worker_cv = threading.Condition(self._db_lock)
        self._db_worker_count = 0
        self._db_worker_stop = False
        # Serializes actual database use across IPC and watcher threads while
        # never being acquired by stop() (which only observes the worker count),
        # so bounded shutdown cannot be blocked by a long-running worker.
        self._db_access_lock = threading.RLock()
        # Serializes concurrent stop() callers; stop() is idempotent.
        self._stop_lock = threading.RLock()
        # Resources whose bounded shutdown did not finish yet; retried by later
        # stop() calls so state is reported and finalized accurately.
        self._retiring_ipc_servers: List[IPCServer] = []
        self._retiring_watchers: List[ProjectWatcherManager] = []

    def start(self, reconcile_on_start: bool = True) -> None:
        """
        Start the background service.
        1. Acquire exclusive OS file lock on writer.lock.
        2. Perform migration and schema initialization under this existing lock.
        3. Start IPC server and publish service.json.
        4. Reconcile registered projects and attach file watchers.
        """
        self.data_dir.mkdir(parents=True, exist_ok=True)

        # 1. Acquire OS file lock continuously
        lock = FileLock(self.lock_path, timeout=5.0)
        try:
            lock.acquire()
        except TimeoutError as e:
            raise RuntimeError(
                f"Another ProjectDNA background service or writer is already running on '{self.data_dir}'."
            ) from e
        self.lock = lock

        try:
            # 2. Initialize database connection and schema under the already-held lock
            self.conn = get_rw_connection(existing_lock=self.lock)
            init_schema(self.conn)

            # 3. Start IPC server
            self.ipc_server = IPCServer(handler=self.dispatch_request)
            self.ipc_server.start()
            write_service_state(
                port=self.ipc_server.port,
                token=self.ipc_server.token,
                pid=os.getpid(),
            )

            # 4. Start file watcher manager
            self.watcher = ProjectWatcherManager(change_callback=self.on_file_changed)
            self.watcher.start()

            # 5. Reconcile active registered projects and attach watchers
            if reconcile_on_start:
                self._startup_reconciliation()

            self._running = True
            self._started_at = time.time()
        except Exception:
            self.stop()
            raise

    @contextmanager
    def _db_worker(self) -> Generator[Optional[sqlite3.Connection], None, None]:
        """Track an active database worker so stop() can wait for it safely.

        Invariant: writer.lock and the database connection are never released or
        closed while this context is entered, because the worker may access the
        connection concurrently on an IPC executor thread.

        The state lock is held only briefly to increment/decrement the worker
        counter (and to capture the connection); the yielded block runs holding
        only the database-access lock so stop() is never blocked behind a
        long-running indexing worker. stop() waits for the counter to reach zero
        before closing the connection or releasing writer.lock.
        """
        with self._db_access_lock:
            with self._db_lock:
                if self._db_worker_stop:
                    raise RuntimeError("Service is stopping; no new database work allowed.")
                self._db_worker_count += 1
                conn = self.conn
            try:
                yield conn
            finally:
                with self._worker_cv:
                    self._db_worker_count -= 1
                    self._worker_cv.notify_all()

    @contextmanager
    def _write_transaction(
        self, conn: sqlite3.Connection
    ) -> Generator[None, None, None]:
        """Run one mutating service operation in an explicit atomic transaction."""
        conn.execute("BEGIN IMMEDIATE;")
        try:
            yield
            conn.execute("COMMIT;")
        except Exception:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise

    def stop(self, timeout: float = 2.0) -> bool:
        """
        Safely stop the background service with bounded waiting.

        Shutdown ordering:
        1. Stop accepting new IPC work and stop live watchers.
        2. Close the listening socket before joining the server thread.
        3. Wait boundedly for active database workers; never release writer.lock
           or close the database connection while a worker may still access it.
        4. Close the database connection and release writer.lock only once no
           worker is active.
        5. Remove service state only after the writer lock is released.

        Returns True when shutdown completed within the deadline; False if a
        worker or IPC/watcher shutdown remained active beyond the deadline
        (writer.lock and the database connection are preserved whenever a DB
        worker remains active). Safe to call repeatedly and concurrently;
        later calls retry unfinished shutdown work.
        """
        with self._stop_lock:
            return self._stop_locked(timeout)

    def _stop_locked(self, timeout: float) -> bool:
        deadline = time.monotonic() + max(0.0, float(timeout))

        def remaining() -> float:
            return max(0.0, deadline - time.monotonic())

        # 1. Stop watchers (cancels pending debounce callbacks; wait boundedly
        #    for in-flight callbacks so they cannot touch the DB underneath us).
        with self._db_lock:
            self._running = False
            self._db_worker_stop = True
            watcher = self.watcher
            self.watcher = None
            if watcher is not None:
                self._retiring_watchers.append(watcher)
            ipc_server = self.ipc_server
            self.ipc_server = None
            if ipc_server is not None:
                self._retiring_ipc_servers.append(ipc_server)
            pending_watchers = list(self._retiring_watchers)
            pending_servers = list(self._retiring_ipc_servers)

        still_watching: List[ProjectWatcherManager] = []
        for pending_watcher in pending_watchers:
            try:
                stopped = pending_watcher.stop(timeout=remaining())
            except Exception:
                stopped = False
            if not stopped:
                still_watching.append(pending_watcher)
        with self._db_lock:
            self._retiring_watchers = still_watching
        watchers_complete = not still_watching

        # 2. Stop IPC servers: close listening socket before joining the server
        #    thread, track/close active client sockets, and wait boundedly for
        #    active workers without discarding their executor.
        still_serving: List[IPCServer] = []
        for pending_server in pending_servers:
            try:
                stopped = pending_server.stop(timeout=remaining())
            except Exception:
                stopped = False
            if not stopped:
                still_serving.append(pending_server)
        with self._db_lock:
            self._retiring_ipc_servers = still_serving
        ipc_complete = not still_serving

        # 3. Wait boundedly for active database workers. Never release writer.lock
        #    or close the connection while a worker remains active.
        workers_done = self._wait_for_db_workers(remaining())

        # 4. Close database connection only once no worker is active.
        if workers_done:
            with self._db_lock:
                if self.conn:
                    try:
                        self.conn.close()
                    except Exception:
                        pass
                    self.conn = None

        # 5. Release writer lock only once the connection is closed / no worker
        #    remains active.
        released_lock = False
        if workers_done:
            with self._db_lock:
                if self.lock:
                    try:
                        self.lock.release()
                    except Exception:
                        pass
                    self.lock = None
                    released_lock = True

        # 6. Remove service state only after this service released its writer lock.
        if released_lock:
            remove_service_state()

        complete = ipc_complete and workers_done and watchers_complete
        return complete

    @property
    def active_db_worker_count(self) -> int:
        with self._db_lock:
            return self._db_worker_count

    def shutdown_report(self) -> Dict[str, Any]:
        """Accurately report remaining worker/state after (or during) shutdown."""
        with self._db_lock:
            return {
                "running": self._running,
                "writer_lock_held": self.lock is not None,
                "connection_open": self.conn is not None,
                "active_db_workers": self._db_worker_count,
                "pending_watchers": len(self._retiring_watchers),
                "pending_ipc_servers": [
                    server.shutdown_report for server in self._retiring_ipc_servers
                ],
                "stopping": self._db_worker_stop,
            }

    def _wait_for_db_workers(self, timeout: float) -> bool:
        """Wait boundedly for all database workers to finish. Returns True if done."""
        if timeout <= 0:
            return self._db_worker_count == 0
        deadline = time.monotonic() + max(0.0, float(timeout))
        with self._worker_cv:
            while self._db_worker_count > 0:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._worker_cv.wait(remaining)
            return self._db_worker_count == 0

    def run_forever(self) -> None:
        """Run service loop until interrupted."""
        self.start()

        def _handle_signal(signum, frame):
            self.stop()
            sys.exit(0)

        try:
            signal.signal(signal.SIGINT, _handle_signal)
            signal.signal(signal.SIGTERM, _handle_signal)
        except (ValueError, AttributeError):
            pass

        try:
            while self._running:
                time.sleep(0.5)
        finally:
            self.stop()

    def _startup_reconciliation(self) -> None:
        """Reconcile all registered projects and attach watchers."""
        with self._db_lock:
            projects = ProjectRepository.list_projects(self.conn)
        for proj in projects:
            p_root = Path(proj.root_path)
            if p_root.exists() and p_root.is_dir():
                try:
                    with self._db_worker() as conn:
                        IndexingPipeline.index_project(conn, proj.id, p_root)
                except Exception:
                    pass
                if self.watcher:
                    self.watcher.watch_project(proj.id, proj.root_path)

    def on_file_changed(self, project_id: int, root_path: Path, file_path: Path) -> None:
        """Handle debounced filesystem event by updating database index."""
        with self._db_worker() as conn:
            if not self._running or not conn:
                return
            try:
                IndexingPipeline.index_single_file(conn, project_id, root_path, file_path)
            except Exception:
                pass

    def _resolve_project(self, identifier: str) -> Optional[ProjectRecord]:
        """Resolve project by ID, canonical root, or display name."""
        if not self.conn:
            return None
        if identifier.isdigit():
            p = ProjectRepository.get_project_by_id(self.conn, int(identifier))
            if p:
                return p

        norm_root = normalize_path(identifier)
        p = ProjectRepository.get_project_by_root(self.conn, norm_root)
        if p:
            return p

        all_projects = ProjectRepository.list_projects(self.conn)
        matches = [x for x in all_projects if x.name.lower() == identifier.lower()]
        if len(matches) == 1:
            return matches[0]
        elif len(matches) > 1:
            raise ValueError(
                f"Multiple projects found with name '{identifier}'. Specify project ID or root path."
            )
        return None

    def dispatch_request(self, action: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Dispatch IPC requests to corresponding service operations."""
        if action == "ping":
            return {
                "message": "pong",
                "pid": os.getpid(),
                "uptime": time.time() - self._started_at,
            }

        elif action == "add_project":
            path_str = payload.get("path")
            if not path_str or not isinstance(path_str, str):
                raise IPCClientError("Payload missing required 'path' parameter.", code="INVALID_ARGUMENT")

            target_path = Path(path_str).resolve()
            if not target_path.exists():
                raise IPCClientError("Project directory does not exist.", code="NOT_FOUND")
            if not target_path.is_dir():
                raise IPCClientError("Target path is not a directory.", code="INVALID_ARGUMENT")

            norm_root = normalize_path(target_path)
            project_name = payload.get("name") or target_path.name
            if not isinstance(project_name, str) or not project_name.strip():
                raise IPCClientError("Project name must be a non-empty string.", code="INVALID_ARGUMENT")

            with self._db_worker() as conn:
                if not conn:
                    raise RuntimeError("Database connection not available.")
                # Check if already registered
                existing = ProjectRepository.get_project_by_root(conn, norm_root)
                if existing:
                    proj = existing
                else:
                    proj = ProjectRepository.create_project(conn, project_name, norm_root)

                # Initial indexing
                summary = IndexingPipeline.index_project(conn, proj.id, target_path)

                # Attach watcher
                if self.watcher:
                    self.watcher.watch_project(proj.id, proj.root_path)

                return {
                    "project_id": proj.id,
                    "name": proj.name,
                    "root_path": proj.root_path,
                    "indexing": summary,
                }

        elif action == "scan_project":
            identifier = payload.get("identifier")
            if not identifier or not isinstance(identifier, str):
                raise IPCClientError("Payload missing required 'identifier' parameter.", code="INVALID_ARGUMENT")

            with self._db_worker() as conn:
                if not conn:
                    raise RuntimeError("Database connection not available.")
                try:
                    proj = self._resolve_project(identifier)
                except ValueError as exc:
                    raise IPCClientError(
                        "Multiple projects match that name. Specify project ID or root path.",
                        code="AMBIGUOUS_PROJECT",
                    ) from exc
                if not proj:
                    raise IPCClientError("Project not found.", code="NOT_FOUND")

                root_path = Path(proj.root_path)
                if not root_path.exists():
                    raise IPCClientError("Project root directory is missing on disk.", code="NOT_FOUND")

                summary = IndexingPipeline.index_project(conn, proj.id, root_path)
                return {
                    "project_id": proj.id,
                    "name": proj.name,
                    "root_path": proj.root_path,
                    "changes": summary,
                }

        elif action == "remove_project":
            identifier = payload.get("identifier")
            if not identifier or not isinstance(identifier, str):
                raise IPCClientError("Payload missing required 'identifier' parameter.", code="INVALID_ARGUMENT")

            with self._db_worker():
                if not self.conn:
                    raise RuntimeError("Database connection not available.")
                try:
                    proj = self._resolve_project(identifier)
                except ValueError as exc:
                    raise IPCClientError(
                        "Multiple projects match that name. Specify project ID or root path.",
                        code="AMBIGUOUS_PROJECT",
                    ) from exc
                if not proj:
                    raise IPCClientError("Project not found.", code="NOT_FOUND")

                # Detach watcher
                if self.watcher:
                    self.watcher.unwatch_project(proj.id)

                # Delete from database (never touches original files!)
                success = ProjectRepository.delete_project(self.conn, proj.id)
                return {
                    "project_id": proj.id,
                    "name": proj.name,
                    "root_path": proj.root_path,
                    "removed": success,
                }

        elif action == "client.create":
            name = payload.get("name")
            if not isinstance(name, str) or not name.strip():
                raise IPCClientError(
                    "Payload requires a non-empty 'name' string.", code="BAD_REQUEST"
                )
            notes = payload.get("notes")
            if notes is not None and not isinstance(notes, str):
                raise IPCClientError(
                    "'notes' must be a string when provided.", code="BAD_REQUEST"
                )
            clean_notes = notes.strip() if isinstance(notes, str) else None
            if not clean_notes:
                clean_notes = None

            with self._db_worker() as conn:
                if not conn:
                    raise RuntimeError("Database connection not available.")
                with self._write_transaction(conn):
                    registration = create_client(
                        conn, name.strip(), notes=clean_notes
                    )
                return {
                    "client_id": registration.client_id,
                    "name": registration.name,
                    "token": registration.token,
                }

        elif action == "client.list":
            with self._db_worker() as conn:
                if not conn:
                    raise RuntimeError("Database connection not available.")
                clients = list_clients(conn)
                return {"clients": [_serialize_client(client) for client in clients]}

        elif action == "client.revoke":
            client_id = _parse_positive_int(
                payload.get("client_id"), field_name="client_id"
            )
            with self._db_worker() as conn:
                if not conn:
                    raise RuntimeError("Database connection not available.")
                with self._write_transaction(conn):
                    existing = get_client(conn, client_id)
                    if existing is None:
                        raise IPCClientError(
                            "Client not found.", code="CLIENT_NOT_FOUND"
                        )
                    already_revoked = existing.revoked_at is not None
                    if not already_revoked:
                        revoke_client(conn, client_id)
                return {
                    "client_id": client_id,
                    "revoked": True,
                    "status": "revoked",
                    "already_revoked": already_revoked,
                }

        elif action == "grant.create":
            client_id = _parse_positive_int(
                payload.get("client_id"), field_name="client_id"
            )
            permission_raw = payload.get("permission")
            if not isinstance(permission_raw, str) or not permission_raw.strip():
                raise IPCClientError(
                    "Payload requires a 'permission' string.", code="BAD_REQUEST"
                )
            try:
                permission = parse_permission(permission_raw.strip())
            except ValueError:
                raise IPCClientError(
                    "Unknown permission.", code="BAD_REQUEST"
                ) from None

            redaction_raw = payload.get("redaction_policy", "block")
            if redaction_raw is None:
                redaction_raw = "block"
            if not isinstance(redaction_raw, str):
                raise IPCClientError(
                    "'redaction_policy' must be one of block, redact, allow.",
                    code="BAD_REQUEST",
                )
            try:
                redaction_policy = parse_redaction_policy(redaction_raw)
            except ValueError:
                raise IPCClientError(
                    "Unknown redaction policy.", code="BAD_REQUEST"
                ) from None

            path_pattern = _optional_nonempty_string(payload, "path_pattern")
            destination = _optional_nonempty_string(payload, "destination")
            expires_at = _validate_iso_expiry(payload.get("expires_at"))

            with self._db_worker() as conn:
                if not conn:
                    raise RuntimeError("Database connection not available.")
                with self._write_transaction(conn):
                    if get_client(conn, client_id) is None:
                        raise IPCClientError(
                            "Client not found.", code="CLIENT_NOT_FOUND"
                        )
                    project_id = _resolve_grant_project(conn, payload)
                    grant = create_grant(
                        conn,
                        client_id=client_id,
                        permission=permission,
                        project_id=project_id,
                        path_pattern=path_pattern,
                        destination=destination,
                        redaction_policy=redaction_policy,
                        expires_at=expires_at,
                    )
                return _serialize_grant(grant)

        elif action == "grant.list":
            client_id = _optional_positive_int(payload, "client_id")
            with self._db_worker() as conn:
                if not conn:
                    raise RuntimeError("Database connection not available.")
                if client_id is not None and get_client(conn, client_id) is None:
                    raise IPCClientError(
                        "Client not found.", code="CLIENT_NOT_FOUND"
                    )
                grants = list_grants(conn, client_id=client_id)
                return {"grants": [_serialize_grant(grant) for grant in grants]}

        elif action == "grant.revoke":
            grant_id = _parse_positive_int(
                payload.get("grant_id"), field_name="grant_id"
            )
            with self._db_worker() as conn:
                if not conn:
                    raise RuntimeError("Database connection not available.")
                with self._write_transaction(conn):
                    existing = get_grant(conn, grant_id)
                    if existing is None:
                        raise IPCClientError(
                            "Grant not found.", code="GRANT_NOT_FOUND"
                        )
                    already_revoked = existing.revoked_at is not None
                    if not already_revoked:
                        revoke_grant(conn, grant_id)
                return {
                    "grant_id": grant_id,
                    "revoked": True,
                    "status": "revoked",
                    "already_revoked": already_revoked,
                }

        elif action == "audit.record":
            client_id = _optional_positive_int(payload, "client_id")
            action_raw = payload.get("action")
            if not isinstance(action_raw, str) or not action_raw.strip():
                raise IPCClientError(
                    "Payload requires an 'action' string.", code="BAD_REQUEST"
                )
            try:
                audit_permission = parse_permission(action_raw.strip())
            except ValueError:
                raise IPCClientError("Unknown audit action.", code="BAD_REQUEST") from None

            allowed = payload.get("allowed")
            if not isinstance(allowed, bool):
                raise IPCClientError(
                    "'allowed' must be a boolean.", code="BAD_REQUEST"
                )
            reason = payload.get("reason")
            if not isinstance(reason, str) or not reason.strip():
                raise IPCClientError(
                    "Payload requires a 'reason' string.", code="BAD_REQUEST"
                )
            project_id = _optional_positive_int(payload, "project_id")
            target_path = _optional_text(payload, "target_path")
            destination = _optional_text(payload, "destination")
            redacted_count = payload.get("redacted_count", 0)
            if redacted_count is None:
                redacted_count = 0
            if (
                isinstance(redacted_count, bool)
                or not isinstance(redacted_count, int)
                or redacted_count < 0
            ):
                raise IPCClientError(
                    "'redacted_count' must be a non-negative integer.",
                    code="BAD_REQUEST",
                )

            with self._db_worker() as conn:
                if not conn:
                    raise RuntimeError("Database connection not available.")
                with self._write_transaction(conn):
                    if client_id is not None and get_client(conn, client_id) is None:
                        raise IPCClientError(
                            "Client not found.", code="CLIENT_NOT_FOUND"
                        )
                    audit_id = record_audit_log(
                        conn,
                        client_id=client_id,
                        action=audit_permission.value,
                        allowed=allowed,
                        reason=reason.strip(),
                        project_id=project_id,
                        target_path=target_path,
                        redacted_count=redacted_count,
                        destination=destination,
                    )
                return {"audit_id": audit_id, "recorded": True}

        elif action == "audit.list":
            client_id = _optional_positive_int(payload, "client_id")
            limit = payload.get("limit", DEFAULT_AUDIT_LIMIT)
            if limit is None:
                limit = DEFAULT_AUDIT_LIMIT
            if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
                raise IPCClientError(
                    "'limit' must be a positive integer.", code="BAD_REQUEST"
                )
            bounded_limit = min(limit, MAX_AUDIT_LIMIT)
            with self._db_worker() as conn:
                if not conn:
                    raise RuntimeError("Database connection not available.")
                records = list_recent_audit_logs(
                    conn, client_id=client_id, limit=bounded_limit
                )
                return {
                    "audit_logs": [_serialize_audit(record) for record in records],
                    "limit": bounded_limit,
                }

        elif action == "status":
            with self._db_worker():
                if not self.conn:
                    raise RuntimeError("Database connection not available.")
                projects = ProjectRepository.list_projects(self.conn)
                return {
                    "pid": os.getpid(),
                    "uptime": time.time() - self._started_at,
                    "port": self.ipc_server.port if self.ipc_server else None,
                    "projects": [
                        {
                            "id": p.id,
                            "name": p.name,
                            "root_path": p.root_path,
                            "last_scanned_at": str(p.last_scanned_at) if p.last_scanned_at else None,
                        }
                        for p in projects
                    ],
                }

        elif action == "stop":
            # Schedule delayed stop in a thread so this IPC response can be returned cleanly
            def _stop_soon():
                time.sleep(0.1)
                self.stop()

            threading.Thread(target=_stop_soon, daemon=True).start()
            return {"stopping": True}

        else:
            raise IPCClientError("Unknown action.", code="UNKNOWN_ACTION")


def main():
    service = ProjectDNAService()
    try:
        service.run_forever()
    except Exception as e:
        print(f"Service error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
