"""Local-only administration dashboard server for ProjectDNA.

The dashboard is intentionally split along the single-writer boundary:

* Read-only GET endpoints open strict ``mode=ro`` SQLite connections.
* Mutating POST endpoints never open SQLite; they route exclusively through the
  background service IPC (``ensure_service_running`` + ``send_ipc_request``).
* The HTTP server binds only to ``127.0.0.1`` and requires a per-server random
  CSRF token (injected into the HTML page) for every state-changing request.
"""

from __future__ import annotations

from datetime import datetime
import html
import json
import re
import secrets
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, TypeVar
from urllib.parse import parse_qs, urlsplit

from projectdna.db.connection import get_ro_connection
from projectdna.db.repository import ProjectRepository
from projectdna.db.schema import SchemaVersionError
from projectdna.security import (
    DEFAULT_AUDIT_LIMIT,
    MAX_AUDIT_LIMIT,
    list_clients,
    list_grants,
    list_recent_audit_logs,
)
from projectdna.security.permissions import (
    parse_permission,
    parse_redaction_policy,
)
from projectdna.service.ipc import (
    IPCAuthenticationError,
    IPCProtocolError,
    IPCRemoteError,
    ServiceUnavailableError,
    send_ipc_request,
)
from projectdna.service.manager import ensure_service_running, is_service_running

LOOPBACK_HOST = "127.0.0.1"
DEFAULT_DASHBOARD_PORT = 8765
CSRF_HEADER = "X-ProjectDNA-CSRF"
CSRF_PLACEHOLDER = "__PROJECTDNA_CSRF_TOKEN__"
MAX_REQUEST_BODY_BYTES = 64 * 1024
_STATIC_INDEX_PATH = Path(__file__).resolve().parent / "static" / "index.html"

_CLIENT_REVOKE_RE = re.compile(r"^/api/clients/([1-9][0-9]*)/revoke$")
_GRANT_REVOKE_RE = re.compile(r"^/api/grants/([1-9][0-9]*)/revoke$")
_POSITIVE_INT_RE = re.compile(r"^[1-9][0-9]*$")

_CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

_T = TypeVar("_T")


class _HttpError(Exception):
    """A safe, structured error to return from the dashboard HTTP layer."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def validate_loopback_host(host: str) -> str:
    """Validate that a dashboard host is the strict loopback address."""
    value = host.strip() if isinstance(host, str) else ""
    if value != LOOPBACK_HOST:
        raise ValueError(
            "Dashboard host must be the loopback address "
            f"{LOOPBACK_HOST}; refusing non-loopback host {host!r}."
        )
    return LOOPBACK_HOST


def _validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError("Dashboard port must be an integer between 0 and 65535.")
    return port


def _iso_text(value: Any) -> Optional[str]:
    return str(value) if value is not None else None


def _serialize_client(client: Any) -> Dict[str, Any]:
    """Serialize a client identity without ever exposing token hashes."""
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
        "created_at": _iso_text(client.created_at),
        "revoked_at": _iso_text(client.revoked_at),
        "notes": client.notes,
    }


def _serialize_grant(grant: Any) -> Dict[str, Any]:
    return {
        "id": grant.id,
        "client_id": grant.client_id,
        "project_id": grant.project_id,
        "permission": grant.permission,
        "path_pattern": grant.path_pattern,
        "destination": grant.destination,
        "redaction_policy": grant.redaction_policy,
        "expires_at": _iso_text(grant.expires_at),
        "created_at": _iso_text(grant.created_at),
        "revoked_at": _iso_text(grant.revoked_at),
        "status": "revoked" if grant.revoked_at is not None else "active",
    }


def _serialize_audit(record: Any) -> Dict[str, Any]:
    return {
        "id": record.id,
        "timestamp": _iso_text(record.timestamp),
        "client_id": record.client_id,
        "action": record.action,
        "project_id": record.project_id,
        "target_path": record.target_path,
        "decision": record.decision,
        "reason": record.reason,
        "redacted_count": record.redacted_count,
        "destination": record.destination,
    }


def _strip_token_hashes(value: Any) -> Any:
    """Defense in depth: remove any token_hash keys from IPC results."""
    if isinstance(value, dict):
        return {
            key: _strip_token_hashes(item)
            for key, item in value.items()
            if key != "token_hash"
        }
    if isinstance(value, list):
        return [_strip_token_hashes(item) for item in value]
    return value


def _require_nonempty_string(body: Dict[str, Any], field: str) -> str:
    value = body.get(field)
    if not isinstance(value, str) or not value.strip():
        raise _HttpError(
            400, "INVALID_ARGUMENT", f"'{field}' must be a non-empty string."
        )
    return value.strip()


def _optional_string(body: Dict[str, Any], field: str) -> Optional[str]:
    if field not in body or body[field] is None:
        return None
    value = body[field]
    if not isinstance(value, str):
        raise _HttpError(
            400, "INVALID_ARGUMENT", f"'{field}' must be a string when provided."
        )
    return value


def _optional_nonempty_string(body: Dict[str, Any], field: str) -> Optional[str]:
    value = _optional_string(body, field)
    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        raise _HttpError(
            400,
            "INVALID_ARGUMENT",
            f"'{field}' must be a non-empty string when provided.",
        )
    return stripped


def _require_positive_int(body: Dict[str, Any], field: str) -> int:
    value = body.get(field)
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise _HttpError(
            400, "INVALID_ARGUMENT", f"'{field}' must be a positive integer."
        )
    return value


def _optional_iso_expiry(body: Dict[str, Any], field: str) -> Optional[str]:
    value = _optional_string(body, field)
    if value is None:
        return None
    raw = value.strip()
    if not raw:
        raise _HttpError(
            400,
            "INVALID_ARGUMENT",
            f"'{field}' must be an ISO 8601 timestamp string when provided.",
        )
    candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        datetime.fromisoformat(candidate)
    except ValueError:
        raise _HttpError(
            400, "INVALID_ARGUMENT", f"'{field}' must be a valid ISO 8601 timestamp."
        ) from None
    return raw


def _build_client_create_payload(body: Dict[str, Any]) -> Dict[str, Any]:
    payload: Dict[str, Any] = {"name": _require_nonempty_string(body, "name")}
    if "notes" in body and body["notes"] is not None:
        notes = _optional_string(body, "notes")
        if notes is not None and notes.strip():
            payload["notes"] = notes.strip()
    return payload


def _build_grant_create_payload(body: Dict[str, Any]) -> Dict[str, Any]:
    client_id = _require_positive_int(body, "client_id")
    permission_raw = _require_nonempty_string(body, "permission")
    try:
        permission = parse_permission(permission_raw)
    except ValueError:
        raise _HttpError(400, "INVALID_ARGUMENT", "Unknown permission.") from None

    redaction_raw = body.get("redaction_policy", "block")
    if redaction_raw is None:
        redaction_raw = "block"
    if not isinstance(redaction_raw, str) or not redaction_raw.strip():
        raise _HttpError(
            400,
            "INVALID_ARGUMENT",
            "'redaction_policy' must be one of block, redact, allow.",
        )
    try:
        redaction_policy = parse_redaction_policy(redaction_raw.strip())
    except ValueError:
        raise _HttpError(
            400, "INVALID_ARGUMENT", "Unknown redaction policy."
        ) from None

    payload: Dict[str, Any] = {
        "client_id": client_id,
        "permission": permission.value,
        "redaction_policy": redaction_policy.value,
    }

    project_fields = [
        field
        for field in ("project_id", "project_name", "project")
        if body.get(field) is not None
    ]
    if len(project_fields) > 1:
        raise _HttpError(
            400,
            "INVALID_ARGUMENT",
            "Specify only one of 'project_id', 'project_name', or 'project'.",
        )
    if project_fields:
        project_field = project_fields[0]
        if project_field == "project_id":
            payload["project_id"] = _require_positive_int(body, "project_id")
        else:
            payload[project_field] = _require_nonempty_string(body, project_field)

    for field in ("path_pattern", "destination"):
        value = _optional_nonempty_string(body, field)
        if value is not None:
            payload[field] = value

    expires_at = _optional_iso_expiry(body, "expires_at")
    if expires_at is not None:
        payload["expires_at"] = expires_at
    return payload


class _DashboardHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler: type,
        dashboard: "DashboardServer",
    ):
        self.dashboard = dashboard
        super().__init__(server_address, handler)


class _DashboardRequestHandler(BaseHTTPRequestHandler):
    server_version = "ProjectDNA-Dashboard/1.0"
    sys_version = ""

    @property
    def _dashboard(self) -> "DashboardServer":
        return self.server.dashboard  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        # Keep request logs quiet: query strings can contain local admin
        # filters and there is no need to echo request details to stderr.
        return

    def _drain_request_body(self) -> None:
        """Consume a small unread request body before closing the connection.

        On Windows, closing a socket while the peer's request body is still
        unread can emit a TCP reset that discards the response we just wrote
        (for example a 403 CSRF rejection). Draining bounded bodies keeps
        error responses reliable.
        """
        if getattr(self, "_body_consumed", False):
            return
        self._body_consumed = True
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return
        try:
            length = int(raw_length)
        except (TypeError, ValueError):
            return
        if length <= 0 or length > MAX_REQUEST_BODY_BYTES:
            return
        remaining = length
        try:
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 8192))
                if not chunk:
                    break
                remaining -= len(chunk)
        except OSError:
            pass

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        data: bytes,
    ) -> None:
        self._drain_request_body()
        self.close_connection = True
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", _CONTENT_SECURITY_POLICY)
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        data = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode(
            "utf-8"
        )
        self._send_bytes(status, "application/json; charset=utf-8", data)

    def _send_html(self, status: int, page: str) -> None:
        self._send_bytes(status, "text/html; charset=utf-8", page.encode("utf-8"))

    def _run_safely(self, handler: Callable[[], None]) -> None:
        try:
            handler()
        except _HttpError as exc:
            self._send_json(exc.status, {"error": exc.message, "code": exc.code})
        except Exception:
            self._send_json(
                500,
                {"error": "Internal dashboard error.", "code": "INTERNAL_ERROR"},
            )

    def _require_allowed_host(self) -> None:
        """Reject requests whose Host header does not target the loopback URL.

        Binding to loopback is not sufficient by itself against DNS rebinding;
        requiring the exact loopback Host value keeps browser requests scoped
        to the local dashboard origin.
        """
        host_header = self.headers.get("Host")
        dashboard = self._dashboard
        allowed = {
            dashboard.host.lower(),
            f"{dashboard.host}:{dashboard.port}".lower(),
        }
        if host_header is None or host_header.strip().lower() not in allowed:
            raise _HttpError(
                400,
                "INVALID_HOST",
                "Request Host header does not match the local dashboard address.",
            )

    def _enforce_csrf(self) -> None:
        provided = self.headers.get(CSRF_HEADER)
        expected = self._dashboard.csrf_token
        if not provided or not secrets.compare_digest(
            provided.encode("utf-8"), expected.encode("utf-8")
        ):
            raise _HttpError(
                403,
                "CSRF_TOKEN_INVALID",
                "Missing or invalid CSRF token.",
            )

    def _read_json_body(self) -> Dict[str, Any]:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            raise _HttpError(
                400, "INVALID_REQUEST", "Content-Length header is required."
            )
        try:
            length = int(raw_length)
        except (TypeError, ValueError):
            raise _HttpError(
                400, "INVALID_REQUEST", "Invalid Content-Length header."
            ) from None
        if length <= 0:
            raise _HttpError(
                400, "INVALID_REQUEST", "Request body must not be empty."
            )
        if length > MAX_REQUEST_BODY_BYTES:
            raise _HttpError(
                400, "PAYLOAD_TOO_LARGE", "Request body is too large."
            )
        raw = self.rfile.read(length)
        self._body_consumed = True
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise _HttpError(
                400, "INVALID_JSON", "Request body must be valid JSON."
            ) from None
        if not isinstance(parsed, dict):
            raise _HttpError(
                400,
                "INVALID_ARGUMENT",
                "Request body must be a JSON object.",
            )
        return parsed

    def _read_db(self, operation: Callable[[sqlite3.Connection], _T]) -> _T:
        try:
            conn = get_ro_connection()
        except FileNotFoundError:
            raise _HttpError(
                503,
                "DATABASE_UNAVAILABLE",
                "ProjectDNA database is not available yet. Start the service or "
                "register a project with 'dna add'.",
            ) from None
        except SchemaVersionError:
            raise _HttpError(
                503,
                "SCHEMA_VERSION_ERROR",
                "Database schema version is not compatible with this dashboard. "
                "Run 'dna service start' to migrate or update ProjectDNA.",
            ) from None
        except sqlite3.Error:
            raise _HttpError(
                503, "DATABASE_ERROR", "Database is unavailable."
            ) from None
        try:
            return operation(conn)
        except sqlite3.Error:
            raise _HttpError(
                503, "DATABASE_ERROR", "Database read failed."
            ) from None
        finally:
            conn.close()

    @staticmethod
    def _query_positive_int(query: Dict[str, List[str]], field: str) -> Optional[int]:
        values = query.get(field)
        if not values:
            return None
        raw = values[0].strip()
        if not _POSITIVE_INT_RE.fullmatch(raw):
            raise _HttpError(
                400, "INVALID_ARGUMENT", f"'{field}' must be a positive integer."
            )
        return int(raw)

    @staticmethod
    def _status_for_ipc_error(code: Optional[str]) -> int:
        if code in {
            "CLIENT_NOT_FOUND",
            "GRANT_NOT_FOUND",
            "PROJECT_NOT_FOUND",
            "NOT_FOUND",
        }:
            return 404
        if code in {"BAD_REQUEST", "INVALID_ARGUMENT", "AMBIGUOUS_PROJECT"}:
            return 400
        return 503

    def _ipc_write(self, action: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        try:
            ensure_service_running()
        except ServiceUnavailableError:
            raise _HttpError(
                503,
                "SERVICE_UNAVAILABLE",
                "ProjectDNA background service is unavailable. Start it with "
                "'dna service start' and try again.",
            ) from None
        except Exception:
            raise _HttpError(
                503,
                "SERVICE_UNAVAILABLE",
                "ProjectDNA background service is unavailable.",
            ) from None

        try:
            result = send_ipc_request(action, payload)
        except ServiceUnavailableError:
            raise _HttpError(
                503,
                "SERVICE_UNAVAILABLE",
                "ProjectDNA background service is unavailable. Start it with "
                "'dna service start' and try again.",
            ) from None
        except IPCAuthenticationError:
            raise _HttpError(
                503,
                "SERVICE_UNAVAILABLE",
                "Background service authentication failed.",
            ) from None
        except IPCProtocolError:
            raise _HttpError(
                503,
                "SERVICE_UNAVAILABLE",
                "Background service returned an invalid response.",
            ) from None
        except IPCRemoteError as exc:
            status = self._status_for_ipc_error(exc.code)
            if status == 503:
                raise _HttpError(
                    503,
                    "SERVICE_UNAVAILABLE",
                    "Background service could not complete the request.",
                ) from None
            message = (
                exc.message
                if isinstance(exc.message, str) and exc.message
                else "Background service rejected the request."
            )
            raise _HttpError(status, exc.code or "IPC_REQUEST_FAILED", message) from None
        except Exception:
            raise _HttpError(
                503,
                "SERVICE_UNAVAILABLE",
                "Background service request failed.",
            ) from None

        if not isinstance(result, dict):
            raise _HttpError(
                503,
                "SERVICE_UNAVAILABLE",
                "Background service returned an invalid response.",
            )
        return _strip_token_hashes(result)

    # ------------------------------------------------------------------
    # GET routes (strictly read-only SQLite)
    # ------------------------------------------------------------------

    def _reset_body_state(self) -> None:
        self._body_consumed = False

    def do_GET(self) -> None:
        self._reset_body_state()
        self._run_safely(self._handle_get)

    def _method_not_allowed(self) -> None:
        self._require_allowed_host()
        raise _HttpError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")

    def do_HEAD(self) -> None:
        self._reset_body_state()
        self._run_safely(self._method_not_allowed)

    def _handle_get(self) -> None:
        self._require_allowed_host()
        split = urlsplit(self.path)
        path = split.path

        if path in ("/", "/index.html"):
            self._send_html(200, self._dashboard.render_index())
            return

        query = parse_qs(split.query, keep_blank_values=True)

        if path == "/api/overview":
            def load_overview(conn: sqlite3.Connection) -> Dict[str, int]:
                counts: Dict[str, int] = {}
                for key, table in (
                    ("projects", "projects"),
                    ("clients", "clients"),
                    ("grants", "grants"),
                    ("audit_logs", "audit_logs"),
                ):
                    row = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
                    counts[key] = int(row[0]) if row is not None else 0
                return counts

            counts = self._read_db(load_overview)
            running = bool(is_service_running())
            self._send_json(
                200,
                {
                    "service_running": running,
                    "service_status": "running" if running else "stopped",
                    "counts": counts,
                },
            )
            return

        if path == "/api/projects":
            def load_projects(conn: sqlite3.Connection) -> Dict[str, Any]:
                projects = ProjectRepository.list_projects(conn)
                stats_rows = conn.execute(
                    """
                    SELECT project_id, COUNT(*) AS file_count,
                           COALESCE(SUM(CASE WHEN has_syntax_error THEN 1 ELSE 0 END), 0)
                               AS syntax_error_count
                    FROM files
                    GROUP BY project_id
                    """
                ).fetchall()
                stats = {int(row["project_id"]): row for row in stats_rows}
                serialized = []
                for project in projects:
                    project_stats = stats.get(int(project.id))
                    serialized.append(
                        {
                            "id": project.id,
                            "name": project.name,
                            "root_path": project.root_path,
                            "status": project.status,
                            "created_at": _iso_text(project.created_at),
                            "last_scanned_at": _iso_text(project.last_scanned_at),
                            "file_count": (
                                int(project_stats["file_count"])
                                if project_stats is not None
                                else 0
                            ),
                            "syntax_error_count": (
                                int(project_stats["syntax_error_count"])
                                if project_stats is not None
                                else 0
                            ),
                        }
                    )
                return {"count": len(serialized), "projects": serialized}

            self._send_json(200, self._read_db(load_projects))
            return

        if path == "/api/clients":
            def load_clients(conn: sqlite3.Connection) -> Dict[str, Any]:
                clients = [_serialize_client(c) for c in list_clients(conn)]
                return {"count": len(clients), "clients": clients}

            self._send_json(200, self._read_db(load_clients))
            return

        if path == "/api/grants":
            client_id = self._query_positive_int(query, "client_id")

            def load_grants(conn: sqlite3.Connection) -> Dict[str, Any]:
                grants = [
                    _serialize_grant(grant)
                    for grant in list_grants(conn, client_id=client_id)
                ]
                return {
                    "count": len(grants),
                    "client_id": client_id,
                    "grants": grants,
                }

            self._send_json(200, self._read_db(load_grants))
            return

        if path == "/api/audit":
            client_id = self._query_positive_int(query, "client_id")
            limit_values = query.get("limit")
            if not limit_values:
                limit = DEFAULT_AUDIT_LIMIT
            else:
                raw_limit = limit_values[0].strip()
                if not _POSITIVE_INT_RE.fullmatch(raw_limit):
                    raise _HttpError(
                        400,
                        "INVALID_ARGUMENT",
                        "'limit' must be a positive integer.",
                    )
                limit = min(int(raw_limit), MAX_AUDIT_LIMIT)

            def load_audit(conn: sqlite3.Connection) -> Dict[str, Any]:
                records = [
                    _serialize_audit(record)
                    for record in list_recent_audit_logs(
                        conn, client_id=client_id, limit=limit
                    )
                ]
                return {
                    "count": len(records),
                    "client_id": client_id,
                    "limit": limit,
                    "audit_logs": records,
                }

            self._send_json(200, self._read_db(load_audit))
            return

        raise _HttpError(404, "NOT_FOUND", "Endpoint not found.")

    # ------------------------------------------------------------------
    # State-changing routes (CSRF-protected, daemon IPC only)
    # ------------------------------------------------------------------

    def do_POST(self) -> None:
        self._reset_body_state()
        self._run_safely(self._handle_post)

    def _handle_post(self) -> None:
        self._require_allowed_host()
        self._enforce_csrf()
        split = urlsplit(self.path)
        path = split.path

        if path == "/api/clients":
            body = self._read_json_body()
            payload = _build_client_create_payload(body)
            result = self._ipc_write("client.create", payload)
            self._send_json(200, result)
            return

        if path == "/api/grants":
            body = self._read_json_body()
            payload = _build_grant_create_payload(body)
            result = self._ipc_write("grant.create", payload)
            self._send_json(200, result)
            return

        match = _CLIENT_REVOKE_RE.fullmatch(path)
        if match is not None:
            client_id = int(match.group(1))
            result = self._ipc_write("client.revoke", {"client_id": client_id})
            self._send_json(200, result)
            return

        match = _GRANT_REVOKE_RE.fullmatch(path)
        if match is not None:
            grant_id = int(match.group(1))
            result = self._ipc_write("grant.revoke", {"grant_id": grant_id})
            self._send_json(200, result)
            return

        raise _HttpError(404, "NOT_FOUND", "Endpoint not found.")

    def _reject_unsupported_state_change(self) -> None:
        self._require_allowed_host()
        self._enforce_csrf()
        raise _HttpError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")

    def do_DELETE(self) -> None:
        self._reset_body_state()
        self._run_safely(self._reject_unsupported_state_change)

    def do_PUT(self) -> None:
        self._reset_body_state()
        self._run_safely(self._reject_unsupported_state_change)

    def do_PATCH(self) -> None:
        self._reset_body_state()
        self._run_safely(self._reject_unsupported_state_change)

    def do_OPTIONS(self) -> None:
        self._reset_body_state()
        self._run_safely(self._reject_unsupported_state_change)


class DashboardServer:
    """Loopback-only dashboard HTTP server with per-server CSRF protection."""

    def __init__(
        self,
        host: str = LOOPBACK_HOST,
        port: int = DEFAULT_DASHBOARD_PORT,
    ):
        validated_host = validate_loopback_host(host)
        validated_port = _validate_port(port)
        self.host = validated_host
        self.csrf_token = secrets.token_urlsafe(32)
        self._index_template = _STATIC_INDEX_PATH.read_text(encoding="utf-8")
        if CSRF_PLACEHOLDER not in self._index_template:
            raise RuntimeError("Dashboard HTML template is missing the CSRF placeholder.")
        self._httpd = _DashboardHTTPServer(
            (self.host, validated_port), _DashboardRequestHandler, self
        )
        self.server_address = self._httpd.server_address
        self.port = int(self._httpd.server_address[1])
        self.url = f"http://{self.host}:{self.port}/"
        self._thread: Optional[threading.Thread] = None

    def render_index(self) -> str:
        token = html.escape(self.csrf_token, quote=True)
        return self._index_template.replace(CSRF_PLACEHOLDER, token)

    def serve_forever(self, poll_interval: float = 0.2) -> None:
        self._httpd.serve_forever(poll_interval=float(poll_interval))

    def start(self) -> threading.Thread:
        """Start serving in a daemon thread (useful for tests/embedding)."""
        if self._thread is None:
            self._thread = threading.Thread(
                target=self.serve_forever,
                name="projectdna-dashboard",
                daemon=True,
            )
            self._thread.start()
        return self._thread

    def shutdown(self) -> None:
        self._httpd.shutdown()

    def server_close(self) -> None:
        self._httpd.server_close()

    def close(self) -> None:
        self._httpd.server_close()

    def stop(self) -> None:
        """Stop a background-started server and release its listening socket."""
        try:
            self._httpd.shutdown()
        finally:
            self._httpd.server_close()
        if (
            self._thread is not None
            and self._thread.is_alive()
            and threading.current_thread() is not self._thread
        ):
            self._thread.join(timeout=2.0)

    def __enter__(self) -> "DashboardServer":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._thread is not None:
            self.stop()
        else:
            self.close()


def create_dashboard_server(
    host: str = LOOPBACK_HOST,
    port: int = DEFAULT_DASHBOARD_PORT,
) -> DashboardServer:
    """Create a loopback-only dashboard server instance."""
    return DashboardServer(host=host, port=port)
