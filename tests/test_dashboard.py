"""Focused tests for the local ProjectDNA administration dashboard."""

import http.client
import json
import re
import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from projectdna.cli import app
from projectdna.dashboard import server as dashboard_server
from projectdna.dashboard.server import (
    CSRF_HEADER,
    DashboardServer,
    validate_loopback_host,
)
from projectdna.db.connection import get_rw_connection
from projectdna.db.repository import ProjectRepository
from projectdna.db.schema import init_schema
from projectdna.security import (
    Permission,
    create_client,
    create_grant,
    record_audit_log,
    revoke_client,
)
from projectdna.service.daemon import ProjectDNAService
from projectdna.service.ipc import IPCRemoteError, ServiceUnavailableError

runner = CliRunner()

_UNSET = object()


def _combined_output(result) -> str:
    stderr = getattr(result, "stderr", "") or ""
    return (result.stdout or "") + stderr


def _request(
    server: DashboardServer,
    method: str,
    path: str,
    *,
    body=_UNSET,
    csrf=None,
    headers=None,
):
    connection = http.client.HTTPConnection(server.host, server.port, timeout=5)
    try:
        request_headers = dict(headers or {})
        data = None
        if body is not _UNSET:
            if isinstance(body, (bytes, bytearray)):
                data = bytes(body)
            elif isinstance(body, str):
                data = body.encode("utf-8")
            else:
                data = json.dumps(body).encode("utf-8")
                request_headers.setdefault("Content-Type", "application/json")
        if csrf is not None:
            request_headers[CSRF_HEADER] = csrf
        connection.request(method, path, body=data, headers=request_headers)
        response = connection.getresponse()
        raw = response.read()
        response_headers = {key.lower(): value for key, value in response.getheaders()}
        return response.status, response_headers, raw
    finally:
        connection.close()


def _json(raw: bytes):
    return json.loads(raw.decode("utf-8"))


def _setup_security_db(tmp_path: Path, monkeypatch, *, audit_count: int = 0):
    data_dir = tmp_path / "dashboard_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    db_path = data_dir / "dna.db"
    conn = get_rw_connection(db_path)
    init_schema(conn)

    project = ProjectRepository.create_project(
        conn, "DashboardProject", (tmp_path / "dashboard_project").as_posix()
    )
    client_a = create_client(
        conn, "reader-a", token="plaintext-token-a", notes="Alpha client"
    )
    client_b = create_client(conn, "reader-b", token="plaintext-token-b")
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
        client_id=client_a.client_id,
        permission=Permission.FILE_CONTEXT,
        project_id=project.id,
    )
    grant_c = create_grant(
        conn,
        client_id=client_b.client_id,
        permission=Permission.SYMBOL_SEARCH,
    )

    for index in range(audit_count):
        owner = client_a.client_id if index < 300 else client_b.client_id
        record_audit_log(
            conn,
            client_id=owner,
            action="CODE_SEARCH",
            allowed=index % 2 == 0,
            reason="audit-event-" + str(index),
            project_id=project.id,
            target_path="src/file_" + str(index) + ".py",
        )

    conn.close()
    return {
        "data_dir": data_dir,
        "db_path": db_path,
        "project": project,
        "client_a": client_a,
        "client_b": client_b,
        "grant_a": grant_a,
        "grant_b": grant_b,
        "grant_c": grant_c,
    }


@pytest.fixture
def dashboard():
    server = DashboardServer(host="127.0.0.1", port=0)
    server.start()
    try:
        yield server
    finally:
        server.stop()


# ---------------------------------------------------------------------------
# Host validation and page security
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "0.0.0.0",
        "localhost",
        "::1",
        "127.0.0.2",
        "192.168.1.10",
        "example.com",
        "",
    ],
)
def test_dashboard_rejects_non_loopback_hosts(host):
    with pytest.raises(ValueError, match="127\\.0\\.0\\.1"):
        validate_loopback_host(host)

    with pytest.raises(ValueError, match="127\\.0\\.0\\.1"):
        DashboardServer(host=host, port=0)


def test_dashboard_accepts_only_exact_loopback_after_trimming():
    assert validate_loopback_host("127.0.0.1") == "127.0.0.1"
    assert validate_loopback_host(" 127.0.0.1 ") == "127.0.0.1"


def test_dashboard_serves_offline_html_with_csrf_and_no_external_assets(dashboard):
    status, headers, raw = _request(dashboard, "GET", "/")
    page = raw.decode("utf-8")

    assert status == 200
    assert headers["content-type"].startswith("text/html")
    assert headers["cache-control"] == "no-store"
    assert headers["x-content-type-options"] == "nosniff"
    assert "default-src 'self'" in headers["content-security-policy"]

    assert dashboard.csrf_token in page
    assert "__PROJECTDNA_CSRF_TOKEN__" not in page
    assert 'name="projectdna-csrf-token"' in page

    for section in ("Overview", "Projects", "Clients", "Grants", "Audit Log"):
        assert section in page

    # Frontend is fully offline: no external scripts, styles, fonts, or links.
    assert not re.search(r"https?://", page, re.IGNORECASE)
    assert not re.search(r"<script[^>]+\bsrc\s*=", page, re.IGNORECASE)
    assert not re.search(r"<link[^>]+\bhref\s*=", page, re.IGNORECASE)
    assert "cdn" not in page.lower()

    # Dynamic values must be rendered via textContent, never raw HTML APIs.
    assert "textContent" in page
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
        assert forbidden not in page


def test_dashboard_generates_distinct_csrf_tokens_for_each_server():
    first = DashboardServer(host="127.0.0.1", port=0)
    second = DashboardServer(host="127.0.0.1", port=0)
    try:
        assert first.csrf_token != second.csrf_token
        assert len(first.csrf_token) >= 32
        assert first.port != second.port or first.port == 0
        assert first.url == f"http://127.0.0.1:{first.port}/"
    finally:
        first.server_close()
        second.server_close()


def test_dashboard_rejects_unexpected_host_header(dashboard, monkeypatch):
    calls = []
    monkeypatch.setattr(
        dashboard_server,
        "ensure_service_running",
        lambda *a, **k: calls.append("ensure"),
    )
    monkeypatch.setattr(
        dashboard_server,
        "send_ipc_request",
        lambda *a, **k: calls.append("send"),
    )

    for host_header in ("evil.example:8765", "localhost:8765", ""):
        status, _, raw = _request(
            dashboard, "GET", "/api/clients", headers={"Host": host_header}
        )
        assert status == 400
        assert _json(raw)["code"] == "INVALID_HOST"

        status, _, raw = _request(
            dashboard,
            "POST",
            "/api/clients",
            body={"name": "agent"},
            csrf=dashboard.csrf_token,
            headers={"Host": host_header},
        )
        assert status == 400
        assert _json(raw)["code"] == "INVALID_HOST"

    # The exact loopback Host with the server's port is accepted.
    status, _, raw = _request(
        dashboard,
        "GET",
        "/",
        headers={"Host": f"127.0.0.1:{dashboard.port}"},
    )
    assert status == 200
    assert calls == []


# ---------------------------------------------------------------------------
# CSRF protection
# ---------------------------------------------------------------------------


def test_dashboard_rejects_missing_or_invalid_csrf_before_writes(
    dashboard, monkeypatch
):
    calls = []
    monkeypatch.setattr(
        dashboard_server,
        "ensure_service_running",
        lambda *args, **kwargs: calls.append(("ensure", None)),
    )
    monkeypatch.setattr(
        dashboard_server,
        "send_ipc_request",
        lambda action, payload=None, **kwargs: calls.append((action, payload)),
    )

    cases = [
        ("POST", "/api/clients", {"name": "agent"}),
        ("POST", "/api/clients/1/revoke", {}),
        ("POST", "/api/grants", {"client_id": 1, "permission": "CODE_SEARCH"}),
        ("POST", "/api/grants/1/revoke", {}),
        ("DELETE", "/api/clients/1", None),
    ]

    for method, path, body in cases:
        for csrf in (None, "", "wrong-token"):
            status, headers, raw = _request(
                dashboard,
                method,
                path,
                body=body if body is not None else _UNSET,
                csrf=csrf,
            )
            payload = _json(raw)
            assert status == 403
            assert headers["content-type"].startswith("application/json")
            assert payload["code"] == "CSRF_TOKEN_INVALID"
            assert "Traceback" not in raw.decode("utf-8")

    # Also reject non-ASCII and mismatched-length token attempts cleanly.
    status, _, raw = _request(
        dashboard,
        "POST",
        "/api/clients",
        body={"name": "agent"},
        csrf="\u00ff" * 8,
    )
    assert status == 403
    assert _json(raw)["code"] == "CSRF_TOKEN_INVALID"

    assert calls == []


# ---------------------------------------------------------------------------
# Read-only GET endpoints
# ---------------------------------------------------------------------------


def test_dashboard_read_endpoints_use_read_only_db_and_bounds_audit(
    tmp_path, monkeypatch, dashboard
):
    state = _setup_security_db(tmp_path, monkeypatch, audit_count=505)
    client_a = state["client_a"]
    client_b = state["client_b"]
    project = state["project"]

    from projectdna.dashboard import server as dashboard_module

    original_ro_connection = dashboard_module.get_ro_connection
    ro_connections = []

    def guarded_ro_connection(*args, **kwargs):
        conn = original_ro_connection(*args, **kwargs)
        # Prove every dashboard read connection is strictly read-only.
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("CREATE TABLE _dashboard_write_probe (x INTEGER)")
        ro_connections.append(conn)
        return conn

    def forbidden_rw(*_args, **_kwargs):
        raise AssertionError("dashboard reads must never open a read-write DB")

    monkeypatch.setattr(dashboard_module, "get_ro_connection", guarded_ro_connection)
    monkeypatch.setattr("projectdna.db.connection.get_rw_connection", forbidden_rw)
    monkeypatch.setattr(dashboard_module, "is_service_running", lambda *a, **k: False)

    # Overview
    status, _, raw = _request(dashboard, "GET", "/api/overview")
    overview = _json(raw)
    assert status == 200
    assert overview["service_running"] is False
    assert overview["service_status"] == "stopped"
    assert overview["counts"] == {
        "projects": 1,
        "clients": 2,
        "grants": 3,
        "audit_logs": 505,
    }
    assert "token_hash" not in raw.decode("utf-8")

    # Projects
    status, _, raw = _request(dashboard, "GET", "/api/projects")
    projects_payload = _json(raw)
    assert status == 200
    assert projects_payload["count"] == 1
    project_row = projects_payload["projects"][0]
    assert project_row["id"] == project.id
    assert project_row["name"] == "DashboardProject"
    assert project_row["status"] == "active"
    assert project_row["file_count"] == 0
    assert "token_hash" not in raw.decode("utf-8")

    # Clients: token hashes and plaintext tokens are never exposed.
    status, _, raw = _request(dashboard, "GET", "/api/clients")
    clients_payload = _json(raw)
    clients_text = raw.decode("utf-8")
    assert status == 200
    assert clients_payload["count"] == 2
    assert [c["name"] for c in clients_payload["clients"]] == [
        "reader-a",
        "reader-b",
    ]
    assert clients_payload["clients"][0]["status"] == "enabled"
    assert clients_payload["clients"][0]["notes"] == "Alpha client"
    assert clients_payload["clients"][1]["status"] == "revoked"
    assert clients_payload["clients"][1]["revoked_at"] is not None
    assert "token_hash" not in clients_text
    assert "plaintext-token-a" not in clients_text
    assert "plaintext-token-b" not in clients_text
    for client in clients_payload["clients"]:
        assert "token_hash" not in client
        assert "token" not in client

    # Grants: full list, client filter, and bounded validation.
    status, _, raw = _request(dashboard, "GET", "/api/grants")
    grants_payload = _json(raw)
    assert status == 200
    assert grants_payload["count"] == 3
    assert grants_payload["client_id"] is None
    assert {g["id"] for g in grants_payload["grants"]} == {
        state["grant_a"].id,
        state["grant_b"].id,
        state["grant_c"].id,
    }
    first_grant = next(
        g for g in grants_payload["grants"] if g["id"] == state["grant_a"].id
    )
    assert first_grant["permission"] == "CODE_SEARCH"
    assert first_grant["path_pattern"] == "src/**"
    assert first_grant["destination"] == "local"
    assert first_grant["redaction_policy"] == "redact"
    assert first_grant["expires_at"] == "2035-01-01T00:00:00Z"
    assert first_grant["status"] == "active"

    status, _, raw = _request(
        dashboard, "GET", f"/api/grants?client_id={client_a.client_id}"
    )
    filtered_grants = _json(raw)
    assert status == 200
    assert filtered_grants["client_id"] == client_a.client_id
    assert filtered_grants["count"] == 2
    assert {g["client_id"] for g in filtered_grants["grants"]} == {
        client_a.client_id
    }

    status, _, raw = _request(
        dashboard, "GET", f"/api/grants?client_id={client_b.client_id}"
    )
    filtered_client_b = _json(raw)
    assert status == 200
    assert filtered_client_b["count"] == 1
    assert filtered_client_b["grants"][0]["redaction_policy"] == "block"

    for bad_query in ("client_id=0", "client_id=-1", "client_id=abc"):
        status, _, raw = _request(dashboard, "GET", "/api/grants?" + bad_query)
        assert status == 400
        assert _json(raw)["code"] == "INVALID_ARGUMENT"

    # Audit defaults to 50 newest-first records.
    status, _, raw = _request(dashboard, "GET", "/api/audit")
    audit_default = _json(raw)
    assert status == 200
    assert audit_default["limit"] == 50
    assert audit_default["count"] == 50
    assert len(audit_default["audit_logs"]) == 50
    assert audit_default["audit_logs"][0]["id"] == 505
    assert audit_default["audit_logs"][-1]["id"] == 456

    # Explicit limit is honored and clamped to MAX_AUDIT_LIMIT (500).
    status, _, raw = _request(dashboard, "GET", "/api/audit?limit=5")
    audit_limited = _json(raw)
    assert status == 200
    assert audit_limited["count"] == 5
    assert [r["id"] for r in audit_limited["audit_logs"]] == [
        505,
        504,
        503,
        502,
        501,
    ]

    status, _, raw = _request(dashboard, "GET", "/api/audit?limit=9999")
    audit_clamped = _json(raw)
    assert status == 200
    assert audit_clamped["limit"] == 500
    assert audit_clamped["count"] == 500

    # Client filter applies before the limit.
    status, _, raw = _request(
        dashboard,
        "GET",
        f"/api/audit?client_id={client_a.client_id}&limit=9999",
    )
    audit_filtered = _json(raw)
    assert status == 200
    assert audit_filtered["limit"] == 500
    assert audit_filtered["count"] == 300
    assert {r["client_id"] for r in audit_filtered["audit_logs"]} == {
        client_a.client_id
    }

    status, _, raw = _request(
        dashboard,
        "GET",
        f"/api/audit?client_id={client_b.client_id}&limit=2",
    )
    audit_filtered_b = _json(raw)
    assert status == 200
    assert audit_filtered_b["count"] == 2
    assert [r["id"] for r in audit_filtered_b["audit_logs"]] == [505, 504]

    for bad_query in (
        "limit=0",
        "limit=-5",
        "limit=abc",
        "client_id=0",
        "client_id=abc",
    ):
        status, _, raw = _request(dashboard, "GET", "/api/audit?" + bad_query)
        assert status == 400
        assert _json(raw)["code"] == "INVALID_ARGUMENT"
        assert "Traceback" not in raw.decode("utf-8")

    # Unknown routes return structured JSON 404.
    status, headers, raw = _request(dashboard, "GET", "/api/unknown")
    assert status == 404
    assert headers["content-type"].startswith("application/json")
    assert _json(raw)["code"] == "NOT_FOUND"

    # Every read endpoint opened a strict read-only connection.
    assert len(ro_connections) >= 10


def test_dashboard_read_endpoints_handle_missing_database_cleanly(
    tmp_path, monkeypatch, dashboard
):
    data_dir = tmp_path / "missing_db"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))

    for path in (
        "/api/overview",
        "/api/projects",
        "/api/clients",
        "/api/grants",
        "/api/audit",
    ):
        status, headers, raw = _request(dashboard, "GET", path)
        payload = _json(raw)
        text = raw.decode("utf-8")
        assert status == 503
        assert headers["content-type"].startswith("application/json")
        assert payload["code"] == "DATABASE_UNAVAILABLE"
        assert "Traceback" not in text
        assert "token" not in payload
        assert not (data_dir / "dna.db").exists()


# ---------------------------------------------------------------------------
# Write endpoints: IPC routing and validation
# ---------------------------------------------------------------------------


def test_dashboard_writes_route_exclusively_through_daemon_ipc(
    dashboard, monkeypatch
):
    ensure_calls = []
    ipc_calls = []

    def fake_ensure(*_args, **_kwargs):
        ensure_calls.append(True)

    def fake_send(action, payload=None, **_kwargs):
        ipc_calls.append((action, payload))
        if action == "client.create":
            return {
                "client_id": 4,
                "name": payload["name"],
                "token": "one-time-token-4",
                "token_hash": "must-not-be-exposed",
            }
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
                "project_id": payload.get("project_id"),
                "permission": payload["permission"],
                "path_pattern": payload.get("path_pattern"),
                "destination": payload.get("destination"),
                "redaction_policy": payload["redaction_policy"],
                "expires_at": payload.get("expires_at"),
                "revoked_at": None,
            }
        if action == "grant.revoke":
            return {
                "grant_id": payload["grant_id"],
                "revoked": True,
                "status": "revoked",
                "already_revoked": False,
            }
        raise AssertionError("unexpected IPC action: " + action)

    def forbidden_db(*_args, **_kwargs):
        raise AssertionError("dashboard writes must not open SQLite directly")

    monkeypatch.setattr(dashboard_server, "ensure_service_running", fake_ensure)
    monkeypatch.setattr(dashboard_server, "send_ipc_request", fake_send)
    monkeypatch.setattr(dashboard_server, "get_ro_connection", forbidden_db)
    monkeypatch.setattr(
        "projectdna.db.connection.get_rw_connection", forbidden_db
    )
    monkeypatch.setattr("projectdna.db.connection.get_ro_connection", forbidden_db)

    status, _, raw = _request(
        dashboard,
        "POST",
        "/api/clients",
        body={"name": "  Agent Smith  ", "notes": "  dashboard client  "},
        csrf=dashboard.csrf_token,
    )
    created = _json(raw)
    assert status == 200
    assert created["token"] == "one-time-token-4"
    assert created["client_id"] == 4
    assert "token_hash" not in raw.decode("utf-8")
    assert "must-not-be-exposed" not in raw.decode("utf-8")
    assert ipc_calls[-1] == (
        "client.create",
        {"name": "Agent Smith", "notes": "dashboard client"},
    )

    status, _, raw = _request(
        dashboard,
        "POST",
        "/api/clients/4/revoke",
        body={},
        csrf=dashboard.csrf_token,
    )
    assert status == 200
    assert _json(raw)["revoked"] is True
    assert ipc_calls[-1] == ("client.revoke", {"client_id": 4})

    status, _, raw = _request(
        dashboard,
        "POST",
        "/api/grants",
        body={
            "client_id": 4,
            "permission": "CODE_SEARCH",
            "redaction_policy": "redact",
            "project_name": "DashboardProject",
            "path_pattern": "src/**",
            "destination": "local",
            "expires_at": "2035-01-01T00:00:00Z",
        },
        csrf=dashboard.csrf_token,
    )
    created_grant = _json(raw)
    assert status == 200
    assert created_grant["id"] == 11
    assert ipc_calls[-1] == (
        "grant.create",
        {
            "client_id": 4,
            "permission": "CODE_SEARCH",
            "redaction_policy": "redact",
            "project_name": "DashboardProject",
            "path_pattern": "src/**",
            "destination": "local",
            "expires_at": "2035-01-01T00:00:00Z",
        },
    )

    status, _, raw = _request(
        dashboard,
        "POST",
        "/api/grants/11/revoke",
        body={},
        csrf=dashboard.csrf_token,
    )
    assert status == 200
    assert _json(raw)["grant_id"] == 11
    assert ipc_calls[-1] == ("grant.revoke", {"grant_id": 11})

    assert len(ensure_calls) == 4
    assert [action for action, _ in ipc_calls] == [
        "client.create",
        "client.revoke",
        "grant.create",
        "grant.revoke",
    ]


def test_dashboard_write_validation_rejects_bad_requests_without_ipc(
    dashboard, monkeypatch
):
    calls = []
    monkeypatch.setattr(
        dashboard_server,
        "ensure_service_running",
        lambda *a, **k: calls.append(("ensure", None)),
    )
    monkeypatch.setattr(
        dashboard_server,
        "send_ipc_request",
        lambda action, payload=None, **k: calls.append((action, payload)),
    )
    monkeypatch.setattr(
        dashboard_server,
        "get_ro_connection",
        lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("writes must not open SQLite")
        ),
    )

    bad_requests = [
        ("/api/clients", {"name": "   "}),
        ("/api/clients", {"name": 123}),
        ("/api/clients", {"name": "agent", "notes": 5}),
        ("/api/clients", ["name"]),
        ("/api/grants", {"client_id": 0, "permission": "CODE_SEARCH"}),
        ("/api/grants", {"client_id": "1", "permission": "CODE_SEARCH"}),
        ("/api/grants", {"client_id": 1, "permission": "NOPE"}),
        (
            "/api/grants",
            {
                "client_id": 1,
                "permission": "CODE_SEARCH",
                "redaction_policy": "invalid",
            },
        ),
        (
            "/api/grants",
            {
                "client_id": 1,
                "permission": "CODE_SEARCH",
                "expires_at": "not-a-timestamp",
            },
        ),
        (
            "/api/grants",
            {
                "client_id": 1,
                "permission": "CODE_SEARCH",
                "project_id": 1,
                "project_name": "Both",
            },
        ),
        (
            "/api/grants",
            {
                "client_id": 1,
                "permission": "CODE_SEARCH",
                "path_pattern": "  ",
            },
        ),
    ]

    for path, body in bad_requests:
        status, _, raw = _request(
            dashboard,
            "POST",
            path,
            body=body,
            csrf=dashboard.csrf_token,
        )
        payload = _json(raw)
        assert status == 400
        assert payload["code"] == "INVALID_ARGUMENT"
        assert "Traceback" not in raw.decode("utf-8")

    status, _, raw = _request(
        dashboard,
        "POST",
        "/api/clients",
        body=b"{not-json",
        csrf=dashboard.csrf_token,
        headers={"Content-Type": "application/json"},
    )
    assert status == 400
    assert _json(raw)["code"] == "INVALID_JSON"

    status, _, raw = _request(
        dashboard,
        "POST",
        "/api/clients",
        body=b"",
        csrf=dashboard.csrf_token,
        headers={"Content-Type": "application/json"},
    )
    assert status == 400
    assert _json(raw)["code"] == "INVALID_REQUEST"

    status, _, raw = _request(
        dashboard,
        "POST",
        "/api/unknown",
        body={},
        csrf=dashboard.csrf_token,
    )
    assert status == 404
    assert _json(raw)["code"] == "NOT_FOUND"

    # Unsupported state-changing methods still require CSRF, then 405.
    status, _, raw = _request(
        dashboard, "DELETE", "/api/clients/1", csrf=dashboard.csrf_token
    )
    assert status == 405
    assert _json(raw)["code"] == "METHOD_NOT_ALLOWED"

    status, _, raw = _request(dashboard, "PUT", "/api/clients/1")
    assert status == 403
    assert _json(raw)["code"] == "CSRF_TOKEN_INVALID"

    assert calls == []


def test_dashboard_write_errors_map_to_clean_structured_responses(
    dashboard, monkeypatch
):
    monkeypatch.setattr(
        dashboard_server,
        "ensure_service_running",
        lambda *a, **k: (_ for _ in ()).throw(
            ServiceUnavailableError(
                "internal detail token=super-secret-should-not-leak"
            )
        ),
    )
    ipc_calls = []
    monkeypatch.setattr(
        dashboard_server,
        "send_ipc_request",
        lambda *a, **k: ipc_calls.append((a, k)),
    )

    status, headers, raw = _request(
        dashboard,
        "POST",
        "/api/clients",
        body={"name": "agent"},
        csrf=dashboard.csrf_token,
    )
    payload = _json(raw)
    text = raw.decode("utf-8")
    assert status == 503
    assert headers["content-type"].startswith("application/json")
    assert payload["code"] == "SERVICE_UNAVAILABLE"
    assert "super-secret" not in text
    assert "Traceback" not in text
    assert ipc_calls == []

    error_cases = [
        (
            ServiceUnavailableError("daemon down"),
            503,
            "SERVICE_UNAVAILABLE",
            False,
        ),
        (
            IPCRemoteError("Client not found.", code="CLIENT_NOT_FOUND"),
            404,
            "CLIENT_NOT_FOUND",
            True,
        ),
        (
            IPCRemoteError("Grant not found.", code="GRANT_NOT_FOUND"),
            404,
            "GRANT_NOT_FOUND",
            True,
        ),
        (
            IPCRemoteError("Unknown permission.", code="BAD_REQUEST"),
            400,
            "BAD_REQUEST",
            True,
        ),
        (
            IPCRemoteError(
                "internal failure token=super-secret-should-not-leak",
                code="INTERNAL_ERROR",
            ),
            503,
            "SERVICE_UNAVAILABLE",
            False,
        ),
    ]

    for error, expected_status, expected_code, message_kept in error_cases:
        monkeypatch.setattr(
            dashboard_server,
            "ensure_service_running",
            lambda *a, **k: None,
        )

        def fake_send(action, payload=None, _error=error, **_kwargs):
            raise _error

        monkeypatch.setattr(dashboard_server, "send_ipc_request", fake_send)
        status, headers, raw = _request(
            dashboard,
            "POST",
            "/api/clients/99/revoke",
            body={},
            csrf=dashboard.csrf_token,
        )
        payload = _json(raw)
        text = raw.decode("utf-8")
        assert status == expected_status
        assert headers["content-type"].startswith("application/json")
        assert payload["code"] == expected_code
        assert "Traceback" not in text
        assert "super-secret" not in text
        if message_kept:
            assert payload["error"] == str(error)
        else:
            assert "internal failure" not in text
            assert "daemon down" not in text


def test_dashboard_write_endpoints_work_against_real_daemon_ipc(
    tmp_path, monkeypatch, dashboard
):
    data_dir = tmp_path / "e2e_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)

    try:
        # Overview sees the live service through the manager probe.
        status, _, raw = _request(dashboard, "GET", "/api/overview")
        overview = _json(raw)
        assert status == 200
        assert overview["service_running"] is True
        assert overview["service_status"] == "running"

        # Create a client through the dashboard -> daemon IPC.
        status, _, raw = _request(
            dashboard,
            "POST",
            "/api/clients",
            body={"name": "E2E Agent", "notes": "created via dashboard"},
            csrf=dashboard.csrf_token,
        )
        created_client = _json(raw)
        assert status == 200
        client_id = created_client["client_id"]
        token = created_client["token"]
        assert created_client["name"] == "E2E Agent"
        assert isinstance(token, str) and len(token) >= 20

        # Client list reads from the RO DB and never exposes token material.
        status, _, raw = _request(dashboard, "GET", "/api/clients")
        clients = _json(raw)
        assert status == 200
        assert clients["count"] == 1
        assert clients["clients"][0]["id"] == client_id
        assert clients["clients"][0]["status"] == "enabled"
        raw_text = raw.decode("utf-8")
        assert "token_hash" not in raw_text
        assert token not in raw_text

        # Create a grant through the dashboard -> daemon IPC.
        status, _, raw = _request(
            dashboard,
            "POST",
            "/api/grants",
            body={
                "client_id": client_id,
                "permission": "CODE_SEARCH",
                "redaction_policy": "redact",
                "path_pattern": "src/**",
                "destination": "local",
                "expires_at": "2035-01-01T00:00:00Z",
            },
            csrf=dashboard.csrf_token,
        )
        created_grant = _json(raw)
        assert status == 200
        grant_id = created_grant["id"]
        assert created_grant["client_id"] == client_id
        assert created_grant["permission"] == "CODE_SEARCH"
        assert created_grant["path_pattern"] == "src/**"
        assert created_grant["destination"] == "local"
        assert created_grant["redaction_policy"] == "redact"
        assert created_grant["expires_at"] == "2035-01-01T00:00:00Z"

        status, _, raw = _request(dashboard, "GET", "/api/grants")
        grants = _json(raw)
        assert status == 200
        assert grants["count"] == 1
        assert grants["grants"][0]["status"] == "active"

        # Revoke the grant through IPC and observe the RO view update.
        status, _, raw = _request(
            dashboard,
            "POST",
            f"/api/grants/{grant_id}/revoke",
            body={},
            csrf=dashboard.csrf_token,
        )
        revoked_grant = _json(raw)
        assert status == 200
        assert revoked_grant["revoked"] is True
        assert revoked_grant["grant_id"] == grant_id

        status, _, raw = _request(dashboard, "GET", "/api/grants")
        grants = _json(raw)
        assert status == 200
        assert grants["grants"][0]["status"] == "revoked"
        assert grants["grants"][0]["revoked_at"] is not None

        # Revoke the client through IPC; repeat revocation is idempotent.
        status, _, raw = _request(
            dashboard,
            "POST",
            f"/api/clients/{client_id}/revoke",
            body={},
            csrf=dashboard.csrf_token,
        )
        revoked_client = _json(raw)
        assert status == 200
        assert revoked_client["revoked"] is True
        assert revoked_client["already_revoked"] is False

        status, _, raw = _request(
            dashboard,
            "POST",
            f"/api/clients/{client_id}/revoke",
            body={},
            csrf=dashboard.csrf_token,
        )
        assert status == 200
        assert _json(raw)["already_revoked"] is True

        status, _, raw = _request(dashboard, "GET", "/api/clients")
        clients = _json(raw)
        assert status == 200
        assert clients["clients"][0]["status"] == "revoked"
        assert clients["clients"][0]["revoked_at"] is not None

        # Unknown IDs map to clean 404 errors from daemon IPC.
        status, _, raw = _request(
            dashboard,
            "POST",
            "/api/grants/99999/revoke",
            body={},
            csrf=dashboard.csrf_token,
        )
        assert status == 404
        assert _json(raw)["code"] == "GRANT_NOT_FOUND"

        status, _, raw = _request(
            dashboard,
            "POST",
            "/api/clients/99999/revoke",
            body={},
            csrf=dashboard.csrf_token,
        )
        assert status == 404
        assert _json(raw)["code"] == "CLIENT_NOT_FOUND"
    finally:
        service.stop()


# ---------------------------------------------------------------------------
# CLI integration
# ---------------------------------------------------------------------------


def test_dashboard_cli_rejects_non_loopback_host_without_binding():
    result = runner.invoke(
        app, ["dashboard", "--host", "0.0.0.0", "--no-browser"]
    )
    assert result.exit_code == 1
    output = _combined_output(result)
    assert "127.0.0.1" in output
    assert "loopback" in output.lower()


def test_dashboard_cli_prints_url_and_shuts_down_cleanly(monkeypatch):
    created = []
    opened = []

    class FakeDashboardServer:
        def __init__(self, host="127.0.0.1", port=8765):
            self.host = host
            self.port = port
            self.url = f"http://{host}:{port}/"
            self.stopped = False
            self.closed = False
            created.append(self)

        def serve_forever(self, poll_interval=0.2):
            raise KeyboardInterrupt

        def stop(self):
            self.stopped = True

        def server_close(self):
            self.closed = True

    monkeypatch.setattr(
        dashboard_server, "DashboardServer", FakeDashboardServer
    )
    monkeypatch.setattr(
        "webbrowser.open", lambda url: opened.append(url) or True
    )

    result = runner.invoke(app, ["dashboard", "--port", "0", "--no-browser"])
    assert result.exit_code == 0
    output = _combined_output(result)
    assert "http://127.0.0.1:0/" in output
    assert opened == []
    assert len(created) == 1
    assert created[0].stopped is True

    result = runner.invoke(app, ["dashboard", "--port", "8765"])
    assert result.exit_code == 0
    assert opened == ["http://127.0.0.1:8765/"]
    assert len(created) == 2
    assert created[1].stopped is True


def test_dashboard_cli_reports_bind_failure_cleanly(monkeypatch):
    class FailingDashboardServer:
        def __init__(self, host="127.0.0.1", port=8765):
            raise OSError("address already in use")

    monkeypatch.setattr(
        dashboard_server, "DashboardServer", FailingDashboardServer
    )
    result = runner.invoke(app, ["dashboard", "--no-browser"])
    assert result.exit_code == 1
    output = _combined_output(result)
    assert "Could not bind dashboard" in output
    assert "address already in use" in output


def test_dashboard_cli_real_ephemeral_server_can_serve_and_stop():
    server = DashboardServer(host="127.0.0.1", port=0)
    assert server.port > 0
    assert server.url.startswith("http://127.0.0.1:")
    server.close()
