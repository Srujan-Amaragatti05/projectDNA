"""IPC integration tests for CEA Phase 3 client, grant, and audit actions."""

import sqlite3
from pathlib import Path

import pytest

from projectdna.db.connection import get_ro_connection
from projectdna.security import (
    MAX_AUDIT_LIMIT,
    hash_client_token,
    record_audit_log,
)
from projectdna.service.daemon import ProjectDNAService
from projectdna.service.ipc import IPCRemoteError, send_ipc_request


@pytest.fixture
def running_service(monkeypatch, tmp_path: Path):
    data_dir = tmp_path / "security_ipc_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)
    try:
        yield service, data_dir
    finally:
        service.stop()


def _assert_no_dangling_transaction(service: ProjectDNAService) -> None:
    assert service.conn is not None
    assert service.conn.in_transaction is False


def test_ipc_client_create_list_revoke_and_no_token_hash_leak(running_service):
    service, data_dir = running_service

    created = send_ipc_request(
        "client.create", {"name": "ci-agent", "notes": "automation"}
    )
    assert created["client_id"] > 0
    assert created["name"] == "ci-agent"
    token = created["token"]
    assert token
    _assert_no_dangling_transaction(service)

    # Token is persisted only as a hash in the committed database.
    raw_conn = sqlite3.connect(str(data_dir / "dna.db"))
    raw_conn.row_factory = sqlite3.Row
    try:
        row = raw_conn.execute(
            "SELECT name, token_hash, enabled, notes FROM clients WHERE id = ?",
            (created["client_id"],),
        ).fetchone()
    finally:
        raw_conn.close()
    assert row is not None
    assert row["token_hash"] == hash_client_token(token)
    assert token not in row["token_hash"]
    assert row["name"] == "ci-agent"
    assert row["enabled"] == 1
    assert row["notes"] == "automation"

    listed = send_ipc_request("client.list")
    assert len(listed["clients"]) == 1
    entry = listed["clients"][0]
    assert entry["id"] == created["client_id"]
    assert entry["name"] == "ci-agent"
    assert entry["status"] == "enabled"
    assert entry["notes"] == "automation"
    assert "token_hash" not in entry
    assert "token_hash" not in repr(listed)
    assert token not in repr(listed)

    revoked = send_ipc_request("client.revoke", {"client_id": created["client_id"]})
    assert revoked == {
        "client_id": created["client_id"],
        "revoked": True,
        "status": "revoked",
        "already_revoked": False,
    }
    _assert_no_dangling_transaction(service)

    # Committed revocation is visible through an independent read-only connection.
    ro_conn = get_ro_connection(data_dir / "dna.db")
    try:
        status_row = ro_conn.execute(
            "SELECT enabled, revoked_at FROM clients WHERE id = ?",
            (created["client_id"],),
        ).fetchone()
    finally:
        ro_conn.close()
    assert status_row["enabled"] == 0
    assert status_row["revoked_at"] is not None

    listed_after = send_ipc_request("client.list")
    assert listed_after["clients"][0]["status"] == "revoked"
    assert listed_after["clients"][0]["enabled"] is False
    assert token not in repr(listed_after)

    revoked_again = send_ipc_request(
        "client.revoke", {"client_id": created["client_id"]}
    )
    assert revoked_again["already_revoked"] is True
    _assert_no_dangling_transaction(service)


def test_ipc_grant_create_list_revoke_and_resolution(running_service, tmp_path: Path):
    service, data_dir = running_service
    proj_dir = tmp_path / "grant_proj"
    proj_dir.mkdir()
    add_result = send_ipc_request("add_project", {"path": str(proj_dir)})
    project_id = add_result["project_id"]

    client = send_ipc_request("client.create", {"name": "grant-client"})
    client_id = client["client_id"]
    other_client = send_ipc_request("client.create", {"name": "other-client"})
    other_id = other_client["client_id"]

    first = send_ipc_request(
        "grant.create",
        {
            "client_id": client_id,
            "permission": "CODE_SEARCH",
            "project_id": project_id,
            "path_pattern": "src/**",
            "destination": "local",
            "redaction_policy": "redact",
            "expires_at": "2035-01-01T00:00:00Z",
        },
    )
    assert first["id"] > 0
    assert first["client_id"] == client_id
    assert first["project_id"] == project_id
    assert first["permission"] == "CODE_SEARCH"
    assert first["path_pattern"] == "src/**"
    assert first["destination"] == "local"
    assert first["redaction_policy"] == "redact"
    assert first["expires_at"] == "2035-01-01T00:00:00Z"
    assert first["status"] == "active"
    assert "token_hash" not in first
    _assert_no_dangling_transaction(service)

    # Project can also be resolved by project_name or generic project identifier.
    second = send_ipc_request(
        "grant.create",
        {
            "client_id": client_id,
            "permission": "FILE_CONTEXT",
            "project_name": "grant_proj",
        },
    )
    assert second["project_id"] == project_id
    assert second["redaction_policy"] == "block"

    third = send_ipc_request(
        "grant.create",
        {
            "client_id": other_id,
            "permission": "PROJECT_DISCOVERY",
            "project": str(project_id),
        },
    )
    assert third["project_id"] == project_id
    assert third["redaction_policy"] == "block"

    global_grant = send_ipc_request(
        "grant.create",
        {"client_id": client_id, "permission": "PROJECT_STATUS"},
    )
    assert global_grant["project_id"] is None
    assert global_grant["path_pattern"] is None
    assert global_grant["destination"] is None

    all_grants = send_ipc_request("grant.list")
    assert [g["id"] for g in all_grants["grants"]] == [
        first["id"],
        second["id"],
        third["id"],
        global_grant["id"],
    ]

    filtered = send_ipc_request("grant.list", {"client_id": client_id})
    assert [g["id"] for g in filtered["grants"]] == [
        first["id"],
        second["id"],
        global_grant["id"],
    ]

    revoked = send_ipc_request("grant.revoke", {"grant_id": first["id"]})
    assert revoked == {
        "grant_id": first["id"],
        "revoked": True,
        "status": "revoked",
        "already_revoked": False,
    }
    _assert_no_dangling_transaction(service)

    ro_conn = get_ro_connection(data_dir / "dna.db")
    try:
        row = ro_conn.execute(
            "SELECT revoked_at FROM grants WHERE id = ?", (first["id"],)
        ).fetchone()
    finally:
        ro_conn.close()
    assert row["revoked_at"] is not None

    listed_after = send_ipc_request("grant.list", {"client_id": client_id})
    first_after = next(g for g in listed_after["grants"] if g["id"] == first["id"])
    assert first_after["status"] == "revoked"
    assert first_after["revoked_at"] is not None

    revoked_again = send_ipc_request("grant.revoke", {"grant_id": first["id"]})
    assert revoked_again["already_revoked"] is True


def test_ipc_security_actions_return_structured_errors(running_service, tmp_path: Path):
    service, _ = running_service
    proj_dir = tmp_path / "project_for_errors"
    proj_dir.mkdir()
    project_id = send_ipc_request("add_project", {"path": str(proj_dir)})["project_id"]
    client = send_ipc_request("client.create", {"name": "error-client"})
    client_id = client["client_id"]

    def expect_code(action, payload, code):
        with pytest.raises(IPCRemoteError) as exc_info:
            send_ipc_request(action, payload)
        assert exc_info.value.code == code
        message = str(exc_info.value)
        assert "Traceback" not in message
        assert client["token"] not in message
        return exc_info.value

    expect_code("client.create", {"name": "   "}, "BAD_REQUEST")
    expect_code("client.create", {"name": 123}, "BAD_REQUEST")
    expect_code("client.create", {"name": "bad-notes", "notes": 5}, "BAD_REQUEST")
    expect_code("client.revoke", {}, "BAD_REQUEST")
    expect_code("client.revoke", {"client_id": "1"}, "BAD_REQUEST")
    expect_code("client.revoke", {"client_id": 0}, "BAD_REQUEST")
    expect_code("client.revoke", {"client_id": 999_999}, "CLIENT_NOT_FOUND")

    expect_code(
        "grant.create",
        {"client_id": 999_999, "permission": "CODE_SEARCH"},
        "CLIENT_NOT_FOUND",
    )
    expect_code(
        "grant.create",
        {"client_id": client_id, "permission": "NOT_A_PERMISSION"},
        "BAD_REQUEST",
    )
    expect_code(
        "grant.create",
        {"client_id": client_id, "permission": "CODE_SEARCH", "redaction_policy": "nope"},
        "BAD_REQUEST",
    )
    expect_code(
        "grant.create",
        {
            "client_id": client_id,
            "permission": "CODE_SEARCH",
            "expires_at": "not-a-timestamp",
        },
        "BAD_REQUEST",
    )
    expect_code(
        "grant.create",
        {"client_id": client_id, "permission": "CODE_SEARCH", "path_pattern": "  "},
        "BAD_REQUEST",
    )
    expect_code(
        "grant.create",
        {
            "client_id": client_id,
            "permission": "CODE_SEARCH",
            "project_id": 999_999,
        },
        "PROJECT_NOT_FOUND",
    )
    expect_code(
        "grant.create",
        {
            "client_id": client_id,
            "permission": "CODE_SEARCH",
            "project_name": "missing-project",
        },
        "PROJECT_NOT_FOUND",
    )
    expect_code(
        "grant.create",
        {
            "client_id": client_id,
            "permission": "CODE_SEARCH",
            "project_id": project_id,
            "project_name": "project_for_errors",
        },
        "BAD_REQUEST",
    )

    expect_code("grant.list", {"client_id": 999_999}, "CLIENT_NOT_FOUND")
    expect_code("grant.revoke", {"grant_id": 999_999}, "GRANT_NOT_FOUND")
    expect_code("grant.revoke", {"grant_id": "1"}, "BAD_REQUEST")
    expect_code("audit.list", {"limit": 0}, "BAD_REQUEST")
    expect_code("audit.list", {"limit": True}, "BAD_REQUEST")
    expect_code("audit.list", {"client_id": -1}, "BAD_REQUEST")

    _assert_no_dangling_transaction(service)


def test_ipc_audit_record_persists_sanitized_events(running_service):
    service, _ = running_service
    client = send_ipc_request("client.create", {"name": "audit-recorder"})

    recorded = send_ipc_request(
        "audit.record",
        {
            "client_id": client["client_id"],
            "action": "CODE_SEARCH",
            "allowed": True,
            "reason": "allowed",
            "project_id": 7,
            "target_path": "token=ghp_abcdefghijklmnopqrstuvwxyz123456",
            "redacted_count": 2,
            "destination": "local",
        },
    )
    assert recorded["recorded"] is True
    assert recorded["audit_id"] > 0
    _assert_no_dangling_transaction(service)

    anonymous = send_ipc_request(
        "audit.record",
        {
            "action": "PROJECT_DISCOVERY",
            "allowed": False,
            "reason": "missing_client",
            "redacted_count": 0,
        },
    )
    assert anonymous["recorded"] is True

    listed = send_ipc_request("audit.list", {"client_id": client["client_id"]})
    assert len(listed["audit_logs"]) == 1
    entry = listed["audit_logs"][0]
    assert entry["action"] == "CODE_SEARCH"
    assert entry["decision"] == "allow"
    assert entry["project_id"] == 7
    assert entry["redacted_count"] == 2
    assert entry["destination"] == "local"
    assert "[REDACTED:github_token]" in entry["target_path"]
    assert "ghp_abcdefghijklmnopqrstuvwxyz123456" not in repr(listed)
    assert client["token"] not in repr(listed)

    all_logs = send_ipc_request("audit.list")
    anonymous_entries = [
        item
        for item in all_logs["audit_logs"]
        if item["action"] == "PROJECT_DISCOVERY"
    ]
    assert len(anonymous_entries) == 1
    assert anonymous_entries[0]["client_id"] is None
    assert anonymous_entries[0]["decision"] == "deny"
    assert anonymous_entries[0]["reason"] == "missing_client"


def test_ipc_audit_record_validates_payloads(running_service):
    service, _ = running_service

    def expect_code(payload, code):
        with pytest.raises(IPCRemoteError) as exc_info:
            send_ipc_request("audit.record", payload)
        assert exc_info.value.code == code
        assert "Traceback" not in str(exc_info.value)

    expect_code({"allowed": True, "reason": "allowed"}, "BAD_REQUEST")
    expect_code({"action": "NOPE", "allowed": True, "reason": "allowed"}, "BAD_REQUEST")
    expect_code({"action": "CODE_SEARCH", "allowed": "yes", "reason": "allowed"}, "BAD_REQUEST")
    expect_code({"action": "CODE_SEARCH", "allowed": True}, "BAD_REQUEST")
    expect_code(
        {"action": "CODE_SEARCH", "allowed": True, "reason": "allowed", "redacted_count": -1},
        "BAD_REQUEST",
    )
    expect_code(
        {"action": "CODE_SEARCH", "allowed": True, "reason": "allowed", "redacted_count": True},
        "BAD_REQUEST",
    )
    expect_code(
        {
            "client_id": 999_999,
            "action": "CODE_SEARCH",
            "allowed": True,
            "reason": "allowed",
        },
        "CLIENT_NOT_FOUND",
    )
    expect_code(
        {"action": "CODE_SEARCH", "allowed": True, "reason": "allowed", "client_id": "1"},
        "BAD_REQUEST",
    )
    _assert_no_dangling_transaction(service)


def test_ipc_audit_list_filters_bounds_and_sanitizes(running_service):
    service, _ = running_service
    client_a = send_ipc_request("client.create", {"name": "audit-a"})
    client_b = send_ipc_request("client.create", {"name": "audit-b"})

    with service._db_worker() as conn:
        record_audit_log(
            conn,
            client_id=client_a["client_id"],
            action="CODE_SEARCH",
            allowed=True,
            reason="allowed",
            project_id=1,
            target_path="src/a.py",
            redacted_count=2,
        )
        record_audit_log(
            conn,
            client_id=client_b["client_id"],
            action="FILE_CONTEXT",
            allowed=False,
            reason="no_matching_grant",
            target_path="src/b.py",
        )
        record_audit_log(
            conn,
            client_id=client_a["client_id"],
            action="SYMBOL_SEARCH",
            allowed=False,
            reason="path_restriction_violation",
            target_path="src/c.py",
        )
        # Simulate legacy/raw audit text that bypassed write-time redaction.
        conn.execute(
            """
            INSERT INTO audit_logs (client_id, action, decision, reason, target_path)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                client_a["client_id"],
                "CODE_SEARCH",
                "deny",
                "denied",
                "token=ghp_abcdefghijklmnopqrstuvwxyz123456",
            ),
        )

    default_list = send_ipc_request("audit.list")
    assert default_list["limit"] == 50
    assert len(default_list["audit_logs"]) == 4
    ids = [entry["id"] for entry in default_list["audit_logs"]]
    assert ids == sorted(ids, reverse=True)
    sanitized_entry = default_list["audit_logs"][0]
    assert "[REDACTED:github_token]" in sanitized_entry["target_path"]
    assert "ghp_abcdefghijklmnopqrstuvwxyz123456" not in repr(default_list)
    assert client_a["token"] not in repr(default_list)

    limited = send_ipc_request("audit.list", {"limit": 2})
    assert len(limited["audit_logs"]) == 2
    assert [entry["id"] for entry in limited["audit_logs"]] == ids[:2]

    clamped = send_ipc_request("audit.list", {"limit": MAX_AUDIT_LIMIT + 500})
    assert clamped["limit"] == MAX_AUDIT_LIMIT
    assert len(clamped["audit_logs"]) == 4

    filtered_a = send_ipc_request(
        "audit.list", {"client_id": client_a["client_id"]}
    )
    assert len(filtered_a["audit_logs"]) == 3
    assert all(
        entry["client_id"] == client_a["client_id"]
        for entry in filtered_a["audit_logs"]
    )

    filtered_b = send_ipc_request(
        "audit.list", {"client_id": client_b["client_id"], "limit": 1}
    )
    assert len(filtered_b["audit_logs"]) == 1
    assert filtered_b["audit_logs"][0]["action"] == "FILE_CONTEXT"
    assert filtered_b["audit_logs"][0]["decision"] == "deny"
