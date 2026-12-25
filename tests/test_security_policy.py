"""Tests for default-deny CEA policy evaluation and audit persistence."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from projectdna.db.connection import get_rw_connection
from projectdna.db.repository import ProjectRepository
from projectdna.db.schema import init_schema
from projectdna.security import (
    Permission,
    create_client,
    create_grant,
    evaluate_policy,
    has_eligible_grant,
    list_audit_logs,
    revoke_client,
    revoke_grant,
)


@pytest.fixture
def conn(tmp_path: Path):
    connection = get_rw_connection(tmp_path / "security_policy.db")
    init_schema(connection)
    try:
        yield connection
    finally:
        connection.close()


@pytest.fixture
def project(conn, tmp_path: Path):
    return ProjectRepository.create_project(
        conn, "PolicyProject", (tmp_path / "policy_project").as_posix()
    )


@pytest.fixture
def client(conn):
    return create_client(conn, "policy-client")


def test_permission_constants_cover_all_required_actions():
    assert {permission.value for permission in Permission} == {
        "PROJECT_DISCOVERY",
        "PROJECT_STATUS",
        "CODE_SEARCH",
        "SYMBOL_SEARCH",
        "FILE_CONTEXT",
    }


def test_policy_denies_unknown_missing_and_invalid_client(conn):
    unknown = evaluate_policy(
        conn, client_id=999_999, permission=Permission.CODE_SEARCH
    )
    assert unknown.allowed is False
    assert unknown.reason == "unknown_client"

    missing = evaluate_policy(conn, permission=Permission.CODE_SEARCH)
    assert missing.allowed is False
    assert missing.reason == "missing_client"

    invalid_token = evaluate_policy(
        conn,
        client_token="not-a-real-token",
        permission=Permission.CODE_SEARCH,
    )
    assert invalid_token.allowed is False
    assert invalid_token.reason == "invalid_client_token"
    assert invalid_token.grant_id is None
    assert invalid_token.redaction_policy == "block"

    logs = list_audit_logs(conn)
    assert [log.decision for log in logs] == ["deny", "deny", "deny"]
    assert all(log.client_id is None for log in logs)


def test_policy_denies_revoked_and_disabled_clients(conn):
    revoked = create_client(conn, "revoked-client")
    revoke_client(conn, revoked.client_id)

    decision = evaluate_policy(
        conn,
        client_token=revoked.token,
        permission=Permission.PROJECT_DISCOVERY,
    )
    assert decision.allowed is False
    assert decision.reason == "client_revoked"

    disabled = create_client(conn, "disabled-client", enabled=False)
    disabled_decision = evaluate_policy(
        conn,
        client_id=disabled.client_id,
        permission=Permission.PROJECT_DISCOVERY,
    )
    assert disabled_decision.allowed is False
    assert disabled_decision.reason == "client_disabled"

    logs = list_audit_logs(conn)
    assert logs[0].client_id == revoked.client_id
    assert logs[1].client_id == disabled.client_id


def test_policy_denies_no_grant_and_wrong_permission(conn, client):
    no_grant = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.CODE_SEARCH,
    )
    assert no_grant.allowed is False
    assert no_grant.reason == "no_matching_grant"

    create_grant(
        conn,
        client_id=client.client_id,
        permission=Permission.CODE_SEARCH,
    )
    wrong_permission = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.SYMBOL_SEARCH,
    )
    assert wrong_permission.allowed is False
    assert wrong_permission.reason == "no_matching_grant"


def test_policy_denies_expired_and_revoked_grants(conn, client):
    expired_grant = create_grant(
        conn,
        client_id=client.client_id,
        permission=Permission.CODE_SEARCH,
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
    )
    expired = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.CODE_SEARCH,
    )
    assert expired.allowed is False
    assert expired.reason == "grant_expired"
    assert expired.grant_id is None

    revocable_grant = create_grant(
        conn,
        client_id=client.client_id,
        permission=Permission.SYMBOL_SEARCH,
    )
    assert revoke_grant(conn, revocable_grant.id) is True
    revoked = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.SYMBOL_SEARCH,
    )
    assert revoked.allowed is False
    assert revoked.reason == "grant_revoked"
    assert expired_grant.id != revocable_grant.id


def test_policy_denies_wrong_project(conn, tmp_path: Path, client, project):
    other_project = ProjectRepository.create_project(
        conn, "OtherProject", (tmp_path / "other_project").as_posix()
    )
    grant = create_grant(
        conn,
        client_id=client.client_id,
        permission=Permission.PROJECT_STATUS,
        project_id=project.id,
    )

    allowed = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.PROJECT_STATUS,
        project_id=project.id,
    )
    assert allowed.allowed is True
    assert allowed.grant_id == grant.id

    wrong_project = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.PROJECT_STATUS,
        project_id=other_project.id,
    )
    assert wrong_project.allowed is False
    assert wrong_project.reason == "project_not_permitted"


def test_policy_enforces_path_restrictions(conn, client):
    grant = create_grant(
        conn,
        client_id=client.client_id,
        permission=Permission.FILE_CONTEXT,
        path_pattern="src/*",
    )

    match = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.FILE_CONTEXT,
        rel_path="src/module.py",
    )
    assert match.allowed is True
    assert match.grant_id == grant.id

    mismatch = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.FILE_CONTEXT,
        rel_path="tests/test_module.py",
    )
    assert mismatch.allowed is False
    assert mismatch.reason == "path_restriction_violation"

    traversal = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.FILE_CONTEXT,
        rel_path="../src/module.py",
    )
    assert traversal.allowed is False
    assert traversal.reason == "path_restriction_violation"

    nested_mismatch = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.FILE_CONTEXT,
        rel_path="src/nested/module.py",
    )
    assert nested_mismatch.allowed is False
    assert nested_mismatch.reason == "path_restriction_violation"

    missing_path = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.FILE_CONTEXT,
    )
    assert missing_path.allowed is False
    assert missing_path.reason == "path_restriction_violation"


def test_has_eligible_grant_ignores_path_but_rejects_inactive_or_out_of_scope(
    conn, client, project, tmp_path: Path
):
    other_project = ProjectRepository.create_project(
        conn, "EligibleOtherProject", (tmp_path / "eligible_other").as_posix()
    )

    assert (
        has_eligible_grant(
            conn,
            permission=Permission.FILE_CONTEXT,
            client_id=client.client_id,
            project_id=project.id,
        )
        is False
    )

    path_grant = create_grant(
        conn,
        client_id=client.client_id,
        permission=Permission.FILE_CONTEXT,
        project_id=project.id,
        path_pattern="src/**",
    )
    assert (
        has_eligible_grant(
            conn,
            permission=Permission.FILE_CONTEXT,
            client_id=client.client_id,
            project_id=project.id,
        )
        is True
    )
    assert (
        has_eligible_grant(
            conn,
            permission=Permission.FILE_CONTEXT,
            client_id=client.client_id,
            project_id=other_project.id,
        )
        is False
    )
    assert (
        has_eligible_grant(
            conn,
            permission=Permission.FILE_CONTEXT,
            client_id=client.client_id,
            project_id=project.id,
            destination="/tmp/export",
        )
        is False
    )

    revoke_grant(conn, path_grant.id)
    assert (
        has_eligible_grant(
            conn,
            permission=Permission.FILE_CONTEXT,
            client_id=client.client_id,
            project_id=project.id,
        )
        is False
    )

    create_grant(
        conn,
        client_id=client.client_id,
        permission=Permission.FILE_CONTEXT,
        project_id=project.id,
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
    )
    assert (
        has_eligible_grant(
            conn,
            permission=Permission.FILE_CONTEXT,
            client_id=client.client_id,
            project_id=project.id,
        )
        is False
    )
    assert list_audit_logs(conn) == []


def test_policy_enforces_destination_restrictions(conn, client):
    grant = create_grant(
        conn,
        client_id=client.client_id,
        permission=Permission.FILE_CONTEXT,
        destination="/tmp/approved-export",
    )

    match = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.FILE_CONTEXT,
        destination="/tmp/approved-export",
    )
    assert match.allowed is True
    assert match.grant_id == grant.id

    mismatch = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.FILE_CONTEXT,
        destination="/tmp/other-export",
    )
    assert mismatch.allowed is False
    assert mismatch.reason == "destination_not_permitted"

    missing_destination = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.FILE_CONTEXT,
    )
    assert missing_destination.allowed is False
    assert missing_destination.reason == "destination_not_permitted"

    open_grant = create_grant(
        conn,
        client_id=client.client_id,
        permission=Permission.CODE_SEARCH,
    )
    assert open_grant.destination is None
    unexpected_destination = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.CODE_SEARCH,
        destination="/tmp/unexpected",
    )
    assert unexpected_destination.allowed is False
    assert unexpected_destination.reason == "destination_not_permitted"


def test_policy_allows_valid_grant_and_audits_allow(conn, client, project):
    grant = create_grant(
        conn,
        client_id=client.client_id,
        permission=Permission.CODE_SEARCH,
        project_id=project.id,
        path_pattern="src/*",
        destination="workspace",
        redaction_policy="redact",
        expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )

    decision = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.CODE_SEARCH,
        project_id=project.id,
        rel_path="src/app.py",
        destination="workspace",
        redacted_count=2,
    )
    assert decision.allowed is True
    assert decision.reason == "allowed"
    assert decision.redaction_policy == "redact"
    assert decision.grant_id == grant.id

    logs = list_audit_logs(conn)
    assert len(logs) == 1
    log = logs[-1]
    assert log.client_id == client.client_id
    assert log.action == "CODE_SEARCH"
    assert log.project_id == project.id
    assert log.target_path == "src/app.py"
    assert log.decision == "allow"
    assert log.reason == "allowed"
    assert log.redacted_count == 2
    assert log.destination == "workspace"
    assert client.token not in repr(log)


def test_policy_persist_audit_false_evaluates_without_writing(conn, client, project):
    create_grant(
        conn,
        client_id=client.client_id,
        permission=Permission.FILE_CONTEXT,
        project_id=project.id,
        path_pattern="src/**",
        redaction_policy="redact",
    )

    decision = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.FILE_CONTEXT,
        project_id=project.id,
        rel_path="src/app.py",
        persist_audit=False,
    )
    assert decision.allowed is True
    assert decision.redaction_policy == "redact"
    assert list_audit_logs(conn) == []

    denied = evaluate_policy(
        conn,
        client_token="invalid-token-value",
        permission=Permission.FILE_CONTEXT,
        project_id=project.id,
        persist_audit=False,
    )
    assert denied.allowed is False
    assert denied.reason == "invalid_client_token"
    assert list_audit_logs(conn) == []


def test_policy_audit_logs_persist_allow_and_deny_events(conn, client, project):
    create_grant(
        conn,
        client_id=client.client_id,
        permission=Permission.PROJECT_STATUS,
        project_id=project.id,
        redaction_policy="allow",
    )

    allowed = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.PROJECT_STATUS,
        project_id=project.id,
    )
    denied = evaluate_policy(
        conn,
        client_token="invalid-token-value",
        permission=Permission.PROJECT_STATUS,
        project_id=project.id,
    )
    assert allowed.allowed is True
    assert denied.allowed is False

    logs = list_audit_logs(conn)
    assert len(logs) == 2
    assert logs[0].decision == "allow"
    assert logs[0].reason == "allowed"
    assert logs[0].client_id == client.client_id
    assert logs[1].decision == "deny"
    assert logs[1].reason == "invalid_client_token"
    assert logs[1].client_id is None
    assert client.token not in repr(logs)
    assert "invalid-token-value" not in repr(logs)
