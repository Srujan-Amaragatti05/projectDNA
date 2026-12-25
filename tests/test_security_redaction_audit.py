"""Tests for secret redaction modes and secret-free audit logging."""

from pathlib import Path

import pytest

from projectdna.db.connection import get_rw_connection
from projectdna.db.repository import ProjectRepository
from projectdna.db.schema import init_schema
from projectdna.security import (
    Permission,
    apply_redaction,
    create_client,
    create_grant,
    detect_secrets,
    evaluate_policy,
    list_audit_logs,
)


@pytest.fixture
def conn(tmp_path: Path):
    connection = get_rw_connection(tmp_path / "security_redaction.db")
    init_schema(connection)
    try:
        yield connection
    finally:
        connection.close()


def test_redaction_detects_and_removes_common_high_confidence_secrets():
    openai_key = "sk-abcdefghijklmnopqrstuvwxyz123456"
    github_token = "ghp_abcdefghijklmnopqrstuvwxyz123456"
    aws_key = "AKIAIOSFODNN7EXAMPLE"
    bearer_token = "abcDEF1234567890xyz"
    private_key = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA1234567890abcdef\n"
        "-----END RSA PRIVATE KEY-----"
    )
    password = "supersecret123"

    text = (
        f"openai = {openai_key}\n"
        f"github = {github_token}\n"
        f"aws = {aws_key}\n"
        f"Authorization: Bearer {bearer_token}\n"
        f"{private_key}\n"
        f'password = "{password}"\n'
    )

    detections = detect_secrets(text)
    assert {detection.kind for detection in detections} == {
        "openai_api_key",
        "github_token",
        "aws_access_key",
        "bearer_token",
        "private_key",
        "generic_secret",
    }
    assert len(detections) == 6

    result = apply_redaction(text, "redact")

    assert result.policy == "redact"
    assert result.blocked is False
    assert result.redacted_count == 6
    assert result.text is not None

    for raw_secret in (
        openai_key,
        github_token,
        aws_key,
        bearer_token,
        password,
        "MIIEowIBAAKCAQEA1234567890abcdef",
    ):
        assert raw_secret not in result.text

    assert "[REDACTED:openai_api_key]" in result.text
    assert "[REDACTED:github_token]" in result.text
    assert "[REDACTED:aws_access_key]" in result.text
    assert "Authorization: Bearer [REDACTED:bearer_token]" in result.text
    assert "[REDACTED:private_key]" in result.text
    assert 'password = "[REDACTED:generic_secret]"' in result.text
    assert "BEGIN RSA PRIVATE KEY" not in result.text

    second_pass = apply_redaction(result.text, "redact")
    assert second_pass.redacted_count == 0
    assert second_pass.text == result.text


def test_redaction_block_mode_withholds_content_and_allow_mode_is_noop():
    text = 'password = "supersecret123" and token = ghp_abcdefghijklmnopqrstuvwxyz123456'

    blocked = apply_redaction(text, "block")
    assert blocked.policy == "block"
    assert blocked.blocked is True
    assert blocked.text is None
    assert blocked.redacted_count == 2
    assert all(not hasattr(detection, "value") for detection in blocked.detections)
    assert "supersecret123" not in repr(blocked)
    assert "ghp_abcdefghijklmnopqrstuvwxyz123456" not in repr(blocked)

    safe = apply_redaction("print('hello')", "block")
    assert safe.blocked is False
    assert safe.text == "print('hello')"
    assert safe.redacted_count == 0

    allowed = apply_redaction(text, "allow")
    assert allowed.policy == "allow"
    assert allowed.blocked is False
    assert allowed.text == text
    assert allowed.redacted_count == 0
    assert allowed.detections == ()

    with pytest.raises(ValueError):
        apply_redaction(text, "unknown-policy")

    truncated_key = apply_redaction(
        "-----BEGIN PRIVATE KEY-----\nMIIEtruncated", "block"
    )
    assert truncated_key.blocked is True
    assert truncated_key.text is None


def test_audit_logs_persist_decisions_without_plaintext_tokens_or_secrets(
    conn, tmp_path: Path
):
    client = create_client(conn, "audit-client")
    project = ProjectRepository.create_project(
        conn, "AuditProject", (tmp_path / "project").as_posix()
    )
    create_grant(
        conn,
        client_id=client.client_id,
        permission=Permission.CODE_SEARCH,
        project_id=project.id,
    )

    allowed = evaluate_policy(
        conn,
        client_token=client.token,
        permission=Permission.CODE_SEARCH,
        project_id=project.id,
        rel_path="src/app.py",
        redacted_count=3,
    )
    denied = evaluate_policy(
        conn,
        client_token="invalid-token-should-not-be-logged",
        permission=Permission.CODE_SEARCH,
        project_id=project.id,
        rel_path="token=ghp_abcdefghijklmnopqrstuvwxyz123456",
        destination="Bearer abcDEF1234567890xyz",
    )
    assert allowed.allowed is True
    assert denied.allowed is False

    logs = list_audit_logs(conn)
    assert len(logs) == 2
    assert logs[0].decision == "allow"
    assert logs[0].redacted_count == 3
    assert logs[0].client_id == client.client_id
    assert logs[1].decision == "deny"
    assert logs[1].client_id is None

    serialized = repr(logs)
    for forbidden in (
        client.token,
        "invalid-token-should-not-be-logged",
        "ghp_abcdefghijklmnopqrstuvwxyz123456",
        "abcDEF1234567890xyz",
    ):
        assert forbidden not in serialized
    assert "[REDACTED:github_token]" in logs[1].target_path
    assert "[REDACTED:bearer_token]" in logs[1].destination

    raw_rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
    for row in raw_rows:
        row_text = " ".join(str(value) for value in row)
        for forbidden in (
            client.token,
            "invalid-token-should-not-be-logged",
            "ghp_abcdefghijklmnopqrstuvwxyz123456",
            "abcDEF1234567890xyz",
        ):
            assert forbidden not in row_text
