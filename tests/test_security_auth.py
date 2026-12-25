"""Tests for CEA client token hashing, authentication, and revocation."""

from pathlib import Path

import pytest

from projectdna.db.connection import get_rw_connection
from projectdna.db.schema import init_schema
from projectdna.security import (
    ClientRevokedError,
    InvalidClientTokenError,
    authenticate_client,
    create_client,
    get_client,
    hash_client_token,
    revoke_client,
)
from projectdna.security import auth as auth_module


@pytest.fixture
def conn(tmp_path: Path):
    connection = get_rw_connection(tmp_path / "security_auth.db")
    init_schema(connection)
    try:
        yield connection
    finally:
        connection.close()


def test_create_client_hashes_tokens_and_never_stores_plaintext(conn):
    registration = create_client(conn, "ci-agent", notes="automation")

    assert registration.client_id > 0
    assert registration.name == "ci-agent"
    assert registration.token
    assert registration.token not in repr(registration)

    row = conn.execute(
        "SELECT id, name, token_hash, enabled, revoked_at, notes FROM clients WHERE id = ?",
        (registration.client_id,),
    ).fetchone()
    assert row is not None
    stored = dict(row)
    assert stored["token_hash"] == hash_client_token(registration.token)
    assert stored["token_hash"] != registration.token
    assert registration.token not in stored["token_hash"]
    assert all(
        value is None or registration.token not in str(value)
        for value in stored.values()
    )
    assert stored["enabled"] == 1
    assert stored["revoked_at"] is None
    assert stored["notes"] == "automation"

    explicit = create_client(conn, "explicit-token", token="caller-supplied-token-123")
    assert explicit.token == "caller-supplied-token-123"
    explicit_row = conn.execute(
        "SELECT token_hash FROM clients WHERE id = ?", (explicit.client_id,)
    ).fetchone()
    assert explicit_row["token_hash"] == hash_client_token("caller-supplied-token-123")
    assert "caller-supplied-token-123" not in explicit_row["token_hash"]


def test_authenticate_client_accepts_valid_token_and_rejects_invalid(conn):
    registration = create_client(conn, "validator")
    client = authenticate_client(conn, registration.token)

    assert client.id == registration.client_id
    assert client.name == "validator"
    assert client.enabled is True

    with pytest.raises(InvalidClientTokenError):
        authenticate_client(conn, "not-a-valid-token")
    with pytest.raises(InvalidClientTokenError):
        authenticate_client(conn, "")


def test_token_lookup_compares_all_stored_hashes_constant_time(conn, monkeypatch):
    clients = [create_client(conn, f"client-{i}") for i in range(3)]
    original_compare = auth_module.secrets.compare_digest
    comparisons = []

    def counting_compare(left, right):
        comparisons.append((left, right))
        return original_compare(left, right)

    monkeypatch.setattr(auth_module.secrets, "compare_digest", counting_compare)

    client = authenticate_client(conn, clients[0].token)

    assert client.id == clients[0].client_id
    assert len(comparisons) == len(clients)
    assert all(auth_module.hash_client_token(clients[0].token) in pair for pair in comparisons)


def test_revoke_client_blocks_authentication(conn):
    registration = create_client(conn, "revocable")
    assert get_client(conn, registration.client_id).enabled is True

    assert revoke_client(conn, registration.client_id) is True
    client = get_client(conn, registration.client_id)
    assert client is not None
    assert client.enabled is False
    assert client.revoked_at is not None

    with pytest.raises(ClientRevokedError):
        authenticate_client(conn, registration.token)
    assert revoke_client(conn, 999_999) is False
