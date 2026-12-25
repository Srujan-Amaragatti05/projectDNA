"""Client identity, token hashing, authentication, and revocation for CEA."""

from dataclasses import dataclass, field
import hashlib
import secrets
import sqlite3
from typing import List, Optional

_TOKEN_HASH_PREFIX = "sha256$"
_GENERATED_TOKEN_BYTES = 32


class ClientAuthError(Exception):
    """Raised when a client cannot be authenticated."""


class InvalidClientTokenError(ClientAuthError):
    """Raised when a presented token does not match any registered client."""


class ClientRevokedError(ClientAuthError):
    """Raised when a matching client is disabled or has been revoked."""


@dataclass(frozen=True)
class ClientIdentity:
    """Non-secret client identity resolved from storage."""

    id: int
    name: str
    enabled: bool
    created_at: Optional[str] = None
    revoked_at: Optional[str] = None
    notes: Optional[str] = None


@dataclass(frozen=True)
class ClientRegistration:
    """Result of registering a client; token is returned once and never stored."""

    client_id: int
    name: str
    token: str = field(repr=False)


def hash_client_token(token: str) -> str:
    """
    Hash a client token for storage.

    Tokens are high-entropy random secrets, so SHA-256 is sufficient; the plaintext
    token is never persisted. Stored hashes are compared with secrets.compare_digest.
    """
    if not isinstance(token, str) or not token:
        raise ValueError("Client token must be a non-empty string.")
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return f"{_TOKEN_HASH_PREFIX}{digest}"


def create_client(
    conn: sqlite3.Connection,
    name: str,
    *,
    token: Optional[str] = None,
    notes: Optional[str] = None,
    enabled: bool = True,
) -> ClientRegistration:
    """Register a client and return its one-time plaintext token."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Client name must be a non-empty string.")
    if token is None:
        token = secrets.token_urlsafe(_GENERATED_TOKEN_BYTES)
    token_hash = hash_client_token(token)
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO clients (name, token_hash, enabled, notes)
        VALUES (?, ?, ?, ?)
        """,
        (name.strip(), token_hash, 1 if enabled else 0, notes),
    )
    return ClientRegistration(client_id=int(cursor.lastrowid), name=name.strip(), token=token)


def _row_to_client(row: sqlite3.Row) -> ClientIdentity:
    return ClientIdentity(
        id=int(row["id"]),
        name=row["name"],
        enabled=bool(row["enabled"]),
        created_at=row["created_at"],
        revoked_at=row["revoked_at"],
        notes=row["notes"],
    )


def get_client(conn: sqlite3.Connection, client_id: int) -> Optional[ClientIdentity]:
    """Fetch a client by numeric ID."""
    row = conn.execute(
        """
        SELECT id, name, enabled, created_at, revoked_at, notes
        FROM clients
        WHERE id = ?
        """,
        (client_id,),
    ).fetchone()
    return _row_to_client(row) if row is not None else None


def list_clients(conn: sqlite3.Connection) -> List[ClientIdentity]:
    """List registered clients without exposing token hashes."""
    rows = conn.execute(
        """
        SELECT id, name, enabled, created_at, revoked_at, notes
        FROM clients
        ORDER BY id ASC
        """
    ).fetchall()
    return [_row_to_client(row) for row in rows]


def find_client_by_token(
    conn: sqlite3.Connection, token: str
) -> Optional[ClientIdentity]:
    """
    Find the client owning a token using constant-time hash comparisons.

    Every stored hash is compared without early exit so lookup timing does not
    reveal the client's position in the table.
    """
    if not isinstance(token, str) or not token:
        return None
    candidate_hash = hash_client_token(token)
    rows = conn.execute(
        """
        SELECT id, name, enabled, created_at, revoked_at, notes, token_hash
        FROM clients
        ORDER BY id ASC
        """
    ).fetchall()

    matched_client: Optional[ClientIdentity] = None
    for row in rows:
        stored_hash = row["token_hash"]
        if not isinstance(stored_hash, str):
            continue
        is_match = secrets.compare_digest(stored_hash, candidate_hash)
        if is_match and matched_client is None:
            matched_client = _row_to_client(row)
    return matched_client


def authenticate_client(conn: sqlite3.Connection, token: str) -> ClientIdentity:
    """Authenticate an active client token or raise a ClientAuthError."""
    client = find_client_by_token(conn, token)
    if client is None:
        raise InvalidClientTokenError("Invalid client token.")
    if not client.enabled or client.revoked_at is not None:
        raise ClientRevokedError("Client is disabled or revoked.")
    return client


def revoke_client(conn: sqlite3.Connection, client_id: int) -> bool:
    """Revoke a client while preserving it for audit history."""
    cursor = conn.execute(
        """
        UPDATE clients
        SET enabled = 0, revoked_at = COALESCE(revoked_at, CURRENT_TIMESTAMP)
        WHERE id = ?
        """,
        (client_id,),
    )
    return cursor.rowcount > 0
