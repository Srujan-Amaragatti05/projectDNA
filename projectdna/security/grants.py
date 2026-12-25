"""Grant storage helpers for the CEA policy evaluator."""

from dataclasses import dataclass
from datetime import datetime, timezone
import sqlite3
from typing import List, Optional, Union

from projectdna.security.permissions import (
    Permission,
    RedactionPolicy,
    parse_permission,
    parse_redaction_policy,
)


@dataclass(frozen=True)
class GrantRecord:
    """One client permission grant."""

    id: int
    client_id: int
    project_id: Optional[int]
    permission: str
    path_pattern: Optional[str]
    destination: Optional[str]
    redaction_policy: str
    expires_at: Optional[str]
    created_at: Optional[str]
    revoked_at: Optional[str]


def _normalize_expires_at(
    expires_at: Optional[Union[str, datetime]]
) -> Optional[str]:
    if expires_at is None:
        return None
    if isinstance(expires_at, datetime):
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=timezone.utc)
        else:
            expires_at = expires_at.astimezone(timezone.utc)
        return expires_at.isoformat()
    if isinstance(expires_at, str) and expires_at.strip():
        return expires_at.strip()
    raise ValueError("expires_at must be a datetime, ISO timestamp string, or None.")


def _row_to_grant(row: sqlite3.Row) -> GrantRecord:
    return GrantRecord(
        id=int(row["id"]),
        client_id=int(row["client_id"]),
        project_id=int(row["project_id"]) if row["project_id"] is not None else None,
        permission=row["permission"],
        path_pattern=row["path_pattern"],
        destination=row["destination"],
        redaction_policy=row["redaction_policy"],
        expires_at=row["expires_at"],
        created_at=row["created_at"],
        revoked_at=row["revoked_at"],
    )


def create_grant(
    conn: sqlite3.Connection,
    *,
    client_id: int,
    permission: Union[Permission, str],
    project_id: Optional[int] = None,
    path_pattern: Optional[str] = None,
    destination: Optional[str] = None,
    redaction_policy: Union[RedactionPolicy, str] = RedactionPolicy.BLOCK,
    expires_at: Optional[Union[str, datetime]] = None,
) -> GrantRecord:
    """Create an active grant after validating its client, project, and enums."""
    parsed_permission = parse_permission(permission)
    parsed_policy = parse_redaction_policy(redaction_policy)
    normalized_expiry = _normalize_expires_at(expires_at)

    if conn.execute("SELECT 1 FROM clients WHERE id = ?", (client_id,)).fetchone() is None:
        raise ValueError(f"Client {client_id} does not exist.")
    if project_id is not None:
        if conn.execute("SELECT 1 FROM projects WHERE id = ?", (project_id,)).fetchone() is None:
            raise ValueError(f"Project {project_id} does not exist.")

    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO grants (
            client_id,
            project_id,
            permission,
            path_pattern,
            destination,
            redaction_policy,
            expires_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            client_id,
            project_id,
            parsed_permission.value,
            path_pattern,
            destination,
            parsed_policy.value,
            normalized_expiry,
        ),
    )
    grant = get_grant(conn, int(cursor.lastrowid))
    if grant is None:
        raise RuntimeError("Created grant could not be reloaded.")
    return grant


def get_grant(conn: sqlite3.Connection, grant_id: int) -> Optional[GrantRecord]:
    """Fetch a grant by ID."""
    row = conn.execute(
        """
        SELECT
            id,
            client_id,
            project_id,
            permission,
            path_pattern,
            destination,
            redaction_policy,
            expires_at,
            created_at,
            revoked_at
        FROM grants
        WHERE id = ?
        """,
        (grant_id,),
    ).fetchone()
    return _row_to_grant(row) if row is not None else None


def list_grants(
    conn: sqlite3.Connection,
    client_id: Optional[int] = None,
) -> List[GrantRecord]:
    """List all grants, optionally filtered to one client."""
    query = """
        SELECT
            id,
            client_id,
            project_id,
            permission,
            path_pattern,
            destination,
            redaction_policy,
            expires_at,
            created_at,
            revoked_at
        FROM grants
    """
    params = []
    if client_id is not None:
        query += " WHERE client_id = ?"
        params.append(client_id)
    query += " ORDER BY id ASC"
    rows = conn.execute(query, tuple(params)).fetchall()
    return [_row_to_grant(row) for row in rows]


def list_grants_for_client_permission(
    conn: sqlite3.Connection,
    client_id: int,
    permission: Union[Permission, str],
) -> List[GrantRecord]:
    """List all grants for a client and permission, including inactive grants."""
    parsed_permission = parse_permission(permission)
    rows = conn.execute(
        """
        SELECT
            id,
            client_id,
            project_id,
            permission,
            path_pattern,
            destination,
            redaction_policy,
            expires_at,
            created_at,
            revoked_at
        FROM grants
        WHERE client_id = ? AND permission = ?
        ORDER BY id ASC
        """,
        (client_id, parsed_permission.value),
    ).fetchall()
    return [_row_to_grant(row) for row in rows]


def revoke_grant(conn: sqlite3.Connection, grant_id: int) -> bool:
    """Revoke a grant while preserving it for audit history."""
    cursor = conn.execute(
        """
        UPDATE grants
        SET revoked_at = COALESCE(revoked_at, CURRENT_TIMESTAMP)
        WHERE id = ?
        """,
        (grant_id,),
    )
    return cursor.rowcount > 0
