"""Local audit-log persistence for CEA authorization decisions."""

from dataclasses import dataclass
import sqlite3
from typing import List, Optional

from projectdna.security.permissions import RedactionPolicy
from projectdna.security.redaction import apply_redaction

DEFAULT_AUDIT_LIMIT = 50
MAX_AUDIT_LIMIT = 500


@dataclass(frozen=True)
class AuditLogRecord:
    """One persisted authorization audit event."""

    id: int
    timestamp: str
    client_id: Optional[int]
    action: str
    project_id: Optional[int]
    target_path: Optional[str]
    decision: str
    reason: str
    redacted_count: int
    destination: Optional[str]


def _sanitize_audit_text(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    result = apply_redaction(str(value), RedactionPolicy.REDACT)
    return result.text


def record_audit_log(
    conn: sqlite3.Connection,
    *,
    client_id: Optional[int],
    action: str,
    allowed: bool,
    reason: str,
    project_id: Optional[int] = None,
    target_path: Optional[str] = None,
    redacted_count: int = 0,
    destination: Optional[str] = None,
) -> int:
    """
    Persist an authorization decision.

    Callers must never pass plaintext client tokens, and free-text audit fields
    are passed through secret redaction as defense in depth.
    """
    if not isinstance(redacted_count, int) or isinstance(redacted_count, bool) or redacted_count < 0:
        raise ValueError("redacted_count must be a non-negative integer.")

    decision = "allow" if allowed else "deny"
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO audit_logs (
            client_id,
            action,
            project_id,
            target_path,
            decision,
            reason,
            redacted_count,
            destination
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            client_id,
            _sanitize_audit_text(action),
            project_id,
            _sanitize_audit_text(target_path),
            decision,
            _sanitize_audit_text(reason),
            redacted_count,
            _sanitize_audit_text(destination),
        ),
    )
    return int(cursor.lastrowid)


def _row_to_audit_record(row: sqlite3.Row, *, sanitize: bool = False) -> AuditLogRecord:
    def _text(value: Optional[str]) -> Optional[str]:
        return _sanitize_audit_text(value) if sanitize else value

    return AuditLogRecord(
        id=int(row["id"]),
        timestamp=row["timestamp"],
        client_id=int(row["client_id"]) if row["client_id"] is not None else None,
        action=_text(row["action"]),
        project_id=int(row["project_id"]) if row["project_id"] is not None else None,
        target_path=_text(row["target_path"]),
        decision=row["decision"],
        reason=_text(row["reason"]),
        redacted_count=int(row["redacted_count"]),
        destination=_text(row["destination"]),
    )


def list_audit_logs(conn: sqlite3.Connection) -> List[AuditLogRecord]:
    """Return all audit events ordered by insertion order."""
    rows = conn.execute(
        """
        SELECT
            id,
            timestamp,
            client_id,
            action,
            project_id,
            target_path,
            decision,
            reason,
            redacted_count,
            destination
        FROM audit_logs
        ORDER BY id ASC
        """
    ).fetchall()
    return [_row_to_audit_record(row) for row in rows]


def list_recent_audit_logs(
    conn: sqlite3.Connection,
    *,
    client_id: Optional[int] = None,
    limit: int = DEFAULT_AUDIT_LIMIT,
) -> List[AuditLogRecord]:
    """
    Return recent audit events newest-first with a bounded limit.

    Read values are re-sanitized defensively before being returned to callers.
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        raise ValueError("limit must be a positive integer.")
    bounded_limit = min(limit, MAX_AUDIT_LIMIT)

    query = """
        SELECT
            id,
            timestamp,
            client_id,
            action,
            project_id,
            target_path,
            decision,
            reason,
            redacted_count,
            destination
        FROM audit_logs
    """
    params = []
    if client_id is not None:
        query += " WHERE client_id = ?"
        params.append(client_id)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(bounded_limit)
    rows = conn.execute(query, tuple(params)).fetchall()
    return [_row_to_audit_record(row, sanitize=True) for row in rows]
