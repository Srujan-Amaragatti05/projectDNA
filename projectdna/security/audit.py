"""Local audit-log persistence for CEA authorization decisions."""

from dataclasses import dataclass
import sqlite3
from typing import List, Optional

from projectdna.security.permissions import RedactionPolicy
from projectdna.security.redaction import apply_redaction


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
    return [
        AuditLogRecord(
            id=int(row["id"]),
            timestamp=row["timestamp"],
            client_id=int(row["client_id"]) if row["client_id"] is not None else None,
            action=row["action"],
            project_id=int(row["project_id"]) if row["project_id"] is not None else None,
            target_path=row["target_path"],
            decision=row["decision"],
            reason=row["reason"],
            redacted_count=int(row["redacted_count"]),
            destination=row["destination"],
        )
        for row in rows
    ]
