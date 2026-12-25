"""Default-deny CEA policy evaluation with audit logging."""

from dataclasses import dataclass
from datetime import datetime, timezone
import fnmatch
import sqlite3
from typing import List, Optional, Union

from projectdna.security.audit import record_audit_log
from projectdna.security.auth import (
    ClientIdentity,
    find_client_by_token,
    get_client,
)
from projectdna.security.grants import (
    GrantRecord,
    list_grants_for_client_permission,
)
from projectdna.security.permissions import (
    Permission,
    RedactionPolicy,
    parse_permission,
)


@dataclass(frozen=True)
class AuthorizationDecision:
    """Structured result of evaluating one authorization request."""

    allowed: bool
    reason: str
    redaction_policy: str
    grant_id: Optional[int]


def _raw_permission_value(permission: Union[Permission, str]) -> str:
    if isinstance(permission, Permission):
        return permission.value
    return str(permission)


def _normalize_relative_path(rel_path: Optional[str]) -> Optional[str]:
    if not isinstance(rel_path, str):
        return None
    raw = rel_path.strip()
    if not raw:
        return None
    normalized = raw.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("~"):
        return None
    if len(normalized) >= 2 and normalized[1] == ":":
        return None

    parts: List[str] = []
    for part in normalized.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None
        parts.append(part)
    return "/".join(parts) if parts else None


def _match_path_segments(pattern_parts: List[str], path_parts: List[str]) -> bool:
    if not pattern_parts:
        return not path_parts
    head = pattern_parts[0]
    if head == "**":
        if _match_path_segments(pattern_parts[1:], path_parts):
            return True
        return bool(path_parts) and _match_path_segments(pattern_parts, path_parts[1:])
    if not path_parts:
        return False
    return fnmatch.fnmatchcase(path_parts[0], head) and _match_path_segments(
        pattern_parts[1:], path_parts[1:]
    )


def _path_matches(path_pattern: Optional[str], rel_path: Optional[str]) -> bool:
    if path_pattern is None:
        return True
    normalized_path = _normalize_relative_path(rel_path)
    if normalized_path is None:
        return False

    pattern = str(path_pattern).strip().replace("\\", "/")
    if (
        not pattern
        or pattern.startswith("/")
        or pattern.startswith("~")
        or (len(pattern) >= 2 and pattern[1] == ":")
    ):
        return False
    while pattern.startswith("./"):
        pattern = pattern[2:]

    pattern_parts = [part for part in pattern.split("/") if part not in ("", ".")]
    if not pattern_parts:
        return False
    path_parts = normalized_path.split("/")
    return _match_path_segments(pattern_parts, path_parts)


def _project_matches(grant_project_id: Optional[int], project_id: Optional[int]) -> bool:
    if grant_project_id is None:
        return True
    return project_id is not None and grant_project_id == project_id


def _destination_matches(grant_destination: Optional[str], destination: Optional[str]) -> bool:
    if grant_destination is None:
        return destination is None
    if destination is None:
        return False
    return str(grant_destination) == str(destination)


def _is_expired(expires_at: Optional[Union[str, datetime]]) -> bool:
    if expires_at is None:
        return False
    if isinstance(expires_at, datetime):
        parsed = expires_at
    elif isinstance(expires_at, str):
        value = expires_at.strip()
        if value.endswith("Z"):
            value = f"{value[:-1]}+00:00"
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            # Malformed expiry metadata fails closed.
            return True
    else:
        return True

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    else:
        parsed = parsed.astimezone(timezone.utc)
    return parsed <= datetime.now(timezone.utc)


def _select_denial_reason(failures: List[str]) -> str:
    priority = (
        "grant_revoked",
        "grant_expired",
        "invalid_redaction_policy",
        "path_restriction_violation",
        "project_not_permitted",
        "destination_not_permitted",
    )
    for reason in priority:
        if reason in failures:
            return reason
    return "no_matching_grant"


def _deny(
    reason: str,
    *,
    redaction_policy: str = RedactionPolicy.BLOCK.value,
) -> AuthorizationDecision:
    return AuthorizationDecision(
        allowed=False,
        reason=reason,
        redaction_policy=redaction_policy,
        grant_id=None,
    )


def _finish_decision(
    conn: sqlite3.Connection,
    decision: AuthorizationDecision,
    *,
    client: Optional[ClientIdentity],
    action: str,
    project_id: Optional[int],
    rel_path: Optional[str],
    destination: Optional[str],
    redacted_count: int,
    persist_audit: bool = True,
) -> AuthorizationDecision:
    if persist_audit:
        record_audit_log(
            conn,
            client_id=client.id if client is not None else None,
            action=action,
            allowed=decision.allowed,
            reason=decision.reason,
            project_id=project_id,
            target_path=rel_path,
            redacted_count=redacted_count,
            destination=destination,
        )
    return decision


def _grant_failure_reason(
    grant: GrantRecord,
    *,
    project_id: Optional[int],
    rel_path: Optional[str],
    destination: Optional[str],
    enforce_path: bool = True,
) -> Optional[str]:
    if grant.revoked_at is not None:
        return "grant_revoked"
    if _is_expired(grant.expires_at):
        return "grant_expired"
    if not _project_matches(grant.project_id, project_id):
        return "project_not_permitted"
    if enforce_path and not _path_matches(grant.path_pattern, rel_path):
        return "path_restriction_violation"
    if not _destination_matches(grant.destination, destination):
        return "destination_not_permitted"
    try:
        RedactionPolicy(grant.redaction_policy)
    except ValueError:
        return "invalid_redaction_policy"
    return None


def _evaluate_grants(
    grants: List[GrantRecord],
    *,
    project_id: Optional[int],
    rel_path: Optional[str],
    destination: Optional[str],
) -> AuthorizationDecision:
    failures: List[str] = []
    for grant in grants:
        failure = _grant_failure_reason(
            grant,
            project_id=project_id,
            rel_path=rel_path,
            destination=destination,
        )
        if failure is not None:
            failures.append(failure)
            continue
        return AuthorizationDecision(
            allowed=True,
            reason="allowed",
            redaction_policy=RedactionPolicy(grant.redaction_policy).value,
            grant_id=grant.id,
        )

    if not grants:
        return _deny("no_matching_grant")
    return _deny(_select_denial_reason(failures))


def has_eligible_grant(
    conn: sqlite3.Connection,
    *,
    permission: Union[Permission, str],
    client_id: int,
    project_id: Optional[int] = None,
    destination: Optional[str] = None,
) -> bool:
    """
    Return True when the client has an active, non-expired grant that can apply
    to ``project_id``/``destination`` for at least one path.

    ``path_pattern`` is intentionally ignored so read-only callers can decide
    whether to fetch candidate resources before enforcing path restrictions per
    resource with ``evaluate_policy()``. This helper never writes audit rows.
    """
    try:
        parsed_permission = parse_permission(permission)
    except (TypeError, ValueError):
        return False

    grants = list_grants_for_client_permission(conn, client_id, parsed_permission)
    for grant in grants:
        failure = _grant_failure_reason(
            grant,
            project_id=project_id,
            rel_path=None,
            destination=destination,
            enforce_path=False,
        )
        if failure is None:
            return True
    return False


def evaluate_policy(
    conn: sqlite3.Connection,
    *,
    permission: Union[Permission, str],
    client_token: Optional[str] = None,
    client_id: Optional[int] = None,
    project_id: Optional[int] = None,
    rel_path: Optional[str] = None,
    destination: Optional[str] = None,
    redacted_count: int = 0,
    persist_audit: bool = True,
) -> AuthorizationDecision:
    """
    Evaluate one CEA permission request under default-deny rules.

    By default the decision is persisted to audit_logs, including denials. A token
    is preferred for production callers; client_id may be used by trusted local
    code. Never pass plaintext tokens into audit fields.

    Read-only callers (for example the MCP server) can pass ``persist_audit=False``
    to evaluate against a read-only connection, then persist the decision through
    the background service's ``audit.record`` IPC action.
    """
    action = _raw_permission_value(permission)
    client: Optional[ClientIdentity] = None
    denial_reason: Optional[str] = None

    if client_token is not None:
        client = find_client_by_token(conn, client_token)
        if client is None:
            denial_reason = "invalid_client_token"
        elif client_id is not None and client_id != client.id:
            denial_reason = "client_mismatch"
    elif client_id is not None:
        client = get_client(conn, client_id)
        if client is None:
            denial_reason = "unknown_client"
    else:
        denial_reason = "missing_client"

    if denial_reason is None and client is not None:
        if client.revoked_at is not None:
            denial_reason = "client_revoked"
        elif not client.enabled:
            denial_reason = "client_disabled"

    try:
        parsed_permission = parse_permission(permission)
    except (TypeError, ValueError):
        parsed_permission = None

    if denial_reason is None and parsed_permission is None:
        denial_reason = "invalid_permission"
    if parsed_permission is not None:
        action = parsed_permission.value

    if denial_reason is not None or client is None or parsed_permission is None:
        decision = _deny(denial_reason or "invalid_permission")
        return _finish_decision(
            conn,
            decision,
            client=client,
            action=action,
            project_id=project_id,
            rel_path=rel_path,
            destination=destination,
            redacted_count=redacted_count,
            persist_audit=persist_audit,
        )

    grants = list_grants_for_client_permission(
        conn, client.id, parsed_permission
    )
    decision = _evaluate_grants(
        grants,
        project_id=project_id,
        rel_path=rel_path,
        destination=destination,
    )
    return _finish_decision(
        conn,
        decision,
        client=client,
        action=parsed_permission.value,
        project_id=project_id,
        rel_path=rel_path,
        destination=destination,
        redacted_count=redacted_count,
        persist_audit=persist_audit,
    )
