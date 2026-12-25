"""Read-only Model Context Protocol (MCP) server for ProjectDNA.

CEA default-deny enforcement:
- Every tool call requires a registered client token supplied through the
  ``PROJECTDNA_CLIENT_TOKEN`` environment variable (the cleanest convention for
  stdio MCP servers because credentials stay out of LLM tool arguments/logs).
- Authorization is evaluated with the Phase 2 policy engine against a strict
  read-only SQLite connection.
- Every decision is persisted through the background service ``audit.record``
  IPC action. MCP never opens a writable SQLite connection; if audit logging is
  unavailable the tool call fails closed.
"""

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, Tuple

from mcp.server.mcpserver import MCPServer

from projectdna.db.connection import get_ro_connection
from projectdna.db.repository import IndexRepository, ProjectRepository
from projectdna.db.schema import SchemaVersionError
from projectdna.indexer.exclusions import (
    is_indexed_entry_allowed,
    is_indexable_source_file,
    is_path_excluded,
    resolve_within_root,
)
from projectdna.indexer.parser import compute_file_sha256
from projectdna.models import ProjectRecord
from projectdna.security import (
    AuthorizationDecision,
    ClientIdentity,
    Permission,
    apply_redaction,
    evaluate_policy,
    find_client_by_token,
    has_eligible_grant,
)
from projectdna.service.ipc import send_ipc_request
from projectdna.service.manager import is_service_running

DEFAULT_SEARCH_LIMIT = 20
MAX_SEARCH_LIMIT = 50
CLIENT_TOKEN_ENV_VAR = "PROJECTDNA_CLIENT_TOKEN"
AUDIT_IPC_TIMEOUT = 5.0


@contextmanager
def get_ro_db() -> Generator[sqlite3.Connection, None, None]:
    """Provide a strict read-only SQLite database connection context."""
    conn = get_ro_connection()
    try:
        yield conn
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _get_client_token() -> Optional[str]:
    """Read the presenting client token from the MCP server environment.

    Sourcing the token from ``PROJECTDNA_CLIENT_TOKEN`` keeps it out of LLM tool
    arguments, tool transcripts, validation errors, and responses. It is read
    per call rather than cached so the server never needs to expose the secret.
    Missing or whitespace-only values are treated as absent.
    """
    raw = os.environ.get(CLIENT_TOKEN_ENV_VAR)
    if raw is None:
        return None
    token = raw.strip()
    return token or None


def _record_audit_event(
    *,
    client_id: Optional[int],
    action: str,
    allowed: bool,
    reason: str,
    project_id: Optional[int] = None,
    target_path: Optional[str] = None,
    redacted_count: int = 0,
) -> bool:
    """Persist one audit event via daemon IPC. Never includes the client token."""
    payload: Dict[str, Any] = {
        "client_id": client_id,
        "action": action,
        "allowed": allowed,
        "reason": reason,
        "project_id": project_id,
        "target_path": target_path,
        "redacted_count": redacted_count,
    }
    try:
        send_ipc_request("audit.record", payload, timeout=AUDIT_IPC_TIMEOUT)
        return True
    except Exception:
        return False


def _authentication_error(
    action: str,
    reason: str,
    *,
    client_id: Optional[int] = None,
) -> Dict[str, Any]:
    """Return a generic authentication failure after best-effort deny audit."""
    _record_audit_event(
        client_id=client_id,
        action=action,
        allowed=False,
        reason=reason,
    )
    return {"error": "Authentication failed.", "code": "AUTH_FAILED"}


def _access_denied(
    action: str,
    decision: AuthorizationDecision,
    *,
    client_id: int,
    project_id: Optional[int] = None,
    target_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Return a generic authorization denial without resource details."""
    _record_audit_event(
        client_id=client_id,
        action=action,
        allowed=False,
        reason=decision.reason,
        project_id=project_id,
        target_path=target_path,
    )
    return {"error": "Access denied.", "code": "ACCESS_DENIED"}


def _audit_allowed_or_error(
    *,
    client_id: int,
    action: str,
    project_id: Optional[int] = None,
    target_path: Optional[str] = None,
    redacted_count: int = 0,
) -> Optional[Dict[str, Any]]:
    """Require a successful allow audit via IPC before releasing any data."""
    if not _record_audit_event(
        client_id=client_id,
        action=action,
        allowed=True,
        reason="allowed",
        project_id=project_id,
        target_path=target_path,
        redacted_count=redacted_count,
    ):
        return {
            "error": "Security audit service unavailable; request denied.",
            "code": "SERVICE_UNAVAILABLE",
        }
    return None


def _authenticate_client(
    conn: sqlite3.Connection, token: Optional[str]
) -> Tuple[Optional[ClientIdentity], Optional[str]]:
    """Resolve and validate an active client identity without writing to the DB."""
    if token is None:
        return None, "missing_client"
    client = find_client_by_token(conn, token)
    if client is None:
        return None, "invalid_client_token"
    if client.revoked_at is not None:
        return client, "client_revoked"
    if not client.enabled:
        return client, "client_disabled"
    return client, None


def _evaluate_readonly(
    conn: sqlite3.Connection,
    token: str,
    permission: Permission,
    *,
    project_id: Optional[int] = None,
    rel_path: Optional[str] = None,
) -> AuthorizationDecision:
    """Run the Phase 2 policy engine without writing audit rows to the RO DB."""
    return evaluate_policy(
        conn,
        permission=permission,
        client_token=token,
        project_id=project_id,
        rel_path=rel_path,
        persist_audit=False,
    )


def _search_scope_permitted(
    conn: sqlite3.Connection,
    token: str,
    client: ClientIdentity,
    permission: Permission,
    project: Optional[ProjectRecord],
) -> Tuple[bool, str]:
    """Check whether the client has any eligible grant in scope for a search.

    Path-restricted grants pass this project-level pre-check and are enforced
    precisely per result against each result's ``rel_path``. Grant eligibility
    is checked directly instead of inferring it from a denial-reason string so
    a live grant still works alongside an unrelated revoked or expired grant.
    """
    if project is not None:
        if has_eligible_grant(
            conn,
            permission=permission,
            client_id=client.id,
            project_id=project.id,
        ):
            return True, "allowed"
        decision = _evaluate_readonly(
            conn, token, permission, project_id=project.id
        )
        return False, decision.reason

    for candidate in ProjectRepository.list_projects(conn):
        if has_eligible_grant(
            conn,
            permission=permission,
            client_id=client.id,
            project_id=candidate.id,
        ):
            return True, "allowed"

    if has_eligible_grant(
        conn, permission=permission, client_id=client.id, project_id=None
    ):
        return True, "allowed"

    decision = _evaluate_readonly(conn, token, permission, project_id=None)
    return False, decision.reason


def _resolve_project_for_client(
    conn: sqlite3.Connection,
    token: str,
    client: ClientIdentity,
    permission: Permission,
    action: str,
    project: str,
) -> Tuple[Optional[ProjectRecord], Optional[Dict[str, Any]]]:
    """Resolve a project without disclosing its existence to unauthorized callers.

    Only clients holding unrestricted project-wide access for the requested
    permission receive PROJECT_NOT_FOUND/AMBIGUOUS_PROJECT. Every other caller
    gets the same generic ACCESS_DENIED response as an existing unauthorized
    target so missing and forbidden projects are indistinguishable.
    """
    try:
        proj = ProjectRepository.resolve_project(conn, project.strip())
    except ValueError as e:
        scope_decision = _evaluate_readonly(
            conn, token, permission, project_id=None
        )
        if not scope_decision.allowed:
            return None, _access_denied(
                action, scope_decision, client_id=client.id
            )
        return None, {"error": str(e), "code": "AMBIGUOUS_PROJECT"}

    if proj is None:
        scope_decision = _evaluate_readonly(
            conn, token, permission, project_id=None
        )
        if not scope_decision.allowed:
            return None, _access_denied(
                action, scope_decision, client_id=client.id
            )
        return None, {
            "error": f"Project '{project}' not found.",
            "code": "PROJECT_NOT_FOUND",
        }

    return proj, None


def _verify_result_freshness(
    abs_path_str: str,
    indexed_mtime: float,
    indexed_size: int,
    indexed_sha256: str,
) -> Dict[str, Any]:
    """
    Verify freshness of an individual matching file on disk against indexed records.
    Avoids full-project hashing by evaluating only retrieved results.
    """
    p = Path(abs_path_str)
    if not p.exists():
        return {"is_fresh": False, "freshness": "deleted_on_disk"}

    try:
        stat = p.stat()
        if stat.st_mtime != indexed_mtime or stat.st_size != indexed_size:
            return {"is_fresh": False, "freshness": "modified_on_disk"}

        if indexed_sha256:
            content_bytes = p.read_bytes()
            if compute_file_sha256(content_bytes) != indexed_sha256:
                return {"is_fresh": False, "freshness": "modified_on_disk"}

        return {"is_fresh": True, "freshness": "current"}
    except OSError:
        return {"is_fresh": False, "freshness": "unreadable_on_disk"}


def create_mcp_server() -> MCPServer:
    """Create and configure the read-only ProjectDNA MCP server with tools."""
    server = MCPServer(
        "ProjectDNA",
        description="Local-first multi-language project intelligence and read-only code retrieval",
    )

    @server.tool(
        description=(
            "List all registered source projects monitored by ProjectDNA, "
            "including project ID, name, canonical root path, status, and last scan time."
        )
    )
    def list_projects() -> Dict[str, Any]:
        action = Permission.PROJECT_DISCOVERY.value
        token = _get_client_token()
        if token is None:
            return _authentication_error(action, "missing_client")
        try:
            with get_ro_db() as conn:
                client, auth_reason = _authenticate_client(conn, token)
                if auth_reason is not None or client is None:
                    return _authentication_error(
                        action,
                        auth_reason or "invalid_client_token",
                        client_id=client.id if client is not None else None,
                    )

                projects = ProjectRepository.list_projects(conn)
                decisions = [
                    (
                        candidate,
                        _evaluate_readonly(
                            conn,
                            token,
                            Permission.PROJECT_DISCOVERY,
                            project_id=candidate.id,
                        ),
                    )
                    for candidate in projects
                ]
                permitted_projects = [
                    candidate for candidate, decision in decisions if decision.allowed
                ]

                if not permitted_projects:
                    if decisions:
                        first_project, first_decision = decisions[0]
                        return _access_denied(
                            action,
                            first_decision,
                            client_id=client.id,
                            project_id=first_project.id,
                        )
                    scope_decision = _evaluate_readonly(
                        conn,
                        token,
                        Permission.PROJECT_DISCOVERY,
                        project_id=None,
                    )
                    if not scope_decision.allowed:
                        return _access_denied(
                            action, scope_decision, client_id=client.id
                        )

                audit_error = _audit_allowed_or_error(
                    client_id=client.id, action=action
                )
                if audit_error:
                    return audit_error

                return {
                    "count": len(permitted_projects),
                    "service_running": is_service_running(cleanup_stale=False),
                    "projects": [
                        {
                            "id": p.id,
                            "name": p.name,
                            "root_path": p.root_path,
                            "status": p.status,
                            "last_scanned_at": str(p.last_scanned_at) if p.last_scanned_at else None,
                            "root_exists": Path(p.root_path).exists(),
                        }
                        for p in permitted_projects
                    ],
                }
        except FileNotFoundError:
            return {
                "error": "No ProjectDNA database found. Register a project with 'dna add <path>' first.",
                "code": "DATABASE_NOT_FOUND",
            }
        except SchemaVersionError as e:
            return {"error": str(e), "code": "SCHEMA_VERSION_ERROR"}
        except sqlite3.Error:
            return {"error": "Database read error.", "code": "DATABASE_ERROR"}

    @server.tool(
        description=(
            "Get project and indexing health for a registered project by ID, "
            "canonical root path, or display name."
        )
    )
    def get_project_status(project: str) -> Dict[str, Any]:
        action = Permission.PROJECT_STATUS.value
        token = _get_client_token()
        if token is None:
            return _authentication_error(action, "missing_client")
        try:
            with get_ro_db() as conn:
                client, auth_reason = _authenticate_client(conn, token)
                if auth_reason is not None or client is None:
                    return _authentication_error(
                        action,
                        auth_reason or "invalid_client_token",
                        client_id=client.id if client is not None else None,
                    )

                if not project or not project.strip():
                    return {"error": "Project parameter must not be empty.", "code": "INVALID_ARGUMENT"}

                proj, lookup_error = _resolve_project_for_client(
                    conn,
                    token,
                    client,
                    Permission.PROJECT_STATUS,
                    action,
                    project,
                )
                if lookup_error is not None:
                    return lookup_error
                assert proj is not None

                decision = _evaluate_readonly(
                    conn,
                    token,
                    Permission.PROJECT_STATUS,
                    project_id=proj.id,
                )
                if not decision.allowed:
                    return _access_denied(
                        action,
                        decision,
                        client_id=client.id,
                        project_id=proj.id,
                    )

                files_map = IndexRepository.get_files_by_project(conn, proj.id)
                syntax_errors = [
                    {"rel_path": f.rel_path, "error": f.error_message}
                    for f in files_map.values()
                    if f.has_syntax_error
                ]

                root_path = Path(proj.root_path)
                root_exists = root_path.exists() and root_path.is_dir()

                # Verify pending changes using timestamp and content hash verification
                if root_exists:
                    pending_changes = 0
                    for f in files_map.values():
                        p = Path(f.abs_path)
                        try:
                            if not p.exists() or p.stat().st_mtime != f.mtime or p.stat().st_size != f.size:
                                pending_changes += 1
                            elif f.sha256 and compute_file_sha256(p.read_bytes()) != f.sha256:
                                pending_changes += 1
                        except OSError:
                            pending_changes += 1
                else:
                    # Root directory is missing on disk; all indexed files are pending deletion
                    pending_changes = len(files_map)

                response_data = {
                    "id": proj.id,
                    "name": proj.name,
                    "root_path": proj.root_path,
                    "status": proj.status,
                    "last_scanned_at": str(proj.last_scanned_at) if proj.last_scanned_at else None,
                    "root_exists": root_exists,
                    "total_indexed_files": len(files_map),
                    "syntax_error_count": len(syntax_errors),
                    "pending_changes_count": pending_changes,
                    "syntax_errors": syntax_errors,
                }

                audit_error = _audit_allowed_or_error(
                    client_id=client.id,
                    action=action,
                    project_id=proj.id,
                )
                if audit_error:
                    return audit_error
                return response_data
        except FileNotFoundError:
            return {
                "error": "No ProjectDNA database found. Register a project with 'dna add <path>' first.",
                "code": "DATABASE_NOT_FOUND",
            }
        except SchemaVersionError as e:
            return {"error": str(e), "code": "SCHEMA_VERSION_ERROR"}
        except sqlite3.Error:
            return {"error": "Database read error.", "code": "DATABASE_ERROR"}

    @server.tool(
        description=(
            "Search indexed source code across supported languages and registered projects using full-text search (SQLite FTS5). "
            "Returns matching excerpts with file location and source freshness verification."
        )
    )
    def search_code(
        query: str,
        project: Optional[str] = None,
        limit: int = DEFAULT_SEARCH_LIMIT,
    ) -> Dict[str, Any]:
        action = Permission.CODE_SEARCH.value
        token = _get_client_token()
        if token is None:
            return _authentication_error(action, "missing_client")
        try:
            with get_ro_db() as conn:
                client, auth_reason = _authenticate_client(conn, token)
                if auth_reason is not None or client is None:
                    return _authentication_error(
                        action,
                        auth_reason or "invalid_client_token",
                        client_id=client.id if client is not None else None,
                    )

                if not query or not query.strip():
                    return {"error": "Query parameter must not be empty.", "code": "INVALID_ARGUMENT"}

                bounded_limit = max(1, min(limit, MAX_SEARCH_LIMIT))

                proj: Optional[ProjectRecord] = None
                if project and project.strip():
                    proj, lookup_error = _resolve_project_for_client(
                        conn,
                        token,
                        client,
                        Permission.CODE_SEARCH,
                        action,
                        project,
                    )
                    if lookup_error is not None:
                        return lookup_error
                    assert proj is not None

                permitted, deny_reason = _search_scope_permitted(
                    conn, token, client, Permission.CODE_SEARCH, proj
                )
                if not permitted:
                    _record_audit_event(
                        client_id=client.id,
                        action=action,
                        allowed=False,
                        reason=deny_reason,
                        project_id=proj.id if proj is not None else None,
                    )
                    return {"error": "Access denied.", "code": "ACCESS_DENIED"}

                project_id = proj.id if proj is not None else None
                truncated = False
                try:
                    raw_results, truncated = IndexRepository.search_code_filtered(
                        conn, query.strip(), project_id=project_id, limit=bounded_limit
                    )
                except sqlite3.OperationalError:
                    # Sanitize special FTS tokens if syntax is malformed
                    safe_terms = " ".join(
                        f'"{term.replace("\"", "")}"'
                        for term in query.strip().split()
                        if term.replace('"', "")
                    )
                    if not safe_terms:
                        audit_error = _audit_allowed_or_error(
                            client_id=client.id,
                            action=action,
                            project_id=project_id,
                        )
                        if audit_error:
                            return audit_error
                        return {"query": query, "count": 0, "results": [], "truncated": False}
                    try:
                        raw_results, truncated = IndexRepository.search_code_filtered(
                            conn, safe_terms, project_id=project_id, limit=bounded_limit
                        )
                    except sqlite3.OperationalError as e:
                        return {"error": f"Invalid search query syntax: {e}", "code": "QUERY_SYNTAX_ERROR"}

                results = []
                redacted_total = 0
                for r in raw_results:
                    # Mandatory global exclusion and root-containment check, even if root is missing.
                    if not is_indexed_entry_allowed(
                        r.get("abs_path"),
                        r.get("rel_path"),
                        r.get("root_path"),
                    ):
                        continue

                    decision = _evaluate_readonly(
                        conn,
                        token,
                        Permission.CODE_SEARCH,
                        project_id=r["project_id"],
                        rel_path=r["rel_path"],
                    )
                    if not decision.allowed:
                        continue

                    freshness_info = _verify_result_freshness(
                        abs_path_str=r["abs_path"],
                        indexed_mtime=r.get("mtime", 0.0),
                        indexed_size=r.get("size", 0),
                        indexed_sha256=r.get("sha256", ""),
                    )

                    snippet_result = apply_redaction(
                        r.get("snippet", "") or "", decision.redaction_policy
                    )
                    redacted_total += snippet_result.redacted_count
                    snippet = "" if snippet_result.blocked else (snippet_result.text or "")

                    error_message = r.get("error_message")
                    if error_message is not None:
                        error_result = apply_redaction(
                            str(error_message), decision.redaction_policy
                        )
                        redacted_total += error_result.redacted_count
                        error_message = None if error_result.blocked else error_result.text

                    result_item: Dict[str, Any] = {
                        "file_id": r["file_id"],
                        "project_id": r["project_id"],
                        "project_name": r["project_name"],
                        "rel_path": r["rel_path"],
                        "abs_path": r["abs_path"],
                        "snippet": snippet,
                        "is_fresh": freshness_info["is_fresh"],
                        "freshness": freshness_info["freshness"],
                        "has_syntax_error": bool(r.get("has_syntax_error")),
                        "error_message": error_message,
                    }
                    if not freshness_info["is_fresh"]:
                        result_item["warning"] = (
                            "Source file is modified or deleted on disk; excerpt may not reflect current state."
                        )

                    results.append(result_item)

                audit_error = _audit_allowed_or_error(
                    client_id=client.id,
                    action=action,
                    project_id=project_id,
                    redacted_count=redacted_total,
                )
                if audit_error:
                    return audit_error

                return {
                    "query": query,
                    "count": len(results),
                    "results": results,
                    "truncated": truncated,
                }
        except FileNotFoundError:
            return {
                "error": "No ProjectDNA database found. Register a project with 'dna add <path>' first.",
                "code": "DATABASE_NOT_FOUND",
            }
        except SchemaVersionError as e:
            return {"error": str(e), "code": "SCHEMA_VERSION_ERROR"}
        except sqlite3.Error:
            return {"error": "Database read error.", "code": "DATABASE_ERROR"}

    @server.tool(
        description=(
            "Search indexed symbols (classes, functions, methods, interfaces, structs, and types) and docstrings. "
            "Returns symbol definitions, line locations, parent containers, and docstrings."
        )
    )
    def search_symbols(
        query: str,
        project: Optional[str] = None,
        limit: int = DEFAULT_SEARCH_LIMIT,
    ) -> Dict[str, Any]:
        action = Permission.SYMBOL_SEARCH.value
        token = _get_client_token()
        if token is None:
            return _authentication_error(action, "missing_client")
        try:
            with get_ro_db() as conn:
                client, auth_reason = _authenticate_client(conn, token)
                if auth_reason is not None or client is None:
                    return _authentication_error(
                        action,
                        auth_reason or "invalid_client_token",
                        client_id=client.id if client is not None else None,
                    )

                if not query or not query.strip():
                    return {"error": "Query parameter must not be empty.", "code": "INVALID_ARGUMENT"}

                bounded_limit = max(1, min(limit, MAX_SEARCH_LIMIT))

                proj: Optional[ProjectRecord] = None
                if project and project.strip():
                    proj, lookup_error = _resolve_project_for_client(
                        conn,
                        token,
                        client,
                        Permission.SYMBOL_SEARCH,
                        action,
                        project,
                    )
                    if lookup_error is not None:
                        return lookup_error
                    assert proj is not None

                permitted, deny_reason = _search_scope_permitted(
                    conn, token, client, Permission.SYMBOL_SEARCH, proj
                )
                if not permitted:
                    _record_audit_event(
                        client_id=client.id,
                        action=action,
                        allowed=False,
                        reason=deny_reason,
                        project_id=proj.id if proj is not None else None,
                    )
                    return {"error": "Access denied.", "code": "ACCESS_DENIED"}

                project_id = proj.id if proj is not None else None
                truncated = False
                try:
                    raw_symbols, truncated = IndexRepository.search_symbols_filtered(
                        conn, query.strip(), project_id=project_id, limit=bounded_limit
                    )
                except sqlite3.OperationalError:
                    safe_terms = " ".join(
                        f'"{term.replace("\"", "")}"'
                        for term in query.strip().split()
                        if term.replace('"', "")
                    )
                    if not safe_terms:
                        audit_error = _audit_allowed_or_error(
                            client_id=client.id,
                            action=action,
                            project_id=project_id,
                        )
                        if audit_error:
                            return audit_error
                        return {"query": query, "count": 0, "symbols": [], "truncated": False}
                    try:
                        raw_symbols, truncated = IndexRepository.search_symbols_filtered(
                            conn, safe_terms, project_id=project_id, limit=bounded_limit
                        )
                    except sqlite3.OperationalError as e:
                        return {"error": f"Invalid symbol query syntax: {e}", "code": "QUERY_SYNTAX_ERROR"}

                symbols = []
                redacted_total = 0
                for s in raw_symbols:
                    # Mandatory global exclusion and root-containment check, even if root is missing.
                    if not is_indexed_entry_allowed(
                        s.get("abs_path"),
                        s.get("rel_path"),
                        s.get("root_path"),
                    ):
                        continue

                    decision = _evaluate_readonly(
                        conn,
                        token,
                        Permission.SYMBOL_SEARCH,
                        project_id=s["project_id"],
                        rel_path=s["rel_path"],
                    )
                    if not decision.allowed:
                        continue

                    freshness_info = _verify_result_freshness(
                        abs_path_str=s["abs_path"],
                        indexed_mtime=s.get("mtime", 0.0),
                        indexed_size=s.get("size", 0),
                        indexed_sha256=s.get("sha256", ""),
                    )

                    docstring = s.get("docstring")
                    if docstring is not None:
                        doc_result = apply_redaction(
                            str(docstring), decision.redaction_policy
                        )
                        redacted_total += doc_result.redacted_count
                        docstring = None if doc_result.blocked else doc_result.text

                    sym_item: Dict[str, Any] = {
                        "symbol_id": s["symbol_id"],
                        "name": s["name"],
                        "kind": s["kind"],
                        "parent_symbol": s["parent_symbol"],
                        "project_id": s["project_id"],
                        "project_name": s["project_name"],
                        "rel_path": s["rel_path"],
                        "abs_path": s["abs_path"],
                        "start_line": s["start_line"],
                        "end_line": s["end_line"],
                        "docstring": docstring,
                        "is_fresh": freshness_info["is_fresh"],
                        "freshness": freshness_info["freshness"],
                    }
                    if not freshness_info["is_fresh"]:
                        sym_item["warning"] = (
                            "Source file is modified or deleted on disk; symbol location may be out of date."
                        )

                    symbols.append(sym_item)

                audit_error = _audit_allowed_or_error(
                    client_id=client.id,
                    action=action,
                    project_id=project_id,
                    redacted_count=redacted_total,
                )
                if audit_error:
                    return audit_error

                return {
                    "query": query,
                    "count": len(symbols),
                    "symbols": symbols,
                    "truncated": truncated,
                }
        except FileNotFoundError:
            return {
                "error": "No ProjectDNA database found. Register a project with 'dna add <path>' first.",
                "code": "DATABASE_NOT_FOUND",
            }
        except SchemaVersionError as e:
            return {"error": str(e), "code": "SCHEMA_VERSION_ERROR"}
        except sqlite3.Error:
            return {"error": "Database read error.", "code": "DATABASE_ERROR"}

    @server.tool(
        description=(
            "Retrieve indexed source code, symbol definitions, and imports for a registered source file. "
            "Supports line-range slicing, security boundary enforcement, and source freshness checks."
        )
    )
    def get_file_context(
        project: str,
        rel_path: str,
        start_line: Optional[int] = None,
        end_line: Optional[int] = None,
    ) -> Dict[str, Any]:
        action = Permission.FILE_CONTEXT.value
        token = _get_client_token()
        if token is None:
            return _authentication_error(action, "missing_client")
        try:
            with get_ro_db() as conn:
                client, auth_reason = _authenticate_client(conn, token)
                if auth_reason is not None or client is None:
                    return _authentication_error(
                        action,
                        auth_reason or "invalid_client_token",
                        client_id=client.id if client is not None else None,
                    )

                if not project or not project.strip():
                    return {"error": "Project parameter must not be empty.", "code": "INVALID_ARGUMENT"}
                if not rel_path or not rel_path.strip():
                    return {"error": "rel_path parameter must not be empty.", "code": "INVALID_ARGUMENT"}

                clean_rel = rel_path.strip().replace("\\", "/")
                p_check = Path(rel_path.strip())

                # Enforce strict relative path semantics; reject absolute paths, drive letters, and null bytes
                if (
                    p_check.is_absolute()
                    or clean_rel.startswith("/")
                    or (len(clean_rel) > 1 and clean_rel[1] == ":")
                    or clean_rel.startswith("\\")
                    or "\0" in clean_rel
                ):
                    return {
                        "error": "rel_path must be a relative path within the project root, not an absolute path.",
                        "code": "PATH_TRAVERSAL",
                    }

                proj, lookup_error = _resolve_project_for_client(
                    conn,
                    token,
                    client,
                    Permission.FILE_CONTEXT,
                    action,
                    project,
                )
                if lookup_error is not None:
                    return lookup_error
                assert proj is not None

                if not has_eligible_grant(
                    conn,
                    permission=Permission.FILE_CONTEXT,
                    client_id=client.id,
                    project_id=proj.id,
                ):
                    decision = _evaluate_readonly(
                        conn,
                        token,
                        Permission.FILE_CONTEXT,
                        project_id=proj.id,
                    )
                    return _access_denied(
                        action,
                        decision,
                        client_id=client.id,
                        project_id=proj.id,
                    )

                project_root = Path(proj.root_path).resolve()
                try:
                    candidate_path, norm_rel_posix = resolve_within_root(clean_rel, project_root)
                except ValueError:
                    return {
                        "error": "Path traversal detected: target path is outside project root directory.",
                        "code": "PATH_TRAVERSAL",
                    }

                decision = _evaluate_readonly(
                    conn,
                    token,
                    Permission.FILE_CONTEXT,
                    project_id=proj.id,
                    rel_path=norm_rel_posix,
                )
                if not decision.allowed:
                    return _access_denied(
                        action,
                        decision,
                        client_id=client.id,
                        project_id=proj.id,
                        target_path=norm_rel_posix,
                    )

                # Exclusion policy guard (both lexical path and resolved target)
                if (
                    is_path_excluded(project_root / clean_rel, root_path=project_root)
                    or not is_indexable_source_file(project_root / clean_rel, root_path=project_root)
                    or is_path_excluded(candidate_path, root_path=project_root)
                    or not is_indexable_source_file(candidate_path, root_path=project_root)
                ):
                    return {
                        "error": f"Access denied: '{clean_rel}' matches exclusion or non-indexable file rules.",
                        "code": "FILE_EXCLUDED",
                    }

                file_rec = IndexRepository.get_file_by_rel_path(conn, proj.id, norm_rel_posix)
                if not file_rec:
                    return {
                        "error": f"File '{norm_rel_posix}' is not indexed in project '{proj.name}'.",
                        "code": "FILE_NOT_INDEXED",
                    }
                if not is_indexed_entry_allowed(file_rec.abs_path, file_rec.rel_path, proj.root_path):
                    return {
                        "error": f"Access denied: '{clean_rel}' matches exclusion or boundary rules.",
                        "code": "FILE_EXCLUDED",
                    }

                # Disk existence and freshness validation
                if not candidate_path.exists():
                    return {
                        "error": f"File '{norm_rel_posix}' was deleted from disk.",
                        "code": "FILE_DELETED",
                        "is_fresh": False,
                        "freshness": "deleted_on_disk",
                    }

                try:
                    content_bytes = candidate_path.read_bytes()
                except OSError as e:
                    return {"error": f"Failed to read file from disk: {e}", "code": "IO_ERROR"}

                disk_hash = compute_file_sha256(content_bytes)
                is_fresh = disk_hash == file_rec.sha256
                freshness = "current" if is_fresh else "modified_on_disk"

                source_text = content_bytes.decode("utf-8", errors="replace")
                lines = source_text.splitlines()
                total_lines = len(lines)

                s_line = max(1, start_line) if start_line is not None else 1
                e_line = min(total_lines, end_line) if end_line is not None else total_lines

                if total_lines > 0 and s_line > e_line:
                    return {
                        "error": f"Invalid line range: start_line ({s_line}) exceeds end_line ({e_line}).",
                        "code": "INVALID_LINE_RANGE",
                    }

                selected_lines = lines[s_line - 1 : e_line] if total_lines > 0 else []
                numbered_lines = [
                    f"{s_line + idx:4d} | {line}" for idx, line in enumerate(selected_lines)
                ]

                symbols = IndexRepository.get_symbols_by_file_id(conn, file_rec.id)
                imports = IndexRepository.get_imports_by_file_id(conn, file_rec.id)

                policy = decision.redaction_policy
                redacted_total = 0
                blocked = False

                def _apply_text(value: Optional[str]) -> Optional[str]:
                    nonlocal redacted_total, blocked
                    if value is None:
                        return None
                    redaction = apply_redaction(value, policy)
                    redacted_total += redaction.redacted_count
                    if redaction.blocked:
                        blocked = True
                        return None
                    return redaction.text

                redacted_content = _apply_text("\n".join(numbered_lines))

                redacted_symbols: List[Dict[str, Any]] = []
                for symbol in symbols:
                    new_symbol = dict(symbol)
                    if new_symbol.get("docstring") is not None:
                        new_symbol["docstring"] = _apply_text(
                            str(new_symbol["docstring"])
                        )
                    redacted_symbols.append(new_symbol)

                redacted_imports: List[Dict[str, Any]] = []
                for imp in imports:
                    new_imp = dict(imp)
                    for field_name in ("module", "name", "alias"):
                        if new_imp.get(field_name) is not None:
                            new_imp[field_name] = _apply_text(str(new_imp[field_name]))
                    redacted_imports.append(new_imp)

                redacted_error_message = _apply_text(file_rec.error_message)

                if blocked:
                    audit_error = _audit_allowed_or_error(
                        client_id=client.id,
                        action=action,
                        project_id=proj.id,
                        target_path=norm_rel_posix,
                        redacted_count=redacted_total,
                    )
                    if audit_error:
                        return audit_error
                    return {
                        "error": "Response withheld: secret material detected.",
                        "code": "SECRET_BLOCKED",
                        "redacted_count": redacted_total,
                    }

                response_data: Dict[str, Any] = {
                    "project_id": proj.id,
                    "project_name": proj.name,
                    "rel_path": norm_rel_posix,
                    "abs_path": candidate_path.as_posix(),
                    "is_fresh": is_fresh,
                    "freshness": freshness,
                    "has_syntax_error": file_rec.has_syntax_error,
                    "error_message": redacted_error_message,
                    "total_lines": total_lines,
                    "line_range": {"start": s_line, "end": e_line},
                    "content": redacted_content or "",
                    "symbols": redacted_symbols,
                    "imports": redacted_imports,
                }
                if not is_fresh:
                    response_data["warning"] = (
                        "Source file was modified on disk since indexing; content and symbols "
                        "may be out of date. Run 'dna scan' to reconcile."
                    )

                audit_error = _audit_allowed_or_error(
                    client_id=client.id,
                    action=action,
                    project_id=proj.id,
                    target_path=norm_rel_posix,
                    redacted_count=redacted_total,
                )
                if audit_error:
                    return audit_error
                return response_data
        except FileNotFoundError:
            return {
                "error": "No ProjectDNA database found. Register a project with 'dna add <path>' first.",
                "code": "DATABASE_NOT_FOUND",
            }
        except SchemaVersionError as e:
            return {"error": str(e), "code": "SCHEMA_VERSION_ERROR"}
        except sqlite3.Error:
            return {"error": "Database read error.", "code": "DATABASE_ERROR"}

    @server.tool(
        description=(
            "Return internal/external dependencies and reverse dependents for an indexed "
            "source file, with project/path policy enforcement, redaction, and freshness checks."
        )
    )
    def get_file_dependencies(project: str, rel_path: str) -> Dict[str, Any]:
        action = Permission.FILE_CONTEXT.value
        token = _get_client_token()
        if token is None:
            return _authentication_error(action, "missing_client")
        try:
            with get_ro_db() as conn:
                client, auth_reason = _authenticate_client(conn, token)
                if auth_reason is not None or client is None:
                    return _authentication_error(
                        action,
                        auth_reason or "invalid_client_token",
                        client_id=client.id if client is not None else None,
                    )

                if not project or not project.strip():
                    return {"error": "Project parameter must not be empty.", "code": "INVALID_ARGUMENT"}
                if not rel_path or not rel_path.strip():
                    return {"error": "rel_path parameter must not be empty.", "code": "INVALID_ARGUMENT"}

                clean_rel = rel_path.strip().replace("\\", "/")
                p_check = Path(rel_path.strip())
                if (
                    p_check.is_absolute()
                    or clean_rel.startswith("/")
                    or (len(clean_rel) > 1 and clean_rel[1] == ":")
                    or clean_rel.startswith("\\")
                    or "\0" in clean_rel
                ):
                    return {
                        "error": "rel_path must be a relative path within the project root, not an absolute path.",
                        "code": "PATH_TRAVERSAL",
                    }

                proj, lookup_error = _resolve_project_for_client(
                    conn,
                    token,
                    client,
                    Permission.FILE_CONTEXT,
                    action,
                    project,
                )
                if lookup_error is not None:
                    return lookup_error
                assert proj is not None

                if not has_eligible_grant(
                    conn,
                    permission=Permission.FILE_CONTEXT,
                    client_id=client.id,
                    project_id=proj.id,
                ):
                    decision = _evaluate_readonly(
                        conn,
                        token,
                        Permission.FILE_CONTEXT,
                        project_id=proj.id,
                    )
                    return _access_denied(
                        action,
                        decision,
                        client_id=client.id,
                        project_id=proj.id,
                    )

                project_root = Path(proj.root_path).resolve()
                try:
                    candidate_path, norm_rel_posix = resolve_within_root(
                        clean_rel, project_root
                    )
                except ValueError:
                    return {
                        "error": "Path traversal detected: target path is outside project root directory.",
                        "code": "PATH_TRAVERSAL",
                    }

                decision = _evaluate_readonly(
                    conn,
                    token,
                    Permission.FILE_CONTEXT,
                    project_id=proj.id,
                    rel_path=norm_rel_posix,
                )
                if not decision.allowed:
                    return _access_denied(
                        action,
                        decision,
                        client_id=client.id,
                        project_id=proj.id,
                        target_path=norm_rel_posix,
                    )

                if (
                    is_path_excluded(project_root / clean_rel, root_path=project_root)
                    or not is_indexable_source_file(project_root / clean_rel, root_path=project_root)
                    or is_path_excluded(candidate_path, root_path=project_root)
                    or not is_indexable_source_file(candidate_path, root_path=project_root)
                ):
                    return {
                        "error": f"Access denied: '{clean_rel}' matches exclusion or non-indexable file rules.",
                        "code": "FILE_EXCLUDED",
                    }

                file_rec = IndexRepository.get_file_by_rel_path(
                    conn, proj.id, norm_rel_posix
                )
                if not file_rec:
                    return {
                        "error": f"File '{norm_rel_posix}' is not indexed in project '{proj.name}'.",
                        "code": "FILE_NOT_INDEXED",
                    }
                if not is_indexed_entry_allowed(
                    file_rec.abs_path, file_rec.rel_path, proj.root_path
                ):
                    return {
                        "error": f"Access denied: '{clean_rel}' matches exclusion or boundary rules.",
                        "code": "FILE_EXCLUDED",
                    }

                freshness_info = _verify_result_freshness(
                    file_rec.abs_path, file_rec.mtime, file_rec.size, file_rec.sha256
                )
                if freshness_info["freshness"] == "deleted_on_disk" or not candidate_path.exists():
                    return {
                        "error": f"File '{norm_rel_posix}' was deleted from disk.",
                        "code": "FILE_DELETED",
                        "is_fresh": False,
                        "freshness": "deleted_on_disk",
                    }

                deps = IndexRepository.get_file_dependencies(
                    conn, proj.id, norm_rel_posix, limit=MAX_SEARCH_LIMIT
                )
                if deps is None:
                    return {
                        "error": f"File '{norm_rel_posix}' is not indexed in project '{proj.name}'.",
                        "code": "FILE_NOT_INDEXED",
                    }
                reverse = IndexRepository.get_reverse_dependents(
                    conn, proj.id, norm_rel_posix, limit=MAX_SEARCH_LIMIT
                )

                redacted_total = 0

                def _apply_text(value: Any, policy_name: str) -> Any:
                    nonlocal redacted_total
                    if value is None:
                        return None
                    redaction = apply_redaction(str(value), policy_name)
                    redacted_total += redaction.redacted_count
                    if redaction.blocked:
                        return None
                    return redaction.text

                internal: List[Dict[str, Any]] = []
                for dep in deps["internal"]:
                    if not is_indexed_entry_allowed(
                        dep.get("abs_path"), dep.get("rel_path"), proj.root_path
                    ):
                        continue
                    dep_decision = _evaluate_readonly(
                        conn,
                        token,
                        Permission.FILE_CONTEXT,
                        project_id=proj.id,
                        rel_path=dep["rel_path"],
                    )
                    if not dep_decision.allowed:
                        continue
                    internal.append(
                        {
                            "file_id": dep["file_id"],
                            "rel_path": _apply_text(
                                dep["rel_path"], dep_decision.redaction_policy
                            ),
                            "abs_path": _apply_text(
                                dep["abs_path"], dep_decision.redaction_policy
                            ),
                            "module": _apply_text(
                                dep.get("module"), dep_decision.redaction_policy
                            ),
                            "name": _apply_text(
                                dep.get("name"), dep_decision.redaction_policy
                            ),
                            "alias": _apply_text(
                                dep.get("alias"), dep_decision.redaction_policy
                            ),
                            "is_from": bool(dep.get("is_from")),
                            "is_fresh": _verify_result_freshness(
                                dep["abs_path"],
                                dep.get("mtime", 0.0),
                                dep.get("size", 0),
                                dep.get("sha256", ""),
                            )["is_fresh"],
                        }
                    )

                external: List[Dict[str, Any]] = []
                for imp in deps["external"]:
                    external.append(
                        {
                            "module": _apply_text(
                                imp.get("module"), decision.redaction_policy
                            ),
                            "name": _apply_text(
                                imp.get("name"), decision.redaction_policy
                            ),
                            "alias": _apply_text(
                                imp.get("alias"), decision.redaction_policy
                            ),
                            "is_from": bool(imp.get("is_from")),
                        }
                    )

                dependents: List[Dict[str, Any]] = []
                if reverse is not None:
                    for dependent in reverse["dependents"]:
                        if not is_indexed_entry_allowed(
                            dependent.get("abs_path"),
                            dependent.get("rel_path"),
                            proj.root_path,
                        ):
                            continue
                        dep_decision = _evaluate_readonly(
                            conn,
                            token,
                            Permission.FILE_CONTEXT,
                            project_id=proj.id,
                            rel_path=dependent["rel_path"],
                        )
                        if not dep_decision.allowed:
                            continue
                        dependents.append(
                            {
                                "file_id": dependent["file_id"],
                                "rel_path": _apply_text(
                                    dependent["rel_path"],
                                    dep_decision.redaction_policy,
                                ),
                                "abs_path": _apply_text(
                                    dependent["abs_path"],
                                    dep_decision.redaction_policy,
                                ),
                                "module": _apply_text(
                                    dependent.get("module"),
                                    dep_decision.redaction_policy,
                                ),
                                "name": _apply_text(
                                    dependent.get("name"),
                                    dep_decision.redaction_policy,
                                ),
                                "alias": _apply_text(
                                    dependent.get("alias"),
                                    dep_decision.redaction_policy,
                                ),
                                "is_from": bool(dependent.get("is_from")),
                            }
                        )

                response_data: Dict[str, Any] = {
                    "project_id": proj.id,
                    "project_name": proj.name,
                    "rel_path": norm_rel_posix,
                    "abs_path": candidate_path.as_posix(),
                    "is_fresh": freshness_info["is_fresh"],
                    "freshness": freshness_info["freshness"],
                    "has_syntax_error": file_rec.has_syntax_error,
                    "error_message": _apply_text(
                        file_rec.error_message, decision.redaction_policy
                    ),
                    "internal": internal,
                    "external": external,
                    "dependents": dependents,
                    "truncated": bool(
                        deps["truncated"]
                        or (reverse is not None and reverse["truncated"])
                    ),
                }
                if not freshness_info["is_fresh"]:
                    response_data["warning"] = (
                        "Source file was modified or unreadable on disk since indexing; "
                        "dependency data may be out of date. Run 'dna scan' to reconcile."
                    )

                audit_error = _audit_allowed_or_error(
                    client_id=client.id,
                    action=action,
                    project_id=proj.id,
                    target_path=norm_rel_posix,
                    redacted_count=redacted_total,
                )
                if audit_error:
                    return audit_error
                return response_data
        except FileNotFoundError:
            return {
                "error": "No ProjectDNA database found. Register a project with 'dna add <path>' first.",
                "code": "DATABASE_NOT_FOUND",
            }
        except SchemaVersionError as e:
            return {"error": str(e), "code": "SCHEMA_VERSION_ERROR"}
        except sqlite3.Error:
            return {"error": "Database read error.", "code": "DATABASE_ERROR"}

    @server.tool(
        description=(
            "Return outbound and inbound call sites for a source symbol, with bounded results, "
            "project/path policy enforcement, redaction, and freshness verification."
        )
    )
    def get_symbol_call_graph(
        symbol: str,
        project: Optional[str] = None,
        limit: int = DEFAULT_SEARCH_LIMIT,
    ) -> Dict[str, Any]:
        action = Permission.SYMBOL_SEARCH.value
        token = _get_client_token()
        if token is None:
            return _authentication_error(action, "missing_client")
        try:
            with get_ro_db() as conn:
                client, auth_reason = _authenticate_client(conn, token)
                if auth_reason is not None or client is None:
                    return _authentication_error(
                        action,
                        auth_reason or "invalid_client_token",
                        client_id=client.id if client is not None else None,
                    )

                if not symbol or not symbol.strip():
                    return {"error": "Symbol parameter must not be empty.", "code": "INVALID_ARGUMENT"}

                clean_symbol = symbol.strip()
                bounded_limit = max(1, min(limit, MAX_SEARCH_LIMIT))

                proj: Optional[ProjectRecord] = None
                if project and project.strip():
                    proj, lookup_error = _resolve_project_for_client(
                        conn,
                        token,
                        client,
                        Permission.SYMBOL_SEARCH,
                        action,
                        project,
                    )
                    if lookup_error is not None:
                        return lookup_error
                    assert proj is not None

                permitted, deny_reason = _search_scope_permitted(
                    conn, token, client, Permission.SYMBOL_SEARCH, proj
                )
                if not permitted:
                    _record_audit_event(
                        client_id=client.id,
                        action=action,
                        allowed=False,
                        reason=deny_reason,
                        project_id=proj.id if proj is not None else None,
                    )
                    return {"error": "Access denied.", "code": "ACCESS_DENIED"}

                project_id = proj.id if proj is not None else None
                graph = IndexRepository.get_symbol_call_graph(
                    conn,
                    clean_symbol,
                    project_id=project_id,
                    limit=bounded_limit,
                )

                redacted_total = 0

                def _apply_call_text(value: Any, policy_name: str) -> Any:
                    nonlocal redacted_total
                    if value is None:
                        return None
                    redaction = apply_redaction(str(value), policy_name)
                    redacted_total += redaction.redacted_count
                    if redaction.blocked:
                        return None
                    return redaction.text

                def _filter_direction(raw_calls: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
                    filtered: List[Dict[str, Any]] = []
                    for call in raw_calls:
                        if not is_indexed_entry_allowed(
                            call.get("abs_path"),
                            call.get("rel_path"),
                            call.get("root_path"),
                        ):
                            continue
                        call_decision = _evaluate_readonly(
                            conn,
                            token,
                            Permission.SYMBOL_SEARCH,
                            project_id=call["project_id"],
                            rel_path=call["rel_path"],
                        )
                        if not call_decision.allowed:
                            continue
                        freshness_info = _verify_result_freshness(
                            call["abs_path"],
                            call.get("mtime", 0.0),
                            call.get("size", 0),
                            call.get("sha256", ""),
                        )
                        entry: Dict[str, Any] = {
                            "call_id": call["call_id"],
                            "caller_symbol": _apply_call_text(
                                call.get("caller_symbol"),
                                call_decision.redaction_policy,
                            ),
                            "callee_name": _apply_call_text(
                                call.get("callee_name"),
                                call_decision.redaction_policy,
                            ),
                            "line": call["line"],
                            "col": call["col"],
                            "file_id": call["file_id"],
                            "project_id": call["project_id"],
                            "project_name": call["project_name"],
                            "rel_path": _apply_call_text(
                                call["rel_path"], call_decision.redaction_policy
                            ),
                            "abs_path": _apply_call_text(
                                call["abs_path"], call_decision.redaction_policy
                            ),
                            "is_fresh": freshness_info["is_fresh"],
                            "freshness": freshness_info["freshness"],
                        }
                        if not freshness_info["is_fresh"]:
                            entry["warning"] = (
                                "Source file is modified or deleted on disk; call location may be out of date."
                            )
                        filtered.append(entry)
                    return filtered

                outbound = _filter_direction(graph["outbound"])
                inbound = _filter_direction(graph["inbound"])

                audit_error = _audit_allowed_or_error(
                    client_id=client.id,
                    action=action,
                    project_id=project_id,
                    redacted_count=redacted_total,
                )
                if audit_error:
                    return audit_error

                return {
                    "symbol": clean_symbol,
                    "count": len(outbound) + len(inbound),
                    "outbound": outbound,
                    "inbound": inbound,
                    "truncated": bool(graph["truncated"]),
                }
        except FileNotFoundError:
            return {
                "error": "No ProjectDNA database found. Register a project with 'dna add <path>' first.",
                "code": "DATABASE_NOT_FOUND",
            }
        except SchemaVersionError as e:
            return {"error": str(e), "code": "SCHEMA_VERSION_ERROR"}
        except sqlite3.Error:
            return {"error": "Database read error.", "code": "DATABASE_ERROR"}

    return server


def run_stdio_server() -> None:
    """Run the MCP server over stdio for compatible LLM clients."""
    server = create_mcp_server()
    server.run(transport="stdio")


if __name__ == "__main__":
    run_stdio_server()
