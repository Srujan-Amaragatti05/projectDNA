"""CEA Phase 4 focused tests: MCP default-deny authentication, authorization, redaction, audit."""

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, Sequence

import pytest

from projectdna.db.connection import get_rw_connection, get_ro_connection
from projectdna.db.repository import ProjectRepository
from projectdna.db.schema import init_schema
from projectdna.indexer.pipeline import IndexingPipeline
from projectdna.mcp import server as mcp_server_module
from projectdna.mcp.server import CLIENT_TOKEN_ENV_VAR, create_mcp_server
from projectdna.security import list_audit_logs
from projectdna.service.daemon import ProjectDNAService
from projectdna.service.ipc import send_ipc_request

OPENAI_SECRET = "sk-proj-abcdefghijklmnop123456"
GITHUB_SECRET = "ghp_abcdefghijklmnopqrstuvwxyz123456"

TOOL_CALLS = [
    ("list_projects", {}),
    ("get_project_status", {"project": "AlphaProject"}),
    ("search_code", {"query": "sharedneedle", "project": "AlphaProject"}),
    ("search_symbols", {"query": "searchable_symbol", "project": "AlphaProject"}),
    ("get_file_context", {"project": "AlphaProject", "rel_path": "src/alpha.py"}),
]


@pytest.fixture
def mcp_env(tmp_path: Path, monkeypatch):
    data_dir = tmp_path / "mcp_security_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    monkeypatch.delenv(CLIENT_TOKEN_ENV_VAR, raising=False)

    alpha_dir = tmp_path / "alpha_project"
    (alpha_dir / "src").mkdir(parents=True)
    (alpha_dir / "tests").mkdir()
    (alpha_dir / "src" / "alpha.py").write_text(
        f'''"""Alpha module for searchable_symbol."""
SECRET_LINE = "{OPENAI_SECRET}"
SHARED_NEEDLE = "sharedneedle"


def searchable_symbol():
    """Docstring with github token {GITHUB_SECRET} for searchable_symbol."""
    return "sharedneedle"
''',
        encoding="utf-8",
    )
    (alpha_dir / "tests" / "alpha_test.py").write_text(
        '''"""Restricted tests module."""
SHARED_NEEDLE = "sharedneedle"
RESTRICTED_NEEDLE = "restrictedneedle"


def restricted_symbol():
    """Restricted docstring for searchable_symbol."""
    return "restrictedneedle"
''',
        encoding="utf-8",
    )

    beta_dir = tmp_path / "beta_project"
    (beta_dir / "src").mkdir(parents=True)
    (beta_dir / "src" / "beta.py").write_text(
        '''"""Beta module."""
SHARED_NEEDLE = "sharedneedle"


def beta_symbol():
    """Beta docstring for searchable_symbol."""
    return "beta"
''',
        encoding="utf-8",
    )

    db_path = data_dir / "dna.db"
    data_dir.mkdir(parents=True, exist_ok=True)
    conn = get_rw_connection(db_path)
    init_schema(conn)
    alpha = ProjectRepository.create_project(conn, "AlphaProject", alpha_dir.as_posix())
    IndexingPipeline.index_project(conn, alpha.id, alpha_dir)
    beta = ProjectRepository.create_project(conn, "BetaProject", beta_dir.as_posix())
    IndexingPipeline.index_project(conn, beta.id, beta_dir)
    conn.close()

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)
    try:
        yield {
            "data_dir": data_dir,
            "alpha_dir": alpha_dir,
            "beta_dir": beta_dir,
            "alpha_id": alpha.id,
            "beta_id": beta.id,
            "service": service,
        }
    finally:
        service.stop()


def _extract_dict(result) -> Dict[str, Any]:
    if hasattr(result, "content") and result.content:
        first_content = result.content[0]
        if hasattr(first_content, "text"):
            return json.loads(first_content.text)
    if isinstance(result, dict):
        return result
    raise ValueError(f"Could not extract dict from MCP result: {result}")


async def _call(server, tool: str, args: Dict[str, Any]) -> Dict[str, Any]:
    raw = await server.call_tool(tool, args)
    return _extract_dict(raw)


def _set_token(monkeypatch, token: str) -> None:
    monkeypatch.setenv(CLIENT_TOKEN_ENV_VAR, token)


def _create_client(name: str) -> Dict[str, Any]:
    return send_ipc_request("client.create", {"name": name})


def _create_grant(client_id: int, permission: str, **kwargs) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "client_id": client_id,
        "permission": permission,
    }
    payload.update(kwargs)
    return send_ipc_request("grant.create", payload)


def _audit_logs(data_dir: Path):
    conn = get_ro_connection(data_dir / "dna.db")
    try:
        return list_audit_logs(conn)
    finally:
        conn.close()


def _latest_audit(data_dir: Path, *, client_id: int, action: str):
    matches = [
        log
        for log in _audit_logs(data_dir)
        if log.client_id == client_id and log.action == action
    ]
    assert matches, f"No audit log for client {client_id} action {action}"
    return matches[-1]


def _assert_no_resource_leak(
    data: Dict[str, Any], extra_forbidden: Sequence[str] = ()
) -> None:
    rendered = json.dumps(data)
    for forbidden in (
        "AlphaProject",
        "BetaProject",
        "alpha.py",
        "beta.py",
        "alpha_test.py",
        OPENAI_SECRET,
        GITHUB_SECRET,
        *extra_forbidden,
    ):
        assert forbidden not in rendered


@pytest.mark.anyio
async def test_mcp_denies_missing_invalid_and_revoked_tokens_on_all_tools(
    mcp_env, monkeypatch
):
    server = create_mcp_server()
    data_dir = mcp_env["data_dir"]

    # Missing token
    monkeypatch.delenv(CLIENT_TOKEN_ENV_VAR, raising=False)
    for tool, args in TOOL_CALLS:
        data = await _call(server, tool, args)
        assert data == {"error": "Authentication failed.", "code": "AUTH_FAILED"}
        _assert_no_resource_leak(data)

    # Invalid token must never be echoed in responses or audit logs.
    invalid_token = "invalid-client-token-should-not-leak"
    _set_token(monkeypatch, invalid_token)
    for tool, args in TOOL_CALLS:
        data = await _call(server, tool, args)
        assert data == {"error": "Authentication failed.", "code": "AUTH_FAILED"}
        _assert_no_resource_leak(data, [invalid_token])

    # Revoked client
    revoked = _create_client("revoked-mcp-client")
    send_ipc_request("client.revoke", {"client_id": revoked["client_id"]})
    _set_token(monkeypatch, revoked["token"])
    for tool, args in TOOL_CALLS:
        data = await _call(server, tool, args)
        assert data == {"error": "Authentication failed.", "code": "AUTH_FAILED"}
        _assert_no_resource_leak(data, [revoked["token"]])

    logs = _audit_logs(data_dir)
    assert len(logs) == 15
    assert all(log.decision == "deny" for log in logs)
    assert [log.reason for log in logs[:5]] == ["missing_client"] * 5
    assert [log.reason for log in logs[5:10]] == ["invalid_client_token"] * 5
    assert [log.reason for log in logs[10:15]] == ["client_revoked"] * 5
    assert all(log.client_id is None for log in logs[:10])
    assert all(log.client_id == revoked["client_id"] for log in logs[10:15])
    rendered_logs = repr(logs)
    assert invalid_token not in rendered_logs
    assert revoked["token"] not in rendered_logs


@pytest.mark.anyio
async def test_mcp_default_deny_client_without_grants_on_all_tools(mcp_env, monkeypatch):
    server = create_mcp_server()
    client = _create_client("no-grants-client")
    _set_token(monkeypatch, client["token"])

    for tool, args in TOOL_CALLS:
        data = await _call(server, tool, args)
        assert data == {"error": "Access denied.", "code": "ACCESS_DENIED"}
        _assert_no_resource_leak(data, [client["token"]])

    logs = [
        log for log in _audit_logs(mcp_env["data_dir"]) if log.client_id == client["client_id"]
    ]
    assert len(logs) == 5
    assert all(log.decision == "deny" for log in logs)
    assert all(log.reason == "no_matching_grant" for log in logs)
    assert client["token"] not in repr(logs)


@pytest.mark.anyio
async def test_mcp_project_scoped_grants_filter_and_deny_other_projects(
    mcp_env, monkeypatch
):
    server = create_mcp_server()
    alpha_id = mcp_env["alpha_id"]
    client = _create_client("scoped-client")
    for permission in (
        "PROJECT_DISCOVERY",
        "PROJECT_STATUS",
        "CODE_SEARCH",
        "SYMBOL_SEARCH",
        "FILE_CONTEXT",
    ):
        _create_grant(
            client["client_id"],
            permission,
            project_id=alpha_id,
            redaction_policy="allow",
        )
    _set_token(monkeypatch, client["token"])

    listed = await _call(server, "list_projects", {})
    assert listed["count"] == 1
    assert [p["name"] for p in listed["projects"]] == ["AlphaProject"]

    status_ok = await _call(server, "get_project_status", {"project": "AlphaProject"})
    assert status_ok["name"] == "AlphaProject"
    assert status_ok["id"] == alpha_id

    for tool, args in (
        ("get_project_status", {"project": "BetaProject"}),
        ("search_code", {"query": "sharedneedle", "project": "BetaProject"}),
        ("search_symbols", {"query": "searchable_symbol", "project": "BetaProject"}),
        ("get_file_context", {"project": "BetaProject", "rel_path": "src/beta.py"}),
    ):
        denied = await _call(server, tool, args)
        assert denied == {"error": "Access denied.", "code": "ACCESS_DENIED"}
        _assert_no_resource_leak(denied, [client["token"], "beta_symbol"])

    # Search without an explicit project must only return permitted-project results.
    code_results = await _call(server, "search_code", {"query": "sharedneedle"})
    assert code_results["count"] >= 1
    assert {item["project_name"] for item in code_results["results"]} == {"AlphaProject"}
    assert isinstance(code_results["truncated"], bool)

    symbol_results = await _call(server, "search_symbols", {"query": "searchable_symbol"})
    assert symbol_results["count"] >= 1
    assert {item["project_name"] for item in symbol_results["symbols"]} == {"AlphaProject"}
    assert isinstance(symbol_results["truncated"], bool)

    allowed_context = await _call(
        server,
        "get_file_context",
        {"project": "AlphaProject", "rel_path": "src/alpha.py"},
    )
    assert allowed_context["project_name"] == "AlphaProject"
    assert "searchable_symbol" in allowed_context["content"]


@pytest.mark.anyio
async def test_mcp_path_restricted_grants_filter_file_context_and_searches(
    mcp_env, monkeypatch
):
    server = create_mcp_server()
    alpha_id = mcp_env["alpha_id"]
    client = _create_client("path-restricted-client")
    # Unrelated revoked/expired grants must not shadow the live path grant.
    revoked_search = _create_grant(client["client_id"], "CODE_SEARCH")
    send_ipc_request("grant.revoke", {"grant_id": revoked_search["id"]})
    _create_grant(
        client["client_id"],
        "SYMBOL_SEARCH",
        expires_at="2000-01-01T00:00:00+00:00",
    )
    for permission in ("CODE_SEARCH", "SYMBOL_SEARCH", "FILE_CONTEXT"):
        _create_grant(
            client["client_id"],
            permission,
            project_id=alpha_id,
            path_pattern="src/**",
            redaction_policy="allow",
        )
    _set_token(monkeypatch, client["token"])

    allowed = await _call(
        server,
        "get_file_context",
        {"project": "AlphaProject", "rel_path": "src/alpha.py"},
    )
    assert allowed["rel_path"] == "src/alpha.py"
    assert OPENAI_SECRET in allowed["content"]

    denied = await _call(
        server,
        "get_file_context",
        {"project": "AlphaProject", "rel_path": "tests/alpha_test.py"},
    )
    assert denied == {"error": "Access denied.", "code": "ACCESS_DENIED"}
    _assert_no_resource_leak(denied, [client["token"]])
    assert "alpha_test.py" not in json.dumps(denied)

    code_filtered = await _call(
        server,
        "search_code",
        {"query": "sharedneedle", "project": "AlphaProject"},
    )
    assert code_filtered["count"] >= 1
    assert {item["rel_path"] for item in code_filtered["results"]} == {"src/alpha.py"}
    assert "tests/alpha_test.py" not in json.dumps(code_filtered)

    code_restricted_only = await _call(
        server,
        "search_code",
        {"query": "restrictedneedle", "project": "AlphaProject"},
    )
    assert code_restricted_only["count"] == 0
    assert code_restricted_only["results"] == []

    symbol_filtered = await _call(
        server,
        "search_symbols",
        {"query": "searchable_symbol", "project": "AlphaProject"},
    )
    assert symbol_filtered["count"] >= 1
    assert {item["rel_path"] for item in symbol_filtered["symbols"]} == {"src/alpha.py"}

    symbol_restricted_only = await _call(
        server,
        "search_symbols",
        {"query": "restricted_symbol", "project": "AlphaProject"},
    )
    assert symbol_restricted_only["count"] == 0
    assert symbol_restricted_only["symbols"] == []

    # Searches without an explicit project enforce both project and path scope.
    global_code = await _call(server, "search_code", {"query": "sharedneedle"})
    assert {item["rel_path"] for item in global_code["results"]} == {"src/alpha.py"}
    assert isinstance(global_code["truncated"], bool)
    global_symbols = await _call(server, "search_symbols", {"query": "searchable_symbol"})
    assert {item["rel_path"] for item in global_symbols["symbols"]} == {"src/alpha.py"}
    assert isinstance(global_symbols["truncated"], bool)

    latest_deny = _latest_audit(
        mcp_env["data_dir"], client_id=client["client_id"], action="FILE_CONTEXT"
    )
    assert latest_deny.decision == "deny"
    assert latest_deny.reason == "path_restriction_violation"
    assert latest_deny.target_path == "tests/alpha_test.py"


@pytest.mark.anyio
async def test_mcp_does_not_leak_project_existence_to_unauthorized_callers(
    mcp_env, monkeypatch
):
    server = create_mcp_server()
    client = _create_client("existence-probe-client")
    _create_grant(
        client["client_id"], "PROJECT_STATUS", project_id=mcp_env["alpha_id"]
    )
    _set_token(monkeypatch, client["token"])

    existing_denied = await _call(
        server, "get_project_status", {"project": "BetaProject"}
    )
    missing_denied = await _call(
        server, "get_project_status", {"project": "NoSuchProject"}
    )
    assert existing_denied == {"error": "Access denied.", "code": "ACCESS_DENIED"}
    assert missing_denied == existing_denied
    assert "NoSuchProject" not in json.dumps(missing_denied)
    _assert_no_resource_leak(missing_denied, [client["token"], "NoSuchProject"])

    allowed = await _call(server, "get_project_status", {"project": "AlphaProject"})
    assert allowed["name"] == "AlphaProject"
    assert allowed["id"] == mcp_env["alpha_id"]


@pytest.mark.anyio
async def test_mcp_redaction_policies_apply_to_file_context_symbols_and_snippets(
    mcp_env, monkeypatch
):
    server = create_mcp_server()
    alpha_id = mcp_env["alpha_id"]
    data_dir = mcp_env["data_dir"]

    results = {}
    tokens = []
    for policy in ("redact", "block", "allow"):
        client = _create_client(f"policy-{policy}")
        tokens.append(client["token"])
        for permission in ("CODE_SEARCH", "SYMBOL_SEARCH", "FILE_CONTEXT"):
            _create_grant(
                client["client_id"],
                permission,
                project_id=alpha_id,
                redaction_policy=policy,
            )
        _set_token(monkeypatch, client["token"])

        context = await _call(
            server,
            "get_file_context",
            {"project": "AlphaProject", "rel_path": "src/alpha.py"},
        )
        snippet = await _call(
            server,
            "search_code",
            {"query": "SECRET_LINE", "project": "AlphaProject"},
        )
        symbols = await _call(
            server,
            "search_symbols",
            {"query": "searchable_symbol", "project": "AlphaProject"},
        )
        results[policy] = {
            "client_id": client["client_id"],
            "context": context,
            "snippet": snippet,
            "symbols": symbols,
        }

    # Responses never contain client tokens or raw secrets.
    rendered = json.dumps(results)
    for token in tokens:
        assert token not in rendered

    # Redact replaces secrets with typed markers.
    redact = results["redact"]
    redact_text = json.dumps(redact)
    assert OPENAI_SECRET not in redact_text
    assert GITHUB_SECRET not in redact_text
    assert "[REDACTED:openai_api_key]" in redact["context"]["content"]
    assert "[REDACTED:github_token]" in redact["context"]["content"]
    assert redact["snippet"]["count"] >= 1
    assert "[REDACTED:openai_api_key]" in redact["snippet"]["results"][0]["snippet"]
    redact_symbol = next(
        item
        for item in redact["symbols"]["symbols"]
        if item["name"] == "searchable_symbol"
    )
    assert "[REDACTED:github_token]" in redact_symbol["docstring"]
    assert (
        _latest_audit(
            data_dir, client_id=redact["client_id"], action="FILE_CONTEXT"
        ).redacted_count
        > 0
    )
    assert (
        _latest_audit(
            data_dir, client_id=redact["client_id"], action="CODE_SEARCH"
        ).redacted_count
        > 0
    )
    assert (
        _latest_audit(
            data_dir, client_id=redact["client_id"], action="SYMBOL_SEARCH"
        ).redacted_count
        > 0
    )

    # Block withholds sensitive content and records counts.
    block = results["block"]
    assert block["context"]["code"] == "SECRET_BLOCKED"
    assert "content" not in block["context"]
    assert block["context"]["redacted_count"] > 0
    assert block["snippet"]["count"] >= 1
    assert all(item["snippet"] == "" for item in block["snippet"]["results"])
    block_symbol = next(
        item
        for item in block["symbols"]["symbols"]
        if item["name"] == "searchable_symbol"
    )
    assert block_symbol["docstring"] is None
    block_text = json.dumps(block)
    assert OPENAI_SECRET not in block_text
    assert GITHUB_SECRET not in block_text
    assert (
        _latest_audit(
            data_dir, client_id=block["client_id"], action="FILE_CONTEXT"
        ).redacted_count
        > 0
    )
    assert (
        _latest_audit(
            data_dir, client_id=block["client_id"], action="CODE_SEARCH"
        ).redacted_count
        > 0
    )
    assert (
        _latest_audit(
            data_dir, client_id=block["client_id"], action="SYMBOL_SEARCH"
        ).redacted_count
        > 0
    )

    # Allow passes content through unchanged and audits zero redactions.
    allow = results["allow"]
    assert allow["context"]["content"]
    assert OPENAI_SECRET in allow["context"]["content"]
    assert GITHUB_SECRET in allow["context"]["content"]
    assert OPENAI_SECRET in allow["snippet"]["results"][0]["snippet"]
    allow_symbol = next(
        item
        for item in allow["symbols"]["symbols"]
        if item["name"] == "searchable_symbol"
    )
    assert GITHUB_SECRET in allow_symbol["docstring"]
    assert (
        _latest_audit(
            data_dir, client_id=allow["client_id"], action="FILE_CONTEXT"
        ).redacted_count
        == 0
    )
    assert (
        _latest_audit(
            data_dir, client_id=allow["client_id"], action="CODE_SEARCH"
        ).redacted_count
        == 0
    )
    assert (
        _latest_audit(
            data_dir, client_id=allow["client_id"], action="SYMBOL_SEARCH"
        ).redacted_count
        == 0
    )


@pytest.mark.anyio
async def test_mcp_audit_uses_daemon_ipc_and_never_opens_write_connection(
    mcp_env, monkeypatch
):
    data_dir = mcp_env["data_dir"]
    client = _create_client("ipc-audit-client")
    _create_grant(client["client_id"], "PROJECT_DISCOVERY")
    _set_token(monkeypatch, client["token"])

    real_get_ro = mcp_server_module.get_ro_connection
    ro_connections_checked = []

    def checked_get_ro():
        conn = real_get_ro()
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("INSERT INTO projects (name, root_path) VALUES ('Bad', 'bad')")
        ro_connections_checked.append(True)
        return conn

    real_send_ipc = mcp_server_module.send_ipc_request
    ipc_calls = []

    def spy_send_ipc(action, payload=None, **kwargs):
        ipc_calls.append((action, payload))
        return real_send_ipc(action, payload, **kwargs)

    monkeypatch.setattr(mcp_server_module, "get_ro_connection", checked_get_ro)
    monkeypatch.setattr(mcp_server_module, "send_ipc_request", spy_send_ipc)

    server = create_mcp_server()
    data = await _call(server, "list_projects", {})
    assert data["count"] == 2
    assert ro_connections_checked
    audit_actions = [action for action, _ in ipc_calls]
    assert "audit.record" in audit_actions
    for action, payload in ipc_calls:
        if action == "audit.record":
            assert client["token"] not in repr(payload)
            assert payload["allowed"] is True
            assert payload["action"] == "PROJECT_DISCOVERY"
            assert payload["client_id"] == client["client_id"]

    logs = _latest_audit(data_dir, client_id=client["client_id"], action="PROJECT_DISCOVERY")
    assert logs.decision == "allow"
    assert logs.reason == "allowed"


@pytest.mark.anyio
async def test_mcp_fails_closed_when_audit_service_unavailable(mcp_env, monkeypatch):
    data_dir = mcp_env["data_dir"]
    service = mcp_env["service"]
    alpha_id = mcp_env["alpha_id"]

    allowed_client = _create_client("needs-audit-client")
    _create_grant(allowed_client["client_id"], "PROJECT_DISCOVERY", project_id=alpha_id)
    denied_client = _create_client("denied-offline-client")

    service.stop()

    server = create_mcp_server()

    _set_token(monkeypatch, allowed_client["token"])
    unavailable = await _call(server, "list_projects", {})
    assert unavailable == {
        "error": "Security audit service unavailable; request denied.",
        "code": "SERVICE_UNAVAILABLE",
    }
    assert "projects" not in unavailable
    _assert_no_resource_leak(unavailable, [allowed_client["token"]])

    _set_token(monkeypatch, denied_client["token"])
    denied = await _call(server, "get_project_status", {"project": "AlphaProject"})
    assert denied == {"error": "Access denied.", "code": "ACCESS_DENIED"}
    _assert_no_resource_leak(denied, [denied_client["token"]])

    # Audit logging remains impossible after service shutdown; no rows were silently written.
    logs = _audit_logs(data_dir)
    assert logs == []
