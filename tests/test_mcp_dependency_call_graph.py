"""Focused CEA/MCP tests for Milestone 2 dependency and call-graph tools."""

import json
from pathlib import Path
from typing import Any, Dict

import pytest

from projectdna.db.connection import get_ro_connection, get_rw_connection
from projectdna.db.repository import ProjectRepository
from projectdna.db.schema import init_schema
from projectdna.indexer.pipeline import IndexingPipeline
from projectdna.mcp.server import CLIENT_TOKEN_ENV_VAR, create_mcp_server
from projectdna.security import list_audit_logs
from projectdna.service.daemon import ProjectDNAService
from projectdna.service.ipc import send_ipc_request

OPENAI_SECRET = "sk-proj-abcdefghijklmnop123456"

SERVICE_UNAVAILABLE = {
    "error": "Security audit service unavailable; request denied.",
    "code": "SERVICE_UNAVAILABLE",
}


@pytest.fixture
def graph_env(tmp_path: Path, monkeypatch):
    data_dir = tmp_path / "mcp_graph_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    monkeypatch.delenv(CLIENT_TOKEN_ENV_VAR, raising=False)

    alpha_dir = tmp_path / "alpha_project"
    (alpha_dir / "src").mkdir(parents=True)
    (alpha_dir / "tests").mkdir(parents=True)
    (alpha_dir / "src" / "__init__.py").write_text("", encoding="utf-8")
    (alpha_dir / "src" / "app.py").write_text(
        '''from .helper import helper


def app_entry():
    return helper()
''',
        encoding="utf-8",
    )
    (alpha_dir / "src" / "main.py").write_text(
        '''import os
from .helper import helper


def caller():
    helper()
    return helper()


def use_attr(obj):
    return obj.helper()
''',
        encoding="utf-8",
    )
    (alpha_dir / "src" / "helper.py").write_text(
        '''def helper():
    return "help"
''',
        encoding="utf-8",
    )
    (alpha_dir / "tests" / "restricted.py").write_text(
        '''from src.helper import helper


def restricted_caller():
    return helper()
''',
        encoding="utf-8",
    )
    (alpha_dir / ".env").write_text("API_KEY=hidden\n", encoding="utf-8")

    beta_dir = tmp_path / "beta_project"
    (beta_dir / "src").mkdir(parents=True)
    (beta_dir / "src" / "beta.py").write_text(
        '''def beta_caller():
    return helper()
''',
        encoding="utf-8",
    )

    db_path = data_dir / "dna.db"
    data_dir.mkdir(parents=True, exist_ok=True)
    conn = get_rw_connection(db_path)
    try:
        init_schema(conn)
        alpha = ProjectRepository.create_project(
            conn, "AlphaProject", alpha_dir.as_posix()
        )
        IndexingPipeline.index_project(conn, alpha.id, alpha_dir)
        beta = ProjectRepository.create_project(
            conn, "BetaProject", beta_dir.as_posix()
        )
        IndexingPipeline.index_project(conn, beta.id, beta_dir)

        # Inject a high-confidence secret into an indexed call record to prove
        # call-graph responses honor the grant's redaction policy.
        main_file = conn.execute(
            """
            SELECT f.id
            FROM files f
            JOIN projects p ON p.id = f.project_id
            WHERE p.name = 'AlphaProject' AND f.rel_path = 'src/main.py'
            """
        ).fetchone()
        assert main_file is not None
        conn.execute(
            """
            INSERT INTO calls (file_id, caller_symbol, callee_name, line, col)
            VALUES (?, 'secret_caller', ?, 99, 0)
            """,
            (main_file["id"], OPENAI_SECRET),
        )
    finally:
        conn.close()

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)
    try:
        yield {
            "data_dir": data_dir,
            "alpha_id": alpha.id,
            "beta_id": beta.id,
            "service": service,
        }
    finally:
        service.stop()


def _extract_dict(result) -> Dict[str, Any]:
    if hasattr(result, "content") and result.content:
        first = result.content[0]
        if hasattr(first, "text"):
            return json.loads(first.text)
    if isinstance(result, dict):
        return result
    raise ValueError(f"Could not extract dict from MCP result: {result}")


async def _call(server, tool: str, args: Dict[str, Any]) -> Dict[str, Any]:
    return _extract_dict(await server.call_tool(tool, args))


def _set_token(monkeypatch, token: str) -> None:
    monkeypatch.setenv(CLIENT_TOKEN_ENV_VAR, token)


def _create_client(name: str) -> Dict[str, Any]:
    return send_ipc_request("client.create", {"name": name})


def _create_grant(client_id: int, permission: str, **kwargs) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "client_id": client_id,
        "permission": permission,
        "redaction_policy": "redact",
    }
    payload.update(kwargs)
    return send_ipc_request("grant.create", payload)


def _audit_logs(data_dir: Path):
    conn = get_ro_connection(data_dir / "dna.db")
    try:
        return list_audit_logs(conn)
    finally:
        conn.close()


def _assert_no_leak(response: Dict[str, Any], values) -> None:
    rendered = json.dumps(response)
    for value in values:
        assert value not in rendered


@pytest.mark.anyio
async def test_mcp_registers_dependency_and_call_graph_tools():
    server = create_mcp_server()
    tool_names = {t.name for t in await server.list_tools()}
    assert {
        "get_file_dependencies",
        "get_symbol_call_graph",
    } <= tool_names


@pytest.mark.anyio
async def test_mcp_new_tools_default_deny_without_resource_leaks(
    graph_env, monkeypatch
):
    client = _create_client("graph-denied-client")
    _set_token(monkeypatch, client["token"])
    server = create_mcp_server()

    calls = [
        (
            "get_file_dependencies",
            {"project": "AlphaProject", "rel_path": "src/main.py"},
        ),
        (
            "get_file_dependencies",
            {"project": "MissingProject", "rel_path": "src/main.py"},
        ),
        (
            "get_symbol_call_graph",
            {"symbol": "helper", "project": "AlphaProject"},
        ),
        (
            "get_symbol_call_graph",
            {"symbol": "helper", "project": "MissingProject"},
        ),
        ("get_symbol_call_graph", {"symbol": "helper"}),
    ]
    forbidden = [
        "AlphaProject",
        "MissingProject",
        "src/helper.py",
        "tests/restricted.py",
        client["token"],
    ]
    for tool, args in calls:
        response = await _call(server, tool, args)
        assert response == {"error": "Access denied.", "code": "ACCESS_DENIED"}
        _assert_no_leak(response, forbidden)

    logs = _audit_logs(graph_env["data_dir"])
    deny_actions = {log.action for log in logs if log.decision == "deny"}
    assert {"FILE_CONTEXT", "SYMBOL_SEARCH"} <= deny_actions


@pytest.mark.anyio
async def test_mcp_get_file_dependencies_scoping_redaction_and_audit(
    graph_env, monkeypatch
):
    data_dir = graph_env["data_dir"]
    client = _create_client("graph-deps-client")
    _create_grant(
        client["client_id"],
        "FILE_CONTEXT",
        project_id=graph_env["alpha_id"],
        path_pattern="src/**",
    )
    _set_token(monkeypatch, client["token"])
    server = create_mcp_server()

    data = await _call(
        server,
        "get_file_dependencies",
        {"project": "AlphaProject", "rel_path": "src/main.py"},
    )
    assert data["project_name"] == "AlphaProject"
    assert data["rel_path"] == "src/main.py"
    assert data["is_fresh"] is True
    assert data["freshness"] == "current"
    assert {dep["rel_path"] for dep in data["internal"]} == {"src/helper.py"}
    assert any(imp["module"] == "os" for imp in data["external"])
    assert data["dependents"] == []
    rendered = json.dumps(data)
    assert "tests/restricted.py" not in rendered
    assert "BetaProject" not in rendered

    # Reverse dependents also honor path policy (restricted caller omitted).
    helper_deps = await _call(
        server,
        "get_file_dependencies",
        {"project": "AlphaProject", "rel_path": "src/helper.py"},
    )
    dependent_paths = {dep["rel_path"] for dep in helper_deps["dependents"]}
    assert {"src/main.py", "src/app.py"} <= dependent_paths
    assert "tests/restricted.py" not in dependent_paths
    assert "tests/restricted.py" not in json.dumps(helper_deps)

    # Existing restricted file, wrong project, and missing project all receive
    # the same generic denial (implemented in policy authorization).
    denied_path = await _call(
        server,
        "get_file_dependencies",
        {"project": "AlphaProject", "rel_path": "tests/restricted.py"},
    )
    assert denied_path == {"error": "Access denied.", "code": "ACCESS_DENIED"}

    denied_project = await _call(
        server,
        "get_file_dependencies",
        {"project": "BetaProject", "rel_path": "src/beta.py"},
    )
    missing_project = await _call(
        server,
        "get_file_dependencies",
        {"project": "NoSuchProject", "rel_path": "src/main.py"},
    )
    assert denied_project == {"error": "Access denied.", "code": "ACCESS_DENIED"}
    assert missing_project == {"error": "Access denied.", "code": "ACCESS_DENIED"}
    _assert_no_leak(denied_project, ["BetaProject", "src/beta.py"])
    _assert_no_leak(missing_project, ["NoSuchProject", "src/helper.py"])

    traversal = await _call(
        server,
        "get_file_dependencies",
        {"project": "AlphaProject", "rel_path": "../../secret.py"},
    )
    assert traversal["code"] == "PATH_TRAVERSAL"

    logs = _audit_logs(data_dir)
    allowed = [
        log
        for log in logs
        if log.client_id == client["client_id"]
        and log.action == "FILE_CONTEXT"
        and log.decision == "allow"
        and log.target_path == "src/main.py"
    ]
    assert allowed
    assert allowed[-1].project_id == graph_env["alpha_id"]


@pytest.mark.anyio
async def test_mcp_get_symbol_call_graph_scoping_redaction_and_audit(
    graph_env, monkeypatch
):
    data_dir = graph_env["data_dir"]
    client = _create_client("graph-calls-client")
    _create_grant(
        client["client_id"],
        "SYMBOL_SEARCH",
        project_id=graph_env["alpha_id"],
        path_pattern="src/**",
    )
    _set_token(monkeypatch, client["token"])
    server = create_mcp_server()

    inbound = await _call(
        server,
        "get_symbol_call_graph",
        {"symbol": "helper", "project": "AlphaProject"},
    )
    assert inbound["symbol"] == "helper"
    assert inbound["count"] >= 2
    inbound_paths = {call["rel_path"] for call in inbound["inbound"]}
    assert "src/main.py" in inbound_paths
    assert "src/app.py" in inbound_paths
    assert "tests/restricted.py" not in inbound_paths
    assert "tests/restricted.py" not in json.dumps(inbound)

    # Global query must filter out unpermitted projects and restricted paths.
    global_inbound = await _call(
        server, "get_symbol_call_graph", {"symbol": "helper"}
    )
    assert global_inbound["count"] >= 1
    assert all(call["project_id"] == graph_env["alpha_id"] for call in global_inbound["inbound"])
    assert all(call["rel_path"].startswith("src/") for call in global_inbound["inbound"])
    rendered_global = json.dumps(global_inbound)
    assert "BetaProject" not in rendered_global
    assert "src/beta.py" not in rendered_global
    assert "tests/restricted.py" not in rendered_global

    outbound = await _call(
        server,
        "get_symbol_call_graph",
        {"symbol": "caller", "project": "AlphaProject", "limit": 5},
    )
    assert any(call["callee_name"] == "helper" for call in outbound["outbound"])

    # Restricted-path symbol outbound calls are filtered out entirely.
    restricted_only = await _call(
        server,
        "get_symbol_call_graph",
        {"symbol": "restricted_caller", "project": "AlphaProject"},
    )
    assert restricted_only["count"] == 0
    assert restricted_only["outbound"] == []
    assert restricted_only["inbound"] == []
    assert "tests/restricted.py" not in json.dumps(restricted_only)

    # Redaction applies to call-graph text fields from allowed rows.
    secret_response = await _call(
        server,
        "get_symbol_call_graph",
        {"symbol": "secret_caller", "project": "AlphaProject"},
    )
    assert secret_response["count"] == 1
    assert secret_response["outbound"][0]["callee_name"] == "[REDACTED:openai_api_key]"
    assert OPENAI_SECRET not in json.dumps(secret_response)

    denied_project = await _call(
        server,
        "get_symbol_call_graph",
        {"symbol": "beta_caller", "project": "BetaProject"},
    )
    missing_project = await _call(
        server,
        "get_symbol_call_graph",
        {"symbol": "helper", "project": "MissingProject"},
    )
    assert denied_project == {"error": "Access denied.", "code": "ACCESS_DENIED"}
    assert missing_project == {"error": "Access denied.", "code": "ACCESS_DENIED"}
    _assert_no_leak(denied_project, ["BetaProject", "src/beta.py"])
    _assert_no_leak(missing_project, ["MissingProject", "src/helper.py"])

    logs = _audit_logs(data_dir)
    allowed = [
        log
        for log in logs
        if log.client_id == client["client_id"]
        and log.action == "SYMBOL_SEARCH"
        and log.decision == "allow"
    ]
    assert allowed
    assert any(log.redacted_count >= 1 for log in allowed)


@pytest.mark.anyio
async def test_mcp_new_tools_fail_closed_when_audit_service_unavailable(
    graph_env, monkeypatch
):
    client = _create_client("graph-fail-closed-client")
    for permission in ("FILE_CONTEXT", "SYMBOL_SEARCH"):
        _create_grant(
            client["client_id"],
            permission,
            project_id=graph_env["alpha_id"],
        )
    _set_token(monkeypatch, client["token"])

    service = graph_env["service"]
    assert service.stop() is True

    server = create_mcp_server()
    calls = [
        (
            "get_file_dependencies",
            {"project": "AlphaProject", "rel_path": "src/main.py"},
        ),
        (
            "get_symbol_call_graph",
            {"symbol": "helper", "project": "AlphaProject"},
        ),
    ]
    forbidden = [
        "AlphaProject",
        "src/main.py",
        "src/helper.py",
        "helper",
        OPENAI_SECRET,
        client["token"],
    ]
    for tool, args in calls:
        response = await _call(server, tool, args)
        assert response == SERVICE_UNAVAILABLE, (tool, response)
        assert "internal" not in response
        assert "external" not in response
        assert "outbound" not in response
        assert "inbound" not in response
        _assert_no_leak(response, forbidden)
