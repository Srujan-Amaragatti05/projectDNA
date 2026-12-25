"""End-to-end CEA security regression tests.

These tests drive the real CLI, daemon IPC server, read-only MCP server, and
read-only SQLite layer together. The security engine is never mocked; the only
test substitution is an isolated temporary data directory.
"""

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import pytest
from typer.testing import CliRunner

from projectdna.cli import app
from projectdna.db.connection import get_ro_connection
from projectdna.db.repository import ProjectRepository
from projectdna.mcp.server import CLIENT_TOKEN_ENV_VAR, create_mcp_server
from projectdna.security import Permission, hash_client_token, list_audit_logs
from projectdna.service.daemon import ProjectDNAService
from projectdna.service.ipc import send_ipc_request

runner = CliRunner()

PERSONAL_OPENAI_SECRET = "sk-proj-personalE2Eabcdefghijklmnop123456"
PERSONAL_GITHUB_SECRET = "ghp_personalE2Eabcdefghijklmnopqrstuvwxyz123456"
BLOCK_OPENAI_SECRET = "sk-proj-blockE2Eabcdefghijklmnopqrstuvwxyz123456"
BLOCK_GITHUB_SECRET = "ghp_blockE2Eabcdefghijklmnopqrstuvwxyz123456"
COMPANY_OPENAI_SECRET = "sk-proj-companyE2Eabcdefghijklmnopqrstuv123456"

ALL_PERMISSIONS = [permission.value for permission in Permission]
ACCESS_DENIED = {"error": "Access denied.", "code": "ACCESS_DENIED"}
AUTH_FAILED = {"error": "Authentication failed.", "code": "AUTH_FAILED"}
SERVICE_UNAVAILABLE = {
    "error": "Security audit service unavailable; request denied.",
    "code": "SERVICE_UNAVAILABLE",
}
SECRET_BLOCKED = {
    "error": "Response withheld: secret material detected.",
    "code": "SECRET_BLOCKED",
    "redacted_count": 2,
}


def _combined_output(result) -> str:
    stderr = getattr(result, "stderr", "") or ""
    return (result.stdout or "") + stderr


def _run_cli(args: Sequence[str]) -> str:
    result = runner.invoke(app, list(args))
    output = _combined_output(result)
    assert result.exit_code == 0, f"CLI failed for {args!r}:\n{output}"
    return output


def _write_workspace(tmp_path: Path) -> Dict[str, Path]:
    personal_dir = tmp_path / "PersonalProject"
    (personal_dir / "src").mkdir(parents=True)
    (personal_dir / "tests").mkdir()
    (personal_dir / "src" / "personal.py").write_text(
        f'''"""Personal workspace module."""
PERSONAL_OPENAI = "{PERSONAL_OPENAI_SECRET}"
SHARED_NEEDLE = "sharedneedle"


def personal_symbol():
    """Personal docstring with github token {PERSONAL_GITHUB_SECRET} for sharedneedle."""
    return SHARED_NEEDLE
''',
        encoding="utf-8",
    )
    (personal_dir / "src" / "block_me.py").write_text(
        f'''"""Blockable module."""
BLOCK_OPENAI = "{BLOCK_OPENAI_SECRET}"
BLOCK_GITHUB = "{BLOCK_GITHUB_SECRET}"


def block_target():
    """Safe docstring with block_marker."""
    return "block_marker"
''',
        encoding="utf-8",
    )
    (personal_dir / "tests" / "test_personal.py").write_text(
        '''"""Restricted personal tests module."""
RESTRICTED_NEEDLE = "restrictedneedle"


def restricted_symbol():
    """Restricted path function."""
    return RESTRICTED_NEEDLE
''',
        encoding="utf-8",
    )

    company_dir = tmp_path / "CompanyProject"
    (company_dir / "src").mkdir(parents=True)
    (company_dir / "src" / "company.py").write_text(
        f'''"""Company confidential module."""
COMPANY_OPENAI = "{COMPANY_OPENAI_SECRET}"
SHARED_NEEDLE = "sharedneedle"
CONFIDENTIAL_COMPANY_NEEDLE = "companyneedle"


def company_symbol():
    """Company docstring for sharedneedle."""
    return CONFIDENTIAL_COMPANY_NEEDLE
''',
        encoding="utf-8",
    )
    return {
        "personal_dir": personal_dir,
        "personal_file": personal_dir / "src" / "personal.py",
        "block_file": personal_dir / "src" / "block_me.py",
        "restricted_file": personal_dir / "tests" / "test_personal.py",
        "company_dir": company_dir,
        "company_file": company_dir / "src" / "company.py",
    }


def _extract_mcp_dict(result) -> Dict[str, Any]:
    if hasattr(result, "content") and result.content:
        first = result.content[0]
        if hasattr(first, "text"):
            return json.loads(first.text)
    if isinstance(result, dict):
        return result
    raise ValueError(f"Could not extract dict from MCP result: {result}")


async def _call(server, tool: str, args: Dict[str, Any]) -> Dict[str, Any]:
    raw = await server.call_tool(tool, args)
    return _extract_mcp_dict(raw)


def _parse_cli_token(output: str) -> str:
    matches = re.findall(r"(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])", output)
    assert len(matches) == 1, f"Expected exactly one client token in output:\n{output}"
    return matches[0]


def _parse_cli_client_id(output: str) -> int:
    match = re.search(r"ID:\s*(\d+)", output)
    assert match is not None, f"Expected client ID in output:\n{output}"
    return int(match.group(1))


def _parse_cli_grant_id(output: str) -> int:
    match = re.search(r"Grant created:\s*ID\s*(\d+)", output)
    assert match is not None, f"Expected grant ID in output:\n{output}"
    return int(match.group(1))


def _projects_via_ro_db(data_dir: Path) -> List[Any]:
    conn = get_ro_connection(data_dir / "dna.db")
    try:
        return ProjectRepository.list_projects(conn)
    finally:
        conn.close()


def _ipc_audit_logs(
    *, client_id: Optional[int] = None, limit: Optional[int] = None
) -> Dict[str, Any]:
    payload: Dict[str, Any] = {}
    if client_id is not None:
        payload["client_id"] = client_id
    if limit is not None:
        payload["limit"] = limit
    return send_ipc_request("audit.list", payload)


def _assert_absent(text: str, forbidden: Sequence[str]) -> None:
    for value in forbidden:
        assert value not in text, f"Forbidden value leaked: {value!r}"


def _assert_tokens_absent_from_database_files(
    data_dir: Path, tokens: Sequence[str]
) -> None:
    for filename in ("dna.db", "dna.db-wal", "dna.db-shm"):
        candidate = data_dir / filename
        if not candidate.exists():
            continue
        raw = candidate.read_bytes()
        for token in tokens:
            assert token.encode("utf-8") not in raw, (
                f"Plaintext client token found in {filename}"
            )


def _assert_audit_table_clean(data_dir: Path, forbidden: Sequence[str]) -> None:
    conn = get_ro_connection(data_dir / "dna.db")
    try:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
    finally:
        conn.close()
    rendered = "\n".join(
        " ".join(str(value) for value in tuple(row)) for row in rows
    )
    _assert_absent(rendered, forbidden)


@pytest.mark.anyio
async def test_cea_end_to_end_security_lifecycle(tmp_path: Path, monkeypatch):
    """Exercise registration, scoping, redaction/blocking, revocation, and audit."""
    workspace = _write_workspace(tmp_path)
    data_dir = tmp_path / "cea_e2e_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    monkeypatch.delenv(CLIENT_TOKEN_ENV_VAR, raising=False)

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)
    try:
        # (a) Register both projects through the real CLI -> daemon IPC path.
        personal_add = _run_cli(["add", str(workspace["personal_dir"])])
        company_add = _run_cli(["add", str(workspace["company_dir"])])
        assert "PersonalProject" in personal_add
        assert "CompanyProject" in company_add

        projects = _projects_via_ro_db(data_dir)
        projects_by_name = {project.name: project for project in projects}
        assert set(projects_by_name) == {"PersonalProject", "CompanyProject"}
        personal_id = projects_by_name["PersonalProject"].id
        company_id = projects_by_name["CompanyProject"].id
        assert personal_id != company_id

        # (b) Create two clients through both CLI and IPC, copying one-time tokens.
        client1_add = _run_cli(["client", "add", "personal-agent"])
        assert "shown only once" in client1_add
        client1_id = _parse_cli_client_id(client1_add)
        client1_token = _parse_cli_token(client1_add)

        client2_created = send_ipc_request(
            "client.create", {"name": "block-agent"}
        )
        client2_id = client2_created["client_id"]
        client2_token = client2_created["token"]
        all_tokens = [client1_token, client2_token]
        assert client1_id != client2_id
        assert client1_token != client2_token

        # Tokens are persisted only as hashes and never leak in list responses.
        conn = get_ro_connection(data_dir / "dna.db")
        try:
            raw_rows = conn.execute(
                "SELECT id, token_hash FROM clients ORDER BY id ASC"
            ).fetchall()
        finally:
            conn.close()
        hashes_by_id = {int(row["id"]): row["token_hash"] for row in raw_rows}
        assert hashes_by_id[client1_id] == hash_client_token(client1_token)
        assert hashes_by_id[client2_id] == hash_client_token(client2_token)
        for token in all_tokens:
            assert token not in hashes_by_id[client1_id]
            assert token not in hashes_by_id[client2_id]
        _assert_tokens_absent_from_database_files(data_dir, all_tokens)

        client_list_ipc = send_ipc_request("client.list")
        client_list_cli = _run_cli(["client", "list"])
        assert "token_hash" not in repr(client_list_ipc)
        assert "sha256$" not in repr(client_list_ipc)
        assert "token_hash" not in client_list_cli
        assert "sha256$" not in client_list_cli
        _assert_absent(repr(client_list_ipc), all_tokens)
        _assert_absent(client_list_cli, all_tokens)

        # (c) Default-deny all five MCP tools for client 1 before any grants.
        server = create_mcp_server()
        default_deny_calls = [
            ("list_projects", {}),
            ("get_project_status", {"project": "PersonalProject"}),
            (
                "search_code",
                {"query": "sharedneedle", "project": "PersonalProject"},
            ),
            (
                "search_symbols",
                {"query": "personal_symbol", "project": "PersonalProject"},
            ),
            (
                "get_file_context",
                {"project": "PersonalProject", "rel_path": "src/personal.py"},
            ),
        ]
        monkeypatch.setenv(CLIENT_TOKEN_ENV_VAR, client1_token)
        for tool, args in default_deny_calls:
            response = await _call(server, tool, args)
            assert response == ACCESS_DENIED, f"{tool} was not default-denied: {response}"
            _assert_absent(
                json.dumps(response),
                [
                    "PersonalProject",
                    "CompanyProject",
                    "personal.py",
                    "sharedneedle",
                    PERSONAL_OPENAI_SECRET,
                    PERSONAL_GITHUB_SECRET,
                    *all_tokens,
                ],
            )

        # (d) Grant client 1 scoped access to PersonalProject only.
        grant_ids: Dict[str, int] = {}
        for permission in ALL_PERMISSIONS:
            args = [
                "grant",
                "add",
                "--client",
                str(client1_id),
                "--permission",
                permission,
                "--project",
                "PersonalProject",
                "--redaction",
                "redact",
            ]
            if permission == "FILE_CONTEXT":
                args.extend(["--path", "src/**"])
            grant_ids[permission] = _parse_cli_grant_id(_run_cli(args))

        grants_ipc = send_ipc_request(
            "grant.list", {"client_id": client1_id}
        )
        assert len(grants_ipc["grants"]) == len(ALL_PERMISSIONS)
        assert {grant["permission"] for grant in grants_ipc["grants"]} == set(
            ALL_PERMISSIONS
        )
        assert all(
            grant["project_id"] == personal_id
            and grant["redaction_policy"] == "redact"
            for grant in grants_ipc["grants"]
        )
        grants_cli = _run_cli(["grant", "list", "--client", str(client1_id)])
        assert "token_hash" not in repr(grants_ipc)
        assert "sha256$" not in repr(grants_ipc)
        assert "token_hash" not in grants_cli
        assert "sha256$" not in grants_cli
        _assert_absent(repr(grants_ipc), all_tokens)
        _assert_absent(grants_cli, all_tokens)
        file_context_grant = next(
            grant
            for grant in grants_ipc["grants"]
            if grant["permission"] == "FILE_CONTEXT"
        )
        assert file_context_grant["path_pattern"] == "src/**"
        assert file_context_grant["id"] == grant_ids["FILE_CONTEXT"]

        # Discovery and status only expose the permitted project.
        listed = await _call(server, "list_projects", {})
        assert listed["count"] == 1
        assert listed["service_running"] is True
        assert [project["name"] for project in listed["projects"]] == [
            "PersonalProject"
        ]
        _assert_absent(
            json.dumps(listed),
            ["CompanyProject", "company.py", *all_tokens],
        )

        personal_status = await _call(
            server, "get_project_status", {"project": "PersonalProject"}
        )
        assert personal_status["id"] == personal_id
        assert personal_status["name"] == "PersonalProject"

        # Personal file context works and redacts both secret types.
        personal_context = await _call(
            server,
            "get_file_context",
            {"project": "PersonalProject", "rel_path": "src/personal.py"},
        )
        assert personal_context["project_id"] == personal_id
        assert personal_context["rel_path"] == "src/personal.py"
        assert personal_context["is_fresh"] is True
        assert "[REDACTED:openai_api_key]" in personal_context["content"]
        assert "[REDACTED:github_token]" in personal_context["content"]
        symbol = next(
            item
            for item in personal_context["symbols"]
            if item["name"] == "personal_symbol"
        )
        assert "[REDACTED:github_token]" in symbol["docstring"]
        personal_context_text = json.dumps(personal_context)
        _assert_absent(
            personal_context_text,
            [
                PERSONAL_OPENAI_SECRET,
                PERSONAL_GITHUB_SECRET,
                *all_tokens,
            ],
        )

        # The path-restricted FILE_CONTEXT grant denies tests/test_personal.py.
        restricted_context = await _call(
            server,
            "get_file_context",
            {"project": "PersonalProject", "rel_path": "tests/test_personal.py"},
        )
        assert restricted_context == ACCESS_DENIED
        _assert_absent(
            json.dumps(restricted_context),
            ["tests/test_personal.py", "restrictedneedle", *all_tokens],
        )

        # Personal code and symbol searches return redacted content.
        personal_code = await _call(
            server,
            "search_code",
            {"query": "PERSONAL_OPENAI", "project": "PersonalProject"},
        )
        assert personal_code["count"] >= 1
        assert all(
            item["project_name"] == "PersonalProject"
            for item in personal_code["results"]
        )
        personal_code_text = json.dumps(personal_code)
        assert "[REDACTED:openai_api_key]" in personal_code_text
        _assert_absent(
            personal_code_text,
            [PERSONAL_OPENAI_SECRET, PERSONAL_GITHUB_SECRET, *all_tokens],
        )

        personal_symbols = await _call(
            server,
            "search_symbols",
            {"query": "personal_symbol", "project": "PersonalProject"},
        )
        matched_symbol = next(
            item
            for item in personal_symbols["symbols"]
            if item["name"] == "personal_symbol"
        )
        assert "[REDACTED:github_token]" in matched_symbol["docstring"]
        personal_symbols_text = json.dumps(personal_symbols)
        _assert_absent(
            personal_symbols_text,
            [PERSONAL_OPENAI_SECRET, PERSONAL_GITHUB_SECRET, *all_tokens],
        )

        # Cross-project searches without an explicit project stay scoped.
        global_code = await _call(server, "search_code", {"query": "sharedneedle"})
        assert global_code["count"] >= 1
        assert {
            item["project_name"] for item in global_code["results"]
        } == {"PersonalProject"}
        global_code_text = json.dumps(global_code)
        _assert_absent(
            global_code_text,
            [
                "CompanyProject",
                "company.py",
                "companyneedle",
                COMPANY_OPENAI_SECRET,
                *all_tokens,
            ],
        )

        global_symbols = await _call(
            server, "search_symbols", {"query": "sharedneedle"}
        )
        assert global_symbols["count"] >= 1
        assert {
            item["project_name"] for item in global_symbols["symbols"]
        } == {"PersonalProject"}
        _assert_absent(
            json.dumps(global_symbols),
            [
                "CompanyProject",
                "company_symbol",
                COMPANY_OPENAI_SECRET,
                *all_tokens,
            ],
        )

        # Existing forbidden project and nonexistent project are indistinguishable.
        oracle_probes = [
            (
                "get_project_status",
                {"project": "CompanyProject"},
                {"project": "NoSuchProject"},
            ),
            (
                "search_code",
                {"query": "sharedneedle", "project": "CompanyProject"},
                {"query": "sharedneedle", "project": "NoSuchProject"},
            ),
            (
                "search_symbols",
                {"query": "company_symbol", "project": "CompanyProject"},
                {"query": "company_symbol", "project": "NoSuchProject"},
            ),
            (
                "get_file_context",
                {"project": "CompanyProject", "rel_path": "src/company.py"},
                {"project": "NoSuchProject", "rel_path": "src/company.py"},
            ),
        ]
        for tool, company_args, missing_args in oracle_probes:
            company_denied = await _call(server, tool, company_args)
            missing_denied = await _call(server, tool, missing_args)
            assert company_denied == ACCESS_DENIED
            assert missing_denied == company_denied
            _assert_absent(
                json.dumps(company_denied),
                [
                    "CompanyProject",
                    "NoSuchProject",
                    "company.py",
                    "company_symbol",
                    "companyneedle",
                    COMPANY_OPENAI_SECRET,
                    *all_tokens,
                ],
            )

        # (e) A block grant withholds file content and records exact count.
        block_grant = send_ipc_request(
            "grant.create",
            {
                "client_id": client2_id,
                "permission": "FILE_CONTEXT",
                "project": "PersonalProject",
                "path_pattern": "src/**",
                "redaction_policy": "block",
            },
        )
        assert block_grant["project_id"] == personal_id
        assert block_grant["redaction_policy"] == "block"

        monkeypatch.setenv(CLIENT_TOKEN_ENV_VAR, client2_token)
        blocked = await _call(
            server,
            "get_file_context",
            {"project": "PersonalProject", "rel_path": "src/block_me.py"},
        )
        assert blocked == SECRET_BLOCKED
        assert "content" not in blocked
        blocked_text = json.dumps(blocked)
        _assert_absent(
            blocked_text,
            [
                BLOCK_OPENAI_SECRET,
                BLOCK_GITHUB_SECRET,
                PERSONAL_OPENAI_SECRET,
                PERSONAL_GITHUB_SECRET,
                *all_tokens,
            ],
        )

        # (f) Revoke a grant and verify immediate denial on the same MCP server.
        monkeypatch.setenv(CLIENT_TOKEN_ENV_VAR, client1_token)
        revoke_grant_output = _run_cli(
            ["grant", "revoke", str(grant_ids["SYMBOL_SEARCH"])]
        )
        assert "Grant revoked" in revoke_grant_output
        after_grant_revoke = await _call(
            server,
            "search_symbols",
            {"query": "personal_symbol", "project": "PersonalProject"},
        )
        assert after_grant_revoke == ACCESS_DENIED
        _assert_absent(
            json.dumps(after_grant_revoke),
            ["personal_symbol", PERSONAL_GITHUB_SECRET, *all_tokens],
        )
        latest_symbol_logs = _ipc_audit_logs(client_id=client1_id)["audit_logs"]
        latest_symbol_logs = [
            entry for entry in latest_symbol_logs if entry["action"] == "SYMBOL_SEARCH"
        ]
        assert latest_symbol_logs
        assert latest_symbol_logs[0]["decision"] == "deny"
        assert latest_symbol_logs[0]["reason"] == "grant_revoked"

        # (g) Revoke the client and verify immediate AUTH_FAILED on the next call.
        revoke_client_output = _run_cli(
            ["client", "revoke", str(client1_id)]
        )
        assert "Client revoked" in revoke_client_output
        after_client_revoke = await _call(
            server, "get_project_status", {"project": "PersonalProject"}
        )
        assert after_client_revoke == AUTH_FAILED
        _assert_absent(
            json.dumps(after_client_revoke),
            ["PersonalProject", "personal.py", *all_tokens],
        )

        # (h) Verify audit events through both IPC and the CLI audit command.
        audit_payload = _ipc_audit_logs(limit=500)
        assert audit_payload["limit"] == 500
        logs = audit_payload["audit_logs"]
        assert logs, "Expected persisted audit events"
        assert all("token" not in key.lower() for entry in logs for key in entry)

        client1_logs = [entry for entry in logs if entry["client_id"] == client1_id]
        client2_logs = [entry for entry in logs if entry["client_id"] == client2_id]

        for permission in ALL_PERMISSIONS:
            assert any(
                entry["action"] == permission
                and entry["decision"] == "deny"
                and entry["reason"] == "no_matching_grant"
                and entry["redacted_count"] == 0
                for entry in client1_logs
            ), f"Missing default-deny audit for {permission}"
            assert any(
                entry["action"] == permission
                and entry["decision"] == "allow"
                and entry["reason"] == "allowed"
                for entry in client1_logs
            ), f"Missing allow audit for {permission}"

        for permission in (
            "PROJECT_STATUS",
            "CODE_SEARCH",
            "SYMBOL_SEARCH",
            "FILE_CONTEXT",
        ):
            assert any(
                entry["action"] == permission
                and entry["decision"] == "deny"
                and entry["reason"] == "project_not_permitted"
                for entry in client1_logs
            ), f"Missing project-scope denial audit for {permission}"

        path_denials = [
            entry
            for entry in client1_logs
            if entry["action"] == "FILE_CONTEXT"
            and entry["decision"] == "deny"
            and entry["reason"] == "path_restriction_violation"
        ]
        assert path_denials
        assert path_denials[0]["target_path"] == "tests/test_personal.py"
        assert path_denials[0]["project_id"] == personal_id

        redact_allow_events = [
            entry
            for entry in client1_logs
            if entry["action"] == "FILE_CONTEXT"
            and entry["decision"] == "allow"
            and entry["target_path"] == "src/personal.py"
        ]
        assert len(redact_allow_events) == 1
        assert redact_allow_events[0]["reason"] == "allowed"
        assert redact_allow_events[0]["project_id"] == personal_id
        assert redact_allow_events[0]["redacted_count"] == 3

        assert any(
            entry["action"] == "SYMBOL_SEARCH"
            and entry["decision"] == "deny"
            and entry["reason"] == "grant_revoked"
            for entry in client1_logs
        )
        client_revoke_logs = [
            entry
            for entry in client1_logs
            if entry["action"] == "PROJECT_STATUS"
            and entry["decision"] == "deny"
            and entry["reason"] == "client_revoked"
        ]
        assert client_revoke_logs
        assert client_revoke_logs[0]["client_id"] == client1_id

        assert len(client2_logs) == 1
        block_log = client2_logs[0]
        assert block_log["action"] == "FILE_CONTEXT"
        assert block_log["decision"] == "allow"
        assert block_log["reason"] == "allowed"
        assert block_log["project_id"] == personal_id
        assert block_log["target_path"] == "src/block_me.py"
        assert block_log["redacted_count"] == 2

        forbidden_values = [
            PERSONAL_OPENAI_SECRET,
            PERSONAL_GITHUB_SECRET,
            BLOCK_OPENAI_SECRET,
            BLOCK_GITHUB_SECRET,
            COMPANY_OPENAI_SECRET,
            *all_tokens,
        ]
        _assert_absent(repr(audit_payload), forbidden_values)
        _assert_absent(repr(client_list_ipc), forbidden_values)
        _assert_audit_table_clean(data_dir, forbidden_values)
        _assert_tokens_absent_from_database_files(data_dir, all_tokens)

        cli_audit = _run_cli(["audit"])
        assert "allow" in cli_audit
        assert "deny" in cli_audit
        for permission in ALL_PERMISSIONS:
            assert permission in cli_audit
        for reason in (
            "allowed",
            "no_matching_grant",
            "project_not_permitted",
            "path_restriction_violation",
            "grant_revoked",
            "client_revoked",
        ):
            assert reason in cli_audit
        assert "redacted: 2" in cli_audit
        assert "redacted: 3" in cli_audit
        assert "token_hash" not in cli_audit
        assert "sha256$" not in cli_audit
        _assert_absent(cli_audit, forbidden_values)
    finally:
        service.stop()


@pytest.mark.anyio
async def test_authorized_mcp_call_fails_closed_when_service_stops(
    tmp_path: Path, monkeypatch
):
    """Authorized MCP requests return SERVICE_UNAVAILABLE with no data if audit IPC is down."""
    project_dir = tmp_path / "FailClosedProject"
    (project_dir / "src").mkdir(parents=True)
    (project_dir / "src" / "app.py").write_text(
        f'''"""Fail-closed module."""
API_SECRET = "{PERSONAL_OPENAI_SECRET}"
SHARED_NEEDLE = "sharedneedle"


def fail_closed_symbol():
    """Docstring for sharedneedle."""
    return SHARED_NEEDLE
''',
        encoding="utf-8",
    )

    data_dir = tmp_path / "fail_closed_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    monkeypatch.delenv(CLIENT_TOKEN_ENV_VAR, raising=False)

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)
    try:
        added = _run_cli(["add", str(project_dir)])
        assert "FailClosedProject" in added
        project = _projects_via_ro_db(data_dir)[0]

        client = send_ipc_request("client.create", {"name": "fail-closed-client"})
        token = client["token"]
        for permission in ALL_PERMISSIONS:
            send_ipc_request(
                "grant.create",
                {
                    "client_id": client["client_id"],
                    "permission": permission,
                    "project_id": project.id,
                    "redaction_policy": "redact",
                },
            )
        monkeypatch.setenv(CLIENT_TOKEN_ENV_VAR, token)

        server = create_mcp_server()
        before = await _call(server, "list_projects", {})
        assert before["count"] == 1
        assert before["projects"][0]["name"] == "FailClosedProject"

        # Stop the writer/audit service after grants are active. Authorization
        # still evaluates against the read-only DB, but audit persistence fails.
        assert service.stop() is True

        authorized_calls = [
            ("list_projects", {}),
            ("get_project_status", {"project": "FailClosedProject"}),
            (
                "search_code",
                {"query": "sharedneedle", "project": "FailClosedProject"},
            ),
            (
                "search_symbols",
                {"query": "fail_closed_symbol", "project": "FailClosedProject"},
            ),
            (
                "get_file_context",
                {"project": "FailClosedProject", "rel_path": "src/app.py"},
            ),
        ]
        forbidden = [
            "FailClosedProject",
            "app.py",
            "sharedneedle",
            "fail_closed_symbol",
            PERSONAL_OPENAI_SECRET,
            token,
        ]
        for tool, args in authorized_calls:
            response = await _call(server, tool, args)
            assert response == SERVICE_UNAVAILABLE, (
                f"{tool} did not fail closed when the service was stopped: {response}"
            )
            assert "projects" not in response
            assert "content" not in response
            assert "results" not in response
            assert "symbols" not in response
            _assert_absent(json.dumps(response), forbidden)

        # No silent local audit writes happen while the service is down; only the
        # pre-stop allow event exists.
        conn = get_ro_connection(data_dir / "dna.db")
        try:
            logs = list_audit_logs(conn)
        finally:
            conn.close()
        assert len(logs) == 1
        assert logs[0].decision == "allow"
        assert logs[0].action == "PROJECT_DISCOVERY"
    finally:
        service.stop()
