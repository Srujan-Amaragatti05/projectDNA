"""Focused tests for Milestone 2: dependency and call-graph intelligence."""

import sqlite3
from pathlib import Path

from typer.testing import CliRunner

from projectdna.cli import app
from projectdna.db.connection import get_ro_connection, get_rw_connection
from projectdna.db.repository import IndexRepository, ProjectRepository
from projectdna.db.schema import (
    CEA_SCHEMA_STATEMENTS,
    CURRENT_SCHEMA_VERSION,
    SCHEMA_STATEMENTS,
    get_schema_version,
    init_schema,
)
from projectdna.indexer.parser import parse_python_source
from projectdna.indexer.pipeline import IndexingPipeline
from projectdna.models import CallRecord, ParsedFile, SymbolRecord
from projectdna.security import (
    Permission,
    create_client,
    create_grant,
    list_audit_logs,
    record_audit_log,
)

runner = CliRunner()


def _combined_output(result) -> str:
    return (result.stdout or "") + (getattr(result, "stderr", "") or "")


def _index_source(root: Path, rel_path: str, text: str) -> None:
    target = root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


def _table_names(conn: sqlite3.Connection) -> set:
    return {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }


def _index_names(conn: sqlite3.Connection) -> set:
    return {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index'"
        ).fetchall()
    }


# ---------------------------------------------------------------------------
# Schema v3 migration
# ---------------------------------------------------------------------------


def test_v2_schema_migrates_to_v3_and_preserves_all_data(tmp_path: Path):
    db_file = tmp_path / "v2.db"
    root = tmp_path / "v2_project"
    root.mkdir()

    conn = get_rw_connection(db_file)
    try:
        init_schema(conn)
        project = ProjectRepository.create_project(conn, "V2Project", root.as_posix())
        parsed = ParsedFile(
            rel_path="legacy.py",
            abs_path=str(root / "legacy.py"),
            mtime=1.0,
            size=32,
            sha256="legacy-v2-hash",
            content="def legacy():\n    return 'legacyneedle'\n",
            symbols=[
                SymbolRecord(
                    id=None,
                    file_id=0,
                    name="legacy",
                    kind="function",
                    start_line=1,
                    end_line=2,
                )
            ],
            calls=[
                CallRecord(
                    id=None,
                    file_id=0,
                    caller_symbol="legacy",
                    callee_name="print",
                    line=2,
                    col=4,
                )
            ],
        )
        IndexRepository.upsert_indexed_file(conn, project.id, parsed)
        file_rec = IndexRepository.get_file_by_rel_path(
            conn, project.id, "legacy.py"
        )
        assert file_rec is not None

        client = create_client(conn, "v2-client", token="v2-token")
        grant = create_grant(
            conn,
            client_id=client.client_id,
            permission=Permission.FILE_CONTEXT,
            project_id=project.id,
            redaction_policy="redact",
        )
        record_audit_log(
            conn,
            client_id=client.client_id,
            action="FILE_CONTEXT",
            allowed=True,
            reason="allowed",
            project_id=project.id,
            target_path="legacy.py",
        )

        # Simulate an existing version-2 database: everything except the new
        # calls table, with user_version stamped at 2.
        conn.execute("DROP TABLE calls")
        conn.execute("PRAGMA user_version = 2")
        assert get_schema_version(conn) == 2
        assert "calls" not in _table_names(conn)

        init_schema(conn)

        assert CURRENT_SCHEMA_VERSION == 3
        assert get_schema_version(conn) == 3
        assert "calls" in _table_names(conn)
        indexes = _index_names(conn)
        assert {
            "idx_calls_file",
            "idx_calls_callee",
            "idx_calls_caller",
        } <= indexes

        # All v2 project, index, FTS, and CEA rows remain intact.
        assert [p.name for p in ProjectRepository.list_projects(conn)] == ["V2Project"]
        preserved_file = IndexRepository.get_file_by_rel_path(
            conn, project.id, "legacy.py"
        )
        assert preserved_file is not None
        assert preserved_file.id == file_rec.id
        assert len(IndexRepository.search_code(conn, "legacyneedle")) == 1
        assert len(IndexRepository.get_symbols_by_file_id(conn, file_rec.id)) == 1
        assert len(IndexRepository.get_imports_by_file_id(conn, file_rec.id)) == 0
        assert len(list_audit_logs(conn)) == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM clients WHERE id = ?", (client.client_id,)
        ).fetchone()[0] == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM grants WHERE id = ?", (grant.id,)
        ).fetchone()[0] == 1

        # The new calls table must accept rows and cascade with file deletion.
        conn.execute(
            """
            INSERT INTO calls (file_id, caller_symbol, callee_name, line, col)
            VALUES (?, 'legacy', 'print', 2, 4)
            """,
            (file_rec.id,),
        )
        assert conn.execute("SELECT COUNT(*) FROM calls").fetchone()[0] == 1
        conn.execute("DELETE FROM files WHERE id = ?", (file_rec.id,))
        assert conn.execute("SELECT COUNT(*) FROM calls").fetchone()[0] == 0
    finally:
        conn.close()

    ro_conn = get_ro_connection(db_file)
    try:
        assert get_schema_version(ro_conn) == 3
        assert "calls" in _table_names(ro_conn)
    finally:
        ro_conn.close()


def test_failed_v3_migration_rolls_back_and_preserves_v2_data(
    tmp_path: Path, monkeypatch
):
    from projectdna.db import schema as schema_module
    from projectdna.db.schema import Migration, SchemaMigrationError

    db_file = tmp_path / "failed_v3.db"
    conn = get_rw_connection(db_file)
    try:
        for statement in SCHEMA_STATEMENTS:
            conn.execute(statement)
        for statement in CEA_SCHEMA_STATEMENTS:
            conn.execute(statement)
        conn.execute("PRAGMA user_version = 2")

        project = ProjectRepository.create_project(
            conn, "PreservedV2", (tmp_path / "preserved_v2").as_posix()
        )
        client = create_client(conn, "preserved-client")

        def _failing_v3(c: sqlite3.Connection) -> None:
            c.execute("CREATE TABLE partial_v3 (id INTEGER PRIMARY KEY);")
            raise RuntimeError("simulated v3 migration failure")

        monkeypatch.setattr(
            schema_module,
            "MIGRATIONS",
            (
                schema_module.MIGRATIONS[0],
                schema_module.MIGRATIONS[1],
                Migration(version=3, description="failing v3", apply=_failing_v3),
            ),
        )

        try:
            init_schema(conn)
            assert False, "expected v3 migration failure"
        except SchemaMigrationError as exc:
            assert "rolled back" in str(exc).lower()

        assert get_schema_version(conn) == 2
        assert [p.name for p in ProjectRepository.list_projects(conn)] == ["PreservedV2"]
        assert conn.execute(
            "SELECT COUNT(*) FROM clients WHERE id = ?", (client.client_id,)
        ).fetchone()[0] == 1
        tables = _table_names(conn)
        assert "partial_v3" not in tables
        assert "calls" not in tables
        assert "clients" in tables and "grants" in tables and "audit_logs" in tables
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Parser call extraction and atomic per-file replacement
# ---------------------------------------------------------------------------


def test_parser_extracts_simple_and_attribute_calls_with_callers():
    code = '''import os


def helper():
    pass


def caller():
    helper()
    print("done")


def outer():
    helper()

    def inner():
        helper()

    inner()


class Service:
    def run(self):
        self.validate()
        helper()

    def validate(self):
        return True
'''
    parsed = parse_python_source(
        content=code,
        rel_path="service.py",
        abs_path="/tmp/service.py",
        mtime=1.0,
        size=len(code),
        sha256="hash",
    )

    assert not parsed.has_syntax_error
    calls = [(c.caller_symbol, c.callee_name) for c in parsed.calls]
    assert (None, "Service") not in calls  # class construction is not a call
    assert ("caller", "helper") in calls
    assert ("caller", "print") in calls
    assert ("outer", "helper") in calls
    assert ("outer.inner", "helper") in calls
    assert ("outer", "inner") in calls
    assert ("Service.run", "self.validate") in calls
    assert ("Service.run", "helper") in calls
    assert all(c.line > 0 and c.col >= 0 for c in parsed.calls)
    assert parsed.calls == sorted(
        parsed.calls, key=lambda c: (c.line, c.col, c.callee_name)
    )

    broken = parse_python_source(
        content="def broken(:\n    pass\n",
        rel_path="broken.py",
        abs_path="/tmp/broken.py",
        mtime=1.0,
        size=17,
        sha256="bad",
    )
    assert broken.has_syntax_error
    assert broken.calls == []


def test_upsert_replaces_calls_atomically_and_file_delete_cascades(tmp_path: Path):
    db_file = tmp_path / "calls.db"
    root = tmp_path / "calls_project"
    root.mkdir()
    source = root / "app.py"
    source.write_text("def run():\n    old_target()\n", encoding="utf-8")

    conn = get_rw_connection(db_file)
    try:
        init_schema(conn)
        project = ProjectRepository.create_project(conn, "CallsProject", root.as_posix())
        IndexingPipeline.index_project(conn, project.id, root)

        file_rec = IndexRepository.get_file_by_rel_path(conn, project.id, "app.py")
        assert file_rec is not None
        rows = conn.execute(
            "SELECT caller_symbol, callee_name FROM calls WHERE file_id = ?",
            (file_rec.id,),
        ).fetchall()
        assert [(r["caller_symbol"], r["callee_name"]) for r in rows] == [
            ("run", "old_target")
        ]

        # Re-index the same file with a different call; old rows must disappear.
        parsed = parse_python_source(
            content="def run():\n    new_target()\n",
            rel_path="app.py",
            abs_path=str(source),
            mtime=2.0,
            size=29,
            sha256="new-hash",
        )
        IndexRepository.upsert_indexed_file(conn, project.id, parsed)
        rows = conn.execute(
            "SELECT caller_symbol, callee_name FROM calls WHERE file_id = ?",
            (file_rec.id,),
        ).fetchall()
        assert [(r["caller_symbol"], r["callee_name"]) for r in rows] == [
            ("run", "new_target")
        ]

        # Deleting the file removes its call rows.
        assert IndexRepository.delete_file_by_rel_path(conn, project.id, "app.py")
        assert conn.execute(
            "SELECT COUNT(*) FROM calls WHERE file_id = ?", (file_rec.id,)
        ).fetchone()[0] == 0
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Repository dependency and call-graph queries
# ---------------------------------------------------------------------------


def _build_dependency_project(tmp_path: Path, conn: sqlite3.Connection):
    root = tmp_path / "dep_project"
    root.mkdir(exist_ok=True)
    _index_source(root, "pkg/__init__.py", '"""Package."""\n')
    _index_source(
        root,
        "pkg/helpers.py",
        "def work():\n    return 1\n",
    )
    _index_source(
        root,
        "pkg/main.py",
        '''import os
import requests
from pkg.helpers import work
from . import helpers
from .missing import nope


def run():
    work()
    return helpers.work()
''',
    )
    _index_source(
        root,
        "pkg/sub/__init__.py",
        "",
    )
    _index_source(
        root,
        "pkg/sub/deep.py",
        '''from ..helpers import work


def deep():
    work()
''',
    )
    _index_source(
        root,
        "other.py",
        '''from pkg import helpers


def use():
    return helpers.work()
''',
    )
    project = ProjectRepository.create_project(conn, "DepProject", root.as_posix())
    IndexingPipeline.index_project(conn, project.id, root)
    return project, root


def test_repository_file_dependency_resolution_and_reverse_dependents(tmp_path: Path):
    db_file = tmp_path / "deps.db"
    conn = get_rw_connection(db_file)
    try:
        init_schema(conn)
        project, _ = _build_dependency_project(tmp_path, conn)

        deps = IndexRepository.get_file_dependencies(
            conn, project.id, "pkg/main.py"
        )
        assert deps is not None
        internal = deps["internal"]
        assert {d["rel_path"] for d in internal} == {"pkg/helpers.py"}
        assert any(
            d["module"] == "pkg.helpers" and d["name"] == "work"
            for d in internal
        )
        assert any(d["module"] == "." and d["name"] == "helpers" for d in internal)

        external_modules = {d["module"] for d in deps["external"]}
        assert {"os", "requests", ".missing"} <= external_modules
        assert deps["truncated"] is False

        # Relative parent imports resolve back to pkg/helpers.py and pkg imports
        # of a submodule prefer pkg/helpers.py over pkg/__init__.py.
        reverse = IndexRepository.get_reverse_dependents(
            conn, project.id, "pkg/helpers.py"
        )
        assert reverse is not None
        dependent_paths = {d["rel_path"] for d in reverse["dependents"]}
        assert {"pkg/main.py", "pkg/sub/deep.py", "other.py"} <= dependent_paths

        # Limits cap results and report truncation.
        limited = IndexRepository.get_file_dependencies(
            conn, project.id, "pkg/main.py", limit=1
        )
        assert limited is not None
        assert len(limited["internal"]) == 1
        assert len(limited["external"]) == 1
        assert limited["truncated"] is True

        reverse_limited = IndexRepository.get_reverse_dependents(
            conn, project.id, "pkg/helpers.py", limit=1
        )
        assert reverse_limited is not None
        assert len(reverse_limited["dependents"]) == 1
        assert reverse_limited["truncated"] is True

        # Parameterized lookups do not treat input as SQL.
        assert IndexRepository.get_file_dependencies(
            conn, project.id, "x' OR 1=1 --"
        ) is None
        assert IndexRepository.get_reverse_dependents(
            conn, project.id, "pkg/helpers.py' OR 1=1 --"
        ) is None
    finally:
        conn.close()


def test_repository_symbol_call_graph_outbound_inbound_and_project_scope(tmp_path: Path):
    db_file = tmp_path / "callgraph.db"
    conn = get_rw_connection(db_file)
    try:
        init_schema(conn)
        project, _ = _build_dependency_project(tmp_path, conn)

        other_root = tmp_path / "other_project"
        other_root.mkdir()
        _index_source(
            other_root,
            "beta.py",
            "def beta_run():\n    work()\n",
        )
        project_b = ProjectRepository.create_project(
            conn, "BetaProject", other_root.as_posix()
        )
        IndexingPipeline.index_project(conn, project_b.id, other_root)

        inbound_work = IndexRepository.get_symbol_call_graph(conn, "work")
        project_paths = {
            (c["project_id"], c["caller_symbol"], c["callee_name"], c["rel_path"])
            for c in inbound_work["inbound"]
        }
        assert (project.id, "run", "work", "pkg/main.py") in project_paths
        assert (project.id, "deep", "work", "pkg/sub/deep.py") in project_paths
        assert (project_b.id, "beta_run", "work", "beta.py") in project_paths

        scoped = IndexRepository.get_symbol_call_graph(
            conn, "work", project_id=project.id
        )
        assert all(c["project_id"] == project.id for c in scoped["inbound"])
        assert all(c["project_id"] == project.id for c in scoped["outbound"])

        outbound_run = IndexRepository.get_symbol_call_graph(conn, "run")
        calls_from_run = {
            (c["caller_symbol"], c["callee_name"]) for c in outbound_run["outbound"]
        }
        assert ("run", "work") in calls_from_run
        assert ("run", "helpers.work") in calls_from_run

        # Querying a simple method/function name matches qualified callers and
        # attribute-style callees as documented.
        attribute_inbound = IndexRepository.get_symbol_call_graph(conn, "work")
        assert any(
            c["callee_name"] == "helpers.work" for c in attribute_inbound["inbound"]
        )

        limited = IndexRepository.get_symbol_call_graph(conn, "work", limit=1)
        assert len(limited["inbound"]) <= 1
        assert len(limited["outbound"]) <= 1

        injected = IndexRepository.get_symbol_call_graph(
            conn, "work' OR '1'='1"
        )
        assert injected["outbound"] == []
        assert injected["inbound"] == []
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# CLI commands: read-only paths plus missing DB / schema failures
# ---------------------------------------------------------------------------


def test_cli_deps_and_calls_commands(monkeypatch, tmp_path: Path):
    data_dir = tmp_path / "cli_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    db_file = data_dir / "dna.db"
    root = tmp_path / "cli_project"
    root.mkdir()
    _index_source(
        root,
        "helper.py",
        'def helper():\n    return "help"\n',
    )
    _index_source(
        root,
        "main.py",
        '''import os
from helper import helper


def caller():
    helper()
''',
    )

    conn = get_rw_connection(db_file)
    try:
        init_schema(conn)
        project = ProjectRepository.create_project(conn, "CliGraph", root.as_posix())
        IndexingPipeline.index_project(conn, project.id, root)
    finally:
        conn.close()

    deps_result = runner.invoke(app, ["deps", "CliGraph", "main.py"])
    assert deps_result.exit_code == 0, _combined_output(deps_result)
    out = _combined_output(deps_result)
    assert "Internal Dependencies" in out
    assert "helper.py" in out
    assert "External / Unresolved Imports" in out
    assert "os" in out
    assert "No reverse dependents found" in out

    rev_deps_result = runner.invoke(app, ["deps", "CliGraph", "helper.py"])
    assert rev_deps_result.exit_code == 0, _combined_output(rev_deps_result)
    rev_out = _combined_output(rev_deps_result)
    assert "Reverse Dependents" in rev_out
    assert "main.py" in rev_out

    outbound_result = runner.invoke(
        app, ["calls", "caller", "--project", "CliGraph", "--limit", "5"]
    )
    assert outbound_result.exit_code == 0, _combined_output(outbound_result)
    outbound_out = _combined_output(outbound_result)
    assert "Outbound Calls" in outbound_out
    assert "caller" in outbound_out
    assert "helper" in outbound_out

    inbound_result = runner.invoke(
        app, ["calls", "helper", "--project", "CliGraph"]
    )
    assert inbound_result.exit_code == 0, _combined_output(inbound_result)
    inbound_out = _combined_output(inbound_result)
    assert "Inbound Calls" in inbound_out
    assert "caller" in inbound_out
    assert "main.py" in inbound_out

    assert runner.invoke(app, ["calls", "helper", "--limit", "0"]).exit_code == 1
    assert runner.invoke(app, ["deps", "CliGraph", "missing.py"]).exit_code == 1


def test_cli_deps_and_calls_missing_database_and_schema_errors(monkeypatch, tmp_path: Path):
    missing_dir = tmp_path / "missing_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(missing_dir))

    for args in (
        ["deps", "AnyProject", "main.py"],
        ["calls", "helper"],
    ):
        result = runner.invoke(app, args)
        assert result.exit_code == 0
        assert "No ProjectDNA database found" in _combined_output(result)

    bad_data_dir = tmp_path / "bad_schema_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(bad_data_dir))
    db_file = bad_data_dir / "dna.db"
    conn = get_rw_connection(db_file)
    init_schema(conn)
    conn.close()

    raw = sqlite3.connect(str(db_file))
    try:
        raw.execute("PRAGMA user_version = 999")
        raw.commit()
    finally:
        raw.close()

    for args in (
        ["deps", "AnyProject", "main.py"],
        ["calls", "helper"],
    ):
        result = runner.invoke(app, args)
        assert result.exit_code == 1
        assert "schema version" in _combined_output(result).lower()
