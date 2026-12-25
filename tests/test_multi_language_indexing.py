"""Focused tests for Milestone 3: multi-language indexing (JS/TS and Go)."""

import json
from pathlib import Path
from typing import Any, Dict

import pytest
from typer.testing import CliRunner

from projectdna.cli import app as cli_app
from projectdna.db.connection import get_ro_connection, get_rw_connection
from projectdna.db.repository import IndexRepository, ProjectRepository
from projectdna.db.schema import CURRENT_SCHEMA_VERSION, init_schema
from projectdna.indexer.exclusions import (
    is_indexable_python_file,
    is_indexable_source_file,
    is_path_excluded,
)
from projectdna.indexer.parser import compute_file_sha256
from projectdna.indexer.pipeline import IndexingPipeline
from projectdna.indexer.registry import (
    DEFAULT_PARSER_REGISTRY,
    SUPPORTED_SOURCE_EXTENSIONS,
    get_parser_for_path,
    parse_source,
)
from projectdna.mcp.server import CLIENT_TOKEN_ENV_VAR, create_mcp_server
from projectdna.security import list_audit_logs
from projectdna.service.daemon import ProjectDNAService
from projectdna.service.ipc import send_ipc_request

OPENAI_SECRET = "sk-proj-abcdefghijklmnop123456"

runner = CliRunner()

APP_TS = '''import React, { useState } from "react";
import { helper, helperArrow } from "./helpers";
// function commentedOutSymbol() { fakeCall(); }
const MULTI_NEEDLE = "multi_needle";
const SECRET_LINE = "sk-proj-abcdefghijklmnop123456";

export class Widget {
  constructor(name: string) {
    this.name = name;
  }

  render(): string {
    return helper(this.name);
  }

  async load(): Promise<void> {
    await helperArrow(1);
  }
}

export async function runApp(): Promise<string> {
  const widget = new Widget("demo");
  const text = "notACall()";
  return widget.render();
}
'''

HELPERS_TS = '''export function helper(x: number): number {
  return x + 1;
}

export const helperArrow = (x: number): number => helper(x);
'''

LEGACY_JS = '''const { helper } = require("./helpers");
exports.runLegacy = function (value) {
  return helper(value);
};
'''

MAIN_GO = '''package main

import (
    "fmt"
    "example.com/poly/pkg/util"
)

// func commentedOutGo() { fakeGoCall() }
type Server struct {
    Name string
}

type Starter interface {
    Start() string
}

func NewServer(name string) *Server {
    return &Server{Name: name}
}

func (s *Server) Start() string {
    // fakeGoCall()
    msg := "notGoCall()"
    _ = msg
    fmt.Println(s.Name)
    util.Do()
    return s.Name
}

func main() {
    server := NewServer("demo")
    _ = server.Start()
}
var goSecret = "sk-proj-abcdefghijklmnop123456"
'''

UTIL_GO = '''package util

func Do() int {
    return 1
}
'''

RESTRICTED_TS = '''export function restrictedSymbol() {
  return "restricted_needle";
}
'''

TOOL_PY = '''def py_helper():
    return "python_needle"
'''


def _write(root: Path, rel_path: str, text: str) -> Path:
    target = root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


def _build_mixed_project(root: Path) -> None:
    """Create a mixed Python/JS/TS/Go project with excluded noise."""
    _write(root, "go.mod", "module example.com/poly\n\ngo 1.22\n")
    _write(root, "scripts/tool.py", TOOL_PY)
    _write(root, "src/helpers.ts", HELPERS_TS)
    _write(root, "src/app.ts", APP_TS)
    _write(root, "src/legacy.js", LEGACY_JS)
    _write(root, "tests/restricted.ts", RESTRICTED_TS)
    _write(root, "main.go", MAIN_GO)
    _write(root, "pkg/util/util.go", UTIL_GO)

    # Excluded directories and non-indexable files.
    _write(root, "node_modules/pkg/bad.js", "export function nodeModuleBad() {}\n")
    _write(root, "dist/bundle.js", "export function distBad() {}\n")
    _write(root, "build/out.ts", "export function buildBad() {}\n")
    _write(root, ".next/cache/page.js", "export function nextBad() {}\n")
    _write(root, "vendor/dep/dep.go", "package dep\nfunc VendorBad() {}\n")
    _write(root, "venv/lib/site.py", "def venv_bad():\n    pass\n")
    _write(root, ".env", "API_KEY=hidden\n")
    _write(root, "README.md", "# Readme\n")


def _index_mixed_project(tmp_path: Path, name: str = "PolyProject"):
    data_dir = tmp_path / "mixed_data"
    data_dir.mkdir(parents=True, exist_ok=True)
    root = tmp_path / "mixed_project"
    root.mkdir()
    _build_mixed_project(root)

    db_file = data_dir / "dna.db"
    conn = get_rw_connection(db_file)
    init_schema(conn)
    project = ProjectRepository.create_project(conn, name, root.as_posix())
    summary = IndexingPipeline.index_project(conn, project.id, root)
    return conn, project, root, data_dir, summary


def _symbol_names(conn, project_id: int, rel_path: str):
    files = IndexRepository.get_files_by_project(conn, project_id)
    symbols = IndexRepository.get_symbols_by_file_id(conn, files[rel_path].id)
    return {symbol["name"]: symbol for symbol in symbols}


def _combined_output(result) -> str:
    return (result.stdout or "") + (getattr(result, "stderr", "") or "")


# ---------------------------------------------------------------------------
# Parser registry and lexical extractors
# ---------------------------------------------------------------------------


def test_parser_registry_covers_supported_languages_without_schema_bump():
    assert CURRENT_SCHEMA_VERSION == 3
    assert {
        ".py",
        ".pyw",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".go",
    } <= set(SUPPORTED_SOURCE_EXTENSIONS)
    assert set(DEFAULT_PARSER_REGISTRY.extensions()) == set(SUPPORTED_SOURCE_EXTENSIONS)
    assert {"python", "javascript", "go"} <= set(DEFAULT_PARSER_REGISTRY.languages())

    assert get_parser_for_path("src/app.ts").language == "javascript"
    assert get_parser_for_path("cmd/main.go").language == "go"
    assert get_parser_for_path("pkg/module.py").language == "python"
    assert get_parser_for_path("README.md") is None

    parsed = parse_source(
        "export function ping() { return 1; }\n",
        "ping.ts",
        "/tmp/ping.ts",
        0.0,
        len("export function ping() { return 1; }\n"),
        "hash",
    )
    assert [symbol.name for symbol in parsed.symbols] == ["ping"]
    assert parsed.has_syntax_error is False


def test_js_ts_lexical_extraction_symbols_imports_calls_and_line_numbers():
    source = '''// function commentedOut() { fakeCall(); }
import React, { useState, useEffect as useE } from "react";
import * as utils from "./utils";
import "./styles.css";
const os = require("os");
const { helper, other: renamed } = require("./helpers");

export class Widget extends Base {
  constructor(name) {
    this.name = name;
    super(name);
  }

  render() {
    return helper(this.name);
  }

  async load() {
    await utils.fetchThing();
  }
}

export function main(arg) {
  const w = new Widget("x");
  // fakeCommentCall()
  const text = "fakeStringCall()";
  return w.render();
}

export const arrow = (x) => {
  return x + 1;
};
export const short = x => x * 2;
exports.legacy = function (y) { return y; };

/* class Commented { method() {} } */
export interface User {
  id: number;
  name: string;
}

export type Id = string | number;
'''

    parsed = parse_source(
        source,
        "src/widget.tsx",
        "/tmp/widget.tsx",
        0.0,
        len(source),
        "hash",
    )
    assert parsed.has_syntax_error is False

    symbols = {symbol.name: symbol for symbol in parsed.symbols}
    assert set(symbols) == {
        "Widget",
        "constructor",
        "render",
        "load",
        "main",
        "arrow",
        "short",
        "legacy",
        "User",
        "Id",
    }
    assert symbols["Widget"].kind == "class"
    assert (symbols["Widget"].start_line, symbols["Widget"].end_line) == (8, 21)
    assert symbols["constructor"].kind == "method"
    assert symbols["constructor"].parent_symbol == "Widget"
    assert symbols["render"].kind == "method"
    assert (symbols["render"].start_line, symbols["render"].end_line) == (14, 16)
    assert symbols["load"].kind == "method"
    assert symbols["main"].kind == "function"
    assert symbols["arrow"].kind == "function"
    assert (symbols["arrow"].start_line, symbols["arrow"].end_line) == (30, 32)
    assert symbols["short"].kind == "function"
    assert symbols["short"].start_line == 33
    assert symbols["legacy"].kind == "function"
    assert symbols["User"].kind == "interface"
    assert symbols["Id"].kind == "type"

    imports = {
        (imp.module, imp.name, imp.alias, imp.is_from) for imp in parsed.imports
    }
    assert ("react", "default", "React", True) in imports
    assert ("react", "useState", None, True) in imports
    assert ("react", "useEffect", "useE", True) in imports
    assert ("./utils", "*", "utils", True) in imports
    assert ("./styles.css", None, None, False) in imports
    assert ("os", None, "os", False) in imports
    assert ("./helpers", "helper", None, True) in imports
    assert ("./helpers", "other", "renamed", True) in imports

    calls = {(call.caller_symbol, call.callee_name) for call in parsed.calls}
    assert ("Widget.constructor", "super") in calls
    assert ("Widget.render", "helper") in calls
    assert ("Widget.load", "utils.fetchThing") in calls
    assert ("main", "Widget") in calls
    assert ("main", "w.render") in calls
    assert all("fake" not in call.callee_name for call in parsed.calls)
    assert all(call.callee_name != "require" for call in parsed.calls)
    assert parsed.calls == sorted(
        parsed.calls, key=lambda c: (c.line, c.col, c.callee_name)
    )


def test_go_lexical_extraction_symbols_imports_calls_and_masking():
    source = '''package main

import (
    "fmt"
    alias "example.com/poly/pkg/util"
    _ "embed"
)
import "os"

// func commentedOut() { fakeCall() }
type Server struct {
    Name string
}
type Runner interface {
    Run() error
}
type (
    Alias int
    Wrapper struct { Value int }
)

func NewServer(name string) *Server {
    return &Server{Name: name}
}

func (s *Server) Start() error {
    // fakeCommentCall()
    msg := "fakeStringCall()"
    _ = msg
    fmt.Println(s.Name)
    alias.Run()
    return nil
}
'''

    parsed = parse_source(
        source,
        "cmd/server.go",
        "/tmp/server.go",
        0.0,
        len(source),
        "hash",
    )
    assert parsed.has_syntax_error is False

    symbols = {symbol.name: symbol for symbol in parsed.symbols}
    assert symbols["Server"].kind == "struct"
    assert (symbols["Server"].start_line, symbols["Server"].end_line) == (11, 13)
    assert symbols["Runner"].kind == "interface"
    assert symbols["Alias"].kind == "type"
    assert symbols["Wrapper"].kind == "struct"
    assert symbols["NewServer"].kind == "function"
    assert symbols["Start"].kind == "method"
    assert symbols["Start"].parent_symbol == "Server"
    assert (symbols["Start"].start_line, symbols["Start"].end_line) == (26, 33)
    assert "commentedOut" not in symbols
    assert "fakeCall" not in symbols

    imports = {(imp.module, imp.alias) for imp in parsed.imports}
    assert imports == {
        ("fmt", None),
        ("example.com/poly/pkg/util", "alias"),
        ("embed", "_"),
        ("os", None),
    }

    calls = {(call.caller_symbol, call.callee_name) for call in parsed.calls}
    assert ("Server.Start", "fmt.Println") in calls
    assert ("Server.Start", "alias.Run") in calls
    assert all("fake" not in call.callee_name for call in parsed.calls)
    assert parsed.calls == sorted(
        parsed.calls, key=lambda c: (c.line, c.col, c.callee_name)
    )


def test_exclusion_and_source_eligibility_rules_support_new_languages(tmp_path: Path):
    root = tmp_path / "excl_project"
    root.mkdir()

    assert is_indexable_source_file(root / "app.ts", root_path=root)
    assert is_indexable_source_file(root / "app.tsx", root_path=root)
    assert is_indexable_source_file(root / "legacy.js", root_path=root)
    assert is_indexable_source_file(root / "main.go", root_path=root)
    assert is_indexable_source_file(root / "script.py", root_path=root)

    # Existing Python-specific helper remains Python-only.
    assert is_indexable_python_file(root / "script.py", root_path=root)
    assert not is_indexable_python_file(root / "app.ts", root_path=root)

    for excluded in (
        ".next/cache/page.js",
        "vendor/dep/dep.go",
        "node_modules/pkg/index.js",
        "dist/bundle.js",
        "build/out.ts",
        "venv/lib/site.py",
        ".env",
        "README.md",
    ):
        assert not is_indexable_source_file(root / excluded, root_path=root)
    assert is_path_excluded(root / ".next" / "cache" / "page.js", root_path=root)
    assert is_path_excluded(root / "vendor" / "dep" / "dep.go", root_path=root)

    # Path traversal / outside-root files fail closed.
    outside = tmp_path / "outside.ts"
    outside.write_text("export function outside() {}\n", encoding="utf-8")
    assert not is_indexable_source_file(outside, root_path=root)
    assert not is_indexable_source_file(root / ".." / "outside.ts", root_path=root)


# ---------------------------------------------------------------------------
# Mixed-project pipeline, freshness, search, dependencies, and call graph
# ---------------------------------------------------------------------------


def test_mixed_project_pipeline_freshness_reindex_and_exclusions(tmp_path: Path):
    conn, project, root, _, summary = _index_mixed_project(tmp_path)
    try:
        assert summary["added"] == 7
        assert summary["modified"] == 0
        assert summary["deleted"] == 0
        assert summary["cancelled"] is False

        files = IndexRepository.get_files_by_project(conn, project.id)
        assert set(files) == {
            "scripts/tool.py",
            "src/helpers.ts",
            "src/app.ts",
            "src/legacy.js",
            "tests/restricted.ts",
            "main.go",
            "pkg/util/util.go",
        }

        for rel_path, file_rec in files.items():
            expected_hash = compute_file_sha256((root / rel_path).read_bytes())
            assert file_rec.sha256 == expected_hash
            assert file_rec.size == (root / rel_path).stat().st_size

        # Cross-language search works and commented-out symbols do not pollute symbols/calls.
        assert [r["rel_path"] for r in IndexRepository.search_code(
            conn, "multi_needle", project_id=project.id
        )] == ["src/app.ts"]
        assert [r["rel_path"] for r in IndexRepository.search_code(
            conn, "python_needle", project_id=project.id
        )] == ["scripts/tool.py"]
        assert IndexRepository.search_symbols(
            conn, "helperArrow", project_id=project.id
        )[0]["rel_path"] == "src/helpers.ts"
        assert IndexRepository.search_symbols(
            conn, "Server", project_id=project.id
        )[0]["rel_path"] == "main.go"
        assert IndexRepository.search_symbols(
            conn, "py_helper", project_id=project.id
        )[0]["rel_path"] == "scripts/tool.py"
        assert IndexRepository.search_symbols(
            conn, "commentedOutSymbol", project_id=project.id
        ) == []
        assert IndexRepository.search_symbols(
            conn, "commentedOutGo", project_id=project.id
        ) == []

        # JS/TS dependency resolution, including require() and extensionless imports.
        app_deps = IndexRepository.get_file_dependencies(conn, project.id, "src/app.ts")
        assert app_deps is not None
        assert {dep["rel_path"] for dep in app_deps["internal"]} == {"src/helpers.ts"}
        assert "react" in {dep["module"] for dep in app_deps["external"]}

        legacy_deps = IndexRepository.get_file_dependencies(
            conn, project.id, "src/legacy.js"
        )
        assert legacy_deps is not None
        assert {dep["rel_path"] for dep in legacy_deps["internal"]} == {"src/helpers.ts"}

        helpers_reverse = IndexRepository.get_reverse_dependents(
            conn, project.id, "src/helpers.ts"
        )
        assert helpers_reverse is not None
        assert {d["rel_path"] for d in helpers_reverse["dependents"]} == {
            "src/app.ts",
            "src/legacy.js",
        }

        # Go package resolution via go.mod and representative package file.
        go_deps = IndexRepository.get_file_dependencies(conn, project.id, "main.go")
        assert go_deps is not None
        assert {dep["rel_path"] for dep in go_deps["internal"]} == {
            "pkg/util/util.go"
        }
        assert "fmt" in {dep["module"] for dep in go_deps["external"]}
        go_reverse = IndexRepository.get_reverse_dependents(
            conn, project.id, "pkg/util/util.go"
        )
        assert go_reverse is not None
        assert {d["rel_path"] for d in go_reverse["dependents"]} == {"main.go"}

        # Call graph extraction works for TS, JS, and Go (including receiver methods).
        run_calls = IndexRepository.get_symbol_call_graph(
            conn, "runApp", project_id=project.id
        )
        assert {c["callee_name"] for c in run_calls["outbound"]} >= {
            "Widget",
            "widget.render",
        }
        render_calls = IndexRepository.get_symbol_call_graph(
            conn, "Widget.render", project_id=project.id
        )
        assert {c["callee_name"] for c in render_calls["outbound"]} == {"helper"}
        helper_inbound = IndexRepository.get_symbol_call_graph(
            conn, "helper", project_id=project.id
        )
        assert {c["caller_symbol"] for c in helper_inbound["inbound"]} >= {
            "Widget.render",
            "runLegacy",
        }
        go_start_calls = IndexRepository.get_symbol_call_graph(
            conn, "Start", project_id=project.id
        )
        assert {
            "fmt.Println",
            "util.Do",
        } <= {c["callee_name"] for c in go_start_calls["outbound"]}
        assert any(
            c["caller_symbol"] == "main" and c["callee_name"] == "server.Start"
            for c in go_start_calls["inbound"]
        )

        # Second full pass is unchanged and preserves hashes.
        summary_noop = IndexingPipeline.index_project(conn, project.id, root)
        assert summary_noop == {
            "added": 0,
            "modified": 0,
            "deleted": 0,
            "unchanged": 7,
            "cancelled": False,
        }

        # Modify TS and Go files, delete Python; verify incremental reconciliation.
        (root / "src" / "helpers.ts").write_text(
            "export function helperRenamed() { return 2; }\n", encoding="utf-8"
        )
        (root / "main.go").write_text(
            'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("updated") }\n',
            encoding="utf-8",
        )
        (root / "scripts" / "tool.py").unlink()

        summary_mod = IndexingPipeline.index_project(conn, project.id, root)
        assert summary_mod["modified"] == 2
        assert summary_mod["deleted"] == 1
        assert summary_mod["added"] == 0
        assert summary_mod["unchanged"] == 4

        updated_files = IndexRepository.get_files_by_project(conn, project.id)
        assert "scripts/tool.py" not in updated_files
        assert updated_files["src/helpers.ts"].sha256 == compute_file_sha256(
            (root / "src" / "helpers.ts").read_bytes()
        )
        assert IndexRepository.search_symbols(
            conn, "helper", project_id=project.id
        ) == [] or all(
            row["rel_path"] != "src/helpers.ts"
            for row in IndexRepository.search_symbols(
                conn, "helper", project_id=project.id
            )
        )
        assert "helperRenamed" in _symbol_names(conn, project.id, "src/helpers.ts")

        # Single-file indexing works for non-Python sources.
        new_ts = _write(root, "src/extra.ts", "export function extra() { return 1; }\n")
        assert IndexingPipeline.index_single_file(conn, project.id, root, new_ts)
        assert "extra" in _symbol_names(conn, project.id, "src/extra.ts")
        new_go = _write(root, "cmd/extra.go", "package cmd\nfunc Extra() {}\n")
        assert IndexingPipeline.index_single_file(conn, project.id, root, new_go)
        assert "Extra" in _symbol_names(conn, project.id, "cmd/extra.go")
    finally:
        conn.close()


def test_search_filtering_and_freshness_data_for_multi_language_entries(tmp_path: Path):
    conn, project, root, _, _ = _index_mixed_project(tmp_path)
    try:
        code_rows, truncated = IndexRepository.search_code_filtered(
            conn, "multi_needle", project_id=project.id, limit=10
        )
        assert truncated is False
        assert [row["rel_path"] for row in code_rows] == ["src/app.ts"]

        symbol_rows, symbol_truncated = IndexRepository.search_symbols_filtered(
            conn, "helperArrow", project_id=project.id, limit=10
        )
        assert symbol_truncated is False
        assert symbol_rows[0]["rel_path"] == "src/helpers.ts"
        assert symbol_rows[0]["kind"] == "function"
        assert symbol_rows[0]["start_line"] == 5

        # Freshness metadata is derived from the same raw-byte SHA-256 for all languages.
        ts_file = IndexRepository.get_files_by_project(conn, project.id)["src/app.ts"]
        assert ts_file.sha256 == compute_file_sha256((root / "src/app.ts").read_bytes())
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# CLI: dna search / deps / calls for JS/TS and Go
# ---------------------------------------------------------------------------


def test_cli_search_deps_and_calls_for_js_ts_and_go(monkeypatch, tmp_path: Path):
    conn, project, _, data_dir, _ = _index_mixed_project(tmp_path, name="CliPoly")
    conn.close()
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))

    search_ts = runner.invoke(
        cli_app, ["search", "helperArrow", "--project", "CliPoly"]
    )
    assert search_ts.exit_code == 0, _combined_output(search_ts)
    ts_out = _combined_output(search_ts)
    assert "helperArrow" in ts_out
    assert "src/helpers.ts" in ts_out

    search_go = runner.invoke(cli_app, ["search", "Server", "--project", "CliPoly"])
    assert search_go.exit_code == 0, _combined_output(search_go)
    go_out = _combined_output(search_go)
    assert "Server" in go_out
    assert "main.go" in go_out

    deps_ts = runner.invoke(cli_app, ["deps", "CliPoly", "src/app.ts"])
    assert deps_ts.exit_code == 0, _combined_output(deps_ts)
    deps_ts_out = _combined_output(deps_ts)
    assert "Internal Dependencies" in deps_ts_out
    assert "src/helpers.ts" in deps_ts_out
    assert "react" in deps_ts_out

    deps_go = runner.invoke(cli_app, ["deps", "CliPoly", "main.go"])
    assert deps_go.exit_code == 0, _combined_output(deps_go)
    deps_go_out = _combined_output(deps_go)
    assert "Internal Dependencies" in deps_go_out
    assert "pkg/util/util.go" in deps_go_out
    assert "fmt" in deps_go_out

    rev_ts = runner.invoke(cli_app, ["deps", "CliPoly", "src/helpers.ts"])
    assert rev_ts.exit_code == 0, _combined_output(rev_ts)
    rev_ts_out = _combined_output(rev_ts)
    assert "Reverse Dependents" in rev_ts_out
    assert "src/app.ts" in rev_ts_out
    assert "src/legacy.js" in rev_ts_out

    calls_ts = runner.invoke(
        cli_app, ["calls", "runApp", "--project", "CliPoly", "--limit", "10"]
    )
    assert calls_ts.exit_code == 0, _combined_output(calls_ts)
    calls_ts_out = _combined_output(calls_ts)
    assert "Outbound Calls" in calls_ts_out
    assert "widget.render" in calls_ts_out
    assert "src/app.ts" in calls_ts_out

    calls_go = runner.invoke(
        cli_app, ["calls", "Start", "--project", "CliPoly", "--limit", "10"]
    )
    assert calls_go.exit_code == 0, _combined_output(calls_go)
    calls_go_out = _combined_output(calls_go)
    assert "Outbound Calls" in calls_go_out
    assert "fmt.Println" in calls_go_out
    assert "Inbound Calls" in calls_go_out
    assert "server.Start" in calls_go_out


# ---------------------------------------------------------------------------
# MCP: default deny, path scoping, redaction, and non-Python access
# ---------------------------------------------------------------------------


@pytest.fixture
def multi_mcp_env(tmp_path: Path, monkeypatch):
    data_dir = tmp_path / "poly_mcp_data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    monkeypatch.delenv(CLIENT_TOKEN_ENV_VAR, raising=False)

    root = tmp_path / "poly_mcp_project"
    root.mkdir()
    _build_mixed_project(root)

    data_dir.mkdir(parents=True, exist_ok=True)
    conn = get_rw_connection(data_dir / "dna.db")
    try:
        init_schema(conn)
        project = ProjectRepository.create_project(
            conn, "PolyMcpProject", root.as_posix()
        )
        IndexingPipeline.index_project(conn, project.id, root)
    finally:
        conn.close()

    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)
    try:
        yield {
            "data_dir": data_dir,
            "root": root,
            "project_id": project.id,
            "project_name": "PolyMcpProject",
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


async def _call_mcp(server, tool: str, args: Dict[str, Any]) -> Dict[str, Any]:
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
async def test_mcp_default_deny_for_non_python_tools(multi_mcp_env, monkeypatch):
    client = _create_client("poly-denied-client")
    _set_token(monkeypatch, client["token"])
    server = create_mcp_server()

    name = multi_mcp_env["project_name"]
    calls = [
        ("search_code", {"query": "multi_needle", "project": name}),
        ("search_symbols", {"query": "runApp", "project": name}),
        ("get_file_context", {"project": name, "rel_path": "src/app.ts"}),
        ("get_file_dependencies", {"project": name, "rel_path": "src/app.ts"}),
        ("get_file_context", {"project": name, "rel_path": "main.go"}),
        ("get_symbol_call_graph", {"symbol": "runApp", "project": name}),
    ]
    forbidden = [
        name,
        "src/app.ts",
        "src/helpers.ts",
        "main.go",
        "pkg/util/util.go",
        OPENAI_SECRET,
        client["token"],
    ]
    for tool, args in calls:
        response = await _call_mcp(server, tool, args)
        assert response == {"error": "Access denied.", "code": "ACCESS_DENIED"}
        _assert_no_leak(response, forbidden)

    logs = _audit_logs(multi_mcp_env["data_dir"])
    deny_actions = {log.action for log in logs if log.decision == "deny"}
    assert {"CODE_SEARCH", "SYMBOL_SEARCH", "FILE_CONTEXT"} <= deny_actions


@pytest.mark.anyio
async def test_mcp_non_python_path_scoping_and_redaction(multi_mcp_env, monkeypatch):
    data_dir = multi_mcp_env["data_dir"]
    name = multi_mcp_env["project_name"]
    project_id = multi_mcp_env["project_id"]
    server = create_mcp_server()

    # Scoped TS client: only src/** is allowed, and secrets must be redacted.
    ts_client = _create_client("poly-ts-scoped")
    for permission in ("CODE_SEARCH", "SYMBOL_SEARCH", "FILE_CONTEXT"):
        _create_grant(
            ts_client["client_id"],
            permission,
            project_id=project_id,
            path_pattern="src/**",
            redaction_policy="redact",
        )
    _set_token(monkeypatch, ts_client["token"])

    context = await _call_mcp(
        server,
        "get_file_context",
        {"project": name, "rel_path": "src/app.ts"},
    )
    assert context.get("error") is None
    assert context["rel_path"] == "src/app.ts"
    assert "MULTI_NEEDLE" in context["content"]
    assert OPENAI_SECRET not in json.dumps(context)
    assert {symbol["name"] for symbol in context["symbols"]} >= {"Widget", "runApp"}

    deps = await _call_mcp(
        server,
        "get_file_dependencies",
        {"project": name, "rel_path": "src/app.ts"},
    )
    assert deps.get("error") is None
    assert {dep["rel_path"] for dep in deps["internal"]} == {"src/helpers.ts"}
    assert any(imp["module"] == "react" for imp in deps["external"])

    call_graph = await _call_mcp(
        server,
        "get_symbol_call_graph",
        {"symbol": "runApp", "project": name},
    )
    assert call_graph.get("error") is None
    assert {call["callee_name"] for call in call_graph["outbound"]} >= {
        "widget.render",
    }

    secret_search = await _call_mcp(
        server,
        "search_code",
        {"query": "SECRET_LINE", "project": name},
    )
    assert secret_search["count"] >= 1
    assert OPENAI_SECRET not in json.dumps(secret_search)

    restricted_search = await _call_mcp(
        server,
        "search_code",
        {"query": "restricted_needle", "project": name},
    )
    assert restricted_search["count"] == 0
    assert restricted_search["results"] == []

    restricted_context = await _call_mcp(
        server,
        "get_file_context",
        {"project": name, "rel_path": "tests/restricted.ts"},
    )
    assert restricted_context == {"error": "Access denied.", "code": "ACCESS_DENIED"}
    assert "restricted_needle" not in json.dumps(restricted_context)
    assert "tests/restricted.ts" not in json.dumps(restricted_context)

    # Out-of-scope Go file is also denied for the src/** client.
    denied_go = await _call_mcp(
        server,
        "get_file_context",
        {"project": name, "rel_path": "main.go"},
    )
    assert denied_go == {"error": "Access denied.", "code": "ACCESS_DENIED"}

    # Project-wide Go client can use all non-Python tools with redaction.
    go_client = _create_client("poly-go-allowed")
    for permission in ("CODE_SEARCH", "SYMBOL_SEARCH", "FILE_CONTEXT"):
        _create_grant(
            go_client["client_id"],
            permission,
            project_id=project_id,
            redaction_policy="redact",
        )
    _set_token(monkeypatch, go_client["token"])

    go_context = await _call_mcp(
        server,
        "get_file_context",
        {"project": name, "rel_path": "main.go"},
    )
    assert go_context.get("error") is None
    assert "func (s *Server) Start()" in go_context["content"]
    assert OPENAI_SECRET not in json.dumps(go_context)
    assert {symbol["name"] for symbol in go_context["symbols"]} >= {
        "Server",
        "Start",
        "main",
    }

    go_deps = await _call_mcp(
        server,
        "get_file_dependencies",
        {"project": name, "rel_path": "main.go"},
    )
    assert go_deps.get("error") is None
    assert {dep["rel_path"] for dep in go_deps["internal"]} == {
        "pkg/util/util.go"
    }
    assert any(imp["module"] == "fmt" for imp in go_deps["external"])

    go_calls = await _call_mcp(
        server,
        "get_symbol_call_graph",
        {"symbol": "Server.Start", "project": name},
    )
    assert go_calls.get("error") is None
    assert {call["callee_name"] for call in go_calls["outbound"]} >= {
        "fmt.Println",
        "util.Do",
    }

    go_secret_search = await _call_mcp(
        server,
        "search_code",
        {"query": "goSecret", "project": name},
    )
    assert go_secret_search["count"] >= 1
    assert OPENAI_SECRET not in json.dumps(go_secret_search)

    # Audit logs must record allowed non-Python access without leaking secrets.
    logs = _audit_logs(data_dir)
    rendered_logs = repr(logs)
    assert OPENAI_SECRET not in rendered_logs
    assert any(
        log.decision == "allow" and log.target_path == "main.go" for log in logs
    )
