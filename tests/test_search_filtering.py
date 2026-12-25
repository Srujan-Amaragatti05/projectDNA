"""Finding E tests: deterministic, bounded, exclusion-aware search filtering."""

import json
from contextlib import contextmanager
from pathlib import Path

import pytest
from typer.testing import CliRunner

from projectdna.cli import app
from projectdna.db.connection import get_rw_connection
from projectdna.db.repository import (
    MAX_FILTER_SCAN_ROWS,
    IndexRepository,
    ProjectRepository,
)
from projectdna.db.schema import init_schema
from projectdna.indexer.exclusions import is_indexed_entry_allowed
from projectdna.mcp.server import create_mcp_server
from projectdna.models import ParsedFile, SymbolRecord
from projectdna.security import Permission, create_client, create_grant
from projectdna.service.daemon import ProjectDNAService

runner = CliRunner()
MCP_SEARCH_TEST_TOKEN = "mcp-search-filtering-token"


@contextmanager
def _authorized_mcp_service(data_dir: Path, monkeypatch):
    """Authorize a test client for search permissions and start the audit service."""
    conn = get_rw_connection(data_dir / "dna.db")
    client = create_client(conn, "mcp-search-filtering-client", token=MCP_SEARCH_TEST_TOKEN)
    create_grant(
        conn, client_id=client.client_id, permission=Permission.CODE_SEARCH
    )
    create_grant(
        conn, client_id=client.client_id, permission=Permission.SYMBOL_SEARCH
    )
    conn.close()
    monkeypatch.setenv("PROJECTDNA_CLIENT_TOKEN", MCP_SEARCH_TEST_TOKEN)
    service = ProjectDNAService(data_dir=data_dir)
    service.start(reconcile_on_start=False)
    try:
        yield service
    finally:
        service.stop()


def _parsed_file(root: Path, rel_path: str, symbol_name: str) -> ParsedFile:
    content = (
        f"def {symbol_name}():\n"
        '    """sharedmarker searchable content."""\n'
        "    return 1\n"
    )
    return ParsedFile(
        rel_path=rel_path,
        abs_path=(root / rel_path).as_posix(),
        mtime=1.0,
        size=len(content.encode("utf-8")),
        sha256="0" * 64,
        content=content,
        symbols=[
            SymbolRecord(
                id=None,
                file_id=0,
                name=symbol_name,
                kind="function",
                start_line=1,
                end_line=3,
                docstring="sharedmarker docstring",
            )
        ],
        imports=[],
        has_syntax_error=False,
        error_message=None,
    )


def _seed_corpus(
    tmp_path: Path,
    monkeypatch,
    *,
    excluded_count: int,
    valid_count: int,
    name: str = "SearchFilterProj",
):
    """Create a project whose excluded rows have lower ids than valid rows."""
    data_dir = tmp_path / "data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    root = tmp_path / "proj"
    root.mkdir(parents=True, exist_ok=True)

    db_path = data_dir / "dna.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = get_rw_connection(db_path)
    init_schema(conn)
    proj = ProjectRepository.create_project(conn, name, root.as_posix())
    canonical_root = Path(proj.root_path)

    for i in range(excluded_count):
        rel = f".git/excluded_{i:04d}.py"
        IndexRepository.upsert_indexed_file(
            conn, proj.id, _parsed_file(canonical_root, rel, f"sharedsymbol_excluded_{i:04d}")
        )
    for i in range(valid_count):
        rel = f"pkg/valid_{i:04d}.py"
        IndexRepository.upsert_indexed_file(
            conn, proj.id, _parsed_file(canonical_root, rel, f"sharedsymbol_valid_{i:04d}")
        )
    return conn, proj, canonical_root, data_dir


def _seed_ceiling_corpus(
    tmp_path: Path,
    monkeypatch,
    *,
    excluded_count: int,
    valid_count: int = 1,
    name: str = "CeilingProj",
):
    """Bulk-insert an excluded prefix plus trailing valid rows (fast path)."""
    data_dir = tmp_path / "data"
    monkeypatch.setenv("PROJECTDNA_DATA_DIR", str(data_dir))
    root = tmp_path / "proj"
    root.mkdir(parents=True, exist_ok=True)

    db_path = data_dir / "dna.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = get_rw_connection(db_path)
    init_schema(conn)
    proj = ProjectRepository.create_project(conn, name, root.as_posix())
    canonical_root = Path(proj.root_path)

    rows = []
    contents = []
    symbols = []
    for i in range(excluded_count):
        rel = f".git/excluded_{i:04d}.py"
        rows.append(
            (
                proj.id,
                rel,
                (canonical_root / rel).as_posix(),
                1.0,
                10,
                "0" * 64,
                0,
                None,
            )
        )
        contents.append((rel, f"def sharedsymbol_excluded_{i:04d}(): sharedmarker"))
        symbols.append((rel, f"sharedsymbol_excluded_{i:04d}"))
    for i in range(valid_count):
        rel = f"pkg/valid_{i:04d}.py"
        rows.append(
            (
                proj.id,
                rel,
                (canonical_root / rel).as_posix(),
                1.0,
                10,
                "0" * 64,
                0,
                None,
            )
        )
        contents.append((rel, f"def sharedsymbol_valid_{i:04d}(): sharedmarker"))
        symbols.append((rel, f"sharedsymbol_valid_{i:04d}"))

    cur = conn.cursor()
    cur.execute("BEGIN IMMEDIATE;")
    try:
        cur.executemany(
            """
            INSERT INTO files (
                project_id, rel_path, abs_path, mtime, size, sha256,
                last_indexed_at, has_syntax_error, error_message
            ) VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, ?, ?)
            """,
            rows,
        )
        cur.execute("SELECT id, rel_path FROM files WHERE project_id = ? ORDER BY id ASC", (proj.id,))
        id_by_rel = {r["rel_path"]: r["id"] for r in cur.fetchall()}

        cur.executemany(
            "INSERT INTO code_fts (file_id, content) VALUES (?, ?)",
            [(id_by_rel[rel], text) for rel, text in contents],
        )
        for rel, symbol_name in symbols:
            cur.execute(
                """
                INSERT INTO symbols (file_id, name, kind, parent_symbol, start_line, end_line, docstring)
                VALUES (?, ?, 'function', NULL, 1, 3, 'sharedmarker docstring')
                """,
                (id_by_rel[rel], symbol_name),
            )
            symbol_id = cur.lastrowid
            cur.execute(
                """
                INSERT INTO symbol_fts (symbol_id, file_id, name, kind, docstring)
                VALUES (?, ?, ?, 'function', 'sharedmarker docstring')
                """,
                (symbol_id, id_by_rel[rel], symbol_name),
            )
        cur.execute("COMMIT;")
    except Exception:
        cur.execute("ROLLBACK;")
        raise

    return conn, proj, canonical_root, data_dir


def _extract_mcp_dict(result) -> dict:
    if hasattr(result, "content") and result.content:
        first = result.content[0]
        if hasattr(first, "text"):
            return json.loads(first.text)
    if isinstance(result, dict):
        return result
    raise ValueError(f"Could not extract dict from MCP result: {result}")


def test_search_code_skips_25_excluded_before_valid(tmp_path: Path, monkeypatch):
    conn, proj, root, _ = _seed_corpus(
        tmp_path, monkeypatch, excluded_count=25, valid_count=1
    )
    try:
        results = IndexRepository.search_code(conn, "sharedmarker", limit=10)
        assert len(results) == 1
        assert results[0]["rel_path"] == "pkg/valid_0000.py"
        assert is_indexed_entry_allowed(
            results[0]["abs_path"], results[0]["rel_path"], results[0]["root_path"]
        )

        filtered, truncated = IndexRepository.search_code_filtered(
            conn, "sharedmarker", limit=10
        )
        assert len(filtered) == 1
        assert truncated is False
    finally:
        conn.close()


def test_search_code_returns_three_valid_after_10_excluded(tmp_path: Path, monkeypatch):
    conn, proj, root, _ = _seed_corpus(
        tmp_path, monkeypatch, excluded_count=10, valid_count=3
    )
    try:
        results = IndexRepository.search_code(conn, "sharedmarker", limit=3)
        assert len(results) <= 3
        assert [r["rel_path"] for r in results] == [
            "pkg/valid_0000.py",
            "pkg/valid_0001.py",
            "pkg/valid_0002.py",
        ]
        for row in results:
            assert is_indexed_entry_allowed(
                row["abs_path"], row["rel_path"], row["root_path"]
            )

        # Requesting fewer than available valid rows returns at most the limit.
        limited = IndexRepository.search_code(conn, "sharedmarker", limit=2)
        assert len(limited) == 2
    finally:
        conn.close()


def test_search_symbols_skips_excluded_prefix(tmp_path: Path, monkeypatch):
    conn, proj, root, _ = _seed_corpus(
        tmp_path, monkeypatch, excluded_count=10, valid_count=3
    )
    try:
        symbols = IndexRepository.search_symbols(conn, "sharedsymbol", limit=2)
        assert len(symbols) == 2
        assert [s["name"] for s in symbols] == [
            "sharedsymbol_valid_0000",
            "sharedsymbol_valid_0001",
        ]
        for sym in symbols:
            assert is_indexed_entry_allowed(
                sym["abs_path"], sym["rel_path"], sym["root_path"]
            )
    finally:
        conn.close()


def test_search_scan_ceiling_enforced_for_code_and_symbols(tmp_path: Path, monkeypatch):
    assert MAX_FILTER_SCAN_ROWS == 500
    conn, proj, root, _ = _seed_ceiling_corpus(
        tmp_path, monkeypatch, excluded_count=MAX_FILTER_SCAN_ROWS, valid_count=1
    )
    try:
        # The valid row sits beyond the hard scan ceiling and must not be reached.
        code_results, code_truncated = IndexRepository.search_code_filtered(
            conn, "sharedmarker", limit=5
        )
        assert code_results == []
        assert code_truncated is True
        assert IndexRepository.search_code(conn, "sharedmarker", limit=5) == []

        sym_results, sym_truncated = IndexRepository.search_symbols_filtered(
            conn, "sharedsymbol", limit=5
        )
        assert sym_results == []
        assert sym_truncated is True
        assert IndexRepository.search_symbols(conn, "sharedsymbol", limit=5) == []
    finally:
        conn.close()


def test_search_scan_ceiling_boundary_fills_result_within_ceiling(
    tmp_path: Path, monkeypatch
):
    conn, proj, root, _ = _seed_ceiling_corpus(
        tmp_path,
        monkeypatch,
        excluded_count=MAX_FILTER_SCAN_ROWS - 1,
        valid_count=1,
    )
    try:
        results, truncated = IndexRepository.search_code_filtered(
            conn, "sharedmarker", limit=1
        )
        assert [r["rel_path"] for r in results] == ["pkg/valid_0000.py"]
        assert truncated is False
    finally:
        conn.close()


@pytest.mark.anyio
async def test_mcp_search_code_skips_excluded_prefix(tmp_path: Path, monkeypatch):
    conn, proj, root, data_dir = _seed_corpus(
        tmp_path, monkeypatch, excluded_count=25, valid_count=2
    )
    conn.close()

    with _authorized_mcp_service(data_dir, monkeypatch):
        server = create_mcp_server()
        raw = await server.call_tool("search_code", {"query": "sharedmarker", "limit": 5})
        data = _extract_mcp_dict(raw)
        assert data["count"] == 2
        assert data["truncated"] is False
        rel_paths = [r["rel_path"] for r in data["results"]]
        assert rel_paths == ["pkg/valid_0000.py", "pkg/valid_0001.py"]
        assert all(not rel.startswith(".git/") for rel in rel_paths)


@pytest.mark.anyio
async def test_mcp_search_symbols_skips_excluded_prefix(tmp_path: Path, monkeypatch):
    conn, proj, root, data_dir = _seed_corpus(
        tmp_path, monkeypatch, excluded_count=10, valid_count=3
    )
    conn.close()

    with _authorized_mcp_service(data_dir, monkeypatch):
        server = create_mcp_server()
        raw = await server.call_tool("search_symbols", {"query": "sharedsymbol", "limit": 5})
        data = _extract_mcp_dict(raw)
        assert data["count"] == 3
        assert data["truncated"] is False
        names = [s["name"] for s in data["symbols"]]
        assert names == [
            "sharedsymbol_valid_0000",
            "sharedsymbol_valid_0001",
            "sharedsymbol_valid_0002",
        ]


@pytest.mark.anyio
async def test_mcp_search_reports_truncation_at_scan_ceiling(tmp_path: Path, monkeypatch):
    conn, proj, root, data_dir = _seed_ceiling_corpus(
        tmp_path, monkeypatch, excluded_count=MAX_FILTER_SCAN_ROWS, valid_count=1
    )
    conn.close()

    with _authorized_mcp_service(data_dir, monkeypatch):
        server = create_mcp_server()
        raw_code = await server.call_tool("search_code", {"query": "sharedmarker", "limit": 5})
        code_data = _extract_mcp_dict(raw_code)
        assert code_data["count"] == 0
        assert code_data["results"] == []
        assert code_data["truncated"] is True

        raw_sym = await server.call_tool("search_symbols", {"query": "sharedsymbol", "limit": 5})
        sym_data = _extract_mcp_dict(raw_sym)
        assert sym_data["count"] == 0
        assert sym_data["symbols"] == []
        assert sym_data["truncated"] is True


def test_cli_search_skips_excluded_prefix(tmp_path: Path, monkeypatch):
    conn, proj, root, _ = _seed_corpus(
        tmp_path, monkeypatch, excluded_count=10, valid_count=3
    )
    conn.close()

    result = runner.invoke(app, ["search", "sharedmarker", "--limit", "2"])
    assert result.exit_code == 0
    assert "pkg/valid_0000.py" in result.stdout
    assert "pkg/valid_0001.py" in result.stdout
    assert "pkg/valid_0002.py" not in result.stdout
    assert "excluded_" not in result.stdout
    assert "scan limit" not in " ".join(result.stdout.split())


def test_cli_search_reports_scan_truncation(tmp_path: Path, monkeypatch):
    conn, proj, root, _ = _seed_ceiling_corpus(
        tmp_path, monkeypatch, excluded_count=MAX_FILTER_SCAN_ROWS, valid_count=1
    )
    conn.close()

    result = runner.invoke(app, ["search", "sharedmarker", "--limit", "5"])
    assert result.exit_code == 0
    normalized = " ".join(result.stdout.split())
    assert "scan limit was reached" in normalized
    assert "pkg/valid_0000.py" not in result.stdout
