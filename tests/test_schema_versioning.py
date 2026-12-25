"""Tests for Phase 1 CEA schema versioning and single-writer migration rules."""

import sqlite3
from pathlib import Path

import pytest

from projectdna.db import schema
from projectdna.db.connection import get_ro_connection, get_rw_connection
from projectdna.db.migration import DatabaseCorruptedError
from projectdna.db.repository import IndexRepository, ProjectRepository
from projectdna.db.schema import (
    CURRENT_SCHEMA_VERSION,
    SCHEMA_STATEMENTS,
    Migration,
    SchemaMigrationError,
    SchemaVersionError,
    UnsupportedSchemaVersionError,
    get_schema_version,
    init_schema,
)
from projectdna.models import ParsedFile, SymbolRecord


def test_fresh_database_initialization_sets_current_schema_version(tmp_path: Path):
    db_file = tmp_path / "fresh.db"
    conn = get_rw_connection(db_file)
    try:
        assert get_schema_version(conn) == schema.SCHEMA_VERSION_UNVERSIONED
        init_schema(conn)
        assert get_schema_version(conn) == CURRENT_SCHEMA_VERSION

        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert {
            "projects",
            "files",
            "symbols",
            "imports",
            "calls",
            "clients",
            "grants",
            "audit_logs",
        } <= tables
    finally:
        conn.close()


def test_reinitializing_current_schema_is_idempotent_noop(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "idempotent.db"
    conn = get_rw_connection(db_file)
    try:
        init_schema(conn)
        ProjectRepository.create_project(conn, "Existing", (tmp_path / "root").as_posix())

        def _unexpected_migration(*args, **kwargs):
            raise AssertionError("current schema must not re-run migrations")

        monkeypatch.setattr(
            schema,
            "MIGRATIONS",
            (Migration(version=1, description="unexpected", apply=_unexpected_migration),),
        )
        init_schema(conn)

        assert get_schema_version(conn) == CURRENT_SCHEMA_VERSION
        assert [p.name for p in ProjectRepository.list_projects(conn)] == ["Existing"]
    finally:
        conn.close()


def test_legacy_unversioned_database_upgrade_preserves_data_and_fts(tmp_path: Path):
    db_file = tmp_path / "legacy_phase0.db"
    proj_root = tmp_path / "legacy_project"
    proj_root.mkdir()

    conn = get_rw_connection(db_file)
    try:
        # Simulate an existing Phase 0 database: full schema/data, but no version stamp.
        for statement in SCHEMA_STATEMENTS:
            conn.execute(statement)
        assert get_schema_version(conn) == 0

        proj = ProjectRepository.create_project(conn, "LegacyProject", proj_root.as_posix())
        parsed = ParsedFile(
            rel_path="legacy_mod.py",
            abs_path=str(proj_root / "legacy_mod.py"),
            mtime=1.0,
            size=64,
            sha256="legacy-hash",
            content="class LegacySymbol:\n    legacytoken = 1\n",
            symbols=[
                SymbolRecord(
                    id=None,
                    file_id=0,
                    name="LegacySymbol",
                    kind="class",
                    start_line=1,
                    end_line=2,
                )
            ],
        )
        IndexRepository.upsert_indexed_file(conn, proj.id, parsed)
        assert len(IndexRepository.search_code(conn, "legacytoken")) == 1
        assert len(IndexRepository.search_symbols(conn, "LegacySymbol")) == 1

        init_schema(conn)

        assert get_schema_version(conn) == CURRENT_SCHEMA_VERSION
        projects = ProjectRepository.list_projects(conn)
        assert [p.name for p in projects] == ["LegacyProject"]
        files = IndexRepository.get_files_by_project(conn, proj.id)
        assert "legacy_mod.py" in files
        symbols = IndexRepository.get_symbols_by_file_id(conn, files["legacy_mod.py"].id)
        assert [s["name"] for s in symbols] == ["LegacySymbol"]
        assert len(IndexRepository.search_code(conn, "legacytoken")) == 1
        assert len(IndexRepository.search_symbols(conn, "LegacySymbol")) == 1
    finally:
        conn.close()

    ro_conn = get_ro_connection(db_file)
    try:
        assert get_schema_version(ro_conn) == CURRENT_SCHEMA_VERSION
        assert ProjectRepository.list_projects(ro_conn)[0].name == "LegacyProject"
    finally:
        ro_conn.close()


def test_v1_database_upgrade_to_current_preserves_data_and_fts(tmp_path: Path):
    db_file = tmp_path / "version_1.db"
    proj_root = tmp_path / "v1_project"
    proj_root.mkdir()

    conn = get_rw_connection(db_file)
    try:
        # Simulate a Phase 1 database at user_version=1 with indexed data.
        for statement in schema.SCHEMA_STATEMENTS:
            conn.execute(statement)
        conn.execute("PRAGMA user_version = 1")
        assert get_schema_version(conn) == 1

        proj = ProjectRepository.create_project(conn, "V1Project", proj_root.as_posix())
        parsed = ParsedFile(
            rel_path="v1_mod.py",
            abs_path=str(proj_root / "v1_mod.py"),
            mtime=1.0,
            size=72,
            sha256="v1-hash",
            content="class V1Symbol:\n    v1uniquetoken = 1\n",
            symbols=[
                SymbolRecord(
                    id=None,
                    file_id=0,
                    name="V1Symbol",
                    kind="class",
                    start_line=1,
                    end_line=2,
                )
            ],
        )
        IndexRepository.upsert_indexed_file(conn, proj.id, parsed)
        assert len(IndexRepository.search_code(conn, "v1uniquetoken")) == 1
        assert len(IndexRepository.search_symbols(conn, "V1Symbol")) == 1

        init_schema(conn)

        assert CURRENT_SCHEMA_VERSION == 3
        assert get_schema_version(conn) == 3
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert {"calls", "clients", "grants", "audit_logs"} <= tables

        projects = ProjectRepository.list_projects(conn)
        assert [p.name for p in projects] == ["V1Project"]
        files = IndexRepository.get_files_by_project(conn, proj.id)
        assert "v1_mod.py" in files
        symbols = IndexRepository.get_symbols_by_file_id(conn, files["v1_mod.py"].id)
        assert [s["name"] for s in symbols] == ["V1Symbol"]
        assert len(IndexRepository.search_code(conn, "v1uniquetoken")) == 1
        assert len(IndexRepository.search_symbols(conn, "V1Symbol")) == 1
    finally:
        conn.close()

    ro_conn = get_ro_connection(db_file)
    try:
        assert get_schema_version(ro_conn) == 3
        assert ProjectRepository.list_projects(ro_conn)[0].name == "V1Project"
    finally:
        ro_conn.close()


def test_future_schema_version_fails_closed_for_writer_and_read_only(tmp_path: Path):
    db_file = tmp_path / "future.db"
    conn = get_rw_connection(db_file)
    init_schema(conn)
    conn.close()

    future_version = CURRENT_SCHEMA_VERSION + 1
    raw = sqlite3.connect(db_file)
    raw.execute(f"PRAGMA user_version = {future_version}")
    raw.commit()
    raw.close()

    with pytest.raises(UnsupportedSchemaVersionError, match="newer"):
        get_rw_connection(db_file)
    with pytest.raises(UnsupportedSchemaVersionError, match="newer"):
        get_ro_connection(db_file)

    raw = sqlite3.connect(db_file, isolation_level=None)
    try:
        with pytest.raises(UnsupportedSchemaVersionError, match="newer"):
            init_schema(raw)
        assert get_schema_version(raw) == future_version
    finally:
        raw.close()


def test_failed_migration_rolls_back_all_schema_and_version_changes(
    tmp_path: Path, monkeypatch
):
    db_file = tmp_path / "rollback.db"
    conn = get_rw_connection(db_file)
    try:
        def _initialize_project_schema(c: sqlite3.Connection) -> None:
            schema._migration_001_initial_schema(c)

        def _failing_second_migration(c: sqlite3.Connection) -> None:
            c.execute("CREATE TABLE partial_fail (id INTEGER PRIMARY KEY);")
            raise RuntimeError("simulated migration failure")

        monkeypatch.setattr(schema, "CURRENT_SCHEMA_VERSION", 2)
        monkeypatch.setattr(
            schema,
            "MIGRATIONS",
            (
                Migration(version=1, description="first", apply=_initialize_project_schema),
                Migration(version=2, description="failing", apply=_failing_second_migration),
            ),
        )

        with pytest.raises(SchemaMigrationError, match="rolled back"):
            init_schema(conn)

        assert get_schema_version(conn) == 0
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert "projects" not in tables
        assert "partial_fail" not in tables
    finally:
        conn.close()


def test_failed_v2_migration_rolls_back_and_preserves_v1_data(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "failed_v2.db"
    conn = get_rw_connection(db_file)
    try:
        for statement in schema.SCHEMA_STATEMENTS:
            conn.execute(statement)
        conn.execute("PRAGMA user_version = 1")
        ProjectRepository.create_project(
            conn, "PreservedV1", (tmp_path / "preserved_root").as_posix()
        )

        def _failing_v2(c: sqlite3.Connection) -> None:
            c.execute("CREATE TABLE partial_v2 (id INTEGER PRIMARY KEY);")
            raise RuntimeError("simulated v2 migration failure")

        monkeypatch.setattr(schema, "CURRENT_SCHEMA_VERSION", 2)
        monkeypatch.setattr(
            schema,
            "MIGRATIONS",
            (
                schema.MIGRATIONS[0],
                Migration(version=2, description="failing v2", apply=_failing_v2),
            ),
        )

        with pytest.raises(SchemaMigrationError, match="rolled back"):
            init_schema(conn)

        assert get_schema_version(conn) == 1
        assert [p.name for p in ProjectRepository.list_projects(conn)] == ["PreservedV1"]
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert "partial_v2" not in tables
        assert "clients" not in tables
        assert "grants" not in tables
        assert "audit_logs" not in tables
    finally:
        conn.close()


def test_read_only_connection_never_migrates_or_creates_tables(tmp_path: Path):
    db_file = tmp_path / "unversioned_readonly.db"
    raw = sqlite3.connect(db_file)
    raw.execute("CREATE TABLE legacy_only (id INTEGER PRIMARY KEY)")
    raw.commit()
    raw.close()

    with pytest.raises(SchemaVersionError, match="Read-only connections cannot migrate"):
        get_ro_connection(db_file)

    raw = sqlite3.connect(db_file)
    try:
        assert raw.execute("PRAGMA user_version").fetchone()[0] == 0
        tables = {
            row[0]
            for row in raw.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert tables == {"legacy_only"}
    finally:
        raw.close()


def test_corrupt_database_fails_closed_without_fallback(tmp_path: Path):
    db_file = tmp_path / "corrupt.db"
    original = b"CORRUPTED_NOT_A_VALID_SQLITE_DATABASE"
    db_file.write_bytes(original)

    with pytest.raises(DatabaseCorruptedError):
        get_rw_connection(db_file)
    with pytest.raises(DatabaseCorruptedError):
        get_ro_connection(db_file)
    assert db_file.read_bytes() == original
