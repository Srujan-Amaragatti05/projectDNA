"""Versioned database schema definition, migrations, and initialization for ProjectDNA."""

from dataclasses import dataclass
import sqlite3
from typing import Callable, List, Optional, Sequence, Tuple

# Schema versioning uses SQLite's built-in PRAGMA user_version field because it is
# atomic with transactions, requires no extra table, and is readable without
# creating schema objects. Version 0 denotes an unversioned/fresh Phase 0 database.
SCHEMA_VERSION_UNVERSIONED = 0
CURRENT_SCHEMA_VERSION = 1

SCHEMA_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS projects (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        root_path TEXT NOT NULL UNIQUE,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_scanned_at TIMESTAMP,
        status TEXT NOT NULL DEFAULT 'active'
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS files (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        rel_path TEXT NOT NULL,
        abs_path TEXT NOT NULL,
        mtime REAL NOT NULL,
        size INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        last_indexed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        has_syntax_error INTEGER DEFAULT 0,
        error_message TEXT,
        CONSTRAINT uq_project_rel_path UNIQUE (project_id, rel_path)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS symbols (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        parent_symbol TEXT,
        start_line INTEGER NOT NULL,
        end_line INTEGER NOT NULL,
        docstring TEXT
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS imports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        file_id INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
        module TEXT NOT NULL,
        name TEXT,
        alias TEXT,
        is_from INTEGER DEFAULT 0
    );
    """,
    """
    CREATE VIRTUAL TABLE IF NOT EXISTS code_fts USING fts5(
        file_id UNINDEXED,
        content,
        tokenize = 'porter unicode61'
    );
    """,
    """
    CREATE VIRTUAL TABLE IF NOT EXISTS symbol_fts USING fts5(
        symbol_id UNINDEXED,
        file_id UNINDEXED,
        name,
        kind,
        docstring,
        tokenize = 'porter unicode61'
    );
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_files_project ON files(project_id);
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_symbols_file ON symbols(file_id);
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_symbols_name ON symbols(name);
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_imports_file ON imports(file_id);
    """,
]


class SchemaVersionError(Exception):
    """Raised when a database schema version is invalid or incompatible."""


class UnsupportedSchemaVersionError(SchemaVersionError):
    """Raised when a database schema is newer than the supported version."""


class SchemaMigrationError(SchemaVersionError):
    """Raised when applying a schema migration fails."""


@dataclass(frozen=True)
class Migration:
    """One ordered, transactional schema migration."""

    version: int
    description: str
    apply: Callable[[sqlite3.Connection], None]


def _migration_001_initial_schema(conn: sqlite3.Connection) -> None:
    """Create the initial schema. Safe on both fresh and pre-versioned Phase 0 DBs."""
    for statement in SCHEMA_STATEMENTS:
        conn.execute(statement)


# Ordered registry of schema migrations. Each migration must bump version by one
# and must execute only inside the transaction opened by init_schema().
MIGRATIONS: Tuple[Migration, ...] = (
    Migration(
        version=1,
        description="Initial ProjectDNA schema",
        apply=_migration_001_initial_schema,
    ),
)


def get_schema_version(conn: sqlite3.Connection) -> int:
    """Read the database schema version from PRAGMA user_version."""
    try:
        row = conn.execute("PRAGMA user_version").fetchone()
    except sqlite3.Error as exc:
        raise SchemaVersionError(
            f"Unable to read database schema version; database may be corrupted: {exc}"
        ) from exc

    version = int(row[0]) if row is not None else SCHEMA_VERSION_UNVERSIONED
    if version < SCHEMA_VERSION_UNVERSIONED:
        raise SchemaVersionError(
            f"Database has an invalid negative schema version ({version}); the database may be corrupted."
        )
    return version


def _future_schema_message(version: int) -> str:
    return (
        f"Database schema version {version} is newer than the supported version "
        f"{CURRENT_SCHEMA_VERSION}; refusing to open or modify this database. "
        f"Upgrade ProjectDNA to a version that supports schema version {version}."
    )


def _validated_migrations(migrations: Sequence[Migration]) -> List[Migration]:
    """Validate that the migration registry is contiguous and reaches CURRENT_SCHEMA_VERSION."""
    validated: List[Migration] = []
    expected_version = 1
    for migration in migrations:
        if migration.version != expected_version:
            raise SchemaMigrationError(
                "Invalid schema migration registry: expected migration version "
                f"{expected_version}, found {migration.version}."
            )
        if not callable(migration.apply):
            raise SchemaMigrationError(
                f"Invalid schema migration registry: migration {migration.version} is not callable."
            )
        validated.append(migration)
        expected_version += 1

    latest_version = expected_version - 1
    if latest_version != CURRENT_SCHEMA_VERSION:
        raise SchemaMigrationError(
            "Invalid schema migration registry: latest migration version "
            f"{latest_version} does not match CURRENT_SCHEMA_VERSION {CURRENT_SCHEMA_VERSION}."
        )
    return validated


def _pending_migrations(current_version: int) -> List[Migration]:
    migrations = _validated_migrations(MIGRATIONS)
    return [migration for migration in migrations if migration.version > current_version]


def validate_read_only_schema(conn: sqlite3.Connection) -> int:
    """
    Verify a read-only connection can safely read the database schema.

    Never applies migrations or mutates the database. Older or newer schema
    versions fail closed with an explicit error.
    """
    version = get_schema_version(conn)
    if version > CURRENT_SCHEMA_VERSION:
        raise UnsupportedSchemaVersionError(_future_schema_message(version))
    if version != CURRENT_SCHEMA_VERSION:
        raise SchemaVersionError(
            f"Database schema version {version} is not compatible with the supported version "
            f"{CURRENT_SCHEMA_VERSION}. Read-only connections cannot migrate the database; "
            "start the ProjectDNA writer service or initialize the database with a writable "
            "connection first."
        )
    return version


def validate_writer_schema_version(conn: sqlite3.Connection) -> int:
    """
    Fail closed if a writer connection sees a future schema or invalid version.

    Older schema versions are allowed here so init_schema() can migrate them.
    """
    version = get_schema_version(conn)
    if version > CURRENT_SCHEMA_VERSION:
        raise UnsupportedSchemaVersionError(_future_schema_message(version))
    return version


def init_schema(conn: sqlite3.Connection) -> None:
    """
    Initialize or migrate the database schema to CURRENT_SCHEMA_VERSION.

    Must only be called by the background service writer or explicit writable
    database initialization. Fresh and pre-versioned (version 0) databases run
    the initial migration; databases already at CURRENT_SCHEMA_VERSION are a
    no-op. Future schemas fail closed without modification. All pending
    migrations and the version stamp commit atomically, or roll back together.
    """
    version = validate_writer_schema_version(conn)
    if version == CURRENT_SCHEMA_VERSION:
        return

    pending = _pending_migrations(version)
    cursor = conn.cursor()
    try:
        cursor.execute("BEGIN IMMEDIATE;")
    except sqlite3.Error as exc:
        raise SchemaMigrationError(
            f"Failed to start schema migration transaction from version {version}: {exc}"
        ) from exc

    active_migration: Optional[Migration] = None
    try:
        for migration in pending:
            active_migration = migration
            migration.apply(conn)
        cursor.execute(f"PRAGMA user_version = {int(CURRENT_SCHEMA_VERSION)};")
        cursor.execute("COMMIT;")
    except BaseException as exc:
        try:
            cursor.execute("ROLLBACK;")
        except sqlite3.Error:
            pass
        if not isinstance(exc, Exception):
            raise
        if active_migration is None:
            raise SchemaMigrationError(
                f"Failed to migrate database schema from version {version}: {exc}. "
                "All changes were rolled back."
            ) from exc
        raise SchemaMigrationError(
            f"Failed to apply schema migration {active_migration.version} "
            f"({active_migration.description}): {exc}. All changes were rolled back."
        ) from exc
