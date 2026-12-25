"""Repository for ProjectDNA database operations."""

import sqlite3
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Tuple, Any, Callable

from projectdna.models import (
    ProjectRecord,
    FileRecord,
    SymbolRecord,
    ImportRecord,
    ParsedFile,
)

# Hard ceiling on the number of raw index rows scanned while filtering out
# stale or disallowed entries. Guarantees bounded work even when a large
# prefix of the index is excluded or deleted on disk.
MAX_FILTER_SCAN_ROWS = 500

# Bounded ceilings for dependency and call-graph queries.
MAX_GRAPH_LIMIT = 200
MAX_GRAPH_SCAN_ROWS = 500

# Number of rows fetched per SQL batch during bounded filtering.
_FILTER_BATCH_SIZE = 50


def normalize_path(path: str) -> str:
    """Normalize path to canonical forward-slash format."""
    return Path(path).resolve().as_posix()


def _escape_like(value: str) -> str:
    """Escape SQLite LIKE wildcard characters using a backslash escape."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _bounded_graph_limit(limit: int, maximum: int = MAX_GRAPH_LIMIT) -> int:
    """Clamp a caller-supplied limit into a safe positive range."""
    try:
        value = int(limit)
    except (TypeError, ValueError):
        value = 1
    return max(1, min(value, maximum))


def _import_candidate_rel_paths(
    rel_path: str,
    module: str,
    name: Optional[str],
    is_from: bool,
) -> List[str]:
    """Return candidate project-relative files for one Python import.

    Absolute imports are resolved from the project root. Relative imports are
    resolved against the importing file's package directory, preserving the
    leading-dot depth stored by the AST parser. For ``from pkg import item``
    a submodule ``pkg/item.py`` is preferred over ``pkg/__init__.py``.
    """
    raw_module = (module or "").strip()
    if not raw_module and not is_from:
        return []

    if raw_module.startswith("."):
        level = len(raw_module) - len(raw_module.lstrip("."))
        rest = raw_module[level:]
        module_parts = [part for part in rest.split(".") if part]
        parent_parts = list(PurePosixPath(rel_path.replace("\\", "/")).parent.parts)
        up = level - 1
        if up > len(parent_parts):
            return []
        base_parts = parent_parts[:-up] if up else parent_parts
        module_parts = base_parts + module_parts
    else:
        module_parts = [part for part in raw_module.split(".") if part]
        if not module_parts:
            return []

    target_part_lists: List[List[str]] = []
    if is_from and name and name != "*":
        target_part_lists.append(module_parts + [name])
    if module_parts:
        target_part_lists.append(module_parts)

    candidates: List[str] = []
    for parts in target_part_lists:
        if not parts or any(part in ("", ".", "..") for part in parts):
            continue
        stem = "/".join(parts)
        for candidate in (f"{stem}.py", f"{stem}/__init__.py"):
            if candidate not in candidates:
                candidates.append(candidate)
    return candidates


def _resolve_import_target(
    conn: sqlite3.Connection,
    project_id: int,
    project_root: str,
    rel_path: str,
    module: str,
    name: Optional[str],
    is_from: bool,
    cache: Optional[Dict[str, Optional[FileRecord]]] = None,
) -> Optional[FileRecord]:
    """Resolve an import row to an allowed indexed file in the project."""
    from projectdna.indexer.exclusions import is_indexed_entry_allowed

    for candidate in _import_candidate_rel_paths(rel_path, module, name, is_from):
        if cache is not None and candidate in cache:
            row = cache[candidate]
        else:
            row = IndexRepository.get_file_by_rel_path(conn, project_id, candidate)
            if cache is not None:
                cache[candidate] = row
        if row is not None and is_indexed_entry_allowed(
            row.abs_path, row.rel_path, project_root
        ):
            return row
    return None


def _file_metadata(rec: FileRecord) -> Dict[str, Any]:
    """Serialize a FileRecord for dependency/call graph responses."""
    return {
        "file_id": rec.id,
        "project_id": rec.project_id,
        "rel_path": rec.rel_path,
        "abs_path": rec.abs_path,
        "mtime": rec.mtime,
        "size": rec.size,
        "sha256": rec.sha256,
        "has_syntax_error": bool(rec.has_syntax_error),
        "error_message": rec.error_message,
    }


class ProjectRepository:
    """Project management repository."""

    @staticmethod
    def create_project(conn: sqlite3.Connection, name: str, root_path: str) -> ProjectRecord:
        norm_root = normalize_path(root_path)
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO projects (name, root_path, created_at, status)
            VALUES (?, ?, CURRENT_TIMESTAMP, 'active')
            """,
            (name, norm_root),
        )
        project_id = cur.lastrowid
        return ProjectRecord(
            id=project_id,
            name=name,
            root_path=norm_root,
            status="active"
        )

    @staticmethod
    def get_project_by_id(conn: sqlite3.Connection, project_id: int) -> Optional[ProjectRecord]:
        cur = conn.cursor()
        cur.execute("SELECT id, name, root_path, created_at, last_scanned_at, status FROM projects WHERE id = ?", (project_id,))
        row = cur.fetchone()
        if not row:
            return None
        return ProjectRecord(
            id=row["id"],
            name=row["name"],
            root_path=row["root_path"],
            created_at=row["created_at"],
            last_scanned_at=row["last_scanned_at"],
            status=row["status"],
        )

    @staticmethod
    def get_project_by_root(conn: sqlite3.Connection, root_path: str) -> Optional[ProjectRecord]:
        norm_root = normalize_path(root_path)
        cur = conn.cursor()
        cur.execute("SELECT id, name, root_path, created_at, last_scanned_at, status FROM projects WHERE root_path = ?", (norm_root,))
        row = cur.fetchone()
        if not row:
            return None
        return ProjectRecord(
            id=row["id"],
            name=row["name"],
            root_path=row["root_path"],
            created_at=row["created_at"],
            last_scanned_at=row["last_scanned_at"],
            status=row["status"],
        )

    @staticmethod
    def list_projects(conn: sqlite3.Connection) -> List[ProjectRecord]:
        cur = conn.cursor()
        cur.execute("SELECT id, name, root_path, created_at, last_scanned_at, status FROM projects ORDER BY name ASC")
        return [
            ProjectRecord(
                id=row["id"],
                name=row["name"],
                root_path=row["root_path"],
                created_at=row["created_at"],
                last_scanned_at=row["last_scanned_at"],
                status=row["status"],
            )
            for row in cur.fetchall()
        ]

    @classmethod
    def resolve_project(cls, conn: sqlite3.Connection, identifier: str) -> Optional[ProjectRecord]:
        """Resolve a project by integer ID, canonical root path, or case-insensitive name."""
        if not identifier or not identifier.strip():
            return None
        clean_id = identifier.strip()
        if clean_id.isdigit():
            p = cls.get_project_by_id(conn, int(clean_id))
            if p:
                return p

        norm_root = normalize_path(clean_id)
        p = cls.get_project_by_root(conn, norm_root)
        if p:
            return p

        all_projects = cls.list_projects(conn)
        matches = [x for x in all_projects if x.name.lower() == clean_id.lower()]
        if len(matches) == 1:
            return matches[0]
        elif len(matches) > 1:
            raise ValueError(
                f"Multiple projects found with name '{clean_id}'. Specify project ID or root path."
            )
        return None

    @staticmethod
    def update_project_scanned_at(conn: sqlite3.Connection, project_id: int) -> None:
        cur = conn.cursor()
        cur.execute("UPDATE projects SET last_scanned_at = CURRENT_TIMESTAMP WHERE id = ?", (project_id,))

    @staticmethod
    def delete_project(conn: sqlite3.Connection, project_id: int) -> bool:
        """
        Delete a project and all associated files, symbols, imports, and FTS entries.
        Explicitly removes FTS rows within the transaction.
        """
        cur = conn.cursor()
        cur.execute("BEGIN IMMEDIATE;")
        try:
            # First clean up FTS entries for all files in this project
            cur.execute(
                """
                DELETE FROM code_fts
                WHERE file_id IN (SELECT id FROM files WHERE project_id = ?)
                """,
                (project_id,),
            )
            cur.execute(
                """
                DELETE FROM symbol_fts
                WHERE file_id IN (SELECT id FROM files WHERE project_id = ?)
                """,
                (project_id,),
            )
            # Cascade deletes files, symbols, imports via FOREIGN KEY ON DELETE CASCADE
            cur.execute("DELETE FROM projects WHERE id = ?", (project_id,))
            deleted = cur.rowcount > 0  # Capture before COMMIT resets rowcount
            cur.execute("COMMIT;")
            return deleted
        except Exception:
            cur.execute("ROLLBACK;")
            raise


class IndexRepository:
    """File and symbol indexing repository."""

    @staticmethod
    def get_files_by_project(conn: sqlite3.Connection, project_id: int) -> Dict[str, FileRecord]:
        """Return a mapping of rel_path -> FileRecord for a project."""
        cur = conn.cursor()
        cur.execute(
            """
            SELECT id, project_id, rel_path, abs_path, mtime, size, sha256,
                   last_indexed_at, has_syntax_error, error_message
            FROM files
            WHERE project_id = ?
            """,
            (project_id,),
        )
        result = {}
        for row in cur.fetchall():
            rec = FileRecord(
                id=row["id"],
                project_id=row["project_id"],
                rel_path=row["rel_path"],
                abs_path=row["abs_path"],
                mtime=row["mtime"],
                size=row["size"],
                sha256=row["sha256"],
                last_indexed_at=row["last_indexed_at"],
                has_syntax_error=bool(row["has_syntax_error"]),
                error_message=row["error_message"],
            )
            result[row["rel_path"]] = rec
        return result

    @staticmethod
    def get_file_by_id(conn: sqlite3.Connection, file_id: int) -> Optional[FileRecord]:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT id, project_id, rel_path, abs_path, mtime, size, sha256,
                   last_indexed_at, has_syntax_error, error_message
            FROM files
            WHERE id = ?
            """,
            (file_id,),
        )
        row = cur.fetchone()
        if not row:
            return None
        return FileRecord(
            id=row["id"],
            project_id=row["project_id"],
            rel_path=row["rel_path"],
            abs_path=row["abs_path"],
            mtime=row["mtime"],
            size=row["size"],
            sha256=row["sha256"],
            last_indexed_at=row["last_indexed_at"],
            has_syntax_error=bool(row["has_syntax_error"]),
            error_message=row["error_message"],
        )

    @staticmethod
    def get_file_by_rel_path(conn: sqlite3.Connection, project_id: int, rel_path: str) -> Optional[FileRecord]:
        """Return FileRecord for a specific project and relative path."""
        cur = conn.cursor()
        cur.execute(
            """
            SELECT id, project_id, rel_path, abs_path, mtime, size, sha256,
                   last_indexed_at, has_syntax_error, error_message
            FROM files
            WHERE project_id = ? AND rel_path = ?
            """,
            (project_id, rel_path),
        )
        row = cur.fetchone()
        if not row:
            return None
        return FileRecord(
            id=row["id"],
            project_id=row["project_id"],
            rel_path=row["rel_path"],
            abs_path=row["abs_path"],
            mtime=row["mtime"],
            size=row["size"],
            sha256=row["sha256"],
            last_indexed_at=row["last_indexed_at"],
            has_syntax_error=bool(row["has_syntax_error"]),
            error_message=row["error_message"],
        )

    @staticmethod
    def get_symbols_by_file_id(conn: sqlite3.Connection, file_id: int) -> List[Dict[str, Any]]:
        """Return all symbols extracted from a file ordered by line."""
        cur = conn.cursor()
        cur.execute(
            """
            SELECT id, name, kind, parent_symbol, start_line, end_line, docstring
            FROM symbols
            WHERE file_id = ?
            ORDER BY start_line ASC
            """,
            (file_id,),
        )
        return [dict(row) for row in cur.fetchall()]

    @staticmethod
    def get_imports_by_file_id(conn: sqlite3.Connection, file_id: int) -> List[Dict[str, Any]]:
        """Return all imports extracted from a file."""
        cur = conn.cursor()
        cur.execute(
            """
            SELECT module, name, alias, is_from
            FROM imports
            WHERE file_id = ?
            ORDER BY id ASC
            """,
            (file_id,),
        )
        return [
            {
                "module": row["module"],
                "name": row["name"],
                "alias": row["alias"],
                "is_from": bool(row["is_from"]),
            }
            for row in cur.fetchall()
        ]

    @staticmethod
    def upsert_indexed_file(conn: sqlite3.Connection, project_id: int, parsed: ParsedFile) -> int:
        """
        Atomically insert or update a file, replacing its symbols, imports, calls,
        and FTS entries. Guarantees that all related rows are cleanly deleted and
        recreated.
        """
        cur = conn.cursor()
        cur.execute("BEGIN IMMEDIATE;")
        try:
            # Check if file record already exists
            cur.execute(
                "SELECT id FROM files WHERE project_id = ? AND rel_path = ?",
                (project_id, parsed.rel_path),
            )
            row = cur.fetchone()

            if row:
                file_id = row["id"]
                # Clean up existing FTS rows explicitly
                cur.execute("DELETE FROM code_fts WHERE file_id = ?", (file_id,))
                cur.execute("DELETE FROM symbol_fts WHERE file_id = ?", (file_id,))
                
                # Delete existing child symbols, imports, and call sites
                cur.execute("DELETE FROM symbols WHERE file_id = ?", (file_id,))
                cur.execute("DELETE FROM imports WHERE file_id = ?", (file_id,))
                cur.execute("DELETE FROM calls WHERE file_id = ?", (file_id,))

                # Update file record
                cur.execute(
                    """
                    UPDATE files
                    SET abs_path = ?, mtime = ?, size = ?, sha256 = ?,
                        last_indexed_at = CURRENT_TIMESTAMP,
                        has_syntax_error = ?, error_message = ?
                    WHERE id = ?
                    """,
                    (
                        parsed.abs_path,
                        parsed.mtime,
                        parsed.size,
                        parsed.sha256,
                        1 if parsed.has_syntax_error else 0,
                        parsed.error_message,
                        file_id,
                    ),
                )
            else:
                cur.execute(
                    """
                    INSERT INTO files (
                        project_id, rel_path, abs_path, mtime, size, sha256,
                        last_indexed_at, has_syntax_error, error_message
                    ) VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, ?, ?)
                    """,
                    (
                        project_id,
                        parsed.rel_path,
                        parsed.abs_path,
                        parsed.mtime,
                        parsed.size,
                        parsed.sha256,
                        1 if parsed.has_syntax_error else 0,
                        parsed.error_message,
                    ),
                )
                file_id = cur.lastrowid

            # Insert symbols and their FTS entries
            for sym in parsed.symbols:
                cur.execute(
                    """
                    INSERT INTO symbols (file_id, name, kind, parent_symbol, start_line, end_line, docstring)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        file_id,
                        sym.name,
                        sym.kind,
                        sym.parent_symbol,
                        sym.start_line,
                        sym.end_line,
                        sym.docstring,
                    ),
                )
                symbol_id = cur.lastrowid
                cur.execute(
                    """
                    INSERT INTO symbol_fts (symbol_id, file_id, name, kind, docstring)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (symbol_id, file_id, sym.name, sym.kind, sym.docstring or ""),
                )

            # Insert imports
            for imp in parsed.imports:
                cur.execute(
                    """
                    INSERT INTO imports (file_id, module, name, alias, is_from)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (file_id, imp.module, imp.name, imp.alias, 1 if imp.is_from else 0),
                )

            # Insert call sites (old rows for this file were removed above).
            for call in parsed.calls:
                cur.execute(
                    """
                    INSERT INTO calls (file_id, caller_symbol, callee_name, line, col)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        file_id,
                        call.caller_symbol,
                        call.callee_name,
                        call.line,
                        call.col,
                    ),
                )

            # Insert code into code_fts (even if syntax error, source text is indexed for search)
            cur.execute(
                "INSERT INTO code_fts (file_id, content) VALUES (?, ?)",
                (file_id, parsed.content),
            )

            cur.execute("COMMIT;")
            return file_id
        except Exception:
            cur.execute("ROLLBACK;")
            raise

    @staticmethod
    def delete_file_by_rel_path(conn: sqlite3.Connection, project_id: int, rel_path: str) -> bool:
        """
        Delete a file and explicitly remove its symbols, imports, and FTS entries.
        """
        cur = conn.cursor()
        cur.execute("BEGIN IMMEDIATE;")
        try:
            cur.execute(
                "SELECT id FROM files WHERE project_id = ? AND rel_path = ?",
                (project_id, rel_path),
            )
            row = cur.fetchone()
            if not row:
                cur.execute("COMMIT;")
                return False

            file_id = row["id"]
            cur.execute("DELETE FROM code_fts WHERE file_id = ?", (file_id,))
            cur.execute("DELETE FROM symbol_fts WHERE file_id = ?", (file_id,))
            cur.execute("DELETE FROM calls WHERE file_id = ?", (file_id,))
            cur.execute("DELETE FROM files WHERE id = ?", (file_id,))
            cur.execute("COMMIT;")
            return True
        except Exception:
            cur.execute("ROLLBACK;")
            raise

    @staticmethod
    def _fetch_filtered(
        conn: sqlite3.Connection,
        fetch_page: Callable[[int, int], List[Dict[str, Any]]],
        limit: int,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        Fetch rows in bounded batches and return up to ``limit`` entries that pass
        ``is_indexed_entry_allowed``, together with a ``truncated`` flag.

        SQL applies LIMIT per batch (never removed). Rows are fetched with a
        deterministic ordering and an offset so additional batches can be scanned
        until enough valid results are found or the index is exhausted. The total
        number of raw rows scanned is capped by ``MAX_FILTER_SCAN_ROWS`` so a long
        prefix of stale/disallowed entries cannot cause unbounded work or hide
        valid results that appear later in the index. ``truncated`` is True when
        the scan ceiling stopped the scan before the requested limit was filled.

        Deleted-on-disk entries remain valid (they pass exclusion/containment
        checks) so callers can report freshness; they are only dropped by the
        exclusion/boundary policy, not by missing-on-disk.
        """
        from projectdna.indexer.exclusions import is_indexed_entry_allowed

        results: List[Dict[str, Any]] = []
        scanned = 0
        offset = 0
        truncated = False
        if limit <= 0:
            return results, truncated
        page_size = max(1, min(_FILTER_BATCH_SIZE, limit))

        while len(results) < limit:
            if scanned >= MAX_FILTER_SCAN_ROWS:
                truncated = True
                break
            page = fetch_page(offset, page_size)
            if not page:
                break
            stop_scan = False
            for row in page:
                if scanned >= MAX_FILTER_SCAN_ROWS:
                    truncated = True
                    stop_scan = True
                    break
                scanned += 1
                if is_indexed_entry_allowed(
                    row.get("abs_path"), row.get("rel_path"), row.get("root_path")
                ):
                    results.append(dict(row))
                    if len(results) >= limit:
                        break
            if stop_scan or len(results) >= limit:
                break
            if len(page) < page_size:
                # The query returned fewer rows than a full page: index exhausted.
                break
            offset += page_size

        return results, truncated

    @staticmethod
    def search_code(
        conn: sqlite3.Connection, query: str, project_id: Optional[int] = None, limit: int = 20
    ) -> List[Dict[str, Any]]:
        """
        Search code_fts and join with files and projects.

        Results are bounded-filtered: SQL LIMIT is applied per batch, rows are
        ordered deterministically, and additional batches are fetched until the
        requested number of valid results is reached or the index is exhausted
        (capped by MAX_FILTER_SCAN_ROWS). Every returned entry passes
        is_indexed_entry_allowed().
        """
        results, _ = IndexRepository.search_code_filtered(
            conn, query, project_id=project_id, limit=limit
        )
        return results

    @staticmethod
    def search_code_filtered(
        conn: sqlite3.Connection, query: str, project_id: Optional[int] = None, limit: int = 20
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Like search_code(), also returning whether the scan ceiling truncated results."""
        bounded_limit = max(1, int(limit))

        def fetch_page(offset: int, page_size: int) -> List[Dict[str, Any]]:
            cur = conn.cursor()
            if project_id is not None:
                sql = """
                    SELECT f.id AS file_id, f.rel_path, f.abs_path, f.mtime, f.size, f.sha256, f.has_syntax_error, f.error_message,
                           p.id AS project_id, p.name AS project_name, p.root_path,
                           snippet(code_fts, 1, '[MATCH]', '[/MATCH]', '...', 15) AS snippet
                    FROM code_fts
                    JOIN files f ON f.id = code_fts.file_id
                    JOIN projects p ON p.id = f.project_id
                    WHERE code_fts MATCH ? AND f.project_id = ?
                    ORDER BY f.id ASC
                    LIMIT ? OFFSET ?
                """
                cur.execute(sql, (query, project_id, page_size, offset))
            else:
                sql = """
                    SELECT f.id AS file_id, f.rel_path, f.abs_path, f.mtime, f.size, f.sha256, f.has_syntax_error, f.error_message,
                           p.id AS project_id, p.name AS project_name, p.root_path,
                           snippet(code_fts, 1, '[MATCH]', '[/MATCH]', '...', 15) AS snippet
                    FROM code_fts
                    JOIN files f ON f.id = code_fts.file_id
                    JOIN projects p ON p.id = f.project_id
                    WHERE code_fts MATCH ?
                    ORDER BY f.id ASC
                    LIMIT ? OFFSET ?
                """
                cur.execute(sql, (query, page_size, offset))
            return [dict(row) for row in cur.fetchall()]

        return IndexRepository._fetch_filtered(conn, fetch_page, bounded_limit)

    @staticmethod
    def search_symbols(
        conn: sqlite3.Connection, query: str, project_id: Optional[int] = None, limit: int = 20
    ) -> List[Dict[str, Any]]:
        """
        Search symbol_fts and join with symbols, files, and projects.

        Results are bounded-filtered like search_code(): SQL LIMIT per batch,
        deterministic ordering, additional batches until enough valid results or
        the scan ceiling, and every returned entry passes
        is_indexed_entry_allowed().
        """
        results, _ = IndexRepository.search_symbols_filtered(
            conn, query, project_id=project_id, limit=limit
        )
        return results

    @staticmethod
    def search_symbols_filtered(
        conn: sqlite3.Connection, query: str, project_id: Optional[int] = None, limit: int = 20
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Like search_symbols(), also returning whether the scan ceiling truncated results."""
        bounded_limit = max(1, int(limit))

        def fetch_page(offset: int, page_size: int) -> List[Dict[str, Any]]:
            cur = conn.cursor()
            if project_id is not None:
                sql = """
                    SELECT s.id AS symbol_id, s.name, s.kind, s.parent_symbol, s.start_line, s.end_line, s.docstring,
                           f.id AS file_id, f.rel_path, f.abs_path, f.mtime, f.size, f.sha256,
                           p.id AS project_id, p.name AS project_name, p.root_path
                    FROM symbol_fts
                    JOIN symbols s ON s.id = symbol_fts.symbol_id
                    JOIN files f ON f.id = s.file_id
                    JOIN projects p ON p.id = f.project_id
                    WHERE symbol_fts MATCH ? AND f.project_id = ?
                    ORDER BY f.id ASC, s.id ASC
                    LIMIT ? OFFSET ?
                """
                cur.execute(sql, (query, project_id, page_size, offset))
            else:
                sql = """
                    SELECT s.id AS symbol_id, s.name, s.kind, s.parent_symbol, s.start_line, s.end_line, s.docstring,
                           f.id AS file_id, f.rel_path, f.abs_path, f.mtime, f.size, f.sha256,
                           p.id AS project_id, p.name AS project_name, p.root_path
                    FROM symbol_fts
                    JOIN symbols s ON s.id = symbol_fts.symbol_id
                    JOIN files f ON f.id = s.file_id
                    JOIN projects p ON p.id = f.project_id
                    WHERE symbol_fts MATCH ?
                    ORDER BY f.id ASC, s.id ASC
                    LIMIT ? OFFSET ?
                """
                cur.execute(sql, (query, page_size, offset))
            return [dict(row) for row in cur.fetchall()]

        return IndexRepository._fetch_filtered(conn, fetch_page, bounded_limit)

    @staticmethod
    def get_file_dependencies(
        conn: sqlite3.Connection,
        project_id: int,
        rel_path: str,
        limit: int = 20,
    ) -> Optional[Dict[str, Any]]:
        """Return bounded outbound imports for one indexed project file.

        The result separates imports that resolve to another allowed indexed
        file in the same project (``internal``) from imports that are external
        or unresolved (``external``). Returns ``None`` when the source file is
        not indexed (or is excluded by index safety rules).
        """
        from projectdna.indexer.exclusions import is_indexed_entry_allowed

        bounded_limit = _bounded_graph_limit(limit)
        source = IndexRepository.get_file_by_rel_path(conn, project_id, rel_path)
        if source is None:
            return None
        project = ProjectRepository.get_project_by_id(conn, project_id)
        if project is None or not is_indexed_entry_allowed(
            source.abs_path, source.rel_path, project.root_path
        ):
            return None

        internal: List[Dict[str, Any]] = []
        external: List[Dict[str, Any]] = []
        truncated = False
        scanned = 0
        offset = 0
        cache: Dict[str, Optional[FileRecord]] = {}
        cur = conn.cursor()

        while scanned < MAX_GRAPH_SCAN_ROWS:
            cur.execute(
                """
                SELECT id, module, name, alias, is_from
                FROM imports
                WHERE file_id = ?
                ORDER BY id ASC
                LIMIT ? OFFSET ?
                """,
                (source.id, _FILTER_BATCH_SIZE, offset),
            )
            page = cur.fetchall()
            if not page:
                break
            for imp in page:
                if scanned >= MAX_GRAPH_SCAN_ROWS:
                    truncated = True
                    break
                scanned += 1
                target = _resolve_import_target(
                    conn,
                    project_id,
                    project.root_path,
                    source.rel_path,
                    imp["module"],
                    imp["name"],
                    bool(imp["is_from"]),
                    cache,
                )
                import_fields = {
                    "module": imp["module"],
                    "name": imp["name"],
                    "alias": imp["alias"],
                    "is_from": bool(imp["is_from"]),
                }
                if target is not None:
                    if len(internal) < bounded_limit:
                        entry = _file_metadata(target)
                        entry.update(import_fields)
                        internal.append(entry)
                    else:
                        truncated = True
                else:
                    if len(external) < bounded_limit:
                        external.append(import_fields)
                    else:
                        truncated = True
            if len(page) < _FILTER_BATCH_SIZE:
                break
            offset += _FILTER_BATCH_SIZE

        if scanned >= MAX_GRAPH_SCAN_ROWS:
            # Confirm whether more rows remain beyond the scan ceiling.
            cur.execute(
                "SELECT 1 FROM imports WHERE file_id = ? LIMIT 1 OFFSET ?",
                (source.id, scanned),
            )
            if cur.fetchone() is not None:
                truncated = True

        return {
            "file": _file_metadata(source),
            "internal": internal,
            "external": external,
            "truncated": truncated,
        }

    @staticmethod
    def get_reverse_dependents(
        conn: sqlite3.Connection,
        project_id: int,
        rel_path: str,
        limit: int = 20,
    ) -> Optional[Dict[str, Any]]:
        """Return bounded files in the project that import ``rel_path``."""
        from projectdna.indexer.exclusions import is_indexed_entry_allowed

        bounded_limit = _bounded_graph_limit(limit)
        target = IndexRepository.get_file_by_rel_path(conn, project_id, rel_path)
        if target is None:
            return None
        project = ProjectRepository.get_project_by_id(conn, project_id)
        if project is None or not is_indexed_entry_allowed(
            target.abs_path, target.rel_path, project.root_path
        ):
            return None

        dependents: List[Dict[str, Any]] = []
        truncated = False
        scanned = 0
        offset = 0
        cache: Dict[str, Optional[FileRecord]] = {}
        cur = conn.cursor()

        while scanned < MAX_GRAPH_SCAN_ROWS:
            cur.execute(
                """
                SELECT i.module, i.name, i.alias, i.is_from,
                       f.id AS source_file_id, f.project_id,
                       f.rel_path, f.abs_path, f.mtime, f.size, f.sha256,
                       f.has_syntax_error, f.error_message
                FROM imports i
                JOIN files f ON f.id = i.file_id
                WHERE f.project_id = ?
                ORDER BY f.id ASC, i.id ASC
                LIMIT ? OFFSET ?
                """,
                (project_id, _FILTER_BATCH_SIZE, offset),
            )
            page = cur.fetchall()
            if not page:
                break
            for imp in page:
                if scanned >= MAX_GRAPH_SCAN_ROWS:
                    truncated = True
                    break
                scanned += 1
                if not is_indexed_entry_allowed(
                    imp["abs_path"], imp["rel_path"], project.root_path
                ):
                    continue
                resolved = _resolve_import_target(
                    conn,
                    project_id,
                    project.root_path,
                    imp["rel_path"],
                    imp["module"],
                    imp["name"],
                    bool(imp["is_from"]),
                    cache,
                )
                if resolved is None or resolved.id != target.id:
                    continue
                if len(dependents) >= bounded_limit:
                    truncated = True
                    continue
                dependents.append(
                    {
                        "file_id": imp["source_file_id"],
                        "project_id": imp["project_id"],
                        "rel_path": imp["rel_path"],
                        "abs_path": imp["abs_path"],
                        "mtime": imp["mtime"],
                        "size": imp["size"],
                        "sha256": imp["sha256"],
                        "has_syntax_error": bool(imp["has_syntax_error"]),
                        "error_message": imp["error_message"],
                        "module": imp["module"],
                        "name": imp["name"],
                        "alias": imp["alias"],
                        "is_from": bool(imp["is_from"]),
                    }
                )
            if len(page) < _FILTER_BATCH_SIZE:
                break
            offset += _FILTER_BATCH_SIZE

        if scanned >= MAX_GRAPH_SCAN_ROWS:
            cur.execute(
                """
                SELECT 1
                FROM imports i
                JOIN files f ON f.id = i.file_id
                WHERE f.project_id = ?
                LIMIT 1 OFFSET ?
                """,
                (project_id, scanned),
            )
            if cur.fetchone() is not None:
                truncated = True

        return {
            "file": _file_metadata(target),
            "dependents": dependents,
            "truncated": truncated,
        }

    @staticmethod
    def get_symbol_call_graph(
        conn: sqlite3.Connection,
        symbol: str,
        project_id: Optional[int] = None,
        limit: int = 20,
    ) -> Dict[str, Any]:
        """Return bounded outbound and inbound call sites for a symbol.

        Outbound calls have a ``caller_symbol`` equal to the requested symbol or
        ending in ``.<symbol>`` (so querying a simple method name also finds
        calls made inside ``Class.method``). Inbound calls match ``callee_name``
        exactly or as a dotted suffix (so querying ``helper`` finds both
        ``helper()`` and ``obj.helper()``). Results are parameterized and pass
        the same exclusion/containment filtering as indexed search results.
        """
        clean_symbol = (symbol or "").strip()
        bounded_limit = _bounded_graph_limit(limit)
        if not clean_symbol:
            return {
                "symbol": clean_symbol,
                "project_id": project_id,
                "outbound": [],
                "inbound": [],
                "truncated": False,
            }

        escaped = _escape_like(clean_symbol)
        suffix_pattern = f"%.{escaped}"

        def _fetch_direction(direction: str) -> Tuple[List[Dict[str, Any]], bool]:
            if direction == "outbound":
                match_clause = (
                    "(c.caller_symbol = ? OR c.caller_symbol LIKE ? ESCAPE '\\')"
                )
            else:
                match_clause = (
                    "(c.callee_name = ? OR c.callee_name LIKE ? ESCAPE '\\')"
                )

            def fetch_page(offset: int, page_size: int) -> List[Dict[str, Any]]:
                cur = conn.cursor()
                base_sql = f"""
                    SELECT c.id AS call_id, c.caller_symbol, c.callee_name,
                           c.line, c.col,
                           f.id AS file_id, f.project_id, f.rel_path, f.abs_path,
                           f.mtime, f.size, f.sha256, f.has_syntax_error,
                           f.error_message,
                           p.name AS project_name, p.root_path
                    FROM calls c
                    JOIN files f ON f.id = c.file_id
                    JOIN projects p ON p.id = f.project_id
                    WHERE {match_clause}
                """
                params: List[Any] = [clean_symbol, suffix_pattern]
                if project_id is not None:
                    base_sql += " AND f.project_id = ?"
                    params.append(project_id)
                base_sql += """
                    ORDER BY f.id ASC, c.line ASC, c.col ASC, c.id ASC
                    LIMIT ? OFFSET ?
                """
                params.extend([page_size, offset])
                cur.execute(base_sql, params)
                return [dict(row) for row in cur.fetchall()]

            return IndexRepository._fetch_filtered(conn, fetch_page, bounded_limit)

        outbound, outbound_truncated = _fetch_direction("outbound")
        inbound, inbound_truncated = _fetch_direction("inbound")
        return {
            "symbol": clean_symbol,
            "project_id": project_id,
            "outbound": outbound,
            "inbound": inbound,
            "truncated": outbound_truncated or inbound_truncated,
        }

    # Convenience aliases for callers that use alternate graph terminology.
    @staticmethod
    def get_outbound_file_dependencies(
        conn: sqlite3.Connection,
        project_id: int,
        rel_path: str,
        limit: int = 20,
    ) -> Optional[Dict[str, Any]]:
        return IndexRepository.get_file_dependencies(
            conn, project_id, rel_path, limit=limit
        )

    @staticmethod
    def get_dependents(
        conn: sqlite3.Connection,
        project_id: int,
        rel_path: str,
        limit: int = 20,
    ) -> Optional[Dict[str, Any]]:
        return IndexRepository.get_reverse_dependents(
            conn, project_id, rel_path, limit=limit
        )

    @staticmethod
    def get_call_graph(
        conn: sqlite3.Connection,
        symbol: str,
        project_id: Optional[int] = None,
        limit: int = 20,
    ) -> Dict[str, Any]:
        return IndexRepository.get_symbol_call_graph(
            conn, symbol, project_id=project_id, limit=limit
        )
