"""Transactional indexing pipeline coordinating scanner, parser, and database."""

import sqlite3
import threading
from pathlib import Path
from typing import Dict, Optional, Tuple, Union

from projectdna.db.repository import IndexRepository, ProjectRepository, normalize_path
from projectdna.indexer.exclusions import is_indexable_source_file, resolve_within_root
from projectdna.indexer.parser import parse_python_file
from projectdna.indexer.registry import get_parser_for_path, parse_file
from projectdna.indexer.scanner import DirectoryScanner, normalize_root_path
from projectdna.models import ScanChangeSet


class IndexingPipeline:
    """Coordinates directory scanning, AST parsing, and atomic database persistence."""

    @staticmethod
    def validate_path_in_root(path: Union[str, Path], root_path: Union[str, Path]) -> Tuple[Path, str]:
        """
        Validate that path is strictly within the project root directory.
        Returns (resolved_abs_path, normalized_rel_path_str).
        """
        resolved_root = normalize_root_path(root_path)
        return resolve_within_root(path, resolved_root)

    @staticmethod
    def _is_cancelled(cancel_event: Optional[threading.Event]) -> bool:
        return cancel_event is not None and cancel_event.is_set()

    @staticmethod
    def _parse_source_file(
        resolved_abs: Path,
        validated_rel: str,
        root: Path,
    ):
        """Dispatch by extension while keeping the Python AST path explicit.

        Keeping ``parse_python_file`` as a module-level call preserves existing
        Python behavior and monkeypatch compatibility for the AST parser.
        """
        spec = get_parser_for_path(resolved_abs)
        if spec is not None and spec.language == "python":
            return parse_python_file(
                resolved_abs, rel_path=validated_rel, root_path=root
            )
        return parse_file(resolved_abs, rel_path=validated_rel, root_path=root)

    @classmethod
    def index_project(
        cls,
        conn: sqlite3.Connection,
        project_id: int,
        root_path: Union[str, Path],
        cancel_event: Optional[threading.Event] = None,
    ) -> Dict[str, object]:
        """
        Perform a full reconciliation index of a registered project.
        Detects added, modified, deleted files, parses AST, and commits atomically.

        When ``cancel_event`` is set, stops between files and reports the partial
        run as ``cancelled`` without advancing ``last_scanned_at``.
        """
        root = normalize_root_path(root_path)
        if cls._is_cancelled(cancel_event):
            return {
                "added": 0,
                "modified": 0,
                "deleted": 0,
                "unchanged": 0,
                "cancelled": True,
            }

        known_files = IndexRepository.get_files_by_project(conn, project_id)
        changes = DirectoryScanner.compute_changes(root, known_files)
        cancelled = False
        added_count = 0
        modified_count = 0
        deleted_count = 0

        # 1. Process deletions
        for rel_path in changes.deleted:
            if cls._is_cancelled(cancel_event):
                cancelled = True
                break
            if IndexRepository.delete_file_by_rel_path(conn, project_id, rel_path):
                deleted_count += 1

        def _index_rel_path(rel_path: str) -> bool:
            file_abs = root / rel_path
            try:
                resolved_abs, validated_rel = cls.validate_path_in_root(file_abs, root)
            except (ValueError, OSError, RuntimeError):
                return False
            if (
                not resolved_abs.exists()
                or not resolved_abs.is_file()
                or not is_indexable_source_file(file_abs, root_path=root)
                or not is_indexable_source_file(resolved_abs, root_path=root)
            ):
                return False
            parsed = cls._parse_source_file(resolved_abs, validated_rel, root)
            IndexRepository.upsert_indexed_file(conn, project_id, parsed)
            return True

        # 2. Process additions and modifications, checking cancellation between files
        if not cancelled:
            for rel_path in changes.added:
                if cls._is_cancelled(cancel_event):
                    cancelled = True
                    break
                if _index_rel_path(rel_path):
                    added_count += 1

        if not cancelled:
            for rel_path in changes.modified:
                if cls._is_cancelled(cancel_event):
                    cancelled = True
                    break
                if _index_rel_path(rel_path):
                    modified_count += 1

        # 3. Update project last_scanned_at only after a complete scan
        if not cancelled:
            ProjectRepository.update_project_scanned_at(conn, project_id)

        return {
            "added": added_count,
            "modified": modified_count,
            "deleted": deleted_count,
            "unchanged": len(changes.unchanged),
            "cancelled": cancelled,
        }

    @classmethod
    def index_single_file(
        cls,
        conn: sqlite3.Connection,
        project_id: int,
        root_path: Union[str, Path],
        file_path: Union[str, Path],
        cancel_event: Optional[threading.Event] = None,
    ) -> bool:
        """
        Index or delete an individual file event (e.g. from watcher).
        Validates boundaries and exclusion policies.
        """
        if cls._is_cancelled(cancel_event):
            return False
        root = normalize_root_path(root_path)
        try:
            abs_p, rel_p = cls.validate_path_in_root(file_path, root)
        except (ValueError, OSError, RuntimeError):
            return False

        if not abs_p.exists():
            # File was removed
            return IndexRepository.delete_file_by_rel_path(conn, project_id, rel_p)

        if not abs_p.is_file() or not is_indexable_source_file(file_path, root_path=root) or not is_indexable_source_file(abs_p, root_path=root):
            # If it became excluded (e.g. renamed or matched rule), purge from index
            IndexRepository.delete_file_by_rel_path(conn, project_id, rel_p)
            return False

        parsed = cls._parse_source_file(abs_p, rel_p, root)
        IndexRepository.upsert_indexed_file(conn, project_id, parsed)
        return True
