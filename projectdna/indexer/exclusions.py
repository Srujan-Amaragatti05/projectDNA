"""Exclusion and sensitive file filtering policy for ProjectDNA."""

import fnmatch
import os
from pathlib import Path
from typing import Set, Tuple, Union

# Directories that must never be traversed or indexed
EXCLUDED_DIRECTORIES: Set[str] = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "venv",
    ".venv",
    "env",
    ".env_dir",
    ".tox",
    ".nox",
    "site-packages",
    "build",
    "dist",
    "node_modules",
    ".next",
    "vendor",
}

# Glob patterns for sensitive files and secret keys
SENSITIVE_FILE_PATTERNS: Tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.cer",
    "*.crt",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    "id_dsa*",
    "*credentials*.json",
    "*secret*.json",
    "*secret*.yaml",
    "*secret*.yml",
)

# Common non-source binary/artifact extensions
IGNORED_EXTENSIONS: Set[str] = {
    ".pyc",
    ".pyo",
    ".pyd",
    ".so",
    ".dll",
    ".dylib",
    ".exe",
    ".zip",
    ".tar",
    ".gz",
    ".7z",
    ".db",
    ".sqlite",
    ".sqlite3",
}


def is_directory_excluded(dir_name: str) -> bool:
    """Check if a directory name matches excluded directory rules."""
    norm = dir_name.lower().rstrip("/\\")
    if norm in EXCLUDED_DIRECTORIES:
        return True
    if norm.endswith(".egg-info"):
        return True
    return False


def _is_windows_drive_relative(path: str) -> bool:
    """
    Return True for Windows drive-relative paths such as ``C:foo.py``.

    Such paths carry a drive but no root separator, so ``Path.is_absolute()``
    is False and resolving them against a project root would silently discard
    the drive and treat them as ordinary relative names.
    """
    return (
        len(path) >= 2
        and path[0].isalpha()
        and path[1] == ":"
        and (len(path) == 2 or path[2] not in ("/", "\\"))
    )


def _canonical_path_key(path: Path) -> str:
    """Return a platform-appropriate comparison key for an already-resolved path."""
    return os.path.normcase(os.path.normpath(str(path)))


def resolve_within_root(
    path: Union[str, Path],
    root_path: Union[str, Path],
) -> Tuple[Path, str]:
    """
    Resolve ``path`` and verify it remains strictly within ``root_path``.

    Relative paths are interpreted relative to ``root_path``. Raises
    ``ValueError`` on empty inputs, null bytes, Windows drive-relative paths,
    resolution failures, or any escape outside ``root_path`` (including
    symlinks/junctions).
    """
    if root_path is None or path is None:
        raise ValueError("Path and project root must not be None.")

    raw_root = str(root_path).strip()
    raw_path = str(path).strip()
    if not raw_root or not raw_path:
        raise ValueError("Path and project root must not be empty.")
    if "\0" in raw_root or "\0" in raw_path:
        raise ValueError("Null bytes are not permitted in paths.")
    if _is_windows_drive_relative(raw_root) or _is_windows_drive_relative(raw_path):
        raise ValueError("Windows drive-relative paths are not permitted.")

    try:
        resolved_root = Path(raw_root).resolve()
        candidate = Path(raw_path)
        if not candidate.is_absolute():
            candidate = resolved_root / candidate
        resolved_path = candidate.resolve()
        rel = resolved_path.relative_to(resolved_root)
    except (OSError, RuntimeError, ValueError, TypeError) as exc:
        raise ValueError("Path could not be validated within project root.") from exc

    return resolved_path, rel.as_posix()


def _has_excluded_parts_or_name(parts: Tuple[str, ...], suffix: str) -> bool:
    """Evaluate directory exclusions, sensitive globs, and ignored extensions."""
    for part in parts[:-1]:
        if is_directory_excluded(part):
            return True

    name = parts[-1] if parts else ""
    name_lower = name.lower()

    if name_lower and is_directory_excluded(name_lower):
        return True

    for pattern in SENSITIVE_FILE_PATTERNS:
        if fnmatch.fnmatch(name_lower, pattern.lower()):
            return True

    if suffix.lower() in IGNORED_EXTENSIONS:
        return True

    return False


def is_path_excluded(rel_or_abs_path: Union[str, Path], root_path: Union[str, Path, None] = None) -> bool:
    """
    Check if a file or directory path is excluded by directory exclusion rules
    or sensitive file pattern rules.

    Security invariant: when ``root_path`` is provided, paths that fail
    resolution or escape ``root_path`` fail closed and return ``True``.

    Avoids blanket hidden-file exclusions so legitimate hidden Python source files
    (e.g., .test_script.py or within non-excluded folders) are preserved.
    """
    if rel_or_abs_path is None:
        return True

    raw_path = str(rel_or_abs_path).strip()
    if not raw_path or "\0" in raw_path:
        return True

    try:
        p = Path(raw_path)

        if root_path is not None:
            resolved_path, rel_posix = resolve_within_root(p, root_path)
            resolved_parts = Path(rel_posix).parts
            if _has_excluded_parts_or_name(resolved_parts, resolved_path.suffix):
                return True

            # Also inspect the lexical path inside root so a symlink named e.g.
            # ".env" or inside ".git/" cannot bypass pattern rules.
            resolved_root = Path(str(root_path).strip()).resolve()
            lexical_candidate = p if p.is_absolute() else resolved_root / p
            try:
                lexical_rel = lexical_candidate.relative_to(resolved_root)
                if _has_excluded_parts_or_name(lexical_rel.parts, lexical_candidate.suffix):
                    return True
            except ValueError:
                pass
            return False

        return _has_excluded_parts_or_name(p.parts, p.suffix)
    except (OSError, RuntimeError, ValueError, TypeError):
        return True


def is_indexable_python_file(path: Union[str, Path], root_path: Union[str, Path, None] = None) -> bool:
    """
    Determine if a file is a candidate for Python source indexing:
    - Must have .py or .pyw extension (both lexically and after resolution)
    - Must remain within root_path when provided
    - Must not match any exclusion rule
    """
    if path is None:
        return False

    raw_path = str(path).strip()
    if not raw_path or "\0" in raw_path:
        return False

    try:
        p = Path(raw_path)
        if p.suffix.lower() not in (".py", ".pyw"):
            return False

        if root_path is not None:
            resolved_path, _ = resolve_within_root(p, root_path)
            if resolved_path.suffix.lower() not in (".py", ".pyw"):
                return False

        return not is_path_excluded(p, root_path=root_path)
    except (OSError, RuntimeError, ValueError, TypeError):
        return False


def is_indexable_source_file(
    path: Union[str, Path], root_path: Union[str, Path, None] = None
) -> bool:
    """
    Determine if a file is a candidate for multi-language source indexing.

    Supported extensions are defined by the parser registry (.py/.pyw,
    JavaScript/TypeScript, and Go). The path must remain within root_path when
    provided, must have a supported extension both lexically and after
    resolution, and must not match any exclusion rule.
    """
    if path is None:
        return False

    raw_path = str(path).strip()
    if not raw_path or "\0" in raw_path:
        return False

    from projectdna.indexer.registry import is_supported_source_extension

    try:
        p = Path(raw_path)
        if not is_supported_source_extension(p.suffix.lower()):
            return False

        if root_path is not None:
            resolved_path, _ = resolve_within_root(p, root_path)
            if not is_supported_source_extension(resolved_path.suffix.lower()):
                return False

        return not is_path_excluded(p, root_path=root_path)
    except (OSError, RuntimeError, ValueError, TypeError):
        return False


# Clearer alias for callers that do not use the longer historical name.
is_indexable_file = is_indexable_source_file


def is_indexed_entry_allowed(
    abs_path: Union[str, Path, None],
    rel_path: Union[str, Path, None],
    root_path: Union[str, Path, None],
) -> bool:
    """
    Verify an indexed database entry may be returned by search/context APIs.

    The stored ``rel_path`` and ``abs_path`` must both resolve within the same
    project root and must refer to the same canonical file (compared using
    platform-appropriate case normalization). This prevents a stale or forged
    row from pairing a permitted relative path with a different file's path.

    Always evaluates global exclusions and root containment even if the project
    root directory is missing or deleted on disk. Deleted-on-disk files remain
    valid entries so callers can report freshness status. Any resolution or
    policy check error fails closed and returns ``False``.
    """
    if not abs_path or not rel_path or not root_path:
        return False

    raw_abs = str(abs_path).strip()
    raw_rel = str(rel_path).strip()
    raw_root = str(root_path).strip()
    if not raw_abs or not raw_rel or not raw_root:
        return False
    if "\0" in raw_abs or "\0" in raw_rel or "\0" in raw_root:
        return False

    if _is_windows_drive_relative(raw_abs) or _is_windows_drive_relative(raw_rel):
        return False

    abs_obj = Path(raw_abs)
    if not abs_obj.is_absolute():
        return False

    norm_rel = raw_rel.replace("\\", "/")
    if (
        norm_rel.startswith("/")
        or norm_rel.startswith("\\")
        or (len(norm_rel) > 1 and norm_rel[1] == ":")
        or Path(raw_rel).is_absolute()
    ):
        return False

    rel_parts = Path(norm_rel).parts
    if any(part == ".." for part in rel_parts):
        return False

    try:
        resolved_root = Path(raw_root).resolve()
        resolved_rel_abs, _ = resolve_within_root(norm_rel, resolved_root)
        resolved_abs, _ = resolve_within_root(raw_abs, resolved_root)
        if _canonical_path_key(resolved_rel_abs) != _canonical_path_key(resolved_abs):
            return False

        # Evaluate exclusions against both stored spellings (and their resolved
        # targets inside is_path_excluded) so symlink aliases cannot bypass rules.
        if not is_indexable_source_file(norm_rel, root_path=raw_root):
            return False
        if not is_indexable_source_file(raw_abs, root_path=raw_root):
            return False
        return True
    except (OSError, RuntimeError, ValueError, TypeError):
        return False
