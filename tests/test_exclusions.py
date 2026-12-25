"""Tests for exclusion rules and sensitive file detection."""

import os
import sys
import pytest
from pathlib import Path
from projectdna.indexer.exclusions import (
    is_directory_excluded,
    is_path_excluded,
    is_indexable_python_file,
    is_indexed_entry_allowed,
    resolve_within_root,
)


def test_directory_exclusions():
    assert is_directory_excluded(".git")
    assert is_directory_excluded("__pycache__")
    assert is_directory_excluded("venv")
    assert is_directory_excluded(".venv")
    assert is_directory_excluded("node_modules")
    assert is_directory_excluded("dist")
    assert is_directory_excluded("build")
    assert is_directory_excluded("my_pkg.egg-info")

    # Legitimate project folders should not be excluded
    assert not is_directory_excluded("src")
    assert not is_directory_excluded("projectdna")
    assert not is_directory_excluded("tests")


def test_sensitive_file_patterns():
    root = "D:/myproject"
    assert is_path_excluded(f"{root}/.env", root_path=root)
    assert is_path_excluded(f"{root}/.env.local", root_path=root)
    assert is_path_excluded(f"{root}/secrets.json", root_path=root)
    assert is_path_excluded(f"{root}/id_rsa", root_path=root)
    assert is_path_excluded(f"{root}/server.key", root_path=root)
    assert is_path_excluded(f"{root}/cert.pem", root_path=root)
    assert is_path_excluded(f"{root}/compiled.pyc", root_path=root)


def test_indexable_python_file():
    root = "D:/myproject"
    # Valid Python files
    assert is_indexable_python_file(f"{root}/main.py", root_path=root)
    assert is_indexable_python_file(f"{root}/pkg/sub/module.py", root_path=root)
    assert is_indexable_python_file(f"{root}/script.pyw", root_path=root)

    # Legitimate hidden Python file should NOT be blindly excluded
    assert is_indexable_python_file(f"{root}/.custom_test.py", root_path=root)

    # Non-Python files
    assert not is_indexable_python_file(f"{root}/README.md", root_path=root)
    assert not is_indexable_python_file(f"{root}/data.json", root_path=root)

    # Files inside excluded folders
    assert not is_indexable_python_file(f"{root}/.git/hooks/pre-commit.py", root_path=root)
    assert not is_indexable_python_file(f"{root}/venv/lib/site.py", root_path=root)
    assert not is_indexable_python_file(f"{root}/__pycache__/mod.cpython-312.pyc", root_path=root)


# ---------------------------------------------------------------------------
# Finding A: Indexed path consistency (canonical validation)
# ---------------------------------------------------------------------------

def _expected_same_canonical(abs_path: str, rel_path: str, root: Path) -> bool:
    """Platform-appropriate expectation: both spellings resolve to one canonical file."""
    try:
        resolved_abs, _ = resolve_within_root(abs_path, root)
        resolved_rel, _ = resolve_within_root(rel_path, root)
    except ValueError:
        return False
    return os.path.normcase(os.path.normpath(str(resolved_abs))) == os.path.normcase(
        os.path.normpath(str(resolved_rel))
    )


def test_indexed_entry_allowed_requires_absolute_abs_path(tmp_path: Path):
    """abs_path must be genuinely absolute; relative abs_path is rejected."""
    root = tmp_path / "proj"
    root.mkdir()
    (root / "a.py").write_text("x = 1\n", encoding="utf-8")
    assert is_indexed_entry_allowed(str(root / "a.py"), "a.py", root) is True
    # abs_path given as a relative name must fail closed even though it names a real file.
    assert is_indexed_entry_allowed("a.py", "a.py", root) is False


def test_indexed_entry_allowed_rejects_windows_drive_relative(tmp_path: Path):
    """Windows drive-relative paths such as C:foo.py are rejected."""
    root = tmp_path / "proj"
    root.mkdir()
    assert is_indexed_entry_allowed("C:foo.py", "foo.py", root) is False
    assert is_indexed_entry_allowed(str(root / "a.py"), "C:foo.py", root) is False
    assert is_indexed_entry_allowed("C:foo.py", str(root / "a.py"), root) is False


def test_indexed_entry_allowed_both_paths_resolve_against_same_root(tmp_path: Path):
    """rel_path and abs_path are resolved against the same project root."""
    root = tmp_path / "proj"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "mod.py").write_text("x = 1\n", encoding="utf-8")
    assert (
        is_indexed_entry_allowed(str(root / "pkg" / "mod.py"), "pkg/mod.py", root)
        is True
    )


def test_indexed_entry_allowed_both_paths_resolve_to_same_canonical_file(tmp_path: Path):
    """rel_path and abs_path must denote the same canonical file."""
    root = tmp_path / "proj"
    root.mkdir()
    (root / "a.py").write_text("x = 1\n", encoding="utf-8")
    (root / "b.py").write_text("y = 2\n", encoding="utf-8")
    expected = _expected_same_canonical(str(root / "a.py"), "a.py", root)
    assert is_indexed_entry_allowed(str(root / "a.py"), "a.py", root) is expected
    assert is_indexed_entry_allowed(str(root / "b.py"), "b.py", root) is expected


def test_indexed_entry_allowed_applies_case_normalization(tmp_path: Path):
    """Platform-appropriate case normalization is applied to canonical paths."""
    root = tmp_path / "proj"
    root.mkdir()
    (root / "A.py").write_text("x = 1\n", encoding="utf-8")
    expected = _expected_same_canonical(str(root / "A.py"), "a.py", root)
    assert is_indexed_entry_allowed(str(root / "A.py"), "a.py", root) is expected


def test_indexed_entry_allowed_lexical_exclusion_symlink_alias_cannot_bypass(
    tmp_path: Path,
):
    """A symlink alias named .py pointing at an excluded file cannot bypass rules."""
    root = tmp_path / "proj"
    root.mkdir()
    env_file = root / ".env"
    env_file.write_text("API_KEY=do_not_index\n", encoding="utf-8")
    alias_link = root / "alias.py"
    try:
        os.symlink(env_file, alias_link)
    except (OSError, NotImplementedError):
        pytest.skip("OS does not permit unprivileged symlink creation in this environment.")
    # alias.py is lexically a .py name but resolves to .env; both spellings must fail.
    assert is_indexed_entry_allowed(str(alias_link), "alias.py", root) is False
    assert is_indexable_python_file(alias_link, root_path=root) is False


def test_indexed_entry_allowed_preserves_deleted_on_disk_entry(tmp_path: Path):
    """Valid deleted-on-disk entries remain allowed so freshness can be reported."""
    root = tmp_path / "proj"
    root.mkdir()
    f = root / "a.py"
    f.write_text("x = 1\n", encoding="utf-8")
    f.unlink()
    assert not f.exists()
    assert is_indexed_entry_allowed(str(f), "a.py", root) is True


def test_indexed_entry_allowed_rejects_mismatched_paths_both_inside_root(tmp_path: Path):
    """Mismatched paths are rejected even when both individually live inside root."""
    root = tmp_path / "proj"
    root.mkdir()
    (root / "a.py").write_text("x = 1\n", encoding="utf-8")
    (root / "b.py").write_text("y = 2\n", encoding="utf-8")
    # abs_path of a.py paired with rel_path of b.py: both inside root, different files.
    assert is_indexed_entry_allowed(str(root / "a.py"), "b.py", root) is False
    assert is_indexed_entry_allowed(str(root / "b.py"), "a.py", root) is False


def test_indexed_entry_allowed_rejects_escaping_rel_or_abs_path(tmp_path: Path):
    """Escaping rel_path or abs_path is rejected even if both name the same outside file."""
    root = tmp_path / "proj"
    root.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("secret = 1\n", encoding="utf-8")
    (root / "inside.py").write_text("x = 1\n", encoding="utf-8")

    # rel_path traversal escapes root while abs_path stays inside.
    assert is_indexed_entry_allowed(str(root / "inside.py"), "../outside.py", root) is False
    # abs_path escapes root while rel_path stays inside.
    assert is_indexed_entry_allowed(str(outside), "inside.py", root) is False
    # Both spellings escape to the same outside file: still rejected.
    assert is_indexed_entry_allowed(str(outside), "../outside.py", root) is False
    # Absolute rel_path and drive-qualified rel_path are rejected.
    assert is_indexed_entry_allowed(str(root / "inside.py"), str(root / "inside.py"), root) is False
    assert is_indexed_entry_allowed(str(root / "inside.py"), "C:inside.py", root) is False


@pytest.mark.skipif(sys.platform != "win32", reason="Windows case normalization test")
def test_indexed_entry_allowed_windows_case_normalization(tmp_path: Path):
    """On Windows, case-different spellings of the same file compare equal."""
    root = tmp_path / "proj"
    root.mkdir()
    (root / "CaseFile.py").write_text("x = 1\n", encoding="utf-8")
    assert is_indexed_entry_allowed(str(root / "CaseFile.py"), "casefile.py", root) is True
