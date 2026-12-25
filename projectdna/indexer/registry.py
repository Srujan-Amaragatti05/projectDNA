"""Extension-based parser registry for ProjectDNA source languages."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Callable, Dict, Optional, Tuple, Union

from projectdna.config import MAX_INDEXABLE_FILE_SIZE_BYTES
from projectdna.indexer.lexical import parse_go_source, parse_javascript_source
from projectdna.indexer.parser import (
    compute_file_sha256,
    parse_python_file,
    parse_python_source,
)
from projectdna.models import ParsedFile

SourceParser = Callable[[str, str, str, float, int, str], ParsedFile]


@dataclass(frozen=True)
class ParserSpec:
    """Description of one lexical/AST parser and the extensions it handles."""

    language: str
    extensions: Tuple[str, ...]
    parse_source: SourceParser


def _normalize_extensions(extensions) -> Tuple[str, ...]:
    normalized = []
    for extension in extensions:
        ext = str(extension).strip().lower()
        if not ext.startswith(".") or len(ext) < 2 or "/" in ext or "\\" in ext:
            raise ValueError(f"Invalid source extension: {extension!r}")
        if ext in normalized:
            raise ValueError(f"Duplicate source extension in parser spec: {ext}")
        normalized.append(ext)
    if not normalized:
        raise ValueError("A parser spec must declare at least one extension.")
    return tuple(normalized)


class ParserRegistry:
    """Maps file extensions to parser implementations."""

    def __init__(self) -> None:
        self._by_extension: Dict[str, ParserSpec] = {}

    def register(self, spec: ParserSpec) -> ParserSpec:
        normalized = ParserSpec(
            language=str(spec.language).strip().lower(),
            extensions=_normalize_extensions(spec.extensions),
            parse_source=spec.parse_source,
        )
        if not normalized.language:
            raise ValueError("Parser language must not be empty.")
        if not callable(normalized.parse_source):
            raise ValueError("Parser parse_source must be callable.")
        for extension in normalized.extensions:
            existing = self._by_extension.get(extension)
            if existing is not None:
                raise ValueError(
                    f"Extension {extension!r} is already registered to parser "
                    f"{existing.language!r}"
                )
        for extension in normalized.extensions:
            self._by_extension[extension] = normalized
        return normalized

    def register_parser(
        self,
        language: str,
        extensions,
        parse_source: SourceParser,
    ) -> ParserSpec:
        """Convenience wrapper around register(ParserSpec(...))."""
        return self.register(
            ParserSpec(
                language=language,
                extensions=tuple(extensions),
                parse_source=parse_source,
            )
        )

    def get_spec(self, path_or_extension: Union[str, Path]) -> Optional[ParserSpec]:
        suffix = _extract_suffix(path_or_extension)
        if not suffix:
            return None
        return self._by_extension.get(suffix)

    def get_by_extension(self, extension: str) -> Optional[ParserSpec]:
        return self.get_spec(extension)

    def get_for_path(self, path: Union[str, Path]) -> Optional[ParserSpec]:
        return self.get_spec(path)

    def extensions(self) -> Tuple[str, ...]:
        return tuple(sorted(self._by_extension.keys()))

    def languages(self) -> Tuple[str, ...]:
        seen = []
        for extension in self.extensions():
            language = self._by_extension[extension].language
            if language not in seen:
                seen.append(language)
        return tuple(seen)

    def parse_source(
        self,
        content: str,
        rel_path: str,
        abs_path: str,
        mtime: float,
        size: int,
        sha256: str,
    ) -> ParsedFile:
        spec = self.get_spec(rel_path)
        if spec is None:
            raise ValueError(
                f"Unsupported source file extension for lexical parsing: {rel_path!r}"
            )
        return spec.parse_source(content, rel_path, abs_path, mtime, size, sha256)

    def parse_file(
        self,
        abs_path: Union[str, Path],
        rel_path: Optional[str] = None,
        root_path: Optional[Union[str, Path]] = None,
    ) -> ParsedFile:
        """Read and parse a supported source file from disk."""
        path_obj = Path(abs_path).resolve()
        spec = self.get_spec(path_obj)
        if spec is None:
            raise ValueError(
                f"Unsupported source file extension: {path_obj.suffix or path_obj.name}"
            )
        if spec.language == "python":
            # Preserve the exact existing AST file-reader behavior.
            return parse_python_file(abs_path, rel_path=rel_path, root_path=root_path)

        norm_abs = path_obj.as_posix()
        if rel_path is None:
            if root_path is not None:
                norm_rel = path_obj.relative_to(Path(root_path).resolve()).as_posix()
            else:
                norm_rel = path_obj.name
        else:
            norm_rel = Path(rel_path).as_posix()

        stat = path_obj.stat()
        mtime = stat.st_mtime
        size = stat.st_size
        if size > MAX_INDEXABLE_FILE_SIZE_BYTES:
            return ParsedFile(
                rel_path=norm_rel,
                abs_path=norm_abs,
                mtime=mtime,
                size=size,
                sha256="",
                content="",
                symbols=[],
                imports=[],
                calls=[],
                has_syntax_error=True,
                error_message=(
                    f"File size ({size} bytes) exceeds maximum indexable limit "
                    f"({MAX_INDEXABLE_FILE_SIZE_BYTES} bytes)"
                ),
            )

        content_bytes = path_obj.read_bytes()
        sha256 = compute_file_sha256(content_bytes)
        content = content_bytes.decode("utf-8", errors="replace")
        return spec.parse_source(
            content=content,
            rel_path=norm_rel,
            abs_path=norm_abs,
            mtime=mtime,
            size=size,
            sha256=sha256,
        )


def _extract_suffix(value: Union[str, Path]) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    if (
        text.startswith(".")
        and "/" not in text
        and "\\" not in text
        and text.count(".") == 1
    ):
        return text.lower()
    return PurePosixPath(text.replace("\\", "/")).suffix.lower()


DEFAULT_PARSER_REGISTRY = ParserRegistry()
DEFAULT_PARSER_REGISTRY.register(
    ParserSpec(
        language="python",
        extensions=(".py", ".pyw"),
        parse_source=parse_python_source,
    )
)
DEFAULT_PARSER_REGISTRY.register(
    ParserSpec(
        language="javascript",
        extensions=(".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"),
        parse_source=parse_javascript_source,
    )
)
DEFAULT_PARSER_REGISTRY.register(
    ParserSpec(
        language="go",
        extensions=(".go",),
        parse_source=parse_go_source,
    )
)

SUPPORTED_SOURCE_EXTENSIONS = frozenset(DEFAULT_PARSER_REGISTRY.extensions())
PYTHON_SOURCE_EXTENSIONS = frozenset({".py", ".pyw"})
JS_TS_SOURCE_EXTENSIONS = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"})
GO_SOURCE_EXTENSIONS = frozenset({".go"})


def is_supported_source_extension(value: Union[str, Path]) -> bool:
    suffix = _extract_suffix(value)
    return bool(suffix) and DEFAULT_PARSER_REGISTRY.get_spec(suffix) is not None


def get_parser_for_path(path: Union[str, Path]) -> Optional[ParserSpec]:
    return DEFAULT_PARSER_REGISTRY.get_spec(path)


def register_parser(
    language: str,
    extensions,
    parse_source: SourceParser,
) -> ParserSpec:
    """Register an additional parser on the default registry."""
    return DEFAULT_PARSER_REGISTRY.register_parser(language, extensions, parse_source)


def parse_source(
    content: str,
    rel_path: str,
    abs_path: str,
    mtime: float,
    size: int,
    sha256: str,
) -> ParsedFile:
    """Dispatch source parsing by the relative path's extension."""
    return DEFAULT_PARSER_REGISTRY.parse_source(
        content=content,
        rel_path=rel_path,
        abs_path=abs_path,
        mtime=mtime,
        size=size,
        sha256=sha256,
    )


def parse_file(
    abs_path: Union[str, Path],
    rel_path: Optional[str] = None,
    root_path: Optional[Union[str, Path]] = None,
) -> ParsedFile:
    """Dispatch file parsing by extension using the default registry."""
    return DEFAULT_PARSER_REGISTRY.parse_file(
        abs_path=abs_path,
        rel_path=rel_path,
        root_path=root_path,
    )
