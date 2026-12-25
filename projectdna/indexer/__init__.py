"""Source indexing: exclusions, scanners, parsers, and transactional pipeline."""

from projectdna.indexer.exclusions import (
    is_directory_excluded,
    is_indexable_python_file,
    is_indexable_source_file,
    is_indexed_entry_allowed,
    is_path_excluded,
    resolve_within_root,
)
from projectdna.indexer.lexical import (
    parse_go_source,
    parse_javascript_source,
    parse_javascript_typescript_source,
    parse_js_ts_source,
)
from projectdna.indexer.parser import (
    compute_file_sha256,
    parse_python_file,
    parse_python_source,
)
from projectdna.indexer.registry import (
    DEFAULT_PARSER_REGISTRY,
    ParserRegistry,
    ParserSpec,
    SUPPORTED_SOURCE_EXTENSIONS,
    get_parser_for_path,
    is_supported_source_extension,
    parse_file,
    parse_source,
    register_parser,
)

__all__ = [
    "DEFAULT_PARSER_REGISTRY",
    "ParserRegistry",
    "ParserSpec",
    "SUPPORTED_SOURCE_EXTENSIONS",
    "compute_file_sha256",
    "get_parser_for_path",
    "is_directory_excluded",
    "is_indexable_python_file",
    "is_indexable_source_file",
    "is_indexed_entry_allowed",
    "is_path_excluded",
    "is_supported_source_extension",
    "parse_file",
    "parse_go_source",
    "parse_javascript_source",
    "parse_javascript_typescript_source",
    "parse_js_ts_source",
    "parse_python_file",
    "parse_python_source",
    "parse_source",
    "register_parser",
    "resolve_within_root",
]
