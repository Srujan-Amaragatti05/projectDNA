"""Stdlib lexical extractors for JavaScript/TypeScript and Go.

The extractors intentionally do not attempt full parsing. They first mask
comments and string/template/regex literal contents while preserving every
character position and newline, then run conservative regular-expression
extraction over the masked source. This keeps reported line numbers accurate
and prevents commented-out or string-embedded code from producing symbols,
imports, or call sites.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
import re
from typing import Dict, List, Optional, Tuple

from projectdna.models import CallRecord, ImportRecord, ParsedFile, SymbolRecord


# ---------------------------------------------------------------------------
# Masking helpers (comments, strings, template literals, and regex literals)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _MaskedSource:
    original: str
    masked: str
    strings: Dict[int, str]


_JS_REGEX_PREFIX_KEYWORDS = {
    "return",
    "throw",
    "case",
    "delete",
    "void",
    "typeof",
    "instanceof",
    "in",
    "of",
    "new",
    "yield",
    "await",
    "else",
    "do",
    "export",
    "default",
}

_SIMPLE_ESCAPES = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
    "v": "\v",
    "0": "\0",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "`": "`",
    "/": "/",
}


def _decode_escaped_string(raw: str, quote: str) -> str:
    """Decode common JS/TS/Go string escapes for import specifiers."""
    if quote == "`":
        if len(raw) >= 2 and raw.endswith("`"):
            return raw[1:-1]
        return raw[1:]
    body = raw[1:-1] if len(raw) >= 2 and raw.endswith(quote) else raw[1:]
    result: List[str] = []
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if ch != "\\" or i + 1 >= n:
            result.append(ch)
            i += 1
            continue
        nxt = body[i + 1]
        if nxt in ("\r", "\n"):
            i += 2
            if nxt == "\r" and i < n and body[i] == "\n":
                i += 1
            continue
        if nxt in _SIMPLE_ESCAPES:
            result.append(_SIMPLE_ESCAPES[nxt])
            i += 2
            continue
        if nxt == "x" and i + 3 < n:
            hex_digits = body[i + 2 : i + 4]
            try:
                result.append(chr(int(hex_digits, 16)))
                i += 4
                continue
            except ValueError:
                pass
        if nxt == "u" and i + 5 < n:
            hex_digits = body[i + 2 : i + 6]
            try:
                result.append(chr(int(hex_digits, 16)))
                i += 6
                continue
            except ValueError:
                pass
        # Unknown escape: preserve the escaped character only (importantly,
        # never treat the backslash as syntax).
        result.append(nxt)
        i += 2
    return "".join(result)


def _scan_js_like(content: str) -> _MaskedSource:
    """Mask JS/TS comments and literals while preserving length/newlines."""
    n = len(content)
    out = list(content)
    strings: Dict[int, str] = {}
    i = 0
    regex_allowed = True

    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""

        if ch == "/" and nxt == "/":
            while i < n and content[i] not in "\r\n":
                out[i] = " "
                i += 1
            continue

        if ch == "/" and nxt == "*":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n:
                if content[i] == "*" and i + 1 < n and content[i + 1] == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    break
                if content[i] not in "\r\n":
                    out[i] = " "
                i += 1
            continue

        if ch in ("'", '"'):
            start = i
            quote = ch
            i += 1
            closed = False
            while i < n:
                c = content[i]
                if c == "\\":
                    out[i] = " "
                    i += 1
                    if i < n:
                        if content[i] in "\r\n":
                            # Preserve line continuation newlines in the mask.
                            i += 1
                        else:
                            out[i] = " "
                            i += 1
                    continue
                if c == quote:
                    closed = True
                    i += 1
                    break
                if c in "\r\n":
                    # Unterminated ordinary string: stop at line break.
                    break
                out[i] = " "
                i += 1
            raw = content[start:i]
            if closed:
                strings[start] = _decode_escaped_string(raw, quote)
            regex_allowed = False
            continue

        if ch == "`":
            start = i
            i += 1
            closed = False
            while i < n:
                c = content[i]
                if c == "\\":
                    out[i] = " "
                    i += 1
                    if i < n:
                        if content[i] in "\r\n":
                            # Preserve the newline byte itself.
                            i += 1
                        else:
                            out[i] = " "
                            i += 1
                    continue
                if c == "`":
                    closed = True
                    i += 1
                    break
                if c not in "\r\n":
                    out[i] = " "
                i += 1
            raw = content[start:i]
            if closed:
                strings[start] = _decode_escaped_string(raw, "`")
            regex_allowed = False
            continue

        if ch == "/" and regex_allowed:
            # Do not treat a JSX closing tag ``</Tag>`` as a regex literal.
            prev_nonspace = i - 1
            while prev_nonspace >= 0 and content[prev_nonspace].isspace():
                prev_nonspace -= 1
            if prev_nonspace >= 0 and content[prev_nonspace] == "<":
                regex_allowed = False
                i += 1
                continue
            out[i] = " "
            i += 1
            in_class = False
            while i < n:
                c = content[i]
                if c == "\\":
                    out[i] = " "
                    i += 1
                    if i < n and content[i] not in "\r\n":
                        out[i] = " "
                        i += 1
                    continue
                if c in "\r\n":
                    break
                if c == "[":
                    in_class = True
                    out[i] = " "
                    i += 1
                    continue
                if c == "]":
                    in_class = False
                    out[i] = " "
                    i += 1
                    continue
                if c == "/" and not in_class:
                    out[i] = " "
                    i += 1
                    while i < n and (content[i].isalnum() or content[i] in "_$"):
                        out[i] = " "
                        i += 1
                    break
                out[i] = " "
                i += 1
            regex_allowed = False
            continue

        if ch.isalpha() or ch in "_$":
            j = i
            while j < n and (content[j].isalnum() or content[j] in "_$"):
                j += 1
            word = content[i:j]
            regex_allowed = word in _JS_REGEX_PREFIX_KEYWORDS
            i = j
            continue

        if ch.isdigit():
            j = i
            while j < n and (content[j].isalnum() or content[j] in "._"):
                j += 1
            regex_allowed = False
            i = j
            continue

        if ch in ")]}":
            regex_allowed = False
            i += 1
            continue

        if ch in "+-" and nxt == ch:
            regex_allowed = False
            i += 2
            continue

        if ch.isspace():
            i += 1
            continue

        # Other punctuation/operators generally allow an expression to follow.
        regex_allowed = True
        i += 1

    return _MaskedSource(original=content, masked="".join(out), strings=strings)


def _scan_go(content: str) -> _MaskedSource:
    """Mask Go comments and string/rune/raw-string literals."""
    n = len(content)
    out = list(content)
    strings: Dict[int, str] = {}
    i = 0

    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""

        if ch == "/" and nxt == "/":
            while i < n and content[i] not in "\r\n":
                out[i] = " "
                i += 1
            continue

        if ch == "/" and nxt == "*":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n:
                if content[i] == "*" and i + 1 < n and content[i + 1] == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    break
                if content[i] not in "\r\n":
                    out[i] = " "
                i += 1
            continue

        if ch in ('"', "'", "`"):
            start = i
            quote = ch
            i += 1
            closed = False
            raw_multiline = quote == "`"
            while i < n:
                c = content[i]
                if c == "\\" and quote != "`":
                    out[i] = " "
                    i += 1
                    if i < n:
                        if content[i] in "\r\n":
                            i += 1
                        else:
                            out[i] = " "
                            i += 1
                    continue
                if c == quote:
                    closed = True
                    i += 1
                    break
                if c in "\r\n":
                    if raw_multiline:
                        i += 1
                        continue
                    break
                out[i] = " "
                i += 1
            raw = content[start:i]
            if closed:
                strings[start] = _decode_escaped_string(raw, quote)
            continue

        i += 1

    return _MaskedSource(original=content, masked="".join(out), strings=strings)


# ---------------------------------------------------------------------------
# Shared structural helpers
# ---------------------------------------------------------------------------


def _line_starts(text: str) -> List[int]:
    starts = [0]
    for idx, ch in enumerate(text):
        if ch == "\n":
            starts.append(idx + 1)
    return starts


def _offset_to_line_col(line_starts: List[int], offset: int) -> Tuple[int, int]:
    offset = max(0, offset)
    idx = bisect_right(line_starts, offset) - 1
    if idx < 0:
        idx = 0
    return idx + 1, offset - line_starts[idx]


def _compute_bracket_pairs(text: str) -> Dict[int, int]:
    """Map each balanced opening bracket offset to its closing bracket."""
    stacks: Dict[str, List[int]] = {"(": [], "[": [], "{": []}
    open_for = {")": "(", "]": "[", "}": "{"}
    pairs: Dict[int, int] = {}
    for idx, ch in enumerate(text):
        if ch in stacks:
            stacks[ch].append(idx)
        elif ch in open_for:
            stack = stacks[open_for[ch]]
            if stack:
                opener = stack.pop()
                pairs[opener] = idx
    return pairs


def _find_block_after(
    masked: str, search_from: int, pairs: Dict[int, int]
) -> Tuple[Optional[int], Optional[int]]:
    """Find the next brace-delimited block starting at/after search_from."""
    open_pos = masked.find("{", search_from)
    if open_pos == -1:
        return None, None
    close_pos = pairs.get(open_pos)
    return open_pos, close_pos if close_pos is not None else open_pos


def _find_expression_end(
    masked: str,
    start: int,
    pairs: Dict[int, int],
) -> int:
    """Find a reasonable end offset for an expression-bodied arrow/type alias."""
    n = len(masked)
    pos = start
    while pos < n and masked[pos] in " \t\r\n":
        pos += 1
    if pos < n and masked[pos] == "{":
        close = pairs.get(pos)
        return close if close is not None else n - 1
    while pos < n:
        ch = masked[pos]
        if ch in "([{":
            close = pairs.get(pos)
            if close is not None:
                pos = close + 1
                continue
        elif ch in ")]}":
            return max(start, pos - 1)
        elif ch == ";":
            return pos
        elif ch == "\n":
            # Continue only if there is an open construct; top-level newline
            # terminates most expression-bodied forms without semicolons.
            return max(start, pos - 1)
        pos += 1
    return n - 1


@dataclass
class _SymbolMeta:
    symbol: SymbolRecord
    name_offset: int
    body_start: Optional[int] = None
    body_end: Optional[int] = None
    qualified_name: str = ""
    is_scope: bool = False


@dataclass
class _ExtractionState:
    masked: str
    line_starts: List[int]
    pairs: Dict[int, int]
    symbols: List[SymbolRecord] = field(default_factory=list)
    symbol_meta: List[_SymbolMeta] = field(default_factory=list)
    imports: List[ImportRecord] = field(default_factory=list)
    import_offsets: List[int] = field(default_factory=list)
    declaration_offsets: set = field(default_factory=set)
    excluded_call_ranges: List[Tuple[int, int]] = field(default_factory=list)
    _calls: List[CallRecord] = field(default_factory=list)

    def add_symbol(
        self,
        name: str,
        kind: str,
        name_offset: int,
        *,
        start_line_offset: Optional[int] = None,
        end_offset: Optional[int] = None,
        parent: Optional[str] = None,
        docstring: Optional[str] = None,
        body_start: Optional[int] = None,
        body_end: Optional[int] = None,
        is_scope: bool = False,
    ) -> _SymbolMeta:
        start_line, _ = _offset_to_line_col(
            self.line_starts, name_offset if start_line_offset is None else start_line_offset
        )
        end_line = start_line
        if end_offset is not None:
            end_line, _ = _offset_to_line_col(self.line_starts, end_offset)
        if body_end is not None:
            body_end_line, _ = _offset_to_line_col(self.line_starts, body_end)
            end_line = max(end_line, body_end_line)
        symbol = SymbolRecord(
            id=None,
            file_id=0,
            name=name,
            kind=kind,
            parent_symbol=parent,
            start_line=start_line,
            end_line=end_line,
            docstring=docstring,
        )
        self.symbols.append(symbol)
        meta = _SymbolMeta(
            symbol=symbol,
            name_offset=name_offset,
            body_start=body_start,
            body_end=body_end,
            qualified_name=name,
            is_scope=is_scope,
        )
        self.symbol_meta.append(meta)
        self.declaration_offsets.add(name_offset)
        return meta

    def add_import(
        self,
        module: Optional[str],
        name: Optional[str] = None,
        alias: Optional[str] = None,
        is_from: bool = False,
        offset: int = 0,
    ) -> None:
        if not module:
            return
        self.imports.append(
            ImportRecord(
                id=None,
                file_id=0,
                module=module,
                name=name,
                alias=alias,
                is_from=is_from,
            )
        )
        self.import_offsets.append(offset)

    def sorted_imports(self) -> List[ImportRecord]:
        # Stable sort keeps binding order within a single import declaration.
        ordered = sorted(
            zip(self.import_offsets, range(len(self.imports)), self.imports),
            key=lambda item: (item[0], item[1]),
        )
        return [item[2] for item in ordered]

    def resolve_parents_and_scopes(self) -> None:
        """Assign qualified names and parents for nested lexical scopes."""
        ordered = sorted(
            self.symbol_meta,
            key=lambda meta: (
                (meta.body_end - meta.body_start)
                if meta.body_start is not None and meta.body_end is not None
                else 10**18
            ),
        )
        computed: Dict[int, str] = {}

        def enclosing(meta: _SymbolMeta) -> Optional[_SymbolMeta]:
            candidates = [
                candidate
                for candidate in self.symbol_meta
                if candidate is not meta
                and candidate.body_start is not None
                and candidate.body_end is not None
                and candidate.symbol.kind
                in ("class", "function", "async_function", "method")
                and candidate.body_start <= meta.name_offset <= candidate.body_end
            ]
            if not candidates:
                return None
            return min(
                candidates,
                key=lambda candidate: (candidate.body_end - candidate.body_start),
            )

        def qualified(meta: _SymbolMeta) -> str:
            key = id(meta)
            if key in computed:
                return computed[key]
            parent_meta = enclosing(meta)
            if parent_meta is None or parent_meta is meta:
                # Receiver methods (e.g. Go ``func (s *Server) Start``) are
                # declared outside the struct/interface body, but still carry
                # a parent symbol. Qualify them so call-graph lookups by
                # ``Server.Start`` work just like class methods elsewhere.
                if meta.symbol.parent_symbol:
                    value = f"{meta.symbol.parent_symbol}.{meta.symbol.name}"
                else:
                    value = meta.symbol.name
            else:
                parent_qual = qualified(parent_meta)
                if meta.symbol.kind == "class":
                    value = meta.symbol.name
                else:
                    value = f"{parent_qual}.{meta.symbol.name}"
                    if meta.symbol.parent_symbol is None:
                        meta.symbol.parent_symbol = parent_qual
            computed[key] = value
            meta.qualified_name = value
            return value

        for meta in ordered:
            qualified(meta)
        for meta in self.symbol_meta:
            if meta.symbol.kind in ("function", "async_function", "method"):
                parent_meta = enclosing(meta)
                if (
                    parent_meta is not None
                    and meta.symbol.kind == "method"
                    and parent_meta.symbol.kind == "class"
                ):
                    meta.symbol.parent_symbol = qualified(parent_meta)

    def scope_for_offset(self, offset: int) -> Optional[str]:
        scopes = [
            meta
            for meta in self.symbol_meta
            if meta.is_scope
            and meta.body_start is not None
            and meta.body_end is not None
            and meta.body_start <= offset <= meta.body_end
        ]
        if not scopes:
            return None
        best = min(scopes, key=lambda meta: (meta.body_end - meta.body_start))
        return best.qualified_name or best.symbol.name

    def finalize_calls(self, calls: List[CallRecord]) -> None:
        self._calls = calls

    def sorted_symbols(self) -> List[SymbolRecord]:
        return sorted(
            self.symbols,
            key=lambda sym: (sym.start_line, sym.name, sym.kind, sym.parent_symbol or ""),
        )

    def sorted_calls(self) -> List[CallRecord]:
        return sorted(self._calls, key=lambda c: (c.line, c.col, c.callee_name))


# ---------------------------------------------------------------------------
# Shared call extraction
# ---------------------------------------------------------------------------

_JS_CALL_RE = re.compile(
    r"(?<![\w$])(?P<callee>[A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*)*)\s*(?:\?\.\s*)?\("
)
_GO_CALL_RE = re.compile(
    r"(?<![\w])(?P<callee>[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)\s*\("
)

_JS_CALL_KEYWORDS = {
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "with",
    "function",
    "return",
    "class",
    "extends",
    "import",
    "export",
    "typeof",
    "instanceof",
    "void",
    "delete",
    "await",
    "yield",
    "in",
    "of",
    "do",
    "else",
    "try",
    "throw",
    "case",
    "default",
    "new",
    "constructor",
    "async",
    "static",
    "get",
    "set",
    "const",
    "let",
    "var",
    "require",
}

_GO_CALL_KEYWORDS = {
    "break",
    "default",
    "func",
    "interface",
    "select",
    "case",
    "defer",
    "go",
    "map",
    "struct",
    "chan",
    "else",
    "goto",
    "package",
    "switch",
    "const",
    "fallthrough",
    "if",
    "range",
    "continue",
    "for",
    "import",
    "return",
    "var",
    "type",
}


def _extract_calls(
    state: _ExtractionState,
    pattern: re.Pattern,
    keywords: set,
) -> List[CallRecord]:
    calls: List[CallRecord] = []
    for match in pattern.finditer(state.masked):
        raw_callee = match.group("callee")
        callee = re.sub(r"\s+", "", raw_callee).replace("?.", ".")
        if "." not in callee and callee in keywords:
            continue
        callee_offset = match.start("callee")
        if callee_offset in state.declaration_offsets:
            continue
        if any(
            start <= callee_offset <= end
            for start, end in state.excluded_call_ranges
        ):
            continue
        line, col = _offset_to_line_col(state.line_starts, callee_offset)
        caller = state.scope_for_offset(callee_offset)
        calls.append(
            CallRecord(
                id=None,
                file_id=0,
                caller_symbol=caller,
                callee_name=callee,
                line=line,
                col=col,
            )
        )
    return calls


# ---------------------------------------------------------------------------
# JavaScript / TypeScript extractor
# ---------------------------------------------------------------------------

_JS_IDENT = r"[A-Za-z_$][\w$]*"

_JS_CLASS_RE = re.compile(rf"(?<![\w$])class\s+(?P<name>{_JS_IDENT})")

_JS_FUNCTION_DECL_RE = re.compile(
    rf"(?<![\w$])(?P<async>async\s+)?function\s*(?:\*\s*)?(?P<name>{_JS_IDENT})\s*(?=\()"
)

_JS_VAR_NAME_RE = re.compile(
    rf"(?m)(?:^|[;{{}}])\s*(?:export\s+)?(?:default\s+)?(?:const|let|var)\s+(?P<name>{_JS_IDENT})\b"
)

_JS_EXPORT_ASSIGN_RE = re.compile(
    rf"(?m)(?:^|[;{{}}])\s*(?:module\s*\.\s*)?exports\s*\.\s*(?P<name>{_JS_IDENT})\s*="
)

_JS_TS_INTERFACE_RE = re.compile(
    rf"(?<![\w$])(?:export\s+)?(?:declare\s+)?interface\s+(?P<name>{_JS_IDENT})"
)

_JS_TS_TYPE_RE = re.compile(
    rf"(?<![\w$])(?:export\s+)?(?:declare\s+)?type\s+(?P<name>{_JS_IDENT})\s*(?:<[^>{{}};]*>)?\s*="
)

_JS_METHOD_RE = re.compile(
    r"(?P<mods>(?:(?:public|private|protected|static|async|get|set|readonly|abstract|override|declare|accessor)\s+)*)"
    rf"(?:\*\s*)?(?P<name>{_JS_IDENT}|#[\w$]+)\s*\??\s*(?:<[^<>()]*>)?\s*\("
)

_JS_ES_IMPORT_RE = re.compile(
    rf"(?<![\w$])import\s+(?:"
    rf"(?P<side_quote>['\"])\s*(?P=side_quote)"
    rf"|"
    rf"(?P<clause>(?:type\s+)?"
    rf"(?:(?P<default>{_JS_IDENT})\s*,?\s*)?"
    rf"(?:(?P<namespace>\*\s*as\s+{_JS_IDENT})|(?P<named>\{{[^{{}}]*\}}))?"
    rf"\s*from\s*(?P<from_quote>['\"])\s*(?P=from_quote))"
    rf")"
)

_JS_EXPORT_FROM_RE = re.compile(
    rf"(?<![\w$])export\s+(?:type\s+)?"
    rf"(?:(?P<star>\*)(?:\s+as\s+(?P<star_alias>{_JS_IDENT}))?|(?P<named>\{{[^{{}}]*\}}))"
    rf"\s*from\s*(?P<quote>['\"])\s*(?P=quote)"
)

_JS_REQUIRE_RE = re.compile(
    r"(?<![\w$.])require\s*\(\s*(?P<quote>['\"])\s*(?P=quote)\s*\)"
)

_JS_REQUIRE_DESTRUCTURE_PREFIX_RE = re.compile(
    r"(?:const|let|var)\s*\{\s*(?P<names>[^{}]*?)\s*\}\s*=\s*$"
)

_JS_REQUIRE_ALIAS_PREFIX_RE = re.compile(
    rf"(?:(?:const|let|var)|import)\s+(?P<alias>{_JS_IDENT})\s*=\s*$"
)


def _js_skip_ws(masked: str, pos: int) -> int:
    n = len(masked)
    while pos < n and masked[pos].isspace():
        pos += 1
    return pos


def _js_parse_assignment_rhs(
    state: _ExtractionState,
    rhs_offset: int,
) -> Optional[Tuple[str, int, Optional[int], Optional[int]]]:
    """Inspect the RHS of an assignment for an arrow/function expression.

    Returns ``(kind, async_flag_offsetless, body_start, body_end)`` as
    ``(kind, rhs_start, body_start, body_end)`` or ``None``. The second tuple
    element is unused placeholder to keep the helper return simple; callers
    use the first and last two.
    """
    masked = state.masked
    n = len(masked)
    pos = _js_skip_ws(masked, rhs_offset)
    is_async = False
    if masked.startswith("async", pos):
        end_word = pos + 5
        if end_word < n and (masked[end_word].isspace() or masked[end_word] == "("):
            is_async = True
            pos = _js_skip_ws(masked, end_word)

    if masked.startswith("function", pos):
        after_kw = pos + len("function")
        if after_kw < n and (masked[after_kw].isspace() or masked[after_kw] in "*("):
            scan = _js_skip_ws(masked, after_kw)
            if scan < n and masked[scan] == "*":
                scan = _js_skip_ws(masked, scan + 1)
            if scan < n and (masked[scan].isalpha() or masked[scan] in "_$"):
                while scan < n and (masked[scan].isalnum() or masked[scan] in "_$"):
                    scan += 1
                scan = _js_skip_ws(masked, scan)
            if scan < n and masked[scan] == "(":
                close = state.pairs.get(scan)
                if close is not None:
                    body_open, body_close = _find_block_after(masked, close + 1, state.pairs)
                    if body_open is not None and body_close is not None:
                        return (
                            "async_function" if is_async else "function",
                            pos,
                            body_open,
                            body_close,
                        )
        return None

    is_generic = False
    if pos < n and masked[pos] == "<":
        close_angle = masked.find(">", pos + 1)
        if close_angle != -1:
            is_generic = True
            pos = _js_skip_ws(masked, close_angle + 1)

    arrow_pos: Optional[int] = None
    if pos < n and masked[pos] == "(":
        close = state.pairs.get(pos)
        if close is not None:
            after = _js_skip_ws(masked, close + 1)
            if after < n and masked[after] == ":":
                # TypeScript return type annotation before the arrow.
                arrow_match = re.match(r":\s*[^=;{}\n]+\s*=>", masked[after:])
                if arrow_match:
                    arrow_pos = after + arrow_match.end() - 2
            elif masked.startswith("=>", after):
                arrow_pos = after
    elif pos < n and (masked[pos].isalpha() or masked[pos] in "_$"):
        j = pos
        while j < n and (masked[j].isalnum() or masked[j] in "_$"):
            j += 1
        after = _js_skip_ws(masked, j)
        if masked.startswith("=>", after):
            arrow_pos = after
    elif is_generic:
        pos = _js_skip_ws(masked, pos)
        if pos < n and masked[pos] == "(":
            close = state.pairs.get(pos)
            if close is not None:
                after = _js_skip_ws(masked, close + 1)
                if masked.startswith("=>", after):
                    arrow_pos = after

    if arrow_pos is None:
        return None

    body_start = arrow_pos + 2
    scan = _js_skip_ws(masked, body_start)
    if scan < n and masked[scan] == "{":
        body_close = state.pairs.get(scan)
        if body_close is None:
            body_close = len(masked) - 1
        return (
            "async_function" if is_async else "function",
            pos,
            scan,
            body_close,
        )
    expr_end = _find_expression_end(masked, body_start, state.pairs)
    return (
        "async_function" if is_async else "function",
        pos,
        body_start,
        expr_end,
    )


def _js_find_assignment_equals(masked: str, start: int) -> Optional[int]:
    """Find the assignment '=' after a declaration name, skipping type '=>'."""
    n = len(masked)
    pos = start
    paren_depth = 0
    bracket_depth = 0
    brace_depth = 0
    while pos < n:
        ch = masked[pos]
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif ch == "{":
            brace_depth += 1
        elif ch == "}":
            if bracket_depth == 0 and paren_depth == 0 and brace_depth == 0:
                return None
            brace_depth = max(0, brace_depth - 1)
        elif ch == ";" and paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
            return None
        elif ch == "=" and paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
            nxt = masked[pos + 1] if pos + 1 < n else ""
            if nxt == ">":
                pos += 2
                continue
            if nxt == "=":
                pos += 2
                continue
            return pos
        elif ch == "\n" and paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
            # Allow a line break only when the next non-space token is clearly
            # an expression continuation introduced by '=' at end of previous
            # line or the name line ended with a type annotation. A conservative
            # single-line search avoids bleeding into the next declaration.
            prev = pos - 1
            while prev >= start and masked[prev] in " \t\r":
                prev -= 1
            if prev < start or masked[prev] not in "=:,|&<(":
                return None
        pos += 1
    return None


def _js_parse_named_import_bindings(text: str) -> List[Tuple[str, Optional[str]]]:
    bindings: List[Tuple[str, Optional[str]]] = []
    text = text.strip()
    if text.startswith("{") and text.endswith("}"):
        text = text[1:-1]
    for raw_item in text.split(","):
        item = raw_item.strip()
        if not item:
            continue
        if item.startswith("type "):
            item = item[5:].strip()
        match = re.match(rf"^({_JS_IDENT})(?:\s+as\s+({_JS_IDENT}))?$", item)
        if not match:
            continue
        bindings.append((match.group(1), match.group(2)))
    return bindings


def _js_parse_destructure_names(text: str) -> List[Tuple[str, Optional[str]]]:
    bindings: List[Tuple[str, Optional[str]]] = []
    for raw_item in text.split(","):
        item = raw_item.strip()
        if not item:
            continue
        # Strip default values without trying to evaluate them.
        item = item.split("=", 1)[0].strip()
        match = re.match(rf"^({_JS_IDENT})(?:\s*:\s*({_JS_IDENT}))?$", item)
        if not match:
            continue
        bindings.append((match.group(1), match.group(2)))
    return bindings


def _extract_js_ts(content: str, rel_path: str) -> Tuple[List[SymbolRecord], List[ImportRecord], List[CallRecord]]:
    scanned = _scan_js_like(content)
    masked = scanned.masked
    line_starts = _line_starts(masked)
    pairs = _compute_bracket_pairs(masked)
    state = _ExtractionState(masked=masked, line_starts=line_starts, pairs=pairs)

    # Classes and their direct methods.
    class_records: List[Tuple[_SymbolMeta, int, int]] = []
    for match in _JS_CLASS_RE.finditer(masked):
        name = match.group("name")
        search_from = match.end()
        body_open, body_close = _find_block_after(masked, search_from, pairs)
        meta = state.add_symbol(
            name,
            "class",
            match.start("name"),
            end_offset=body_close,
            body_start=body_open,
            body_end=body_close,
        )
        if body_open is not None and body_close is not None:
            class_records.append((meta, body_open, body_close))

    for class_meta, body_open, body_close in class_records:
        pos = body_open + 1
        while pos < body_close:
            ch = masked[pos]
            if ch == "{":
                close = pairs.get(pos)
                pos = (close + 1) if close is not None else pos + 1
                continue
            if ch == "}":
                pos += 1
                continue
            if ch == "@":
                newline = masked.find("\n", pos)
                pos = body_close if newline == -1 or newline > body_close else newline + 1
                continue
            if ch in " \t\r\n;":
                pos += 1
                continue
            method_match = _JS_METHOD_RE.match(masked, pos)
            if method_match is None:
                pos += 1
                continue
            name = method_match.group("name")
            open_paren = method_match.end() - 1
            close_paren = pairs.get(open_paren)
            if close_paren is None:
                pos = open_paren + 1
                continue
            # Look for an optional return type and then either '{' (body) or
            # ';' (TS overload/declaration signature).
            scan = _js_skip_ws(masked, close_paren + 1)
            if scan < body_close and masked[scan] == ":":
                brace_pos = masked.find("{", scan + 1, body_close)
                semi_pos = masked.find(";", scan + 1, body_close)
                if semi_pos != -1 and (brace_pos == -1 or semi_pos < brace_pos):
                    scan = semi_pos
                elif brace_pos != -1:
                    scan = brace_pos
            if scan < body_close and masked[scan] == "{":
                method_close = pairs.get(scan)
                if method_close is None:
                    method_close = body_close
                state.add_symbol(
                    name,
                    "method",
                    method_match.start("name"),
                    end_offset=method_close,
                    parent=class_meta.symbol.name,
                    body_start=scan,
                    body_end=method_close,
                    is_scope=True,
                )
                pos = method_close + 1
                continue
            if scan < body_close and masked[scan] == ";":
                state.add_symbol(
                    name,
                    "method",
                    method_match.start("name"),
                    start_line_offset=method_match.start(),
                    end_offset=scan,
                    parent=class_meta.symbol.name,
                )
                pos = scan + 1
                continue
            # Field initializer or something else: advance past the matched
            # name so nested arrow/function expressions can be scanned normally.
            pos = method_match.start() + 1

    # Function declarations (including named function expressions).
    for match in _JS_FUNCTION_DECL_RE.finditer(masked):
        is_async = bool(match.group("async"))
        open_paren = match.end()
        close_paren = pairs.get(open_paren)
        if close_paren is None:
            continue
        body_open, body_close = _find_block_after(masked, close_paren + 1, pairs)
        state.add_symbol(
            match.group("name"),
            "async_function" if is_async else "function",
            match.start("name"),
            start_line_offset=match.start(),
            end_offset=body_close if body_close is not None else close_paren,
            body_start=body_open,
            body_end=body_close,
            is_scope=body_open is not None and body_close is not None,
        )

    # Variable declarations assigned arrow functions or function expressions.
    for match in _JS_VAR_NAME_RE.finditer(masked):
        name = match.group("name")
        eq_pos = _js_find_assignment_equals(masked, match.end("name"))
        if eq_pos is None:
            continue
        parsed_rhs = _js_parse_assignment_rhs(state, eq_pos + 1)
        if parsed_rhs is None:
            continue
        kind, _rhs_start, body_start, body_end = parsed_rhs
        state.add_symbol(
            name,
            kind,
            match.start("name"),
            start_line_offset=match.start("name"),
            end_offset=body_end,
            body_start=body_start,
            body_end=body_end,
            is_scope=True,
        )

    # CommonJS exports.foo = function/arrow assignments.
    for match in _JS_EXPORT_ASSIGN_RE.finditer(masked):
        parsed_rhs = _js_parse_assignment_rhs(state, match.end())
        if parsed_rhs is None:
            continue
        kind, _rhs_start, body_start, body_end = parsed_rhs
        state.add_symbol(
            match.group("name"),
            kind,
            match.start("name"),
            start_line_offset=match.start("name"),
            end_offset=body_end,
            body_start=body_start,
            body_end=body_end,
            is_scope=True,
        )

    # TypeScript interfaces and type aliases.
    for match in _JS_TS_INTERFACE_RE.finditer(masked):
        body_open, body_close = _find_block_after(masked, match.end(), pairs)
        meta = state.add_symbol(
            match.group("name"),
            "interface",
            match.start("name"),
            start_line_offset=match.start(),
            end_offset=body_close,
            body_start=body_open,
            body_end=body_close,
        )
        if body_open is not None and body_close is not None:
            state.excluded_call_ranges.append((body_open, body_close))
        _ = meta

    for match in _JS_TS_TYPE_RE.finditer(masked):
        end = _find_expression_end(masked, match.end(), pairs)
        state.add_symbol(
            match.group("name"),
            "type",
            match.start("name"),
            start_line_offset=match.start(),
            end_offset=end,
        )
        state.excluded_call_ranges.append((match.start(), end))

    state.resolve_parents_and_scopes()

    # ES import declarations and re-exports.
    for match in _JS_ES_IMPORT_RE.finditer(masked):
        import_offset = match.start()
        if match.group("side_quote") is not None:
            quote_offset = match.start("side_quote")
            module = scanned.strings.get(quote_offset)
            state.add_import(module, offset=import_offset)
            continue
        quote_offset = match.start("from_quote")
        module = scanned.strings.get(quote_offset)
        if not module:
            continue
        if match.group("default"):
            state.add_import(
                module,
                name="default",
                alias=match.group("default"),
                is_from=True,
                offset=import_offset,
            )
        namespace = match.group("namespace")
        if namespace:
            ns_match = re.match(rf"\*\s*as\s+({_JS_IDENT})", namespace)
            if ns_match:
                state.add_import(
                    module,
                    name="*",
                    alias=ns_match.group(1),
                    is_from=True,
                    offset=import_offset,
                )
        named = match.group("named")
        if named:
            for imported_name, alias in _js_parse_named_import_bindings(named):
                state.add_import(
                    module,
                    name=imported_name,
                    alias=alias,
                    is_from=True,
                    offset=import_offset,
                )

    for match in _JS_EXPORT_FROM_RE.finditer(masked):
        import_offset = match.start()
        module = scanned.strings.get(match.start("quote"))
        if not module:
            continue
        if match.group("star") is not None:
            state.add_import(
                module,
                name="*",
                alias=match.group("star_alias"),
                is_from=True,
                offset=import_offset,
            )
        else:
            for imported_name, alias in _js_parse_named_import_bindings(
                match.group("named") or ""
            ):
                state.add_import(
                    module,
                    name=imported_name,
                    alias=alias,
                    is_from=True,
                    offset=import_offset,
                )

    # CommonJS require(...) with assignment/destructuring context detection.
    for match in _JS_REQUIRE_RE.finditer(masked):
        module = scanned.strings.get(match.start("quote"))
        if not module:
            continue
        require_offset = match.start()
        line_start = masked.rfind("\n", 0, require_offset) + 1
        prefix = masked[line_start:require_offset]
        # Include the previous line if the require call starts a continuation.
        if not prefix.strip():
            prev_line_start = masked.rfind("\n", 0, max(0, line_start - 1)) + 1
            prefix = masked[prev_line_start:require_offset]

        destructure_match = _JS_REQUIRE_DESTRUCTURE_PREFIX_RE.search(prefix)
        if destructure_match:
            for imported_name, alias in _js_parse_destructure_names(
                destructure_match.group("names")
            ):
                state.add_import(
                    module,
                    name=imported_name,
                    alias=alias,
                    is_from=True,
                    offset=require_offset,
                )
            continue
        alias_match = _JS_REQUIRE_ALIAS_PREFIX_RE.search(prefix)
        if alias_match:
            state.add_import(
                module,
                name=None,
                alias=alias_match.group("alias"),
                is_from=False,
                offset=require_offset,
            )
        else:
            # Bare side-effect require(...).
            state.add_import(module, offset=require_offset)

    calls = _extract_calls(state, _JS_CALL_RE, _JS_CALL_KEYWORDS)
    state.finalize_calls(calls)
    return state.sorted_symbols(), state.sorted_imports(), state.sorted_calls()


# ---------------------------------------------------------------------------
# Go extractor
# ---------------------------------------------------------------------------

_GO_FUNC_RE = re.compile(
    r"(?m)^[ \t]*func\s+(?:(?P<recv>\([^()\n]*\))\s+)?"
    r"(?P<name>[A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\("
)

_GO_TYPE_SINGLE_RE = re.compile(
    r"(?m)^[ \t]*type\s+(?P<name>[A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s+"
    r"(?P<kind>struct|interface|=|[^\s(])"
)

_GO_TYPE_GROUP_RE = re.compile(
    r"(?ms)^[ \t]*type\s*\((?P<body>.*?)^[ \t]*\)"
)

_GO_TYPE_SPEC_RE = re.compile(
    r"(?m)(?:^|\n)[ \t]*(?P<name>[A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s+"
    r"(?P<kind>struct|interface|=|[^\s(])"
)

_GO_IMPORT_BLOCK_RE = re.compile(r"(?ms)^[ \t]*import\s*\((?P<body>.*?)\)")

_GO_IMPORT_SPEC_RE = re.compile(
    r"(?:(?P<alias>[A-Za-z_]\w*|\.)\s+)?(?P<quote>[\"`])\s*(?P=quote)"
)

_GO_IMPORT_SINGLE_RE = re.compile(
    r"(?m)^[ \t]*import\s+(?:(?P<alias>[A-Za-z_]\w*|\.)\s+)?"
    r"(?P<quote>[\"`])\s*(?P=quote)"
)


def _go_receiver_type(receiver: str) -> Optional[str]:
    inner = receiver.strip()
    if inner.startswith("(") and inner.endswith(")"):
        inner = inner[1:-1].strip()
    if not inner:
        return None
    # Receiver forms: ``T``, ``r T``, ``r *T``, ``r *T[K]``.
    tokens = inner.split()
    if len(tokens) >= 2:
        type_token = tokens[-1]
    else:
        type_token = tokens[0]
    type_token = type_token.lstrip("*")
    if "[" in type_token:
        type_token = type_token.split("[", 1)[0]
    return type_token or None


def _go_type_kind(token: str) -> str:
    if token == "struct":
        return "struct"
    if token == "interface":
        return "interface"
    return "type"


def _add_go_type(
    state: _ExtractionState,
    name: str,
    kind_token: str,
    name_offset: int,
    declaration_offset: int,
    search_from: int,
) -> None:
    kind = _go_type_kind(kind_token)
    body_open: Optional[int] = None
    body_close: Optional[int] = None
    if kind in ("struct", "interface"):
        body_open, body_close = _find_block_after(state.masked, search_from, state.pairs)
    end_offset: Optional[int] = body_close
    if end_offset is None and kind == "type":
        newline = state.masked.find("\n", search_from)
        end_offset = (newline - 1) if newline != -1 else len(state.masked) - 1
    meta = state.add_symbol(
        name,
        kind,
        name_offset,
        start_line_offset=declaration_offset,
        end_offset=end_offset,
        body_start=body_open,
        body_end=body_close,
    )
    if kind in ("struct", "interface") and body_open is not None and body_close is not None:
        state.excluded_call_ranges.append((body_open, body_close))
    _ = meta


def _extract_go(content: str, rel_path: str) -> Tuple[List[SymbolRecord], List[ImportRecord], List[CallRecord]]:
    scanned = _scan_go(content)
    masked = scanned.masked
    line_starts = _line_starts(masked)
    pairs = _compute_bracket_pairs(masked)
    state = _ExtractionState(masked=masked, line_starts=line_starts, pairs=pairs)

    # Imports first (single declarations and grouped blocks).
    for match in _GO_IMPORT_SINGLE_RE.finditer(masked):
        module = scanned.strings.get(match.start("quote"))
        if module:
            alias = match.group("alias")
            state.add_import(
                module,
                name=None,
                alias=alias,
                is_from=False,
                offset=match.start(),
            )

    for block in _GO_IMPORT_BLOCK_RE.finditer(masked):
        body_start = block.start("body")
        body = block.group("body")
        for spec in _GO_IMPORT_SPEC_RE.finditer(body):
            module = scanned.strings.get(body_start + spec.start("quote"))
            if module:
                alias = spec.group("alias")
                state.add_import(
                    module,
                    name=None,
                    alias=alias,
                    is_from=False,
                    offset=body_start + spec.start(),
                )

    # Functions and receiver methods.
    for match in _GO_FUNC_RE.finditer(masked):
        receiver_group = match.group("recv")
        receiver_type = _go_receiver_type(receiver_group) if receiver_group else None
        open_paren = match.end() - 1
        close_paren = pairs.get(open_paren)
        if close_paren is None:
            continue
        body_open, body_close = _find_block_after(masked, close_paren + 1, pairs)
        state.add_symbol(
            match.group("name"),
            "method" if receiver_type else "function",
            match.start("name"),
            start_line_offset=match.start(),
            end_offset=body_close if body_close is not None else close_paren,
            parent=receiver_type,
            body_start=body_open,
            body_end=body_close,
            is_scope=body_open is not None and body_close is not None,
        )

    # Type declarations: single and grouped, including structs/interfaces.
    grouped_ranges: List[Tuple[int, int]] = []
    for block in _GO_TYPE_GROUP_RE.finditer(masked):
        body_start = block.start("body")
        body = block.group("body")
        grouped_ranges.append((block.start(), block.end()))
        for spec in _GO_TYPE_SPEC_RE.finditer(body):
            name_offset = body_start + spec.start("name")
            declaration_offset = masked.rfind("\n", 0, name_offset) + 1
            kind_token = spec.group("kind")
            search_from = body_start + spec.end("kind")
            _add_go_type(
                state,
                spec.group("name"),
                kind_token,
                name_offset,
                declaration_offset,
                search_from,
            )

    for match in _GO_TYPE_SINGLE_RE.finditer(masked):
        if any(start <= match.start() <= end for start, end in grouped_ranges):
            continue
        # ``type ( ... )`` is not matched by _GO_TYPE_SINGLE_RE because it
        # requires a name before the kind token.
        _add_go_type(
            state,
            match.group("name"),
            match.group("kind"),
            match.start("name"),
            match.start(),
            match.end("kind"),
        )

    state.resolve_parents_and_scopes()
    calls = _extract_calls(state, _GO_CALL_RE, _GO_CALL_KEYWORDS)
    state.finalize_calls(calls)
    return state.sorted_symbols(), state.sorted_imports(), state.sorted_calls()


# ---------------------------------------------------------------------------
# Public source parsers (same return shape as parse_python_source)
# ---------------------------------------------------------------------------


def parse_javascript_source(
    content: str,
    rel_path: str,
    abs_path: str,
    mtime: float,
    size: int,
    sha256: str,
) -> ParsedFile:
    """Lexically extract JS/TS symbols, imports, and call sites."""
    has_syntax_error = False
    error_message: Optional[str] = None
    symbols: List[SymbolRecord] = []
    imports: List[ImportRecord] = []
    calls: List[CallRecord] = []
    try:
        symbols, imports, calls = _extract_js_ts(content, rel_path)
    except Exception as exc:  # pragma: no cover - defensive resilience
        has_syntax_error = True
        error_message = f"Lexical parse error: {exc}"
    return ParsedFile(
        rel_path=rel_path,
        abs_path=abs_path,
        mtime=mtime,
        size=size,
        sha256=sha256,
        content=content,
        symbols=symbols,
        imports=imports,
        calls=calls,
        has_syntax_error=has_syntax_error,
        error_message=error_message,
    )


def parse_go_source(
    content: str,
    rel_path: str,
    abs_path: str,
    mtime: float,
    size: int,
    sha256: str,
) -> ParsedFile:
    """Lexically extract Go symbols, imports, and call sites."""
    has_syntax_error = False
    error_message: Optional[str] = None
    symbols: List[SymbolRecord] = []
    imports: List[ImportRecord] = []
    calls: List[CallRecord] = []
    try:
        symbols, imports, calls = _extract_go(content, rel_path)
    except Exception as exc:  # pragma: no cover - defensive resilience
        has_syntax_error = True
        error_message = f"Lexical parse error: {exc}"
    return ParsedFile(
        rel_path=rel_path,
        abs_path=abs_path,
        mtime=mtime,
        size=size,
        sha256=sha256,
        content=content,
        symbols=symbols,
        imports=imports,
        calls=calls,
        has_syntax_error=has_syntax_error,
        error_message=error_message,
    )


# Friendly aliases for callers/tests that use more explicit names.
parse_js_ts_source = parse_javascript_source
parse_javascript_typescript_source = parse_javascript_source
