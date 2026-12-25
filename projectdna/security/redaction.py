"""High-confidence secret detection and policy-driven redaction using stdlib re."""

from dataclasses import dataclass
import re
from typing import Optional, Tuple, Union

from projectdna.security.permissions import RedactionPolicy, parse_redaction_policy

_REDACTED_PREFIX = "[REDACTED:"
_IGNORED_GENERIC_VALUES = {"none", "null", "true", "false"}

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
_OPENAI_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])"
)
_GITHUB_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_])"
)
_AWS_ACCESS_KEY_RE = re.compile(
    r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"
)
_BEARER_TOKEN_RE = re.compile(
    r"(?i)\bBearer\s+(?P<value>[A-Za-z0-9._~+/=-]{8,})"
)
_GENERIC_ASSIGNMENT_RE = re.compile(
    r"""
    \b(?:
        password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|secret[_-]?key|
        private[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token
    )\b
    \s*(?::=|=|:)\s*
    (?P<quote>["']?)
    (?P<value>[^"'\s,;]{4,})
    (?P=quote)
    """,
    re.IGNORECASE | re.VERBOSE,
)

# Priority order avoids overlapping matches being double-counted: specific
# high-confidence credentials win over generic key/value assignments.
_PATTERN_SPECS = (
    ("private_key", _PRIVATE_KEY_RE, None),
    ("openai_api_key", _OPENAI_KEY_RE, None),
    ("github_token", _GITHUB_TOKEN_RE, None),
    ("aws_access_key", _AWS_ACCESS_KEY_RE, None),
    ("bearer_token", _BEARER_TOKEN_RE, "value"),
    ("generic_secret", _GENERIC_ASSIGNMENT_RE, "value"),
)


@dataclass(frozen=True)
class SecretDetection:
    """Location and type of a detected secret; never stores the secret value."""

    kind: str
    start: int
    end: int


@dataclass(frozen=True)
class RedactionResult:
    """Structured result of applying a redaction policy to text."""

    policy: str
    text: Optional[str]
    blocked: bool
    redacted_count: int
    detections: Tuple[SecretDetection, ...]


def detect_secrets(text: str) -> Tuple[SecretDetection, ...]:
    """Detect non-overlapping high-confidence secrets in text."""
    if not isinstance(text, str):
        raise TypeError("text must be a string.")

    candidates = []
    for priority, (kind, pattern, group_name) in enumerate(_PATTERN_SPECS):
        for match in pattern.finditer(text):
            if group_name is not None:
                start, end = match.span(group_name)
                value = match.group(group_name)
            else:
                start, end = match.span()
                value = match.group(0)

            if kind == "generic_secret":
                if value.upper().startswith(_REDACTED_PREFIX):
                    continue
                if value.lower() in _IGNORED_GENERIC_VALUES:
                    continue
            candidates.append((priority, start, end, kind))

    candidates.sort(key=lambda item: (item[0], item[1], item[2]))
    selected = []
    for priority, start, end, kind in candidates:
        if any(
            not (end <= existing.start or start >= existing.end)
            for existing in selected
        ):
            continue
        selected.append(SecretDetection(kind=kind, start=start, end=end))

    selected.sort(key=lambda detection: (detection.start, detection.end))
    return tuple(selected)


def apply_redaction(
    text: str,
    policy: Union[str, RedactionPolicy] = RedactionPolicy.REDACT,
) -> RedactionResult:
    """
    Apply a redaction policy to text.

    - redact: replace each detected secret with [REDACTED:<type>] and count matches.
    - block: withhold text (text=None, blocked=True) when any secret is detected.
    - allow: no-op.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string.")
    parsed_policy = parse_redaction_policy(policy)

    if parsed_policy is RedactionPolicy.ALLOW:
        return RedactionResult(
            policy=parsed_policy.value,
            text=text,
            blocked=False,
            redacted_count=0,
            detections=(),
        )

    detections = detect_secrets(text)
    if not detections:
        return RedactionResult(
            policy=parsed_policy.value,
            text=text,
            blocked=False,
            redacted_count=0,
            detections=(),
        )

    if parsed_policy is RedactionPolicy.BLOCK:
        return RedactionResult(
            policy=parsed_policy.value,
            text=None,
            blocked=True,
            redacted_count=len(detections),
            detections=detections,
        )

    pieces = []
    cursor = 0
    for detection in detections:
        pieces.append(text[cursor : detection.start])
        pieces.append(f"[REDACTED:{detection.kind}]")
        cursor = detection.end
    pieces.append(text[cursor:])
    return RedactionResult(
        policy=parsed_policy.value,
        text="".join(pieces),
        blocked=False,
        redacted_count=len(detections),
        detections=detections,
    )
