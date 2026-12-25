"""CEA permission and redaction-policy constants."""

from enum import Enum
from typing import Union


class Permission(str, Enum):
    """Permissions enforced by the CEA policy evaluator."""

    PROJECT_DISCOVERY = "PROJECT_DISCOVERY"
    PROJECT_STATUS = "PROJECT_STATUS"
    CODE_SEARCH = "CODE_SEARCH"
    SYMBOL_SEARCH = "SYMBOL_SEARCH"
    FILE_CONTEXT = "FILE_CONTEXT"


class RedactionPolicy(str, Enum):
    """Policies applied when secrets are detected in returned content."""

    BLOCK = "block"
    REDACT = "redact"
    ALLOW = "allow"


def parse_permission(value: Union[str, Permission]) -> Permission:
    """Return a Permission enum member or raise ValueError for unknown values."""
    if isinstance(value, Permission):
        return value
    if isinstance(value, str):
        try:
            return Permission(value)
        except ValueError:
            pass
    raise ValueError(f"Unknown permission: {value!r}")


def parse_redaction_policy(value: Union[str, RedactionPolicy]) -> RedactionPolicy:
    """Return a RedactionPolicy member or raise ValueError for unknown values."""
    if isinstance(value, RedactionPolicy):
        return value
    if isinstance(value, str):
        try:
            return RedactionPolicy(value.lower())
        except ValueError:
            pass
    raise ValueError(f"Unknown redaction policy: {value!r}")
