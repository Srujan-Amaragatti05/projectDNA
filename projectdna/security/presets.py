"""Built-in CEA permission grant bundles for low-friction onboarding.

Presets are convenience bundles only: every expanded permission is still
created as an individual, explicitly scoped grant through the background
service. The default-deny policy model is unchanged.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, Union

from projectdna.security.permissions import (
    Permission,
    RedactionPolicy,
    parse_redaction_policy,
)


@dataclass(frozen=True)
class GrantPreset:
    """A named bundle of permissions with a default redaction policy."""

    name: str
    permissions: Tuple[Permission, ...]
    default_redaction: RedactionPolicy


GRANT_PRESETS: Dict[str, GrantPreset] = {
    "readonly": GrantPreset(
        name="readonly",
        permissions=(
            Permission.PROJECT_DISCOVERY,
            Permission.PROJECT_STATUS,
            Permission.CODE_SEARCH,
            Permission.SYMBOL_SEARCH,
            Permission.FILE_CONTEXT,
        ),
        default_redaction=RedactionPolicy.REDACT,
    ),
    "search-only": GrantPreset(
        name="search-only",
        permissions=(
            Permission.PROJECT_DISCOVERY,
            Permission.PROJECT_STATUS,
            Permission.CODE_SEARCH,
            Permission.SYMBOL_SEARCH,
        ),
        default_redaction=RedactionPolicy.REDACT,
    ),
}


def get_preset(name: str) -> GrantPreset:
    """Return a preset by name (case-insensitive) or raise ValueError."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Preset name must be a non-empty string.")
    key = name.strip().lower()
    preset = GRANT_PRESETS.get(key)
    if preset is None:
        available = ", ".join(sorted(GRANT_PRESETS))
        raise ValueError(f"Unknown preset {name!r}. Available presets: {available}.")
    return preset


def expand_preset(
    name: str,
    redaction_policy: Optional[Union[str, RedactionPolicy]] = None,
) -> List[Tuple[Permission, RedactionPolicy]]:
    """Expand a named preset into ``(permission, redaction_policy)`` tuples.

    When ``redaction_policy`` is omitted, each tuple uses the preset's default
    redaction policy (``redact`` for all built-in presets).
    """
    preset = get_preset(name)
    if redaction_policy is None:
        policy = preset.default_redaction
    else:
        policy = parse_redaction_policy(redaction_policy)
    return [(permission, policy) for permission in preset.permissions]


# Descriptive alias for callers that prefer the full name.
expand_grant_preset = expand_preset
