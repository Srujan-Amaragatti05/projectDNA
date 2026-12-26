"""Core CEA security engine: client auth, policy evaluation, redaction, and audit logging."""

from projectdna.security.audit import (
    DEFAULT_AUDIT_LIMIT,
    MAX_AUDIT_LIMIT,
    AuditLogRecord,
    list_audit_logs,
    list_recent_audit_logs,
    record_audit_log,
)
from projectdna.security.auth import (
    ClientAuthError,
    ClientIdentity,
    ClientRegistration,
    ClientRevokedError,
    InvalidClientTokenError,
    authenticate_client,
    create_client,
    find_client_by_token,
    get_client,
    hash_client_token,
    list_clients,
    revoke_client,
)
from projectdna.security.grants import (
    GrantRecord,
    create_grant,
    get_grant,
    list_grants,
    list_grants_for_client_permission,
    revoke_grant,
)
from projectdna.security.permissions import Permission, RedactionPolicy
from projectdna.security.presets import (
    GRANT_PRESETS,
    GrantPreset,
    expand_grant_preset,
    expand_preset,
    get_preset,
)
from projectdna.security.policy import (
    AuthorizationDecision,
    evaluate_policy,
    has_eligible_grant,
)
from projectdna.security.redaction import (
    RedactionResult,
    SecretDetection,
    apply_redaction,
    detect_secrets,
)

__all__ = [
    "AuditLogRecord",
    "AuthorizationDecision",
    "ClientAuthError",
    "ClientIdentity",
    "ClientRegistration",
    "ClientRevokedError",
    "DEFAULT_AUDIT_LIMIT",
    "GRANT_PRESETS",
    "GrantPreset",
    "GrantRecord",
    "InvalidClientTokenError",
    "MAX_AUDIT_LIMIT",
    "Permission",
    "RedactionPolicy",
    "RedactionResult",
    "SecretDetection",
    "apply_redaction",
    "authenticate_client",
    "create_client",
    "create_grant",
    "detect_secrets",
    "evaluate_policy",
    "expand_grant_preset",
    "expand_preset",
    "find_client_by_token",
    "get_client",
    "get_grant",
    "get_preset",
    "has_eligible_grant",
    "hash_client_token",
    "list_audit_logs",
    "list_clients",
    "list_grants",
    "list_grants_for_client_permission",
    "list_recent_audit_logs",
    "record_audit_log",
    "revoke_client",
    "revoke_grant",
]
