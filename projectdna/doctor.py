"""Read-only diagnostics for ProjectDNA (``dna doctor``)."""

from dataclasses import dataclass
from datetime import datetime, timezone
import shutil
import sqlite3
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from projectdna.config import (
    get_db_path,
    get_lock_path,
    get_service_state_path,
)
from projectdna.db.schema import (
    CURRENT_SCHEMA_VERSION,
    SchemaVersionError,
    get_schema_version,
)
from projectdna.security import list_clients, list_grants
from projectdna.security.grants import GrantRecord
from projectdna.security.auth import ClientIdentity
from projectdna.service import manager as service_manager
from projectdna.service.ipc import (
    is_writer_lock_held,
    read_service_state,
    send_ipc_request,
)

SERVICE_HEALTHY = "healthy"
SERVICE_CLEANLY_STOPPED = "cleanly_stopped"
SERVICE_STALE_STATE = "stale_service_state"
SERVICE_HUNG = "hung"

DEFAULT_DOCTOR_PING_TIMEOUT = 1.0


@dataclass(frozen=True)
class PathDiagnosis:
    """Result of checking whether the ``dna`` entry point is on PATH."""

    dna_path: Optional[str]
    fallback_command: str


@dataclass(frozen=True)
class ServiceDiagnosis:
    """Result of checking service state, PID liveness, lock, and IPC ping."""

    status: str
    state_path: Path
    state_exists: bool
    lock_held: bool
    pid: Optional[int] = None
    pid_alive: bool = False
    port: Optional[int] = None
    valid_state: bool = False
    ping_ok: bool = False
    ping_error: Optional[str] = None
    fixable: bool = False


@dataclass(frozen=True)
class DatabaseDiagnosis:
    """Result of read-only database schema and CEA grant checks."""

    db_path: Path
    exists: bool
    schema_version: Optional[int] = None
    current_schema_version: int = CURRENT_SCHEMA_VERSION
    schema_compatible: bool = False
    error: Optional[str] = None
    project_count: Optional[int] = None
    clients_total: int = 0
    active_clients: int = 0
    revoked_clients: int = 0
    active_grants: int = 0
    active_clients_with_grants: int = 0
    active_clients_without_grants: Tuple[str, ...] = ()


@dataclass(frozen=True)
class DoctorReport:
    """All diagnostic sections plus any explicit ``--fix`` outcome."""

    path: PathDiagnosis
    service: ServiceDiagnosis
    database: DatabaseDiagnosis
    fix_requested: bool = False
    fixed_stale_state: bool = False
    fix_message: Optional[str] = None


def check_dna_path() -> PathDiagnosis:
    """Check for ``dna`` on the global PATH and build the exact fallback command."""
    return PathDiagnosis(
        dna_path=shutil.which("dna"),
        fallback_command=f"{sys.executable} -m projectdna.cli",
    )


def _valid_positive_int(value: object) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def _probe_ipc_ping(timeout: float) -> Tuple[bool, Optional[str]]:
    """Send a non-cleaning IPC ping and return (ok, safe failure message)."""
    try:
        response = send_ipc_request(
            "ping", timeout=timeout, cleanup_stale=False
        )
    except Exception as exc:
        message = str(exc).strip() or exc.__class__.__name__
        return False, message
    if isinstance(response, dict) and response.get("message") == "pong":
        return True, None
    return False, "unexpected response from IPC ping"


def diagnose_service(
    probe_timeout: float = DEFAULT_DOCTOR_PING_TIMEOUT,
) -> ServiceDiagnosis:
    """Diagnose service state without modifying any files or deleting state.

    Classification order:
    - healthy: authenticated IPC ping succeeds
    - stale_service_state: service.json exists but its recorded PID is dead, or
      the state file is invalid/corrupt with no live daemon/lock
    - hung: daemon PID is alive and/or writer.lock is held, but ping failed
    - cleanly_stopped: no service.json and writer.lock is not held
    """
    state_path = get_service_state_path()
    lock_path = get_lock_path()
    state_exists = state_path.exists()
    lock_held = is_writer_lock_held(lock_path)

    raw_state = read_service_state() if state_exists else None
    state = raw_state if isinstance(raw_state, dict) else None
    valid_state = state is not None
    pid = _valid_positive_int(state.get("pid")) if state is not None else None
    port = _valid_positive_int(state.get("port")) if state is not None else None
    pid_alive = bool(pid is not None and service_manager.pid_is_alive(pid))

    def _diagnosis(
        status: str,
        *,
        ping_ok: bool = False,
        ping_error: Optional[str] = None,
        fixable: bool = False,
    ) -> ServiceDiagnosis:
        return ServiceDiagnosis(
            status=status,
            state_path=state_path,
            state_exists=state_exists,
            lock_held=lock_held,
            pid=pid,
            pid_alive=pid_alive,
            port=port,
            valid_state=valid_state,
            ping_ok=ping_ok,
            ping_error=ping_error,
            fixable=fixable,
        )

    if not state_exists:
        if lock_held:
            return _diagnosis(SERVICE_HUNG)
        return _diagnosis(SERVICE_CLEANLY_STOPPED)

    # A confirmed-dead recorded PID is stale. Do not probe/connect further:
    # there is no daemon process behind the recorded state to answer us.
    if valid_state and pid is not None and not pid_alive:
        return _diagnosis(
            SERVICE_STALE_STATE,
            fixable=not lock_held,
        )

    ping_ok, ping_error = _probe_ipc_ping(probe_timeout)
    if ping_ok:
        return _diagnosis(SERVICE_HEALTHY, ping_ok=True)

    if (pid is not None and pid_alive) or lock_held:
        return _diagnosis(SERVICE_HUNG, ping_error=ping_error)

    # State exists but has no valid/live PID, no lock is held, and ping failed.
    return _diagnosis(
        SERVICE_STALE_STATE,
        ping_error=ping_error,
        fixable=False,
    )


def _parse_expiry(value: object) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _grant_is_active(grant: GrantRecord, now: datetime) -> bool:
    if grant.revoked_at is not None:
        return False
    if grant.expires_at is None:
        return True
    parsed = _parse_expiry(grant.expires_at)
    # Malformed expiry metadata fails closed, matching the CEA policy engine.
    if parsed is None:
        return False
    return parsed > now


def _client_is_active(client: ClientIdentity) -> bool:
    return bool(client.enabled and client.revoked_at is None)


def diagnose_database(now: Optional[datetime] = None) -> DatabaseDiagnosis:
    """Inspect schema compatibility, projects, clients, and active grants read-only."""
    db_path = get_db_path()
    if not db_path.exists():
        return DatabaseDiagnosis(db_path=db_path, exists=False)

    try:
        uri = f"file:{db_path.resolve().as_posix()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA query_only = ON;")
            version = get_schema_version(conn)
            if version != CURRENT_SCHEMA_VERSION:
                return DatabaseDiagnosis(
                    db_path=db_path,
                    exists=True,
                    schema_version=version,
                    current_schema_version=CURRENT_SCHEMA_VERSION,
                    schema_compatible=False,
                )

            project_count = int(
                conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
            )
            clients = list_clients(conn)
            grants = list_grants(conn)
        finally:
            conn.close()
    except SchemaVersionError as exc:
        return DatabaseDiagnosis(
            db_path=db_path,
            exists=True,
            error=str(exc),
        )
    except sqlite3.Error as exc:
        return DatabaseDiagnosis(
            db_path=db_path,
            exists=True,
            error=f"Unable to read database: {exc}",
        )

    current_time = now or datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)
    else:
        current_time = current_time.astimezone(timezone.utc)

    active_client_list = [c for c in clients if _client_is_active(c)]
    active_client_ids = {c.id for c in active_client_list}
    active_grants_by_client = {}
    for grant in grants:
        if grant.client_id not in active_client_ids:
            continue
        if not _grant_is_active(grant, current_time):
            continue
        active_grants_by_client[grant.client_id] = (
            active_grants_by_client.get(grant.client_id, 0) + 1
        )

    covered = [c for c in active_client_list if active_grants_by_client.get(c.id, 0) > 0]
    missing = [c for c in active_client_list if active_grants_by_client.get(c.id, 0) == 0]

    return DatabaseDiagnosis(
        db_path=db_path,
        exists=True,
        schema_version=version,
        current_schema_version=CURRENT_SCHEMA_VERSION,
        schema_compatible=True,
        project_count=project_count,
        clients_total=len(clients),
        active_clients=len(active_client_list),
        revoked_clients=len(clients) - len(active_client_list),
        active_grants=sum(active_grants_by_client.values()),
        active_clients_with_grants=len(covered),
        active_clients_without_grants=tuple(
            f"{client.name} (ID {client.id})" for client in missing
        ),
    )


def collect_diagnostics(
    *,
    fix: bool = False,
    probe_timeout: float = DEFAULT_DOCTOR_PING_TIMEOUT,
) -> DoctorReport:
    """Collect all doctor checks, optionally removing only confirmed stale state."""
    path_diagnosis = check_dna_path()
    service_diagnosis = diagnose_service(probe_timeout=probe_timeout)

    fixed_stale_state = False
    fix_message: Optional[str] = None
    if fix:
        if (
            service_diagnosis.status == SERVICE_STALE_STATE
            and service_diagnosis.fixable
        ):
            removed = service_manager.cleanup_stale_service_state()
            if removed:
                fixed_stale_state = True
                fix_message = (
                    "Removed stale service state file after confirming its "
                    "recorded PID was dead and writer.lock was not held."
                )
                service_diagnosis = diagnose_service(probe_timeout=probe_timeout)
            else:
                fix_message = (
                    "No stale service state was removed: the recorded PID or "
                    "writer.lock state changed since the check."
                )
        elif service_diagnosis.status == SERVICE_STALE_STATE:
            if service_diagnosis.lock_held:
                fix_message = (
                    "Stale service state was not removed because writer.lock "
                    "is held."
                )
            else:
                fix_message = (
                    "service.json was not removed because its recorded PID "
                    "could not be confirmed dead."
                )
        else:
            fix_message = (
                "--fix only removes a stale service.json whose recorded PID "
                "is confirmed dead and writer.lock is not held; no files "
                "were changed."
            )

    database_diagnosis = diagnose_database()
    return DoctorReport(
        path=path_diagnosis,
        service=service_diagnosis,
        database=database_diagnosis,
        fix_requested=fix,
        fixed_stale_state=fixed_stale_state,
        fix_message=fix_message,
    )


def _next_steps(report: DoctorReport) -> List[str]:
    steps: List[str] = []

    if report.path.dna_path is None:
        steps.append(
            "Use the fallback command '"
            f"{report.path.fallback_command}' or add the directory containing "
            "the dna executable to PATH."
        )

    service = report.service
    if service.status == SERVICE_CLEANLY_STOPPED:
        steps.append(
            "Start the service with 'dna service start' or run "
            "'dna connect <client> <project>' when ready."
        )
    elif service.status == SERVICE_STALE_STATE:
        if service.fixable:
            steps.append(
                "Run 'dna doctor --fix' to remove the stale service.json, then "
                "start the service with 'dna service start'."
            )
        elif service.lock_held:
            steps.append(
                "writer.lock is held, so ProjectDNA will not remove "
                "service.json automatically; stop the process holding the "
                "lock and rerun 'dna doctor --fix'."
            )
        else:
            steps.append(
                "Confirm no ProjectDNA service is running, remove "
                f"'{service.state_path}' manually, then run 'dna service start'."
            )
    elif service.status == SERVICE_HUNG:
        pid_note = (
            f" (PID {service.pid})"
            if service.pid is not None and service.pid_alive
            else ""
        )
        steps.append(
            "Try 'dna service stop' and rerun 'dna doctor'; if the daemon is "
            f"still unresponsive, terminate the daemon process{pid_note} and "
            "restart it with 'dna service start'."
        )

    database = report.database
    if not database.exists:
        steps.append(
            "Initialize ProjectDNA with 'dna connect <client> <project>' "
            "(or start the service with 'dna service start')."
        )
    elif database.error is not None:
        steps.append(
            f"Inspect or restore the database at '{database.db_path}'; "
            "ProjectDNA will not modify an unreadable or incompatible database."
        )
    elif not database.schema_compatible and database.schema_version is not None:
        if database.schema_version < CURRENT_SCHEMA_VERSION:
            steps.append(
                "Start the background service writer with 'dna service start' "
                f"to migrate schema v{database.schema_version} to "
                f"v{CURRENT_SCHEMA_VERSION}."
            )
        else:
            steps.append(
                "Upgrade ProjectDNA to a version that supports schema "
                f"v{database.schema_version}; do not modify or downgrade the "
                "database."
            )
    elif database.schema_compatible:
        if database.clients_total == 0:
            steps.append("Onboard a client with 'dna connect <client> <project>'.")
        elif database.active_clients == 0:
            steps.append(
                "Create or reconnect an active client with "
                "'dna connect <client> <project>'."
            )
        elif database.active_clients_without_grants:
            steps.append(
                "Grant access to "
                f"{', '.join(database.active_clients_without_grants)} with "
                "'dna grant add --preset readonly --client <ID> --project "
                "<project>' or reconnect with 'dna connect <client> <project>'."
            )

    return steps


def render_report(report: DoctorReport) -> str:
    """Render a concise, plain-text diagnostic report."""
    lines: List[str] = [
        "ProjectDNA Doctor",
        "=================",
        "",
        "Installation",
    ]

    if report.path.dna_path:
        lines.append(f"  [OK] dna found on PATH: {report.path.dna_path}")
    else:
        lines.append(
            "  [WARN] dna is not on PATH (global lookup could not find 'dna')."
        )
        lines.append(f"         Fallback command: {report.path.fallback_command}")

    lines.extend(["", "Background service"])
    service = report.service
    if service.status == SERVICE_HEALTHY:
        location_bits = []
        if service.pid is not None:
            location_bits.append(f"PID {service.pid}")
        if service.port is not None:
            location_bits.append(f"port {service.port}")
        location = f" ({', '.join(location_bits)})" if location_bits else ""
        lines.append(
            f"  [OK] Healthy: daemon responded to IPC ping{location}."
        )
    elif service.status == SERVICE_CLEANLY_STOPPED:
        lines.append(
            "  [INFO] Cleanly stopped: no service.json and writer.lock is not held."
        )
    elif service.status == SERVICE_STALE_STATE:
        if service.valid_state and service.pid is not None:
            lines.append(
                f"  [WARN] Stale service.json: recorded PID {service.pid} is not alive."
            )
        else:
            lines.append(
                "  [WARN] Stale service state: service.json is invalid or has "
                "no valid recorded PID."
            )
        if service.ping_error:
            lines.append(f"         IPC ping: failed ({service.ping_error})")
    elif service.status == SERVICE_HUNG:
        reasons = []
        if service.state_exists:
            if service.pid is not None and service.pid_alive:
                reasons.append(f"recorded PID {service.pid} is alive")
        else:
            reasons.append("service.json is missing")
        if service.lock_held:
            reasons.append("writer.lock is held")
        reason_text = ", ".join(reasons) or "daemon did not respond"
        lines.append(
            f"  [FAIL] Hung daemon: {reason_text}, but IPC ping failed."
        )
        if service.ping_error:
            lines.append(f"         IPC ping: failed ({service.ping_error})")

    if service.state_exists:
        lines.append(f"         State file: {service.state_path} (present)")
    else:
        lines.append(f"         State file: {service.state_path} (not found)")
    if service.state_exists and service.pid is not None:
        liveness = "alive" if service.pid_alive else "not alive"
        lines.append(f"         Recorded PID: {service.pid} ({liveness})")
    lines.append(
        f"         writer.lock: {'held' if service.lock_held else 'not held'}"
    )
    if report.fix_message:
        fix_tag = "[OK]" if report.fixed_stale_state else "[INFO]"
        lines.append(f"  {fix_tag} {report.fix_message}")

    lines.extend(["", "Database"])
    database = report.database
    if not database.exists:
        lines.append(
            f"  [WARN] Database not initialized: {database.db_path} does not exist."
        )
        lines.append("  Projects: 0 registered")
        lines.append("  Clients: 0 registered")
    elif database.error is not None:
        lines.append(f"  [FAIL] Database error: {database.error}")
    elif not database.schema_compatible:
        lines.append(
            "  [FAIL] Schema version: "
            f"{database.schema_version} (supported: "
            f"{CURRENT_SCHEMA_VERSION}) - incompatible. "
            f"PRAGMA user_version={database.schema_version}."
        )
        lines.append(f"         Database: {database.db_path}")
    else:
        lines.append(
            "  [OK] Schema version: "
            f"{database.schema_version} (PRAGMA user_version="
            f"{database.schema_version}, supported={CURRENT_SCHEMA_VERSION})"
        )
        lines.append(f"         Database: {database.db_path}")
        lines.append(
            f"  Projects: {database.project_count or 0} registered"
        )
        lines.append(
            f"  Clients: {database.clients_total} registered "
            f"({database.active_clients} active, "
            f"{database.revoked_clients} revoked)"
        )
        lines.append(f"  Active grants: {database.active_grants}")
        if database.active_clients == 0:
            if database.clients_total == 0:
                lines.append("  [INFO] No clients registered yet.")
            else:
                lines.append(
                    "  [WARN] Client grant coverage: no active clients (all "
                    "registered clients are revoked or disabled)."
                )
        elif not database.active_clients_without_grants:
            lines.append(
                "  [OK] Client grant coverage: all active clients "
                f"({database.active_clients_with_grants}/"
                f"{database.active_clients}) have active grants."
            )
        else:
            missing = ", ".join(database.active_clients_without_grants)
            lines.append(
                "  [WARN] Client grant coverage: "
                f"{len(database.active_clients_without_grants)} of "
                f"{database.active_clients} active client(s) have no active "
                f"grants: {missing}"
            )

    steps = _next_steps(report)
    lines.extend(["", "Next steps"])
    if steps:
        for step in steps:
            lines.append(f"  - {step}")
    else:
        lines.append("  - No action needed.")

    return "\n".join(lines)
