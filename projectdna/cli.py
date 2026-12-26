"""ProjectDNA CLI - Local-first multi-language project intelligence system."""

import os
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

import typer
from typer.core import TyperGroup
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.panel import Panel

from projectdna import __version__, cli_connect, doctor
from projectdna.db.connection import get_ro_connection
from projectdna.db.repository import ProjectRepository, IndexRepository, normalize_path
from projectdna.db.schema import SchemaVersionError
from projectdna.indexer.exclusions import is_indexed_entry_allowed
from projectdna.indexer.parser import compute_file_sha256
from projectdna.models import ProjectRecord
from projectdna.security import (
    DEFAULT_AUDIT_LIMIT,
    MAX_AUDIT_LIMIT,
    expand_preset,
    list_clients,
    list_grants,
    list_recent_audit_logs,
)
from projectdna.service.ipc import (
    IPCRemoteError,
    send_ipc_request,
    ServiceUnavailableError,
)
from projectdna.service.manager import (
    cleanup_stale_service_state,
    is_service_running,
    start_service_detached,
    stop_service,
    ensure_service_running,
)


class _ProjectDNATyperGroup(TyperGroup):
    """Keep wildcard CLI arguments literal instead of glob-expanding argv.

    Click's default Windows argument expansion runs glob() over sys.argv before
    command parsing, which corrupts glob-valued options such as
    ``dna grant add --path "src/**"``. ProjectDNA must receive the original
    pattern text on every platform.
    """

    def main(
        self,
        args: Optional[Sequence[str]] = None,
        prog_name: Optional[str] = None,
        complete_var: Optional[str] = None,
        standalone_mode: bool = True,
        windows_expand_args: bool = False,
        **extra: Any,
    ) -> Any:
        return super().main(
            args=args,
            prog_name=prog_name,
            complete_var=complete_var,
            standalone_mode=standalone_mode,
            windows_expand_args=False,
            **extra,
        )


app = typer.Typer(
    name="dna",
    help="ProjectDNA - Local-first multi-language project intelligence system",
    add_completion=False,
    cls=_ProjectDNATyperGroup,
)
service_app = typer.Typer(name="service", help="Manage ProjectDNA background service.")
client_app = typer.Typer(name="client", help="Manage CEA client identities.")
grant_app = typer.Typer(name="grant", help="Manage CEA client permission grants.")
app.add_typer(service_app)
app.add_typer(client_app)
app.add_typer(grant_app)

console = Console()
err_console = Console(stderr=True)


def _run_security_ipc(action: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Send a mutating CEA security request through the background service."""
    try:
        ensure_service_running()
        return send_ipc_request(action, payload)
    except ServiceUnavailableError as exc:
        err_console.print(
            f"[red]Service Error:[/red] {exc}\n"
            "[dim]Start or restart the background service with 'dna service start' and try again.[/dim]"
        )
        raise typer.Exit(code=1)
    except IPCRemoteError as exc:
        suffix = f" ({exc.code})" if exc.code else ""
        err_console.print(f"[red]Error:[/red] {exc.message}{suffix}")
        raise typer.Exit(code=1)
    except Exception as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)


def _resolve_project(conn: sqlite3.Connection, identifier: str) -> Optional[ProjectRecord]:
    """Resolve a project by ID, canonical root path, or unique display name."""
    if identifier.isdigit():
        proj = ProjectRepository.get_project_by_id(conn, int(identifier))
        if proj:
            return proj

    norm_root = normalize_path(identifier)
    proj = ProjectRepository.get_project_by_root(conn, norm_root)
    if proj:
        return proj

    # Check by display name
    all_projects = ProjectRepository.list_projects(conn)
    matches = [p for p in all_projects if p.name.lower() == identifier.lower()]
    if len(matches) == 1:
        return matches[0]
    elif len(matches) > 1:
        err_console.print(
            f"[red]Error:[/red] Multiple projects found with name '{identifier}'. "
            "Please specify the project ID or canonical root path."
        )
        raise typer.Exit(code=1)
    return None


def version_callback(value: bool):
    if value:
        console.print(f"ProjectDNA CLI version: {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Optional[bool] = typer.Option(
        None,
        "--version",
        "-v",
        help="Show the ProjectDNA version and exit.",
        callback=version_callback,
        is_eager=True,
    ),
):
    """ProjectDNA - Local-first multi-language project intelligence system."""
    pass


@app.command(name="list")
def list_cmd():
    """List all registered projects."""
    try:
        conn = get_ro_connection()
    except FileNotFoundError:
        console.print("[dim]No ProjectDNA database found. No projects are currently registered.[/dim]")
        raise typer.Exit(code=0)
    except SchemaVersionError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    try:
        projects = ProjectRepository.list_projects(conn)
        if not projects:
            console.print("[dim]No registered projects found.[/dim]")
            raise typer.Exit(code=0)

        table = Table(title="Registered Projects", show_lines=False)
        table.add_column("ID", justify="right", style="cyan", no_wrap=True)
        table.add_column("Name", style="bold green")
        table.add_column("Root Path", style="dim")
        table.add_column("Status", justify="center")
        table.add_column("Last Scanned", style="magenta")

        for p in projects:
            status_style = "green" if p.status == "active" else "yellow"
            last_scan = str(p.last_scanned_at) if p.last_scanned_at else "Never"
            table.add_row(
                str(p.id),
                p.name,
                p.root_path,
                f"[{status_style}]{p.status}[/{status_style}]",
                last_scan,
            )

        console.print(table)
    finally:
        conn.close()


@app.command(name="status")
def status_cmd(
    project: str = typer.Argument(..., help="Project ID, name, or canonical root path"),
):
    """Show project and indexing health."""
    try:
        conn = get_ro_connection()
    except FileNotFoundError:
        err_console.print("[red]Error:[/red] No ProjectDNA database found. No projects are registered.")
        raise typer.Exit(code=1)
    except SchemaVersionError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    try:
        proj = _resolve_project(conn, project)
        if not proj:
            err_console.print(f"[red]Error:[/red] Project '{project}' not found.")
            raise typer.Exit(code=1)

        files_map = IndexRepository.get_files_by_project(conn, proj.id)
        total_files = len(files_map)
        syntax_errors = [f for f in files_map.values() if f.has_syntax_error]

        # Check on-disk root status
        root_path = Path(proj.root_path)
        root_exists = root_path.exists() and root_path.is_dir()

        # Check modified files on disk
        modified_count = 0
        if root_exists:
            for f in files_map.values():
                p = Path(f.abs_path)
                try:
                    if not p.exists() or p.stat().st_mtime != f.mtime or p.stat().st_size != f.size:
                        modified_count += 1
                    elif f.sha256 and compute_file_sha256(p.read_bytes()) != f.sha256:
                        modified_count += 1
                except OSError:
                    modified_count += 1

        table = Table(show_header=False, box=None)
        table.add_column("Key", style="bold cyan")
        table.add_column("Value")

        table.add_row("Project ID", str(proj.id))
        table.add_row("Name", proj.name)
        table.add_row("Root Path", proj.root_path)
        table.add_row(
            "Root on Disk",
            "[green]Exists[/green]" if root_exists else "[red]Missing[/red]",
        )
        table.add_row("Status", f"[green]{proj.status}[/green]")
        table.add_row(
            "Last Scanned",
            str(proj.last_scanned_at) if proj.last_scanned_at else "Never",
        )
        table.add_row("Indexed Files", str(total_files))

        if syntax_errors:
            table.add_row(
                "Syntax Errors",
                f"[yellow]{len(syntax_errors)} file(s) with errors[/yellow]",
            )
        else:
            table.add_row("Syntax Errors", "[green]0[/green]")

        if modified_count > 0:
            table.add_row(
                "Pending Changes",
                f"[yellow]{modified_count} file(s) modified on disk since last scan[/yellow]",
            )
        else:
            table.add_row("Pending Changes", "[green]Up to date[/green]")

        console.print(Panel(table, title=f"Project Status: [bold]{proj.name}[/bold]", expand=False))

        if syntax_errors:
            err_table = Table(title="Files with Syntax Errors", show_lines=True)
            err_table.add_column("Relative Path", style="yellow")
            err_table.add_column("Error Message", style="red")
            for err_file in syntax_errors:
                err_table.add_row(err_file.rel_path, err_file.error_message or "Unknown syntax error")
            console.print(err_table)

    finally:
        conn.close()


@app.command(name="search")
def search_cmd(
    query: str = typer.Argument(..., help="Search query (full text or symbol)"),
    project: Optional[str] = typer.Option(None, "--project", "-p", help="Filter by project ID, name, or root"),
    limit: int = typer.Option(20, "--limit", "-n", help="Maximum number of results"),
):
    """Search indexed code and symbols."""
    try:
        conn = get_ro_connection()
    except FileNotFoundError:
        console.print("[dim]No ProjectDNA database found. No projects are registered to search.[/dim]")
        raise typer.Exit(code=0)
    except SchemaVersionError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    try:
        project_id = None
        if project:
            proj = _resolve_project(conn, project)
            if not proj:
                err_console.print(f"[red]Error:[/red] Project '{project}' not found.")
                raise typer.Exit(code=1)
            project_id = proj.id

        raw_code, code_truncated = IndexRepository.search_code_filtered(
            conn, query, project_id=project_id, limit=limit
        )
        raw_symbols, symbols_truncated = IndexRepository.search_symbols_filtered(
            conn, query, project_id=project_id, limit=limit
        )
        code_results = [
            r
            for r in raw_code
            if is_indexed_entry_allowed(r.get("abs_path"), r.get("rel_path"), r.get("root_path"))
        ]
        sym_results = [
            s
            for s in raw_symbols
            if is_indexed_entry_allowed(s.get("abs_path"), s.get("rel_path"), s.get("root_path"))
        ]

        if not code_results and not sym_results:
            console.print(f"[dim]No matches found for query '[bold]{query}[/bold]'.[/dim]")
            if code_truncated or symbols_truncated:
                console.print(
                    "[dim]Results may have been hidden: the search scan limit was reached before "
                    "all indexed matches could be checked.[/dim]"
                )
            raise typer.Exit(code=0)

        if code_truncated or symbols_truncated:
            console.print(
                "[dim]Some results may be hidden: the search scan limit was reached before "
                "all indexed matches could be checked.[/dim]"
            )

        # Display symbol results
        if sym_results:
            console.print(f"\n[bold green]Symbol Matches ({len(sym_results)}):[/bold green]")
            sym_table = Table(show_lines=False)
            sym_table.add_column("Symbol", style="bold cyan")
            sym_table.add_column("Kind", style="magenta")
            sym_table.add_column("Project", style="green")
            sym_table.add_column("File:Line", style="dim")
            sym_table.add_column("Docstring", style="italic")

            for s in sym_results:
                loc = f"{s['rel_path']}:{s['start_line']}-{s['end_line']}"
                p = Path(s["abs_path"])
                if not p.exists():
                    loc += " [red][Deleted][/red]"
                else:
                    try:
                        stat = p.stat()
                        if stat.st_mtime != s.get("mtime") or stat.st_size != s.get("size"):
                            loc += " [yellow][Modified][/yellow]"
                        elif s.get("sha256"):
                            if compute_file_sha256(p.read_bytes()) != s["sha256"]:
                                loc += " [yellow][Modified][/yellow]"
                    except OSError:
                        pass
                parent = f"{s['parent_symbol']}." if s.get("parent_symbol") else ""
                full_name = f"{parent}{s['name']}"
                doc = (s["docstring"] or "").strip().split("\n")[0][:60]
                sym_table.add_row(full_name, s["kind"], s["project_name"], loc, doc)
            console.print(sym_table)

        # Display code results with source freshness validation
        if code_results:
            from rich.markup import escape
            console.print(f"\n[bold green]Code Matches ({len(code_results)}):[/bold green]")
            for c in code_results:
                p = Path(c["abs_path"])
                freshness_tag = ""
                if not p.exists():
                    freshness_tag = " [red][Stale: file deleted on disk][/red]"
                else:
                    try:
                        stat = p.stat()
                        if stat.st_mtime != c.get("mtime") or stat.st_size != c.get("size"):
                            freshness_tag = " [yellow][Modified on disk since indexing][/yellow]"
                        elif c.get("sha256"):
                            # Check hash only for this matching result (avoiding full-project hashing on query)
                            if compute_file_sha256(p.read_bytes()) != c["sha256"]:
                                freshness_tag = " [yellow][Modified on disk since indexing][/yellow]"
                    except OSError:
                        freshness_tag = " [yellow][Unreadable on disk][/yellow]"

                syntax_tag = ""
                if c.get("has_syntax_error"):
                    syntax_tag = f" [yellow][Syntax Warning: {c.get('error_message')}][/yellow]"

                console.print(
                    f"\n[bold cyan]{c['project_name']}[/bold cyan] : [bold]{c['rel_path']}[/bold]{freshness_tag}{syntax_tag}"
                )
                raw_snippet = c.get("snippet", "")
                formatted_snippet = (
                    escape(raw_snippet)
                    .replace(escape("[MATCH]"), "[bold yellow]")
                    .replace(escape("[/MATCH]"), "[/bold yellow]")
                )
                console.print(f"  {formatted_snippet}")

    finally:
        conn.close()


@app.command(name="deps")
def deps_cmd(
    project: str = typer.Argument(..., help="Project ID, name, or canonical root path"),
    rel_path: str = typer.Argument(..., help="Project-relative source file path"),
):
    """Show internal/external dependencies and reverse dependents for a file."""
    try:
        conn = get_ro_connection()
    except FileNotFoundError:
        console.print("[dim]No ProjectDNA database found. No projects are registered.[/dim]")
        raise typer.Exit(code=0)
    except SchemaVersionError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    try:
        proj = _resolve_project(conn, project)
        if not proj:
            err_console.print(f"[red]Error:[/red] Project '{project}' not found.")
            raise typer.Exit(code=1)

        clean_rel = rel_path.strip().replace("\\", "/")
        if (
            not clean_rel
            or clean_rel.startswith("/")
            or (len(clean_rel) > 1 and clean_rel[1] == ":")
            or "\0" in clean_rel
            or ".." in Path(clean_rel).parts
        ):
            err_console.print(
                "[red]Error:[/red] rel_path must be a relative path within the project root."
            )
            raise typer.Exit(code=1)
        norm_rel = Path(clean_rel).as_posix()

        deps = IndexRepository.get_file_dependencies(
            conn, proj.id, norm_rel, limit=200
        )
        if deps is None:
            err_console.print(
                f"[red]Error:[/red] File '{norm_rel}' is not indexed in project '{proj.name}'."
            )
            raise typer.Exit(code=1)

        dependents = IndexRepository.get_reverse_dependents(
            conn, proj.id, norm_rel, limit=200
        )

        console.print(
            f"[bold cyan]Dependencies:[/bold cyan] {escape(proj.name)} / "
            f"[bold]{escape(norm_rel)}[/bold]"
        )

        if deps["internal"]:
            console.print(
                f"\n[bold green]Internal Dependencies ({len(deps['internal'])}):[/bold green]"
            )
            table = Table(show_lines=False)
            table.add_column("Target File", style="bold cyan")
            table.add_column("Import", style="green")
            table.add_column("Alias", style="dim")
            for dep in deps["internal"]:
                import_text = dep["module"]
                if dep.get("is_from"):
                    import_text = f"from {dep['module']} import"
                    if dep.get("name"):
                        import_text += f" {dep['name']}"
                else:
                    if dep.get("name"):
                        import_text += f" {dep['name']}"
                table.add_row(
                    escape(dep["rel_path"]),
                    escape(import_text),
                    escape(dep.get("alias") or ""),
                )
            console.print(table)
        else:
            console.print("\n[dim]No internal dependencies found.[/dim]")

        if deps["external"]:
            console.print(
                f"\n[bold yellow]External / Unresolved Imports ({len(deps['external'])}):[/bold yellow]"
            )
            table = Table(show_lines=False)
            table.add_column("Module", style="yellow")
            table.add_column("Name", style="cyan")
            table.add_column("Alias", style="dim")
            for imp in deps["external"]:
                table.add_row(
                    escape(str(imp.get("module") or "")),
                    escape(str(imp.get("name") or "")),
                    escape(str(imp.get("alias") or "")),
                )
            console.print(table)
        else:
            console.print("\n[dim]No external or unresolved imports found.[/dim]")

        dependent_list = dependents["dependents"] if dependents else []
        if dependent_list:
            console.print(
                f"\n[bold green]Reverse Dependents ({len(dependent_list)}):[/bold green]"
            )
            table = Table(show_lines=False)
            table.add_column("Dependent File", style="bold cyan")
            table.add_column("Import", style="green")
            table.add_column("Alias", style="dim")
            for dep in dependent_list:
                import_text = dep["module"]
                if dep.get("is_from"):
                    import_text = f"from {dep['module']} import"
                    if dep.get("name"):
                        import_text += f" {dep['name']}"
                elif dep.get("name"):
                    import_text += f" {dep['name']}"
                table.add_row(
                    escape(dep["rel_path"]),
                    escape(import_text),
                    escape(dep.get("alias") or ""),
                )
            console.print(table)
        else:
            console.print("\n[dim]No reverse dependents found.[/dim]")

        if deps["truncated"] or (dependents and dependents["truncated"]):
            console.print(
                "[dim]Some graph entries were omitted because the bounded scan/result limit was reached.[/dim]"
            )
    finally:
        conn.close()


@app.command(name="calls")
def calls_cmd(
    symbol: str = typer.Argument(..., help="Symbol name (simple or qualified)"),
    project: Optional[str] = typer.Option(
        None, "--project", "-p", help="Filter by project ID, name, or root"
    ),
    limit: int = typer.Option(20, "--limit", "-n", help="Maximum calls per direction"),
):
    """Show outbound and inbound call sites for a symbol."""
    if not symbol or not symbol.strip():
        err_console.print("[red]Error:[/red] Symbol must not be empty.")
        raise typer.Exit(code=1)
    if limit <= 0:
        err_console.print("[red]Error:[/red] --limit must be a positive integer.")
        raise typer.Exit(code=1)

    try:
        conn = get_ro_connection()
    except FileNotFoundError:
        console.print("[dim]No ProjectDNA database found. No projects are registered.[/dim]")
        raise typer.Exit(code=0)
    except SchemaVersionError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    try:
        project_id = None
        if project:
            proj = _resolve_project(conn, project)
            if not proj:
                err_console.print(f"[red]Error:[/red] Project '{project}' not found.")
                raise typer.Exit(code=1)
            project_id = proj.id

        graph = IndexRepository.get_symbol_call_graph(
            conn,
            symbol.strip(),
            project_id=project_id,
            limit=limit,
        )
        outbound = graph["outbound"]
        inbound = graph["inbound"]
        if not outbound and not inbound:
            console.print(
                f"[dim]No call sites found for symbol '{escape(symbol.strip())}'.[/dim]"
            )
            raise typer.Exit(code=0)

        def _render_calls(title: str, calls: Sequence[Dict[str, Any]]) -> None:
            console.print(f"\n[bold {title[1]}]{title[0]} ({len(calls)}):[/bold {title[1]}]")
            table = Table(show_lines=False)
            table.add_column("Caller", style="bold cyan")
            table.add_column("Callee", style="green")
            table.add_column("Project", style="magenta")
            table.add_column("File:Line:Col", style="dim")
            for call in calls:
                table.add_row(
                    escape(str(call.get("caller_symbol") or "<module>")),
                    escape(str(call.get("callee_name") or "")),
                    escape(str(call.get("project_name") or "")),
                    f"{call['rel_path']}:{call['line']}:{call['col']}",
                )
            console.print(table)

        _render_calls(("Outbound Calls", "green"), outbound)
        _render_calls(("Inbound Calls", "yellow"), inbound)
        if graph["truncated"]:
            console.print(
                "[dim]Some call sites were omitted because the bounded scan/result limit was reached.[/dim]"
            )
    finally:
        conn.close()


@app.command(name="add")
def add_cmd(
    path: str = typer.Argument(..., help="Path to project directory to register and monitor"),
):
    """Register project, initialize index, and automatically start monitoring."""
    target_path = Path(path).resolve()
    if not target_path.exists():
        err_console.print(f"[red]Error:[/red] Path does not exist: {target_path}")
        raise typer.Exit(code=1)
    if not target_path.is_dir():
        err_console.print(f"[red]Error:[/red] Path is not a directory: {target_path}")
        raise typer.Exit(code=1)

    try:
        ensure_service_running()
        result = send_ipc_request("add_project", {"path": str(target_path)})
    except ServiceUnavailableError as e:
        err_console.print(f"[red]Service Error:[/red] {e}")
        raise typer.Exit(code=1)
    except Exception as e:
        err_console.print(f"[red]Error registering project:[/red] {e}")
        raise typer.Exit(code=1)

    indexing = result.get("indexing", {})
    console.print(f"[bold green]Project registered successfully:[/bold green] {result.get('name')}")
    console.print(f"  Project ID: {result.get('project_id')}")
    console.print(f"  Root Path:  {result.get('root_path')}")
    console.print(
        f"  Initial Indexing: {indexing.get('added', 0)} added, "
        f"{indexing.get('unchanged', 0)} unchanged"
    )
    console.print("[dim]Continuous filesystem monitoring is now active for this project.[/dim]")


@app.command(name="scan")
def scan_cmd(
    project: str = typer.Argument(..., help="Project ID, name, or canonical root path to scan"),
):
    """Request manual reconciliation."""
    try:
        ensure_service_running()
        result = send_ipc_request("scan_project", {"identifier": project})
    except ServiceUnavailableError as e:
        err_console.print(f"[red]Service Error:[/red] {e}")
        raise typer.Exit(code=1)
    except Exception as e:
        err_console.print(f"[red]Scan failed:[/red] {e}")
        raise typer.Exit(code=1)

    changes = result.get("changes", {})
    console.print(f"[bold green]Reconciliation scan completed:[/bold green] {result.get('name')}")
    console.print(
        f"  Changes: {changes.get('added', 0)} added, {changes.get('modified', 0)} modified, "
        f"{changes.get('deleted', 0)} deleted, {changes.get('unchanged', 0)} unchanged"
    )


@app.command(name="remove")
def remove_cmd(
    project: str = typer.Argument(..., help="Project ID, name, or canonical root path to remove"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Confirm removal without interactive prompt"),
):
    """Require confirmation before deleting the registration and associated indexed records. Never delete original source files."""
    proj_name = project
    root_path = None
    try:
        conn = get_ro_connection()
        try:
            proj = _resolve_project(conn, project)
            if proj:
                proj_name = proj.name
                root_path = proj.root_path
        finally:
            conn.close()
    except Exception:
        pass

    if not yes:
        confirmed = typer.confirm(
            f"Are you sure you want to remove project '{proj_name}' from ProjectDNA? "
            "(Original source files will NOT be deleted)",
            default=False,
        )
        if not confirmed:
            console.print("[dim]Removal cancelled.[/dim]")
            raise typer.Exit(code=0)

    try:
        ensure_service_running()
        result = send_ipc_request("remove_project", {"identifier": project})
    except ServiceUnavailableError as e:
        err_console.print(f"[red]Service Error:[/red] {e}")
        raise typer.Exit(code=1)
    except Exception as e:
        err_console.print(f"[red]Removal failed:[/red] {e}")
        raise typer.Exit(code=1)

    console.print(f"[bold green]Project removed from ProjectDNA:[/bold green] {result.get('name')}")
    if root_path:
        console.print(f"[dim]Original source files at '{root_path}' remain untouched.[/dim]")
    else:
        console.print("[dim]Original source files remain untouched.[/dim]")


@client_app.command(name="add")
def client_add_cmd(
    name: str = typer.Argument(..., help="Name of the CEA client to register"),
    notes: Optional[str] = typer.Option(None, "--notes", help="Optional client notes"),
):
    """Register a CEA client and display its one-time token."""
    payload: Dict[str, Any] = {"name": name}
    if notes is not None:
        payload["notes"] = notes
    result = _run_security_ipc("client.create", payload)
    token = result.get("token", "")

    console.print(
        f"[bold green]Client created:[/bold green] {escape(str(result.get('name')))} "
        f"(ID: {result.get('client_id')})"
    )
    console.print(
        Panel(
            f"[bold]{escape(str(token))}[/bold]\n\n"
            "[yellow]Warning: this token is shown only once and cannot be recovered. "
            "Store it securely now.[/yellow]",
            title="One-Time Client Token",
            expand=False,
        )
    )


@client_app.command(name="list")
def client_list_cmd():
    """List registered CEA clients (read-only)."""
    try:
        conn = get_ro_connection()
    except FileNotFoundError:
        console.print("[dim]No ProjectDNA database found. No clients are registered.[/dim]")
        raise typer.Exit(code=0)
    except SchemaVersionError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    try:
        clients = list_clients(conn)
        if not clients:
            console.print("[dim]No registered clients found.[/dim]")
            raise typer.Exit(code=0)

        table = Table(title="Registered Clients", show_lines=False)
        table.add_column("ID", justify="right", style="cyan", no_wrap=True)
        table.add_column("Name", style="bold green", overflow="fold")
        table.add_column("Status", justify="center", no_wrap=True)
        table.add_column("Details", style="dim", overflow="fold")

        for client in clients:
            if client.revoked_at is not None:
                status_text = "[red]revoked[/red]"
            elif client.enabled:
                status_text = "[green]enabled[/green]"
            else:
                status_text = "[yellow]disabled[/yellow]"
            details = [f"created: {client.created_at}"]
            if client.revoked_at is not None:
                details.append(f"revoked: {client.revoked_at}")
            if client.notes:
                details.append(f"notes: {client.notes}")
            table.add_row(
                str(client.id),
                escape(client.name),
                status_text,
                escape("\n".join(details)),
            )

        console.print(table)
    finally:
        conn.close()


@client_app.command(name="revoke")
def client_revoke_cmd(
    client_id: int = typer.Argument(..., help="Client ID to revoke"),
):
    """Revoke a CEA client via the background service."""
    result = _run_security_ipc("client.revoke", {"client_id": client_id})
    suffix = " (already revoked)" if result.get("already_revoked") else ""
    console.print(
        f"[bold green]Client revoked:[/bold green] ID {result.get('client_id')}{suffix}"
    )


def _print_grant_created(result: Dict[str, Any]) -> None:
    """Render one created grant using the established ``dna grant add`` format."""
    console.print(f"[bold green]Grant created:[/bold green] ID {result.get('id')}")
    console.print(f"  Client:      {result.get('client_id')}")
    console.print(f"  Permission:  {escape(str(result.get('permission')))}")
    project_display = (
        str(result.get("project_id")) if result.get("project_id") is not None else "any"
    )
    console.print(f"  Project:     {project_display}")
    console.print(
        f"  Path:        {escape(str(result.get('path_pattern') or '(unrestricted)'))}"
    )
    console.print(
        f"  Destination: {escape(str(result.get('destination') or '(none)'))}"
    )
    console.print(f"  Redaction:   {escape(str(result.get('redaction_policy')))}")
    console.print(f"  Expires:     {escape(str(result.get('expires_at') or 'never'))}")


@grant_app.command(name="add")
def grant_add_cmd(
    client_id: int = typer.Option(..., "--client", help="Client ID receiving the grant"),
    permission: Optional[str] = typer.Option(
        None, "--permission", help="Permission (e.g. CODE_SEARCH)"
    ),
    preset: Optional[str] = typer.Option(
        None,
        "--preset",
        help="Built-in grant preset to expand (e.g. readonly, search-only)",
    ),
    project: Optional[str] = typer.Option(
        None, "--project", help="Project name, ID, or canonical root path"
    ),
    path_pattern: Optional[str] = typer.Option(None, "--path", help="Relative path glob pattern"),
    destination: Optional[str] = typer.Option(None, "--destination", help="Exact destination"),
    redaction: Optional[str] = typer.Option(
        None,
        "--redaction",
        help="Secret handling policy: block, redact, or allow "
        "(defaults: block for --permission, redact for --preset)",
    ),
    expires_at: Optional[str] = typer.Option(
        None, "--expires", help="Optional ISO 8601 expiry timestamp"
    ),
):
    """Create one or more permission grants for a CEA client via the background service."""
    if permission is not None and preset is not None:
        err_console.print(
            "[red]Error:[/red] Cannot use --preset and --permission together. "
            "Choose one."
        )
        raise typer.Exit(code=1)
    if permission is None and preset is None:
        err_console.print(
            "[red]Error:[/red] Provide either --permission or --preset."
        )
        raise typer.Exit(code=1)

    def _base_payload(grant_permission: str, grant_redaction: str) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "client_id": client_id,
            "permission": grant_permission,
            "redaction_policy": grant_redaction,
        }
        if project is not None:
            payload["project"] = project
        if path_pattern is not None:
            payload["path_pattern"] = path_pattern
        if destination is not None:
            payload["destination"] = destination
        if expires_at is not None:
            payload["expires_at"] = expires_at
        return payload

    if preset is not None:
        try:
            expanded = expand_preset(preset, redaction_policy=redaction)
        except ValueError as exc:
            err_console.print(f"[red]Error:[/red] {escape(str(exc))}")
            raise typer.Exit(code=1)

        for grant_permission, grant_redaction in expanded:
            payload = _base_payload(grant_permission.value, grant_redaction.value)
            result = _run_security_ipc("grant.create", payload)
            _print_grant_created(result)
        return

    assert permission is not None
    effective_redaction = redaction if redaction is not None else "block"
    payload = _base_payload(permission, effective_redaction)
    result = _run_security_ipc("grant.create", payload)
    _print_grant_created(result)


@grant_app.command(name="list")
def grant_list_cmd(
    client_id: Optional[int] = typer.Option(None, "--client", help="Filter grants by client ID"),
):
    """List CEA grants (read-only)."""
    if client_id is not None and client_id <= 0:
        err_console.print("[red]Error:[/red] --client must be a positive integer.")
        raise typer.Exit(code=1)
    try:
        conn = get_ro_connection()
    except FileNotFoundError:
        console.print("[dim]No ProjectDNA database found. No grants are configured.[/dim]")
        raise typer.Exit(code=0)
    except SchemaVersionError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    try:
        grants = list_grants(conn, client_id=client_id)
        if not grants:
            console.print("[dim]No grants found.[/dim]")
            raise typer.Exit(code=0)

        table = Table(title="CEA Grants", show_lines=False)
        table.add_column("ID", justify="right", style="cyan", no_wrap=True)
        table.add_column("Client", justify="right", style="cyan", no_wrap=True)
        table.add_column("Permission", style="bold green", no_wrap=True)
        table.add_column("Details", style="dim", overflow="fold")
        table.add_column("Status", justify="center", no_wrap=True)

        for grant in grants:
            if grant.revoked_at is not None:
                status_text = "[red]revoked[/red]"
            else:
                status_text = "[green]active[/green]"
            details = [
                f"project: {grant.project_id if grant.project_id is not None else 'any'}",
                f"path: {grant.path_pattern if grant.path_pattern is not None else '(unrestricted)'}",
                f"destination: {grant.destination if grant.destination is not None else '(none)'}",
                f"redaction: {grant.redaction_policy}",
                f"expires: {grant.expires_at if grant.expires_at is not None else 'never'}",
            ]
            table.add_row(
                str(grant.id),
                str(grant.client_id),
                escape(grant.permission),
                escape("\n".join(details)),
                status_text,
            )

        console.print(table)
    finally:
        conn.close()


@grant_app.command(name="revoke")
def grant_revoke_cmd(
    grant_id: int = typer.Argument(..., help="Grant ID to revoke"),
):
    """Revoke a CEA grant via the background service."""
    result = _run_security_ipc("grant.revoke", {"grant_id": grant_id})
    suffix = " (already revoked)" if result.get("already_revoked") else ""
    console.print(
        f"[bold green]Grant revoked:[/bold green] ID {result.get('grant_id')}{suffix}"
    )


@app.command(name="connect")
def connect_cmd(
    client: str = typer.Argument(..., help="MCP client name or custom alias"),
    project: str = typer.Argument(".", help="Project directory to register and grant access to"),
    preset: str = typer.Option(
        "readonly",
        "--preset",
        help="Grant preset to apply (e.g. readonly, search-only)",
    ),
    config_path: Optional[str] = typer.Option(
        None, "--config-path", help="Override the MCP client config JSON path"
    ),
    print_json: bool = typer.Option(
        False,
        "--print-json",
        help="Print a ready-to-paste JSON snippet without modifying any config file",
    ),
    register_client: bool = typer.Option(
        False,
        "--register-client",
        help="Save this custom client name and --config-path for reuse",
    ),
):
    """Connect an MCP client to a project with one command."""
    client_name = client.strip() if isinstance(client, str) else ""
    if not client_name:
        err_console.print("[red]Error:[/red] Client name must be non-empty.")
        raise typer.Exit(code=1)

    try:
        expanded = expand_preset(preset)
    except ValueError as exc:
        err_console.print(f"[red]Error:[/red] {escape(str(exc))}")
        raise typer.Exit(code=1)

    if print_json and register_client:
        err_console.print(
            "[red]Error:[/red] --print-json does not modify files and cannot be "
            "combined with --register-client."
        )
        raise typer.Exit(code=1)
    if register_client and config_path is None:
        err_console.print(
            "[red]Error:[/red] --register-client requires --config-path."
        )
        raise typer.Exit(code=1)

    try:
        if register_client:
            assert config_path is not None
            cli_connect.register_custom_client(client_name, config_path)
        resolved_config = cli_connect.resolve_client_config_path(
            client_name, config_path
        )
    except (ValueError, cli_connect.ClientConfigError) as exc:
        err_console.print(f"[red]Error:[/red] {escape(str(exc))}")
        raise typer.Exit(code=1)

    if not print_json:
        try:
            # Validate an existing config before performing any service mutations.
            cli_connect.read_json_file(resolved_config)
        except cli_connect.ClientConfigError as exc:
            err_console.print(f"[red]Error:[/red] {escape(str(exc))}")
            raise typer.Exit(code=1)

    project_path = Path(project).expanduser().resolve()
    if not project_path.exists():
        err_console.print(f"[red]Error:[/red] Path does not exist: {project_path}")
        raise typer.Exit(code=1)
    if not project_path.is_dir():
        err_console.print(f"[red]Error:[/red] Path is not a directory: {project_path}")
        raise typer.Exit(code=1)

    cleanup_stale_service_state()

    try:
        ensure_service_running()
        project_result = send_ipc_request(
            "add_project", {"path": str(project_path)}
        )
        client_result = send_ipc_request("client.create", {"name": client_name})
        client_id = client_result.get("client_id")
        token = client_result.get("token")
        if not isinstance(token, str) or not token:
            raise RuntimeError("Service did not return a one-time client token.")
        project_id = project_result.get("project_id")
        if project_id is None:
            raise RuntimeError("Service did not return a registered project ID.")

        for grant_permission, grant_redaction in expanded:
            send_ipc_request(
                "grant.create",
                {
                    "client_id": client_id,
                    "project_id": project_id,
                    "permission": grant_permission.value,
                    "redaction_policy": grant_redaction.value,
                },
            )
    except ServiceUnavailableError as exc:
        err_console.print(
            f"[red]Service Error:[/red] {escape(str(exc))}\n"
            "[dim]Start or restart the background service with 'dna service start' and try again.[/dim]"
        )
        raise typer.Exit(code=1)
    except IPCRemoteError as exc:
        suffix = f" ({exc.code})" if exc.code else ""
        err_console.print(f"[red]Error:[/red] {escape(exc.message)}{suffix}")
        raise typer.Exit(code=1)
    except Exception as exc:
        err_console.print(f"[red]Error:[/red] {escape(str(exc))}")
        raise typer.Exit(code=1)

    if print_json:
        snippet = cli_connect.render_json_snippet()
        typer.echo(snippet)
        err_console.print(
            f"[yellow]Token omitted for safety: replace {cli_connect.TOKEN_PLACEHOLDER} "
            "with an active client token. No config file was modified. "
            "Restart your AI client and verify ProjectDNA via /mcp.[/yellow]"
        )
        return

    try:
        entry = cli_connect.build_server_entry(token)
        cli_connect.merge_server_into_file(resolved_config, entry)
    except cli_connect.ClientConfigError as exc:
        err_console.print(f"[red]Error:[/red] {escape(str(exc))}")
        raise typer.Exit(code=1)
    except Exception as exc:
        err_console.print(
            f"[red]Error updating client config:[/red] {escape(str(exc))}"
        )
        raise typer.Exit(code=1)
    finally:
        # Drop the one-time secret from local scope as early as possible.
        token = None

    project_name = project_result.get("name") or project_path.name
    console.print(
        f"[bold green]Connected client:[/bold green] {escape(client_name)} "
        f"(ID: {client_id})"
    )
    console.print(
        f"  Project: {escape(str(project_name))} (ID: {project_id})"
    )
    console.print(f"  Preset:  {escape(preset)} ({len(expanded)} grants)")
    console.print(f"  Config:  {escape(str(resolved_config))}")
    if register_client:
        console.print(f"  Alias:   saved as custom client '{escape(client_name)}'")
    console.print(
        "[dim]Restart your AI client and verify ProjectDNA is connected via /mcp.[/dim]"
    )


@app.command(name="disconnect")
def disconnect_cmd(
    client: str = typer.Argument(..., help="MCP client name, custom alias, or CEA client ID"),
    config_path: Optional[str] = typer.Option(
        None, "--config-path", help="Override the MCP client config JSON path"
    ),
):
    """Revoke a client's CEA identity and remove ProjectDNA from its MCP config."""
    client_name = client.strip() if isinstance(client, str) else ""
    if not client_name:
        err_console.print("[red]Error:[/red] Client name must be non-empty.")
        raise typer.Exit(code=1)

    cleanup_stale_service_state()

    not_found = False
    revocation_failed = False
    try:
        ensure_service_running()
        listed = send_ipc_request("client.list", {})
        clients = listed.get("clients", []) if isinstance(listed, dict) else []
        if not isinstance(clients, list):
            clients = []

        target = None
        if client_name.isdigit():
            target = next(
                (
                    item
                    for item in clients
                    if isinstance(item, dict)
                    and item.get("id") == int(client_name)
                ),
                None,
            )
        if target is None:
            matches = [
                item
                for item in clients
                if isinstance(item, dict)
                and str(item.get("name", "")).strip().lower()
                == client_name.lower()
            ]
            active_matches = [
                item
                for item in matches
                if item.get("revoked_at") is None and item.get("enabled", True)
            ]
            pool = active_matches or matches
            if pool:
                target = max(pool, key=lambda item: int(item.get("id", 0)))

        if target is None:
            err_console.print(
                f"[red]Client not found:[/red] {escape(client_name)}"
            )
            not_found = True
        else:
            result = send_ipc_request(
                "client.revoke", {"client_id": target.get("id")}
            )
            suffix = " (already revoked)" if result.get("already_revoked") else ""
            console.print(
                f"[bold green]Client revoked:[/bold green] "
                f"ID {result.get('client_id')}{suffix}"
            )
    except ServiceUnavailableError as exc:
        err_console.print(
            f"[red]Service Error:[/red] {escape(str(exc))}\n"
            "[dim]Start or restart the background service with 'dna service start' and try again.[/dim]"
        )
        revocation_failed = True
    except IPCRemoteError as exc:
        if exc.code == "CLIENT_NOT_FOUND":
            err_console.print(
                f"[red]Client not found:[/red] {escape(client_name)}"
            )
            not_found = True
        else:
            suffix = f" ({exc.code})" if exc.code else ""
            err_console.print(f"[red]Error:[/red] {escape(exc.message)}{suffix}")
            revocation_failed = True
    except Exception as exc:
        err_console.print(f"[red]Error:[/red] {escape(str(exc))}")
        revocation_failed = True

    config_failed = False
    try:
        resolved_config = cli_connect.resolve_client_config_path(
            client_name, config_path
        )
        existed = resolved_config.exists()
        cli_connect.remove_server_from_file(resolved_config)
        if existed:
            console.print(
                f"Removed ProjectDNA MCP entry from: {escape(str(resolved_config))}"
            )
        else:
            console.print(
                f"[dim]No MCP config file found at: {escape(str(resolved_config))}[/dim]"
            )
    except (ValueError, cli_connect.ClientConfigError) as exc:
        err_console.print(f"[red]Error:[/red] {escape(str(exc))}")
        config_failed = True
    except Exception as exc:
        err_console.print(
            f"[red]Error updating client config:[/red] {escape(str(exc))}"
        )
        config_failed = True

    if not_found or revocation_failed or config_failed:
        raise typer.Exit(code=1)


@app.command(name="doctor")
def doctor_cmd(
    fix: bool = typer.Option(
        False,
        "--fix",
        help=(
            "Remove a stale service.json only when its recorded PID is dead "
            "and writer.lock is not held"
        ),
    ),
):
    """Run read-only diagnostics for installation, service, and database health."""
    report = doctor.collect_diagnostics(fix=fix)
    typer.echo(doctor.render_report(report))


@app.command(name="audit")
def audit_cmd(
    client_id: Optional[int] = typer.Option(None, "--client", help="Filter audit events by client ID"),
    limit: int = typer.Option(
        DEFAULT_AUDIT_LIMIT,
        "--limit",
        "-n",
        help=f"Maximum number of recent events to show (max {MAX_AUDIT_LIMIT})",
    ),
):
    """Show recent CEA authorization audit events (read-only)."""
    if limit <= 0:
        err_console.print("[red]Error:[/red] --limit must be a positive integer.")
        raise typer.Exit(code=1)
    if client_id is not None and client_id <= 0:
        err_console.print("[red]Error:[/red] --client must be a positive integer.")
        raise typer.Exit(code=1)

    try:
        conn = get_ro_connection()
    except FileNotFoundError:
        console.print("[dim]No ProjectDNA database found. No audit events are recorded.[/dim]")
        raise typer.Exit(code=0)
    except SchemaVersionError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1)

    try:
        logs = list_recent_audit_logs(conn, client_id=client_id, limit=limit)
        if not logs:
            console.print("[dim]No audit events found.[/dim]")
            raise typer.Exit(code=0)

        table = Table(title=f"CEA Audit Log (latest {len(logs)})", show_lines=False)
        table.add_column("ID", justify="right", style="cyan", no_wrap=True)
        table.add_column("Client", justify="right", no_wrap=True)
        table.add_column("Decision", justify="center", no_wrap=True)
        table.add_column("Details", overflow="fold")

        for log in logs:
            if log.decision == "allow":
                decision_text = "[green]allow[/green]"
            else:
                decision_text = "[red]deny[/red]"
            details = [
                f"time: {log.timestamp}",
                f"action: {log.action}",
                f"reason: {log.reason}",
                f"project: {log.project_id if log.project_id is not None else '-'}",
                f"path: {log.target_path if log.target_path is not None else '-'}",
                f"destination: {log.destination if log.destination is not None else '-'}",
                f"redacted: {log.redacted_count}",
            ]
            table.add_row(
                str(log.id),
                str(log.client_id) if log.client_id is not None else "-",
                decision_text,
                escape("\n".join(details)),
            )

        console.print(table)
    finally:
        conn.close()


@service_app.command(name="status")
def service_status():
    """Check background service status."""
    if is_service_running():
        try:
            data = send_ipc_request("status")
            console.print(
                f"[bold green]ProjectDNA service is running[/bold green] "
                f"(PID: {data.get('pid')}, Port: {data.get('port')})"
            )
            console.print(f"  Uptime: {int(data.get('uptime', 0))}s")
            console.print(f"  Monitored Projects: {len(data.get('projects', []))}")
            for p in data.get("projects", []):
                console.print(f"    - {p['name']} ({p['root_path']})")
        except Exception as e:
            err_console.print(f"[yellow]Service responded with error:[/yellow] {e}")
    else:
        console.print("[yellow]ProjectDNA background service is stopped.[/yellow]")


@service_app.command(name="start")
def service_start():
    """Start background service daemon."""
    if is_service_running():
        console.print("[cyan]ProjectDNA background service is already running.[/cyan]")
        return
    console.print("Starting ProjectDNA background service...")
    if start_service_detached():
        console.print("[bold green]ProjectDNA background service started successfully.[/bold green]")
    else:
        err_console.print("[red]Failed to start ProjectDNA background service.[/red]")
        raise typer.Exit(code=1)


@service_app.command(name="stop")
def service_stop():
    """Stop background service daemon."""
    if not is_service_running():
        console.print("[dim]ProjectDNA background service is not running.[/dim]")
        return
    console.print("Stopping ProjectDNA background service...")
    if stop_service():
        console.print("[bold green]ProjectDNA background service stopped successfully.[/bold green]")
    else:
        err_console.print("[red]Failed to stop ProjectDNA background service.[/red]")
        raise typer.Exit(code=1)


@app.command(name="serve")
def serve_cmd():
    """Run the read-only Model Context Protocol (MCP) server over stdio."""
    from projectdna.mcp.server import run_stdio_server

    try:
        run_stdio_server()
    except KeyboardInterrupt:
        pass


@app.command(name="dashboard")
def dashboard_cmd(
    host: str = typer.Option(
        "127.0.0.1",
        "--host",
        help="Loopback host to bind (must be 127.0.0.1).",
    ),
    port: int = typer.Option(
        8765,
        "--port",
        help="Local TCP port for the dashboard (0 selects an ephemeral port).",
    ),
    no_browser: bool = typer.Option(
        False,
        "--no-browser",
        help="Do not open the dashboard in the default browser.",
    ),
):
    """Launch the local-only administration dashboard."""
    from projectdna.dashboard.server import DashboardServer

    try:
        server = DashboardServer(host=host, port=port)
    except ValueError as exc:
        err_console.print(f"[red]Error:[/red] {escape(str(exc))}")
        raise typer.Exit(code=1)
    except OSError as exc:
        err_console.print(
            f"[red]Error:[/red] Could not bind dashboard on {escape(host)}:{port}: "
            f"{escape(str(exc))}"
        )
        raise typer.Exit(code=1)

    console.print(
        f"[bold green]ProjectDNA dashboard running at:[/bold green] {server.url}"
    )
    console.print("[dim]Press Ctrl+C to stop.[/dim]")

    if not no_browser:
        try:
            import webbrowser

            webbrowser.open(server.url)
        except Exception:
            pass

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        console.print("\n[dim]Shutting down dashboard...[/dim]")
    finally:
        try:
            server.stop()
        except Exception:
            server.server_close()


if __name__ == "__main__":
    app()
