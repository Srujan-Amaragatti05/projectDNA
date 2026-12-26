"""Built-in MCP client configuration registry and safe config-file helpers.

This module maps known MCP clients to their default OS-specific configuration
paths, persists custom client aliases in ProjectDNA's data directory, and
provides conservative JSON read/merge/write helpers that only touch the
``mcpServers.projectdna`` entry.

Reading or writing client configuration files is a local client-side operation;
it never opens the ProjectDNA database and does not bypass the default-deny CEA
security model.
"""

from __future__ import annotations

import copy
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple, Union

from projectdna.config import get_data_dir

MCP_SERVER_NAME = "projectdna"
CLIENT_TOKEN_ENV_VAR = "PROJECTDNA_CLIENT_TOKEN"
CUSTOM_CLIENTS_FILENAME = "custom_clients.json"
TOKEN_PLACEHOLDER = "PASTE_ACTIVE_CLIENT_TOKEN"
SERVER_ARGS: Tuple[str, ...] = ("-m", "projectdna.cli", "serve")
BUILTIN_CLIENTS: Tuple[str, ...] = ("agy", "gemini", "claude", "opencode")


class ClientConfigError(ValueError):
    """Raised when a client name or configuration file is invalid."""


class UnknownClientError(ClientConfigError):
    """Raised when a client alias cannot be resolved to a config path."""


def _normalize_alias(alias: str) -> str:
    if not isinstance(alias, str) or not alias.strip():
        raise ValueError("Client alias must be a non-empty string.")
    return alias.strip().lower()


def get_builtin_clients(
    *,
    platform: Optional[str] = None,
    home: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Path]:
    """Return the default config path for each built-in MCP client."""
    home_path = Path(home).expanduser() if home is not None else Path.home()
    plat = (platform or sys.platform).lower()
    env_map: Mapping[str, str] = os.environ if env is None else env

    paths: Dict[str, Path] = {
        "agy": home_path / ".gemini" / "config" / "mcp_config.json",
        "gemini": home_path / ".gemini" / "settings.json",
    }

    if plat.startswith("win"):
        appdata = env_map.get("APPDATA")
        appdata_path = (
            Path(appdata).expanduser()
            if appdata
            else home_path / "AppData" / "Roaming"
        )
        paths["claude"] = appdata_path / "Claude" / "claude_desktop_config.json"
    elif plat == "darwin":
        paths["claude"] = (
            home_path
            / "Library"
            / "Application Support"
            / "Claude"
            / "claude_desktop_config.json"
        )
    else:
        paths["claude"] = (
            home_path / ".config" / "Claude" / "claude_desktop_config.json"
        )

    paths["opencode"] = home_path / ".config" / "opencode" / "opencode.json"
    return paths


# Alias matching the language used in some callers.
get_builtin_client_paths = get_builtin_clients


def get_builtin_config_path(
    client: str,
    *,
    platform: Optional[str] = None,
    home: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Path:
    """Return the built-in config path for one client or raise UnknownClientError."""
    normalized = _normalize_alias(client)
    builtin_paths = get_builtin_clients(platform=platform, home=home, env=env)
    try:
        return builtin_paths[normalized]
    except KeyError:
        known = ", ".join(BUILTIN_CLIENTS)
        raise UnknownClientError(
            f"Unknown built-in client {client!r}. Known built-in clients: {known}."
        ) from None


def get_custom_clients_path(data_dir: Optional[Union[str, Path]] = None) -> Path:
    """Return the path of the persisted custom-client registry JSON file."""
    base_dir = Path(data_dir).expanduser() if data_dir is not None else get_data_dir()
    return base_dir / CUSTOM_CLIENTS_FILENAME


def load_custom_clients(
    data_dir: Optional[Union[str, Path]] = None,
) -> Dict[str, Path]:
    """Load persisted custom client aliases mapped to config paths."""
    path = get_custom_clients_path(data_dir)
    data = read_json_file(path)
    raw = data.get("clients") if isinstance(data.get("clients"), dict) else data

    clients: Dict[str, Path] = {}
    for alias, value in raw.items():
        if not isinstance(alias, str):
            raise ClientConfigError(
                f"Invalid custom client alias in '{path}': expected a string."
            )
        if not isinstance(value, str) or not value.strip():
            raise ClientConfigError(
                f"Invalid config path for custom client {alias!r} in '{path}'."
            )
        clients[_normalize_alias(alias)] = Path(value).expanduser()
    return clients


def save_custom_clients(
    clients: Mapping[str, Union[str, Path]],
    data_dir: Optional[Union[str, Path]] = None,
) -> Path:
    """Persist custom client aliases to ``custom_clients.json``."""
    serializable: Dict[str, str] = {}
    for alias, value in clients.items():
        normalized = _normalize_alias(alias)
        if not isinstance(value, (str, Path)) or not str(value).strip():
            raise ValueError(f"Config path for custom client {alias!r} must be non-empty.")
        serializable[normalized] = str(Path(value).expanduser())
    path = get_custom_clients_path(data_dir)
    write_json_file(path, serializable)
    return path


def register_custom_client(
    alias: str,
    config_path: Union[str, Path],
    data_dir: Optional[Union[str, Path]] = None,
) -> Path:
    """Register (or update) a custom client alias and return its config path."""
    normalized = _normalize_alias(alias)
    if normalized in BUILTIN_CLIENTS:
        raise ValueError(
            f"{alias!r} is a built-in client. Pass config_path explicitly to override it."
        )
    if not isinstance(config_path, (str, Path)) or not str(config_path).strip():
        raise ValueError("config_path must be a non-empty path.")
    resolved = Path(config_path).expanduser()
    clients = load_custom_clients(data_dir)
    clients[normalized] = resolved
    save_custom_clients(clients, data_dir)
    return resolved


def unregister_custom_client(
    alias: str,
    data_dir: Optional[Union[str, Path]] = None,
) -> bool:
    """Remove a custom client alias. Return True if it existed."""
    normalized = _normalize_alias(alias)
    clients = load_custom_clients(data_dir)
    if normalized not in clients:
        return False
    clients.pop(normalized)
    save_custom_clients(clients, data_dir)
    return True


# Common aliases for callers.
add_custom_client = register_custom_client
set_custom_client = register_custom_client
remove_custom_client = unregister_custom_client


def resolve_client_config_path(
    client: str,
    config_path: Optional[Union[str, Path]] = None,
    *,
    data_dir: Optional[Union[str, Path]] = None,
    platform: Optional[str] = None,
    home: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Path:
    """Resolve a client's config path from override, built-in, or custom registry."""
    if config_path is not None:
        if not isinstance(config_path, (str, Path)) or not str(config_path).strip():
            raise ClientConfigError("config_path must be a non-empty path.")
        return Path(config_path).expanduser()

    normalized = _normalize_alias(client)
    builtin_paths = get_builtin_clients(platform=platform, home=home, env=env)
    if normalized in builtin_paths:
        return builtin_paths[normalized]

    custom_clients = load_custom_clients(data_dir)
    if normalized in custom_clients:
        return custom_clients[normalized]

    known = ", ".join(BUILTIN_CLIENTS)
    raise UnknownClientError(
        f"Unknown client {client!r}. Built-in clients: {known}. "
        "Register a custom client or pass config_path explicitly."
    )


resolve_config_path = resolve_client_config_path
get_client_config_path = resolve_client_config_path


def read_json_file(path: Union[str, Path]) -> Dict[str, Any]:
    """Read a JSON object file, treating missing/empty/whitespace files as ``{}``."""
    file_path = Path(path)
    if not file_path.exists():
        return {}
    if not file_path.is_file():
        raise ClientConfigError(f"Client config path is not a file: '{file_path}'.")

    raw = file_path.read_text(encoding="utf-8-sig")
    if not raw.strip():
        return {}

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ClientConfigError(
            f"Invalid JSON in client config '{file_path}': {exc}"
        ) from exc
    if not isinstance(data, dict):
        raise ClientConfigError(
            f"Client config '{file_path}' must contain a JSON object at the top level."
        )
    return data


def write_json_file(path: Union[str, Path], data: Mapping[str, Any]) -> Path:
    """Atomically write JSON data, creating parent directories when missing."""
    if not isinstance(data, Mapping):
        raise ClientConfigError("JSON config data must be a mapping/object.")
    file_path = Path(path)
    file_path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(dict(data), indent=2, ensure_ascii=False) + "\n"

    fd, temp_name = tempfile.mkstemp(
        prefix=f".{file_path.name}.", suffix=".tmp", dir=str(file_path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.replace(temp_name, file_path)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    return file_path


def build_server_entry(
    client_token: Optional[str] = None,
    *,
    token: Optional[str] = None,
    executable: Optional[str] = None,
) -> Dict[str, Any]:
    """Build the ``mcpServers.projectdna`` entry for a client config."""
    resolved_token = client_token if client_token is not None else token
    if resolved_token is None:
        resolved_token = ""
    return {
        "command": executable if executable is not None else sys.executable,
        "args": list(SERVER_ARGS),
        "env": {CLIENT_TOKEN_ENV_VAR: resolved_token},
    }


def merge_server_into_config(
    config: Mapping[str, Any],
    server_entry: Mapping[str, Any],
    *,
    server_name: str = MCP_SERVER_NAME,
) -> Dict[str, Any]:
    """Return a copy of ``config`` with only one ``mcpServers`` entry replaced."""
    if not isinstance(config, Mapping):
        raise ClientConfigError("Client config data must be a JSON object.")
    if not isinstance(server_entry, Mapping):
        raise ClientConfigError("MCP server entry must be a JSON object.")

    merged: Dict[str, Any] = copy.deepcopy(dict(config))
    existing_servers = merged.get("mcpServers")
    if existing_servers is None:
        servers: Dict[str, Any] = {}
    elif isinstance(existing_servers, dict):
        servers = dict(existing_servers)
    else:
        raise ClientConfigError(
            "'mcpServers' in client config must be a JSON object when present."
        )
    servers[server_name] = copy.deepcopy(dict(server_entry))
    merged["mcpServers"] = servers
    return merged


def merge_server_into_file(
    config_path: Union[str, Path],
    server_entry: Mapping[str, Any],
    *,
    server_name: str = MCP_SERVER_NAME,
) -> Dict[str, Any]:
    """Safely read, merge, and write a client config file."""
    path = Path(config_path)
    config = read_json_file(path)
    merged = merge_server_into_config(
        config, server_entry, server_name=server_name
    )
    write_json_file(path, merged)
    return merged


def remove_server_from_config(
    config: Mapping[str, Any],
    *,
    server_name: str = MCP_SERVER_NAME,
) -> Dict[str, Any]:
    """Return a copy of ``config`` without ``mcpServers.<server_name>``."""
    if not isinstance(config, Mapping):
        raise ClientConfigError("Client config data must be a JSON object.")

    updated: Dict[str, Any] = copy.deepcopy(dict(config))
    if "mcpServers" not in updated:
        return updated
    existing_servers = updated["mcpServers"]
    if existing_servers is None:
        return updated
    if not isinstance(existing_servers, dict):
        raise ClientConfigError(
            "'mcpServers' in client config must be a JSON object when present."
        )
    servers = dict(existing_servers)
    servers.pop(server_name, None)
    updated["mcpServers"] = servers
    return updated


def remove_server_from_file(
    config_path: Union[str, Path],
    *,
    server_name: str = MCP_SERVER_NAME,
) -> Dict[str, Any]:
    """Safely remove only ``mcpServers.<server_name>`` from a client config file."""
    path = Path(config_path)
    if not path.exists():
        return {}

    config = read_json_file(path)
    if not config:
        return config

    updated = remove_server_from_config(config, server_name=server_name)
    if updated != config:
        write_json_file(path, updated)
    return updated


def render_json_snippet(
    client_token: Optional[str] = None,
    *,
    token: Optional[str] = None,
    server_name: str = MCP_SERVER_NAME,
    executable: Optional[str] = None,
) -> str:
    """Render the paste-ready JSON snippet used by ``--print-json``."""
    resolved_token = client_token if client_token is not None else token
    if resolved_token is None:
        resolved_token = TOKEN_PLACEHOLDER
    entry = build_server_entry(resolved_token, executable=executable)
    return json.dumps(
        {"mcpServers": {server_name: entry}}, indent=2, ensure_ascii=False
    )


render_client_json_snippet = render_json_snippet
render_server_json_snippet = render_json_snippet
