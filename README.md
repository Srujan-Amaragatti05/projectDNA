# ProjectDNA

ProjectDNA is a local-first multi-language project intelligence system. It
indexes Python (`*.py`, `*.pyw`), JavaScript/TypeScript (`*.js`, `*.jsx`,
`*.mjs`, `*.cjs`, `*.ts`, `*.tsx`), and Go (`*.go`) source into SQLite with FTS5
full-text search and symbol records, then exposes read-only search, dependency,
call-graph, and file-context tools to the `dna` CLI and a Model Context
Protocol (MCP) server.

ProjectDNA is **not** a hosted service. Project data, indexes, client grants,
and audit history stay in a local data directory controlled by the current OS
user.

## Architecture: local-first, single writer

ProjectDNA follows a strict single-writer architecture:

- **Background daemon (`dna service ...`)**: owns the only read-write
  connection to `dna.db`. It performs schema initialization/migrations, project
  indexing and filesystem watching, client/grant/revocation mutations, and
  audit writes.
- **CLI and MCP readers**: read commands (`dna list`, `dna status`,
  `dna search`, `dna deps`, `dna calls`, `dna client list`, `dna grant list`,
  `dna audit`) and every MCP tool open a strict SQLite `mode=ro` connection.
  They never migrate or write the database. Mutating commands go through
  daemon IPC.
- **Daemon IPC**: a loopback-only (`127.0.0.1`) authenticated TCP service. Its
  random IPC token and port are stored in `service.json`, which is restricted
  to the current user (NTFS DACL on Windows; `0600` on POSIX). `writer.lock` is
  an OS advisory lock that prevents two writers on the same data directory.
- **SQLite storage**: `dna.db` runs in WAL mode (`dna.db-wal`, `dna.db-shm`
  alongside it) with foreign keys and busy timeouts enabled. The schema version
  is stored in SQLite's `PRAGMA user_version` (currently version 3); migrations
  are transactional and newer/unknown schema versions fail closed.

Default data directory:

- Windows: `%LOCALAPPDATA%\ProjectDNA`
- macOS: `~/Library/Application Support/ProjectDNA`
- Linux/POSIX: `$XDG_DATA_HOME/ProjectDNA` or `~/.local/share/ProjectDNA`

Set `PROJECTDNA_DATA_DIR` to use an explicit, isolated data store (useful for
profiles and tests).

## Quickstart

Requires Python 3.11+.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

On macOS/Linux, activate with `source .venv/bin/activate`.

```powershell
# Register and index a project (auto-starts the daemon if it is stopped)
dna add C:\path\to\MyProject

# Ensure the daemon is running (idempotent if already started)
dna service start

# Create a CEA client. Copy the one-time token now; it cannot be recovered.
dna client add my-agent

# Grant scoped, redacting access to the project for client ID 1
dna grant add --client 1 --permission CODE_SEARCH --project MyProject --redaction redact

# Or grant a built-in bundle in one command (`readonly` or `search-only`)
dna grant add --client 1 --project MyProject --preset readonly

# Optional: path-restricted file access
dna grant add --client 1 --permission FILE_CONTEXT --project MyProject --path "src/**" --redaction redact

# One-command onboarding: create a client, apply the readonly preset, and
# safely merge ProjectDNA into the client's MCP config JSON
dna connect claude C:\path\to\MyProject
dna connect opencode C:\path\to\MyProject --preset search-only

# Override the config path, print a snippet instead, or register a custom alias
dna connect my-tool C:\path\to\MyProject --config-path C:\path\to\config.json --register-client
dna connect claude C:\path\to\MyProject --print-json

# Revoke the client and remove only ProjectDNA from its MCP config
dna disconnect claude

# Diagnose PATH, service/daemon health, schema version, and client grants
dna doctor

# Optionally remove a stale service.json after confirming its PID is dead
# and writer.lock is not held
dna doctor --fix

# Inspect recent authorization decisions
dna audit
```

Useful read-only graph commands (the same commands work for Python, JS/TS, and
Go files/symbols):

```powershell
# Internal/external dependencies and reverse dependents for one file
dna deps MyProject src/app.py
dna deps MyProject src/app.ts
dna deps MyProject cmd/main.go

# Outbound and inbound call sites for a symbol (optional project/limit)
dna calls calculate_total --project MyProject --limit 20
dna calls runApp --project MyProject --limit 20
dna calls Server.Start --project MyProject --limit 20
```

## Supported languages and extraction

The indexer dispatches by file extension through a parser registry; all
languages produce the same `ParsedFile`/symbol/import/call records and share the
same SHA-256 freshness model. The schema remains compatible with version 3.

- **Python** (`*.py`, `*.pyw`): stdlib `ast` extraction. Existing behavior for
  functions, classes, methods, imports, simple/member calls, docstrings, and
  `SyntaxError` handling is unchanged.
- **JavaScript / TypeScript** (`*.js`, `*.jsx`, `*.mjs`, `*.cjs`, `*.ts`,
  `*.tsx`): stdlib lexical extraction for function declarations (including
  `async`), variable/exported arrow functions and function expressions
  (`const`/`let`/`var`, `exports.x =`, `module.exports.x =`), classes and
  methods (including TypeScript return annotations), TypeScript interfaces and
  type aliases, ES `import ... from` / side-effect imports / re-exports,
  CommonJS `require(...)` (alias, destructuring, and side-effect forms), and
  simple/member/optional-chain calls.
- **Go** (`*.go`): stdlib lexical extraction for `func` declarations, receiver
  methods (`func (r *T) Name(...)`), `struct`/`interface`/alias type
  declarations (single and grouped), single and grouped imports (including
  aliases, dot imports, and blank imports), and simple/selector calls.

JS/TS and Go extraction first masks comments and string/template/regex/raw
literal contents while preserving character positions and newlines, so
commented-out or string-embedded code does not create symbols, imports, or call
sites and reported line numbers remain accurate. JS/TS relative imports resolve
between common source extensions and directory `index.*` files; bare package
specifiers are reported as external. Go imports resolve using the `go.mod`
module path (or project-relative import paths when no `go.mod` exists) to a
representative indexed non-test file in the target package directory. Build and
vendor directories (including `node_modules`, `dist`, `build`, `.next`, and
`vendor`) are excluded.

Useful management commands:

```powershell
dna client list
dna client revoke <client-id>
dna grant list --client <client-id>
dna grant revoke <grant-id>
dna audit --client <client-id> --limit 100
dna service status
dna service stop
dna doctor
```

`dna grant add` accepts `--destination <exact-value>` and `--expires <ISO-8601>`
as well. The default redaction policy is `block`. `--project` accepts a project
ID, display name (project names default to the directory basename on `dna add`),
or canonical root path.

## MCP server setup

Run ProjectDNA as a stdio MCP server:

```powershell
$env:PROJECTDNA_CLIENT_TOKEN = "<one-time-client-token>"
dna serve
```

`python -m projectdna.mcp.server` is equivalent. The token must belong to an
active, non-revoked client and is read from the `PROJECTDNA_CLIENT_TOKEN`
environment variable on every call. It is intentionally not an LLM tool
argument, and it is never included in responses or audit rows. Missing or
whitespace-only tokens fail with `AUTH_FAILED`. Also set
`PROJECTDNA_DATA_DIR` in the MCP process environment if you use a non-default
data directory.

Example MCP client configuration:

```json
{
  "mcpServers": {
    "projectdna": {
      "command": "dna",
      "args": ["serve"],
      "env": {
        "PROJECTDNA_CLIENT_TOKEN": "PASTE_ACTIVE_CLIENT_TOKEN"
      }
    }
  }
}
```

Use an absolute path to the `dna` executable if the MCP host does not inherit
your shell `PATH`/virtual environment.

### MCP tool permissions

Every tool is authenticated and authorized by the CEA policy engine. There are
five permissions shared by the read-only tools:

| MCP tool | Required permission | Purpose |
| --- | --- | --- |
| `list_projects` | `PROJECT_DISCOVERY` | List projects visible to the caller |
| `get_project_status` | `PROJECT_STATUS` | Project/index health and freshness counts |
| `search_code` | `CODE_SEARCH` | Full-text source search with snippets |
| `search_symbols` | `SYMBOL_SEARCH` | Symbol search with docstrings |
| `get_file_context` | `FILE_CONTEXT` | Indexed source, symbols, and imports for one file |
| `get_file_dependencies` | `FILE_CONTEXT` | Internal/external dependencies and reverse dependents for one file |
| `get_symbol_call_graph` | `SYMBOL_SEARCH` | Outbound/inbound call sites for a symbol |

All MCP access is read-only. MCP audit events are written by the daemon via the
`audit.record` IPC action. If the daemon or audit write is unavailable, an
otherwise authorized MCP request fails closed with `SERVICE_UNAVAILABLE` and
returns no data. Unauthorized requests receive a generic `ACCESS_DENIED`
response without project/path details.

## CEA security model

CEA is ProjectDNA's local authorization, redaction, and audit layer.

- **Default deny**: a client with no matching grant is denied on all
  MCP tools. Grants must match the permission and all configured constraints:
  project, relative path glob, exact destination, expiry, and valid redaction
  policy. Denials report stable reasons such as `no_matching_grant`,
  `project_not_permitted`, `path_restriction_violation`,
  `destination_not_permitted`, `grant_revoked`, `grant_expired`, and
  `client_revoked`.
- **Client tokens**: generated client tokens are high-entropy random values.
  Only `sha256$<digest>` hashes are stored in `clients.token_hash`; plaintext
  tokens are shown once at creation and never stored. Lookup compares stored
  hashes in constant time. Revoking a client disables it immediately while
  retaining its row for audit history.
- **Project and path scoping**: `--project` restricts a grant to one project.
  Omitting `--project` allows any project. `--path` restricts by relative path
  glob (for example `src/**`); a missing/non-matching relative path is denied
  by policy. Project containment and global exclusions are also enforced when
  returning indexed entries.
- **Destination scoping**: `--destination` restricts a grant to an exact
  destination string. If a grant has a destination, the request must present
  the identical destination; otherwise it is denied.
- **Redaction policies**:
  - `block` (default): withhold sensitive content. `get_file_context` returns
    `SECRET_BLOCKED` without content; search results omit/blank sensitive
    snippets and docstrings while keeping safe metadata.
  - `redact`: replace detected secrets with typed markers such as
    `[REDACTED:openai_api_key]` or `[REDACTED:github_token]`.
  - `allow`: no scanning or redaction; return content unchanged.
- **Revocation**: grant and client revocations are committed through the
  daemon. The next MCP call reads the updated state and is denied immediately
  (`grant_revoked` / `ACCESS_DENIED`, or `client_revoked` / `AUTH_FAILED` for a
  revoked client).
- **Audit logging**: each authorization decision is persisted with client ID
  (or `NULL` when unauthenticated/invalid), action, project ID, target path,
  decision (`allow`/`deny`), reason, `redacted_count`, destination, and
  timestamp. Audit text is secret-redacted on write and defensively on read;
  raw secrets and client tokens are never written to audit rows. An allowed
  request whose content was withheld by `block` is logged as `allow`
  (authorization succeeded) with `redacted_count > 0`. Inspect events with
  `dna audit` or daemon IPC `audit.list`.

## Local administration dashboard

ProjectDNA ships a stdlib-only local dashboard for inspecting projects,
clients, grants, and audit history and for managing clients and grants without
opening a writable SQLite connection from the web layer:

```powershell
dna dashboard
dna dashboard --port 8765 --no-browser
```

- The server binds strictly to `127.0.0.1`; non-loopback `--host` values are
  rejected with a clear error. `--port 0` selects an ephemeral port.
- Read endpoints (`/api/overview`, `/api/projects`, `/api/clients`,
  `/api/grants`, `/api/audit`) use strict read-only SQLite connections and
  never expose `token_hash` or plaintext client tokens. Audit queries default
  to 50 newest events, are capped at 500, and support `?client_id=`.
- Mutations (`POST /api/clients`, `/api/clients/<id>/revoke`, `/api/grants`,
  `/api/grants/<id>/revoke`) go exclusively through the background service IPC
  (`ensure_service_running()` + `send_ipc_request()`). One-time client tokens
  are returned only by client creation.
- Every mutating request must present the per-server random CSRF token in the
  `X-ProjectDNA-CSRF` header. The served single-page UI is fully offline (no
  CDN assets), renders dynamic values with `textContent`, and the server
  validates the loopback `Host` header and sends restrictive CSP/security
  headers.

## Known limitations

- **Dashboard trust boundary**: the dashboard binds only to loopback and uses
  CSRF protection, but it does not add OS-level user authentication. Any local
  process or browser page able to reach the loopback port under the same OS
  user account is inside the trust boundary; use OS account isolation and keep
  the port local.
- **External provider handling**: CEA only controls what ProjectDNA returns.
  Once data leaves ProjectDNA (for example, in an MCP response to an LLM or
  external agent), ProjectDNA has no control over provider logging, retention,
  training, or onward sharing. `allow` grants return secrets unmodified;
  provider-side data handling and policy are your responsibility.
- **Heuristic regex secret scanning**: detection uses a small set of
  stdlib `re` patterns for common high-confidence secrets (private keys,
  OpenAI/GitHub/AWS credentials, bearer tokens, and password/token/secret
  assignments). It is not entropy-based or ML-based, can miss custom/encoded/
  split secrets, and can produce false positives. It is not a substitute for a
  complete DLP solution, and `allow` disables it for that grant.
- **POSIX external unlink/inode lock limitation**: on POSIX, `writer.lock`
  ownership relies on an advisory `flock` on the lock file's inode. If an
  external process unlinks or replaces `writer.lock`, a probe opens the new
  inode and cannot observe the old open lock. ProjectDNA never unlinks the lock
  during active use; on Windows an open locked file normally cannot be replaced
  or deleted this way.
- **Post-SQL-limit search filtering**: search fetches bounded FTS result pages
  first, and MCP applies per-result project/path policy filtering afterward
  without refetching more rows to fill the requested `limit`. A request can
  therefore return fewer results than `limit` (or zero) even when authorized
  matches exist later in the SQL ordering. The returned `truncated` flag
  reflects the repository scan ceiling, not policy filtering.
- **Destination-restricted grants fail closed in MCP**: MCP tools do not
  accept or supply a destination, so a grant with a non-null destination never
  matches in MCP (`destination_not_permitted`). Use project/path scoping for MCP
  clients; destination grants are for callers that can supply that exact
  destination.
- **500-row scan ceiling**: code and symbol searches cap raw rows scanned at
  500 (`MAX_FILTER_SCAN_ROWS`) while skipping excluded, escaped, or otherwise
  disallowed index entries. If the requested limit is not filled before the
  ceiling, results are returned with `truncated: true`; matching entries beyond
  the ceiling are not returned. Work is deliberately bounded.
- **Static dependency/call extraction (Python)**: imports are resolved lexically
  from project-relative module paths (including relative imports), without
  executing Python or resolving aliases/re-exports/dynamic imports. Calls are
  extracted from direct `name(...)` and dotted `obj.method(...)` AST forms;
  dynamically constructed calls and calls through arbitrary expressions are not
  recorded.
- **Lexical JS/TS and Go extraction is not a full parser**: JS/TS and Go use
  conservative stdlib regex extraction over masked source, not tree-sitter or a
  compiler front end. This intentionally avoids native/npm dependencies at the
  cost of edge cases: template-literal `${...}` expressions are masked rather
  than scanned; JSX/TSX text containing quotes or complex nested expressions can
  confuse lexical masking; regex-vs-division detection is heuristic; TypeScript
  path aliases, decorators with call syntax, re-export/alias resolution, and
  class-field arrow property assignments are not modeled; JS/TS docstrings are
  not extracted. For Go, declarations are recognized at line starts, generic
  type parameters are not resolved, build tags are ignored, calls inside
  function literals are attributed to the enclosing declared function, and
  docstrings are not extracted. JS/TS bare package imports are always external;
  Go package imports map to one representative file, so dependencies are
  package-level rather than per-symbol. Comments and literals are masked before
  extraction, but unusual syntax can still produce false positives/negatives.
  Use the extracted graph as a local navigation aid rather than a complete
  type-aware analysis.
- **Windows symlink test skips without privilege**: filesystem boundary tests
  that create real symlinks are skipped on Windows when the process lacks
  symlink privilege (for example, without Developer Mode or admin rights).
  Non-symlink escape/containment tests still exercise fail-closed validation in
  that environment.
