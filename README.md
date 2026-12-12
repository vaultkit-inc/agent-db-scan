# agent-db-scan

**What can this Postgres login actually see and do?**

## Why

When you give an AI agent a database connection string, it gets every privilege
that login has: whatever the role owns, whatever it inherits from the roles it
belongs to, whatever it can switch to with `SET ROLE`, whatever `PUBLIC` was
granted, whatever built-in roles like `pg_write_all_data` allow, and whatever
default privileges will grant on tables that don't exist yet. Most people never
check what that adds up to. `agent-db-scan` resolves it for you, so you can look
before you hand the credential over.

## What it checks

- **Grants on tables, partitioned tables, views, materialized views, sequences
  and foreign tables**, including grants to `PUBLIC` and which privileges are
  held `WITH GRANT OPTION`. Each object gets a level (`read`, `write`, `admin`
  or `superuser_equivalent`) and the list of sources that explain it.
- **Role membership**, through any depth of nesting. Postgres 16+ per-grant
  `INHERIT` and `SET` options are honoured (older versions use the role's
  `INHERIT` attribute). Access the login holds automatically is marked
  `inherited`; access it can only get by running `SET ROLE` is reported
  separately and marked `SET ROLE`, and the roles it can switch to are listed.
- **Ownership**, direct or through an inherited role. Owning an object, holding
  `TRUNCATE`, `REFERENCES` or `TRIGGER` on it, or being able to re-grant a write
  privilege on it, is `admin`.
- **Superusers**, including a login that can `SET ROLE` to a superuser.
- **Predefined roles.** `pg_read_all_data` and `pg_write_all_data` are applied
  to every table, view and sequence, and to tables and sequences created later. Every `pg_*` role
  the login holds is listed, and `pg_read_server_files`,
  `pg_write_server_files` and `pg_execute_server_program` produce a warning.
- **Schema `USAGE`.** Access inside a schema the login can't use is still
  reported, but marked `not usable: no USAGE on schema ...`.
- **Indirect write paths.** `SECURITY DEFINER` functions and procedures the
  login can execute run with their owner's privileges, so they're listed in
  their own section. One owned by a superuser is `superuser_equivalent`; any
  other is rated by what its owner effectively holds on the scanned objects,
  never below `write`. Notes flag a function that doesn't pin its
  `search_path` and an owner that is a member of a superuser role (which
  doesn't make it one).
- **Future access.** Default privileges (`ALTER DEFAULT PRIVILEGES`), both
  database-wide and per schema, for tables, sequences and functions, plus
  Postgres's built-in `EXECUTE` for `PUBLIC` on new functions.
- **Row-level security.** Whether RLS is enabled or forced on each table and the
  policies on it, in the JSON output.
- **Name warnings.** A login whose name implies less access than it has (for
  example `agent_ro`, `readonly_app` or `reporting` with write access or an
  indirect write path) gets a warning. Names are matched on whole words, so
  `app_role` doesn't count as `ro`.

## Install

Prebuilt binaries for Linux, macOS and Windows (amd64 and arm64) are available
on the [Releases page](https://github.com/vaultkit-inc/agent-db-scan/releases).
Download the archive for your platform, extract it, and put `agent-db-scan` on
your PATH. No Go toolchain needed.

With Go installed, you can instead run:

```sh
go install github.com/vaultkit-inc/agent-db-scan/cmd/agent-db-scan@latest
```

If `agent-db-scan` isn't found after installing, make sure `$(go env GOPATH)/bin` is on your PATH:

    export PATH="$PATH:$(go env GOPATH)/bin"

Or from source:

```sh
git clone https://github.com/vaultkit-inc/agent-db-scan.git
cd agent-db-scan
make build   # writes bin/agent-db-scan
```

## Usage

```sh
export DATABASE_URL="postgres://app_service@localhost:5432/app"

agent-db-scan                          # reads $DATABASE_URL
agent-db-scan --dsn "$DATABASE_URL" --schema app
agent-db-scan --format json > report.json
```

Prefer the `DATABASE_URL` environment variable over `--dsn`: a password passed
as a flag lands in your shell history and the process list.

### Flags

| Flag | Purpose |
|---|---|
| `--dsn STRING` | Postgres connection string. Defaults to `$DATABASE_URL`. |
| `--format table\|json` | Human-readable report (default) or the full machine-readable report. |
| `--schema NAME` | Restrict the scan to a single schema. |
| `--include-system` | Include `pg_catalog` / `information_schema` objects. Off by default: Postgres grants `PUBLIC` read on nearly all of them, which buries real findings. |
| `-v`, `--verbose` | Table output only: add `PRIVILEGES` and the complete `SOURCES` list. |

`--schema` applies to objects, functions and future access. Database-wide
default privileges are still shown, because they also cover new objects in
that schema.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan completed. |
| 1 | The scan failed (bad flags, no connection string, could not connect or query). |

There is no severity threshold yet, so the exit code does not reflect what the
scan found.

## Sample output

Scanning the test fixture's `app_service` login, which inherits read and write
from two group roles and can execute two `SECURITY DEFINER` functions
(`agent-db-scan --schema app`):

```
agent-db-scan

TARGET
  Login       app_service
  Scanned     2026-12-11 20:57:00 UTC

SUMMARY
  Objects          1
  Tables           1
  Can read         yes
  Can write        yes
  Indirect writes  2 functions (see INDIRECT WRITE PATHS)
  Admin access     no
  Ownership        none
  Future access    3 rules

CURRENT ACCESS
  OBJECT       KIND   LEVEL  VIA
  app.widgets  table  write  app_reader (inherited), app_writer (inherited), +1 more

INDIRECT WRITE PATHS
  SECURITY DEFINER functions this login can execute. Each one runs with its owner's privileges.
  FUNCTION             OWNER                         LEVEL  VIA                     NOTE
  app.purge_widgets()  agent_db_scan  superuser_equivalent  PUBLIC (public)         search_path not pinned
  app.rotate_secret()  app_admin                     write  app_reader (inherited)  

FUTURE ACCESS
  New objects created by any role database-wide:
    function  EXECUTE  via PUBLIC (public) (built-in default)

  New objects created by app_admin database-wide:
    table  SELECT  via app_reader (inherited)

  New objects created by app_admin in app:
    table  SELECT  via app_reader (inherited)
```

The table view is a summary. Rows are sorted most privileged first; each row
shows at most two of its sources, in the order Postgres lists them, then
`+N more`. A `NOTE` column appears when some access isn't usable. Colour is
used only when writing to a terminal (respects `NO_COLOR`). Use `--verbose` for
every source and the privilege list, or `--format json` for everything,
including row-level security details.

## Library

The scanner is also a Go package:

```go
import agentdbscan "github.com/vaultkit-inc/agent-db-scan"

report, err := agentdbscan.Scan(ctx, dsn,
    agentdbscan.WithSchema("app"),
    agentdbscan.WithStatementTimeout(10*time.Second),
)
```

`WithSystemSchemas()` includes `pg_catalog` and `information_schema`. The
statement timeout (default 5s) is only settable from the library.

## Safety

- Every query runs in a read-only transaction with a statement timeout, and the
  transaction is always rolled back, never committed.
- It reads catalog metadata only (roles, memberships, schema, table and
  function ACLs, default privileges, RLS state). It never reads table contents.
- Its only network connection is the database you point it at.

## What it cannot check

- **Row-level security.** It reports whether RLS is enabled or forced and which
  policies exist (JSON only; the table output doesn't show it), but it doesn't
  evaluate policy expressions or decide which policies apply to the login, so
  it can't tell you which rows are visible. Treat access on an RLS table as an
  upper bound.
- **Column-level privileges.** Only object-level ACLs are read; a grant on
  some columns of a table doesn't show up.
- **What views run as.** Views are scanned as objects with their own grants,
  but the owner's rights they run with (or `security_invoker`) aren't traced.
- **Function bodies.** It doesn't read what a `SECURITY DEFINER` function does,
  so every one the login can execute is treated as a possible write. Ordinary
  functions aren't scanned as objects.
- **Role attributes other than superuser.** `CREATEROLE`, `CREATEDB`,
  `REPLICATION` and `BYPASSRLS` aren't reported.
- **Schema and database privileges as findings.** `USAGE` is used to mark
  access as not usable, but `CREATE` on a schema, schema ownership and
  database-level privileges aren't reported.
- **Other object types.** Types, domains, foreign servers, large objects and
  databases aren't scanned, and default privileges for types and schemas are
  skipped.
- **The login's own session settings**, such as `statement_timeout` or
  `default_transaction_read_only` set on the role or database.
- **Comparing scans.** Each run is standalone; there's no diff between two
  reports.

An absence of findings is not proof of safety.

## Development

```sh
docker compose up -d   # integration fixture, see testdata/schema.sql
make test
```

## License

MIT. See [LICENSE](LICENSE).

Built by the team at VaultKit.
