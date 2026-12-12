# agent-db-scan

[![CI](https://github.com/vaultkit-inc/agent-db-scan/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vaultkit-inc/agent-db-scan/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/vaultkit-inc/agent-db-scan)](https://github.com/vaultkit-inc/agent-db-scan/releases/latest)
[![License: MIT](https://img.shields.io/github/license/vaultkit-inc/agent-db-scan)](LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/vaultkit-inc/agent-db-scan)](https://goreportcard.com/report/github.com/vaultkit-inc/agent-db-scan)
[![Postgres 15 | 16](https://img.shields.io/badge/Postgres-15%20%7C%2016-336791)](.github/workflows/ci.yml)

## Why

**What can this Postgres login actually see and do?**

An AI agent given a connection string gets everything that login can reach,
not just what its role name suggests. Inherited roles, `SET ROLE`, `PUBLIC`
grants, built-in roles, `SECURITY DEFINER` functions and default privileges
all add to it, and few people check the total. `agent-db-scan` works it out
before you hand the credential over, from catalog metadata only: it never
reads table contents.

## Quick start

```sh
go install github.com/vaultkit-inc/agent-db-scan/cmd/agent-db-scan@latest
export DATABASE_URL="postgres://agent_user:password@db.example.com:5432/app"
agent-db-scan
```

No Go toolchain? Download a binary from the
[Releases page](https://github.com/vaultkit-inc/agent-db-scan/releases)
instead. Scan with the exact credential the agent will use.

## Sample output

A scan of the test fixture's `agent_ro` login (`agent-db-scan --schema app`).
Its table grants are read-only, but it can execute two `SECURITY DEFINER`
functions, one owned by a superuser, and its name gets a warning for that:

```
agent-db-scan

TARGET
  Login       agent_ro
  Scanned     2026-12-12 04:14:02 UTC

SUMMARY
  Objects          1
  Tables           1
  Can read         yes
  Can write        no
  Indirect writes  2 functions (see INDIRECT WRITE PATHS)
  Admin access     no
  Ownership        none
  Future access    3 rules

CURRENT ACCESS
  OBJECT       KIND   LEVEL  VIA
  app.widgets  table   read  app_reader (inherited), PUBLIC (public)

INDIRECT WRITE PATHS
  SECURITY DEFINER functions this login can execute. Each one runs with its owner's privileges.
  FUNCTION             OWNER                         LEVEL  VIA                     NOTE
  app.purge_widgets()  agent_db_scan  superuser_equivalent  PUBLIC (public)         search_path not pinned
  app.rotate_secret()  app_admin                     admin  app_reader (inherited)  

FUTURE ACCESS
  New objects created by any role database-wide:
    function  EXECUTE  via PUBLIC (public) (built-in default)

  New objects created by app_admin database-wide:
    table  SELECT  via app_reader (inherited)

  New objects created by app_admin in app:
    table  SELECT  via app_reader (inherited)

WARNINGS
  ! role "agent_ro" can execute SECURITY DEFINER function app.purge_widgets() (superuser_equivalent), but its name implies at most read
  ! role "agent_ro" can execute SECURITY DEFINER function app.rotate_secret() (admin), but its name implies at most read
```

The table view is a summary. Rows are sorted most privileged first; each row
shows at most two of its sources, in the order Postgres lists them, then
`+N more`. A `NOTE` column appears when some access isn't usable. Colour is
used only when writing to a terminal (respects `NO_COLOR`). Use `--verbose` for
every source and the privilege list, or `--format json` for everything,
including row-level security details.

### Risk levels

`read`, `write`, `admin` and `superuser_equivalent` are the scanner's own risk
levels, not Postgres privileges. They summarise the privileges underneath:
`SELECT` is `read`; `INSERT`, `UPDATE` and `DELETE` are `write`; ownership,
`TRUNCATE`, `REFERENCES`, `TRIGGER` or the right to re-grant a write privilege
is `admin`; a superuser (or a function running as one) is
`superuser_equivalent`.

## When to use it

- Before giving an AI agent, MCP server or other automation a database
  credential.
- When a login called something like `readonly` or `agent_ro` needs checking
  against what it can really do.
- After changing roles, grants or default privileges, to see the effect.
- When reviewing a database you didn't set up.

## What it checks

- **Grants on tables, partitioned tables, views, materialized views, sequences
  and foreign tables**, including grants to `PUBLIC` and which privileges are
  held `WITH GRANT OPTION`. Each object gets a risk level and the list of
  sources that explain it (see [Risk levels](#risk-levels)).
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
  to every table, view and sequence, and to tables and sequences created
  later. Every `pg_*` role the login holds is listed, and
  `pg_read_server_files`, `pg_write_server_files` and
  `pg_execute_server_program` produce a warning.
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

Minimum supported version: Postgres 15. CI runs the full test suite against
Postgres 15 and 16; other versions aren't tested.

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

## Development

```sh
docker compose up -d   # integration fixture on Postgres 16, see testdata/schema.sql
make test
```

To run the fixture on another version, for example the oldest one CI tests:

```sh
docker compose down -v
POSTGRES_VERSION=15 docker compose up -d
make test
```

## License

MIT. See [LICENSE](LICENSE).

## About VaultKit

agent-db-scan shows what a credential can access. [VaultKit](https://vaultkit.io)
controls what AI agents can access at runtime.
