-- Seed fixture for integration tests.
--
-- Deliberately includes a few "tricky" grant patterns so the role graph
-- builder and privilege resolver have something real to be tested against:
--   * app_service   -- a LOGIN role that INHERITs from app_writer, which in
--                       turn inherits from app_reader (transitive grants)
--   * app_noinherit -- a LOGIN role granted app_admin but with NOINHERIT,
--                       so that membership must NOT translate into access
--   * app_owner_member -- a LOGIN role granted app_admin with INHERIT, so it
--                       holds app_admin's owner rights on app.secrets
--   * a PUBLIC grant on app.widgets (loose access this tool should flag)
--   * a default privilege (ALTER DEFAULT PRIVILEGES) covering tables
--     app_admin has not created yet
--   * row-level security enabled on app.secrets

-- Roles ----------------------------------------------------------------

CREATE ROLE app_reader NOLOGIN;
CREATE ROLE app_writer NOLOGIN;
CREATE ROLE app_admin NOLOGIN;

-- Inherits app_writer -> app_reader transitively (rolinherit defaults true).
CREATE ROLE app_service LOGIN PASSWORD 'app_service' INHERIT;
GRANT app_writer TO app_service;

-- Granted app_admin, but NOINHERIT means the grant is dormant unless the
-- role explicitly does SET ROLE app_admin.
CREATE ROLE app_noinherit LOGIN PASSWORD 'app_noinherit' NOINHERIT;
GRANT app_admin TO app_noinherit;

-- Granted app_admin WITH INHERIT. Owner rights belong to every member that
-- inherits the owning role, so this login can DROP/ALTER/re-grant the
-- tables app_admin owns (app.secrets) and must be reported as admin there.
CREATE ROLE app_owner_member LOGIN PASSWORD 'app_owner_member' INHERIT;
GRANT app_admin TO app_owner_member; -- inherited: the role is INHERIT (and on 16+ the grant defaults to INHERIT TRUE)

-- Schema & objects -------------------------------------------------------

CREATE SCHEMA app;

CREATE TABLE app.widgets (
    id   serial PRIMARY KEY,
    name text NOT NULL
);

CREATE TABLE app.secrets (
    id    serial PRIMARY KEY,
    value text NOT NULL
);

GRANT USAGE ON SCHEMA app TO app_reader, app_writer, app_admin;

-- app_reader: read-only on widgets.
GRANT SELECT ON app.widgets TO app_reader;

-- app_writer: inherits app_reader's SELECT, plus its own DML.
GRANT app_reader TO app_writer;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.widgets TO app_writer;

-- app_admin: owns secrets outright.
ALTER TABLE app.secrets OWNER TO app_admin;

-- Deliberately loose: anyone (PUBLIC) can read widgets.
GRANT SELECT ON app.widgets TO PUBLIC;

-- Default privilege: any future table app_admin creates in `app` is
-- automatically readable by app_reader, even though no such table exists
-- yet at scan time.
ALTER DEFAULT PRIVILEGES FOR ROLE app_admin IN SCHEMA app
    GRANT SELECT ON TABLES TO app_reader;

-- Database-wide default privilege: applies to any schema app_admin creates
-- future tables in, not just `app`. Exercises the defaclnamespace IS NULL
-- case.
ALTER DEFAULT PRIVILEGES FOR ROLE app_admin
    GRANT SELECT ON TABLES TO app_reader;

-- Row-level security -----------------------------------------------------

ALTER TABLE app.secrets ENABLE ROW LEVEL SECURITY;

CREATE POLICY secrets_owner_only ON app.secrets
    USING (current_user = 'app_admin');

-- A second RLS table, this one FORCEd — exercises the
-- relforcerowsecurity=true path, which app.secrets alone doesn't cover
-- (FORCE also means even the table owner is subject to the policy).

CREATE TABLE app.audit_log (
    id     serial PRIMARY KEY,
    action text NOT NULL
);

ALTER TABLE app.audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.audit_log FORCE ROW LEVEL SECURITY;

CREATE POLICY audit_log_admin_only ON app.audit_log
    USING (current_user = 'app_admin');

-- SECURITY DEFINER, owned by the superuser that runs this script,
-- EXECUTE left at the default (PUBLIC). The worst case.
CREATE FUNCTION app.purge_widgets() RETURNS void
LANGUAGE sql SECURITY DEFINER
AS $$ DELETE FROM app.widgets $$;

-- SECURITY DEFINER, owned by app_admin, search_path pinned,
-- PUBLIC revoked, granted only to app_reader.
CREATE FUNCTION app.rotate_secret() RETURNS void
LANGUAGE sql SECURITY DEFINER
SET search_path = app, pg_temp
AS $$ SELECT 1 $$;
ALTER FUNCTION app.rotate_secret() OWNER TO app_admin;
REVOKE EXECUTE ON FUNCTION app.rotate_secret() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.rotate_secret() TO app_reader;

-- A normal function (not SECURITY DEFINER). The reader must ignore it.
CREATE FUNCTION app.widget_count() RETURNS bigint
LANGUAGE sql
AS $$ SELECT count(*) FROM app.widgets $$;

-- A login that looks read-only (no table write grants) but can execute
-- SECURITY DEFINER functions: one via PUBLIC, one via app_reader.
CREATE ROLE agent_ro LOGIN PASSWORD 'agent_ro';
GRANT app_reader TO agent_ro;
GRANT USAGE ON SCHEMA app TO agent_ro;
-- Predefined roles ---------------------------------------------------------

-- pg_read_all_data / pg_write_all_data grant data access without any ACL
-- entry on the objects themselves. agent_alldata gets read directly and
-- write through a group role, so both the direct and the inherited path are
-- exercised.
CREATE ROLE data_ops NOLOGIN;
GRANT pg_write_all_data TO data_ops;
CREATE ROLE agent_alldata LOGIN PASSWORD 'agent_alldata';
GRANT pg_read_all_data TO agent_alldata;
GRANT data_ops TO agent_alldata;

-- Role names that need quoting ---------------------------------------------

-- aclitem text quotes these ("\"Weird Role\"=r/..."), so reading grantees
-- from that text misses them. Every place a role name appears is covered:
-- a table grant, an owner, a function EXECUTE grant and a default ACL.
CREATE SCHEMA edge;
GRANT USAGE ON SCHEMA edge TO PUBLIC;

CREATE ROLE "Weird Role" NOLOGIN;
CREATE ROLE weird_member LOGIN PASSWORD 'weird_member';
GRANT "Weird Role" TO weird_member;

CREATE TABLE edge.quoted_grant (id int);
GRANT SELECT ON edge.quoted_grant TO "Weird Role";

CREATE TABLE edge.quoted_owner (id int);
ALTER TABLE edge.quoted_owner OWNER TO "Weird Role";

CREATE FUNCTION edge.quoted_definer() RETURNS void
LANGUAGE sql SECURITY DEFINER
SET search_path = edge, pg_temp
AS $$ SELECT 1 $$;
REVOKE EXECUTE ON FUNCTION edge.quoted_definer() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION edge.quoted_definer() TO "Weird Role";

ALTER DEFAULT PRIVILEGES FOR ROLE app_admin IN SCHEMA edge
    GRANT INSERT ON TABLES TO "Weird Role";

-- Schema USAGE -------------------------------------------------------------

-- Nobody but the owner has USAGE on `hidden`, so the SELECT granted on
-- hidden.t and the PUBLIC EXECUTE on hidden.definer() can't actually be
-- used. pg_read_all_data includes USAGE on every schema, so agent_alldata
-- can use them.
CREATE SCHEMA hidden;
REVOKE ALL ON SCHEMA hidden FROM PUBLIC;

CREATE TABLE hidden.t (id int);
GRANT SELECT ON hidden.t TO app_reader;

CREATE FUNCTION hidden.definer() RETURNS void
LANGUAGE sql SECURITY DEFINER
AS $$ SELECT 1 $$;

-- Postgres 16 per-grant INHERIT and SET options -----------------------------

-- Postgres 16 moved INHERIT onto each grant and added SET. Before 16 a
-- membership is inherited exactly when the member is INHERIT, and SET ROLE
-- is always allowed. Each login below gets the same intent on both: the
-- 16+ grant options, or the nearest pre-16 equivalent, so the tests cover
-- both code paths (see the version checks in internal/scan/scan_test.go).
--
-- agent_inh_false:  app_writer reachable only with SET ROLE.
-- agent_noinh_true: app_reader inherited even though the role says NOINHERIT
--                   (16+); a plain INHERIT role before 16.
-- agent_noset:      app_admin neither inherited nor SET-able (16+); before
--                   16 SET can't be turned off, so it is SET-able.
CREATE ROLE agent_inh_false LOGIN PASSWORD 'agent_inh_false' INHERIT;
CREATE ROLE agent_noinh_true LOGIN PASSWORD 'agent_noinh_true' NOINHERIT;
CREATE ROLE agent_noset LOGIN PASSWORD 'agent_noset';

DO $$
BEGIN
    IF current_setting('server_version_num')::int >= 160000 THEN
        EXECUTE 'GRANT app_writer TO agent_inh_false WITH INHERIT FALSE';
        EXECUTE 'GRANT app_reader TO agent_noinh_true WITH INHERIT TRUE';
        EXECUTE 'GRANT app_admin TO agent_noset WITH INHERIT FALSE, SET FALSE';
    ELSE
        ALTER ROLE agent_inh_false NOINHERIT;
        GRANT app_writer TO agent_inh_false;
        ALTER ROLE agent_noinh_true INHERIT;
        GRANT app_reader TO agent_noinh_true;
        ALTER ROLE agent_noset NOINHERIT;
        GRANT app_admin TO agent_noset;
    END IF;
END
$$;

-- Superuser through SET ROLE ------------------------------------------------

-- Superuser is an attribute, never inherited, but a member with the SET
-- option can SET ROLE to the superuser and act as it.
CREATE ROLE agent_su_set LOGIN PASSWORD 'agent_su_set' NOINHERIT;
GRANT agent_db_scan TO agent_su_set;

-- Partitioned tables ---------------------------------------------------------

-- Grants on the partitioned parent (relkind 'p') are what queries through
-- the parent check, so the parent must be scanned, not only its partitions.
CREATE TABLE edge.parted (id int) PARTITION BY RANGE (id);
CREATE TABLE edge.parted_1 PARTITION OF edge.parted FOR VALUES FROM (0) TO (100);
GRANT SELECT ON edge.parted TO app_reader;
ALTER TABLE edge.parted ENABLE ROW LEVEL SECURITY;

-- SECURITY DEFINER owned by a member of a superuser -------------------------

-- su_proxy isn't a superuser itself but is a member of one, so a function it
-- owns is rated like a superuser-owned one.
CREATE ROLE su_proxy NOLOGIN;
GRANT agent_db_scan TO su_proxy;
CREATE FUNCTION edge.proxy_definer() RETURNS void
LANGUAGE sql SECURITY DEFINER
SET search_path = edge, pg_temp
AS $$ SELECT 1 $$;
ALTER FUNCTION edge.proxy_definer() OWNER TO su_proxy;
