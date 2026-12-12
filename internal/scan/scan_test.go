package scan_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vaultkit-inc/agent-db-scan/internal/domain"
	"github.com/vaultkit-inc/agent-db-scan/internal/scan"
)

// testDSN mirrors the helper used in internal/catalog's tests — each _test
// package needs its own copy since Go doesn't share unexported helpers
// across package boundaries, even between two _test packages for the same
// module.
func testDSN(t *testing.T) string {
	t.Helper()
	if dsn := os.Getenv("AGENT_DB_SCAN_TEST_DSN"); dsn != "" {
		return dsn
	}
	return "postgres://agent_db_scan:agent_db_scan@localhost:55432/agent_db_scan_test?sslmode=disable"
}

// appServiceDSN connects as app_service instead of the superuser — this is
// what actually exercises real ACL-based resolution end-to-end, since the
// superuser DSN short-circuits through Resolve's superuser path and never
// touches the ACL-walking logic at all.
func appServiceDSN(t *testing.T) string {
	t.Helper()
	if dsn := os.Getenv("AGENT_DB_SCAN_TEST_APP_SERVICE_DSN"); dsn != "" {
		return dsn
	}
	return "postgres://app_service:app_service@localhost:55432/agent_db_scan_test?sslmode=disable"
}

// roleDSN connects as one of the fixture's LOGIN roles (whose password is
// its name), overridable via envVar.
func roleDSN(t *testing.T, envVar, role string) string {
	t.Helper()
	if dsn := os.Getenv(envVar); dsn != "" {
		return dsn
	}
	return "postgres://" + role + ":" + role + "@localhost:55432/agent_db_scan_test?sslmode=disable"
}

func findAccess(access []domain.EffectiveAccess, schema, name string) (domain.EffectiveAccess, bool) {
	for _, a := range access {
		if a.Object.Schema == schema && a.Object.Name == name {
			return a, true
		}
	}
	return domain.EffectiveAccess{}, false
}

func findIndirect(paths []domain.IndirectWritePath, schema, name string) (domain.IndirectWritePath, bool) {
	for _, p := range paths {
		if p.Function.Object.Schema == schema && p.Function.Object.Name == name {
			return p, true
		}
	}
	return domain.IndirectWritePath{}, false
}

func TestScan(t *testing.T) {
	t.Run("end-to-end scan against docker-compose fixture returns a populated Report", func(t *testing.T) {
		rep, err := scan.Scan(context.Background(), testDSN(t), scan.Options{})
		require.NoError(t, err)
		require.NotNil(t, rep)

		assert.Equal(t, "agent_db_scan", rep.Login)
		assert.NotEmpty(t, rep.Access, "scanning as the superuser should still return access entries for every object")
		assert.Empty(t, rep.IndirectWritePaths, "a superuser has no *indirect* access: it already has everything")
	})

	t.Run("schema filter restricts Access to that schema's objects", func(t *testing.T) {
		rep, err := scan.Scan(context.Background(), testDSN(t), scan.Options{SchemaFilter: "app"})
		require.NoError(t, err)
		require.NotEmpty(t, rep.Access)

		for _, a := range rep.Access {
			assert.Equal(t, "app", a.Object.Schema)
		}
	})

	t.Run("an invalid dsn returns an error, not a panic", func(t *testing.T) {
		// If Scan panicked on a bad DSN, this subtest would fail with a
		// panic trace rather than completing — the test needing no
		// explicit recover() is itself part of what "not a panic" means.
		rep, err := scan.Scan(context.Background(), "not-a-dsn", scan.Options{})
		require.Error(t, err)
		assert.Nil(t, rep)
	})

	t.Run("scanning as a non-superuser login resolves real ACL-based access", func(t *testing.T) {
		rep, err := scan.Scan(context.Background(), appServiceDSN(t), scan.Options{SchemaFilter: "app"})
		require.NoError(t, err)

		assert.Equal(t, "app_service", rep.Login)

		widgets, ok := findAccess(rep.Access, "app", "widgets")
		require.True(t, ok, "app_service should have access to app.widgets via inherited app_writer grant")
		assert.Equal(t, domain.AccessWrite, widgets.Level)
	})

	t.Run("a login inheriting the owning role is admin via ownership", func(t *testing.T) {
		dsn := roleDSN(t, "AGENT_DB_SCAN_TEST_APP_OWNER_MEMBER_DSN", "app_owner_member")
		rep, err := scan.Scan(context.Background(), dsn, scan.Options{SchemaFilter: "app"})
		require.NoError(t, err)

		assert.Equal(t, "app_owner_member", rep.Login)

		secrets, ok := findAccess(rep.Access, "app", "secrets")
		require.True(t, ok, "app_owner_member inherits app_admin, which owns app.secrets")
		assert.Equal(t, domain.AccessAdmin, secrets.Level)
		require.Len(t, secrets.Sources, 1)
		assert.Equal(t, "ownership", secrets.Sources[0].Kind)
		assert.Equal(t, "app_admin", secrets.Sources[0].Role)
		assert.True(t, secrets.Sources[0].Inherited)
	})

	t.Run("a NOINHERIT member of the owning role is not reported as owner", func(t *testing.T) {
		dsn := roleDSN(t, "AGENT_DB_SCAN_TEST_APP_NOINHERIT_DSN", "app_noinherit")
		rep, err := scan.Scan(context.Background(), dsn, scan.Options{SchemaFilter: "app"})
		require.NoError(t, err)

		assert.Equal(t, "app_noinherit", rep.Login)

		// NOINHERIT blocks automatic owner rights, but the login can still
		// SET ROLE app_admin, so the ownership is reported as a SET ROLE
		// source rather than dropped.
		secrets, ok := findAccess(rep.Access, "app", "secrets")
		require.True(t, ok)
		for _, s := range secrets.Sources {
			assert.NotEqual(t, "ownership", s.Kind, "NOINHERIT must block app_admin's automatic owner rights")
		}
		src, ok := findSourceByRole(secrets.Sources, "app_admin")
		require.True(t, ok, "ownership reachable with SET ROLE app_admin must be reported")
		assert.Equal(t, "set_role", src.Kind)
		assert.Equal(t, []string{"app_admin"}, rep.SetRoles)
	})

	t.Run("a login with no table writes still reports indirect write paths", func(t *testing.T) {
		dsn := roleDSN(t, "AGENT_DB_SCAN_TEST_AGENT_RO_DSN", "agent_ro")
		rep, err := scan.Scan(context.Background(), dsn, scan.Options{SchemaFilter: "app"})
		require.NoError(t, err)

		assert.Equal(t, "agent_ro", rep.Login)

		// The premise: judged by table privileges alone, agent_ro is read-only.
		for _, a := range rep.Access {
			assert.LessOrEqual(t,
				domain.AccessLevelRank[a.Level], domain.AccessLevelRank[domain.AccessRead],
				"agent_ro should have no direct write access, but %s.%s is %s",
				a.Object.Schema, a.Object.Name, a.Level,
			)
		}

		// The finding: it can still write through SECURITY DEFINER functions.
		require.Len(t, rep.IndirectWritePaths, 2)

		purge, ok := findIndirect(rep.IndirectWritePaths, "app", "purge_widgets")
		require.True(t, ok, "purge_widgets is executable via the default PUBLIC grant")
		assert.Equal(t, domain.AccessSuperuserEquivalent, purge.Level)
		assert.Equal(t, "public", purge.Sources[0].Kind)
		assert.False(t, purge.Function.PinnedSearchPath)

		rotate, ok := findIndirect(rep.IndirectWritePaths, "app", "rotate_secret")
		require.True(t, ok, "rotate_secret is executable via inherited app_reader")
		assert.Equal(t, domain.AccessAdmin, rotate.Level, "it runs as app_admin, which owns app.secrets")
		assert.Equal(t, "inherited", rotate.Sources[0].Kind)
		assert.Equal(t, "app_reader", rotate.Sources[0].Role)
	})
}

func findSourceByRole(sources []domain.AccessSource, role string) (domain.AccessSource, bool) {
	for _, s := range sources {
		if s.Role == role {
			return s, true
		}
	}
	return domain.AccessSource{}, false
}

func TestScan_PredefinedRoles(t *testing.T) {
	dsn := roleDSN(t, "AGENT_DB_SCAN_TEST_AGENT_ALLDATA_DSN", "agent_alldata")
	rep, err := scan.Scan(context.Background(), dsn, scan.Options{SchemaFilter: "app"})
	require.NoError(t, err)

	t.Run("pg_write_all_data, inherited through a group, gives write on every table", func(t *testing.T) {
		for _, name := range []string{"widgets", "secrets", "audit_log"} {
			a, ok := findAccess(rep.Access, "app", name)
			require.True(t, ok, "app.%s should be reported", name)
			assert.Equal(t, domain.AccessWrite, a.Level, "app.%s", name)

			w, ok := findSourceByRole(a.Sources, "pg_write_all_data")
			require.True(t, ok, "app.%s should name pg_write_all_data as a source", name)
			assert.Equal(t, "predefined", w.Kind)
			assert.ElementsMatch(t, []string{"INSERT", "UPDATE", "DELETE"}, w.Privileges)

			r, ok := findSourceByRole(a.Sources, "pg_read_all_data")
			require.True(t, ok, "app.%s should name pg_read_all_data as a source", name)
			assert.Equal(t, "predefined", r.Kind)
			assert.Equal(t, []string{"SELECT"}, r.Privileges)
		}
	})

	t.Run("sequences get SELECT and UPDATE", func(t *testing.T) {
		seq, ok := findAccess(rep.Access, "app", "secrets_id_seq")
		require.True(t, ok)
		assert.Equal(t, domain.AccessWrite, seq.Level)
		assert.ElementsMatch(t, []string{"SELECT", "UPDATE"}, seq.Privileges)
	})

	t.Run("the predefined roles are listed on the report", func(t *testing.T) {
		names := map[string]bool{}
		for _, p := range rep.PredefinedRoles {
			names[p.Role] = true
		}
		assert.True(t, names["pg_read_all_data"])
		assert.True(t, names["pg_write_all_data"])
	})

	t.Run("future tables are covered too", func(t *testing.T) {
		var found bool
		for _, f := range rep.FutureAccess {
			if f.CreatorRole == "" && f.ObjectKind == domain.KindTable {
				if _, ok := findSourceByRole(f.Sources, "pg_write_all_data"); ok {
					found = true
				}
			}
		}
		assert.True(t, found, "pg_write_all_data applies to tables created later by any role")
	})
}

func TestScan_QuotedRoleNames(t *testing.T) {
	dsn := roleDSN(t, "AGENT_DB_SCAN_TEST_WEIRD_MEMBER_DSN", "weird_member")
	rep, err := scan.Scan(context.Background(), dsn, scan.Options{SchemaFilter: "edge"})
	require.NoError(t, err)

	granted, ok := findAccess(rep.Access, "edge", "quoted_grant")
	require.True(t, ok, "a grant to \"Weird Role\" must be reported")
	assert.Equal(t, domain.AccessRead, granted.Level)
	src, ok := findSourceByRole(granted.Sources, "Weird Role")
	require.True(t, ok)
	assert.Equal(t, "inherited", src.Kind)

	owned, ok := findAccess(rep.Access, "edge", "quoted_owner")
	require.True(t, ok, "ownership by \"Weird Role\" must be reported")
	assert.Equal(t, domain.AccessAdmin, owned.Level)

	_, ok = findIndirect(rep.IndirectWritePaths, "edge", "quoted_definer")
	assert.True(t, ok, "EXECUTE granted to \"Weird Role\" must be reported")

	var future bool
	for _, f := range rep.FutureAccess {
		if f.Schema == "edge" {
			_, future = findSourceByRole(f.Sources, "Weird Role")
		}
	}
	assert.True(t, future, "a default ACL granting to \"Weird Role\" must be reported")
}

func TestScan_ReadOnlyNameWithIndirectWrites(t *testing.T) {
	dsn := roleDSN(t, "AGENT_DB_SCAN_TEST_AGENT_RO_DSN", "agent_ro")
	rep, err := scan.Scan(context.Background(), dsn, scan.Options{SchemaFilter: "app"})
	require.NoError(t, err)

	var found bool
	for _, w := range rep.Warnings {
		if strings.Contains(w, "app.purge_widgets()") {
			found = true
		}
	}
	assert.True(t, found, "agent_ro's name implies read-only but it can write through purge_widgets; got %v", rep.Warnings)
}

func TestScan_SchemaUsage(t *testing.T) {
	t.Run("grants in a schema without USAGE are reported but marked not usable", func(t *testing.T) {
		dsn := roleDSN(t, "AGENT_DB_SCAN_TEST_AGENT_RO_DSN", "agent_ro")
		rep, err := scan.Scan(context.Background(), dsn, scan.Options{})
		require.NoError(t, err)

		hidden, ok := findAccess(rep.Access, "hidden", "t")
		require.True(t, ok, "access without schema USAGE must not be dropped")
		assert.Equal(t, domain.AccessRead, hidden.Level)
		assert.Equal(t, "no USAGE on schema hidden", hidden.NotUsable)

		widgets, ok := findAccess(rep.Access, "app", "widgets")
		require.True(t, ok)
		assert.Empty(t, widgets.NotUsable, "agent_ro has USAGE on app")

		definer, ok := findIndirect(rep.IndirectWritePaths, "hidden", "definer")
		require.True(t, ok)
		assert.Equal(t, "no USAGE on schema hidden", definer.NotUsable)

		purge, ok := findIndirect(rep.IndirectWritePaths, "app", "purge_widgets")
		require.True(t, ok)
		assert.Empty(t, purge.NotUsable)
	})

	t.Run("pg_read_all_data includes USAGE on every schema", func(t *testing.T) {
		dsn := roleDSN(t, "AGENT_DB_SCAN_TEST_AGENT_ALLDATA_DSN", "agent_alldata")
		rep, err := scan.Scan(context.Background(), dsn, scan.Options{SchemaFilter: "hidden"})
		require.NoError(t, err)

		hidden, ok := findAccess(rep.Access, "hidden", "t")
		require.True(t, ok)
		assert.Empty(t, hidden.NotUsable)
	})
}

func TestScan_PerGrantInheritAndSet(t *testing.T) {
	t.Run("a grant WITH INHERIT FALSE is reachable only with SET ROLE", func(t *testing.T) {
		dsn := roleDSN(t, "AGENT_DB_SCAN_TEST_AGENT_INH_FALSE_DSN", "agent_inh_false")
		rep, err := scan.Scan(context.Background(), dsn, scan.Options{SchemaFilter: "app"})
		require.NoError(t, err)

		widgets, ok := findAccess(rep.Access, "app", "widgets")
		require.True(t, ok)
		for _, s := range widgets.Sources {
			assert.NotEqual(t, "inherited", s.Kind, "INHERIT FALSE must stop %s being inherited", s.Role)
		}
		writer, ok := findSourceByRole(widgets.Sources, "app_writer")
		require.True(t, ok)
		assert.Equal(t, "set_role", writer.Kind)
		assert.ElementsMatch(t, []string{"app_writer", "app_reader"}, rep.SetRoles)
	})

	t.Run("a grant WITH INHERIT TRUE to a NOINHERIT role is inherited", func(t *testing.T) {
		dsn := roleDSN(t, "AGENT_DB_SCAN_TEST_AGENT_NOINH_TRUE_DSN", "agent_noinh_true")
		rep, err := scan.Scan(context.Background(), dsn, scan.Options{SchemaFilter: "app"})
		require.NoError(t, err)

		widgets, ok := findAccess(rep.Access, "app", "widgets")
		require.True(t, ok)
		reader, ok := findSourceByRole(widgets.Sources, "app_reader")
		require.True(t, ok, "app_reader's SELECT must be inherited")
		assert.Equal(t, "inherited", reader.Kind)
	})

	t.Run("a grant with neither INHERIT nor SET gives nothing (16+); before 16 SET is always allowed", func(t *testing.T) {
		dsn := roleDSN(t, "AGENT_DB_SCAN_TEST_AGENT_NOSET_DSN", "agent_noset")
		rep, err := scan.Scan(context.Background(), dsn, scan.Options{SchemaFilter: "app"})
		require.NoError(t, err)

		secrets, ok := findAccess(rep.Access, "app", "secrets")
		if serverVersionNum(t) >= 160000 {
			assert.False(t, ok, "app_admin's ownership is neither inherited nor reachable with SET ROLE")
			assert.Empty(t, rep.SetRoles)
			return
		}
		require.True(t, ok, "before 16 any membership allows SET ROLE")
		src, ok := findSourceByRole(secrets.Sources, "app_admin")
		require.True(t, ok)
		assert.Equal(t, "set_role", src.Kind)
		assert.Equal(t, []string{"app_admin"}, rep.SetRoles)
	})
}

func TestScan_SetRoleToFunctionOwner(t *testing.T) {
	dsn := roleDSN(t, "AGENT_DB_SCAN_TEST_APP_NOINHERIT_DSN", "app_noinherit")
	rep, err := scan.Scan(context.Background(), dsn, scan.Options{SchemaFilter: "app"})
	require.NoError(t, err)

	_, ok := findIndirect(rep.IndirectWritePaths, "app", "rotate_secret")
	assert.False(t, ok, "SET ROLE app_admin already gives app_admin's rights; its own function adds nothing")
}

func TestScan_SchemaFilterAppliesToFutureAccess(t *testing.T) {
	dsn := roleDSN(t, "AGENT_DB_SCAN_TEST_AGENT_RO_DSN", "agent_ro")
	rep, err := scan.Scan(context.Background(), dsn, scan.Options{SchemaFilter: "edge"})
	require.NoError(t, err)

	var databaseWide bool
	for _, f := range rep.FutureAccess {
		assert.Contains(t, []string{"", "edge"}, f.Schema,
			"with --schema edge, a rule for schema %q must not be reported", f.Schema)
		if f.Schema == "" && f.CreatorRole == "app_admin" {
			databaseWide = true
		}
	}
	assert.True(t, databaseWide, "database-wide rules still apply to new objects in edge")
}

func TestScan_SuperuserFlag(t *testing.T) {
	t.Run("a superuser with nothing in scope is still reported as one", func(t *testing.T) {
		rep, err := scan.Scan(context.Background(), testDSN(t), scan.Options{SchemaFilter: "no_such_schema"})
		require.NoError(t, err)
		assert.Empty(t, rep.Access)
		assert.True(t, rep.Superuser)
		assert.Empty(t, rep.SuperuserVia, "the login itself is the superuser")
	})

	t.Run("a login that can SET ROLE to a superuser is reported as one", func(t *testing.T) {
		dsn := roleDSN(t, "AGENT_DB_SCAN_TEST_AGENT_SU_SET_DSN", "agent_su_set")
		rep, err := scan.Scan(context.Background(), dsn, scan.Options{SchemaFilter: "app"})
		require.NoError(t, err)
		assert.True(t, rep.Superuser)
		assert.Equal(t, "agent_db_scan", rep.SuperuserVia)

		widgets, ok := findAccess(rep.Access, "app", "widgets")
		require.True(t, ok)
		assert.Equal(t, domain.AccessSuperuserEquivalent, widgets.Level)
		src, ok := findSourceByRole(widgets.Sources, "agent_db_scan")
		require.True(t, ok)
		assert.Equal(t, "set_role", src.Kind)
	})
}

func TestScan_SuperuserOwnership(t *testing.T) {
	rep, err := scan.Scan(context.Background(), testDSN(t), scan.Options{SchemaFilter: "app"})
	require.NoError(t, err)

	widgets, ok := findAccess(rep.Access, "app", "widgets")
	require.True(t, ok)
	assert.Equal(t, domain.AccessSuperuserEquivalent, widgets.Level)

	var owned bool
	for _, s := range widgets.Sources {
		if s.Kind == "ownership" && s.Role == "agent_db_scan" {
			owned = true
		}
	}
	assert.True(t, owned, "the superuser owns app.widgets; ownership must be reported alongside superuser")

	secrets, ok := findAccess(rep.Access, "app", "secrets")
	require.True(t, ok)
	for _, s := range secrets.Sources {
		assert.NotEqual(t, "ownership", s.Kind, "app.secrets is owned by app_admin, not the superuser")
	}
}

func TestScan_PartitionedTables(t *testing.T) {
	dsn := roleDSN(t, "AGENT_DB_SCAN_TEST_AGENT_RO_DSN", "agent_ro")
	rep, err := scan.Scan(context.Background(), dsn, scan.Options{SchemaFilter: "edge"})
	require.NoError(t, err)

	parted, ok := findAccess(rep.Access, "edge", "parted")
	require.True(t, ok, "a grant on a partitioned table must be reported")
	assert.Equal(t, domain.KindPartitionedTable, parted.Object.Kind)
	assert.Equal(t, domain.AccessRead, parted.Level)
	require.NotNil(t, parted.RLS, "RLS on a partitioned table must be reported too")
	assert.True(t, parted.RLS.Enabled)
}

func TestScan_DefinerOwnedBySuperuserMember(t *testing.T) {
	dsn := roleDSN(t, "AGENT_DB_SCAN_TEST_AGENT_RO_DSN", "agent_ro")
	rep, err := scan.Scan(context.Background(), dsn, scan.Options{SchemaFilter: "edge"})
	require.NoError(t, err)

	proxy, ok := findIndirect(rep.IndirectWritePaths, "edge", "proxy_definer")
	require.True(t, ok)
	// SUPERUSER isn't inherited and SET ROLE is refused inside a SECURITY
	// DEFINER function, so the function runs with su_proxy's own effective
	// privileges: it inherits agent_db_scan's ownership of the edge tables,
	// which is admin, not superuser.
	assert.Equal(t, domain.AccessAdmin, proxy.Level)
	assert.False(t, proxy.Function.OwnerSuperuser, "su_proxy is not itself a superuser")
	assert.Equal(t, "agent_db_scan", proxy.Function.OwnerSuperuserVia, "the membership is still reported")
}

// serverVersionNum returns the fixture's server_version_num, so tests can
// assert the semantics of the version they run against.
func serverVersionNum(t *testing.T) int {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), testDSN(t))
	require.NoError(t, err)
	defer func() { _ = conn.Close(context.Background()) }()

	var version int
	require.NoError(t, conn.QueryRow(context.Background(),
		"SELECT current_setting('server_version_num')::int").Scan(&version))
	return version
}
