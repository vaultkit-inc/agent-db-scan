package privileges_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vaultkit-inc/agent-db-scan/internal/catalog"
	"github.com/vaultkit-inc/agent-db-scan/internal/domain"
	"github.com/vaultkit-inc/agent-db-scan/internal/privileges"
)

func TestResolver_PredefinedRoles(t *testing.T) {
	r := privileges.NewResolver()
	in := privileges.Input{
		Login:          "agent",
		EffectiveRoles: []string{"agent", "ops", "pg_write_all_data", "pg_execute_server_program"},
		Objects: []domain.DBObject{
			{Schema: "app", Name: "t", Kind: domain.KindTable, Owner: "admin"},
			{Schema: "app", Name: "mv", Kind: domain.KindMaterializedView, Owner: "admin"},
		},
	}

	access, err := r.Resolve(context.Background(), in)
	require.NoError(t, err)
	tbl, ok := findAccess(access, "app", "t")
	require.True(t, ok, "pg_write_all_data must give access to a table with an empty ACL")
	assert.Equal(t, domain.AccessWrite, tbl.Level)
	_, ok = findAccess(access, "app", "mv")
	assert.False(t, ok, "pg_write_all_data gives nothing on a materialized view")

	roles := r.ResolvePredefinedRoles(in)
	require.Len(t, roles, 2)
	assert.Equal(t, "pg_execute_server_program", roles[0].Role)

	warnings := privileges.PredefinedRoleWarnings("agent", roles)
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], "pg_execute_server_program")
}

func TestResolver_GrantOptionLevel(t *testing.T) {
	r := privileges.NewResolver()
	level := func(entry domain.ACLEntry) domain.AccessLevel {
		t.Helper()
		in := privileges.Input{
			Login:          "agent",
			EffectiveRoles: []string{"agent"},
			Objects:        []domain.DBObject{widgetsObject("admin", []domain.ACLEntry{entry})},
		}
		access, err := r.Resolve(context.Background(), in)
		require.NoError(t, err)
		require.Len(t, access, 1)
		return access[0].Level
	}

	assert.Equal(t, domain.AccessRead, level(domain.ACLEntry{
		Grantee: "agent", Privileges: []string{"SELECT"},
		GrantOption: true, GrantablePrivileges: []string{"SELECT"},
	}), "being able to re-grant SELECT only lets the login share read access")

	assert.Equal(t, domain.AccessAdmin, level(domain.ACLEntry{
		Grantee: "agent", Privileges: []string{"SELECT", "INSERT"},
		GrantOption: true, GrantablePrivileges: []string{"INSERT"},
	}), "re-granting a write privilege is admin")

	assert.Equal(t, domain.AccessAdmin, level(domain.ACLEntry{
		Grantee: "agent", Privileges: []string{"SELECT", "INSERT"}, GrantOption: true,
	}), "an entry that doesn't say which privileges are grantable is treated as all of them")
}

func TestResolver_BuiltinFunctionExecute(t *testing.T) {
	r := privileges.NewResolver()

	builtin := func(t *testing.T, future []domain.ForwardLookingAccess) domain.ForwardLookingAccess {
		t.Helper()
		for _, f := range future {
			if f.CreatorRole == "" && f.ObjectKind == domain.KindFunction {
				return f
			}
		}
		t.Fatalf("no built-in function rule in %+v", future)
		return domain.ForwardLookingAccess{}
	}

	t.Run("new functions are executable by PUBLIC by default", func(t *testing.T) {
		future, err := r.ResolveFuture(context.Background(), privileges.Input{
			Login: "agent", EffectiveRoles: []string{"agent"},
		})
		require.NoError(t, err)
		f := builtin(t, future)
		assert.Equal(t, "", f.Schema)
		assert.Equal(t, []string{"EXECUTE"}, f.Privileges)
		require.Len(t, f.Sources, 1)
		assert.Equal(t, "public", f.Sources[0].Kind)
		assert.Contains(t, f.Note, "built-in default")
	})

	t.Run("creators whose database-wide default privileges revoke it are named", func(t *testing.T) {
		future, err := r.ResolveFuture(context.Background(), privileges.Input{
			Login: "agent", EffectiveRoles: []string{"agent"},
			DefaultACLs: []catalog.DefaultACLEntry{{
				Role: "locked_down", ObjectKind: domain.KindFunction,
				ACL: []domain.ACLEntry{{Grantee: "locked_down", Privileges: []string{"EXECUTE"}}},
			}},
		})
		require.NoError(t, err)
		assert.Contains(t, builtin(t, future).Note, "except functions created by locked_down")
	})
}

func TestResolver_DefinerRatedByOwnersPrivileges(t *testing.T) {
	r := privileges.NewResolver()
	fn := func(owner string, superuser bool, via string) domain.SecurityDefinerFunction {
		return domain.SecurityDefinerFunction{
			Object: domain.DBObject{Schema: "app", Name: "f_" + owner, Kind: domain.KindFunction, Owner: owner,
				ACL: []domain.ACLEntry{{Grantee: "", Privileges: []string{"EXECUTE"}}}},
			Signature:         "app.f_" + owner + "()",
			OwnerSuperuser:    superuser,
			OwnerSuperuserVia: via,
		}
	}
	in := privileges.Input{
		Login:          "agent",
		EffectiveRoles: []string{"agent"},
		Objects: []domain.DBObject{
			{Schema: "app", Name: "t", Kind: domain.KindTable, Owner: "root"},
		},
		SecurityDefinerFunctions: []domain.SecurityDefinerFunction{
			fn("root", true, ""),
			fn("proxy", false, "root"),  // inherits root: owns app.t through it
			fn("member", false, "root"), // member of root without INHERIT: owns nothing
		},
		OwnerEffectiveRoles: map[string][]string{
			"root":   {"root"},
			"proxy":  {"proxy", "root"},
			"member": {"member"},
		},
	}

	paths, err := r.ResolveIndirectWritePaths(context.Background(), in)
	require.NoError(t, err)
	levels := map[string]domain.AccessLevel{}
	for _, p := range paths {
		levels[p.Function.Object.Owner] = p.Level
	}

	assert.Equal(t, domain.AccessSuperuserEquivalent, levels["root"], "only a superuser owner is superuser-equivalent")
	assert.Equal(t, domain.AccessAdmin, levels["proxy"], "rated by what the owner effectively holds: ownership of app.t")
	assert.Equal(t, domain.AccessWrite, levels["member"], "never below write: the body is unknown")
}
