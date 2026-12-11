package privileges_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
