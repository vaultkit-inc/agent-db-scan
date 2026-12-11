package roles_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vaultkit-inc/agent-db-scan/internal/domain"
	"github.com/vaultkit-inc/agent-db-scan/internal/roles"
)

// in is a membership that is both inherited and SET-able, the default for a
// plain GRANT to an INHERIT role.
func in(role string) domain.Membership {
	return domain.Membership{Role: role, Inherit: true, Set: true}
}

func TestGraph_Resolve(t *testing.T) {
	tests := []struct {
		name    string
		roles   []domain.Role
		login   string
		wantSet []string
	}{
		{
			name:    "a role with no memberships resolves to just itself",
			roles:   []domain.Role{{Name: "solo", Inherit: true}},
			login:   "solo",
			wantSet: []string{"solo"},
		},
		{
			name: "an inherited membership transitively picks up every ancestor's grants",
			roles: []domain.Role{
				{Name: "app_service", Inherit: true, MemberOf: []domain.Membership{in("app_writer")}},
				{Name: "app_writer", Inherit: true, MemberOf: []domain.Membership{in("app_reader")}},
				{Name: "app_reader", Inherit: true},
			},
			login:   "app_service",
			wantSet: []string{"app_service", "app_writer", "app_reader"},
		},
		{
			name: "a membership without Inherit does not contribute access",
			roles: []domain.Role{
				{Name: "app_noinherit", Inherit: false, MemberOf: []domain.Membership{{Role: "app_admin", Set: true}}},
				{Name: "app_admin", Inherit: true},
			},
			login:   "app_noinherit",
			wantSet: []string{"app_noinherit"},
		},
		{
			name: "the edge's Inherit wins over the member's rolinherit (Postgres 16 INHERIT TRUE)",
			roles: []domain.Role{
				{Name: "noinh", Inherit: false, MemberOf: []domain.Membership{in("reader")}},
				{Name: "reader", Inherit: true},
			},
			login:   "noinh",
			wantSet: []string{"noinh", "reader"},
		},
		{
			name: "the edge's Inherit wins over the member's rolinherit (Postgres 16 INHERIT FALSE)",
			roles: []domain.Role{
				{Name: "inh", Inherit: true, MemberOf: []domain.Membership{{Role: "writer", Set: true}}},
				{Name: "writer", Inherit: true},
			},
			login:   "inh",
			wantSet: []string{"inh"},
		},
		{
			name: "a cycle in the membership graph does not infinite-loop",
			roles: []domain.Role{
				{Name: "a", Inherit: true, MemberOf: []domain.Membership{in("b")}},
				{Name: "b", Inherit: true, MemberOf: []domain.Membership{in("a")}},
			},
			login:   "a",
			wantSet: []string{"a", "b"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := roles.BuildGraph(tt.roles)
			got, err := g.Resolve(tt.login)
			assert.NoError(t, err)
			assert.ElementsMatch(t, tt.wantSet, got)
		})
	}
}

func TestGraph_SetRoles(t *testing.T) {
	g := roles.BuildGraph([]domain.Role{
		{Name: "login", MemberOf: []domain.Membership{
			in("reader"),
			{Role: "admin", Set: true},   // SET ROLE only
			{Role: "locked", Set: false}, // neither
		}},
		{Name: "reader"},
		{Name: "admin", MemberOf: []domain.Membership{in("auditor"), in("reader")}},
		{Name: "auditor"},
		{Name: "locked", MemberOf: []domain.Membership{in("secret")}},
		{Name: "secret"},
	})

	got, err := g.SetRoles("login")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"admin", "auditor"}, got,
		"admin and what it inherits, minus reader (already inherited); nothing through the locked grant")
}

func TestGraph_SuperuserVia(t *testing.T) {
	g := roles.BuildGraph([]domain.Role{
		{Name: "root", Superuser: true},
		{Name: "ops", MemberOf: []domain.Membership{{Role: "root", Set: true}}},
		{Name: "inheritor", MemberOf: []domain.Membership{{Role: "root", Inherit: true}}},
		{Name: "plain"},
	})

	via, ok := g.SuperuserVia("root")
	assert.True(t, ok)
	assert.Equal(t, "root", via)

	via, ok = g.SuperuserVia("ops")
	assert.True(t, ok, "SET ROLE root makes ops a superuser")
	assert.Equal(t, "root", via)

	_, ok = g.SuperuserVia("inheritor")
	assert.False(t, ok, "superuser is never inherited, and this grant has no SET option")

	_, ok = g.SuperuserVia("plain")
	assert.False(t, ok)
}

func TestGraph_SuperuserAncestor(t *testing.T) {
	g := roles.BuildGraph([]domain.Role{
		{Name: "root", Superuser: true},
		{Name: "inheritor", MemberOf: []domain.Membership{{Role: "mid", Inherit: true}}},
		{Name: "mid", MemberOf: []domain.Membership{{Role: "root"}}}, // neither INHERIT nor SET
		{Name: "plain"},
	})

	via, ok := g.SuperuserAncestor("inheritor")
	assert.True(t, ok, "any membership path to a superuser counts")
	assert.Equal(t, "root", via)

	_, ok = g.SuperuserAncestor("plain")
	assert.False(t, ok)

	via, ok = g.SuperuserAncestor("root")
	assert.True(t, ok)
	assert.Equal(t, "root", via)
}
