package report

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vaultkit-inc/agent-db-scan/internal/domain"
)

func renderPlain(t *testing.T, rep *domain.Report, verbose bool) string {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, renderTable(&buf, rep, false, verbose))
	return buf.String()
}

func TestRenderTable_PredefinedRoles(t *testing.T) {
	rep := &domain.Report{
		Login: "agent_alldata",
		PredefinedRoles: []domain.PredefinedRole{
			{Role: "pg_read_all_data"}, {Role: "pg_write_all_data"},
		},
		FutureAccess: []domain.ForwardLookingAccess{{
			ObjectKind: domain.KindTable,
			Privileges: []string{"SELECT"},
			Sources:    []domain.AccessSource{{Role: "pg_read_all_data", Kind: "predefined"}},
		}},
	}

	out := renderPlain(t, rep, false)
	assert.Contains(t, out, "Predefined roles  pg_read_all_data, pg_write_all_data")
	assert.Contains(t, out, "New objects created by any role database-wide:")
	assert.Contains(t, out, "pg_read_all_data (predefined)")

	assert.Contains(t, renderPlain(t, rep, true), "(database-wide)  any role")
}

func TestRenderTable_NotUsable(t *testing.T) {
	rep := &domain.Report{
		Access: []domain.EffectiveAccess{
			{Object: domain.DBObject{Schema: "app", Name: "a", Kind: domain.KindTable}, Level: domain.AccessRead,
				Sources: []domain.AccessSource{{Role: "r", Kind: "inherited"}}},
			{Object: domain.DBObject{Schema: "hidden", Name: "t", Kind: domain.KindTable}, Level: domain.AccessRead,
				Sources: []domain.AccessSource{{Role: "r", Kind: "inherited"}}, NotUsable: "no USAGE on schema hidden"},
		},
		IndirectWritePaths: []domain.IndirectWritePath{{
			Function: domain.SecurityDefinerFunction{
				Object:           domain.DBObject{Schema: "hidden", Name: "f", Kind: domain.KindFunction, Owner: "o"},
				Signature:        "hidden.f()",
				PinnedSearchPath: true,
			},
			Level:     domain.AccessWrite,
			Sources:   []domain.AccessSource{{Role: "PUBLIC", Kind: "public"}},
			NotUsable: "no USAGE on schema hidden",
		}},
	}

	out := renderPlain(t, rep, false)
	assert.Contains(t, out, "VIA            NOTE")
	assert.Contains(t, out, "r (inherited)  not usable: no USAGE on schema hidden")
	assert.Contains(t, out, "Not usable       1 objects, 1 functions (no USAGE on their schema)")
	assert.Contains(t, out, "PUBLIC (public)  not usable: no USAGE on schema hidden")

	clean := &domain.Report{Access: rep.Access[:1]}
	assert.NotContains(t, renderPlain(t, clean, false), "NOTE", "the NOTE column only appears when needed")
}

func TestRenderTable_SetRole(t *testing.T) {
	rep := &domain.Report{
		SetRoles: []string{"app_admin"},
		Access: []domain.EffectiveAccess{{
			Object:  domain.DBObject{Schema: "app", Name: "secrets", Kind: domain.KindTable},
			Level:   domain.AccessAdmin,
			Sources: []domain.AccessSource{{Role: "app_admin", Kind: "set_role"}},
		}},
	}

	out := renderPlain(t, rep, false)
	assert.Contains(t, out, "app_admin (SET ROLE)")
	assert.Contains(t, out, "SET ROLE       app_admin (access below marked SET ROLE needs it first)")
}

func TestRenderTable_SuperuserWithNoObjects(t *testing.T) {
	out := renderPlain(t, &domain.Report{Login: "postgres", Superuser: true}, false)
	assert.Contains(t, out, "Admin access   yes")
	assert.Contains(t, out, "Superuser      yes")

	via := renderPlain(t, &domain.Report{Login: "ops", Superuser: true, SuperuserVia: "postgres"}, false)
	assert.Contains(t, via, "Superuser      yes, via SET ROLE postgres")
}
