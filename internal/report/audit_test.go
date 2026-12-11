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
