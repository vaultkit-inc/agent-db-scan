package catalog

import (
	"context"

	"github.com/vaultkit-inc/agent-db-scan/internal/domain"
)

// RoleReader reads role and membership info from pg_roles / pg_auth_members.
type RoleReader struct {
	exec Executor
}

// NewRoleReader constructs a RoleReader bound to exec.
func NewRoleReader(exec Executor) *RoleReader {
	return &RoleReader{exec: exec}
}

// pg16 is server_version_num for Postgres 16, which added per-grant
// inherit_option and set_option to pg_auth_members.
const pg16 = 160000

// ListRoles returns every role visible to the current connection, with
// MemberOf populated from direct pg_auth_members edges (not recursively
// resolved — that's internal/roles.Graph's job).
//
// On Postgres 16+ each edge's Inherit and Set come from the grant's
// inherit_option and set_option. A role can be granted to the same member
// more than once by different grantors; the options are OR-ed, since any
// one grant with the option is enough. Before 16, Inherit is the member's
// rolinherit and SET ROLE is always allowed.
func (r *RoleReader) ListRoles(ctx context.Context) ([]domain.Role, error) {
	var version int
	if err := r.exec.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version); err != nil {
		return nil, err
	}

	rows, err := r.exec.Query(ctx, `
		SELECT oid, rolname, rolinherit, rolsuper, rolcanlogin, rolbypassrls
		FROM pg_roles
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byOID := make(map[uint32]*domain.Role)
	var order []uint32 // preserves query order for deterministic output

	for rows.Next() {
		var oid uint32
		var role domain.Role
		if err := rows.Scan(&oid, &role.Name, &role.Inherit, &role.Superuser, &role.CanLogin, &role.BypassRLS); err != nil {
			return nil, err
		}
		byOID[oid] = &role
		order = append(order, oid)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	membershipSQL := `
		SELECT roleid, member, NULL::bool, true
		FROM pg_auth_members
		ORDER BY roleid, member
	`
	if version >= pg16 {
		membershipSQL = `
			SELECT roleid, member, bool_or(inherit_option), bool_or(set_option)
			FROM pg_auth_members
			GROUP BY roleid, member
			ORDER BY roleid, member
		`
	}

	memberRows, err := r.exec.Query(ctx, membershipSQL)
	if err != nil {
		return nil, err
	}
	defer memberRows.Close()

	for memberRows.Next() {
		var roleID, memberID uint32
		var inherit *bool // NULL before 16: fall back to the member's rolinherit
		var set bool
		if err := memberRows.Scan(&roleID, &memberID, &inherit, &set); err != nil {
			return nil, err
		}
		group, ok := byOID[roleID]
		if !ok {
			continue
		}
		member, ok := byOID[memberID]
		if !ok {
			continue
		}
		m := domain.Membership{Role: group.Name, Inherit: member.Inherit, Set: set}
		if inherit != nil {
			m.Inherit = *inherit
		}
		member.MemberOf = append(member.MemberOf, m)
	}
	if err := memberRows.Err(); err != nil {
		return nil, err
	}

	roles := make([]domain.Role, 0, len(order))
	for _, oid := range order {
		roles = append(roles, *byOID[oid])
	}
	return roles, nil
}
