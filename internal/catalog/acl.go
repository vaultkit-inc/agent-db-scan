package catalog

import (
	"encoding/json"
	"fmt"

	"github.com/vaultkit-inc/agent-db-scan/internal/domain"
)

// aclJSON returns a SQL expression that expands the aclitem[] expression
// acl with aclexplode() and returns it as a JSON array, one element per
// (grantee, grantor, privilege). Grantee and grantor are resolved from
// their OIDs through pg_roles, so names come back exactly as rolname
// stores them, without the quoting that aclitem's text form adds. Grantee
// OID 0 is PUBLIC and comes back as "".
func aclJSON(acl string) string {
	return `(
        SELECT COALESCE(json_agg(json_build_object(
                   'grantee',   COALESCE(ge.rolname, ''),
                   'grantor',   COALESCE(gr.rolname, ''),
                   'privilege', x.privilege_type,
                   'grantable', x.is_grantable)
                 ORDER BY x.ord), '[]'::json)
        FROM aclexplode(` + acl + `) WITH ORDINALITY AS x(grantor, grantee, privilege_type, is_grantable, ord)
        LEFT JOIN pg_roles ge ON ge.oid = x.grantee
        LEFT JOIN pg_roles gr ON gr.oid = x.grantor
    )`
}

type aclRow struct {
	Grantee   string `json:"grantee"`
	Grantor   string `json:"grantor"`
	Privilege string `json:"privilege"`
	Grantable bool   `json:"grantable"`
}

// decodeACL turns the JSON produced by aclJSON into ACLEntry values, one per
// (grantee, grantor) pair, in the order Postgres stores them.
func decodeACL(raw []byte) ([]domain.ACLEntry, error) {
	var rows []aclRow
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &rows); err != nil {
			return nil, fmt.Errorf("decoding acl: %w", err)
		}
	}

	type key struct{ grantee, grantor string }
	index := make(map[key]int)
	entries := make([]domain.ACLEntry, 0, len(rows))

	for _, r := range rows {
		k := key{r.Grantee, r.Grantor}
		i, ok := index[k]
		if !ok {
			i = len(entries)
			index[k] = i
			entries = append(entries, domain.ACLEntry{Grantee: r.Grantee, GrantedBy: r.Grantor})
		}
		e := &entries[i]
		e.Privileges = append(e.Privileges, r.Privilege)
		if r.Grantable {
			e.GrantOption = true
			e.GrantablePrivileges = append(e.GrantablePrivileges, r.Privilege)
		}
	}
	return entries, nil
}
