package privileges

import "github.com/vaultkit-inc/agent-db-scan/internal/domain"

// schemaUsage answers whether the login has USAGE on a schema. Without it,
// no object inside the schema can be reached, whatever its own ACL says.
// The resolver still reports such access (a later GRANT USAGE would make it
// live) but marks it as not usable, so nothing is silently dropped.
type schemaUsage struct {
	byName  map[string]domain.Schema
	login   string
	roles   map[string]bool
	allData bool // pg_read_all_data / pg_write_all_data include USAGE on every schema
	rs      roleSets
}

// USAGE reachable only with SET ROLE counts: the conservative choice, since
// it can only make less access look blocked.
func newSchemaUsage(in Input, rs roleSets) schemaUsage {
	effectiveRoles := make(map[string]bool, len(rs.inherited)+len(rs.set))
	for r := range rs.inherited {
		effectiveRoles[r] = true
	}
	for r := range rs.set {
		effectiveRoles[r] = true
	}
	byName := make(map[string]domain.Schema, len(in.Schemas))
	for _, s := range in.Schemas {
		byName[s.Name] = s
	}
	return schemaUsage{
		byName:  byName,
		login:   in.Login,
		roles:   effectiveRoles,
		allData: effectiveRoles[roleReadAllData] || effectiveRoles[roleWriteAllData],
		rs:      rs,
	}
}

// notUsable returns "" if the login can use schema, or the reason it can't.
func (u schemaUsage) notUsable(schema string) string {
	if u.allData {
		return ""
	}
	s, ok := u.byName[schema]
	if !ok {
		return "" // unknown schema: don't claim access is blocked
	}
	if s.Owner == u.login || u.roles[s.Owner] {
		return ""
	}
	for _, entry := range s.ACL {
		if !containsPrivilege(entry.Privileges, "USAGE") {
			continue
		}
		if _, matched := u.rs.classify(entry.Grantee); matched {
			return ""
		}
	}
	return "no USAGE on schema " + schema
}
