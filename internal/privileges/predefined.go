package privileges

import (
	"sort"
	"strings"

	"github.com/vaultkit-inc/agent-db-scan/internal/domain"
)

// Predefined roles that grant data access without any ACL entry on the
// objects themselves (Postgres 14+). Postgres checks membership in these
// roles inside its own privilege functions, so a scanner that only reads
// relacl never sees them.
const (
	roleReadAllData  = "pg_read_all_data"
	roleWriteAllData = "pg_write_all_data"
)

// predefinedObjectPrivileges returns the privileges a predefined role gives
// on every object of kind, or nil if it gives none. Mirrors
// pg_class_aclmask: pg_read_all_data adds SELECT, pg_write_all_data adds
// INSERT/UPDATE/DELETE (only UPDATE means anything on a sequence, and a
// materialized view can't be written).
func predefinedObjectPrivileges(role string, kind domain.ObjectKind) []string {
	switch role {
	case roleReadAllData:
		switch kind {
		case domain.KindTable, domain.KindPartitionedTable, domain.KindView,
			domain.KindMaterializedView, domain.KindForeignTable, domain.KindSequence:
			return []string{"SELECT"}
		}
	case roleWriteAllData:
		switch kind {
		case domain.KindTable, domain.KindPartitionedTable, domain.KindView, domain.KindForeignTable:
			return []string{"INSERT", "UPDATE", "DELETE"}
		case domain.KindSequence:
			return []string{"UPDATE"}
		}
	}
	return nil
}

// predefinedEffects describes what each predefined role allows. Roles not
// listed here are still reported, with a generic description.
var predefinedEffects = map[string]string{
	roleReadAllData:             "SELECT on every table, view and sequence, and USAGE on every schema",
	roleWriteAllData:            "INSERT, UPDATE and DELETE on every table and view, UPDATE on every sequence, and USAGE on every schema",
	"pg_read_server_files":      "read any file the database server can read (COPY FROM a file, pg_read_file)",
	"pg_write_server_files":     "write any file the database server can write (COPY TO a file)",
	"pg_execute_server_program": "run programs on the database server as its operating system user (COPY ... PROGRAM)",
	"pg_read_all_stats":         "read all pg_stat_* views, including other sessions' query text",
	"pg_monitor":                "read all monitoring views, including other sessions' query text",
	"pg_read_all_settings":      "read every configuration setting",
	"pg_signal_backend":         "cancel or terminate other sessions",
	"pg_maintain":               "VACUUM, ANALYZE, REINDEX, CLUSTER, REFRESH and LOCK every table",
	"pg_create_subscription":    "create logical replication subscriptions",
	"pg_checkpoint":             "run CHECKPOINT",
	"pg_database_owner":         "the rights of the current database's owner",
}

// dangerousPredefinedRoles reach outside the database's own privilege
// system: anyone holding them can read or change the server's files, which
// is as good as reading every table.
var dangerousPredefinedRoles = map[string]bool{
	"pg_read_server_files":      true,
	"pg_write_server_files":     true,
	"pg_execute_server_program": true,
}

// isPredefinedRole reports whether name is a built-in role. Postgres
// reserves the pg_ prefix, so no user-created role can start with it.
func isPredefinedRole(name string) bool {
	return strings.HasPrefix(name, "pg_")
}

// ResolvePredefinedRoles lists the predefined roles the login holds,
// inherited or reachable with SET ROLE. A superuser is skipped: it already
// has everything these roles give.
func (r *Resolver) ResolvePredefinedRoles(in Input) []domain.PredefinedRole {
	if in.IsSuperuser {
		return nil
	}
	var result []domain.PredefinedRole
	for _, role := range append(append([]string{}, in.EffectiveRoles...), in.SetRoles...) {
		if !isPredefinedRole(role) {
			continue
		}
		effect, ok := predefinedEffects[role]
		if !ok {
			effect = "built-in role; see the Postgres documentation"
		}
		result = append(result, domain.PredefinedRole{Role: role, Effect: effect})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Role < result[j].Role })
	return result
}

// PredefinedRoleWarnings returns a warning for each predefined role that
// reaches outside the database's privilege system.
func PredefinedRoleWarnings(login string, roles []domain.PredefinedRole) []string {
	var warnings []string
	for _, p := range roles {
		if dangerousPredefinedRoles[p.Role] {
			warnings = append(warnings,
				"role \""+login+"\" holds "+p.Role+": it can "+p.Effect+", which bypasses every table privilege")
		}
	}
	return warnings
}

// predefinedSources returns one source of sourceKind per data-access role
// in roles that applies to an object of kind.
func predefinedSources(roles []string, kind domain.ObjectKind, sourceKind string) []domain.AccessSource {
	var sources []domain.AccessSource
	for _, role := range roles {
		if privs := predefinedObjectPrivileges(role, kind); len(privs) > 0 {
			sources = append(sources, domain.AccessSource{Role: role, Privileges: privs, Kind: sourceKind})
		}
	}
	return sources
}

// predefinedFutureAccess returns forward-looking access from data-access
// predefined roles: they cover tables and sequences created later, by any
// role, in any schema.
func predefinedFutureAccess(rs roleSets) []domain.ForwardLookingAccess {
	var results []domain.ForwardLookingAccess
	for _, kind := range []domain.ObjectKind{domain.KindTable, domain.KindSequence} {
		sources := rs.predefinedSources(kind)
		if len(sources) == 0 {
			continue
		}
		var privs []string
		for _, s := range sources {
			privs = unionPrivileges(privs, s.Privileges)
		}
		sort.Strings(privs)
		results = append(results, domain.ForwardLookingAccess{
			ObjectKind: kind,
			Privileges: privs,
			Sources:    sources,
		})
	}
	return results
}
