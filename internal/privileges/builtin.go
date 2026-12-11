package privileges

import (
	"sort"
	"strings"

	"github.com/vaultkit-inc/agent-db-scan/internal/catalog"
	"github.com/vaultkit-inc/agent-db-scan/internal/domain"
)

// builtinFunctionExecute is Postgres's built-in default privilege for
// functions: every new function and procedure is executable by PUBLIC,
// whoever creates it, in any schema. It isn't stored in pg_default_acl.
// A creator's database-wide ALTER DEFAULT PRIVILEGES ... REVOKE EXECUTE ON
// FUNCTIONS FROM PUBLIC replaces it for that creator; such a rule shows up
// as a database-wide function entry with no PUBLIC EXECUTE, and those
// creators are named as exceptions. Schema-level rules can only add
// privileges, so they never remove it.
func builtinFunctionExecute(defaults []catalog.DefaultACLEntry) domain.ForwardLookingAccess {
	var exempt []string
	for _, def := range defaults {
		if def.Schema != "" || def.ObjectKind != domain.KindFunction {
			continue
		}
		public := false
		for _, entry := range def.ACL {
			if entry.Grantee == "" && containsPrivilege(entry.Privileges, "EXECUTE") {
				public = true
			}
		}
		if !public {
			exempt = append(exempt, def.Role)
		}
	}
	sort.Strings(exempt)

	note := "built-in default"
	if len(exempt) > 0 {
		note += ", except functions created by " + strings.Join(exempt, ", ")
	}

	return domain.ForwardLookingAccess{
		ObjectKind: domain.KindFunction,
		Privileges: []string{"EXECUTE"},
		Sources:    []domain.AccessSource{{Role: "PUBLIC", Privileges: []string{"EXECUTE"}, Kind: "public"}},
		Note:       note,
	}
}
