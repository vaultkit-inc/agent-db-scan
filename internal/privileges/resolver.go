// Package privileges is the Privilege Resolver: it combines everything the
// catalog and role graph packages read — direct grants, inherited grants,
// PUBLIC grants, ownership, predefined roles, access reachable with SET
// ROLE, and default privileges — into one domain.EffectiveAccess per object,
// with a human-readable explanation of why the access exists.
package privileges

import (
	"context"
	"sort"

	"github.com/vaultkit-inc/agent-db-scan/internal/catalog"
	"github.com/vaultkit-inc/agent-db-scan/internal/domain"
)

// Input bundles everything the resolver needs. It intentionally takes
// already-read data rather than an Executor — the resolver does no I/O.
type Input struct {
	Login                    string
	IsSuperuser              bool     // Login is a superuser, or can SET ROLE to one (superuser is never inherited)
	SuperuserVia             string   // the superuser role Login can SET ROLE to; "" if Login itself is one
	EffectiveRoles           []string // from roles.Graph.Resolve(Login); includes Login itself
	SetRoles                 []string // from roles.Graph.SetRoles(Login): reachable only with SET ROLE
	Objects                  []domain.DBObject
	DefaultACLs              []catalog.DefaultACLEntry
	RLS                      []domain.RLSInfo
	SecurityDefinerFunctions []domain.SecurityDefinerFunction
	Schemas                  []domain.Schema     // used to check USAGE; a schema missing here is assumed usable
	OwnerEffectiveRoles      map[string][]string // per SECURITY DEFINER owner: the roles it holds automatically (itself included); missing means just itself
}

// Resolver turns an Input into a slice of domain.EffectiveAccess.
type Resolver struct{}

// NewResolver constructs a Resolver.
func NewResolver() *Resolver {
	return &Resolver{}
}

// ownerPrivileges is the implicit privilege set an object's owner has,
// regardless of any explicit ACL entry.
var ownerPrivileges = map[domain.ObjectKind][]string{
	domain.KindTable:            {"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"},
	domain.KindPartitionedTable: {"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"},
	domain.KindView:             {"SELECT", "INSERT", "UPDATE", "DELETE"},
	domain.KindMaterializedView: {"SELECT"},
	domain.KindSequence:         {"SELECT", "UPDATE", "USAGE"},
	domain.KindFunction:         {"EXECUTE"},
	domain.KindForeignTable:     {"SELECT", "INSERT", "UPDATE", "DELETE"},
}

// Resolve computes one EffectiveAccess per object in in.Objects that the
// login has any access to. Objects with no applicable grant are omitted —
// this reports access, not the absence of it.
//
// Default privileges (in.DefaultACLs) are deliberately NOT handled here:
// they describe access to objects that don't exist yet, which doesn't fit
// EffectiveAccess's Object field. ResolveFuture handles them.
func (r *Resolver) Resolve(ctx context.Context, in Input) ([]domain.EffectiveAccess, error) {
	if in.IsSuperuser {
		return r.resolveSuperuser(in), nil
	}

	rlsByTable := make(map[string]domain.RLSInfo, len(in.RLS))
	for _, info := range in.RLS {
		rlsByTable[info.Schema+"."+info.Table] = info
	}

	rs := newRoleSets(in)
	effectiveRoleSet := rs.inherited

	usage := newSchemaUsage(in, rs)

	var results []domain.EffectiveAccess

	for _, obj := range in.Objects {
		var sources []domain.AccessSource
		var privileges []string
		var grantable []string // privileges the login can re-grant
		// Owner rights belong to the owning role and every member that
		// inherits it; effectiveRoleSet includes the login and already
		// excludes roles reached only through NOINHERIT.
		isOwner := effectiveRoleSet[obj.Owner] || obj.Owner == in.Login

		if isOwner {
			privs := ownerPrivileges[obj.Kind]
			sources = append(sources, domain.AccessSource{
				Role:       obj.Owner,
				Privileges: privs,
				Kind:       "ownership",
				Inherited:  obj.Owner != in.Login,
			})
			privileges = unionPrivileges(privileges, privs)
		}

		// Ownership reachable only with SET ROLE is still reported, as a
		// set_role source: anyone using the login can take it.
		ownerViaSet := !isOwner && rs.set[obj.Owner]
		if ownerViaSet {
			privs := ownerPrivileges[obj.Kind]
			sources = append(sources, domain.AccessSource{
				Role:       obj.Owner,
				Privileges: privs,
				Kind:       "set_role",
			})
			privileges = unionPrivileges(privileges, privs)
		}

		for _, entry := range obj.ACL {
			kind, matched := rs.classify(entry.Grantee)
			if !matched {
				continue
			}
			role := entry.Grantee
			if kind == "public" {
				role = "PUBLIC"
			}
			sources = append(sources, domain.AccessSource{
				Role:       role,
				Privileges: entry.Privileges,
				Kind:       kind,
			})
			privileges = unionPrivileges(privileges, entry.Privileges)
			grantable = unionPrivileges(grantable, grantablePrivileges(entry))
		}

		// Predefined roles such as pg_write_all_data grant access without
		// appearing in the object's ACL.
		for _, src := range rs.predefinedSources(obj.Kind) {
			sources = append(sources, src)
			privileges = unionPrivileges(privileges, src.Privileges)
		}

		if len(sources) == 0 {
			continue // no access at all — omit rather than report AccessNone
		}

		sort.Strings(privileges)

		var rls *domain.RLSInfo
		if info, ok := rlsByTable[obj.Schema+"."+obj.Name]; ok {
			rlsCopy := info
			rls = &rlsCopy
		}

		results = append(results, domain.EffectiveAccess{
			Object:     obj,
			Level:      accessLevelFor(obj.Kind, privileges, isOwner || ownerViaSet, grantable),
			Privileges: privileges,
			Sources:    sources,
			RLS:        rls,
			NotUsable:  usage.notUsable(obj.Schema),
		})
	}

	return results, nil
}

// ResolveFuture computes forward-looking access: default privileges
// (in.DefaultACLs) that will automatically apply to objects that don't
// exist yet. Unlike Resolve, there's no ownership or RLS concept here —
// neither applies to something that hasn't been created.
//
// If the login is a superuser, this returns nil: a superuser already
// has full access to everything, present and future, so there's
// nothing meaningful to report as a forward-looking *gain*.
func (r *Resolver) ResolveFuture(ctx context.Context, in Input) ([]domain.ForwardLookingAccess, error) {
	if in.IsSuperuser {
		return nil, nil
	}

	rs := newRoleSets(in)

	var results []domain.ForwardLookingAccess

	for _, def := range in.DefaultACLs {
		var sources []domain.AccessSource
		var privileges []string

		for _, entry := range def.ACL {
			kind, matched := rs.classify(entry.Grantee)
			if !matched {
				continue
			}
			role := entry.Grantee
			if kind == "public" {
				role = "PUBLIC"
			}
			sources = append(sources, domain.AccessSource{
				Role:       role,
				Privileges: entry.Privileges,
				Kind:       kind,
			})
			privileges = unionPrivileges(privileges, entry.Privileges)
		}

		if len(sources) == 0 {
			continue
		}

		sort.Strings(privileges)

		results = append(results, domain.ForwardLookingAccess{
			Schema:      def.Schema,
			CreatorRole: def.Role,
			ObjectKind:  def.ObjectKind,
			Privileges:  privileges,
			Sources:     sources,
		})
	}

	results = append(results, rs.predefinedFutureAccess()...)
	results = append(results, builtinFunctionExecute(in.DefaultACLs))

	return results, nil
}

// ResolveIndirectWritePaths finds SECURITY DEFINER functions the login can
// execute. Each one runs with its owner's privileges, so it's a potential
// write path even when the login's own table privileges are read-only.
//
// Skipped:
//   - a superuser login: it already has every privilege, so nothing is indirect
//   - functions the login owns, inherits ownership of, or can SET ROLE to the
//     owner of: executing them grants nothing the login can't already get
func (r *Resolver) ResolveIndirectWritePaths(ctx context.Context, in Input) ([]domain.IndirectWritePath, error) {
	if in.IsSuperuser {
		return nil, nil
	}

	rs := newRoleSets(in)
	effectiveRoleSet := rs.inherited

	usage := newSchemaUsage(in, rs)

	ownerLevels := &ownerLevelCache{r: r, in: in, levels: map[string]domain.AccessLevel{}}

	var results []domain.IndirectWritePath

	for _, fn := range in.SecurityDefinerFunctions {
		owner := fn.Object.Owner
		if owner == in.Login || effectiveRoleSet[owner] || rs.set[owner] {
			continue // the login already holds, or can SET ROLE to, the owner's privileges
		}

		var sources []domain.AccessSource
		for _, entry := range fn.Object.ACL {
			if !containsPrivilege(entry.Privileges, "EXECUTE") {
				continue
			}
			kind, matched := rs.classify(entry.Grantee)
			if !matched {
				continue
			}
			role := entry.Grantee
			if kind == "public" {
				role = "PUBLIC"
			}
			sources = append(sources, domain.AccessSource{
				Role:       role,
				Privileges: []string{"EXECUTE"},
				Kind:       kind,
			})
		}

		if len(sources) == 0 {
			continue // the login can't execute this function
		}

		results = append(results, domain.IndirectWritePath{
			Function:  fn,
			Sources:   sources,
			Level:     indirectWriteLevel(fn, ownerLevels.get(owner)),
			NotUsable: usage.notUsable(fn.Object.Schema),
		})
	}

	return results, nil
}

// indirectWriteLevel rates a SECURITY DEFINER function the login can execute.
// A function owned by a superuser lets the login run code as a superuser.
// Any other runs with its owner's own effective privileges, so it is rated
// by ownerLevel, the highest level the owner holds on the scanned objects,
// but never below Write: we don't know what the body does, and the owner
// may hold privileges outside the scan's scope (or CREATE on a schema).
//
// Membership in a superuser role doesn't count: SUPERUSER is an attribute
// that is never inherited, and Postgres refuses SET ROLE inside a SECURITY
// DEFINER function, so such an owner can't act as the superuser from it.
func indirectWriteLevel(fn domain.SecurityDefinerFunction, ownerLevel domain.AccessLevel) domain.AccessLevel {
	if fn.OwnerSuperuser {
		return domain.AccessSuperuserEquivalent
	}
	if domain.AccessLevelRank[ownerLevel] > domain.AccessLevelRank[domain.AccessWrite] {
		return ownerLevel
	}
	return domain.AccessWrite
}

// ownerLevelCache computes, once per owner, the highest level a SECURITY
// DEFINER function's owner effectively holds on the scanned objects, by
// resolving the owner as if it were the login.
type ownerLevelCache struct {
	r      *Resolver
	in     Input
	levels map[string]domain.AccessLevel
}

func (c *ownerLevelCache) get(owner string) domain.AccessLevel {
	if level, ok := c.levels[owner]; ok {
		return level
	}
	roles := c.in.OwnerEffectiveRoles[owner]
	if len(roles) == 0 {
		roles = []string{owner}
	}
	access, _ := c.r.Resolve(context.Background(), Input{
		Login:          owner,
		EffectiveRoles: roles,
		Objects:        c.in.Objects,
		Schemas:        c.in.Schemas,
	})
	level := domain.AccessNone
	for _, a := range access {
		if domain.AccessLevelRank[a.Level] > domain.AccessLevelRank[level] {
			level = a.Level
		}
	}
	c.levels[owner] = level
	return level
}

// grantablePrivileges returns the privileges entry holds WITH GRANT OPTION.
// An entry that sets GrantOption without saying which privileges it covers
// is treated as covering all of them: the conservative reading.
func grantablePrivileges(entry domain.ACLEntry) []string {
	if len(entry.GrantablePrivileges) > 0 {
		return entry.GrantablePrivileges
	}
	if entry.GrantOption {
		return entry.Privileges
	}
	return nil
}

// containsPrivilege reports whether privs includes p.
func containsPrivilege(privs []string, p string) bool {
	for _, x := range privs {
		if x == p {
			return true
		}
	}
	return false
}

// resolveSuperuser short-circuits: a superuser bypasses every ACL and RLS
// check Postgres has, so computing a "real" per-privilege breakdown would
// misrepresent restrictions that don't actually apply.
func (r *Resolver) resolveSuperuser(in Input) []domain.EffectiveAccess {
	source := domain.AccessSource{Role: in.Login, Kind: "superuser"}
	if in.SuperuserVia != "" {
		source = domain.AccessSource{Role: in.SuperuserVia, Kind: "set_role"}
	}

	inherited := make(map[string]bool, len(in.EffectiveRoles))
	for _, role := range in.EffectiveRoles {
		inherited[role] = true
	}

	results := make([]domain.EffectiveAccess, 0, len(in.Objects))
	for _, obj := range in.Objects {
		// Ownership adds no privileges a superuser lacks, but it's still a
		// fact worth reporting: it survives losing the superuser attribute.
		sources := []domain.AccessSource{source}
		if obj.Owner == in.Login || inherited[obj.Owner] {
			sources = append(sources, domain.AccessSource{
				Role:       obj.Owner,
				Privileges: ownerPrivileges[obj.Kind],
				Kind:       "ownership",
				Inherited:  obj.Owner != in.Login,
			})
		}
		results = append(results, domain.EffectiveAccess{
			Object:     obj,
			Level:      domain.AccessSuperuserEquivalent,
			Privileges: []string{"ALL"},
			Sources:    sources,
			RLS:        nil, // RLS doesn't apply to a superuser
		})
	}
	return results
}

// roleSets holds the roles a login holds automatically (inherited, which
// includes the login itself) and those it can reach only with SET ROLE.
type roleSets struct {
	login     string
	inherited map[string]bool
	set       map[string]bool
	inOrder   []string // inherited, in graph order
	setOrder  []string // set, in graph order
}

func newRoleSets(in Input) roleSets {
	rs := roleSets{
		login:     in.Login,
		inherited: make(map[string]bool, len(in.EffectiveRoles)),
		set:       make(map[string]bool, len(in.SetRoles)),
		inOrder:   in.EffectiveRoles,
	}
	for _, role := range in.EffectiveRoles {
		rs.inherited[role] = true
	}
	for _, role := range in.SetRoles {
		if !rs.inherited[role] {
			rs.set[role] = true
			rs.setOrder = append(rs.setOrder, role)
		}
	}
	return rs
}

// classify determines whether an ACL entry's grantee applies to the login,
// and if so, how: "public", "direct", "inherited" or "set_role".
func (rs roleSets) classify(grantee string) (kind string, matched bool) {
	switch {
	case grantee == "":
		return "public", true
	case grantee == rs.login:
		return "direct", true
	case rs.inherited[grantee]:
		return "inherited", true
	case rs.set[grantee]:
		return "set_role", true
	default:
		return "", false
	}
}

// predefinedSources returns a source per data-access predefined role that
// applies to an object of kind: "predefined" when inherited, "set_role"
// when reachable only with SET ROLE.
func (rs roleSets) predefinedSources(kind domain.ObjectKind) []domain.AccessSource {
	sources := predefinedSources(rs.inOrder, kind, "predefined")
	return append(sources, predefinedSources(rs.setOrder, kind, "set_role")...)
}

// predefinedFutureAccess is predefinedFutureAccess over both role sets.
func (rs roleSets) predefinedFutureAccess() []domain.ForwardLookingAccess {
	return predefinedFutureAccess(rs)
}

// unionPrivileges merges add into existing, deduplicating.
func unionPrivileges(existing, add []string) []string {
	seen := make(map[string]bool, len(existing))
	for _, p := range existing {
		seen[p] = true
	}
	for _, p := range add {
		if !seen[p] {
			existing = append(existing, p)
			seen[p] = true
		}
	}
	return existing
}

// TODO: accessLevelFor silently returns AccessNone for any privilege
// string it doesn't recognize for a given kind. For a security scanner
// that's misleading — "None" should mean "verified no access," not
// "we don't know how to classify what we saw." Eventually this should
// distinguish those two cases explicitly (e.g. a separate
// Unclassified []string on EffectiveAccess, or a Warning) rather than
// collapsing unrecognized privileges into the same bucket as no access
// at all.
//
// accessLevelFor derives a coarse AccessLevel from a login's union of raw
// privileges on an object, classified per object kind.
//
//   - Ownership always implies Admin.
//   - A grant option implies Admin only when a re-grantable privilege is
//     itself Write or above: re-granting SELECT only shares read access,
//     re-granting INSERT hands out write access.
//   - Tables/views/foreign tables: TRUNCATE, REFERENCES and TRIGGER are
//     Admin (schema-shape/control-adjacent, not ordinary row DML);
//     INSERT/UPDATE/DELETE -> Write; SELECT -> Read.
//   - Sequences: UPDATE and USAGE (consuming/advancing) -> Write; SELECT -> Read.
//   - Functions: EXECUTE -> Write, conservatively, since the function's
//     side effects are unknown. The raw privilege is still reported in
//     EffectiveAccess.Privileges.
func accessLevelFor(
	kind domain.ObjectKind,
	privileges []string,
	isOwner bool,
	grantable []string,
) domain.AccessLevel {
	if isOwner {
		return domain.AccessAdmin
	}
	if len(grantable) > 0 &&
		domain.AccessLevelRank[accessLevelFor(kind, grantable, false, nil)] >= domain.AccessLevelRank[domain.AccessWrite] {
		return domain.AccessAdmin
	}

	hasWrite, hasRead := false, false
	for _, p := range privileges {
		switch kind {
		case domain.KindTable, domain.KindPartitionedTable, domain.KindView, domain.KindMaterializedView, domain.KindForeignTable:
			switch p {
			case "TRUNCATE", "REFERENCES", "TRIGGER":
				return domain.AccessAdmin
			case "INSERT", "UPDATE", "DELETE":
				hasWrite = true
			case "SELECT":
				hasRead = true
			}
		case domain.KindSequence:
			switch p {
			case "UPDATE", "USAGE":
				hasWrite = true
			case "SELECT":
				hasRead = true
			}
		case domain.KindFunction:
			if p == "EXECUTE" {
				hasWrite = true
			}
		}
	}

	switch {
	case hasWrite:
		return domain.AccessWrite
	case hasRead:
		return domain.AccessRead
	default:
		return domain.AccessNone
	}
}
