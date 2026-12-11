// Package roles builds the Role Graph: given the flat set of roles and
// direct memberships read by internal/catalog, it resolves which roles a
// login holds automatically (inherited) and which it can only reach with
// SET ROLE.
package roles

import (
	"fmt"

	"github.com/vaultkit-inc/agent-db-scan/internal/domain"
)

// Graph is a resolved membership graph over a fixed set of roles.
type Graph struct {
	byName map[string]domain.Role
}

// BuildGraph indexes all into a Graph for repeated Resolve calls.
func BuildGraph(all []domain.Role) *Graph {
	byName := make(map[string]domain.Role, len(all))
	for _, r := range all {
		byName[r.Name] = r
	}
	return &Graph{byName: byName}
}

// Resolve returns the full set of role names that login effectively has:
// login itself, plus every role reachable by walking membership edges
// whose Inherit is true. An edge without Inherit is real (SET ROLE may
// still reach it, see SetRoles) but doesn't confer automatic access, so the
// walk stops there.
func (g *Graph) Resolve(login string) ([]string, error) {
	if _, ok := g.byName[login]; !ok {
		return nil, fmt.Errorf("role %q not found", login)
	}
	return g.walk(login, func(m domain.Membership) bool { return m.Inherit }), nil
}

// SetRoles returns the roles login can reach only with SET ROLE: every role
// reachable through a chain of memberships with the SET option, plus
// everything those roles inherit, minus what login already inherits. A
// login holds none of their privileges automatically, but anyone using it
// can run SET ROLE and get them.
func (g *Graph) SetRoles(login string) ([]string, error) {
	inherited, err := g.Resolve(login)
	if err != nil {
		return nil, err
	}
	have := make(map[string]bool, len(inherited))
	for _, r := range inherited {
		have[r] = true
	}

	var result []string
	for _, target := range g.setTargets(login) {
		for _, r := range g.walk(target, func(m domain.Membership) bool { return m.Inherit }) {
			if !have[r] {
				have[r] = true
				result = append(result, r)
			}
		}
	}
	return result, nil
}

// SuperuserVia reports whether role can act as a superuser, and through
// which role: role itself if it has rolsuper, otherwise the first superuser
// it can SET ROLE to. Superuser is an attribute, not a privilege, so it is
// never inherited; SET ROLE is the only way membership passes it on.
func (g *Graph) SuperuserVia(role string) (string, bool) {
	r, ok := g.byName[role]
	if !ok {
		return "", false
	}
	if r.Superuser {
		return role, true
	}
	for _, target := range g.setTargets(role) {
		if g.byName[target].Superuser {
			return target, true
		}
	}
	return "", false
}

// SuperuserAncestor reports whether role is a superuser or a member of one
// through any chain of memberships, whatever their INHERIT and SET options,
// and which superuser that is. This is the broad, conservative test used to
// rate SECURITY DEFINER functions by their owner.
func (g *Graph) SuperuserAncestor(role string) (string, bool) {
	if _, ok := g.byName[role]; !ok {
		return "", false
	}
	for _, r := range g.walk(role, func(domain.Membership) bool { return true }) {
		if g.byName[r].Superuser {
			return r, true
		}
	}
	return "", false
}

// setTargets returns every role other than start that start can SET ROLE
// to: reachable through a chain of memberships that all have the SET
// option.
func (g *Graph) setTargets(start string) []string {
	walked := g.walk(start, func(m domain.Membership) bool { return m.Set })
	return walked[1:]
}

// walk returns start plus every role reachable from it by following edges
// that follow accepts, breadth first.
func (g *Graph) walk(start string, follow func(domain.Membership) bool) []string {
	visited := map[string]bool{start: true}
	result := []string{start}
	queue := []string{start}

	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]

		for _, m := range g.byName[current].MemberOf {
			if !follow(m) || visited[m.Role] {
				continue // edge not followed, or a cycle / role reached two ways
			}
			visited[m.Role] = true
			result = append(result, m.Role)
			queue = append(queue, m.Role)
		}
	}
	return result
}
