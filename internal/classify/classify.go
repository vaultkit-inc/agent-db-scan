// Package classify is the Risk Classifier: it flags cases where a role's
// name implies less access than the role actually has — e.g. a role named
// "readonly_app" that can actually INSERT/UPDATE/DELETE. It does not
// compute AccessLevel itself; internal/privileges already resolved that
// fully before Classify ever sees the access slice.
package classify

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/vaultkit-inc/agent-db-scan/internal/domain"
)

// Classifier flags naming/access mismatches.
type Classifier struct{}

// NewClassifier constructs a Classifier.
func NewClassifier() *Classifier {
	return &Classifier{}
}

// namingCeilings maps a word commonly found in a role name to the maximum
// AccessLevel that name implies. A role name is split into words on any
// character that isn't a letter or digit, and a convention only matches a
// whole word: "agent_ro" and "RO-agent" match "ro", "app_role" and "metro"
// don't. Checked in order; the first match wins. Names not matching any
// convention (including admin/superuser-sounding names) get no ceiling and
// produce no warning: there's no meaningful "too much access" to flag
// against a name that already implies broad access.
var namingCeilings = []struct {
	words   []string // consecutive words that must appear together
	ceiling domain.AccessLevel
}{
	{[]string{"readonly"}, domain.AccessRead},
	{[]string{"read", "only"}, domain.AccessRead},
	{[]string{"reporting"}, domain.AccessRead},
	{[]string{"ro"}, domain.AccessRead},
	{[]string{"writer"}, domain.AccessWrite},
	{[]string{"rw"}, domain.AccessWrite},
}

// Classify compares roleName against access and indirect write paths, and
// returns a warning for each object or function whose access level exceeds
// what the name implies. It does not modify access: Level, Privileges, and
// Sources are already final by the time this runs.
func (c *Classifier) Classify(
	access []domain.EffectiveAccess,
	indirect []domain.IndirectWritePath,
	roleName string,
) ([]domain.EffectiveAccess, []string, error) {
	ceiling, hasCeiling := namingCeilingFor(roleName)
	if !hasCeiling {
		return access, nil, nil
	}

	var warnings []string
	for _, a := range access {
		if domain.AccessLevelRank[a.Level] > domain.AccessLevelRank[ceiling] {
			warnings = append(warnings, fmt.Sprintf(
				"role %q has %s access to %s.%s, but its name implies at most %s",
				roleName, a.Level, a.Object.Schema, a.Object.Name, ceiling,
			))
		}
	}

	for _, p := range indirect {
		if domain.AccessLevelRank[p.Level] > domain.AccessLevelRank[ceiling] {
			warnings = append(warnings, fmt.Sprintf(
				"role %q can execute SECURITY DEFINER function %s (%s), but its name implies at most %s",
				roleName, functionName(p.Function), p.Level, ceiling,
			))
		}
	}

	return access, warnings, nil
}

// functionName returns fn's signature, schema-qualified.
func functionName(fn domain.SecurityDefinerFunction) string {
	prefix := fn.Object.Schema + "."
	if fn.Object.Schema == "" || strings.HasPrefix(fn.Signature, prefix) {
		return fn.Signature
	}
	return prefix + fn.Signature
}

// namingCeilingFor checks roleName (case-insensitively) against known
// naming conventions and returns the access level that name implies, if
// any convention matches.
func namingCeilingFor(roleName string) (domain.AccessLevel, bool) {
	words := strings.FieldsFunc(strings.ToLower(roleName), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	for _, nc := range namingCeilings {
		if containsWords(words, nc.words) {
			return nc.ceiling, true
		}
	}
	return "", false
}

// containsWords reports whether want appears in words as a consecutive run.
func containsWords(words, want []string) bool {
	for i := 0; i+len(want) <= len(words); i++ {
		match := true
		for j, w := range want {
			if words[i+j] != w {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
