package catalog

import (
	"context"
	"fmt"

	"github.com/vaultkit-inc/agent-db-scan/internal/domain"
)

// ObjectReader reads relations (tables, views, sequences, functions) from
// pg_class / pg_namespace, including their ACLs.
type ObjectReader struct {
	exec Executor
}

// NewObjectReader constructs an ObjectReader bound to exec.
func NewObjectReader(exec Executor) *ObjectReader {
	return &ObjectReader{exec: exec}
}

// relkindToKind maps pg_class.relkind to domain.ObjectKind. Functions live
// in pg_proc, not pg_class, so they're deliberately not covered here — a
// KindFunction object would need its own reader against pg_proc.
var relkindToKind = map[string]domain.ObjectKind{
	"r": domain.KindTable,
	"p": domain.KindPartitionedTable,
	"v": domain.KindView,
	"m": domain.KindMaterializedView,
	"S": domain.KindSequence,
	"f": domain.KindForeignTable,
}

// ListObjects returns every table/view/materialized view/sequence/foreign
// table visible to the current connection, optionally filtered to a single
// schema (pass "" for no filter). ACL is read from relacl with aclexplode()
// (see aclJSON). A NULL relacl yields an empty ACL: that's the owner-only
// default, and ownership is resolved separately.
//
// System schemas (pg_catalog, information_schema, pg_toast*, pg_temp*) are
// excluded by default, since Postgres grants PUBLIC read on nearly all of
// them and they bury real findings. They are included when includeSystem is
// true, or when schemaFilter explicitly names one.
func (o *ObjectReader) ListObjects(ctx context.Context, schemaFilter string, includeSystem bool) ([]domain.DBObject, error) {
	rows, err := o.exec.Query(ctx, `
    SELECT
        n.nspname,
        c.relname,
        c.relkind::text,
        o.rolname,
        `+aclJSON("c.relacl")+`,
        c.relrowsecurity,
        c.relforcerowsecurity
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_roles o     ON o.oid = c.relowner
    WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
      AND ($1 = '' OR n.nspname = $1)
      AND (
        $1 <> ''
        OR $2 = true
        OR (
          n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_toast%'
          AND n.nspname NOT LIKE 'pg_temp%'
        )
      )
	`, schemaFilter, includeSystem)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var objects []domain.DBObject
	for rows.Next() {
		var (
			schema, name, relkind, owner string
			aclJSONText                  []byte
			rlsEnabled, rlsForced        bool
		)
		if err := rows.Scan(&schema, &name, &relkind, &owner, &aclJSONText, &rlsEnabled, &rlsForced); err != nil {
			return nil, err
		}

		kind, ok := relkindToKind[relkind]
		if !ok {
			continue // shouldn't happen given the WHERE clause, but skip rather than fail
		}

		acl, err := decodeACL(aclJSONText)
		if err != nil {
			return nil, fmt.Errorf("parsing acl for %s.%s: %w", schema, name, err)
		}

		objects = append(objects, domain.DBObject{
			Schema:     schema,
			Name:       name,
			Kind:       kind,
			Owner:      owner,
			ACL:        acl,
			RLSEnabled: rlsEnabled,
			RLSForced:  rlsForced,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return objects, nil
}
