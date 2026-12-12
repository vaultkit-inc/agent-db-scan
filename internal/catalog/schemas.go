package catalog

import (
	"context"
	"fmt"

	"github.com/vaultkit-inc/agent-db-scan/internal/domain"
)

// SchemaReader reads schemas, their owners and their ACLs from pg_namespace.
type SchemaReader struct {
	exec Executor
}

// NewSchemaReader constructs a SchemaReader bound to exec.
func NewSchemaReader(exec Executor) *SchemaReader {
	return &SchemaReader{exec: exec}
}

// ListSchemas returns every schema. A NULL nspacl means the built-in
// default (owner only), which acldefault('n', ...) spells out.
func (s *SchemaReader) ListSchemas(ctx context.Context) ([]domain.Schema, error) {
	rows, err := s.exec.Query(ctx, `
    SELECT
        n.nspname,
        o.rolname,
        `+aclJSON("COALESCE(n.nspacl, acldefault('n', n.nspowner))")+`
    FROM pg_namespace n
    JOIN pg_roles o ON o.oid = n.nspowner
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var schemas []domain.Schema
	for rows.Next() {
		var name, owner string
		var aclJSONText []byte
		if err := rows.Scan(&name, &owner, &aclJSONText); err != nil {
			return nil, err
		}
		acl, err := decodeACL(aclJSONText)
		if err != nil {
			return nil, fmt.Errorf("parsing acl for schema %s: %w", name, err)
		}
		schemas = append(schemas, domain.Schema{Name: name, Owner: owner, ACL: acl})
	}
	return schemas, rows.Err()
}
