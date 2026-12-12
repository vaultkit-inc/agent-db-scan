// Package scan is the top-level orchestrator: it wires the connection
// manager, catalog readers, role graph, resolver, and classifier together
// into a single Scan call.
package scan

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/vaultkit-inc/agent-db-scan/internal/catalog"
	"github.com/vaultkit-inc/agent-db-scan/internal/classify"
	"github.com/vaultkit-inc/agent-db-scan/internal/conn"
	"github.com/vaultkit-inc/agent-db-scan/internal/domain"
	"github.com/vaultkit-inc/agent-db-scan/internal/privileges"
	"github.com/vaultkit-inc/agent-db-scan/internal/roles"
)

// Options configures a scan.
type Options struct {
	SchemaFilter         string
	StatementTimeout     time.Duration
	IncludeSystemSchemas bool
}

// Scan opens dsn, introspects it under a single read-only transaction, and
// returns the resulting Report.
func Scan(ctx context.Context, dsn string, opts Options) (rep *domain.Report, err error) {
	var connOpts []conn.Option
	if opts.StatementTimeout > 0 {
		connOpts = append(connOpts, conn.WithStatementTimeout(opts.StatementTimeout))
	}

	mgr, err := conn.Open(ctx, dsn, connOpts...)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := mgr.Close(ctx); cerr != nil && err == nil {
			err = cerr
		}
	}()

	scannedAt := time.Now().UTC()

	login, err := mgr.CurrentUser(ctx)
	if err != nil {
		return nil, err
	}

	var (
		allRoles    []domain.Role
		objects     []domain.DBObject
		defaultACLs []catalog.DefaultACLEntry
		rlsInfo     []domain.RLSInfo
		sdFunctions []domain.SecurityDefinerFunction
		schemas     []domain.Schema
	)

	err = mgr.Query(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var qerr error

		allRoles, qerr = catalog.NewRoleReader(tx).ListRoles(ctx)
		if qerr != nil {
			return qerr
		}

		objects, qerr = catalog.NewObjectReader(tx).ListObjects(ctx, opts.SchemaFilter, opts.IncludeSystemSchemas)
		if qerr != nil {
			return qerr
		}

		defaultACLs, qerr = catalog.NewDefaultACLReader(tx).ListDefaultACLs(ctx, opts.SchemaFilter)
		if qerr != nil {
			return qerr
		}

		rlsInfo, qerr = catalog.NewRLSReader(tx).ListRLS(ctx)
		if qerr != nil {
			return qerr
		}

		sdFunctions, qerr = catalog.NewFunctionReader(tx).
			ListSecurityDefinerFunctions(ctx, opts.SchemaFilter, opts.IncludeSystemSchemas)
		if qerr != nil {
			return qerr
		}

		schemas, qerr = catalog.NewSchemaReader(tx).ListSchemas(ctx)
		return qerr
	})
	if err != nil {
		return nil, err
	}

	graph := roles.BuildGraph(allRoles)
	effectiveRoles, err := graph.Resolve(login)
	if err != nil {
		return nil, err
	}

	setRoles, err := graph.SetRoles(login)
	if err != nil {
		return nil, err
	}

	// A SECURITY DEFINER function runs with its owner's own effective
	// privileges: what the owner inherits, never SET ROLE (refused inside
	// such a function) and never SUPERUSER through membership (not
	// inherited). Membership in a superuser role is still worth a note.
	ownerRoles := make(map[string][]string)
	for i := range sdFunctions {
		fn := &sdFunctions[i]
		owner := fn.Object.Owner
		if _, done := ownerRoles[owner]; !done {
			roles, rerr := graph.Resolve(owner)
			if rerr != nil {
				roles = []string{owner}
			}
			ownerRoles[owner] = roles
		}
		if fn.OwnerSuperuser {
			continue
		}
		if via, ok := graph.SuperuserAncestor(owner); ok {
			fn.OwnerSuperuserVia = via
		}
	}

	superuserVia, isSuperuser := graph.SuperuserVia(login)
	if superuserVia == login {
		superuserVia = ""
	}

	input := privileges.Input{
		Login:                    login,
		IsSuperuser:              isSuperuser,
		SuperuserVia:             superuserVia,
		EffectiveRoles:           effectiveRoles,
		SetRoles:                 setRoles,
		Objects:                  objects,
		DefaultACLs:              defaultACLs,
		RLS:                      rlsInfo,
		SecurityDefinerFunctions: sdFunctions,
		Schemas:                  schemas,
		OwnerEffectiveRoles:      ownerRoles,
	}

	resolver := privileges.NewResolver()

	access, err := resolver.Resolve(ctx, input)
	if err != nil {
		return nil, err
	}

	futureAccess, err := resolver.ResolveFuture(ctx, input)
	if err != nil {
		return nil, err
	}

	indirectWritePaths, err := resolver.ResolveIndirectWritePaths(ctx, input)
	if err != nil {
		return nil, err
	}

	access, warnings, err := classify.NewClassifier().Classify(access, indirectWritePaths, login)
	if err != nil {
		return nil, err
	}

	predefinedRoles := resolver.ResolvePredefinedRoles(input)
	warnings = append(warnings, privileges.PredefinedRoleWarnings(login, predefinedRoles)...)

	return &domain.Report{
		Login:              login,
		ScannedAt:          scannedAt,
		Superuser:          isSuperuser,
		SuperuserVia:       superuserVia,
		Access:             access,
		FutureAccess:       futureAccess,
		IndirectWritePaths: indirectWritePaths,
		PredefinedRoles:    predefinedRoles,
		SetRoles:           setRoles,
		Warnings:           warnings,
	}, nil
}
