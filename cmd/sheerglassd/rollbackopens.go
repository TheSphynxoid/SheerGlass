package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// rollbackOpensCheck says, before a rollback of rp restores its database,
// which services and routes a list closes now that the database it puts
// back would serve to everybody or more widely (opensOf: rollbackOpens), by
// name alone. It returns the refusal of the rollback: when there is any, or
// it can't be told, and accept (--accept-open) is false; and always when
// the look was stopped by hand (upgrade.ErrRollbackStopped). Nothing found, or a
// plan that puts no database back, says nothing and refuses nothing.
func rollbackOpensCheck(out io.Writer, rp *upgrade.RollbackPlan, accept bool, opensOf func() ([]api.Opening, error)) error {
	if !rp.Server || rp.Time.IsZero() {
		return nil
	}
	opens, err := opensOf()
	if errors.Is(err, upgrade.ErrRollbackStopped) {
		// The person called it off: no flag goes past that.
		fmt.Fprintln(out, "The look was stopped by hand. Nothing was changed.")
		return fmt.Errorf("refused: %w", err)
	}
	if err != nil {
		fmt.Fprintf(out, "Which services the rollback would open to everybody can't be told: %v.\n", err)
		if accept {
			fmt.Fprintln(out, "--accept-open: the rollback goes on all the same.")
			return nil
		}
		return fmt.Errorf("refused: which services the rollback would open can't be told (%v); "+
			"run it again with --accept-open to roll back all the same", err)
	}
	if len(opens) == 0 {
		return nil
	}
	fmt.Fprintf(out, "The database it puts back has no such list: the rollback serves to everybody, or more widely, %d %s that a list closes now, once the ingress node takes an assignment from the rolled-back server:\n",
		len(opens), plural(len(opens), "service", "services"))
	for _, o := range opens {
		fmt.Fprintln(out, openingLine(o))
	}
	if accept {
		fmt.Fprintln(out, "--accept-open: the rollback goes on all the same.")
		return nil
	}
	return fmt.Errorf("refused: the rollback would open %d %s that a list closes now (named above); "+
		"put a sign-in of the app's own in front of each, or run it again with --accept-open to roll back all the same",
		len(opens), plural(len(opens), "service", "services"))
}

// rollbackOpens is what rp's rollback opens: api.RollbackOpens over copies
// of the database now and of the one it puts back.
func rollbackOpens(u *upgrade.Upgrader, rp *upgrade.RollbackPlan) func() ([]api.Opening, error) {
	return func() ([]api.Opening, error) {
		var opens []api.Opening
		err := u.RollbackDatabases(context.Background(), rp, func(ctx context.Context, now, back *store.Store) error {
			var err error
			opens, err = api.RollbackOpens(ctx, now, back)
			return err
		})
		return opens, err
	}
}

// openingLine names o, every name quoted (they come from the database, which
// root doesn't trust to hold no control character), and what serves it after
// the rollback when that is another app, service or domain.
func openingLine(o api.Opening) string {
	line := fmt.Sprintf("  app %q of organisation %q: service %q on %q", o.App, o.Org, o.Service, o.Domain)
	if o.ThenOrg != o.Org || o.ThenApp != o.App || o.ThenService != o.Service || o.ThenDomain != o.Domain {
		line += fmt.Sprintf(", served after the rollback as app %q of organisation %q, service %q on %q", o.ThenApp, o.ThenOrg, o.ThenService, o.ThenDomain)
	}
	return line
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
