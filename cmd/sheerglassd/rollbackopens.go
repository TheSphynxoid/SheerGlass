package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"golang.org/x/mod/semver"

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
//
// Before that, for information: a server rolled back below v0.21.0 no
// longer serves app domains itself in direct mode; and the domains served now
// that the database it puts back serves nothing on (made or changed since),
// which stop being served.
func rollbackOpensCheck(out io.Writer, rp *upgrade.RollbackPlan, accept bool, lookOf func() (api.RollbackLook, error)) error {
	if rp.Server && semver.IsValid(rp.From) && semver.Compare(rp.From, "v0.21.0") < 0 {
		fmt.Fprintf(out, "Below v0.21.0 a box in direct mode no longer serves app domains itself: once the ingress node takes an assignment from the rolled-back server, each app domain is reached through the tunnel alone, as %s does it.\n", rp.From)
	}
	if !rp.Server || rp.Time.IsZero() {
		return nil
	}
	look, err := lookOf()
	opens := look.Opens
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
	if len(look.Stops) > 0 {
		fmt.Fprintf(out, "It stops serving %d %s, once the ingress node takes an assignment from the rolled-back server: the database it puts back serves nothing on %s (what was made or changed since the upgrade is lost with it):\n",
			len(look.Stops), plural(len(look.Stops), "domain", "domains"), plural(len(look.Stops), "it", "them"))
		for _, st := range look.Stops {
			fmt.Fprintf(out, "  app %q of organisation %q: service %q on %q\n", st.App, st.Org, st.Service, st.Domain)
		}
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

// rollbackOpens is what rp's rollback opens and stops serving:
// api.RollbackCompare over copies of the database now and of the one it
// puts back.
func rollbackOpens(u *upgrade.Upgrader, rp *upgrade.RollbackPlan) func() (api.RollbackLook, error) {
	return func() (api.RollbackLook, error) {
		var look api.RollbackLook
		err := u.RollbackDatabases(context.Background(), rp, func(ctx context.Context, now, back *store.Store) error {
			var err error
			look, err = api.RollbackCompare(ctx, now, back)
			return err
		})
		return look, err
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
