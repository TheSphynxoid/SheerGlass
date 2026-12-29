package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Removing an app that was never deployed. What keeps its rows under an
// app's name or id is known already: rehomeNameHeld (rehome.go) and
// DropAppAccess (drops.go). Of those, a never deployed app can hold only
// removedByName; a row in any of the others says that something of the app
// was made or ran, and refuses the removal, so a table that a later release
// adds to rehomeByName refuses too. The rest is in removeOtherwise
// (TestRemoveAppClassifiesEveryTable wants every table in one of the three).

// ErrAppDeployed refuses to remove an app something was made for, or ran.
var ErrAppDeployed = errors.New("store: the app was deployed")

// removedByName are the tables, by the app's name, whose rows go with it.
var removedByName = []string{"overrides", knownCommands}

// deployedByName are the tables, by the app's name, that hold rows only of
// an app that was deployed: a row in one refuses the removal.
func deployedByName() []string {
	return slices.DeleteFunc(slices.Clone(rehomeNameHeld), func(table string) bool {
		return table == "secrets" || slices.Contains(removedByName, table)
	})
}

// removeOtherwise says what a removal does with every other table.
var removeOtherwise = map[string]string{
	"apps":    "the app's own row, deleted last",
	"objects": "a recorded Docker object refuses the removal",
	"secrets": "deleted by the caller, through the vault; one left refuses the removal. The passwords of its databases' read-only roles (DBReaderApp, by its data identity), SheerGlass's own, are deleted",
	"audit":   "kept: the log stays, under the id of an app that is gone",

	"role_bindings":  "DropAppAccess, before; one left refuses the removal",
	"api_tokens":     "DropAppAccess, before; one left refuses the removal",
	"agent_grants":   "DropAppAccess, before; one left refuses the removal",
	"invites":        "DropAppAccess, before; one left refuses the removal",
	"oauth_codes":    "DropAppAccess, before",
	"approval_holds": "DropAppAccess expires those that wait; a decided one is a record, and its id is no app's",

	"notify_events":     "deleted",
	"notify_inbox":      "deleted",
	"notify_deliveries": "those of the app's events are deleted",
	"notify_mutes":      "those of the app are deleted",
	"notify_rules":      "a rule on the app alone is deleted (an empty list means every app); one on others too loses the app",
	"notify_state":      "keys that name the app's id are deleted",

	"volume_usage":     "by a recorded volume's name: without objects there is none",
	"data_keys":        "the organisation's (its vault and records keys) and the box's",
	"audit_heads":      "the organisation's: the head of its audit log, which keeps the app's entries",
	"settings":         "the organisation's",
	"members":          "the organisation's; the caller removes those DropAppAccess leaves with no role",
	"roles":            "the organisation's",
	"role_permissions": "the organisation's",
	"host_assignments": "the organisation's",
	"notify_channels":  "the organisation's",
}

// AppRecords is what is kept of an app, beside its secrets and the access
// to it (AppAccess): Deployed names the tables that say it was deployed;
// the others are what RemoveApp takes with it.
type AppRecords struct {
	ID       string
	Deployed []string
	// Overrides are the paths of its dashboard overrides, OverridesAt when
	// each was last set, the oldest first.
	Overrides   []string
	OverridesAt []time.Time
	// RulesRemoved are the notification rules on this app alone,
	// RulesNarrowed those that name other apps too, by name.
	RulesRemoved, RulesNarrowed []string
	Mutes                       int
}

// AppRecords reads what is kept of the handle's app called app. It needs a
// handle on every app of the organisation, as a notification rule is the
// organisation's. ErrNotFound for an app that isn't there.
func (sc *Scoped) AppRecords(ctx context.Context, app string) (AppRecords, error) {
	if sc.scope.org == "" || !sc.scope.apps.All {
		return AppRecords{}, fmt.Errorf("%w: an app's records are read through a handle on every app", ErrOutOfScope)
	}
	var r AppRecords
	var err error
	if strings.HasPrefix(app, "_") {
		return r, ErrNotFound
	}
	if r.ID, err = sc.AppIDByName(ctx, app); err != nil {
		return AppRecords{}, err
	}
	count := func(table, where string) (int, error) {
		var n int
		err := sc.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE org_id=@sg_org AND `+where,
			sql.Named("app", app), sql.Named("id", r.ID)).Scan(&n)
		if err != nil {
			return 0, fmt.Errorf("store: app records: %s: %w", table, err)
		}
		return n, nil
	}
	for _, table := range deployedByName() {
		n, err := count(table, AppPredicate("app")+` AND app=@app`)
		if err != nil {
			return AppRecords{}, err
		}
		if n > 0 {
			r.Deployed = append(r.Deployed, table)
		}
	}
	n, err := count("objects", AppIDPredicate("app_id")+` AND app_id=@id`)
	if err != nil {
		return AppRecords{}, err
	}
	if n > 0 {
		r.Deployed = append(r.Deployed, "objects")
	}
	// The paths alone: a value is not needed, whatever became of it.
	if err := sc.overridePaths(ctx, app, &r); err != nil {
		return AppRecords{}, fmt.Errorf("store: app records: overrides: %w", err)
	}
	rules, err := sc.NotifyRules(ctx)
	if err != nil {
		return AppRecords{}, err
	}
	for _, rule := range rules {
		switch {
		case !slices.Contains(rule.Apps, r.ID):
		case len(withoutApp(rule.Apps, r.ID)) == 0:
			r.RulesRemoved = append(r.RulesRemoved, rule.Name)
		default:
			r.RulesNarrowed = append(r.RulesNarrowed, rule.Name)
		}
	}
	if r.Mutes, err = count("notify_mutes", `app_id=@id`); err != nil {
		return AppRecords{}, err
	}
	return r, nil
}

// overridePaths reads into r the paths of app's overrides and their times.
func (sc *Scoped) overridePaths(ctx context.Context, app string, r *AppRecords) error {
	rows, err := sc.Q().QueryContext(ctx, `SELECT path, at FROM overrides WHERE org_id=@sg_org AND `+AppPredicate("app")+` AND app=@app ORDER BY at, path`,
		sql.Named("app", app))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var path string
		var at int64
		if err := rows.Scan(&path, &at); err != nil {
			return err
		}
		r.Overrides, r.OverridesAt = append(r.Overrides, path), append(r.OverridesAt, fromTS(at))
	}
	return rows.Err()
}

// withoutApp is ids without id.
func withoutApp(ids []string, id string) []string {
	return slices.DeleteFunc(slices.Clone(ids), func(x string) bool { return x == id })
}

// RemoveApp removes the handle's app called app, which was never deployed,
// and what is kept under its name or id but the audit log, and returns
// what went. It joins the caller's transaction, and needs a handle on
// every app of the organisation.
//
// The passwords of its databases' read-only roles (DBReaderApp), which only
// a query of a deployed app makes, go with it.
//
// Refused, with nothing written: an app with a record of a deployment
// (ErrAppDeployed); one that still has secrets or access, which the caller
// takes away first (the vault, DropAppAccess). An app that isn't there is
// ErrNotFound.
func (sc *Scoped) RemoveApp(ctx context.Context, app string) (AppRecords, error) {
	var r AppRecords
	err := sc.Tx(ctx, func(tx *Scoped) error {
		var err error
		if r, err = tx.AppRecords(ctx, app); err != nil {
			return err
		}
		if len(r.Deployed) > 0 {
			return fmt.Errorf("%w: it has records in %s", ErrAppDeployed, strings.Join(r.Deployed, ", "))
		}
		var secrets int
		if err := tx.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM secrets WHERE org_id=@sg_org AND `+AppPredicate("app")+` AND app=@app`,
			sql.Named("app", app)).Scan(&secrets); err != nil {
			return err
		}
		if secrets > 0 {
			return fmt.Errorf("store: remove app: %d secrets are left", secrets)
		}
		d, err := tx.appAccess(ctx, r.ID)
		if err != nil {
			return err
		}
		if len(d.Bindings)+len(d.Tokens)+len(d.Grants)+len(d.Invites)+d.Holds > 0 {
			return errors.New("store: remove app: access to it is left")
		}
		exec := func(table, where string) error {
			if _, err := tx.Q().ExecContext(ctx, `DELETE FROM `+table+` WHERE org_id=@sg_org AND `+where,
				sql.Named("app", app), sql.Named("id", r.ID)); err != nil {
				return fmt.Errorf("store: remove app: %s: %w", table, err)
			}
			return nil
		}
		for _, table := range removedByName {
			if err := exec(table, AppPredicate("app")+` AND app=@app`); err != nil {
				return err
			}
		}
		// The passwords of its databases' read-only roles: SheerGlass's own,
		// in a pseudo-app, by its data identity.
		data, err := tx.AppData(ctx, app)
		if err != nil {
			return err
		}
		prefix := DBReaderSecretPrefix(data)
		if _, err := tx.Q().ExecContext(ctx, `DELETE FROM secrets WHERE org_id=@sg_org AND `+AppPredicate("app")+` AND app=@reader
			AND substr(name, 1, @n)=@prefix`, sql.Named("reader", DBReaderApp), sql.Named("n", len(prefix)), sql.Named("prefix", prefix)); err != nil {
			return fmt.Errorf("store: remove app: the read-only roles' passwords: %w", err)
		}
		rules, err := tx.NotifyRules(ctx)
		if err != nil {
			return err
		}
		for _, rule := range rules {
			if !slices.Contains(rule.Apps, r.ID) {
				continue
			}
			if rule.Apps = withoutApp(rule.Apps, r.ID); len(rule.Apps) == 0 {
				err = tx.DeleteNotifyRule(ctx, rule.ID)
			} else {
				err = tx.PutNotifyRule(ctx, rule)
			}
			if err != nil {
				return err
			}
		}
		// The deliveries first: they are found through the events.
		for _, d := range [][2]string{
			{"notify_deliveries", `event_id IN (SELECT e.id FROM notify_events e WHERE e.org_id=@sg_org AND ` + AppIDPredicate("e.app_id") + ` AND e.app_id=@id)`},
			{"notify_inbox", AppIDPredicate("app_id") + ` AND app_id=@id`},
			{"notify_events", AppIDPredicate("app_id") + ` AND app_id=@id`},
			{"notify_mutes", `app_id=@id`},
			{"notify_state", `instr(key, '/'||@id||'/')>0`},
			{"apps", AppIDPredicate("id") + ` AND id=@id`},
		} {
			if err := exec(d[0], d[1]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return AppRecords{}, err
	}
	return r, nil
}
