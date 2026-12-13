package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// ErrAppExists refuses a rename or a move onto a name the target
// organisation already uses.
var ErrAppExists = errors.New("store: an app of that name already exists in the organisation")

// ErrDataNameTaken refuses a move into an organisation where another app
// already holds the moving app's data name.
var ErrDataNameTaken = errors.New("store: an app of the organisation already holds that data name")

// Rehomed is what RehomeApp changed: the app's id, and the rows it changed
// in each table it touches (0 where none).
type Rehomed struct {
	AppID string
	Rows  map[string]int
}

// rehomeByName are the app-owned tables, by the app's name, whose rows
// follow the app to its new organisation and name. The vault's secrets
// (re-encrypted, a later step), the audit log, the backup runs and
// requests (which stay where they were made) and access (bindings, tokens,
// grants: revoked by the caller) are not among them.
var rehomeByName = []string{
	"specs", "overrides", "deployments", "app_fragments", "imports", "runs", "job_state", "approved_commands",
}

// RehomeApp moves the app called app from from's organisation to to's,
// as newName. to may be on from's organisation: that is a rename. It runs
// in the one transaction both handles are bound to (from.In(tx) and
// to.In(tx) of one Tx's store; anything else is an error), and both
// handles reach every app of their organisation. The caller checks the
// actor in both organisations, and the app's state.
//
// The apps row takes the new organisation and name, and names=final; its
// id and its data identity (data_org, data_name) are kept. The app's rows
// in rehomeByName take the new organisation and name. objects keep every
// column but org_id (name, ref, app_id are kept), and volume_usage moves
// the measured use of the app's recorded volumes. Nothing else is touched.
//
// Refused, changing nothing: newName already used in to's organisation, by
// an app or by rows a rehomed table holds under it (ErrAppExists, the app's
// own name in its own organisation included); another app of to's
// organisation holds this app's data name (ErrDataNameTaken). An app that
// is not from's is ErrNotFound.
//
// The UPDATEs assign org_id and the app column, which a handle refuses
// (Scoped.Q); this function is the store's one exception for them
// (storeExceptions), reached only with two all-apps handles in one
// transaction.
func RehomeApp(ctx context.Context, from, to *Scoped, app, newName string) (Rehomed, error) {
	if from == nil || to == nil || from.scope.org == "" || to.scope.org == "" {
		return Rehomed{}, fmt.Errorf("%w: a rehome needs two handles on organisations", ErrOutOfScope)
	}
	if !from.scope.apps.All || !to.scope.apps.All {
		return Rehomed{}, fmt.Errorf("%w: a rehome needs handles on every app of both organisations", ErrOutOfScope)
	}
	if !from.st.tx || !to.st.tx || from.st.q != to.st.q {
		return Rehomed{}, errors.New("store: rehome app: both handles must be bound to one transaction (Scoped.In)")
	}
	if app == "" || newName == "" {
		return Rehomed{}, errors.New("store: rehome app: an app needs a name")
	}
	if strings.HasPrefix(app, "_") || strings.HasPrefix(newName, "_") {
		return Rehomed{}, fmt.Errorf("%w: a pseudo-app is not an app", ErrOutOfScope)
	}
	q := from.st.q
	src, dst := from.scope.org, to.scope.org

	var id, dataName string
	err := q.QueryRowContext(ctx, `SELECT id, data_name FROM apps WHERE org_id=? AND name=?`, src, app).Scan(&id, &dataName)
	if errors.Is(err, sql.ErrNoRows) {
		return Rehomed{}, fmt.Errorf("store: rehome app: %w", ErrNotFound)
	}
	if err != nil {
		return Rehomed{}, fmt.Errorf("store: rehome app: %w", err)
	}

	// Refusals first: nothing is written before every one is checked.
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM apps WHERE org_id=? AND name=?`, dst, newName).Scan(&n); err != nil {
		return Rehomed{}, fmt.Errorf("store: rehome app: %w", err)
	}
	if n > 0 {
		return Rehomed{}, ErrAppExists
	}
	for _, table := range rehomeByName {
		// Rows left under the name with no app would be merged into this
		// app (or clash on a key): the name is not free.
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE org_id=? AND app=?`, dst, newName).Scan(&n); err != nil {
			return Rehomed{}, fmt.Errorf("store: rehome app: %w", err)
		}
		if n > 0 {
			return Rehomed{}, ErrAppExists
		}
	}
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM apps WHERE org_id=? AND data_name=? AND id<>?`,
		dst, dataName, id).Scan(&n); err != nil {
		return Rehomed{}, fmt.Errorf("store: rehome app: %w", err)
	}
	if n > 0 {
		return Rehomed{}, ErrDataNameTaken
	}

	out := Rehomed{AppID: id, Rows: map[string]int{}}
	exec := func(table, stmt string, args ...any) error {
		res, err := q.ExecContext(ctx, stmt, args...)
		if err != nil {
			return fmt.Errorf("store: rehome app: %s: %w", table, err)
		}
		k, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("store: rehome app: %s: %w", table, err)
		}
		out.Rows[table] = int(k)
		return nil
	}
	if err := exec("apps", `UPDATE apps SET org_id=?, name=?, names=? WHERE id=? AND org_id=? AND name=?`,
		dst, newName, NamesFinal, id, src, app); err != nil {
		return Rehomed{}, err
	}
	for _, table := range rehomeByName {
		if err := exec(table, `UPDATE `+table+` SET org_id=?, app=? WHERE org_id=? AND app=?`, dst, newName, src, app); err != nil {
			return Rehomed{}, err
		}
	}
	out.Rows["objects"], out.Rows["volume_usage"] = 0, 0
	if dst != src {
		// The measured use of the app's volumes, by their recorded names (a
		// name is one object's box-wide). OR REPLACE: a row the target has
		// for the same volume on the same node is a measurement of this
		// very volume, and is superseded.
		if err := exec("volume_usage", `UPDATE OR REPLACE volume_usage SET org_id=? WHERE org_id=? AND name IN (
				SELECT name FROM objects WHERE org_id=? AND app_id=? AND kind='volume')`, dst, src, src, id); err != nil {
			return Rehomed{}, err
		}
		if err := exec("objects", `UPDATE objects SET org_id=? WHERE org_id=? AND app_id=?`, dst, src, id); err != nil {
			return Rehomed{}, err
		}
	}
	return out, nil
}
