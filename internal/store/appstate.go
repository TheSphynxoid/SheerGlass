package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// An app's state (apps.state): what is being done to it as a whole.
const (
	// AppStateNone: nothing; the app is settled.
	AppStateNone = ""
	// AppRenaming: the app is being renamed in its organisation.
	AppRenaming = "renaming"
	// AppMoving: the app is being moved into another organisation.
	AppMoving = "moving"
)

// DataIdentity is the organisation and name an app's data was made under:
// its volume paths (<Org>/<Name>/<resource>), its postgres role and
// database, its backup tags. It is set once, when the app is made, and a
// rename or a move never changes it.
type DataIdentity struct{ Org, Name string }

// DBReaderApp is the vault's pseudo-app that keeps the passwords of the
// databases' read-only roles (postgres.ReaderApp): SheerGlass's own, which
// no secrets route reaches.
const DBReaderApp = "_dbread"

// DBReaderSecretPrefix begins the vault name, in DBReaderApp, of every
// password of a read-only role of the app whose data identity is id
// (postgres.ReaderSecret adds the resource's part): an app's removal and
// move find them by it. Lower case and dotted, it is no secret's name.
func DBReaderSecretPrefix(id DataIdentity) string {
	sum := sha256.Sum256([]byte(id.Org + "\x00" + id.Name))
	return "reader." + hex.EncodeToString(sum[:16]) + "."
}

// AppState is the handle's app app's state (AppStateNone, AppRenaming or
// AppMoving) and since when; ErrNotFound for an app that does not exist or
// is outside the handle's apps. since is zero for AppStateNone.
func (sc *Scoped) AppState(ctx context.Context, app string) (state string, since time.Time, err error) {
	var at int64
	err = sc.Q().QueryRowContext(ctx, `SELECT state, state_at FROM apps
		WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND name=@name`,
		sql.Named("name", app)).Scan(&state, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return "", time.Time{}, fmt.Errorf("store: app %s: %w", app, ErrNotFound)
	}
	if err != nil {
		return "", time.Time{}, err
	}
	if at != 0 {
		since = fromTS(at)
	}
	return state, since, nil
}

// SetAppState sets the handle's app app's state, since at (AppStateNone
// clears it, and its time). The app must exist (ErrNotFound) and be within
// the handle's apps.
func (sc *Scoped) SetAppState(ctx context.Context, app, state string, at time.Time) error {
	if state != AppStateNone && state != AppRenaming && state != AppMoving {
		return fmt.Errorf("store: app state %q is none of %q, %s, %s", state, AppStateNone, AppRenaming, AppMoving)
	}
	if state != AppStateNone && at.IsZero() {
		return fmt.Errorf("store: app state %s needs the time it was set", state)
	}
	if err := sc.checkApp(ctx, app); err != nil {
		return err
	}
	var stamp int64
	if state != AppStateNone {
		stamp = ts(at)
	}
	res, err := sc.Q().ExecContext(ctx, `UPDATE apps SET state=@state, state_at=@at
		WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND name=@name`,
		sql.Named("state", state), sql.Named("at", stamp), sql.Named("name", app))
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("store: app %s: %w", app, ErrNotFound)
	}
	return nil
}

// Busy is the work in flight on an app, which a rename or a move waits
// for: its deployments not yet finished, its runs queued or running, its
// imports and on-demand backup requests not yet answered (made since the
// time AppBusy is given: older ones expired, and no node takes them), and
// whether a prefix rename of its containers is pending (a container's
// next_name, or the app's rename_gen).
type Busy struct {
	Deployments, Runs, Imports, BackupRequests int
	PrefixRename                               bool
}

// Any reports whether any work is in flight.
func (b Busy) Any() bool {
	return b.Deployments > 0 || b.Runs > 0 || b.Imports > 0 || b.BackupRequests > 0 || b.PrefixRename
}

// AppBusy is the work in flight on the handle's app app (see Busy):
// imports and backup requests made before since are not counted.
// ErrNotFound for an app that does not exist or is outside the handle's
// apps.
func (sc *Scoped) AppBusy(ctx context.Context, app string, since time.Time) (Busy, error) {
	var b Busy
	id, err := sc.AppIDByName(ctx, app)
	if errors.Is(err, ErrNotFound) {
		return b, fmt.Errorf("store: app %s: %w", app, ErrNotFound)
	}
	if err != nil {
		return b, err
	}
	var objs, gen int64
	err = sc.Q().QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM deployments
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND state='running'),
		(SELECT COUNT(*) FROM runs
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND state IN ('queued','running')),
		(SELECT COUNT(*) FROM imports
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND done_at=0 AND created_at>@since),
		(SELECT COUNT(*) FROM backup_requests
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND done_at=0 AND created_at>@since),
		(SELECT COUNT(*) FROM objects
			WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND app_id=@id AND next_name<>''),
		(SELECT rename_gen FROM apps
			WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND id=@id)`,
		sql.Named("app", app), sql.Named("id", id), sql.Named("since", since.UnixNano())).
		Scan(&b.Deployments, &b.Runs, &b.Imports, &b.BackupRequests, &objs, &gen)
	if err != nil {
		return Busy{}, err
	}
	b.PrefixRename = objs > 0 || gen != 0
	return b, nil
}

// AppsInState lists the names of the handle's apps whose state is not
// AppStateNone, sorted.
func (sc *Scoped) AppsInState(ctx context.Context) ([]string, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT name FROM apps
		WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND state<>''
		ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// AppData is the handle's app app's data identity; ErrNotFound for an app
// that does not exist or is outside the handle's apps.
func (sc *Scoped) AppData(ctx context.Context, app string) (DataIdentity, error) {
	var d DataIdentity
	err := sc.Q().QueryRowContext(ctx, `SELECT data_org, data_name FROM apps
		WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND name=@name`,
		sql.Named("name", app)).Scan(&d.Org, &d.Name)
	if errors.Is(err, sql.ErrNoRows) {
		return DataIdentity{}, fmt.Errorf("store: app %s: %w", app, ErrNotFound)
	}
	return d, err
}

// AppByDataName is the current name of the handle's app whose data name is
// dataName; ErrNotFound if there is none, or it is outside the handle's
// apps.
func (sc *Scoped) AppByDataName(ctx context.Context, dataName string) (string, error) {
	var name string
	err := sc.Q().QueryRowContext(ctx, `SELECT name FROM apps
		WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND data_name=@data_name`,
		sql.Named("data_name", dataName)).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("store: app by data name: %w", ErrNotFound)
	}
	return name, err
}

// AppDataNames maps the data name of each app of org, one of the
// organisations the handle's node is granted to (else ErrOutOfScope), to
// the app's current name. A node's backup jobs and requests name an app by
// its data name; its results are filed under the app's current name.
func (nc *NodeScoped) AppDataNames(ctx context.Context, org string) (map[string]string, error) {
	if err := nc.checkOrg(ctx, org); err != nil {
		return nil, err
	}
	// Apps are no node's: the statement names its node only as the node
	// handle's statements must.
	rows, err := nc.Q().QueryContext(ctx, `SELECT name, data_name FROM apps
		WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND org_id=@org AND @sg_node<>''`,
		sql.Named("org", org))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name, data string
		if err := rows.Scan(&name, &data); err != nil {
			return nil, err
		}
		out[data] = name
	}
	return out, rows.Err()
}

// dataNameHeld reports whether an app holds name as its data name in org,
// or holds org and name as its data path (an app whose data was made in
// org and that was moved away since), in any organisation. It reads only
// whether one does: a new app of org called name takes another data name.
func (s *Store) dataNameHeld(ctx context.Context, org, name string) (bool, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM apps
		WHERE data_name=? AND (org_id=? OR data_org=?)`, name, org, org).Scan(&n)
	return n > 0, err
}
