package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
)

// ErrAppExists refuses a rename or a move onto a name the target
// organisation already uses.
var ErrAppExists = errors.New("store: an app of that name already exists in the organisation")

// RowsStaleRequests is Rehomed.Rows' key for the stale backup requests
// deleted (backup_requests counts those that followed the app).
const RowsStaleRequests = "backup_requests:stale"

// RowsDroppedCommands is Rehomed.Rows' key for the app's known commands
// (approved_commands) a move deleted (approved_commands counts those that
// followed a rename).
const RowsDroppedCommands = "approved_commands:dropped"

// knownCommands is the table of the commands a person ran on an app
// (approved_commands), which let that person's agent run them again
// without a hold. They follow a rename, inside one organisation; a move
// deletes them, so the source organisation's history never decides a
// hold in the target.
const knownCommands = "approved_commands"

// ErrRequestInFlight refuses a rename or a move while a backup request of
// the app may still be answered (unanswered, and younger than the cut-off
// the caller gives): its result would be filed under the old name.
var ErrRequestInFlight = errors.New("store: a backup request of the app is in flight")

// ErrDataNameTaken refuses a move into an organisation where another app
// already holds the moving app's data name.
var ErrDataNameTaken = errors.New("store: an app of the organisation already holds that data name")

// Rehomed is what RehomeApp changed: the app's id, and the rows it changed
// in each table it touches (0 where none), with the stale backup requests
// it deleted under RowsStaleRequests; and the names of the secrets that
// followed the app, sorted.
type Rehomed struct {
	AppID   string
	Rows    map[string]int
	Secrets []string
}

// SecretsRehomer moves an app's secrets after its rows: secrets.Vault, which
// re-encrypts each for its new organisation and name. RehomeApp calls it
// with its own two handles, once the app's rows are at their new home, and
// checks what it did; a caller cannot move the rows without the secrets.
type SecretsRehomer interface {
	// Rehome moves every secret of from's app to to's newName (none left
	// under the old organisation and name) and returns their names.
	Rehome(ctx context.Context, from, to *Scoped, app, newName string) ([]string, error)
}

// rehomeByName are the app-owned tables, by the app's name, whose rows
// follow the app to its new organisation and name as they are. The backup
// runs follow it too, renumbered on a move (rehomeRuns), and so do its
// secrets, re-encrypted by the SecretsRehomer RehomeApp is given, and its
// known commands on a rename (knownCommands). The audit log (by the app's
// id) and access (bindings, tokens, grants: revoked by the caller) are not
// among them.
var rehomeByName = []string{
	"specs", "overrides", "deployments", "app_fragments", "imports", "runs", "job_state",
	"backup_requests",
}

// rehomeNameHeld are the tables whose rows under a name, with no app of
// that name, keep the name from being free: the rehomed ones, the known
// commands, and the vault's secrets, which RehomeApp's SecretsRehomer moves.
var rehomeNameHeld = append(slices.Clone(rehomeByName), knownCommands, "backup_runs", "secrets")

// RehomeApp moves the app called app from from's organisation to to's,
// as newName. to may be on from's organisation: that is a rename. It runs
// in the one transaction both handles are bound to (from.In(tx) and
// to.In(tx) of one Tx's store; anything else is an error), and both
// handles reach every app of their organisation. The caller checks the
// actor in both organisations, and the app's state.
//
// The apps row takes the new organisation and name, and names=final; its
// id and its data identity (data_org, data_name) are kept. The app's rows
// in rehomeByName take the new organisation and name. Its known commands
// (knownCommands) take the new name on a rename and are deleted on a move:
// a person's commands known in the source never let their agent skip a
// hold in the target. objects keep every
// column but org_id (name, ref, app_id are kept), and volume_usage moves
// the measured use of the app's recorded volumes.
//
// Backup history follows the app. Its backup runs take the new name; on a
// move they take the new organisation too, numbered after the target's
// own runs, and a run from before the move records the source as its
// repo_org: its snapshot is in the source organisation's repository, and
// is never restored from the target's. Its unanswered backup requests made
// at or before staleBefore (which no node is offered any more) are
// deleted; its answered ones follow it.
//
// Its secrets follow it last: secrets moves them (secrets.Vault, which
// re-encrypts each for the target), through from and to, once every row
// above is at the new home. RehomeApp then checks that none is left under
// the old organisation and name and that as many are under the new one as
// there were. Any failure after the first write (a secret that does not
// decrypt, say) rolls back everything RehomeApp and secrets wrote, to a
// savepoint, before the error is returned: the rows never move without
// the secrets, nor the secrets without the rows, even if the caller then
// commits. Nothing else is touched.
//
// Refused, changing nothing: newName already used in to's organisation, by
// an app or by rows left under it (rehomeNameHeld; ErrAppExists, the app's
// own name in its own organisation included); another app of to's
// organisation holds this app's data name (ErrDataNameTaken); an
// unanswered backup request of the app made after staleBefore
// (ErrRequestInFlight); a zero staleBefore; a nil secrets. An app that is
// not from's is ErrNotFound.
//
// The UPDATEs assign org_id and the app column, which a handle refuses
// (Scoped.Q); this function is the store's one exception for them
// (storeExceptions), reached only with two all-apps handles in one
// transaction.
func RehomeApp(ctx context.Context, from, to *Scoped, app, newName string, staleBefore time.Time, secrets SecretsRehomer) (Rehomed, error) {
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
	if staleBefore.IsZero() {
		return Rehomed{}, errors.New("store: rehome app: the cut-off for stale backup requests is not set")
	}
	if secrets == nil {
		return Rehomed{}, errors.New("store: rehome app: nothing to move the app's secrets (secrets.Vault)")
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
	for _, table := range rehomeNameHeld {
		// Rows left under the name with no app would be merged into this
		// app (or clash on a key): the name is not free.
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE org_id=? AND app=?`, dst, newName).Scan(&n); err != nil {
			return Rehomed{}, fmt.Errorf("store: rehome app: %w", err)
		}
		if n > 0 {
			return Rehomed{}, ErrAppExists
		}
	}
	// The data name is held in dst by an app there, and by an app made in
	// dst and moved away since (its snapshots in dst's repositories carry
	// the tags org=dst,app=<data name>): dataNameHeld's rule, the moving
	// app aside. Two apps of one data name in dst would share backup tags.
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM apps WHERE data_name=? AND (org_id=? OR data_org=?) AND id<>?`,
		dataName, dst, dst, id).Scan(&n); err != nil {
		return Rehomed{}, fmt.Errorf("store: rehome app: %w", err)
	}
	if n > 0 {
		return Rehomed{}, ErrDataNameTaken
	}
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM backup_requests WHERE org_id=? AND app=? AND done_at=0 AND created_at>?`,
		src, app, staleBefore.UnixNano()).Scan(&n); err != nil {
		return Rehomed{}, fmt.Errorf("store: rehome app: %w", err)
	}
	if n > 0 {
		return Rehomed{}, ErrRequestInFlight
	}

	var nSecrets int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM secrets WHERE org_id=? AND app=?`, src, app).Scan(&nSecrets); err != nil {
		return Rehomed{}, fmt.Errorf("store: rehome app: %w", err)
	}

	// From the first write on, any failure rolls back to here: the rows
	// and the secrets move together or not at all, whatever the caller
	// does with its transaction after the error.
	if _, err := q.ExecContext(ctx, `SAVEPOINT sg_rehome_app`); err != nil {
		return Rehomed{}, fmt.Errorf("store: rehome app: %w", err)
	}
	out, err := rehomeWrites(ctx, from, to, q, src, dst, id, app, newName, staleBefore, nSecrets, secrets)
	if err != nil {
		// Not cancelled with ctx: a cancelled ctx must not leave half a
		// rehome for a caller that commits after the error.
		if _, rerr := q.ExecContext(context.WithoutCancel(ctx), `ROLLBACK TO sg_rehome_app`); rerr != nil {
			return Rehomed{}, errors.Join(err, fmt.Errorf("store: rehome app: roll back: %w", rerr))
		}
		if _, rerr := q.ExecContext(context.WithoutCancel(ctx), `RELEASE sg_rehome_app`); rerr != nil {
			return Rehomed{}, errors.Join(err, fmt.Errorf("store: rehome app: release: %w", rerr))
		}
		return Rehomed{}, err
	}
	if _, err := q.ExecContext(context.WithoutCancel(ctx), `RELEASE sg_rehome_app`); err != nil {
		return Rehomed{}, fmt.Errorf("store: rehome app: release: %w", err)
	}
	return out, nil
}

// rehomeWrites is RehomeApp's writes, after its refusals, inside its
// savepoint (called only by it, on its transaction): the rows, then the
// secrets through secrets, then the check that the secrets all moved.
func rehomeWrites(ctx context.Context, from, to *Scoped, q Querier, src, dst, id, app, newName string,
	staleBefore time.Time, nSecrets int, secrets SecretsRehomer) (Rehomed, error) {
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
	// Unanswered requests past the cut-off: no node is offered them, and
	// none may answer one under the new name.
	if err := exec(RowsStaleRequests, `DELETE FROM backup_requests WHERE org_id=? AND app=? AND done_at=0 AND created_at<=?`,
		src, app, staleBefore.UnixNano()); err != nil {
		return Rehomed{}, err
	}
	for _, table := range rehomeByName {
		if err := from.st.resealMoved(ctx, table, src, app, dst, newName, func() error {
			return exec(table, `UPDATE `+table+` SET org_id=?, app=? WHERE org_id=? AND app=?`, dst, newName, src, app)
		}); err != nil {
			return Rehomed{}, err
		}
	}
	out.Rows[knownCommands], out.Rows[RowsDroppedCommands] = 0, 0
	if dst == src {
		if err := exec(knownCommands, `UPDATE `+knownCommands+` SET app=? WHERE org_id=? AND app=?`, newName, src, app); err != nil {
			return Rehomed{}, err
		}
	} else if err := exec(RowsDroppedCommands, `DELETE FROM `+knownCommands+` WHERE org_id=? AND app=?`, src, app); err != nil {
		return Rehomed{}, err
	}
	var moved int
	if err := from.st.resealMoved(ctx, "backup_runs", src, app, dst, newName, func() (err error) {
		moved, err = rehomeRuns(ctx, q, src, dst, app, newName)
		return err
	}); err != nil {
		return Rehomed{}, err
	}
	out.Rows["backup_runs"] = moved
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

	// The secrets, last: the app is at its new home now, which is what the
	// vault checks before it moves anything.
	names, err := secrets.Rehome(ctx, from, to, app, newName)
	if err != nil {
		return Rehomed{}, fmt.Errorf("store: rehome app: secrets: %w", err)
	}
	var left, there int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM secrets WHERE org_id=? AND app=?`, src, app).Scan(&left); err != nil {
		return Rehomed{}, fmt.Errorf("store: rehome app: secrets: %w", err)
	}
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM secrets WHERE org_id=? AND app=?`, dst, newName).Scan(&there); err != nil {
		return Rehomed{}, fmt.Errorf("store: rehome app: secrets: %w", err)
	}
	if left != 0 || there != nSecrets || len(names) != nSecrets {
		return Rehomed{}, fmt.Errorf("store: rehome app: secrets: %d of the app's %d secrets moved, %d left under the old name, %d named",
			there, nSecrets, left, len(names))
	}
	out.Rows["secrets"] = nSecrets
	out.Secrets = slices.Clone(names)
	slices.Sort(out.Secrets)
	return out, nil
}

// resealMoved runs move, which gives table's rows of src's app to dst's
// newName, and encrypts their values again for their new place: a value
// opens only in the row it was encrypted for. Values whose place stays as it
// is (a run's, on a rename) are left alone.
func (s *Store) resealMoved(ctx context.Context, table, src, app, dst, newName string, move func() error) error {
	var cols []SealedColumn
	for _, c := range SealedColumns {
		if c.Table == table && (src != dst || slices.Contains(c.Row, "app")) {
			cols = append(cols, c)
		}
	}
	if len(cols) == 0 {
		return move()
	}
	type movedRow struct {
		id  int64
		key []string
	}
	keyOf := func(where string, args ...any) ([]movedRow, error) {
		rows, err := s.q.QueryContext(ctx, `SELECT rowid, `+strings.Join(cols[0].Row, ", ")+` FROM `+table+` WHERE `+where, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []movedRow
		for rows.Next() {
			var r movedRow
			key := make([]any, len(cols[0].Row))
			dest := []any{&r.id}
			for i := range key {
				dest = append(dest, &key[i])
			}
			if err := rows.Scan(dest...); err != nil {
				return nil, err
			}
			if r.key, err = RowKey(key...); err != nil {
				return nil, err
			}
			out = append(out, r)
		}
		return out, rows.Err()
	}
	fail := func(err error) error { return fmt.Errorf("store: rehome app: %s: %w", table, err) }
	before, err := keyOf(`org_id=? AND app=? ORDER BY rowid`, src, app)
	if err != nil {
		return fail(err)
	}
	if err := move(); err != nil {
		return err
	}
	for _, r := range before {
		// A row keeps its rowid when its key changes.
		now, err := keyOf(`rowid=? AND org_id=? AND app=?`, r.id, dst, newName)
		if err != nil {
			return fail(err)
		}
		if len(now) != 1 {
			return fail(fmt.Errorf("row %q is not at its new place", r.key))
		}
		for _, c := range cols {
			var v atrest.Sealed
			if err := s.q.QueryRowContext(ctx, `SELECT `+c.New+` FROM `+table+` WHERE rowid=?`, r.id).Scan(&v); err != nil {
				return fail(err)
			}
			plain, err := s.unseal(ctx, table, c.New, src, r.key, v)
			if IsDamaged(err) && table == "overrides" {
				// An override that will never open goes as it is, and never
				// opens where it goes either: what reads it treats it as one
				// that can't be read (an access override keeps its route's
				// list, a domain override hides the host), as it did here.
				// It stops no move: a person sets it again or clears it.
				continue
			}
			if err != nil {
				return fail(err)
			}
			if v, err = s.seal(ctx, table, c.New, dst, now[0].key, plain); err != nil {
				return fail(err)
			}
			if _, err := s.q.ExecContext(ctx, `UPDATE `+table+` SET `+c.New+`=? WHERE rowid=?`, v, r.id); err != nil {
				return fail(err)
			}
		}
	}
	return nil
}

// rehomeRuns gives the backup runs of src's app to dst's newName and
// returns how many it changed. In one organisation only the name changes.
// Into another, each run is numbered after dst's last (seq orders runs
// within an organisation), in its old order, and one with no repo_org
// records src as the repository its snapshot is in.
func rehomeRuns(ctx context.Context, q Querier, src, dst, app, newName string) (int, error) {
	if src == dst {
		res, err := q.ExecContext(ctx, `UPDATE backup_runs SET app=? WHERE org_id=? AND app=?`, newName, src, app)
		if err != nil {
			return 0, fmt.Errorf("store: rehome app: backup_runs: %w", err)
		}
		k, err := res.RowsAffected()
		return int(k), err
	}
	rows, err := q.QueryContext(ctx, `SELECT seq FROM backup_runs WHERE org_id=? AND app=? ORDER BY seq`, src, app)
	if err != nil {
		return 0, fmt.Errorf("store: rehome app: backup_runs: %w", err)
	}
	var seqs []int64
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			rows.Close()
			return 0, fmt.Errorf("store: rehome app: backup_runs: %w", err)
		}
		seqs = append(seqs, seq)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	var last int64
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM backup_runs WHERE org_id=?`, dst).Scan(&last); err != nil {
		return 0, fmt.Errorf("store: rehome app: backup_runs: %w", err)
	}
	for i, seq := range seqs {
		if _, err := q.ExecContext(ctx, `UPDATE backup_runs SET org_id=?, app=?, seq=?,
				repo_org=CASE WHEN repo_org='' THEN ? ELSE repo_org END WHERE org_id=? AND seq=?`,
			dst, newName, last+int64(i)+1, src, src, seq); err != nil {
			return 0, fmt.Errorf("store: rehome app: backup_runs: %w", err)
		}
	}
	return len(seqs), nil
}
