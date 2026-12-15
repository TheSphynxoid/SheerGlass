package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
)

// Object is one Docker object an app has, by its recorded name: Kind is
// container, volume or network; Ref is the name the app's spec knows it by;
// NextName is a pending rename's target ("" when none).
type Object struct {
	App, Kind, Ref, Name, NextName string
}

// ObjectOwner is the organisation and app a recorded name belongs to.
type ObjectOwner struct {
	Org, App string
}

// ErrNameTaken is a name RecordObjects was asked to record that another
// object already holds. The error is a *NameTakenError.
var ErrNameTaken = errors.New("store: the object name is taken")

// NameTakenError is the object whose name was taken: its kind and ref, as
// the caller gave them, never the name's holder.
type NameTakenError struct{ Kind, Ref string }

func (e *NameTakenError) Error() string {
	return fmt.Sprintf("%v: the name of %s %s", ErrNameTaken, e.Kind, e.Ref)
}

// Is makes errors.Is(err, ErrNameTaken) hold.
func (e *NameTakenError) Is(target error) bool { return target == ErrNameTaken }

// App naming modes (apps.names): how an app's new objects are named.
const (
	// NamesLegacy: the app ran before organisations had prefixes; its
	// running objects keep their legacy names (sg-<app>-<rest>).
	NamesLegacy = "legacy"
	// NamesPrefixed: new objects are named sg-<prefix>-<app>-<rest>.
	NamesPrefixed = "prefixed"
	// NamesFinal: the app was renamed or moved. Its recorded objects keep
	// their names for good; new ones are named sg-<prefix>-<app>-<rest>,
	// and the prefix rename pass leaves the app alone.
	NamesFinal = "final"
)

// Objects lists the recorded objects of the handle's app called app, by
// kind then ref; none for an app that does not exist or is outside the
// handle's apps.
func (sc *Scoped) Objects(ctx context.Context, app string) ([]Object, error) {
	id, err := sc.AppIDByName(ctx, app)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rows, err := sc.Q().QueryContext(ctx, `SELECT kind, ref, name, next_name FROM objects
		WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND app_id=@id
		ORDER BY kind, ref`, sql.Named("id", id))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Object
	for rows.Next() {
		o := Object{App: app}
		if err := rows.Scan(&o.Kind, &o.Ref, &o.Name, &o.NextName); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// AppNames is how the handle's app called app names its new objects
// (NamesLegacy or NamesPrefixed); NamesPrefixed for an app that does not
// exist yet or is outside the handle's apps.
func (sc *Scoped) AppNames(ctx context.Context, app string) (string, error) {
	var mode string
	err := sc.Q().QueryRowContext(ctx, `SELECT names FROM apps
		WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND name=@name`,
		sql.Named("name", app)).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) {
		return NamesPrefixed, nil
	}
	return mode, err
}

// RecordObjects records objs as objects of the handle's app called app
// (each object's App is ignored), origin deploy. An object whose (kind,
// ref) the app has recorded already is left as it is, and one listed
// twice is recorded once. A name another object holds is ErrNameTaken (a
// *NameTakenError) and records nothing: in a transaction of its own, or
// inside the caller's, which the caller then rolls back. The app must
// exist (ErrNotFound) and be within the handle's apps. A name another
// object holds as its pending rename's target (next_name) is taken too.
func (sc *Scoped) RecordObjects(ctx context.Context, app string, objs []Object) error {
	if len(objs) == 0 {
		return nil
	}
	return sc.Tx(ctx, func(tx *Scoped) error {
		id, err := tx.AppIDByName(ctx, app)
		if err != nil {
			return fmt.Errorf("store: record objects of %s: %w", app, err)
		}
		have, err := tx.Objects(ctx, app)
		if err != nil {
			return err
		}
		type key struct{ kind, ref string }
		seen := map[key]bool{}
		for _, o := range have {
			seen[key{o.Kind, o.Ref}] = true
		}
		at := time.Now().UnixNano()
		for _, o := range objs {
			k := key{o.Kind, o.Ref}
			if seen[k] {
				continue
			}
			seen[k] = true
			// A name another object is being renamed to is taken too.
			held, err := tx.st.objectNameHeld(ctx, o.Kind, o.Name, "", "", "")
			if err != nil {
				return err
			}
			if held {
				return &NameTakenError{Kind: o.Kind, Ref: o.Ref}
			}
			_, err = tx.Q().ExecContext(ctx, `INSERT INTO objects(org_id, app_id, kind, ref, name, origin, created_at)
				VALUES(@sg_org, @app_id, @kind, @ref, @name, 'deploy', @at)`,
				sql.Named("app_id", id), sql.Named("kind", o.Kind), sql.Named("ref", o.Ref),
				sql.Named("name", o.Name), sql.Named("at", at))
			if isUnique(err) {
				return &NameTakenError{Kind: o.Kind, Ref: o.Ref}
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// ObjectOwners returns, for each of names that an object of kind, of one
// of the handle's node's organisations, holds (as its name or as a pending
// rename's target), who holds it. A name is one object's per kind only: a
// container and a network may share one, and may even be two apps'. A name held in an organisation the node
// is not granted to is absent, as an unrecorded name is.
func (nc *NodeScoped) ObjectOwners(ctx context.Context, kind string, names []string) (map[string]ObjectOwner, error) {
	out := map[string]ObjectOwner{}
	if len(names) == 0 {
		return out, nil
	}
	b, err := json.Marshal(names)
	if err != nil {
		return nil, err
	}
	// Objects are no node's: the statement names its node only as the
	// node handle's statements must.
	rows, err := nc.Q().QueryContext(ctx, `SELECT o.org_id, a.name, o.name, o.next_name
		FROM objects o JOIN apps a ON a.org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND a.id=o.app_id AND a.org_id=o.org_id
		WHERE o.org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND @sg_node<>'' AND o.kind=@kind
			AND (o.name IN (SELECT value FROM json_each(@names)) OR o.next_name IN (SELECT value FROM json_each(@names)))
		ORDER BY o.org_id, a.name, o.ref`, sql.Named("kind", kind), sql.Named("names", string(b)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var org, app, name, next string
		if err := rows.Scan(&org, &app, &name, &next); err != nil {
			return nil, err
		}
		for _, n := range []string{name, next} {
			if n != "" && slices.Contains(names, n) {
				out[n] = ObjectOwner{Org: org, App: app}
			}
		}
	}
	return out, rows.Err()
}

// objectNameHeld reports whether an object of kind other than the one
// (org, appID, ref) names holds name, as its name or as its pending
// rename's target, in any organisation. It reads only whether one does:
// a name must be one object's box-wide, as Docker's are.
func (s *Store) objectNameHeld(ctx context.Context, kind, name, org, appID, ref string) (bool, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM objects
		WHERE kind=? AND (name=? OR next_name=?) AND NOT (org_id=? AND app_id=? AND ref=?)`,
		kind, name, name, org, appID, ref).Scan(&n)
	return n > 0, err
}

// LegacyApps lists the names of the handle's apps whose objects keep their
// legacy names (apps.names legacy), sorted.
func (sc *Scoped) LegacyApps(ctx context.Context) ([]string, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT name FROM apps
		WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND names=@legacy
		ORDER BY name`, sql.Named("legacy", NamesLegacy))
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

// SetNextNames sets the pending rename's target of each of the handle's
// app app's containers named in next (its ref to its new name; "" clears
// it). A target another object holds, as its name or as its own pending
// rename's target, in any organisation, is ErrNameTaken (a
// *NameTakenError naming the ref) and sets nothing; so is a ref the app
// has no container of (ErrNotFound). The app must be within the handle's
// apps.
func (sc *Scoped) SetNextNames(ctx context.Context, app string, next map[string]string) error {
	if len(next) == 0 {
		return nil
	}
	return sc.Tx(ctx, func(tx *Scoped) error {
		id, err := tx.AppIDByName(ctx, app)
		if err != nil {
			return fmt.Errorf("store: next names of %s: %w", app, err)
		}
		for _, ref := range slices.Sorted(maps.Keys(next)) {
			name := next[ref]
			if name != "" {
				held, err := tx.st.objectNameHeld(ctx, "container", name, tx.scope.org, id, ref)
				if err != nil {
					return err
				}
				if held {
					return &NameTakenError{Kind: "container", Ref: ref}
				}
			}
			res, err := tx.Q().ExecContext(ctx, `UPDATE objects SET next_name=@next
				WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
				AND app_id=@id AND kind='container' AND ref=@ref`,
				sql.Named("next", name), sql.Named("id", id), sql.Named("ref", ref))
			if isUnique(err) {
				return &NameTakenError{Kind: "container", Ref: ref}
			}
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n == 0 {
				return fmt.Errorf("store: next name of %s's container %s: %w", app, ref, ErrNotFound)
			}
		}
		return nil
	})
}

// ConfirmNames records the renames of the handle's app app that present
// (the container names a node observed) shows made: each container whose
// pending rename's target is in present takes it as its name, its target
// cleared. It returns the names so confirmed, sorted; none for an app that
// does not exist or is outside the handle's apps.
func (sc *Scoped) ConfirmNames(ctx context.Context, app string, present []string) ([]string, error) {
	if len(present) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(present)
	if err != nil {
		return nil, err
	}
	var out []string
	err = sc.Tx(ctx, func(tx *Scoped) error {
		id, err := tx.AppIDByName(ctx, app)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		rows, err := tx.Q().QueryContext(ctx, `SELECT next_name FROM objects
			WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
			AND app_id=@id AND kind='container' AND next_name<>'' AND next_name IN (SELECT value FROM json_each(@present))
			ORDER BY next_name`, sql.Named("id", id), sql.Named("present", string(b)))
		if err != nil {
			return err
		}
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				rows.Close()
				return err
			}
			out = append(out, n)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(out) == 0 {
			return nil
		}
		_, err = tx.Q().ExecContext(ctx, `UPDATE objects SET name=next_name, next_name=''
			WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
			AND app_id=@id AND kind='container' AND next_name<>'' AND next_name IN (SELECT value FROM json_each(@present))`,
			sql.Named("id", id), sql.Named("present", string(b)))
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SetAppNames sets how the handle's app app names its objects
// (NamesLegacy or NamesPrefixed). The app must exist (ErrNotFound) and be
// within the handle's apps.
func (sc *Scoped) SetAppNames(ctx context.Context, app, state string) error {
	if state != NamesLegacy && state != NamesPrefixed {
		return fmt.Errorf("store: app names %q is neither %s nor %s", state, NamesLegacy, NamesPrefixed)
	}
	return sc.setApp(ctx, app, "names", state)
}

// RenameGen is the ingress node's generation the handle's app app's
// pending renames wait for (apps.rename_gen): 0 for none, negative once
// the ingress node reported it applied. 0 for an app that does not exist
// or is outside the handle's apps.
func (sc *Scoped) RenameGen(ctx context.Context, app string) (int64, error) {
	var g int64
	err := sc.Q().QueryRowContext(ctx, `SELECT rename_gen FROM apps
		WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND name=@name`,
		sql.Named("name", app)).Scan(&g)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return g, err
}

// SetRenameGen sets the handle's app app's rename_gen (see RenameGen); 0
// clears it. The app must exist (ErrNotFound) and be within the handle's
// apps.
func (sc *Scoped) SetRenameGen(ctx context.Context, app string, gen int64) error {
	return sc.setApp(ctx, app, "rename_gen", gen)
}

// setApp sets the column col (names or rename_gen) of the handle's app
// app to v.
func (sc *Scoped) setApp(ctx context.Context, app, col string, v any) error {
	q := `UPDATE apps SET names=@v
		WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND name=@name`
	if col == "rename_gen" {
		q = `UPDATE apps SET rename_gen=@v
		WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND name=@name`
	}
	if err := sc.checkApp(ctx, app); err != nil {
		return err
	}
	res, err := sc.Q().ExecContext(ctx, q, sql.Named("v", v), sql.Named("name", app))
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
