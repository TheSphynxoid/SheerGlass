package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Object is one Docker object an app has, by its recorded name: Kind is
// container, volume or network; Ref is the name the app's spec knows it by;
// NextName is a pending rename's target ("" when none).
type Object struct {
	App, Kind, Ref, Name, NextName string
}

// ObjectOwner is the organisation, app and kind a recorded name belongs to.
type ObjectOwner struct {
	Org, App, Kind string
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
// exist (ErrNotFound) and be within the handle's apps.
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
			_, err := tx.Q().ExecContext(ctx, `INSERT INTO objects(org_id, app_id, kind, ref, name, origin, created_at)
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

// ObjectOwners returns, for each of names that an object of one of the
// handle's node's organisations holds (as its name or as a pending
// rename's target), who holds it. A name held in an organisation the node
// is not granted to is absent, as an unrecorded name is.
func (nc *NodeScoped) ObjectOwners(ctx context.Context, names []string) (map[string]ObjectOwner, error) {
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
	rows, err := nc.Q().QueryContext(ctx, `SELECT o.org_id, a.name, o.kind, o.name, o.next_name
		FROM objects o JOIN apps a ON a.org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND a.id=o.app_id AND a.org_id=o.org_id
		WHERE o.org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND @sg_node<>''
			AND (o.name IN (SELECT value FROM json_each(@names)) OR o.next_name IN (SELECT value FROM json_each(@names)))
		ORDER BY o.org_id, a.name, o.kind, o.ref`, sql.Named("names", string(b)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var org, app, kind, name, next string
		if err := rows.Scan(&org, &app, &kind, &name, &next); err != nil {
			return nil, err
		}
		for _, n := range []string{name, next} {
			if n != "" && slices.Contains(names, n) {
				out[n] = ObjectOwner{Org: org, App: app, Kind: kind}
			}
		}
	}
	return out, rows.Err()
}
