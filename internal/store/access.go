package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// App is an app's stable identity: ID is random and never reused, Name is
// what specs, secrets and routes call it. DataOrg and DataName are the
// organisation and name its data was made under (see DataIdentity).
type App struct {
	ID, OrgID, Name   string
	DataOrg, DataName string
	CreatedAt         time.Time
}

// RoleBinding gives a principal a role at a scope. PrincipalKind is
// account; ScopeKind is org (ScopeID "") or app (ScopeID the app's id).
type RoleBinding struct {
	OrgID, PrincipalKind, PrincipalID, RoleID, ScopeKind, ScopeID, CreatedBy string
	CreatedAt                                                                time.Time
}

// PrincipalAccount is the principal kind of a person's binding.
const PrincipalAccount = "account"

// A binding's scope kinds, as authz.ScopeOrg and authz.ScopeApp name them
// (the store does not import authz: authz builds the store's scopes).
const (
	ScopeKindOrg = "org"
	ScopeKindApp = "app"
)

// builtinRoleIDs are the built-in roles authz defines; authz's tests keep
// the two lists the same both ways.
var builtinRoleIDs = []string{"owner", "admin", "deployer", "viewer"}

// BuiltinRoleIDs returns the ids of the built-in roles (a copy).
func BuiltinRoleIDs() []string { return append([]string(nil), builtinRoleIDs...) }

// IsBuiltinRole reports whether id is one of the built-in roles.
func IsBuiltinRole(id string) bool { return slices.Contains(builtinRoleIDs, id) }

// EnsureApp returns the handle's app called name, giving it an id the
// first time. The id is made here, and the row is read before it is
// written, in one transaction (a handle refuses upserts). A name outside
// the handle's apps, or a vault pseudo-app (a name starting with _), is
// never made: ErrOutOfScope.
//
// A new app's data identity is its organisation and its name, unless an
// app holds that name as its data name in the organisation, or holds that
// organisation and name as its data path (an app moved away since): then
// its data name is <name>-<first 6 of its id>, so it never reaches the
// other app's data.
func (sc *Scoped) EnsureApp(ctx context.Context, name string) (App, error) {
	if sc.Org() == "" || name == "" {
		return App{}, errors.New("store: ensure app: an app needs an organisation and a name")
	}
	if strings.HasPrefix(name, "_") {
		return App{}, fmt.Errorf("%w: a pseudo-app is not an app", ErrOutOfScope)
	}
	a := App{OrgID: sc.Org(), Name: name}
	err := sc.Tx(ctx, func(tx *Scoped) error {
		var at int64
		err := tx.Q().QueryRowContext(ctx, `SELECT id,data_org,data_name,created_at FROM apps
			WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND name=@name`,
			sql.Named("name", name)).Scan(&a.ID, &a.DataOrg, &a.DataName, &at)
		if err == nil {
			a.CreatedAt = fromTS(at)
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if a.ID, err = randHex(8); err != nil {
			return err
		}
		a.CreatedAt = time.Now().UTC()
		held, err := tx.st.dataNameHeld(ctx, tx.scope.org, name)
		if err != nil {
			return err
		}
		a.DataOrg, a.DataName = tx.scope.org, name
		if held {
			a.DataName = name + "-" + a.ID[:6]
		}
		_, err = tx.Q().ExecContext(ctx, `INSERT INTO apps(id,org_id,name,created_at,data_org,data_name)
			VALUES(@id,@sg_org,@name,@at,@sg_org,@data_name)`,
			sql.Named("id", a.ID), sql.Named("name", name), sql.Named("at", ts(a.CreatedAt)),
			sql.Named("data_name", a.DataName))
		return err
	})
	if err != nil {
		return App{}, fmt.Errorf("store: ensure app: %w", err)
	}
	return a, nil
}

// DropApp deletes the row of the handle's app called name with id, and
// nothing else of it: for an app that holds nothing (the caller checks),
// whose name a rename takes. Rows left under the name refuse that rename
// (RehomeApp).
func (sc *Scoped) DropApp(ctx context.Context, name, id string) error {
	if _, err := sc.Q().ExecContext(ctx, `DELETE FROM apps
		WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND name=@name AND id=@id`,
		sql.Named("name", name), sql.Named("id", id)); err != nil {
		return fmt.Errorf("store: drop app: %w", err)
	}
	return nil
}

// Apps lists the handle's apps, by name.
func (sc *Scoped) Apps(ctx context.Context) ([]App, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT id,org_id,name,data_org,data_name,created_at FROM apps
		WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []App
	for rows.Next() {
		var a App
		var at int64
		if err := rows.Scan(&a.ID, &a.OrgID, &a.Name, &a.DataOrg, &a.DataName, &at); err != nil {
			return nil, err
		}
		a.CreatedAt = fromTS(at)
		out = append(out, a)
	}
	return out, rows.Err()
}

// AppIDByName returns the id of the handle's app called name; ErrNotFound
// if there is none, or it is outside the handle's apps.
func (sc *Scoped) AppIDByName(ctx context.Context, name string) (string, error) {
	var id string
	err := sc.Q().QueryRowContext(ctx, `SELECT id FROM apps
		WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND name=@name`,
		sql.Named("name", name)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// AppIDByName returns the id of org's app called name; ErrNotFound if
// there is none. It stays on the store for the check itself, which
// resolves the name before a principal has a handle, and returns only an
// id.
func (s *Store) AppIDByName(ctx context.Context, org, name string) (string, error) {
	var id string
	err := s.q.QueryRowContext(ctx, `SELECT id FROM apps WHERE org_id=? AND name=?`, org, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// Bindings lists an account's role bindings in the handle's organisation.
func (sc *Scoped) Bindings(ctx context.Context, account string) ([]RoleBinding, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT org_id,principal_kind,principal_id,role_id,scope_kind,scope_id,created_at,created_by
		FROM role_bindings WHERE org_id=@sg_org AND principal_kind=@kind AND principal_id=@account
		ORDER BY scope_kind DESC, scope_id, role_id`, sql.Named("kind", PrincipalAccount), sql.Named("account", account))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RoleBinding
	for rows.Next() {
		var b RoleBinding
		var at int64
		if err := rows.Scan(&b.OrgID, &b.PrincipalKind, &b.PrincipalID, &b.RoleID, &b.ScopeKind, &b.ScopeID, &at, &b.CreatedBy); err != nil {
			return nil, err
		}
		b.CreatedAt = fromTS(at)
		out = append(out, b)
	}
	return out, rows.Err()
}

// SetBindings replaces an account's bindings in the handle's organisation
// with bs, in one transaction, and makes the account a member. Each
// binding's org and principal are the handle's organisation and the
// account, whatever bs says. members.role is written "": nothing reads it
// since v0.16.0, and a rollback to an older release restores the
// upgrade's snapshot, not this database. At least one binding is needed: a
// member is removed with RemoveMember.
func (sc *Scoped) SetBindings(ctx context.Context, account string, bs []RoleBinding) error {
	if sc.Org() == "" || account == "" {
		return errors.New("store: set bindings: needs an organisation and an account")
	}
	if len(bs) == 0 {
		return errors.New("store: set bindings: a member needs at least one binding")
	}
	now := time.Now().UTC()
	for _, b := range bs {
		switch {
		case b.RoleID == "":
			return errors.New("store: set bindings: a binding needs a role")
		case b.ScopeKind == ScopeKindOrg && b.ScopeID == "":
		case b.ScopeKind == ScopeKindApp && b.ScopeID != "":
		default:
			return fmt.Errorf("store: set bindings: scope %q is neither the organisation nor an app", b.ScopeKind)
		}
	}
	return sc.Tx(ctx, func(tx *Scoped) error {
		if _, err := tx.Q().ExecContext(ctx, `DELETE FROM role_bindings WHERE org_id=@sg_org AND principal_kind=@kind AND principal_id=@account`,
			sql.Named("kind", PrincipalAccount), sql.Named("account", account)); err != nil {
			return err
		}
		for _, b := range bs {
			at := b.CreatedAt
			if at.IsZero() {
				at = now
			}
			if _, err := tx.Q().ExecContext(ctx, `INSERT OR IGNORE INTO role_bindings(org_id,principal_kind,principal_id,role_id,scope_kind,scope_id,created_at,created_by)
				VALUES(@sg_org,@kind,@account,@role,@scope_kind,@scope_id,@at,@by)`,
				sql.Named("kind", PrincipalAccount), sql.Named("account", account), sql.Named("role", b.RoleID),
				sql.Named("scope_kind", b.ScopeKind), sql.Named("scope_id", b.ScopeID), sql.Named("at", ts(at)),
				sql.Named("by", b.CreatedBy)); err != nil {
				return err
			}
		}
		if _, err := tx.Q().ExecContext(ctx, `UPDATE members SET role='' WHERE org_id=@sg_org AND account_id=@account`,
			sql.Named("account", account)); err != nil {
			return err
		}
		_, err := tx.Q().ExecContext(ctx, `INSERT OR IGNORE INTO members(org_id,account_id,role) VALUES(@sg_org,@account,'')`,
			sql.Named("account", account))
		return err
	})
}

// joinApps stores an app limit: "" for every app (nil), else a JSON array
// of app ids ("[]" for none).
func joinApps(apps []string) string {
	if apps == nil {
		return ""
	}
	b, _ := json.Marshal(apps) // a []string always marshals
	return string(b)
}

// splitApps reads an app limit. "" is every app (nil); anything else is a
// JSON array and loads as a non-nil slice, so a limit with no app left is
// []string{} and never widens to every app. A value that does not parse is
// an error: it fails closed.
func splitApps(s string) ([]string, error) {
	if s == "" {
		return nil, nil
	}
	apps := []string{}
	if err := json.Unmarshal([]byte(s), &apps); err != nil {
		return nil, errors.New("store: an app limit does not parse")
	}
	if apps == nil { // "null"
		return nil, errors.New("store: an app limit does not parse")
	}
	return apps, nil
}
