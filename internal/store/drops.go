package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// DroppedBinding is a role binding on the app that a move drops: the
// principal's id (an account's) and the role's id.
type DroppedBinding struct{ Account, Role string }

// Dropped is the access an organisation held on one of its apps that a
// move out of it drops (DropAppAccess), or would drop (AppAccess). Every
// list is sorted, and nil when empty, so a plan built on it is stable.
type Dropped struct {
	// Bindings are the role bindings scoped to the app, deleted.
	Bindings []DroppedBinding
	// Orphans are the members left with no binding in the organisation
	// once Bindings are gone. They stay members: the caller removes each
	// through the API's removeMember (sessions and tokens revoked,
	// member.remove audited).
	Orphans []string
	// Tokens are the tokens whose app limit holds the app, by id, with
	// their names; deleted, never narrowed.
	Tokens map[string]string
	// Grants are the agent grants whose app limit holds the app, by id;
	// deleted with their agent tokens, refresh tokens, codes and holds.
	Grants []string
	// GrantTokens are the agent tokens of Grants that Tokens does not
	// already list (their own limit does not hold the app), by id: deleted
	// with their grant.
	GrantTokens []string
	// Invites are the invites whose app limit holds the app, by inviteRef;
	// deleted.
	Invites []string
	// Also are the other apps that a dropped token, grant or invite serves,
	// as their limit holds them too: app ids, by the token's or grant's id
	// or the invite's ref. They lose it with this app.
	Also map[string][]string
	// Holds is how many of the app's holds were pending or approved:
	// expired (ExpireAppHolds).
	Holds int
}

// inviteRef is how a listing names an invite: the first 12 hex digits of
// the sha256 of its stored hash. An invite has no id, and its hash never
// leaves the store; neither does anything that takes an invite.
func inviteRef(hash string) string {
	sum := sha256.Sum256([]byte(hash))
	return hex.EncodeToString(sum[:])[:12]
}

// AppAccess returns what DropAppAccess would drop for the handle's app
// appID, changing nothing. Its rules are DropAppAccess's.
func (sc *Scoped) AppAccess(ctx context.Context, appID string) (Dropped, error) {
	var d Dropped
	err := sc.Tx(ctx, func(tx *Scoped) error {
		var err error
		d, err = tx.appAccess(ctx, appID)
		return err
	})
	if err != nil {
		return Dropped{}, fmt.Errorf("store: app access: %w", err)
	}
	return d, nil
}

// DropAppAccess drops the access the handle's organisation holds on its
// app appID, before the app moves to another organisation (it runs before
// RehomeApp, while the app is still the handle's), and returns what it
// dropped:
//   - the role bindings scoped to the app are deleted; the organisation's
//     own bindings are untouched;
//   - the members left with no binding are returned as Orphans, for the
//     caller to remove (it does not remove them itself);
//   - every token, agent grant and invite whose app limit holds the app,
//     and every OAuth code of the organisation whose limit holds it, is
//     deleted, whatever else the limit holds: a limit is never narrowed,
//     because a limit with no app left would read as every app;
//   - the app's pending and approved holds expire, at at (ExpireAppHolds).
//
// It runs in one transaction, the caller's when the handle is bound to one
// (sc.In(tx)): it commits nothing of a caller's, and on an error the
// caller rolls back what it wrote. The handle must reach every app of its
// organisation (ErrOutOfScope otherwise): access is the organisation's. An
// app that is not the handle's, or "", is ErrNotFound.
func (sc *Scoped) DropAppAccess(ctx context.Context, appID string, at time.Time) (Dropped, error) {
	var d Dropped
	err := sc.Tx(ctx, func(tx *Scoped) error {
		var err error
		if d, err = tx.appAccess(ctx, appID); err != nil {
			return err
		}
		// Holds first: a grant's deletion expires its holds too, without a
		// decision time, and the count would no longer be the app's.
		n, err := tx.ExpireAppHolds(ctx, appID, at)
		if err != nil {
			return err
		}
		if n != d.Holds {
			return fmt.Errorf("expired %d holds, counted %d", n, d.Holds)
		}
		for _, g := range d.Grants {
			if err := tx.deleteGrantRows(ctx, g); err != nil {
				return err
			}
		}
		if _, err := tx.Q().ExecContext(ctx, `DELETE FROM api_tokens WHERE org_id=@sg_org AND `+holdsApp("api_tokens"),
			sql.Named("app", appID)); err != nil {
			return err
		}
		if _, err := tx.Q().ExecContext(ctx, `DELETE FROM invites WHERE org_id=@sg_org AND `+holdsApp("invites"),
			sql.Named("app", appID)); err != nil {
			return err
		}
		if err := tx.deleteAppCodes(ctx, appID); err != nil {
			return err
		}
		_, err = tx.Q().ExecContext(ctx, `DELETE FROM role_bindings WHERE org_id=@sg_org AND scope_kind=@kind AND scope_id=@app`,
			sql.Named("kind", ScopeKindApp), sql.Named("app", appID))
		return err
	})
	if err != nil {
		return Dropped{}, fmt.Errorf("store: drop app access: %w", err)
	}
	return d, nil
}

// holdsApp is the predicate "table's app limit holds @app". A limit of ""
// (every app) does not hold it: it names no app. A limit that does not
// parse fails the statement (fails closed).
func holdsApp(table string) string {
	return `(` + table + `.apps<>'' AND EXISTS (SELECT 1 FROM json_each(` + table + `.apps) WHERE json_each.value=@app))`
}

// deleteAppCodes deletes the organisation's OAuth codes whose app limit
// holds appID. oauth_codes is a box table, which a handle's Q refuses: it
// is a named operation here, bound to the handle's organisation.
func (sc *Scoped) deleteAppCodes(ctx context.Context, appID string) error {
	if sc.scope.org == "" {
		return fmt.Errorf("%w: a handle needs an organisation", ErrOutOfScope)
	}
	_, err := sc.st.q.ExecContext(ctx, `DELETE FROM oauth_codes WHERE org_id=@sg_org AND `+holdsApp("oauth_codes"),
		sql.Named("sg_org", sc.scope.org), sql.Named("app", appID))
	return err
}

// appAccess reads what DropAppAccess drops, in the caller's transaction.
func (sc *Scoped) appAccess(ctx context.Context, appID string) (Dropped, error) {
	if sc.scope.org == "" || !sc.scope.apps.All {
		return Dropped{}, fmt.Errorf("%w: an app's access is dropped through a handle on every app", ErrOutOfScope)
	}
	if appID == "" {
		return Dropped{}, ErrNotFound
	}
	var found int
	if err := sc.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM apps
		WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND id=@app`,
		sql.Named("app", appID)).Scan(&found); err != nil {
		return Dropped{}, err
	}
	if found == 0 {
		return Dropped{}, ErrNotFound
	}
	var d Dropped
	var err error
	if d.Bindings, err = sc.appBindings(ctx, appID); err != nil {
		return Dropped{}, err
	}
	if d.Orphans, err = sc.appOrphans(ctx, appID); err != nil {
		return Dropped{}, err
	}
	if d.Tokens, err = sc.appTokens(ctx, appID); err != nil {
		return Dropped{}, err
	}
	if d.Grants, err = sc.appStrings(ctx, `SELECT id FROM agent_grants WHERE org_id=@sg_org AND `+holdsApp("agent_grants"), appID); err != nil {
		return Dropped{}, err
	}
	if len(d.Grants) > 0 {
		grants, err := json.Marshal(d.Grants)
		if err != nil {
			return Dropped{}, err
		}
		ids, err := sc.appStrings(ctx, `SELECT id FROM api_tokens WHERE org_id=@sg_org AND grant_id<>''
			AND grant_id IN (SELECT value FROM json_each(@grants))`, appID, sql.Named("grants", string(grants)))
		if err != nil {
			return Dropped{}, err
		}
		for _, id := range ids {
			if _, listed := d.Tokens[id]; !listed {
				d.GrantTokens = append(d.GrantTokens, id)
			}
		}
	}
	hashes, err := sc.appStrings(ctx, `SELECT hash FROM invites WHERE org_id=@sg_org AND `+holdsApp("invites"), appID)
	if err != nil {
		return Dropped{}, err
	}
	for _, h := range hashes {
		d.Invites = append(d.Invites, inviteRef(h))
	}
	if d.Also, err = sc.alsoServes(ctx, appID); err != nil {
		return Dropped{}, err
	}
	slices.Sort(d.Invites)
	if err := sc.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM approval_holds
		WHERE org_id=@sg_org AND app_id=@app AND state IN ('pending','approved')`, sql.Named("app", appID)).Scan(&d.Holds); err != nil {
		return Dropped{}, err
	}
	return d, nil
}

// appBindings lists the bindings scoped to appID, by principal and role.
func (sc *Scoped) appBindings(ctx context.Context, appID string) ([]DroppedBinding, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT principal_id,role_id FROM role_bindings
		WHERE org_id=@sg_org AND scope_kind=@kind AND scope_id=@app ORDER BY principal_id, role_id`,
		sql.Named("kind", ScopeKindApp), sql.Named("app", appID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DroppedBinding
	for rows.Next() {
		var b DroppedBinding
		if err := rows.Scan(&b.Account, &b.Role); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.SortFunc(out, func(a, b DroppedBinding) int {
		if c := strings.Compare(a.Account, b.Account); c != 0 {
			return c
		}
		return strings.Compare(a.Role, b.Role)
	})
	return out, nil
}

// appOrphans lists the members with a binding scoped to appID and no
// other binding in the organisation.
func (sc *Scoped) appOrphans(ctx context.Context, appID string) ([]string, error) {
	out, err := sc.appStrings(ctx, `SELECT DISTINCT b.principal_id FROM role_bindings b
		WHERE b.org_id=@sg_org AND b.principal_kind=@kind AND b.scope_kind=@scope AND b.scope_id=@app
		AND EXISTS (SELECT 1 FROM members m WHERE m.org_id=@sg_org AND m.account_id=b.principal_id)
		AND NOT EXISTS (SELECT 1 FROM role_bindings o WHERE o.org_id=@sg_org AND o.principal_kind=b.principal_kind
			AND o.principal_id=b.principal_id AND NOT (o.scope_kind=@scope AND o.scope_id=@app))`,
		appID, sql.Named("kind", PrincipalAccount), sql.Named("scope", ScopeKindApp))
	return out, err
}

// appTokens lists the tokens whose app limit holds appID: id to name.
func (sc *Scoped) appTokens(ctx context.Context, appID string) (map[string]string, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT id,name FROM api_tokens WHERE org_id=@sg_org AND `+holdsApp("api_tokens"),
		sql.Named("app", appID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out map[string]string
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		if out == nil {
			out = map[string]string{}
		}
		out[id] = name
	}
	return out, rows.Err()
}

// alsoServes is Dropped.Also for appID.
func (sc *Scoped) alsoServes(ctx context.Context, appID string) (map[string][]string, error) {
	var out map[string][]string
	for _, t := range []struct {
		table, key string
		ref        func(string) string
	}{{"api_tokens", "id", nil}, {"agent_grants", "id", nil}, {"invites", "hash", inviteRef}} {
		rows, err := sc.Q().QueryContext(ctx, `SELECT `+t.key+`, `+t.table+`.apps FROM `+t.table+` WHERE org_id=@sg_org AND `+holdsApp(t.table), sql.Named("app", appID))
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var key, limit string
			var ids []string
			if err = rows.Scan(&key, &limit); err == nil {
				err = json.Unmarshal([]byte(limit), &ids)
			}
			if err != nil {
				rows.Close()
				return nil, err
			}
			if t.ref != nil {
				key = t.ref(key)
			}
			if ids = withoutApp(ids, appID); len(ids) > 0 {
				if out == nil {
					out = map[string][]string{}
				}
				slices.Sort(ids)
				out[key] = ids
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// appStrings runs q (one text column; @app bound to appID) and returns
// its values, sorted.
func (sc *Scoped) appStrings(ctx context.Context, q, appID string, args ...any) ([]string, error) {
	rows, err := sc.Q().QueryContext(ctx, q, append([]any{sql.Named("app", appID)}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.Sort(out)
	return out, nil
}
