package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// ErrOutOfScope is a write, or a check, on an app outside a handle's apps,
// or any use of a handle with no organisation.
var ErrOutOfScope = errors.New("store: outside the handle's scope")

// ErrUnscopedSQL is a statement a scoped handle refuses: it names an owned
// table without the markers, or passes an argument the handle binds
// itself. Its messages name the table, never an argument's value.
var ErrUnscopedSQL = errors.New("store: statement is not scoped")

// AppSet is where a principal may act in an organisation: every app (All),
// or the apps listed by id. No app at all is an empty IDs, never All.
type AppSet struct {
	All bool
	IDs []string
}

// Scope is an organisation and the apps a handle reaches in it. Only
// authz.StoreScope and the allowlisted system callers make one
// (TestStoreScopedOnly).
type Scope struct {
	org  string
	apps AppSet
}

// NewScope makes a scope over org and apps. A set that is not All keeps
// its ids sorted and non-empty; nil ids are no app, never every app.
// Allowlisted callers only (TestStoreScopedOnly).
func NewScope(org string, apps AppSet) Scope {
	set := AppSet{All: apps.All}
	if !apps.All {
		set.IDs = []string{}
		for _, id := range apps.IDs {
			if id != "" {
				set.IDs = append(set.IDs, id)
			}
		}
		slices.Sort(set.IDs)
		set.IDs = slices.Compact(set.IDs)
	}
	return Scope{org: org, apps: set}
}

// Unscoped returns the store's raw executor, past every handle. It is for
// tests alone (seeding rows, breaking a table): no production code calls
// it. reason says why, for the reader; an empty reason panics.
func Unscoped(s *Store, reason string) Querier {
	if reason == "" {
		panic("store: Unscoped needs a reason")
	}
	return s.q
}

// ScopedQuerier runs a statement through a handle: the handle checks the
// statement's markers and binds them (see Scoped.Q).
type ScopedQuerier interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

// Scoped is the store bound to one organisation and a set of its apps:
// the only way to owned tables. Callers name the organisation only through
// For and the @sg_org marker, never in SQL, so a later For can open the
// organisation's own file without changing them.
type Scoped struct {
	st    *Store // bound to the transaction inside Tx
	scope Scope
	names *appNames
}

// appNames is the handle's apps, resolved from apps once: their names,
// and their ids without the pseudo-apps (names starting with _).
type appNames struct {
	mu        sync.Mutex
	done      bool
	names     []string
	namesJSON string
	ids       []string
	idsJSON   string
}

// For returns a handle on sc's organisation and apps.
func (s *Store) For(sc Scope) *Scoped {
	return &Scoped{st: s, scope: sc, names: &appNames{}}
}

// Org returns the handle's organisation.
func (sc *Scoped) Org() string { return sc.scope.org }

// AppSet returns the handle's apps (a copy).
func (sc *Scoped) AppSet() AppSet {
	return AppSet{All: sc.scope.apps.All, IDs: slices.Clone(sc.scope.apps.IDs)}
}

// In returns a handle of the same scope on tx, a Store a Tx callback was
// given, so a write through the handle joins that transaction. The scope
// is the handle's: In never widens it.
func (sc *Scoped) In(tx *Store) *Scoped {
	return &Scoped{st: tx, scope: sc.scope, names: &appNames{}}
}

// Rescope returns a handle of scope s bound where sc is: to sc's
// transaction inside Tx, so a write through it joins that transaction.
// It is for a system caller that must act on the organisation more widely
// than the caller's handle, inside the caller's transaction (the audit
// log reads its chain's head across every app). s comes from NewScope,
// whose callers are allowlisted (TestStoreScopedOnly); a scope on another
// organisation gives a handle that refuses everything.
func (sc *Scoped) Rescope(s Scope) *Scoped {
	if s.org != sc.scope.org {
		s = Scope{}
	}
	return &Scoped{st: sc.st, scope: s, names: &appNames{}}
}

// Tx runs fn in a transaction, with a handle of the same scope bound to it.
// Nested calls join the outer transaction.
func (sc *Scoped) Tx(ctx context.Context, fn func(*Scoped) error) error {
	return sc.st.Tx(ctx, func(tx *Store) error {
		inner := &appNames{}
		sc.names.mu.Lock()
		if sc.names.done {
			inner.done = true
			inner.names, inner.namesJSON = sc.names.names, sc.names.namesJSON
			inner.ids, inner.idsJSON = sc.names.ids, sc.names.idsJSON
		}
		sc.names.mu.Unlock()
		return fn(&Scoped{st: tx, scope: sc.scope, names: inner})
	})
}

// CheckApp refuses, with ErrOutOfScope, an app name outside the handle's
// apps. An all-apps handle reaches every name, the vault's pseudo-apps
// (names starting with _) included; any other handle never reaches them.
func (sc *Scoped) CheckApp(name string) error {
	return sc.checkApp(context.Background(), name)
}

func (sc *Scoped) checkApp(ctx context.Context, name string) error {
	if sc.scope.org == "" || name == "" {
		return ErrOutOfScope
	}
	if sc.scope.apps.All {
		return nil
	}
	if strings.HasPrefix(name, "_") {
		return ErrOutOfScope
	}
	n, err := sc.resolve(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(n.names, name) {
		return ErrOutOfScope
	}
	return nil
}

// checkAppID is CheckApp for an app id. An app-scoped handle refuses ""
// too: it never writes an organisation-level row (an audit entry with no
// app), which only an all-apps handle may.
func (sc *Scoped) checkAppID(ctx context.Context, id string) error {
	if sc.scope.org == "" {
		return ErrOutOfScope
	}
	if sc.scope.apps.All {
		return nil
	}
	if id == "" {
		return ErrOutOfScope
	}
	n, err := sc.resolve(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(n.ids, id) {
		return ErrOutOfScope
	}
	return nil
}

// resolve reads the handle's apps from apps, once: their names, and the
// ids of those that are the organisation's and not pseudo-apps. Pseudo-apps
// are never apps rows, and are left out whatever a row says.
func (sc *Scoped) resolve(ctx context.Context) (*appNames, error) {
	n := sc.names
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.done {
		return n, nil
	}
	ids, _ := json.Marshal(sc.scope.apps.IDs) // a []string always marshals
	rows, err := sc.st.q.QueryContext(ctx, `SELECT id, name FROM apps WHERE org_id=@sg_org
		AND id IN (SELECT value FROM json_each(@sg_app_ids)) ORDER BY name`,
		sql.Named("sg_org", sc.scope.org), sql.Named("sg_app_ids", string(ids)))
	if err != nil {
		return nil, fmt.Errorf("store: resolve the handle's apps: %w", err)
	}
	defer rows.Close()
	names, kept := []string{}, []string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, fmt.Errorf("store: resolve the handle's apps: %w", err)
		}
		if !strings.HasPrefix(name, "_") {
			names = append(names, name)
			kept = append(kept, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: resolve the handle's apps: %w", err)
	}
	slices.Sort(kept)
	nb, _ := json.Marshal(names)
	ib, _ := json.Marshal(kept)
	n.done, n.names, n.namesJSON, n.ids, n.idsJSON = true, names, string(nb), kept, string(ib)
	return n, nil
}

// Q returns the handle's executor.
//
// What isolates organisations and apps is the store's structure: raw SQL
// lives only in internal/store (TestStoreScopedOnly), every statement is a
// fixed string in reviewed code, and the leak test runs every scoped
// method against two organisations of two apps each. The check Q makes is
// a second line of defence: it proves the markers are present in the
// forms below, not that a statement is safe.
//
//   - Any unqualified identifier equal to an owned table's name is a
//     reference to it (so a column named like one, such as api_tokens.apps,
//     must be qualified). Each reference needs "[q.]org_id = @sg_org" and,
//     on an app-owned table, AppPredicate (AppIDPredicate on apps and
//     audit) as whole conjuncts, joined by AND at the top level of its own
//     ON or of its statement's WHERE, with no OR at that level. q is the
//     reference's alias, or its name when it has none.
//   - An INSERT into an owned table lists its columns and takes VALUES
//     tuples in which org_id is exactly @sg_org and the app column exactly
//     @<column> (@app, @id on apps, @app_id on audit), a named argument the
//     handle checks: a write outside the handle's apps is ErrOutOfScope.
//     INSERT … SELECT, REPLACE, OR REPLACE and ON CONFLICT on owned tables
//     are refused, and so is an UPDATE that assigns org_id or the app
//     column. An app-scoped handle never writes an organisation-level row
//     (an empty app_id); only an all-apps handle does.
//   - role_permissions is read only beside roles (which carries org_id),
//     and written only by the store's named operations.
//   - The box's tables (ExceptionTables: organisations, accounts,
//     sessions, OAuth clients, codes and refresh tokens, the node ring's
//     and its grants)
//     are refused, whatever the statement's markers: they belong to no
//     organisation's handle, and the store's named operations reach them.
//   - Arguments are named (sql.Named), each name once, never sg_*; a
//     parameter named sg_* is one of the markers exactly; one statement at
//     a time, beginning with SELECT, INSERT, UPDATE, DELETE, WITH or
//     VALUES, with no NUL byte. RIGHT and FULL joins are refused on a
//     statement naming an owned table, and the engine's own tables
//     (sqlite_*, pragma_*, dbstat) on any.
//
// Known limits, the check being no SQL parser: a conjunct is found by its
// tokens at the top level of a WHERE or ON, so one wrapped in an
// expression that is not a conjunction (a CASE's branch, say) still
// counts; and role_permissions is accepted beside roles without its
// role_id being joined to roles.id. More generally, the check mirrors
// SQLite's tokenizer only for the shapes it knows; a statement shape where
// the two would read different tokens (a Tcl-style parameter, @x(...), is
// one, now refused) can show the check one statement and run another.
// That is why the guarantee rests on the store's structure.
//
// The handle binds sg_org, sg_all and, when used, sg_apps (the names) and
// sg_app_ids (the ids, without pseudo-apps).
func (sc *Scoped) Q() ScopedQuerier { return scopedQuerier{sc} }

type scopedQuerier struct{ sc *Scoped }

func (q scopedQuerier) bind(ctx context.Context, query string, args []any) ([]any, error) {
	sc := q.sc
	if sc.scope.org == "" {
		return nil, fmt.Errorf("%w: a handle needs an organisation", ErrOutOfScope)
	}
	chk, err := checkStatement(query, args, false)
	if err != nil {
		return nil, err
	}
	for _, w := range chk.inserts {
		check := sc.checkApp
		if w.byID {
			check = sc.checkAppID
		}
		if err := check(ctx, w.value); err != nil {
			if errors.Is(err, ErrOutOfScope) {
				return nil, fmt.Errorf("%w: a write to %s", ErrOutOfScope, w.table)
			}
			return nil, err
		}
	}
	all := 0
	if sc.scope.apps.All {
		all = 1
	}
	out := append(slices.Clip(args), sql.Named("sg_org", sc.scope.org), sql.Named("sg_all", all))
	if chk.usesApps || chk.usesAppIDs {
		namesJSON, idsJSON := "[]", "[]"
		if !sc.scope.apps.All {
			n, err := sc.resolve(ctx)
			if err != nil {
				return nil, err
			}
			namesJSON, idsJSON = n.namesJSON, n.idsJSON
		}
		out = append(out, sql.Named("sg_apps", namesJSON), sql.Named("sg_app_ids", idsJSON))
	}
	return out, nil
}

func (q scopedQuerier) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	bound, err := q.bind(ctx, query, args)
	if err != nil {
		return nil, err
	}
	return q.sc.st.q.ExecContext(ctx, query, bound...)
}

func (q scopedQuerier) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	bound, err := q.bind(ctx, query, args)
	if err != nil {
		return nil, err
	}
	return q.sc.st.q.QueryContext(ctx, query, bound...)
}

func (q scopedQuerier) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	bound, err := q.bind(ctx, query, args)
	if err != nil {
		return refusedRow(ctx, q.sc.st.q, err)
	}
	return q.sc.st.q.QueryRowContext(ctx, query, bound...)
}

// refusal carries a refusal into a *sql.Row, which only database/sql can
// make: converting the argument fails with err, and Row.Scan returns it
// (errors.Is finds it). Nothing reaches the database.
type refusal struct{ err error }

func (r refusal) Value() (driver.Value, error) { return nil, r.err }

func refusedRow(ctx context.Context, q Querier, err error) *sql.Row {
	return q.QueryRowContext(ctx, `SELECT 1`, refusal{err})
}

// NodeScoped is the store bound to one node's work: it binds @sg_node and
// @sg_node_orgs, the organisations the node is granted to (node_grants),
// read once per handle. Nodes are the box's: a node's work spans every
// app of every organisation it is granted to.
type NodeScoped struct {
	st   *Store
	node string
	orgs *nodeOrgs
}

// nodeOrgs is a node handle's granted organisations, resolved once.
type nodeOrgs struct {
	mu   sync.Mutex
	done bool
	ids  []string
	json string
}

// ForNode returns a handle on node nodeID's work, in every organisation it
// is granted to. Allowlisted callers only (TestStoreScopedOnly): the node
// principal's own handle and composition.
func (s *Store) ForNode(nodeID string) *NodeScoped {
	return &NodeScoped{st: s, node: nodeID, orgs: &nodeOrgs{}}
}

// Node returns the handle's node.
func (nc *NodeScoped) Node() string { return nc.node }

// In returns a handle on the same node bound to tx, a Store a Tx callback
// was given, so a write through the handle joins that transaction. It
// reads the node's grants again, inside tx.
func (nc *NodeScoped) In(tx *Store) *NodeScoped {
	return &NodeScoped{st: tx, node: nc.node, orgs: &nodeOrgs{}}
}

// Tx runs fn in a transaction, with a handle on the same node bound to
// it. Nested calls join the outer transaction.
func (nc *NodeScoped) Tx(ctx context.Context, fn func(*NodeScoped) error) error {
	return nc.st.Tx(ctx, func(tx *Store) error { return fn(nc.In(tx)) })
}

// check refuses a handle with no node, before a named operation of the
// node ring (which does not go through Q) reads a row.
func (nc *NodeScoped) check() error {
	if nc.node == "" {
		return fmt.Errorf("%w: a node handle needs a node", ErrOutOfScope)
	}
	return nil
}

// Orgs returns the organisations the handle's node is granted to, sorted,
// read once per handle. A node with no grant has none.
func (nc *NodeScoped) Orgs(ctx context.Context) ([]string, error) {
	o, err := nc.resolve(ctx)
	if err != nil {
		return nil, err
	}
	return slices.Clone(o.ids), nil
}

func (nc *NodeScoped) resolve(ctx context.Context) (*nodeOrgs, error) {
	if err := nc.check(); err != nil {
		return nil, err
	}
	o := nc.orgs
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.done {
		return o, nil
	}
	ids, err := nc.st.NodeGrants(ctx, nc.node)
	if err != nil {
		return nil, fmt.Errorf("store: resolve the node's grants: %w", err)
	}
	if ids == nil {
		ids = []string{}
	}
	b, _ := json.Marshal(ids)
	o.done, o.ids, o.json = true, ids, string(b)
	return o, nil
}

// checkOrg refuses, with ErrOutOfScope, an organisation the handle's node
// is not granted to.
func (nc *NodeScoped) checkOrg(ctx context.Context, org string) error {
	o, err := nc.resolve(ctx)
	if err != nil {
		return err
	}
	if org == "" || !slices.Contains(o.ids, org) {
		return fmt.Errorf("%w: the node is not granted to the organisation", ErrOutOfScope)
	}
	return nil
}

// Q returns the handle's executor, under Scoped.Q's rules with the node's
// organisations in place of one: each owned-table reference needs
// NodeOrgPredicate("[q.]org_id") at the top level of its ON or WHERE; an
// INSERT writes org_id as @org, a named argument the handle checks against
// Orgs (ErrOutOfScope outside them); and any statement on an owned table
// uses @sg_node. A node's work spans its organisations' apps, so there is
// no app predicate. Like Scoped.Q, it proves the markers are present, not
// that a statement is safe.
func (nc *NodeScoped) Q() ScopedQuerier { return nodeQuerier{nc} }

type nodeQuerier struct{ nc *NodeScoped }

func (q nodeQuerier) bind(ctx context.Context, query string, args []any) ([]any, error) {
	o, err := q.nc.resolve(ctx)
	if err != nil {
		return nil, err
	}
	chk, err := checkStatement(query, args, true)
	if err != nil {
		return nil, err
	}
	for _, org := range chk.orgs {
		if !slices.Contains(o.ids, org) {
			return nil, fmt.Errorf("%w: a node's write for an organisation it is not granted to", ErrOutOfScope)
		}
	}
	return append(slices.Clip(args), sql.Named("sg_node", q.nc.node), sql.Named("sg_node_orgs", o.json)), nil
}

func (q nodeQuerier) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	bound, err := q.bind(ctx, query, args)
	if err != nil {
		return nil, err
	}
	return q.nc.st.q.ExecContext(ctx, query, bound...)
}

func (q nodeQuerier) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	bound, err := q.bind(ctx, query, args)
	if err != nil {
		return nil, err
	}
	return q.nc.st.q.QueryContext(ctx, query, bound...)
}

func (q nodeQuerier) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	bound, err := q.bind(ctx, query, args)
	if err != nil {
		return refusedRow(ctx, q.nc.st.q, err)
	}
	return q.nc.st.q.QueryRowContext(ctx, query, bound...)
}
