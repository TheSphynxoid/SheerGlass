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

// Unscoped returns the store's raw executor, for the allowlisted callers
// that work across organisations or before a principal exists; reason
// says why, for the reader of the allowlist.
func Unscoped(s *Store, reason string) Querier {
	_ = reason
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

// appNames is the handle's app names, resolved from apps once.
type appNames struct {
	mu    sync.Mutex
	done  bool
	names []string
	json  string
}

// For returns a handle on sc's organisation and apps.
func (s *Store) For(sc Scope) *Scoped {
	return &Scoped{st: s, scope: sc, names: &appNames{}}
}

// Org returns the handle's organisation.
func (sc *Scoped) Org() string { return sc.scope.org }

// Apps returns the handle's apps (a copy).
func (sc *Scoped) Apps() AppSet {
	return AppSet{All: sc.scope.apps.All, IDs: slices.Clone(sc.scope.apps.IDs)}
}

// Tx runs fn in a transaction, with a handle of the same scope bound to it.
// Nested calls join the outer transaction.
func (sc *Scoped) Tx(ctx context.Context, fn func(*Scoped) error) error {
	return sc.st.Tx(ctx, func(tx *Store) error {
		inner := &appNames{}
		sc.names.mu.Lock()
		if sc.names.done {
			*inner = appNames{done: true, names: sc.names.names, json: sc.names.json}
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
	names, _, err := sc.appNames(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(names, name) {
		return ErrOutOfScope
	}
	return nil
}

// checkAppID is CheckApp for an app id.
func (sc *Scoped) checkAppID(_ context.Context, id string) error {
	if sc.scope.org == "" {
		return ErrOutOfScope
	}
	if sc.scope.apps.All {
		return nil
	}
	if id == "" || !slices.Contains(sc.scope.apps.IDs, id) {
		return ErrOutOfScope
	}
	return nil
}

// appNames resolves the handle's app ids to names, once. Pseudo-apps are
// never apps rows, and are left out whatever a row says.
func (sc *Scoped) appNames(ctx context.Context) ([]string, string, error) {
	n := sc.names
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.done {
		return n.names, n.json, nil
	}
	ids, _ := json.Marshal(sc.scope.apps.IDs) // a []string always marshals
	rows, err := sc.st.q.QueryContext(ctx, `SELECT name FROM apps WHERE org_id=@sg_org
		AND id IN (SELECT value FROM json_each(@sg_app_ids)) ORDER BY name`,
		sql.Named("sg_org", sc.scope.org), sql.Named("sg_app_ids", string(ids)))
	if err != nil {
		return nil, "", fmt.Errorf("store: resolve the handle's apps: %w", err)
	}
	defer rows.Close()
	names := []string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, "", fmt.Errorf("store: resolve the handle's apps: %w", err)
		}
		if !strings.HasPrefix(name, "_") {
			names = append(names, name)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("store: resolve the handle's apps: %w", err)
	}
	b, _ := json.Marshal(names)
	n.done, n.names, n.json = true, names, string(b)
	return n.names, n.json, nil
}

// Q returns the handle's executor. A statement that names an owned table
// must use @sg_org for each; a read, update or delete of an app-owned
// table must hold AppPredicate (AppIDPredicate on apps and audit) for each
// reference; an INSERT into one must pass the app as the named argument of
// the table's app column, and is refused with ErrOutOfScope outside the
// handle's apps. Arguments are named (sql.Named), never sg_*: the handle
// binds sg_org, sg_all, sg_apps and sg_app_ids itself.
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
	ids, _ := json.Marshal(sc.scope.apps.IDs)
	if sc.scope.apps.All {
		ids = []byte("[]")
	}
	out := append(slices.Clip(args),
		sql.Named("sg_org", sc.scope.org),
		sql.Named("sg_all", all),
		sql.Named("sg_app_ids", string(ids)))
	if chk.usesApps {
		namesJSON := "[]"
		if !sc.scope.apps.All {
			_, namesJSON, err = sc.appNames(ctx)
			if err != nil {
				return nil, err
			}
		}
		out = append(out, sql.Named("sg_apps", namesJSON))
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

// NodeScoped is the store bound to one node's work: it binds @sg_org and
// @sg_node. A2b drops the organisation, when nodes become the box's.
type NodeScoped struct {
	st        *Store
	org, node string
}

// ForNode returns a handle on node nodeID's work in org.
func (s *Store) ForNode(org, nodeID string) *NodeScoped {
	return &NodeScoped{st: s, org: org, node: nodeID}
}

// Node returns the handle's node.
func (nc *NodeScoped) Node() string { return nc.node }

// Q returns the handle's executor: a statement that names an owned table
// must use @sg_org for each and @sg_node; arguments are named, never sg_*.
func (nc *NodeScoped) Q() ScopedQuerier { return nodeQuerier{nc} }

type nodeQuerier struct{ nc *NodeScoped }

func (q nodeQuerier) bind(query string, args []any) ([]any, error) {
	if q.nc.org == "" || q.nc.node == "" {
		return nil, fmt.Errorf("%w: a node handle needs an organisation and a node", ErrOutOfScope)
	}
	if _, err := checkStatement(query, args, true); err != nil {
		return nil, err
	}
	return append(slices.Clip(args), sql.Named("sg_org", q.nc.org), sql.Named("sg_node", q.nc.node)), nil
}

func (q nodeQuerier) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	bound, err := q.bind(query, args)
	if err != nil {
		return nil, err
	}
	return q.nc.st.q.ExecContext(ctx, query, bound...)
}

func (q nodeQuerier) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	bound, err := q.bind(query, args)
	if err != nil {
		return nil, err
	}
	return q.nc.st.q.QueryContext(ctx, query, bound...)
}

func (q nodeQuerier) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	bound, err := q.bind(query, args)
	if err != nil {
		return refusedRow(ctx, q.nc.st.q, err)
	}
	return q.nc.st.q.QueryRowContext(ctx, query, bound...)
}
