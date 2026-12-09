// Package store keeps SheerGlass desired state in SQLite. Every record is
// scoped by org_id.
package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// ErrNotFound is returned when a requested record does not exist.
var ErrNotFound = errors.New("store: not found")

// Querier is the executor shared by *sql.DB and *sql.Tx.
type Querier interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

// Store is the state store. A Store passed to a Tx callback is bound to the
// transaction; repository methods behave identically on both.
type Store struct {
	db *sql.DB
	q  Querier
	tx bool
}

// Open opens (creating if needed) the database at path and applies migrations.
func Open(path string) (*Store, error) {
	db, err := openDB(path)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db, q: db}
	if err := s.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.FillOrgPrefixes(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// openDB opens the database at path read-write with the store's pragmas,
// changing nothing in it.
func openDB(path string) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(abs), "/")}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "synchronous(NORMAL)")
	// BEGIN IMMEDIATE: write transactions wait on busy_timeout instead of failing
	// with SQLITE_BUSY_SNAPSHOT when a read-then-write tx is upgraded.
	q.Add("_txlock", "immediate")
	u.RawQuery = q.Encode()
	return sql.Open("sqlite", u.String())
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// DB exposes the underlying handle so other packages can run their own queries.
func (s *Store) DB() *sql.DB { return s.db }

// Q returns the executor bound to this store (the transaction inside Tx), so
// other packages can join a transaction opened with Tx.
func (s *Store) Q() Querier { return s.q }

func (s *Store) migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL)`); err != nil {
		return err
	}
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return err
	}
	type mig struct {
		version int
		name    string
	}
	var migs []mig
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".sql") {
			continue
		}
		num, _, ok := strings.Cut(name, "_")
		v, err := strconv.Atoi(num)
		if !ok || err != nil {
			return fmt.Errorf("store: bad migration name %q", name)
		}
		migs = append(migs, mig{v, name})
	}
	sort.Slice(migs, func(i, j int) bool { return migs[i].version < migs[j].version })
	for _, m := range migs {
		body, err := migrationFS.ReadFile("migrations/" + m.name)
		if err != nil {
			return err
		}
		err = s.Tx(ctx, func(tx *Store) error {
			var n int
			if err := tx.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version=?`, m.version).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				return nil
			}
			if _, err := tx.q.ExecContext(ctx, string(body)); err != nil {
				return err
			}
			_, err := tx.q.ExecContext(ctx, `INSERT INTO schema_migrations(version,name,applied_at) VALUES(?,?,?)`,
				m.version, m.name, time.Now().UnixNano())
			return err
		})
		if err != nil {
			return fmt.Errorf("store: migration %s: %w", m.name, err)
		}
	}
	return nil
}

// Tx runs fn in a transaction, committing on nil and rolling back on error.
// Nested calls join the outer transaction.
func (s *Store) Tx(ctx context.Context, fn func(*Store) error) error {
	if s.tx {
		return fn(s)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(&Store{db: s.db, q: tx, tx: true}); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Backup writes a consistent snapshot of the database to destPath, which must
// not already exist.
func (s *Store) Backup(ctx context.Context, destPath string) error {
	_, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, destPath)
	return err
}

func ts(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func fromTS(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

// PutSpec stores a new version of an app's spec and returns its version.
func (s *Store) PutSpec(ctx context.Context, org, app string, raw []byte, digest string) (int, error) {
	var v int
	err := s.q.QueryRowContext(ctx, `INSERT INTO specs(org_id,app,version,raw,digest,created_at)
		SELECT ?,?,COALESCE(MAX(version),0)+1,?,?,? FROM specs WHERE org_id=? AND app=?
		RETURNING version`, org, app, raw, digest, time.Now().UnixNano(), org, app).Scan(&v)
	return v, err
}

// LatestSpec returns the newest spec for an app.
func (s *Store) LatestSpec(ctx context.Context, org, app string) ([]byte, int, error) {
	var raw []byte
	var v int
	err := s.q.QueryRowContext(ctx, `SELECT raw,version FROM specs WHERE org_id=? AND app=?
		ORDER BY version DESC LIMIT 1`, org, app).Scan(&raw, &v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, ErrNotFound
	}
	return raw, v, err
}

// Spec returns one version of an app's spec; ErrNotFound if there is none.
func (s *Store) Spec(ctx context.Context, org, app string, version int) ([]byte, error) {
	var raw []byte
	err := s.q.QueryRowContext(ctx, `SELECT raw FROM specs WHERE org_id=? AND app=? AND version=?`, org, app, version).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return raw, err
}

// Override is a per-app value that takes precedence over the spec file.
type Override struct {
	Path, Value, Actor string
	At                 time.Time
}

// PutOverride sets (or replaces) an override.
func (s *Store) PutOverride(ctx context.Context, org, app, path, value, actor string) error {
	_, err := s.q.ExecContext(ctx, `INSERT INTO overrides(org_id,app,path,value,actor,at) VALUES(?,?,?,?,?,?)
		ON CONFLICT(org_id,app,path) DO UPDATE SET value=excluded.value, actor=excluded.actor, at=excluded.at`,
		org, app, path, value, actor, time.Now().UnixNano())
	return err
}

// DeleteOverride removes an override; ErrNotFound if there is none.
func (s *Store) DeleteOverride(ctx context.Context, org, app, path string) error {
	res, err := s.q.ExecContext(ctx, `DELETE FROM overrides WHERE org_id=? AND app=? AND path=?`, org, app, path)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// Overrides lists an app's overrides ordered by path.
func (s *Store) Overrides(ctx context.Context, org, app string) ([]Override, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT path,value,actor,at FROM overrides WHERE org_id=? AND app=? ORDER BY path`, org, app)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Override
	for rows.Next() {
		var o Override
		var at int64
		if err := rows.Scan(&o.Path, &o.Value, &o.Actor, &at); err != nil {
			return nil, err
		}
		o.At = fromTS(at)
		out = append(out, o)
	}
	return out, rows.Err()
}

// Disk describes one filesystem on a node.
type Disk struct {
	Mount     string
	SizeBytes int64
	FreeBytes int64
}

// GPU describes one GPU on a node.
type GPU struct {
	Model    string
	MemoryMB int
}

// Node is a registered host.
type Node struct {
	ID, Name, Arch, Location, Availability string
	CPUs                                   int
	MemoryMB                               int
	Disks                                  []Disk
	GPUs                                   []GPU
	LastSeen                               time.Time
	// PublicKey (base64) and KeyID are the node's sealing key; empty for a
	// node that sent none. UpsertNode never writes them (SetNodeKey does).
	PublicKey, KeyID string
}

// UpsertNode inserts or replaces a node.
func (s *Store) UpsertNode(ctx context.Context, org string, n Node) error {
	disks, err := json.Marshal(n.Disks)
	if err != nil {
		return err
	}
	gpus, err := json.Marshal(n.GPUs)
	if err != nil {
		return err
	}
	_, err = s.q.ExecContext(ctx, `INSERT INTO nodes(org_id,id,name,arch,location,availability,cpus,memory_mb,disks,gpus,last_seen)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(org_id,id) DO UPDATE SET name=excluded.name, arch=excluded.arch, location=excluded.location,
		availability=excluded.availability, cpus=excluded.cpus, memory_mb=excluded.memory_mb,
		disks=excluded.disks, gpus=excluded.gpus, last_seen=excluded.last_seen`,
		org, n.ID, n.Name, n.Arch, n.Location, n.Availability, n.CPUs, n.MemoryMB, string(disks), string(gpus), ts(n.LastSeen))
	return err
}

// SetNodeKey stores a node's public key and its id, and reports whether that
// changed what was stored and whether it replaced a different earlier key (a
// rotation). An empty key clears it. The node must exist.
func (s *Store) SetNodeKey(ctx context.Context, org, nodeID, publicKey, keyID string, at time.Time) (changed, rotated bool, err error) {
	old, _, err := s.NodeKey(ctx, org, nodeID)
	if err != nil {
		return false, false, err
	}
	if old == publicKey {
		return false, false, nil
	}
	if _, err := s.q.ExecContext(ctx, `UPDATE nodes SET public_key=?, key_id=?, key_at=? WHERE org_id=? AND id=?`,
		publicKey, keyID, ts(at), org, nodeID); err != nil {
		return false, false, err
	}
	return true, old != "" && publicKey != "", nil
}

// NodeKey returns a node's public key and its id, both empty when it has
// none. A node that does not exist is ErrNotFound.
func (s *Store) NodeKey(ctx context.Context, org, nodeID string) (publicKey, keyID string, err error) {
	err = s.q.QueryRowContext(ctx, `SELECT public_key, key_id FROM nodes WHERE org_id=? AND id=?`, org, nodeID).
		Scan(&publicKey, &keyID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	return publicKey, keyID, err
}

// SetNodeRolling stores whether a node's agent can roll a container (it
// says so on its assignment poll), and reports whether that changed what was
// stored. A node that does not exist is ErrNotFound.
func (s *Store) SetNodeRolling(ctx context.Context, org, nodeID string, on bool) (changed bool, err error) {
	// Read first, so a poll that changes nothing writes nothing.
	cur, err := s.NodeRolling(ctx, org, nodeID)
	if err != nil || cur == on {
		return false, err
	}
	v := 0
	if on {
		v = 1
	}
	// One conditional statement, so two polls at once cannot both see a
	// change.
	res, err := s.q.ExecContext(ctx, `UPDATE nodes SET rolling=? WHERE org_id=? AND id=? AND rolling<>?`, v, org, nodeID, v)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// NodeRolling reports whether a node's agent said it can roll a container.
// A node that does not exist is ErrNotFound.
func (s *Store) NodeRolling(ctx context.Context, org, nodeID string) (bool, error) {
	var v int
	err := s.q.QueryRowContext(ctx, `SELECT rolling FROM nodes WHERE org_id=? AND id=?`, org, nodeID).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	return v != 0, err
}

// Nodes lists an organisation's nodes ordered by id.
func (s *Store) Nodes(ctx context.Context, org string) ([]Node, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT id,name,arch,location,availability,cpus,memory_mb,disks,gpus,last_seen,public_key,key_id
		FROM nodes WHERE org_id=? ORDER BY id`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		var n Node
		var disks, gpus string
		var seen int64
		if err := rows.Scan(&n.ID, &n.Name, &n.Arch, &n.Location, &n.Availability, &n.CPUs, &n.MemoryMB, &disks, &gpus, &seen, &n.PublicKey, &n.KeyID); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(disks), &n.Disks); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(gpus), &n.GPUs); err != nil {
			return nil, err
		}
		n.LastSeen = fromTS(seen)
		out = append(out, n)
	}
	return out, rows.Err()
}

// PutAssignment stores a node's assignment and returns its new generation,
// which strictly increases per node.
func (s *Store) PutAssignment(ctx context.Context, org, nodeID string, a []byte) (int64, error) {
	var g int64
	err := s.q.QueryRowContext(ctx, `INSERT INTO assignments(org_id,node_id,generation,body) VALUES(?,?,1,?)
		ON CONFLICT(org_id,node_id) DO UPDATE SET generation=generation+1, body=excluded.body
		RETURNING generation`, org, nodeID, a).Scan(&g)
	return g, err
}

// RaiseGeneration lifts a node's generation counter to gen when it is lower,
// leaving the stored assignment body unchanged (a node without one gets an
// empty body "{}"). It returns the previous generation (0 if none) and
// whether it raised it. It is for a control plane that lost state (restored
// from an older backup) meeting an agent that applied a higher generation,
// so the next PutAssignment hands out a generation the agent accepts.
func (s *Store) RaiseGeneration(ctx context.Context, org, nodeID string, gen int64) (int64, bool, error) {
	var old int64
	err := s.q.QueryRowContext(ctx, `SELECT generation FROM assignments WHERE org_id=? AND node_id=?`, org, nodeID).Scan(&old)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, false, err
	}
	if gen <= old {
		return old, false, nil
	}
	_, err = s.q.ExecContext(ctx, `INSERT INTO assignments(org_id,node_id,generation,body) VALUES(?,?,?,'{}')
		ON CONFLICT(org_id,node_id) DO UPDATE SET generation=excluded.generation
		WHERE assignments.generation < excluded.generation`, org, nodeID, gen)
	if err != nil {
		return 0, false, err
	}
	return old, true, nil
}

// Assignment returns a node's current assignment and generation.
func (s *Store) Assignment(ctx context.Context, org, nodeID string) ([]byte, int64, error) {
	var b []byte
	var g int64
	err := s.q.QueryRowContext(ctx, `SELECT body,generation FROM assignments WHERE org_id=? AND node_id=?`, org, nodeID).Scan(&b, &g)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, ErrNotFound
	}
	return b, g, err
}

// Deployment records one rollout of an app. State is "pending", "running",
// "done" or "failed".
type Deployment struct {
	ID, OrgID, App string
	SpecVersion    int
	Images         map[string]string
	State          string
	Error          string
	Actor          string
	// Commit is the git commit the deployment came from ("" if unknown).
	Commit     string
	StartedAt  time.Time
	FinishedAt time.Time
	// Warnings are what the deploy could not do outside the machines.
	Warnings []string
}

// PutDeployment inserts or updates a deployment keyed by (OrgID, ID).
func (s *Store) PutDeployment(ctx context.Context, d Deployment) error {
	images, err := json.Marshal(d.Images)
	if err != nil {
		return err
	}
	warnings, err := marshalWarnings(d.Warnings)
	if err != nil {
		return err
	}
	_, err = s.q.ExecContext(ctx, `INSERT INTO deployments(org_id,id,app,spec_version,images,state,error,actor,started_at,finished_at,warnings,commit_sha)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(org_id,id) DO UPDATE SET app=excluded.app, spec_version=excluded.spec_version, images=excluded.images,
		state=excluded.state, error=excluded.error, actor=excluded.actor, started_at=excluded.started_at, finished_at=excluded.finished_at,
		warnings=excluded.warnings, commit_sha=excluded.commit_sha`,
		d.OrgID, d.ID, d.App, d.SpecVersion, string(images), d.State, d.Error, d.Actor, ts(d.StartedAt), ts(d.FinishedAt), warnings, d.Commit)
	return err
}

// SetDeploymentWarnings records a deployment's warnings and nothing else.
func (s *Store) SetDeploymentWarnings(ctx context.Context, org, id string, warnings []string) error {
	w, err := marshalWarnings(warnings)
	if err != nil {
		return err
	}
	res, err := s.q.ExecContext(ctx, `UPDATE deployments SET warnings=? WHERE org_id=? AND id=?`, w, org, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

func marshalWarnings(w []string) (string, error) {
	if w == nil {
		w = []string{}
	}
	b, err := json.Marshal(w)
	return string(b), err
}

const deploymentCols = `id,org_id,app,spec_version,images,state,error,actor,started_at,finished_at,warnings,commit_sha`

type rowScanner interface{ Scan(dest ...any) error }

func scanDeployment(r rowScanner) (Deployment, error) {
	var d Deployment
	var images, warnings string
	var st, fin int64
	if err := r.Scan(&d.ID, &d.OrgID, &d.App, &d.SpecVersion, &images, &d.State, &d.Error, &d.Actor, &st, &fin, &warnings, &d.Commit); err != nil {
		return d, err
	}
	if err := json.Unmarshal([]byte(images), &d.Images); err != nil {
		return d, err
	}
	if err := json.Unmarshal([]byte(warnings), &d.Warnings); err != nil {
		return d, err
	}
	if len(d.Warnings) == 0 {
		d.Warnings = nil
	}
	d.StartedAt, d.FinishedAt = fromTS(st), fromTS(fin)
	return d, nil
}

// Deployment returns one deployment by id; ErrNotFound if there is none.
func (s *Store) Deployment(ctx context.Context, org, id string) (Deployment, error) {
	d, err := scanDeployment(s.q.QueryRowContext(ctx, `SELECT `+deploymentCols+` FROM deployments WHERE org_id=? AND id=?`, org, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Deployment{}, ErrNotFound
	}
	return d, err
}

// Deployments lists an app's deployments, newest first.
func (s *Store) Deployments(ctx context.Context, org, app string) ([]Deployment, error) {
	return s.DeploymentsLimit(ctx, org, app, 0)
}

// DeploymentsLimit lists at most limit of an app's deployments, newest
// first; limit 0 lists them all.
func (s *Store) DeploymentsLimit(ctx context.Context, org, app string, limit int) ([]Deployment, error) {
	if limit <= 0 {
		limit = -1
	}
	rows, err := s.q.QueryContext(ctx, `SELECT `+deploymentCols+`
		FROM deployments WHERE org_id=? AND app=? ORDER BY started_at DESC, id DESC LIMIT ?`, org, app, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Deployment
	for rows.Next() {
		d, err := scanDeployment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
