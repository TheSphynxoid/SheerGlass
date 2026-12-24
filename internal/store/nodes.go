package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
)

// The node ring's own rows. nodes, node_tokens, join_tokens, node_reports,
// assignments and node_grants are exception tables (ExceptionTables):
// nodes are the box's, so these are named *Store operations, not a scoped
// handle's, keyed by node. node_grants says which organisations may use a
// node. A node's work on the owned tables (its runs, backup requests and
// runs, imports, volume usage) goes through its NodeScoped handle, below,
// which reaches the rows of every organisation the node is granted to.

// ErrJoinTokenExpired is an unused join token minted too long ago.
var ErrJoinTokenExpired = errors.New("store: join token expired")

// NodeTokenByHash returns the id and name of the node whose token has hash
// h; ErrNotFound when no token has it or its node is gone.
func (s *Store) NodeTokenByHash(ctx context.Context, h string) (nodeID, nodeName string, err error) {
	err = s.q.QueryRowContext(ctx, `SELECT t.node_id, n.name FROM node_tokens t
		JOIN nodes n ON n.id=t.node_id
		WHERE t.hash=? ORDER BY t.node_id LIMIT 1`, h).Scan(&nodeID, &nodeName)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	return nodeID, nodeName, nil
}

// PutJoinToken stores a join token's hash, minted at at: a node registering
// with it is granted to grantOrg. A non-empty replace is the registered
// node name it may re-bind.
func (s *Store) PutJoinToken(ctx context.Context, grantOrg, hash string, at time.Time, replace string) error {
	_, err := s.q.ExecContext(ctx, `INSERT INTO join_tokens(grant_org, hash, created_at, replace_node) VALUES(?,?,?,?)`,
		grantOrg, hash, ts(at), replace)
	return err
}

// ConsumeJoinToken marks the unused join token with hash h used at now
// and returns the organisation it grants and the node name it may re-bind
// ("" for none). Every unused token's hash is compared in constant time.
// No such unused token is ErrNotFound; one minted ttl or more before now
// is ErrJoinTokenExpired and stays unused. Run it inside a transaction the
// caller rolls back on a refusal.
func (s *Store) ConsumeJoinToken(ctx context.Context, h string, now time.Time, ttl time.Duration) (grantOrg, replace string, err error) {
	rows, err := s.q.QueryContext(ctx, `SELECT grant_org, hash, replace_node, created_at FROM join_tokens WHERE used_at=0`)
	if err != nil {
		return "", "", err
	}
	var match string
	var created int64
	for rows.Next() {
		var o, stored, r string
		var c int64
		if err := rows.Scan(&o, &stored, &r, &c); err != nil {
			rows.Close()
			return "", "", err
		}
		if subtle.ConstantTimeCompare([]byte(h), []byte(stored)) == 1 {
			grantOrg, match, replace, created = o, stored, r, c
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", "", err
	}
	if match == "" {
		return "", "", ErrNotFound
	}
	if now.Sub(time.Unix(0, created)) >= ttl {
		return "", "", ErrJoinTokenExpired
	}
	res, err := s.q.ExecContext(ctx, `UPDATE join_tokens SET used_at=? WHERE hash=? AND used_at=0`, now.UnixNano(), match)
	if err != nil {
		return "", "", err
	}
	if n, err := res.RowsAffected(); err != nil {
		return "", "", err
	} else if n != 1 {
		return "", "", ErrNotFound
	}
	return grantOrg, replace, nil
}

// SetJoinTokenNode records which node registered with the join token hash.
func (s *Store) SetJoinTokenNode(ctx context.Context, hash, nodeID string) error {
	_, err := s.q.ExecContext(ctx, `UPDATE join_tokens SET node_id=? WHERE hash=?`, nodeID, hash)
	return err
}

// PutNodeToken stores nodeID's token hash, minted at at, replacing any
// previous one.
func (s *Store) PutNodeToken(ctx context.Context, nodeID, hash string, at time.Time) error {
	_, err := s.q.ExecContext(ctx, `INSERT INTO node_tokens(node_id, hash, created_at) VALUES(?,?,?)
		ON CONFLICT(node_id) DO UPDATE SET hash=excluded.hash, created_at=excluded.created_at`,
		nodeID, hash, ts(at))
	return err
}

// NodeIDByName returns the id of the box's node named name (the lowest,
// should two share it); ErrNotFound when none does.
func (s *Store) NodeIDByName(ctx context.Context, name string) (string, error) {
	var id string
	err := s.q.QueryRowContext(ctx, `SELECT id FROM nodes WHERE name=? ORDER BY id LIMIT 1`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// TouchNode sets node nodeID's last_seen to at.
func (s *Store) TouchNode(ctx context.Context, nodeID string, at time.Time) error {
	_, err := s.q.ExecContext(ctx, `UPDATE nodes SET last_seen=? WHERE id=?`, ts(at), nodeID)
	return err
}

// NodeName is node nodeID's name; ErrNotFound when there is no such node.
func (s *Store) NodeName(ctx context.Context, nodeID string) (string, error) {
	var name string
	err := s.q.QueryRowContext(ctx, `SELECT name FROM nodes WHERE id=?`, nodeID).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return name, err
}

// SetNodePlainHTTP records whether node nodeID polls over plain HTTP from
// another machine: plain marks it at at, unless it is marked already; not
// plain clears the mark. It reports whether the mark was new.
func (s *Store) SetNodePlainHTTP(ctx context.Context, nodeID string, plain bool, at time.Time) (bool, error) {
	if !plain {
		_, err := s.q.ExecContext(ctx, `UPDATE nodes SET plain_http_at=0 WHERE id=? AND plain_http_at<>0`, nodeID)
		return false, err
	}
	res, err := s.q.ExecContext(ctx, `UPDATE nodes SET plain_http_at=? WHERE id=? AND plain_http_at=0`, ts(at), nodeID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// PutNodeReport stores body as node nodeID's latest report, made at at.
func (s *Store) PutNodeReport(ctx context.Context, nodeID, body string, at time.Time) error {
	return s.Tx(ctx, func(tx *Store) error {
		sealed, err := tx.sealText(ctx, "node_reports", "body_enc", "", body, nodeID)
		if err != nil {
			return err
		}
		_, err = tx.q.ExecContext(ctx, `INSERT INTO node_reports(node_id, body_enc, at) VALUES(?,?,?)
			ON CONFLICT(node_id) DO UPDATE SET body_enc=excluded.body_enc, at=excluded.at`, nodeID, sealed, ts(at))
		return err
	})
}

// NodeReportOf returns node nodeID's latest stored report and when it was
// made; ErrNotFound when it has none, or one that can't be opened: the node
// sends its next one soon.
func (s *Store) NodeReportOf(ctx context.Context, nodeID string) (string, time.Time, error) {
	var sealed atrest.Sealed
	var at int64
	err := s.q.QueryRowContext(ctx, `SELECT body_enc, at FROM node_reports WHERE node_id=?`, nodeID).Scan(&sealed, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return "", time.Time{}, ErrNotFound
	}
	if err != nil {
		return "", time.Time{}, err
	}
	body, ok, err := s.openRecord(ctx, "node_reports", "body_enc", "", sealed, nodeID)
	if err == nil && !ok {
		return "", time.Time{}, fmt.Errorf("%w: it is stored, but %w", ErrNotFound, atrest.ErrCannotOpen)
	}
	return body, fromTS(at), err
}

// AssignmentGeneration returns node nodeID's stored generation; 0 when it
// has no assignment.
func (s *Store) AssignmentGeneration(ctx context.Context, nodeID string) (int64, error) {
	var g int64
	err := s.q.QueryRowContext(ctx, `SELECT generation FROM assignments WHERE node_id=?`, nodeID).Scan(&g)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return g, err
}

// NodeReport is a node's latest stored report, as the node sent it.
type NodeReport struct {
	NodeID string
	Body   string
	At     time.Time // when the node sent it
}

// NodeReports lists the latest stored report of each node granted to org,
// ordered by node id. A report is the node's whole: it may describe
// another organisation's containers on a shared node.
func (s *Store) NodeReports(ctx context.Context, org string) ([]NodeReport, error) {
	return s.scanNodeReports(ctx)(s.q.QueryContext(ctx, `SELECT r.node_id, r.body_enc, r.at FROM node_reports r
		JOIN node_grants g ON g.node_id=r.node_id AND g.org_id=?
		ORDER BY r.node_id`, org))
}

// RollingNodeReports is NodeReports of org's granted nodes whose agent said
// it can roll a container (nodes.rolling), ordered by node id.
func (s *Store) RollingNodeReports(ctx context.Context, org string) ([]NodeReport, error) {
	return s.scanNodeReports(ctx)(s.q.QueryContext(ctx, `SELECT r.node_id, r.body_enc, r.at FROM node_reports r
		JOIN node_grants g ON g.node_id=r.node_id AND g.org_id=?
		JOIN nodes n ON n.id=r.node_id
		WHERE n.rolling<>0 ORDER BY r.node_id`, org))
}

func (s *Store) scanNodeReports(ctx context.Context) func(*sql.Rows, error) ([]NodeReport, error) {
	return func(rows *sql.Rows, err error) ([]NodeReport, error) {
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []NodeReport
		for rows.Next() {
			var r NodeReport
			var body atrest.Sealed
			var at int64
			if err := rows.Scan(&r.NodeID, &body, &at); err != nil {
				return nil, err
			}
			var ok bool
			if r.Body, ok, err = s.openRecord(ctx, "node_reports", "body_enc", "", body, r.NodeID); err != nil {
				return nil, err
			}
			if !ok {
				continue // as if it had sent none yet
			}
			r.At = fromTS(at)
			out = append(out, r)
		}
		return out, rows.Err()
	}
}

// The node's own rows of the node ring, through its handle: each reads or
// writes only the handle's node, and refuses a handle without one.

// Rolling reports whether the node's agent said it can roll a container;
// false for a node that does not exist.
func (nc *NodeScoped) Rolling(ctx context.Context) (bool, error) {
	if err := nc.check(); err != nil {
		return false, err
	}
	on, err := nc.st.NodeRolling(ctx, nc.node)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return on, err
}

// Renames reports whether the node's agent said it can rename a running
// container (rename=1 on its poll); false for a node that does not exist.
func (nc *NodeScoped) Renames(ctx context.Context) (bool, error) {
	if err := nc.check(); err != nil {
		return false, err
	}
	on, err := nc.st.NodeRenames(ctx, nc.node)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return on, err
}

// Settling reports whether a deployment still waits on the node: an app of
// one of its organisations has a fragment on it that no report has settled
// yet, written by a deployment that is still running. Only a report settles
// a fragment, so the server asks for one while this holds.
func (nc *NodeScoped) Settling(ctx context.Context) (bool, error) {
	if err := nc.check(); err != nil {
		return false, err
	}
	var one int
	err := nc.Q().QueryRowContext(ctx, `SELECT 1 FROM app_fragments f
		JOIN deployments d ON d.org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND d.org_id=f.org_id AND d.app=f.app AND d.id=f.deployment
		WHERE f.org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND f.node_id=@sg_node AND f.settled=0 AND d.state='running'
		LIMIT 1`).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// Assignment returns the node's current assignment and generation;
// ErrNotFound when it has none.
func (nc *NodeScoped) Assignment(ctx context.Context) ([]byte, int64, error) {
	if err := nc.check(); err != nil {
		return nil, 0, err
	}
	return nc.st.Assignment(ctx, nc.node)
}

// PutAssignment stores the node's assignment and returns its new
// generation.
func (nc *NodeScoped) PutAssignment(ctx context.Context, a []byte) (int64, error) {
	if err := nc.check(); err != nil {
		return 0, err
	}
	return nc.st.PutAssignment(ctx, nc.node, a)
}

// NodeKey returns the node's public key to seal to and its id, both empty
// when it has none; ErrNotFound for a node that does not exist, ErrKeyHeld
// while an organisation granted the node has not approved its key
// (Store.SealKey).
func (nc *NodeScoped) NodeKey(ctx context.Context) (publicKey, keyID string, err error) {
	if err := nc.check(); err != nil {
		return "", "", err
	}
	return nc.st.SealKey(ctx, nc.node)
}

// NodeRequest is an on-demand request queued for a node: a backup run or
// check (Kind) or an import (Spec, its JSON), of organisation Org's app.
type NodeRequest struct {
	ID, Org, App, Resource, Kind, Spec string
}

// PendingBackupRequests lists the node's backup requests not yet done and
// made after since, oldest first.
func (nc *NodeScoped) PendingBackupRequests(ctx context.Context, since time.Time) ([]NodeRequest, error) {
	rows, err := nc.Q().QueryContext(ctx, `SELECT id, org_id, app, resource, kind FROM backup_requests
		WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND node_id=@sg_node AND done_at=0 AND created_at>@since ORDER BY created_at, rowid`,
		sql.Named("since", since.UnixNano()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodeRequest
	for rows.Next() {
		var r NodeRequest
		if err := rows.Scan(&r.ID, &r.Org, &r.App, &r.Resource, &r.Kind); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FinishBackupRequest marks the node's backup request id of org done at
// at; a request already done, unknown, another node's or another
// organisation's is left as it is.
func (nc *NodeScoped) FinishBackupRequest(ctx context.Context, org, id string, at time.Time) error {
	_, err := nc.Q().ExecContext(ctx, `UPDATE backup_requests SET done_at=@at
		WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND org_id=@org AND node_id=@sg_node AND id=@id AND done_at=0`,
		sql.Named("at", at.UnixNano()), sql.Named("org", org), sql.Named("id", id))
	return err
}

// BackupRun is one run of a backup job, as stored.
type BackupRun struct {
	App, Resource, Target, Kind string
	OK                          bool
	Error                       string
	SizeBytes                   int64
	At                          time.Time
}

// PutBackupRun stores a run the node reported for org, next in org's
// sequence. org must be one the node is granted to (else ErrOutOfScope).
func (nc *NodeScoped) PutBackupRun(ctx context.Context, org string, r BackupRun) error {
	return nc.Tx(ctx, func(tx *NodeScoped) error {
		if err := tx.checkOrg(ctx, org); err != nil {
			return err
		}
		var seq int64
		if err := tx.Q().QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) + 1 FROM backup_runs
			WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND org_id=@org AND @sg_node<>''`, // every node's runs
			sql.Named("org", org)).Scan(&seq); err != nil {
			return err
		}
		errText, err := tx.st.sealText(ctx, "backup_runs", "error_enc", org, r.Error, seq)
		if err != nil {
			return err
		}
		_, err = tx.Q().ExecContext(ctx, `INSERT INTO backup_runs(org_id, seq, node_id, app, resource, target, kind, ok, error_enc, size_bytes, at)
			VALUES(@org, @seq, @sg_node, @app, @resource, @target, @kind, @ok, @error, @size, @at)`,
			sql.Named("org", org), sql.Named("seq", seq), sql.Named("app", r.App), sql.Named("resource", r.Resource),
			sql.Named("target", r.Target), sql.Named("kind", r.Kind), sql.Named("ok", r.OK), sql.Named("error", errText),
			sql.Named("size", r.SizeBytes), sql.Named("at", r.At.UnixNano()))
		return err
	})
}

// PutBackupRun stores a run of the control plane's own (no node), next in
// the organisation's sequence. The sequence counts every app's runs, so
// only an all-apps handle stores one.
func (sc *Scoped) PutBackupRun(ctx context.Context, r BackupRun) error {
	if !sc.scope.apps.All {
		return fmt.Errorf("%w: a backup run's sequence spans every app", ErrOutOfScope)
	}
	return sc.Tx(ctx, func(tx *Scoped) error {
		var seq int64
		if err := tx.Q().QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) + 1 FROM backup_runs
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))`).Scan(&seq); err != nil {
			return err
		}
		errText, err := tx.st.sealText(ctx, "backup_runs", "error_enc", tx.Org(), r.Error, seq)
		if err != nil {
			return err
		}
		_, err = tx.Q().ExecContext(ctx, `INSERT INTO backup_runs(org_id, seq, node_id, app, resource, target, kind, ok, error_enc, size_bytes, at)
			VALUES(@sg_org, @seq, '', @app, @resource, @target, @kind, @ok, @error, @size, @at)`,
			sql.Named("seq", seq), sql.Named("app", r.App), sql.Named("resource", r.Resource), sql.Named("target", r.Target),
			sql.Named("kind", r.Kind), sql.Named("ok", r.OK), sql.Named("error", errText), sql.Named("size", r.SizeBytes),
			sql.Named("at", r.At.UnixNano()))
		return err
	})
}

// PendingImports lists the node's imports not yet reported and asked for
// after since, oldest first.
func (nc *NodeScoped) PendingImports(ctx context.Context, since time.Time) ([]NodeRequest, error) {
	rows, err := nc.Q().QueryContext(ctx, `SELECT id, org_id, app, resource, spec_enc FROM imports
		WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND node_id=@sg_node AND done_at=0 AND created_at>@since ORDER BY created_at, rowid`,
		sql.Named("since", since.UnixNano()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodeRequest
	for rows.Next() {
		var r NodeRequest
		var spec atrest.Sealed
		if err := rows.Scan(&r.ID, &r.Org, &r.App, &r.Resource, &spec); err != nil {
			return nil, err
		}
		var ok bool
		if r.Spec, ok, err = nc.st.openRecord(ctx, "imports", "spec_enc", r.Org, spec, r.ID); err != nil {
			return nil, err
		}
		if !ok {
			continue // never handed out: it runs out and counts as failed
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FinishImport records the outcome of the node's import id, done at at:
// whether it went well, its error and its result (JSON). It is ErrNotFound
// for an import that is unknown or another node's.
func (nc *NodeScoped) FinishImport(ctx context.Context, id string, ok bool, errText, result string, at time.Time) error {
	return nc.Tx(ctx, func(tx *NodeScoped) error {
		var org string
		err := tx.Q().QueryRowContext(ctx, `SELECT org_id FROM imports
			WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND node_id=@sg_node AND id=@id`, sql.Named("id", id)).Scan(&org)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		errSealed, err := tx.st.sealText(ctx, "imports", "error_enc", org, errText, id)
		if err != nil {
			return err
		}
		resSealed, err := tx.st.sealText(ctx, "imports", "result_enc", org, result, id)
		if err != nil {
			return err
		}
		return found(tx.Q().ExecContext(ctx, `UPDATE imports SET done_at=@at, ok=@ok, error_enc=@error, result_enc=@result
			WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND org_id=@org AND node_id=@sg_node AND id=@id`,
			sql.Named("at", at.UnixNano()), sql.Named("ok", ok), sql.Named("error", errSealed), sql.Named("result", resSealed),
			sql.Named("org", org), sql.Named("id", id)))
	})
}

// VolumeUsage is one volume's measured use on a node.
type VolumeUsage struct {
	Name                string
	UsedBytes, CapBytes int64
}

// PutVolumeUsage replaces the node's stored volume usage for org with
// vols, measured at at. Of two entries for one volume, the last is kept.
// org must be one the node is granted to (else ErrOutOfScope).
func (nc *NodeScoped) PutVolumeUsage(ctx context.Context, org string, vols []VolumeUsage, at time.Time) error {
	return nc.Tx(ctx, func(tx *NodeScoped) error {
		if err := tx.checkOrg(ctx, org); err != nil {
			return err
		}
		if _, err := tx.Q().ExecContext(ctx, `DELETE FROM volume_usage
			WHERE org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND org_id=@org AND node_id=@sg_node`,
			sql.Named("org", org)); err != nil {
			return err
		}
		last := map[string]int{}
		for i, v := range vols {
			last[v.Name] = i
		}
		for i, v := range vols {
			if last[v.Name] != i {
				continue
			}
			if _, err := tx.Q().ExecContext(ctx, `INSERT INTO volume_usage(org_id, node_id, name, used_bytes, cap_bytes, at)
				VALUES(@org, @sg_node, @name, @used, @cap, @at)`,
				sql.Named("org", org), sql.Named("name", v.Name), sql.Named("used", v.UsedBytes), sql.Named("cap", v.CapBytes),
				sql.Named("at", at.UnixNano())); err != nil {
				return err
			}
		}
		return nil
	})
}

// NodeVolumeUse adds up the measured use of the organisation's volumes on
// node nodeID, and is when the oldest of the figures was reported:
// ErrNotFound when none is measured there. The figures have no app, so only
// a handle on every app reads them (else ErrOutOfScope).
func (sc *Scoped) NodeVolumeUse(ctx context.Context, nodeID string) (used int64, at time.Time, err error) {
	if !sc.AppSet().All {
		return 0, time.Time{}, fmt.Errorf("%w: volume use is the organisation's", ErrOutOfScope)
	}
	var n, oldest int64
	if err := sc.Q().QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(used_bytes), 0), COALESCE(MIN(at), 0) FROM volume_usage
		WHERE org_id=@sg_org AND node_id=@node`, sql.Named("node", nodeID)).Scan(&n, &used, &oldest); err != nil {
		return 0, time.Time{}, err
	}
	if n == 0 {
		return 0, time.Time{}, ErrNotFound
	}
	return used, fromTS(oldest), nil
}
