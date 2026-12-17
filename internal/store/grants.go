package store

import (
	"context"
	"database/sql"
	"time"
)

// Nodes are the box's; node_grants says which organisations may use each
// (an exception table: a node's grants are the box's, read and written by
// these named operations, never through a handle).

// GrantNode grants node nodeID to org, recording who did it and when. A
// grant that exists is left as it is.
func (s *Store) GrantNode(ctx context.Context, nodeID, org, by string, at time.Time) error {
	_, err := s.q.ExecContext(ctx, `INSERT INTO node_grants(node_id, org_id, created_at, created_by) VALUES(?,?,?,?)
		ON CONFLICT(node_id, org_id) DO NOTHING`, nodeID, org, ts(at), by)
	return err
}

// RevokeNodeGrant ends org's grant of node nodeID; ErrNotFound when there
// is none.
func (s *Store) RevokeNodeGrant(ctx context.Context, nodeID, org string) error {
	res, err := s.q.ExecContext(ctx, `DELETE FROM node_grants WHERE node_id=? AND org_id=?`, nodeID, org)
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

// NodeGrants lists the organisations node nodeID is granted to, by id.
func (s *Store) NodeGrants(ctx context.Context, nodeID string) ([]string, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT org_id FROM node_grants WHERE node_id=? ORDER BY org_id`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var o string
		if err := rows.Scan(&o); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// NodeUse is what the handle's apps hold on one node: the apps with a
// fragment there, by name, and the app of each run not finished (queued or
// running), import not reported and backup request not done, asked for
// after a given time (older ones are abandoned), one entry each, by app.
type NodeUse struct {
	Apps, Runs, Imports, BackupRequests []string
}

// Empty reports whether u holds nothing.
func (u NodeUse) Empty() bool {
	return len(u.Apps)+len(u.Runs)+len(u.Imports)+len(u.BackupRequests) == 0
}

// NodeApps counts the handle's apps with a fragment on node nodeID: as many
// as NodeUse lists in Apps, without its other queries.
func (sc *Scoped) NodeApps(ctx context.Context, nodeID string) (int, error) {
	var n int
	err := sc.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM app_fragments
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND node_id=@node`,
		sql.Named("node", nodeID)).Scan(&n)
	return n, err
}

// NodeUse returns what the handle's apps hold on node nodeID: what keeps
// the node's grant to the handle's organisation from being revoked. Imports
// and backup requests made at or before since are left out.
func (sc *Scoped) NodeUse(ctx context.Context, nodeID string, since time.Time) (NodeUse, error) {
	var u NodeUse
	for _, q := range []struct {
		dst   *[]string
		query string
		since bool
	}{
		{&u.Apps, `SELECT app FROM app_fragments WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
			AND node_id=@node ORDER BY app`, false},
		{&u.Runs, `SELECT app FROM runs WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
			AND node_id=@node AND state IN ('queued','running') ORDER BY app, id`, false},
		{&u.Imports, `SELECT app FROM imports WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
			AND node_id=@node AND done_at=0 AND created_at>@since ORDER BY app, id`, true},
		{&u.BackupRequests, `SELECT app FROM backup_requests WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
			AND node_id=@node AND done_at=0 AND created_at>@since ORDER BY app, id`, true},
	} {
		args := []any{sql.Named("node", nodeID)}
		if q.since {
			args = append(args, sql.Named("since", since.UnixNano()))
		}
		rows, err := sc.Q().QueryContext(ctx, q.query, args...)
		if err != nil {
			return NodeUse{}, err
		}
		for rows.Next() {
			var app string
			if err := rows.Scan(&app); err != nil {
				rows.Close()
				return NodeUse{}, err
			}
			*q.dst = append(*q.dst, app)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return NodeUse{}, err
		}
	}
	return u, nil
}

// FragmentOrgs lists the organisations, by id, holding a fragment on node
// nodeID, granted or not: composition refuses a node holding the fragments
// of an organisation it is not granted to instead of dropping them. Ids
// only, never a fragment.
func (s *Store) FragmentOrgs(ctx context.Context, nodeID string) ([]string, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT DISTINCT org_id FROM app_fragments WHERE node_id=? ORDER BY org_id`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var o string
		if err := rows.Scan(&o); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
