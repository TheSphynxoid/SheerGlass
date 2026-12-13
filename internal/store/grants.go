package store

import (
	"context"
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
