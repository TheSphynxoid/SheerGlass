package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"
)

// Nodes are the box's; node_grants says which organisations may use each
// (an exception table: a node's grants are the box's, read and written by
// these named operations, never through a handle).

// GrantNode grants node nodeID to org, recording who did it and when. A
// grant that exists is left as it is. A node whose re-registered key awaits
// another organisation's approval (HoldNodeKey) is granted with that key
// awaiting org's approval too. Another organisation's grant hold
// (HoldNodeGrant) is its own and is not copied: it keeps only that
// organisation off the node.
func (s *Store) GrantNode(ctx context.Context, nodeID, org, by string, at time.Time) error {
	_, err := s.q.ExecContext(ctx, `INSERT INTO node_grants(node_id, org_id, created_at, created_by, key_hold)
		VALUES(?,?,?,?, COALESCE((SELECT MAX(key_hold) FROM node_grants WHERE node_id=? AND grant_hold=0), ''))
		ON CONFLICT(node_id, org_id) DO NOTHING`, nodeID, org, ts(at), by, nodeID)
	return err
}

// HoldNodeGrant holds org's grant of node nodeID for org's approval of the
// node's key as it is now (its key id, or NoKeyHold): until an owner of org
// approves it (ApproveNodeKey), none of org's apps is placed on the node and
// nothing of org's is sealed or sent to it. The node is sealed to for the
// other organisations as before (SealKey counts no such hold). It returns the
// hold.
func (s *Store) HoldNodeGrant(ctx context.Context, nodeID, org string) (string, error) {
	var hold string
	if err := s.q.QueryRowContext(ctx, `SELECT CASE WHEN key_id='' THEN ? ELSE key_id END FROM nodes WHERE id=?`,
		NoKeyHold, nodeID).Scan(&hold); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", err
	}
	res, err := s.q.ExecContext(ctx, `UPDATE node_grants SET key_hold=?, grant_hold=1 WHERE node_id=? AND org_id=?`, hold, nodeID, org)
	if err != nil {
		return "", err
	}
	if n, err := res.RowsAffected(); err != nil {
		return "", err
	} else if n == 0 {
		return "", ErrNotFound
	}
	return hold, nil
}

// ClearNodeKeyHold ends any hold of org's grant of node nodeID: org's own
// join token registered the node's key.
func (s *Store) ClearNodeKeyHold(ctx context.Context, nodeID, org string) error {
	_, err := s.q.ExecContext(ctx, `UPDATE node_grants SET key_hold='', grant_hold=0 WHERE node_id=? AND org_id=?`, nodeID, org)
	return err
}

// NodeGrantHolds maps each organisation of node nodeID whose hold came from
// its grant (HoldNodeGrant) to the key id (or NoKeyHold) it is to approve:
// those of NodeKeyHolds that keep only their own organisation off the node.
func (s *Store) NodeGrantHolds(ctx context.Context, nodeID string) (map[string]string, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT org_id, key_hold FROM node_grants WHERE node_id=? AND key_hold<>'' AND grant_hold=1`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var o, h string
		if err := rows.Scan(&o, &h); err != nil {
			return nil, err
		}
		out[o] = h
	}
	return out, rows.Err()
}

// SetNodeKeyOrg records that org's join token registered node nodeID (and
// so its key): a later grant of the node to org is not held.
func (s *Store) SetNodeKeyOrg(ctx context.Context, nodeID, org string) error {
	_, err := s.q.ExecContext(ctx, `UPDATE nodes SET key_org=? WHERE id=?`, org, nodeID)
	return err
}

// NodeKeyOrg is the organisation whose join token registered node nodeID
// last, "" when that is not known (a node registered before v0.20.0).
func (s *Store) NodeKeyOrg(ctx context.Context, nodeID string) (string, error) {
	var org string
	err := s.q.QueryRowContext(ctx, `SELECT key_org FROM nodes WHERE id=?`, nodeID).Scan(&org)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return org, err
}

// ErrKeyHeld is what sealing to a node's key meets while an organisation
// granted the node has not approved the key it re-registered with
// (HoldNodeKey): nothing is sealed to it, nor sent in the clear.
var ErrKeyHeld = errors.New("store: the node's key awaits an organisation's approval")

// NoKeyHold is the hold of a node that re-registered with no key.
const NoKeyHold = "none"

// HoldNodeKey records that node nodeID's key is now hold (a key id, or
// NoKeyHold) and that every organisation granted the node but org must
// approve it before anything of theirs is sealed to it or sent to it; org's
// own approval is taken as given. A hold that came from a grant
// (HoldNodeGrant) stays one: that organisation has nothing on the node. It
// returns the organisations whose approval is now awaited, by id.
func (s *Store) HoldNodeKey(ctx context.Context, nodeID, org, hold string) ([]string, error) {
	if hold == "" {
		return nil, errors.New("store: hold node key: no key id")
	}
	if _, err := s.q.ExecContext(ctx, `UPDATE node_grants SET key_hold=CASE WHEN org_id=? THEN '' ELSE ? END,
		grant_hold=CASE WHEN org_id=? THEN 0 ELSE grant_hold END WHERE node_id=?`,
		org, hold, org, nodeID); err != nil {
		return nil, err
	}
	held, err := s.NodeKeyHolds(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(held))
	for o := range held {
		out = append(out, o)
	}
	slices.Sort(out)
	return out, nil
}

// MoveNodeKeyHolds makes every approval still awaited on node nodeID one of
// its key now, hold: a key that changed while held is approved afresh. It
// reports whether any was awaited.
func (s *Store) MoveNodeKeyHolds(ctx context.Context, nodeID, hold string) (bool, error) {
	res, err := s.q.ExecContext(ctx, `UPDATE node_grants SET key_hold=? WHERE node_id=? AND key_hold<>''`, hold, nodeID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// NodeKeyHolds maps each organisation granted node nodeID whose approval of
// its key is awaited to the key id (or NoKeyHold) it is to approve.
func (s *Store) NodeKeyHolds(ctx context.Context, nodeID string) (map[string]string, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT org_id, key_hold FROM node_grants WHERE node_id=? AND key_hold<>''`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var o, h string
		if err := rows.Scan(&o, &h); err != nil {
			return nil, err
		}
		out[o] = h
	}
	return out, rows.Err()
}

// OrgNodeKeyHolds maps each node granted to org whose key awaits org's
// approval to the key id (or NoKeyHold) it is to approve.
func (s *Store) OrgNodeKeyHolds(ctx context.Context, org string) (map[string]string, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT node_id, key_hold FROM node_grants WHERE org_id=? AND key_hold<>''`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var n, h string
		if err := rows.Scan(&n, &h); err != nil {
			return nil, err
		}
		out[n] = h
	}
	return out, rows.Err()
}

// ApproveNodeKey records org's approval of node nodeID's key hold. It is
// ErrNotFound when org's approval of exactly that key is not awaited.
func (s *Store) ApproveNodeKey(ctx context.Context, nodeID, org, hold string) error {
	res, err := s.q.ExecContext(ctx, `UPDATE node_grants SET key_hold='', grant_hold=0 WHERE node_id=? AND org_id=? AND key_hold=? AND key_hold<>''`,
		nodeID, org, hold)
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

// SealKey is NodeKey for sealing: ErrKeyHeld while an organisation granted
// the node has not approved the key it re-registered with. A hold that came
// from a grant (HoldNodeGrant) is not counted: that organisation has nothing
// on the node, and is left out of what is sent to it.
func (s *Store) SealKey(ctx context.Context, nodeID string) (publicKey, keyID string, err error) {
	var held int
	if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM node_grants WHERE node_id=? AND key_hold<>'' AND grant_hold=0`, nodeID).Scan(&held); err != nil {
		return "", "", err
	}
	if held > 0 {
		return "", "", ErrKeyHeld
	}
	return s.NodeKey(ctx, nodeID)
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
