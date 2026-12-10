package store

import "context"

// The node ring's own rows. nodes and node_reports are exception tables
// (ExceptionTables): A2b makes nodes the box's, so these are named *Store
// operations, not a scoped handle's. Each names one organisation's rows.

// NodeReport is a node's latest stored report, as the node sent it.
type NodeReport struct {
	NodeID string
	Body   string
}

// NodeReports lists the latest stored report of each of org's nodes,
// ordered by node id.
func (s *Store) NodeReports(ctx context.Context, org string) ([]NodeReport, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT node_id, body FROM node_reports WHERE org_id=? ORDER BY node_id`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodeReport
	for rows.Next() {
		var r NodeReport
		if err := rows.Scan(&r.NodeID, &r.Body); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RollingNodeReports is NodeReports of org's nodes whose agent said it can
// roll a container (nodes.rolling), ordered by node id.
func (s *Store) RollingNodeReports(ctx context.Context, org string) ([]NodeReport, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT r.node_id, r.body FROM node_reports r
		JOIN nodes n ON n.org_id=r.org_id AND n.id=r.node_id
		WHERE r.org_id=? AND n.rolling<>0 ORDER BY r.node_id`, org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodeReport
	for rows.Next() {
		var r NodeReport
		if err := rows.Scan(&r.NodeID, &r.Body); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
