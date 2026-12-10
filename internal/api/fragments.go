package api

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A node runs many apps. Each app's part of a node's assignment (its
// fragment, as resolve returns it) is kept per node; the node's assignment is
// the union of its fragments, ordered by app and then by each fragment's own
// order, followed on the ingress node by the ingress containers and on the
// telemetry node by the telemetry containers.

// replaceFragments makes frags (node id -> fragment) app's only fragments,
// recomposes every node that gains, keeps or loses one, and returns those
// nodes' new generations. It must run inside a transaction. plat (nil for
// none) adds the platform containers; targets are the backup targets with
// their passwords (see backupTargets).
//
// all is composition's handle, bound to tx: every app of the organisation,
// since a node's assignment carries every app placed on it.
func replaceFragments(ctx context.Context, tx *store.Store, all *store.Scoped, app, deployment string, frags map[string]*model.Assignment, plat *platform, targets map[string]model.BackupTarget) (map[string]int64, error) {
	org := all.Org()
	var affected []string
	rows, err := tx.Q().QueryContext(ctx, `SELECT node_id FROM app_fragments WHERE org_id=? AND app=?`, org, app)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, err
		}
		affected = append(affected, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if _, err := tx.Q().ExecContext(ctx, `DELETE FROM app_fragments WHERE org_id=? AND app=?`, org, app); err != nil {
		return nil, err
	}
	for nodeID, f := range frags {
		b, err := json.Marshal(f)
		if err != nil {
			return nil, fmt.Errorf("fragment %s on %s: %w", app, nodeID, err)
		}
		if _, err := tx.Q().ExecContext(ctx, `INSERT INTO app_fragments(org_id, app, node_id, fragment, deployment, generation, settled)
			VALUES(?,?,?,?,?,0,0)`, org, app, nodeID, string(b), deployment); err != nil {
			return nil, err
		}
		affected = append(affected, nodeID)
	}
	slices.Sort(affected)
	affected = slices.Compact(affected)

	gens := map[string]int64{}
	for _, nodeID := range affected {
		a, err := compose(ctx, tx, all, nodeID, plat, targets)
		if err != nil {
			return nil, err
		}
		// Config hashes are set (of plaintext) by now; seal for the node's key.
		if _, err := sealAssignment(ctx, tx, org, nodeID, a); err != nil {
			return nil, err
		}
		b, err := json.Marshal(a)
		if err != nil {
			return nil, err
		}
		g, err := tx.PutAssignment(ctx, org, nodeID, b)
		if err != nil {
			return nil, err
		}
		if _, err := tx.Q().ExecContext(ctx, `UPDATE app_fragments SET generation=? WHERE org_id=? AND app=? AND node_id=?`,
			g, org, app, nodeID); err != nil {
			return nil, err
		}
		gens[nodeID] = g
	}
	return gens, nil
}

// compose returns the union of nodeID's fragments with their apps' backup
// jobs (passwords from targets), then, on the ingress node, the ingress
// containers and, on the telemetry node, the telemetry containers (every
// container before them then logs to sg-otel). Generation is left 0; it is
// set from the store when served. It ends with finishAssignment: the U1
// fields stamped for a rolling node, stripped for any other. all is the
// handle on every app of the organisation, bound to q.
func compose(ctx context.Context, q *store.Store, all *store.Scoped, nodeID string, plat *platform, targets map[string]model.BackupTarget) (*model.Assignment, error) {
	org := all.Org()
	rolling, err := nodeRolling(ctx, q, org, nodeID)
	if err != nil {
		return nil, err
	}
	rows, err := q.Q().QueryContext(ctx, `SELECT app, fragment FROM app_fragments WHERE org_id=? AND node_id=? ORDER BY app`, org, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := &model.Assignment{NodeID: nodeID, Containers: []model.Container{}, Networks: []model.NetworkSpec{}, Volumes: []model.VolumeSpec{}}
	var apps []string
	frags := map[string]*model.Assignment{}
	for rows.Next() {
		var app, raw string
		if err := rows.Scan(&app, &raw); err != nil {
			return nil, err
		}
		var f model.Assignment
		if err := json.Unmarshal([]byte(raw), &f); err != nil {
			return nil, fmt.Errorf("fragment %s on %s: %w", app, nodeID, err)
		}
		out.Containers = append(out.Containers, f.Containers...)
		out.Networks = append(out.Networks, f.Networks...)
		out.Volumes = append(out.Volumes, f.Volumes...)
		apps, frags[app] = append(apps, app), &f
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for _, app := range apps {
		jobs, err := backupJobs(ctx, all, app, frags[app], targets)
		if err != nil {
			return nil, err
		}
		out.Backups = append(out.Backups, jobs...)
	}
	if plat != nil && plat.nodeID == nodeID {
		if err := plat.add(ctx, q, all, rolling, out); err != nil {
			return nil, err
		}
	}
	if plat != nil && plat.telemetry != nil && plat.telemetry.nodeID == nodeID {
		if err := plat.telemetry.add(org, plat.deployment, out); err != nil {
			return nil, err
		}
	}
	if err := finishAssignment(ctx, q, org, nodeID, rolling, out); err != nil {
		return nil, err
	}
	return out, nil
}
