package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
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
// nodes' new generations. It must run inside a transaction, the two
// handles bound to it. plat (nil for none) adds the platform containers;
// targets are the backup targets with their passwords (see
// backupTargets).
//
// own is the deploy's handle: app's fragments are written through it,
// and it reaches no other app's. all is composition's: every app of the
// organisation, since a node's assignment carries every app placed on it;
// each node's rows of the node ring (its key, its assignment) are reached
// through its node handle, bound to tx (the transaction own and all are
// bound to).
func replaceFragments(ctx context.Context, tx *store.Store, own, all *store.Scoped, app, deployment string, frags map[string]*model.Assignment, plat *platform, targets map[string]model.BackupTarget) (map[string]int64, error) {
	org := all.Org()
	if own.Org() != org {
		return nil, fmt.Errorf("fragments of %s: the deploy's handle and composition's name different organisations", app)
	}
	affected, err := writeFragments(ctx, own, app, deployment, frags)
	if err != nil {
		return nil, err
	}
	gens := map[string]int64{}
	for _, nodeID := range affected {
		node := tx.ForNode(nodeID)
		a, err := compose(ctx, all, node, plat, targets)
		if err != nil {
			return nil, err
		}
		// Config hashes are set (of plaintext) by now; seal for the node's key.
		if _, err := sealAssignment(ctx, node, a); err != nil {
			return nil, err
		}
		b, err := json.Marshal(a)
		if err != nil {
			return nil, err
		}
		g, err := node.PutAssignment(ctx, b)
		if err != nil {
			return nil, err
		}
		if _, err := own.Q().ExecContext(ctx, `UPDATE app_fragments SET generation=@gen
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND node_id=@node`,
			sql.Named("gen", g), sql.Named("app", app), sql.Named("node", nodeID)); err != nil {
			return nil, err
		}
		gens[nodeID] = g
	}
	return gens, nil
}

// writeFragments replaces app's stored fragments with frags (node id ->
// fragment) of deployment, through sc, and returns the nodes that had or
// now have one, sorted. An app outside sc's apps is ErrOutOfScope: its
// rows are neither read nor written. Run it inside sc's transaction.
func writeFragments(ctx context.Context, sc *store.Scoped, app, deployment string, frags map[string]*model.Assignment) ([]string, error) {
	if err := sc.CheckApp(app); err != nil {
		return nil, fmt.Errorf("fragments of %s: %w", app, err)
	}
	held, err := appFragments(ctx, sc, app)
	if err != nil {
		return nil, err
	}
	var affected []string
	for _, f := range held {
		affected = append(affected, f.node)
	}
	if _, err := sc.Q().ExecContext(ctx, `DELETE FROM app_fragments
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app`,
		sql.Named("app", app)); err != nil {
		return nil, err
	}
	for _, nodeID := range slices.Sorted(maps.Keys(frags)) {
		b, err := json.Marshal(frags[nodeID])
		if err != nil {
			return nil, fmt.Errorf("fragment %s on %s: %w", app, nodeID, err)
		}
		if _, err := sc.Q().ExecContext(ctx, `INSERT INTO app_fragments(org_id, app, node_id, fragment, deployment, generation, settled)
			VALUES(@sg_org, @app, @node, @fragment, @deployment, 0, 0)`,
			sql.Named("app", app), sql.Named("node", nodeID), sql.Named("fragment", string(b)),
			sql.Named("deployment", deployment)); err != nil {
			return nil, err
		}
		affected = append(affected, nodeID)
	}
	slices.Sort(affected)
	return slices.Compact(affected), nil
}

// compose returns the union of nodeID's fragments with their apps' backup
// jobs (passwords from targets), then, on the ingress node, the ingress
// containers and, on the telemetry node, the telemetry containers (every
// container before them then logs to sg-otel). Generation is left 0; it is
// set from the store when served. It ends with finishAssignment: pending
// renames undone for a node that cannot rename, the U1 fields stamped for
// a rolling node, stripped for any other. all is the
// handle on every app of the organisation, node the node's handle (its
// rows of the node ring), both bound to the same transaction: a handle on
// fewer apps is refused, since the assignment it composed would drop the
// others' containers from the node.
func compose(ctx context.Context, all *store.Scoped, node *store.NodeScoped, plat *platform, targets map[string]model.BackupTarget) (*model.Assignment, error) {
	org := all.Org()
	nodeID := node.Node()
	if !all.AppSet().All {
		return nil, fmt.Errorf("assignment of %s: composition needs a handle on every app of the organisation", nodeID)
	}
	rolling, err := node.Rolling(ctx)
	if err != nil {
		return nil, err
	}
	renames, err := node.Renames(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := nodeFragments(ctx, all, nodeID)
	if err != nil {
		return nil, err
	}
	out := &model.Assignment{NodeID: nodeID, Containers: []model.Container{}, Networks: []model.NetworkSpec{}, Volumes: []model.VolumeSpec{}}
	var apps []string
	frags := map[string]*model.Assignment{}
	for _, r := range rows {
		var f model.Assignment
		if err := json.Unmarshal([]byte(r.fragment), &f); err != nil {
			return nil, fmt.Errorf("fragment %s on %s: %w", r.app, nodeID, err)
		}
		out.Containers = append(out.Containers, f.Containers...)
		out.Networks = append(out.Networks, f.Networks...)
		out.Volumes = append(out.Volumes, f.Volumes...)
		apps, frags[r.app] = append(apps, r.app), &f
	}
	for _, app := range apps {
		jobs, err := backupJobs(ctx, all, app, frags[app], targets)
		if err != nil {
			return nil, err
		}
		out.Backups = append(out.Backups, jobs...)
	}
	if plat != nil && plat.nodeID == nodeID {
		if err := plat.add(ctx, all, rolling, renames, out); err != nil {
			return nil, err
		}
	}
	if plat != nil && plat.telemetry != nil && plat.telemetry.nodeID == nodeID {
		if err := plat.telemetry.add(org, plat.deployment, out); err != nil {
			return nil, err
		}
	}
	if err := finishAssignment(ctx, node, rolling, renames, out); err != nil {
		return nil, err
	}
	return out, nil
}
