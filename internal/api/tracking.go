package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Deployment completion. Each fragment row remembers the deployment that
// wrote it and the node generation it was written at. A report at that
// generation or later settles the row:
//   - any of the fragment's containers reported with an error fails the
//     deployment (deploy.failed);
//   - every container running, and reported "healthy" if its fragment
//     container has a check (no reported health is not yet healthy), settles
//     the row;
//     when no row of the deployment is left unsettled it is done (deploy.done).

type pendingFragment struct {
	app, deployment string
	generation      int64
	frag            model.Assignment
}

// track advances the deployments rep, node nodeID's report, completes or
// fails, in every organisation the node is granted to; actor is the node's
// audit name. It runs inside the report's transaction, on a report in
// SheerGlass's own words (takeReport): a container's error is stored and
// audited as it is here.
func (s *Server) track(ctx context.Context, tx *store.Store, nodeID, actor string, rep Report) error {
	if rep.ContainersUnknown && len(rep.Images) == 0 {
		return nil
	}
	orgs, err := tx.NodeGrants(ctx, nodeID)
	if err != nil {
		return err
	}
	states := map[string]ContainerState{}
	for _, c := range rep.Containers {
		states[c.Name] = c
	}
	images := reportedImages(ctx, tx, nodeID, rep)
	for _, org := range orgs {
		// A node's report settles the deployments of every app placed on
		// it, of each organisation it serves, and records their images.
		sc := s.systemScope(org).In(tx)
		if rep.ContainersUnknown {
			// No information: neither fails nor completes anything.
		} else if err := s.trackOrg(ctx, tx, sc, nodeID, actor, rep, states); err != nil {
			return err
		}
		if err := s.noteImages(ctx, tx, sc, actor, images); err != nil {
			return err
		}
	}
	return nil
}

// trackOrg is track for the apps of sc's organisation.
func (s *Server) trackOrg(ctx context.Context, tx *store.Store, sc *store.Scoped, nodeID, actor string, rep Report, states map[string]ContainerState) error {
	pending, damaged, err := unsettled(ctx, sc, nodeID)
	if err != nil {
		return err
	}
	for _, r := range damaged {
		s.service.logDamaged(sc.Org(), r)
	}
	for _, pf := range pending {
		if rep.Generation < pf.generation {
			continue
		}
		d, err := deploymentByID(ctx, sc, pf.app, pf.deployment)
		if err != nil {
			return err
		}
		if d == nil || d.State != DeployRunning {
			if err := settle(ctx, sc, nodeID, pf); err != nil {
				return err
			}
			continue
		}
		var errs, waiting, gone []string
		up := true
		for _, c := range pf.frag.Containers {
			st, ok := states[c.Name]
			switch {
			case ok && strings.HasPrefix(st.Error, notAppliedYet):
				waiting = append(waiting, c.Name+": "+st.Error)
			case ok && st.Error != "":
				errs = append(errs, c.Name+": "+st.Error)
			}
			if !ok || st.State != StateRunning || (c.Health != nil && st.Health != HealthOK) {
				up = false
			}
			if _, held := states[c.PriorName]; !ok && !(c.PriorName != "" && held) {
				gone = append(gone, c.Name+": "+containerGone)
			}
		}
		switch {
		case len(errs) > 0:
			if err := settle(ctx, sc, nodeID, pf); err != nil {
				return err
			}
			msg := strings.Join(errs, "; ")
			if err := s.finish(ctx, tx, sc, nodeID, actor, *d, DeployFailed, msg); err != nil {
				return err
			}
		case len(gone) > 0:
			// The node applied this generation, or a later one, without an
			// error and no longer has the container: nothing will make it
			// again until the next deploy, so the deployment never ends
			// otherwise.
			if err := settle(ctx, sc, nodeID, pf); err != nil {
				return err
			}
			if err := s.finish(ctx, tx, sc, nodeID, actor, *d, DeployFailed, strings.Join(gone, "; ")); err != nil {
				return err
			}
		case len(waiting) > 0:
			// Not applied on the node yet: the deployment stays open and says
			// why, until the node applies it (its containers then run what it
			// asks) or a deploy replaces it.
			if why := strings.Join(waiting, "; "); d.Error != why {
				d.Error = why
				if err := sc.PutDeployment(ctx, *d); err != nil {
					return err
				}
			}
		case up:
			if err := settle(ctx, sc, nodeID, pf); err != nil {
				return err
			}
			var left int
			if err := sc.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM app_fragments
				WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
				AND app=@app AND deployment=@deployment AND settled=0`,
				sql.Named("app", pf.app), sql.Named("deployment", pf.deployment)).Scan(&left); err != nil {
				return err
			}
			if left == 0 {
				if err := s.finish(ctx, tx, sc, nodeID, actor, *d, DeployDone, ""); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// finish records a deployment's final state and audits deploy.done or
// deploy.failed in its organisation (sc's), by actor, node nodeID's name.
// It raises deploy.succeeded or deploy.failed in the same transaction.
func (s *Server) finish(ctx context.Context, tx *store.Store, sc *store.Scoped, nodeID, actor string, d store.Deployment, state, msg string) error {
	d.State, d.Error, d.FinishedAt = state, msg, time.Now()
	if err := sc.PutDeployment(ctx, d); err != nil {
		return err
	}
	data := map[string]any{"deployment": d.ID, "node": nodeID}
	if msg != "" {
		data["error"] = msg
	}
	if _, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: sc.Org(), Actor: actor, Action: "deploy." + state,
		Target: d.App, App: d.App, Data: data}); err != nil {
		return err
	}
	s.raiseDeploy(ctx, tx, sc, d)
	return nil
}

// unsettled lists the fragments of sc's apps on nodeID that no report has
// settled yet, by app; damaged apart: what to wait for can't be told, so its
// app's deployment stays open until the next one.
func unsettled(ctx context.Context, sc *store.Scoped, nodeID string) (out []pendingFragment, damaged []fragmentRow, err error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT app, deployment, generation, fragment_enc FROM app_fragments
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
		AND node_id=@node AND settled=0 ORDER BY app`, sql.Named("node", nodeID))
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var pf pendingFragment
		var cell []byte
		if err := rows.Scan(&pf.app, &pf.deployment, &pf.generation, &cell); err != nil {
			return nil, nil, err
		}
		raw, bad, err := openFragmentCell(ctx, sc, pf.app, nodeID, cell)
		if bad {
			damaged = append(damaged, fragmentRow{app: pf.app, node: nodeID, generation: pf.generation, damaged: err})
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if err := json.Unmarshal([]byte(raw), &pf.frag); err != nil {
			return nil, nil, fmt.Errorf("fragment %s on %s: %w", pf.app, nodeID, err)
		}
		out = append(out, pf)
	}
	return out, damaged, rows.Err()
}

// settle marks pf, a fragment of sc's apps on nodeID, settled.
func settle(ctx context.Context, sc *store.Scoped, nodeID string, pf pendingFragment) error {
	_, err := sc.Q().ExecContext(ctx, `UPDATE app_fragments SET settled=1
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
		AND app=@app AND node_id=@node AND deployment=@deployment`,
		sql.Named("app", pf.app), sql.Named("node", nodeID), sql.Named("deployment", pf.deployment))
	return err
}

func deploymentByID(ctx context.Context, sc *store.Scoped, app, id string) (*store.Deployment, error) {
	ds, err := sc.Deployments(ctx, app)
	if err != nil {
		return nil, err
	}
	for _, d := range ds {
		if d.ID == id {
			return &d, nil
		}
	}
	return nil, nil
}
