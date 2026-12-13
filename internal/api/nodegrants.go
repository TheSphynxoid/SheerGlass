package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Node grants: the box's nodes are the box's, and an operator says which
// organisations may use each. Only an operator sees which organisations
// share a node; what an organisation's members read never names the others.

// PlatformNode is a node as the operator sees it: the organisations it is
// granted to (by slug), when its agent last polled and how many apps,
// of every organisation, it holds.
type PlatformNode struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Orgs     []string  `json:"orgs"`
	LastSeen time.Time `json:"last_seen,omitzero"`
	Apps     int       `json:"apps"`
}

// PlatformNodes lists every node of the box by name, with the
// organisations it is granted to and the apps it holds. It needs
// PermOperator. Audited as platform.nodes in the platform log: it names
// organisations.
func (s *Service) PlatformNodes(ctx context.Context, a Actor) ([]PlatformNode, error) {
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return nil, err
	}
	nodes, err := s.st.AllNodes(ctx)
	if err != nil {
		return nil, fmt.Errorf("api: platform nodes: %w", err)
	}
	slugs, err := s.orgSlugs(ctx)
	if err != nil {
		return nil, fmt.Errorf("api: platform nodes: %w", err)
	}
	out := make([]PlatformNode, 0, len(nodes))
	for _, n := range nodes {
		gs, err := s.st.NodeGrants(ctx, n.ID)
		if err != nil {
			return nil, fmt.Errorf("api: platform nodes: %w", err)
		}
		p := PlatformNode{ID: n.ID, Name: n.Name, Orgs: []string{}, LastSeen: n.LastSeen}
		for _, o := range gs {
			use, err := s.systemScope(o).NodeUse(ctx, n.ID, time.Now())
			if err != nil {
				return nil, fmt.Errorf("api: platform nodes: %w", err)
			}
			p.Apps += len(use.Apps)
			p.Orgs = append(p.Orgs, slugOf(slugs, o))
		}
		slices.Sort(p.Orgs)
		out = append(out, p)
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: "platform.nodes", Target: platformOrg,
		Data: map[string]any{"method": "PlatformNodes", "nodes": len(out)}}); err != nil {
		return nil, fmt.Errorf("api: platform nodes: %w", err)
	}
	return out, nil
}

// orgSlugs maps every organisation's id to its slug.
func (s *Service) orgSlugs(ctx context.Context) (map[string]string, error) {
	return orgSlugsIn(ctx, s.st)
}

// orgSlugsIn is orgSlugs read through st (the store, or a transaction).
func orgSlugsIn(ctx context.Context, st *store.Store) (map[string]string, error) {
	orgs, err := st.Orgs(ctx)
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, len(orgs))
	for _, o := range orgs {
		m[o.ID] = o.Slug
	}
	return m, nil
}

// slugOf is org id's slug in slugs, or the id when it has none.
func slugOf(slugs map[string]string, id string) string {
	if s, ok := slugs[id]; ok && s != "" {
		return s
	}
	return id
}

// grantTarget resolves an operator's node name and organisation slug:
// KindNotFound for either unknown.
func (s *Service) grantTarget(ctx context.Context, node, org string) (string, store.Org, error) {
	nodeID, err := s.st.NodeIDByName(ctx, node)
	if errors.Is(err, store.ErrNotFound) {
		return "", store.Org{}, serviceErr(KindNotFound, "no node %q", typedName(node))
	}
	if err != nil {
		return "", store.Org{}, err
	}
	o, err := s.st.OrgBySlug(ctx, org)
	if errors.Is(err, store.ErrNotFound) {
		return "", store.Org{}, serviceErr(KindNotFound, "no organisation %q", typedName(org))
	}
	if err != nil {
		return "", store.Org{}, err
	}
	return nodeID, o, nil
}

// GrantNode lets organisation org (a slug) place its apps on node (a
// name). It needs PermOperator and is never an agent's. Granting a node to
// a second organisation is refused (KindConflict) until the node's agent
// has said it can rename (rename=1 on its poll): an older agent ignores a
// backup request's organisation and could run one organisation's backup
// or import against another's job. A grant that exists is left as it is.
// Audited as node.grant in the platform log (node and organisation) and in
// the organisation's log (the node only); the node is recomposed.
func (s *Service) GrantNode(ctx context.Context, a Actor, node, org string) error {
	ctx = a.with(ctx)
	if err := refuseAgent(a, "GrantNode"); err != nil {
		return err
	}
	if err := needOperator(a); err != nil {
		return err
	}
	nodeID, o, err := s.grantTarget(ctx, node, org)
	if err != nil {
		return err
	}
	granted := false
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		gs, err := tx.NodeGrants(ctx, nodeID)
		if err != nil {
			return err
		}
		if slices.Contains(gs, o.ID) {
			return nil
		}
		if len(gs) > 0 {
			renames, err := tx.NodeRenames(ctx, nodeID)
			if err != nil {
				return err
			}
			if !renames {
				return serviceErr(KindConflict, "node %s already serves an organisation and its agent is older than this release: "+
					"an older agent cannot keep two organisations' backups apart; upgrade the agent on %s first, then grant it again", node, node)
			}
		}
		if err := tx.GrantNode(ctx, nodeID, o.ID, a.Name, s.now()); err != nil {
			return err
		}
		granted = true
		return s.auditGrant(ctx, tx, a, "node.grant", node, o)
	})
	if err != nil {
		var se *ServiceError
		if errors.As(err, &se) {
			return err
		}
		return fmt.Errorf("api: grant node: %w", err)
	}
	if granted {
		s.recomposeGranted(ctx, nodeID, "grant")
	}
	return nil
}

// RevokeNodeGrant ends organisation org's (a slug) use of node (a name).
// It needs PermOperator and is never an agent's. In one transaction, it is
// refused (KindConflict, naming what is in the way) while the organisation
// still has apps on the node (a deploy onto it included: it stores its
// fragments in its own transaction, which rechecks the grant), a run not
// finished there, or an import or backup request the node has yet to
// answer; KindNotFound when the node is not granted to it. Audited as
// node.revoke in the platform log (node and organisation) and in the
// organisation's log (the node only); the node is recomposed. The default
// organisation's grant of the box's ingress or telemetry node, which
// carries the box's platform, is refused (KindConflict) whatever it holds.
func (s *Service) RevokeNodeGrant(ctx context.Context, a Actor, node, org string) error {
	ctx = a.with(ctx)
	if err := refuseAgent(a, "RevokeNodeGrant"); err != nil {
		return err
	}
	if err := needOperator(a); err != nil {
		return err
	}
	nodeID, o, err := s.grantTarget(ctx, node, org)
	if err != nil {
		return err
	}
	def := s.settings.DefaultOrg()
	if o.ID == def {
		// An ingress.node or telemetry.node save checks the default
		// organisation's grant (settingsBoundary): one at a time.
		s.boundaryMu.Lock()
		defer s.boundaryMu.Unlock()
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		gs, err := tx.NodeGrants(ctx, nodeID)
		if err != nil {
			return err
		}
		if !slices.Contains(gs, o.ID) {
			return serviceErr(KindNotFound, "node %s is not granted to %s", node, o.Slug)
		}
		// The box's platform runs on the default organisation's ingress
		// and telemetry nodes: its grant there stays while they are, as
		// the settings stand in this transaction.
		var carries []string
		if o.ID == def {
			snap, err := s.platformNodeSettings(ctx, tx, def)
			if err != nil {
				return err
			}
			if snap.Ingress.Node == node {
				carries = append(carries, "ingress (ingress.node)")
			}
			if snap.Telemetry.Node == node {
				carries = append(carries, "telemetry (telemetry.node)")
			}
		}
		if len(carries) > 0 {
			return serviceErr(KindConflict, "node %s carries the box's platform (%s); the default organisation keeps its grant there until the setting names another node",
				node, strings.Join(carries, " and "))
		}
		use, err := s.systemScope(o.ID).In(tx).NodeUse(ctx, nodeID, time.Now().Add(-requestTTL))
		if err != nil {
			return err
		}
		if msg := inTheWay(node, o.Slug, use); msg != "" {
			return serviceErr(KindConflict, "%s", msg)
		}
		if err := tx.RevokeNodeGrant(ctx, nodeID, o.ID); err != nil {
			return err
		}
		return s.auditGrant(ctx, tx, a, "node.revoke", node, o)
	})
	if err != nil {
		var se *ServiceError
		if errors.As(err, &se) {
			return err
		}
		return fmt.Errorf("api: revoke node grant: %w", err)
	}
	s.recomposeGranted(ctx, nodeID, "revoke")
	return nil
}

// platformNodeSettings is org's settings as stored, read through tx; the
// held snapshot on a server that stores no settings.
func (s *Service) platformNodeSettings(ctx context.Context, tx *store.Store, org string) (*settings.Snapshot, error) {
	if s.ss == nil {
		return s.snapshot(ctx, org)
	}
	return s.ss.Snapshot(ctx, s.systemScope(org).In(tx))
}

// inTheWay is the refusal of a revoke of node from organisation slug while
// it holds use there, "" when it holds nothing: its apps, then its
// unfinished runs, imports and backup requests, each by app.
func inTheWay(node, slug string, use store.NodeUse) string {
	var parts []string
	if len(use.Apps) > 0 {
		parts = append(parts, fmt.Sprintf("node %s runs apps of %s: %s; move or delete them first", node, slug, strings.Join(use.Apps, ", ")))
	}
	var work []string
	for _, w := range []struct {
		what string
		apps []string
	}{{"a run of", use.Runs}, {"an import into", use.Imports}, {"a backup request of", use.BackupRequests}} {
		apps := slices.Compact(slices.Sorted(slices.Values(w.apps)))
		if len(apps) > 0 {
			work = append(work, w.what+" "+strings.Join(apps, ", "))
		}
	}
	if len(work) > 0 {
		parts = append(parts, fmt.Sprintf("node %s has unfinished work of %s (%s); let it finish, or stop the run, first", node, slug, strings.Join(work, "; ")))
	}
	return strings.Join(parts, ". ")
}

// auditGrant records action (node.grant, node.revoke) on node for o, by a,
// in the platform log (naming node and organisation) and in o's log
// (naming the node only: an organisation's log never names the others
// sharing its node).
func (s *Service) auditGrant(ctx context.Context, tx *store.Store, a Actor, action, node string, o store.Org) error {
	l := s.log.In(tx)
	if _, err := l.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: action, Target: node,
		Data: map[string]any{"node": node, "org": o.Slug}}); err != nil {
		return err
	}
	_, err := l.Append(ctx, audit.Entry{OrgID: o.ID, Actor: a.Name, Action: action, Target: node,
		Data: map[string]any{"node": node}})
	return err
}

// recomposeGranted recomposes nodeID after a grant or revoke committed.
// The change stands whatever happens here: a failure is logged, and the
// node is recomposed at the next deploy, save or start.
func (s *Service) recomposeGranted(ctx context.Context, nodeID, what string) {
	if _, err := s.recompose(ctx, []string{nodeID}, nil, false); err != nil {
		log.Printf("sheerglassd: api: recompose node %s after a %s: %v", nodeID, what, err)
	}
}

// The HTTP handlers of the node grant routes.

func (s *Server) handlePlatformNodes(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.PlatformNodes(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGrantNode(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.GrantNode(r.Context(), p.as(r.Context()), r.PathValue("node"), r.PathValue("org")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRevokeNodeGrant(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.RevokeNodeGrant(r.Context(), p.as(r.Context()), r.PathValue("node"), r.PathValue("org")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
