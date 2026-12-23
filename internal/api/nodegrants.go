package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Node grants: the box's nodes are the box's, and an operator says which
// organisations may use each. Only an operator sees which organisations
// share a node; what an organisation's members read never names the others.

// PlatformNode is a node as the operator sees it: the organisations it is
// granted to (by slug), when its agent last polled, how many apps, of every
// organisation, it holds, and what is known of the machine
// (platformoverview.go). What isn't known is null, or "" for Agent.
type PlatformNode struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Orgs     []string  `json:"orgs"`
	LastSeen time.Time `json:"last_seen,omitzero"`
	Apps     int       `json:"apps"`

	// Online is whether the node polled within NodeOnlineWithin.
	Online bool `json:"online"`
	// ReportedAt is when its latest report was made (zero: it made none, or
	// it can't be read). Stale says that what the node reported may no
	// longer be so: the report is old or from before SheerGlass started, the
	// node is offline, or DockerSilent.
	ReportedAt time.Time `json:"reported_at,omitzero"`
	Stale      bool      `json:"stale"`
	// DockerSilent says that Docker did not answer the agent for its latest
	// report. The disks are then not measured: Disks are from before, from a
	// time that is not known.
	DockerSilent bool `json:"docker_silent"`
	// Disks are the filesystems the node measured, fresh or stale; null when
	// it reported none. One that is not listed is not known.
	Disks []PlatformDisk `json:"disks"`
	// Cores and MemoryMB are the machine's, as of its join; null when its
	// agent could not tell.
	Cores    *int `json:"cores"`
	MemoryMB *int `json:"memory_mb"`
	// CoresSetAside and MemorySetAsideMB add up the limits of the containers
	// assigned to the node, SheerGlass's own included; NoLimit counts
	// those with no memory limit and NoCPULimit those with no CPU limit,
	// which may use more. Null when the assignment can't be read.
	CoresSetAside    *float64 `json:"cores_set_aside"`
	MemorySetAsideMB *int     `json:"memory_set_aside_mb"`
	NoLimit          *int     `json:"no_limit"`
	NoCPULimit       *int     `json:"no_cpu_limit"`
	// Containers counts the node's containers in a fresh report; null when
	// their state is not known.
	Containers *ContainerCounts `json:"containers"`
	// Agent is the agent's version ("": unknown); Behind says it is an older
	// release than the server's.
	Agent  string `json:"agent,omitempty"`
	Behind bool   `json:"behind"`
	// PlainHTTP says the node polls over plain HTTP from another machine,
	// without a pinned key (AttentionInsecure says what to do).
	PlainHTTP bool `json:"plain_http"`
	// Unreadable names the node's records that are there but can't be read
	// ("report", "assignment", "cleanup"): why their figures are unknown.
	Unreadable []string `json:"unreadable,omitempty"`

	bestEffort bool             // the node may sleep (bestEffort)
	blocked    bool             // its fresh report has an apply error
	cleanup    *PlatformCleanup // its last image cleanup (lastCleanup)
}

// PlatformNodes lists every node of the box by name, with the
// organisations it is granted to, the apps it holds and its figures. It needs
// PermOperator. Audited as platform.nodes in the platform log: it names
// organisations.
func (s *Service) PlatformNodes(ctx context.Context, a Actor) ([]PlatformNode, error) {
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return nil, err
	}
	out, err := s.everyNode(ctx, s.now())
	if err != nil {
		return nil, fmt.Errorf("api: platform nodes: %w", err)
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
	o, err := orgBySlugIn(ctx, s.st, org)
	if err != nil {
		return "", store.Org{}, err
	}
	return nodeID, o, nil
}

// orgBySlugIn resolves an operator's organisation slug through st (the
// store, or a transaction, so that an organisation deleted meanwhile is
// not written to): KindNotFound when unknown.
func orgBySlugIn(ctx context.Context, st *store.Store, org string) (store.Org, error) {
	o, err := st.OrgBySlug(ctx, org)
	if errors.Is(err, store.ErrNotFound) {
		return store.Org{}, serviceErr(KindNotFound, "no organisation %q", typedName(org))
	}
	return o, err
}

// nameClash is an object name of org (gs: the organisations node nodeID
// is granted to) that an app of another of gs already uses on the node,
// read through tx: org's app, the object's kind and its name, or three
// empty strings. org's names are the containers (and PriorNames),
// volumes and networks its apps' fragments hold on any node, then every
// app's recorded names and pending targets (recordedNames); the others' are
// the containers (and PriorNames), volumes and networks of their
// fragments on the node. Recorded names are unique box-wide: a clash is
// a legacy name another organisation's app shares since before v0.16.0.
func (s *Service) nameClash(ctx context.Context, tx *store.Store, nodeID, org string, gs []string) (app, kind, name string, err error) {
	used := map[string]bool{}
	for _, o := range gs {
		if o == org {
			continue
		}
		rows, err := carriedNodeFragments(ctx, tx, s.systemScope(o).In(tx), nodeID)
		if err != nil {
			return "", "", "", err
		}
		for _, r := range rows {
			if r.damaged != nil {
				return "", "", "", fmt.Errorf("fragment on %s: %w", nodeID, r.damaged)
			}
			var f model.Assignment
			if err := json.Unmarshal([]byte(r.fragment), &f); err != nil {
				return "", "", "", fmt.Errorf("fragment on %s: %w", nodeID, err)
			}
			for _, c := range f.Containers {
				used[string(names.Container)+"/"+c.Name] = true
				if c.PriorName != "" {
					used[string(names.Container)+"/"+c.PriorName] = true
				}
			}
			for _, v := range f.Volumes {
				used[string(names.Volume)+"/"+v.Name] = true
			}
			for _, n := range f.Networks {
				used[string(names.Network)+"/"+n.Name] = true
			}
		}
	}
	if len(used) == 0 {
		return "", "", "", nil
	}
	own := s.systemScope(org).In(tx)
	// What org's apps run now, on any node, by app.
	rows, err := fragmentRows(ctx, own)
	if err == nil {
		rows, err = undamaged(carryRows(ctx, tx, own, rows))
	}
	if err != nil {
		return "", "", "", err
	}
	for _, r := range rows {
		var f model.Assignment
		if err := json.Unmarshal([]byte(r.fragment), &f); err != nil {
			return "", "", "", fmt.Errorf("fragment %s on %s: %w", r.app, r.node, err)
		}
		for _, c := range f.Containers {
			for _, n := range []string{c.Name, c.PriorName} {
				if n != "" && used[string(names.Container)+"/"+n] {
					return r.app, string(names.Container), n, nil
				}
			}
		}
		for _, v := range f.Volumes {
			if used[string(names.Volume)+"/"+v.Name] {
				return r.app, string(names.Volume), v.Name, nil
			}
		}
		for _, n := range f.Networks {
			if used[string(names.Network)+"/"+n.Name] {
				return r.app, string(names.Network), n.Name, nil
			}
		}
	}
	// And every name its apps hold on record.
	apps, err := own.Apps(ctx)
	if err != nil {
		return "", "", "", err
	}
	slices.SortFunc(apps, func(a, b store.App) int { return strings.Compare(a.Name, b.Name) })
	for _, a := range apps {
		rec, _, err := recordedNames(ctx, tx, own, a.Name)
		if err != nil {
			return "", "", "", err
		}
		slices.SortFunc(rec, func(x, y names.Recorded) int {
			return strings.Compare(string(x.Kind)+"/"+x.Name, string(y.Kind)+"/"+y.Name)
		})
		for _, r := range rec {
			for _, n := range []string{r.Name, r.NextName} {
				if n != "" && used[string(r.Kind)+"/"+n] {
					return a.Name, string(r.Kind), n, nil
				}
			}
		}
	}
	return "", "", "", nil
}

// GrantNode lets organisation org (a slug) place its apps on node (a
// name). It needs PermOperator and is never an agent's. Granting a node to
// a second organisation is refused (KindConflict) until the node's agent
// has said it can rename (rename=1 on its poll): an older agent ignores a
// backup request's organisation and could run one organisation's backup
// or import against another's job. It is refused too (KindConflict) when
// a container, volume or network name of org's apps is one an app of
// another organisation already uses on the node (nameClash): the refusal
// names org's app to rename, never the other organisation. The
// organisation is resolved in the grant's transaction. A grant that
// exists is left as it is. Audited as node.grant in the platform log
// (node and organisation) and in the organisation's log (the node only);
// the node is recomposed.
func (s *Service) GrantNode(ctx context.Context, a Actor, node, org string) (NodeGrantResult, error) {
	ctx = a.with(ctx)
	if err := refuseAgent(a, "GrantNode"); err != nil {
		return NodeGrantResult{}, err
	}
	if err := needOperator(a); err != nil {
		return NodeGrantResult{}, err
	}
	// The node then receives the organisation's sealed assignment
	// (needProof).
	if err := s.needProof(ctx, a); err != nil {
		return NodeGrantResult{}, err
	}
	nodeID, err := s.st.NodeIDByName(ctx, node)
	if errors.Is(err, store.ErrNotFound) {
		return NodeGrantResult{}, serviceErr(KindNotFound, "no node %q", typedName(node))
	}
	if err != nil {
		return NodeGrantResult{}, fmt.Errorf("api: grant node: %w", err)
	}
	granted := false
	var out NodeGrantResult
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		o, err := orgBySlugIn(ctx, tx, org)
		if err != nil {
			return err
		}
		if granted, err = s.grantNodeIn(ctx, tx, a, nodeID, node, o, s.now(), nil, false); err != nil {
			return err
		}
		holds, err := tx.NodeKeyHolds(ctx, nodeID)
		out.KeyApproval = holds[o.ID]
		return err
	})
	if err != nil {
		var se *ServiceError
		if errors.As(err, &se) {
			return NodeGrantResult{}, err
		}
		return NodeGrantResult{}, fmt.Errorf("api: grant node: %w", err)
	}
	if granted {
		s.recomposeGranted(ctx, nodeID, "grant")
	}
	return out, nil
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
		return s.auditGrant(ctx, tx, a, "node.revoke", node, o, nil)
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
// sharing its node). extra (nil for none: a move's {"move": true}) is
// added to both entries' data; it must name no organisation.
func (s *Service) auditGrant(ctx context.Context, tx *store.Store, a Actor, action, node string, o store.Org, extra map[string]any) error {
	l := s.log.In(tx)
	if _, err := l.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: action, Target: node,
		Data: withData(map[string]any{"node": node, "org": o.Slug}, extra)}); err != nil {
		return err
	}
	_, err := l.Append(ctx, audit.Entry{OrgID: o.ID, Actor: a.Name, Action: action, Target: node,
		Data: withData(map[string]any{"node": node}, extra)})
	return err
}

// withData is data with extra's keys added (extra's own win); data itself
// when extra is empty.
func withData(data, extra map[string]any) map[string]any {
	for k, v := range extra {
		data[k] = v
	}
	return data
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

// NodeGrantResult answers PUT /v1/platform/nodes/{node}/grants/{org}.
type NodeGrantResult struct {
	// KeyApproval is the key id (or "none") that an owner of the
	// organisation must approve before the node takes any of its apps
	// (`sheerglass nodes approve-key`); empty when nothing awaits it.
	KeyApproval string `json:"key_approval,omitempty"`
}

func (s *Server) handleGrantNode(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.GrantNode(r.Context(), p.as(r.Context()), r.PathValue("node"), r.PathValue("org"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRevokeNodeGrant(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.RevokeNodeGrant(r.Context(), p.as(r.Context()), r.PathValue("node"), r.PathValue("org")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// grantNodeIn grants node (nodeID) to o in tx, as a: nothing when o holds
// it already; refused when the node serves another organisation and its
// agent cannot rename, or when an app of o uses a Docker name an app on
// the node uses. It audits node.grant (with extra) and reports whether it
// granted. GrantNode and a move both grant through it, so a check added
// here holds for both.
//
// The grant is held for o's approval of the node's key (grantHold) unless
// o's own join token registered that key, or consented is set: a move,
// which an owner of o makes (MoveApp needs one, and is never an agent's),
// and whose app runs on the node already.
func (s *Service) grantNodeIn(ctx context.Context, tx *store.Store, a Actor, nodeID, node string, o store.Org, now time.Time, extra map[string]any, consented bool) (bool, error) {
	gs, err := tx.NodeGrants(ctx, nodeID)
	if err != nil {
		return false, err
	}
	if slices.Contains(gs, o.ID) {
		return false, nil
	}
	if len(gs) > 0 {
		renames, err := tx.NodeRenames(ctx, nodeID)
		if err != nil {
			return false, err
		}
		if !renames {
			return false, serviceErr(KindConflict, "node %s already serves an organisation and its agent is older than this release: "+
				"an older agent cannot keep two organisations' backups apart; upgrade the agent on %s first, then grant it again", node, node)
		}
		app, kind, name, err := s.nameClash(ctx, tx, nodeID, o.ID, gs)
		if err != nil {
			return false, err
		}
		if app != "" {
			return false, serviceErr(KindConflict, "app %s of %s uses the Docker %s name %s, which an app already on node %s uses: "+
				"two objects of one name on a node would replace each other; remove app %s from %s (or deploy it under another name) first, then grant it again",
				app, o.Slug, kind, name, node, app, o.Slug)
		}
	}
	if err := tx.GrantNode(ctx, nodeID, o.ID, a.Name, now); err != nil {
		return false, err
	}
	hold, err := s.grantHold(ctx, tx, nodeID, node, o, consented)
	if err != nil {
		return false, err
	}
	if hold != "" {
		extra = withData(map[string]any{"key_approval": "awaited", "key_id": hold}, extra)
		// The organisation the grant was made in reads it too, naming no
		// other organisation.
		if a.Org != "" && a.Org != o.ID {
			if _, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "node.grant", Target: nodeID,
				Data: map[string]any{"node": node, "to": "another organisation", "key_approval": "awaited", "key_id": hold}}); err != nil {
				return false, err
			}
		}
	}
	return true, s.auditGrant(ctx, tx, a, "node.grant", node, o, extra)
}

// grantHold holds o's new grant of node (nodeID) for o's approval of the
// node's key, in tx, and returns the key id awaited (store.NoKeyHold for a
// node with no key), "" when none is: o's own join token registered the
// node's key, or the grant is consented (a move). An organisation's secrets
// are sealed to a node's key, or sent to a node with none, only with its
// consent (nodekeyhold.go): an operator's grant alone is not that. Until an
// owner of o approves (ApproveNodeKey), none of o's apps is placed on the
// node, and nothing of o's is sealed or sent to it; the node goes on for
// the other organisations. o's owners are told (node.key_changed, critical).
func (s *Service) grantHold(ctx context.Context, tx *store.Store, nodeID, node string, o store.Org, consented bool) (string, error) {
	keyOrg, err := tx.NodeKeyOrg(ctx, nodeID)
	if err != nil {
		return "", err
	}
	if keyOrg == o.ID {
		return "", tx.ClearNodeKeyHold(ctx, nodeID, o.ID)
	}
	if consented {
		return "", nil // as GrantNode left it: a hold of a re-registration stays
	}
	hold, err := tx.HoldNodeGrant(ctx, nodeID, o.ID)
	if err != nil {
		return "", err
	}
	s.raise(ctx, tx, grantHeldEvent(o.ID, nodeID, node, hold))
	return hold, nil
}
