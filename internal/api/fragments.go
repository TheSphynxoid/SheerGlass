package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A node runs many apps, of every organisation it is granted to. Each
// app's part of a node's assignment (its fragment, as resolve returns it)
// is kept per node; the node's assignment is the union of its fragments,
// organisations in id order with the default organisation first, apps by
// name and then each fragment's own order, followed on the ingress node by
// the box's ingress containers and on the telemetry node by the box's
// telemetry containers (each once, whichever organisations the node
// serves).

// nodeInputs is what composing nodes needs that is read before a
// transaction (vault reads cannot run inside one): the box's platform
// containers, and for each organisation granted one of the nodes its
// prefix and backup targets.
type nodeInputs struct {
	box  *platform
	orgs map[string]orgInputs
	// repair: the node's stored assignment can't be opened, and is being made
	// again (repairAssignment).
	repair bool
}

// orgInputs is one organisation's part of nodeInputs: its prefix and its
// backup targets with their passwords (backupTargets: the defaultOffbox
// key included).
type orgInputs struct {
	prefix  string
	targets map[string]model.BackupTarget
	// damaged is the targets whose password can't be opened, under the
	// names targets would have them: each one's own name.
	damaged map[string]string
	// snap is the settings targets were read under: a deploy checks, in
	// its transaction, that the backup settings are still these. nil: they
	// can't be read, and the backup jobs are the stored assignment's.
	snap *settings.Snapshot
}

// errGrantsMoved is compose's refusal of a node whose organisations
// changed since its inputs were read: an organisation with fragments on it
// has none.
var errGrantsMoved = errors.New("the organisations a node is granted to changed while it was being composed")

// errUngrantedFragments is compose's refusal of a node holding fragments
// of an organisation it is not granted to: composing it would drop that
// organisation's containers from the node. A revoke is refused while the
// organisation has fragments there (RevokeNodeGrant), so this is a store
// out of step; the refusal names no organisation.
// errHeldFragments is compose's refusal of a node holding fragments of an
// organisation whose grant awaits its approval of the node's key: nothing of
// that organisation's is sealed or sent to the node.
var errHeldFragments = errors.New("the node holds apps of an organisation that has not approved its key; it is not composed until an owner of that organisation approves it")

var errUngrantedFragments = errors.New("the node holds apps of an organisation it is not granted to; it is not composed until an operator grants it again")

// errDuplicateName is compose's refusal of a node whose apps' fragments
// name one Docker object (a container, its PriorName included, a volume
// or a network) twice where that is not allowed (checkDuplicateNames):
// apps of two organisations, after a legacy name clash, or a duplicate the
// node's stored assignment does not already hold. Two apps would share or
// replace each other's container, data or network. Nothing is composed or
// stored. Its text names the object and node only, never the apps or
// organisations that hold it.
type errDuplicateName struct {
	kind, name, node string
}

func (e errDuplicateName) Error() string {
	return fmt.Sprintf("the Docker %s name %s is used twice on node %s; it is not composed", e.kind, e.name, e.node)
}

// objectNames calls fn with each Docker object name a uses: its
// containers' names (and PriorName where it differs), its volumes' and its
// networks'. A name a uses twice is passed twice.
func objectNames(a *model.Assignment, fn func(kind, name string)) {
	use := func(kind, name string) {
		if name != "" {
			fn(kind, name)
		}
	}
	for _, c := range a.Containers {
		use("container", c.Name)
		if c.PriorName != c.Name {
			use("container", c.PriorName)
		}
	}
	for _, v := range a.Volumes {
		use("volume", v.Name)
	}
	for _, n := range a.Networks {
		use("network", n.Name)
	}
}

// nameUse is how often a node's fragments use one Docker object name, and
// by which organisations' apps.
type nameUse struct {
	kind, name string
	n          int
	orgs       []string
	apps       []string
}

// nameUses counts the Docker object names of a node's fragments, by kind
// and name.
type nameUses map[string]*nameUse

// add counts the names of f, org's app's fragment.
func (u nameUses) add(org, app string, f *model.Assignment) {
	objectNames(f, func(kind, name string) {
		k := kind + "/" + name
		e := u[k]
		if e == nil {
			e = &nameUse{kind: kind, name: name}
			u[k] = e
		}
		e.n++
		if !slices.Contains(e.orgs, org) {
			e.orgs = append(e.orgs, org)
		}
		if !slices.Contains(e.apps, app) {
			e.apps = append(e.apps, app)
		}
	})
}

// checkDuplicateNames fails closed (errDuplicateName) on a Docker object
// name that the fragments counted in uses give twice on node (Ruling
// F-4):
//   - held by apps of two organisations: one organisation's app would
//     share or replace another's container, data or network;
//   - used more often than in the node's stored assignment: a new
//     duplicate (a deploy's, a grant's) never reaches a node.
//
// A duplicate of one organisation that the stored assignment already holds
// as often (a legacy name clash v0.15.3 composed, such as one network two
// identical unpinned specs share) is composed as before: refusing it would
// freeze the node, its platform containers included. It is logged here,
// and Status warns the organisation of it (sharedNameWarnings).
//
// With repair the stored assignment can't be read. The fragments of an
// organisation were composed as they are once, so a duplicate of one
// organisation's is taken for one the node already had.
func checkDuplicateNames(ctx context.Context, node *store.NodeScoped, uses nameUses, repair bool) error {
	var dups []*nameUse
	for _, u := range uses {
		if u.n > 1 {
			dups = append(dups, u)
		}
	}
	if len(dups) == 0 {
		return nil
	}
	slices.SortFunc(dups, func(a, b *nameUse) int {
		return strings.Compare(a.kind+"/"+a.name, b.kind+"/"+b.name)
	})
	for _, d := range dups {
		if len(d.orgs) > 1 {
			return errDuplicateName{kind: d.kind, name: d.name, node: node.Node()}
		}
	}
	stored := map[string]int{}
	body, _, err := node.Assignment(ctx)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case unreadable(err) && repair:
		for _, d := range dups {
			stored[d.kind+"/"+d.name] = d.n
		}
	case err != nil:
		return err
	default:
		var old model.Assignment
		if err := json.Unmarshal(body, &old); err != nil {
			return fmt.Errorf("assignment of %s: %w", node.Node(), err)
		}
		objectNames(&old, func(kind, name string) { stored[kind+"/"+name]++ })
	}
	for _, d := range dups {
		if stored[d.kind+"/"+d.name] < d.n {
			return errDuplicateName{kind: d.kind, name: d.name, node: node.Node()}
		}
	}
	for _, d := range dups {
		log.Printf("sheerglassd: node %s: the Docker %s name %s is used by more than one app of %s (%s), as the node already runs it; composed as before",
			node.Node(), d.kind, d.name, d.orgs[0], strings.Join(d.apps, ", "))
	}
	return nil
}

// sharedNameWarnings are Status's WarnSharedName warnings of rows, sc's
// apps' fragments: one for each Docker object name that two or more of
// them use on one node (compose refuses a new one, and a clash across
// organisations, so what is left is one the node already ran). Only rows'
// apps are named. nodeName names a node by id ("" leaves the id).
func sharedNameWarnings(rows []fragmentRow, nodeName func(string) string) []Warning {
	byNode := map[string]nameUses{}
	var nodes []string
	for _, r := range rows {
		var f model.Assignment
		if json.Unmarshal([]byte(r.fragment), &f) != nil {
			continue
		}
		if byNode[r.node] == nil {
			byNode[r.node] = nameUses{}
			nodes = append(nodes, r.node)
		}
		byNode[r.node].add("", r.app, &f)
	}
	slices.Sort(nodes)
	var out []Warning
	for _, id := range nodes {
		var dups []*nameUse
		for _, u := range byNode[id] {
			if len(u.apps) > 1 {
				dups = append(dups, u)
			}
		}
		slices.SortFunc(dups, func(a, b *nameUse) int {
			return strings.Compare(a.kind+"/"+a.name, b.kind+"/"+b.name)
		})
		nm := nodeName(id)
		if nm == "" {
			nm = id
		}
		for _, d := range dups {
			apps := slices.Clone(d.apps)
			slices.Sort(apps)
			out = append(out, Warning{Kind: WarnSharedName, Key: apps[0], Message: fmt.Sprintf(
				"apps %s use the Docker %s name %s on node %s; they run as before, but remove one of them (or deploy it under another name) to keep them apart",
				joinAnd(apps), d.kind, d.name, nm)})
		}
	}
	return out
}

// nodeInputs reads the inputs of composing nodeIDs: the box's platform from
// the default organisation's settings (its ingress and telemetry nodes
// among every node of the box, its tunnel token, its public entry), and
// for the default organisation, each organisation granted one of nodeIDs
// and each organisation override names, its prefix and backup targets
// under its settings. override replaces an organisation's current settings
// (a deploy's snapshot, a dry run's). A recompose never makes a password: a target without one is left
// out (backupTargets).
//
// Every compose reads its inputs first, so this is also where a stored
// assignment that can't be opened is made again (repairAssignment).
func (s *Service) nodeInputs(ctx context.Context, nodeIDs []string, override map[string]*settings.Snapshot) (*nodeInputs, error) {
	for _, id := range nodeIDs {
		s.repairAssignment(ctx, id)
	}
	return s.readNodeInputs(ctx, nodeIDs, override)
}

// readNodeInputs is nodeInputs without the repair.
func (s *Service) readNodeInputs(ctx context.Context, nodeIDs []string, override map[string]*settings.Snapshot) (*nodeInputs, error) {
	def := s.settings.DefaultOrg()
	orgs := append([]string{def}, slices.Collect(maps.Keys(override))...)
	for _, id := range nodeIDs {
		gs, err := s.st.NodeGrants(ctx, id)
		if err != nil {
			return nil, err
		}
		orgs = append(orgs, gs...)
	}
	slices.Sort(orgs)
	orgs = slices.Compact(orgs)
	snapOf := func(org string) (*settings.Snapshot, error) {
		if snap := override[org]; snap != nil {
			return snap, nil
		}
		return s.snapshot(ctx, org)
	}
	all, err := s.st.Orgs(ctx)
	if err != nil {
		return nil, err
	}
	prefix := map[string]string{}
	for _, o := range all {
		prefix[o.ID] = o.Prefix
	}
	in := &nodeInputs{orgs: map[string]orgInputs{}}
	for _, org := range orgs {
		snap, err := snapOf(org)
		if unreadable(err) && org != def {
			s.logDamagedSettings(org, err)
			in.orgs[org] = orgInputs{prefix: prefix[org]}
			continue
		}
		if err != nil {
			return nil, err
		}
		targets, damaged, err := s.readTargets(ctx, s.systemScope(org), snap, false)
		if err != nil {
			return nil, err
		}
		in.orgs[org] = orgInputs{prefix: prefix[org], targets: targets, damaged: damaged, snap: snap}
	}
	snap, err := snapOf(def)
	if err != nil {
		return nil, err
	}
	if in.box, err = s.boxPlatform(ctx, snap); err != nil {
		return nil, err
	}
	return in, nil
}

// boxPlatform is the box's platform under snap, the default organisation's
// settings: its ingress node and telemetry node among the nodes granted to
// the default organisation (a name ingress.node or telemetry.node gives
// takes effect only once that node is granted to it), the default
// organisation's tunnel token and public entry.
func (s *Service) boxPlatform(ctx context.Context, snap *settings.Snapshot) (*platform, error) {
	def := s.settings.DefaultOrg()
	nodes, err := s.boxNodes(ctx)
	if err != nil {
		return nil, err
	}
	token, err := s.tunnelToken(ctx, def)
	if err != nil {
		return nil, err
	}
	ingNode := ingressNodeID(snap, nodes)
	direct, err := s.directEntry(ctx, def, snap, ingNode)
	if err != nil {
		return nil, err
	}
	pub, direct, err := s.gatePublic(ctx, ingNode, s.publicEntry(def, snap), direct)
	if err != nil {
		return nil, err
	}
	box := map[string]bool{}
	for _, n := range nodes {
		box[n.ID] = true
	}
	var verifyKey []byte
	var keyState string
	if ingNode != "" {
		if verifyKey, keyState, err = s.verifierKeyState(ctx, ingNode); err != nil {
			return nil, err
		}
	}
	tail, tailWord, err := s.tailnetEntry(ctx, snap, ingNode)
	if err != nil {
		return nil, err
	}
	drop, closed, err := s.tailnetParts(ctx, snap, ingNode)
	if err != nil {
		return nil, err
	}
	return &platform{org: def, conf: snap.Ingress, nodeID: ingNode, token: token,
		telemetry: telemetryNode(snap, nodes), public: pub, direct: direct, snap: snap,
		box: box, reaches: s.selfReaches(ctx, snap), verifyKey: verifyKey, verifyKeyState: keyState,
		tailnet: tail, tailnetWord: tailWord, tailnetDrop: drop, tailnetClosed: closed}, nil
}

// boxNodes is the nodes granted to the default organisation: the only ones
// the box's platform runs on. A node registered under another
// organisation's join token is never the box's ingress or telemetry node,
// whatever its name, so the tunnel token and the log collector never reach
// it.
func (s *Service) boxNodes(ctx context.Context) ([]store.Node, error) {
	nodes, err := s.st.Nodes(ctx, s.settings.DefaultOrg())
	return platformGranted(nodes), err
}

// platformGranted is those of nodes (the default organisation's) whose grant
// does not await the default organisation's approval of their key
// (grantHold): the box's platform, and the tunnel token with it, goes only
// there. A hold of a re-registration keeps the node where it is: nothing is
// sealed to it at all until it is approved.
func platformGranted(nodes []store.Node) []store.Node {
	return slices.DeleteFunc(nodes, func(n store.Node) bool { return n.GrantHeld })
}

// platformNodes is those of nodes that are granted to the default
// organisation, read through st (the store or a transaction): where an
// organisation's ingress.node or telemetry.node may resolve. An
// organisation's own node of the same name is not the box's.
func (s *Service) platformNodes(ctx context.Context, st *store.Store, nodes []store.Node) ([]store.Node, error) {
	def, err := st.Nodes(ctx, s.settings.DefaultOrg())
	if err != nil {
		return nil, err
	}
	def = platformGranted(def)
	return slices.DeleteFunc(slices.Clone(nodes), func(n store.Node) bool {
		return !slices.ContainsFunc(def, func(d store.Node) bool { return d.ID == n.ID })
	}), nil
}

// replaceFragments makes frags (node id -> fragment) app's only fragments,
// written through own (the deploy's handle, which reaches no other app's
// rows), recomposes every node that gains, keeps or loses one (compose,
// with in), and returns those nodes' new generations. It must run inside
// the transaction tx, own bound to it.
func (s *Service) replaceFragments(ctx context.Context, own *store.Scoped, tx *store.Store, app, deployment string, frags map[string]*model.Assignment, in *nodeInputs) (map[string]int64, error) {
	affected, err := writeFragments(ctx, own, app, deployment, frags)
	if err != nil {
		return nil, err
	}
	gens := map[string]int64{}
	for _, nodeID := range affected {
		node := tx.ForNode(nodeID)
		a, kept, err := s.compose(ctx, tx, nodeID, in)
		if err != nil {
			return nil, err
		}
		// Config hashes are set (of plaintext) by now; seal for the node's key.
		if _, err := sealAssignment(ctx, tx, node, a, kept); err != nil {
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
	// Only their nodes: a fragment that can't be opened is replaced too.
	affected, err := appNodeIDs(ctx, sc, app)
	if err != nil {
		return nil, err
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
		sealed, err := sealFragment(ctx, sc, app, nodeID, b)
		if err != nil {
			return nil, err
		}
		if _, err := sc.Q().ExecContext(ctx, `INSERT INTO app_fragments(org_id, app, node_id, fragment_enc, deployment, generation, settled)
			VALUES(@sg_org, @app, @node, @fragment, @deployment, 0, 0)`,
			sql.Named("app", app), sql.Named("node", nodeID), sql.Named("fragment", sealed),
			sql.Named("deployment", deployment)); err != nil {
			return nil, err
		}
		affected = append(affected, nodeID)
	}
	slices.Sort(affected)
	return slices.Compact(affected), nil
}

// nodeOrgs is the order a node's organisations are composed in: the
// default organisation first, then the others by id.
func nodeOrgs(def string, granted []string) []string {
	out := make([]string, 0, len(granted))
	if slices.Contains(granted, def) {
		out = append(out, def)
	}
	for _, o := range granted {
		if o != def {
			out = append(out, o)
		}
	}
	return out
}

// compose returns nodeID's assignment: the union of the fragments of every
// organisation the node is granted to (read inside tx, each through that
// organisation's handle on every app), then their apps' backup jobs
// (passwords from the organisation's targets in in), then, on the ingress
// node, the box's ingress containers routing every granted organisation's
// apps there and, on the telemetry node, the box's telemetry containers
// (every container before them then logs to sg-otel): each once. The
// organisations come in id order with the default organisation first, each
// one's apps by name. Generation is left 0; it is set from the store when
// served. It ends with finishAssignment: pending renames undone for a node
// that cannot rename, the U1 fields stamped for a rolling node, stripped
// for any other. An organisation with fragments on the node and no inputs
// in in (granted since they were read) is errGrantsMoved.
//
// What can't be read of an app is carried over from the node's stored
// assignment (damaged.go); kept says what was, for sealAssignment.
func (s *Service) compose(ctx context.Context, tx *store.Store, nodeID string, in *nodeInputs) (out *model.Assignment, kept *carried, err error) {
	node := tx.ForNode(nodeID)
	granted, err := node.Orgs(ctx)
	if err != nil {
		return nil, nil, err
	}
	// Fail closed on fragments of an organisation the node is not granted
	// to, rather than composing without them (which would remove that
	// organisation's containers).
	held, err := tx.FragmentOrgs(ctx, nodeID)
	if err != nil {
		return nil, nil, err
	}
	for _, o := range held {
		if !slices.Contains(granted, o) {
			return nil, nil, fmt.Errorf("assignment of %s: %w", nodeID, errUngrantedFragments)
		}
	}
	// Nor is anything composed of an organisation whose grant awaits its
	// approval of the node's key (grantHold): it never gets there.
	grantHeld, err := tx.NodeGrantHolds(ctx, nodeID)
	if err != nil {
		return nil, nil, err
	}
	rolling, err := node.Rolling(ctx)
	if err != nil {
		return nil, nil, err
	}
	renames, err := node.Renames(ctx)
	if err != nil {
		return nil, nil, err
	}
	kept = &carried{}
	out = &model.Assignment{NodeID: nodeID, Containers: []model.Container{}, Networks: []model.NetworkSpec{}, Volumes: []model.VolumeSpec{}}
	type orgPart struct {
		all   *store.Scoped
		apps  []string
		frags map[string]*model.Assignment
	}
	var parts []orgPart
	uses := nameUses{}
	for _, org := range nodeOrgs(s.settings.DefaultOrg(), granted) {
		all := s.systemScope(org).In(tx)
		rows, err := carriedNodeFragments(ctx, tx, all, nodeID)
		if err != nil {
			return nil, nil, err
		}
		p := orgPart{all: all, frags: map[string]*model.Assignment{}}
		ids := map[string]string{}
		if len(rows) > 0 {
			apps, err := all.Apps(ctx)
			if err != nil {
				return nil, nil, err
			}
			for _, a := range apps {
				ids[a.Name] = a.ID
			}
		}
		for _, r := range rows {
			if r.damaged != nil {
				return nil, nil, fmt.Errorf("fragment %s on %s: %w", r.app, nodeID, r.damaged)
			}
			var f model.Assignment
			if err := json.Unmarshal([]byte(r.fragment), &f); err != nil {
				return nil, nil, fmt.Errorf("fragment %s on %s: %w", r.app, nodeID, err)
			}
			// A gate the server closed for the app (a token set or deleted
			// while this record or its spec couldn't be read) stays closed
			// until its next deploy, whether or not the record opens now:
			// its hashes may be of a value that is no longer the token.
			if r.verifyClosed {
				f.Verify = nil
			}
			if r.carried {
				s.logDamaged(org, r)
				for i := range f.Containers {
					if err := fit(&f.Containers[i], rolling, renames); err != nil {
						return nil, nil, fmt.Errorf("fragment %s on %s: %w", r.app, nodeID, err)
					}
					kept.keepContainer(len(out.Containers) + i)
				}
			}
			for i := range f.Containers {
				// The node knows the app by its id, which a rename or a
				// move keeps.
				f.Containers[i].AppID = ids[r.app]
			}
			out.Containers = append(out.Containers, f.Containers...)
			out.Networks = append(out.Networks, f.Networks...)
			out.Volumes = append(out.Volumes, f.Volumes...)
			p.apps, p.frags[r.app] = append(p.apps, r.app), &f
			uses.add(org, r.app, &f)
		}
		if len(p.apps) == 0 {
			continue
		}
		if _, ok := grantHeld[org]; ok {
			return nil, nil, fmt.Errorf("assignment of %s: %w", nodeID, errHeldFragments)
		}
		if _, ok := in.orgs[org]; !ok {
			return nil, nil, fmt.Errorf("assignment of %s: %w", nodeID, errGrantsMoved)
		}
		parts = append(parts, p)
	}
	// Fail closed on a name two of the apps' objects share where that is
	// new or crosses organisations: the agent would give one the other's
	// container, data or network.
	if err := checkDuplicateNames(ctx, node, uses, in.repair); err != nil {
		return nil, nil, err
	}
	for _, p := range parts {
		from := jobInputs{st: tx, nodeID: nodeID, targets: in.orgs[p.all.Org()].targets, damaged: in.orgs[p.all.Org()].damaged,
			unread: in.orgs[p.all.Org()].snap == nil, kept: kept}
		for _, app := range p.apps {
			jobs, err := backupJobs(ctx, p.all, app, p.frags[app], from)
			if err != nil {
				return nil, nil, err
			}
			out.Backups = append(out.Backups, jobs...)
		}
		for _, app := range kept.specs {
			s.logDamagedSpec(p.all.Org(), app)
		}
		kept.specs = nil
	}
	plat := in.box
	if plat != nil && plat.box[nodeID] {
		// The control plane may share its machine: no pin there takes what
		// it reaches.
		out.Reaches = plat.reaches
	}
	if plat != nil && plat.nodeID == nodeID {
		// An organisation with no fragment on the node has no route there.
		var hosted []hostedRoute
		// Routes to the node's own host dial sg-edge's gateway, as the node
		// reported it, and never a port of SheerGlass's (hostroutes.go),
		// under the ingress settings as composed now.
		var hostSnap *settings.Snapshot
		if plat.snap != nil {
			c := *plat.snap
			c.Ingress = plat.conf
			hostSnap = &c
		}
		hr := s.hostRoutingFor(nodeID, hostSnap)
		for _, p := range parts {
			hs, err := nodeRoutesAs(ctx, tx, p.all, nodeID, "", renames, hr)
			if err != nil {
				return nil, nil, err
			}
			hosted = append(hosted, hs...)
		}
		if plat.direct != nil {
			// sg-caddypublic serves the hosted domains that resolve to the
			// box (directroutes.go), and keeps a name not looked up since
			// sheerglassd started: a copy, as in.box serves every node's
			// compose.
			var stored []string
			body, _, err := node.Assignment(ctx)
			switch {
			case err == nil:
				stored = storedDirect(body)
			case !errors.Is(err, store.ErrNotFound) && !unreadable(err):
				return nil, nil, err
			}
			p, d := *plat, *plat.direct
			d.Apps, _ = s.directServe(plat.snap, hosted, stored, s.now())
			p.direct = &d
			// The box's own public addresses are marked as the box's too:
			// the host dialling one reaches sg-caddypublic from it.
			p.publicAddrs = s.direct.boxAddrs()
			plat = &p
		}
		// The verifier checks the lists' tokens by the hashes each app's
		// deploy kept in its fragment (verify.go).
		fragOf := func(org, app string) *model.Assignment {
			for _, p := range parts {
				if p.all.Org() == org {
					return p.frags[app]
				}
			}
			return nil
		}
		// The tailnet edge serves the default organisation's routes with a
		// tailnet entry, through the tailnet pair (tailnet.go).
		tail, err := s.tailnetPartOf(ctx, tx, nodeID, plat, hosted)
		if err != nil {
			return nil, nil, err
		}
		vt, verifier, err := s.nodeVerifier(ctx, tx, node, plat, hosted, tail, fragOf)
		if err != nil {
			return nil, nil, err
		}
		if err := plat.add(hosted, rolling, verifier, tail, out); err != nil {
			return nil, nil, err
		}
		if vt != nil {
			vt.Peers = verifyPeers(out)
			out.Verify = vt
		}
	}
	if plat != nil && plat.telemetry != nil && plat.telemetry.nodeID == nodeID {
		// Each app network's data identity, for the label sg-otel stamps
		// on what arrives there (telemetryPlatform.add).
		idents := map[appNetKey]store.DataIdentity{}
		for _, p := range parts {
			for _, app := range p.apps {
				d, err := p.all.AppData(ctx, app)
				if err != nil && !errors.Is(err, store.ErrNotFound) {
					return nil, nil, err
				}
				for _, n := range p.frags[app].Networks {
					if d.Org != "" && d.Name != "" {
						idents[appNetKey{org: p.all.Org(), app: app, net: n.Name}] = d
					}
				}
			}
		}
		// An agent that measures the containers itself (stats=1) gets the
		// metrics store's port, and sg-otel no Docker socket.
		stats, err := tx.NodeStats(ctx, nodeID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, nil, err
		}
		if err := kept.without(out, func() error { return plat.telemetry.add(plat.org, plat.deployment, out, idents, stats) }); err != nil {
			return nil, nil, err
		}
	}
	hashes, err := readNodeHashes(ctx, tx, nodeID, in.repair)
	if err != nil {
		return nil, nil, fmt.Errorf("assignment of %s: %w", nodeID, err)
	}
	if err := kept.without(out, func() error { return finishAssignment(hashes, rolling, renames, out) }); err != nil {
		return nil, nil, err
	}
	if plat != nil && plat.keepDeployment {
		if err := keepPlatformDeployments(ctx, node, out); err != nil {
			return nil, nil, err
		}
	}
	return out, kept, nil
}

// keepPlatformDeployments gives each of a's platform containers and
// networks the deployment label it has in node's stored assignment (none
// when it has none there): another organisation's deploy is no deployment
// of the box's platform. The label is left out of every hash.
func keepPlatformDeployments(ctx context.Context, node *store.NodeScoped, a *model.Assignment) error {
	var old model.Assignment
	body, _, err := node.Assignment(ctx)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return err
	default:
		if err := json.Unmarshal(body, &old); err != nil {
			return fmt.Errorf("assignment of %s: %w", node.Node(), err)
		}
	}
	keep := func(labels, oldLabels map[string]string) {
		if labels == nil || labels[resolve.LabelApp] != resolve.PlatformApp {
			return
		}
		if d, ok := oldLabels[resolve.LabelDeployment]; ok {
			labels[resolve.LabelDeployment] = d
		} else {
			delete(labels, resolve.LabelDeployment)
		}
	}
	for i := range a.Containers {
		c := &a.Containers[i]
		var oldLabels map[string]string
		if j := slices.IndexFunc(old.Containers, func(o model.Container) bool { return o.Name == c.Name }); j >= 0 {
			oldLabels = old.Containers[j].Labels
		}
		keep(c.Labels, oldLabels)
	}
	for i := range a.Networks {
		n := &a.Networks[i]
		var oldLabels map[string]string
		if j := slices.IndexFunc(old.Networks, func(o model.NetworkSpec) bool { return o.Name == n.Name }); j >= 0 {
			oldLabels = old.Networks[j].Labels
		}
		if n.Labels != nil {
			n.Labels = maps.Clone(n.Labels)
		}
		keep(n.Labels, oldLabels)
	}
	return nil
}
