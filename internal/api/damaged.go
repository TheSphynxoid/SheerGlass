package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Damaged records. An app's stored fragment or latest spec that can't be
// opened stops only that app, and its next deploy replaces it. Until then the
// node keeps what it has of the app: composition carries the app's part over,
// unchanged and still sealed, from the node's stored assignment. An
// assignment without it would make the agent remove the app's containers, so
// when the part can't be carried nothing is composed.

// unreadable reports a value that is stored and can't be opened, as against
// a database that can't be read now.
func unreadable(err error) bool {
	return store.IsUnreadable(err)
}

// damaged reports a value that will never open again, the only reason to give
// up for good what needs it, or to write over it (store.IsDamaged). One that is
// merely unreadable may open once its key is back.
func damaged(err error) bool {
	return store.IsDamaged(err)
}

// readableRows is rows without the damaged ones, for a list that can do
// without them.
func readableRows(rows []fragmentRow, err error) ([]fragmentRow, error) {
	return slices.DeleteFunc(rows, func(r fragmentRow) bool { return r.damaged != nil }), err
}

// logDamaged logs, once for each time it was written, that r, a fragment of
// org's, can't be opened.
func (s *Service) logDamaged(org string, r fragmentRow) {
	key := fmt.Sprintf("%s/%s/%s/%d", org, r.app, r.node, r.generation)
	if _, seen := s.damagedSeen.LoadOrStore(key, true); !seen {
		log.Printf("sheerglassd: the stored fragment of app %s (organisation %s) on node %s can't be read; the app keeps what it runs, and its next deploy replaces it",
			r.app, org, r.node)
	}
}

// logDamagedSpec is logDamaged for the latest spec of org's app.
func (s *Service) logDamagedSpec(org, app string) {
	if _, seen := s.damagedSeen.LoadOrStore("spec/"+org+"/"+app, true); !seen {
		log.Printf("sheerglassd: the stored spec of app %s (organisation %s) can't be read; the app keeps what it runs but its scheduled jobs don't start, and its next deploy replaces it", app, org)
	}
}

// logDamagedSettings is logDamaged for org's settings. err names the setting.
func (s *Service) logDamagedSettings(org string, err error) {
	if _, seen := s.damagedSeen.LoadOrStore("settings/"+org, true); !seen {
		log.Printf("sheerglassd: %v; the organisation's backup jobs stay as they are, and it can't deploy, until the setting is saved again", err)
	}
}

// carriedNodeFragments is nodeFragments with each damaged fragment replaced
// by the app's part of nodeID's stored assignment. One that can't be replaced
// keeps damaged set, which says why. st is the store that all is bound to.
func carriedNodeFragments(ctx context.Context, st *store.Store, all *store.Scoped, nodeID string) ([]fragmentRow, error) {
	rows, err := nodeFragmentRows(ctx, all, nodeID)
	if err != nil {
		return nil, err
	}
	return carryRows(ctx, st, all, rows)
}

func carryRows(ctx context.Context, st *store.Store, sc *store.Scoped, rows []fragmentRow) ([]fragmentRow, error) {
	for i := range rows {
		r := &rows[i]
		if r.damaged == nil {
			continue
		}
		part, err := carriedPart(ctx, st, sc, *r)
		var no errNotCarried
		switch {
		case errors.As(err, &no):
			r.damaged = fmt.Errorf("%w; %w", r.damaged, no)
			continue
		case err != nil:
			return nil, err
		}
		b, err := json.Marshal(part)
		if err != nil {
			return nil, err
		}
		r.fragment, r.damaged, r.carried = string(b), nil, true
	}
	return rows, nil
}

// errNotCarried says why a damaged record has no stand-in in the node's
// stored assignment.
type errNotCarried struct{ msg string }

func (e errNotCarried) Error() string {
	return "the node's stored assignment can't replace it: " + e.msg
}

// sealedNow is nodeID's stored assignment, when its secret values are sealed
// to the key the node has now (plain, for a node without one).
func sealedNow(ctx context.Context, st *store.Store, nodeID string) (*model.Assignment, int64, error) {
	body, gen, err := st.Assignment(ctx, nodeID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, 0, errNotCarried{"there is none"}
	}
	if unreadable(err) {
		return nil, 0, errNotCarried{"it can't be opened either"}
	}
	if err != nil {
		return nil, 0, err
	}
	var a model.Assignment
	if err := json.Unmarshal(body, &a); err != nil {
		return nil, 0, errNotCarried{"it does not parse"}
	}
	pub, keyed, err := nodePublicKey(ctx, st, nodeID)
	if err != nil {
		return nil, 0, err
	}
	want := ""
	if keyed {
		want = seal.KeyID(pub)
	}
	if a.SealedTo != want {
		return nil, 0, errNotCarried{"it is not sealed to the node's key"}
	}
	return &a, gen, nil
}

// carriedPart is what r's node has of r's app in its stored assignment: its
// containers and networks, by their labels, its volumes, and the verifier's
// entries of the routes to its containers.
func carriedPart(ctx context.Context, st *store.Store, sc *store.Scoped, r fragmentRow) (*model.Assignment, error) {
	a, gen, err := sealedNow(ctx, st, r.node)
	if err != nil {
		return nil, err
	}
	if gen < r.generation {
		return nil, errNotCarried{"it is older than the fragment"}
	}
	mine := func(labels map[string]string) bool {
		return labels[resolve.LabelOrg] == sc.Org() && labels[resolve.LabelApp] == r.app
	}
	out := &model.Assignment{Containers: []model.Container{}, Networks: []model.NetworkSpec{}, Volumes: []model.VolumeSpec{}}
	volumes := map[string]bool{}
	for _, c := range a.Containers {
		if !mine(c.Labels) {
			continue
		}
		for _, n := range c.SecretEnv {
			if _, ok := c.Env[n]; ok && a.SealedTo != "" && !slices.Contains(c.Sealed, n) {
				return nil, errNotCarried{"a secret value in it is not sealed"}
			}
		}
		for _, m := range c.Mounts {
			volumes[m.Volume] = m.Volume != ""
		}
		out.Containers = append(out.Containers, c)
	}
	if len(out.Containers) == 0 {
		return nil, errNotCarried{"it has no container of the app"}
	}
	for _, n := range a.Networks {
		if mine(n.Labels) {
			out.Networks = append(out.Networks, n)
		}
	}
	objs, err := sc.Objects(ctx, r.app)
	if err != nil {
		return nil, err
	}
	for _, o := range objs {
		if names.Kind(o.Kind) == names.Volume {
			volumes[o.Name] = true
		}
	}
	for _, v := range a.Volumes {
		if !volumes[v.Name] {
			continue
		}
		// Two apps of before v0.16.0 can share a volume's name.
		if i := slices.IndexFunc(out.Volumes, func(o model.VolumeSpec) bool { return o.Name == v.Name }); i < 0 {
			out.Volumes = append(out.Volumes, v)
		} else if out.Volumes[i] != v {
			return nil, errNotCarried{"two of its volumes have one name"}
		}
	}
	for m := range volumes {
		if volumes[m] && !slices.ContainsFunc(out.Volumes, func(v model.VolumeSpec) bool { return v.Name == m }) &&
			slices.ContainsFunc(out.Containers, func(c model.Container) bool {
				return slices.ContainsFunc(c.Mounts, func(mt model.Mount) bool { return mt.Volume == m })
			}) {
			return nil, errNotCarried{"a volume of the app is not in it"}
		}
	}
	// The verifier's entries of the routes to its containers (the stored
	// sg-caddy's): the hashes its deploy kept, which a list of its keeps
	// needing. The table's key is the node's, never carried. A stored
	// sg-caddy that can't be read carries none: those routes are the fixed
	// 403, and no other app's. Nor does one whose gate token was set or
	// deleted since it became unreadable (verifyClosed): those hashes may
	// admit a value that is no longer the token.
	if a.Verify != nil && !r.verifyClosed {
		if i := slices.IndexFunc(a.Containers, func(c model.Container) bool { return c.Name == ingress.CaddyName }); i >= 0 {
			routes, _ := ingress.StoredRoutes(a.Containers[i])
			for _, rt := range routes {
				es := a.Verify.Routes[routeIDOf(rt)]
				if len(es) == 0 || !slices.ContainsFunc(out.Containers, func(c model.Container) bool {
					return rt.Dials(c.Name) || (c.PriorName != "" && rt.Dials(c.PriorName))
				}) {
					continue
				}
				if out.Verify == nil {
					out.Verify = &model.VerifyTable{Routes: map[string][]model.VerifyEntry{}, PublicMarked: true}
				}
				// Each entry of the node's table is the public edge's, but a
				// tailnet entry's (the tailnet edge's, which the same route
				// id holds): that one is never marked public, so the public
				// edge never takes it (matchEntries).
				kept := slices.Clone(es)
				for i := range kept {
					kept[i].Public = !kept[i].Tailnet && len(kept[i].TailnetTags) == 0
				}
				out.Verify.Routes[rt.Domain] = kept
			}
		}
	}
	return out, nil
}

// carried is the part of a composed assignment that came from the stored
// one: sealed already, and never changed.
type carried struct {
	containers map[int]bool // by their place in the assignment
	targets    map[targetKey]bool
	specs      []string // the apps whose latest spec can't be read, of the organisation at hand
}

// targetKey is a backup target of one resource's job.
type targetKey struct{ org, app, resource, target string }

func (c *carried) keepContainer(i int) {
	if c.containers == nil {
		c.containers = map[int]bool{}
	}
	c.containers[i] = true
}

func (c *carried) keepTarget(j model.BackupJob, target string) {
	if c.targets == nil {
		c.targets = map[targetKey]bool{}
	}
	c.targets[targetKey{j.Org, j.App, j.Resource, target}] = true
}

func (c *carried) hasTarget(j model.BackupJob, target string) bool {
	return c != nil && c.targets[targetKey{j.Org, j.App, j.Resource, target}]
}

func (c *carried) hasContainer(i int) bool { return c != nil && c.containers[i] }

// without runs fn on a without its carried containers, which fn must
// not change, and puts them back where they were. fn may append to
// a.Containers, not take away or reorder.
func (c *carried) without(a *model.Assignment, fn func() error) error {
	type at struct {
		i int
		c model.Container
	}
	var kept []at
	var rest []model.Container
	for i, ct := range a.Containers {
		if c.hasContainer(i) {
			kept = append(kept, at{i, ct})
		} else {
			rest = append(rest, ct)
		}
	}
	if len(kept) == 0 {
		return fn()
	}
	a.Containers = rest
	if a.Containers == nil {
		a.Containers = []model.Container{}
	}
	if err := fn(); err != nil {
		return err
	}
	for _, k := range kept {
		a.Containers = slices.Insert(a.Containers, k.i, k.c)
	}
	return nil
}

// fit makes c, a carried container, one that the node's agent as it is now
// takes for the container it runs. One that can't roll is sent none of the
// fields for it, and the hash the container was made with before them, if it
// was. A rename can't be taken back: a sealed value opens under c's name only.
func fit(c *model.Container, rolling, renames bool) error {
	if !renames && c.PriorName != "" && c.PriorName != c.Name {
		return errNotCarried{"container " + c.Name + " is being renamed, which the node's agent can't do now"}
	}
	if !rolling && c.BuildVersion > 0 {
		if c.PriorHash != "" {
			c.ConfigHash = c.PriorHash
			c.Labels[resolve.LabelConfigHash] = c.PriorHash
		}
		resolve.StripU1(c)
	}
	return nil
}

// carriedJobs is the backup jobs of app's resources in nodeID's stored
// assignment, for an app whose latest spec, or whose organisation's settings,
// can't be read. f is the app's part on the node.
func carriedJobs(ctx context.Context, st *store.Store, all *store.Scoped, app, nodeID string, f *model.Assignment, kept *carried) ([]model.BackupJob, error) {
	a, _, err := sealedNow(ctx, st, nodeID)
	if err != nil {
		return nil, err
	}
	id, err := all.AppData(ctx, app)
	if err != nil {
		return nil, fmt.Errorf("data identity of %s: %w", app, err)
	}
	var out []model.BackupJob
	for _, j := range a.Backups {
		if j.Org != all.Org() || j.App != id.Name {
			continue
		}
		for _, t := range j.Targets {
			if err := keepTarget(a, j, t, kept); err != nil {
				return nil, err
			}
		}
		out = append(out, j)
	}
	if len(out) == 0 && len(f.Volumes) > 0 {
		return nil, errNotCarried{"it has no backup job of the app"}
	}
	return out, nil
}

// keepTarget records t, a target of a's job j, as carried: its password must
// be sealed when a is.
func keepTarget(a *model.Assignment, j model.BackupJob, t model.BackupTarget, kept *carried) error {
	if a.SealedTo != "" && !t.PasswordSealed && t.Password != "" {
		return errNotCarried{"a backup password in it is not sealed"}
	}
	if t.PasswordSealed {
		kept.keepTarget(j, t.Name)
	}
	return nil
}

// carriedTarget is the target called name of job j as nodeID's stored
// assignment has it, for a password that can't be opened: ok is false when
// the stored job has no such target.
func carriedTarget(ctx context.Context, st *store.Store, nodeID string, j model.BackupJob, name string, kept *carried) (t model.BackupTarget, ok bool, err error) {
	a, _, err := sealedNow(ctx, st, nodeID)
	if err != nil {
		return t, false, err
	}
	i := slices.IndexFunc(a.Backups, func(o model.BackupJob) bool { return o.Org == j.Org && o.App == j.App && o.Resource == j.Resource })
	if i < 0 {
		return t, false, errNotCarried{"it has no backup job of " + j.App + "/" + j.Resource}
	}
	k := slices.IndexFunc(a.Backups[i].Targets, func(o model.BackupTarget) bool { return o.Name == name })
	if k < 0 {
		return t, false, nil
	}
	t = a.Backups[i].Targets[k]
	return t, true, keepTarget(a, j, t, kept)
}

// carriedRoutes is the routes to f's containers in the Caddy configuration of
// nodeID's stored assignment, for an app whose latest spec can't be read,
// each with its list as stored, and its routes to the ingress host
// (f.HostRoutes, by domain, which no other app has), closed with
// RouteSpecUnreadable: their port and gateway can't be checked against what
// is SheerGlass's now. f is the app's part on the node. A carried route to
// the host is named by its domain: its name can't be read.
func carriedRoutes(ctx context.Context, st *store.Store, all *store.Scoped, app, nodeID string, f *model.Assignment) ([]hostedRoute, error) {
	a, _, err := sealedNow(ctx, st, nodeID)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(a.Containers, func(c model.Container) bool { return c.Name == ingress.CaddyName })
	if i < 0 {
		return nil, errNotCarried{"it has no ingress, so the app's hosts can't be told"}
	}
	routes, err := ingress.StoredRoutes(a.Containers[i])
	if err != nil {
		return nil, errNotCarried{"its ingress configuration does not parse"}
	}
	var out []hostedRoute
	for _, r := range routes {
		if slices.Contains(f.HostRoutes, r.Domain) {
			// Closed: what it dialled can't be checked against the ports and
			// the gateway as they are now without its spec.
			out = append(out, hostedRoute{org: all.Org(), app: app, route: ingress.Route{Domain: r.Domain, Closed: true},
				host: r.Domain, closed: RouteSpecUnreadable})
			continue
		}
		for _, c := range f.Containers {
			if len(c.Networks) > 0 && (r.Dials(c.Name) || (c.PriorName != "" && r.Dials(c.PriorName))) {
				out = append(out, hostedRoute{org: all.Org(), app: app, route: r, network: c.Networks[0]})
				break
			}
		}
	}
	return storedTailnetOf(a).carry(out, all.Org(), app, f.Containers, ""), nil
}

// carriedTailnet is the tailnet edge of a node's stored assignment: the
// routes its sg-caddytailnet serves, and its verifier table. Empty when it
// has no pair, or its config can't be read back (ingress.StoredTailnetRoutes):
// the routes it carried are then served on the tailnet no more, never open.
type carriedTailnet struct {
	routes []ingress.Route
	table  *model.VerifyTable
}

// storedTailnetOf is a's carriedTailnet.
func storedTailnetOf(a *model.Assignment) carriedTailnet {
	i := slices.IndexFunc(a.Containers, func(c model.Container) bool { return c.Name == ingress.CaddyTailnetName })
	if i < 0 {
		return carriedTailnet{}
	}
	rs, err := ingress.StoredTailnetRoutes(a.Containers[i])
	if err != nil {
		log.Printf("sheerglassd: api: node %s: the stored sg-caddytailnet can't be read back, so the routes it served whose spec can't be read are served on the tailnet no more: %v", a.NodeID, err)
		return carriedTailnet{}
	}
	return carriedTailnet{routes: rs, table: a.Verify}
}

// carry gives hs, the carried routes of org's app, the tailnet edge of
// each stored route of ct that dials one of cs (the app's containers on the
// node), only domain's when only is not "": the route as it is served,
// with the table's entries of the tailnet for it. A route hs lacks (one of
// the tailnet alone, which the public edge closes) is added, closed there.
// A closed stored route is not carried: whose it is can't be told.
func (ct carriedTailnet) carry(hs []hostedRoute, org, app string, cs []model.Container, only string) []hostedRoute {
	for _, r := range ct.routes {
		if r.Closed || only != "" && r.Domain != only {
			continue
		}
		ci := slices.IndexFunc(cs, func(c model.Container) bool {
			return len(c.Networks) > 0 && (r.Dials(c.Name) || c.PriorName != "" && r.Dials(c.PriorName))
		})
		if ci < 0 {
			continue
		}
		var es []model.VerifyEntry
		if ct.table != nil {
			for _, e := range ct.table.Routes[routeIDOf(r)] {
				if e.Tailnet {
					es = append(es, e)
				}
			}
		}
		rt := r
		i := slices.IndexFunc(hs, func(h hostedRoute) bool { return h.route.Domain == r.Domain })
		if i < 0 {
			hs = append(hs, hostedRoute{org: org, app: app, route: ingress.Route{Domain: r.Domain, Closed: true}, allTailnet: true})
			i = len(hs) - 1
		}
		if hs[i].network == "" {
			hs[i].network = cs[ci].Networks[0]
		}
		hs[i].tailnet, hs[i].tailnetRoute, hs[i].tailnetEntries = rt.Allow, &rt, es
	}
	return hs
}
