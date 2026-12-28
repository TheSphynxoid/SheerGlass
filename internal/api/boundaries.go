package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The boundaries between organisations. Organisations share the box's
// nodes, its edge network and its ingress, so what one organisation
// deploys must not reach into what another holds: a pinned subnet that
// overlaps another organisation's network on a shared node (or the box's
// sg-edge), a host another organisation serves, a zone another
// organisation manages. An organisation other than the default serves
// only the hosts an operator assigned to it. No refusal names the other
// organisation, its apps or its networks, or tells whether one exists:
// an unassigned host is refused with one text whoever holds it.

// checkBoundaries returns why deploying sp, placed as frags (node id to
// the app's fragment there), would cross into another organisation, ""
// when it stays within its own. It reads through tx: the store before a
// deploy's transaction, the transaction inside it (where it runs again,
// so a concurrent deploy of another organisation cannot slip between).
func (s *Service) checkBoundaries(ctx context.Context, tx *store.Store, org, app string, sp *spec.App, frags map[string]*model.Assignment) (string, error) {
	if msg, err := s.hostBoundary(ctx, tx, org, domains(sp)); msg != "" || err != nil {
		return msg, err
	}
	if msg, err := s.shareBoundary(ctx, tx, org, app, frags, false); msg != "" || err != nil {
		return msg, err
	}
	pins := pinnedSubnets(frags)
	if len(pins) == 0 {
		return "", nil
	}
	nodes, err := tx.AllNodes(ctx)
	if err != nil {
		return "", err
	}
	names := map[string]string{}
	for _, n := range nodes {
		names[n.ID] = n.Name
	}
	box, _, err := s.boxIngress(ctx, tx)
	if err != nil {
		return "", err
	}
	// The edge subnet is refused on every node, not only the ingress node
	// of now: the ingress may move to another node, and sg-edge with it. So
	// is the tailnet pair's network beside it, once it is claimed.
	edge, edgeErr := netip.ParsePrefix(box.Ingress.EdgeSubnet)
	tail, tailErr := netip.ParsePrefix(box.Tailnet.Subnet)
	if !tailnetClaimed(box) {
		tailErr = errors.New("not claimed")
	}
	for _, nodeID := range slices.Sorted(maps.Keys(pins)) {
		own := pins[nodeID]
		for _, p := range own {
			if edgeErr == nil && p.prefix.Overlaps(edge) {
				return fmt.Sprintf("network %s pins %s, which overlaps the box's edge network (ingress.edge_subnet)", p.network, p.prefix), nil
			}
			if tailErr == nil && p.prefix.Overlaps(tail) {
				return fmt.Sprintf("network %s pins %s, which overlaps the box's tailnet network (tailnet.subnet)", p.network, p.prefix), nil
			}
		}
		grants, err := tx.NodeGrants(ctx, nodeID)
		if err != nil {
			return "", err
		}
		for _, o := range grants {
			if o == org {
				continue
			}
			rows, err := carriedNodeFragments(ctx, tx, s.systemScope(o).In(tx), nodeID)
			if err != nil {
				return "", err
			}
			for _, r := range rows {
				if r.damaged != nil { // its subnets can't be told
					return "", fmt.Errorf("a fragment on node %s: %w", names[nodeID], r.damaged)
				}
				var f model.Assignment
				if err := json.Unmarshal([]byte(r.fragment), &f); err != nil {
					return "", fmt.Errorf("a fragment on node %s: %w", names[nodeID], err)
				}
				for _, theirs := range networkSubnets(f.Networks) {
					for _, p := range own {
						if p.prefix.Overlaps(theirs.prefix) {
							return fmt.Sprintf("network %s pins %s, which overlaps a network of another organisation on node %s",
								p.network, p.prefix, names[nodeID]), nil
						}
					}
				}
			}
		}
	}
	return "", nil
}

// nodeShareBudget is what the organisations granted a node may take of its
// assignment together, in bytes of what their apps put there (partSize):
// half of what one sealed value may hold (atrest.MaxPlain), since a node's
// assignment is sealed whole. The other half is for the box's platform.
const nodeShareBudget = atrest.MaxPlain / 2

// What an app's fragment brings to its node's assignment besides its own
// bytes, at most (partSize).
const (
	// containerExtra: what compose and finishAssignment add to a
	// container (its app's id, a rolling node's build fields, hashes).
	containerExtra = 1 << 10
	// routeExtra: a service's route in the ingress node's Caddy config
	// (about 2 KiB with long names), in each of the config's two slots.
	routeExtra = 8 << 10
	// networkExtra: what the platform adds for an app's network (the
	// telemetry collector's entry for it).
	networkExtra = 2 << 10
	// jobName is a backup job's names at their longest: an app's data
	// name, a resource's, a target's.
	jobName = 64
)

// partSize is a safe upper bound of what f, an app's fragment on a node,
// takes of the node's assignment as it is sealed, which is what must fit in
// the node's bound: the fragment with its secret env values sealed (their
// sealed length, which grows a short value tenfold), what compose and the
// platform add for its containers, services and networks, and a backup job
// for each of its resources (job, the organisation's job at its longest,
// with the paths and names of f's own). A fragment carried from the node's
// stored assignment is sealed already.
func partSize(f *model.Assignment, job model.BackupJob) (int, error) {
	c := *f
	c.Containers = slices.Clone(f.Containers)
	n := 0
	jobOf := func(j model.BackupJob) error {
		b, err := json.Marshal(j)
		n += len(b)
		return err
	}
	for i := range c.Containers {
		ct := &c.Containers[i]
		if len(ct.Sealed) == 0 && len(ct.SecretEnv) > 0 {
			env := maps.Clone(ct.Env)
			var sealed []string
			for _, k := range slices.Compact(slices.Sorted(slices.Values(ct.SecretEnv))) {
				if v, ok := env[k]; ok {
					env[k] = strings.Repeat("s", seal.SealedLen(ct.Name, k, len(v)))
					sealed = append(sealed, k)
				}
			}
			ct.Env, ct.Sealed = env, sealed
		}
		n += containerExtra
		if ct.Labels[resolve.LabelService] != "" {
			n += routeExtra
		}
		if ct.Labels[resolve.LabelResource] != "" { // a postgres resource's job
			j := job
			j.Container = ct.Name
			if err := jobOf(j); err != nil {
				return 0, err
			}
		}
	}
	for _, v := range c.Volumes { // a volume resource's job (and a postgres one's again)
		j := job
		j.Path, j.Owner = v.Path, v.Owner
		if err := jobOf(j); err != nil {
			return 0, err
		}
	}
	n += networkExtra * len(c.Networks)
	b, err := json.Marshal(&c)
	return n + len(b), err
}

// longestJob is a backup job of all's organisation at its longest, for
// partSize: its names at jobName, its schedule at spec.MaxBackupSchedule,
// its local target and an off-box one with the longest repo it has or a
// save may give it (settings.MaxRepoBytes, of characters JSON writes in
// six), and each password sealed at the longest it has or may be set to
// (MaxPlatformSecretValue). A target change after a deploy grows no job
// past it. A password that can't be read is counted at that bound.
func (s *Service) longestJob(ctx context.Context, all *store.Scoped) (model.BackupJob, error) {
	org := all.Org()
	repo := strings.Repeat("<", settings.MaxRepoBytes)
	// The local target's password too may be set before it is made.
	local, offbox := MaxPlatformSecretValue, MaxPlatformSecretValue
	snap, err := s.snapshot(ctx, org)
	switch {
	case err == nil:
		for _, t := range snap.Backup.Targets {
			if a, b := jsonLen(t.Repo), jsonLen(repo); a > b {
				repo = t.Repo
			}
		}
		targets, _, err := s.readTargets(ctx, all, snap, false)
		if err != nil {
			return model.BackupJob{}, err
		}
		for name, t := range targets {
			if name == backup.LocalTarget {
				local = max(local, len(t.Password))
			} else {
				offbox = max(offbox, len(t.Password))
			}
			if a, b := jsonLen(t.Repo), jsonLen(repo); a > b {
				repo = t.Repo
			}
		}
	case !unreadable(err):
		return model.BackupJob{}, err
	}
	name := strings.Repeat("n", jobName)
	sealed := func(target string, n int) string {
		return strings.Repeat("s", seal.SealedLen(seal.BackupBinding(target), seal.BackupPasswordName, n))
	}
	return model.BackupJob{Org: org, App: name, Resource: name, Kind: model.BackupPostgres, User: name, Database: name,
		Schedule: strings.Repeat("0", spec.MaxBackupSchedule),
		Targets: []model.BackupTarget{
			{Name: backup.LocalTarget, Repo: s.localRepo(org), Password: sealed(backup.LocalTarget, local), PasswordSealed: true},
			{Name: name, Repo: repo, Password: sealed(name, offbox), Offbox: true, PasswordSealed: true},
		}}, nil
}

// jsonLen is the length of s as JSON writes it.
func jsonLen(s string) int {
	b, _ := json.Marshal(s)
	return len(b)
}

// orgPart is what the fragments rows, of one organisation's apps on a node,
// take of its assignment (partSize, job the organisation's longest),
// leaving out the app skip.
func orgPart(rows []fragmentRow, skip string, job model.BackupJob) (int, error) {
	n := 0
	for _, r := range rows {
		if r.app == skip || r.fragment == "" {
			continue
		}
		var f model.Assignment
		if err := json.Unmarshal([]byte(r.fragment), &f); err != nil {
			return 0, fmt.Errorf("a fragment of %s: %w", r.app, err)
		}
		sz, err := partSize(&f, job)
		if err != nil {
			return 0, err
		}
		n += sz
	}
	return n, nil
}

// shareBoundary returns why deploying org's app, placed as frags (node id
// to the app's fragment there), would take more than org's share of a
// node's assignment, "" when it would not. What an app takes is partSize:
// the sealed size of its fragment, its routes and its backup jobs, not its
// fragment's bytes alone. A share is the budget
// (nodeShareBudget) over the organisations the node is granted to, so that
// no organisation can fill a node others deploy to: a node whose assignment
// can't be sealed takes no deploy and no recompose, for any of them. A
// deploy that doesn't grow org's part on a node is let through, also over a
// share that a later grant made smaller. arriving: the app comes to org
// with frags (a move, whose transaction gave org its rows already), so its
// part before is without the app. It reads through tx, as checkBoundaries.
func (s *Service) shareBoundary(ctx context.Context, tx *store.Store, org, app string, frags map[string]*model.Assignment, arriving bool) (string, error) {
	budget := s.nodeBudget
	if budget <= 0 {
		budget = nodeShareBudget
	}
	if len(frags) == 0 {
		return "", nil
	}
	own := s.systemScope(org).In(tx)
	job, err := s.longestJob(ctx, own)
	if err != nil {
		return "", err
	}
	for _, nodeID := range slices.Sorted(maps.Keys(frags)) {
		rows, err := carriedNodeFragments(ctx, tx, own, nodeID)
		if err != nil {
			return "", err
		}
		mine, err := partSize(frags[nodeID], job)
		if err != nil {
			return "", err
		}
		others, err := orgPart(rows, app, job)
		if err != nil {
			return "", err
		}
		before, after := others, others+mine
		if !arriving {
			if before, err = orgPart(rows, "", job); err != nil {
				return "", err
			}
		}
		grants, err := tx.NodeGrants(ctx, nodeID)
		if err != nil {
			return "", err
		}
		share := budget / max(1, len(grants))
		if after <= share || after <= before {
			continue
		}
		nodes, err := tx.AllNodes(ctx)
		if err != nil {
			return "", err
		}
		name := nodeID
		for _, n := range nodes {
			if n.ID == nodeID {
				name = n.Name
			}
		}
		return fmt.Sprintf("this deploy would give the organisation's apps %s of node %s's assignment, more than its share there, %s "+
			"(what the organisations the node is granted to may hold together, over how many they are: %d): "+
			"make the app smaller (its env values, secrets and files, its services and resources), or remove apps of this organisation from the node",
			sizeText(after), name, sizeText(share), max(1, len(grants))), nil
	}
	return "", nil
}

// sizeText is n bytes as a person reads it: KiB or MiB, one decimal.
func sizeText(n int) string {
	if n >= 1<<20 {
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
}

// checkPinConflicts returns why the app's networks, placed as frags, may not
// be deployed, "" when they may: a network whose pinned range its node
// reported in conflict at its last apply (Report.NetworkConflicts: the
// range overlaps what the node uses), pinned to that same range still. The
// node keeps such a network as it is; a deploy that changes the pin, or
// takes it away, makes it again. A node whose report can't be read refuses
// nothing here: the node itself checks every pin it makes.
func (s *Service) checkPinConflicts(ctx context.Context, frags map[string]*model.Assignment) (string, error) {
	for _, nodeID := range slices.Sorted(maps.Keys(frags)) {
		f := frags[nodeID]
		if f == nil || len(f.Networks) == 0 {
			continue
		}
		body, _, err := s.st.NodeReportOf(ctx, nodeID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return "", err
		}
		var rep struct {
			NetworkConflicts []NetworkConflict `json:"network_conflicts"`
		}
		if json.Unmarshal([]byte(body), &rep) != nil {
			continue
		}
		for _, c := range rep.NetworkConflicts {
			for _, p := range networkSubnets(slices.DeleteFunc(slices.Clone(f.Networks), func(n model.NetworkSpec) bool { return n.Name != c.Network })) {
				if p.prefix.String() != c.Range {
					continue
				}
				name, err := s.st.NodeName(ctx, nodeID)
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("network %s pins %s, which overlaps what node %s uses (one of its addresses or routes, another network, or the control plane's address): "+
					"the node keeps the network as it is; pin another range, or none, and deploy again", p.network, p.prefix, name), nil
			}
		}
	}
	return "", nil
}

// boxIngress is the default organisation's settings and the box's ingress
// node among the nodes granted to it, read through tx; "" when there is
// none.
func (s *Service) boxIngress(ctx context.Context, tx *store.Store) (*settings.Snapshot, string, error) {
	def := s.settings.DefaultOrg()
	box, err := s.snapshot(ctx, def)
	if err != nil {
		return nil, "", err
	}
	nodes, err := tx.Nodes(ctx, def)
	if err != nil {
		return nil, "", err
	}
	return box, ingressNodeID(box, platformGranted(nodes)), nil
}

// pinnedSubnet is a subnet a network pins: the network's name in its
// app's spec, and the subnet.
type pinnedSubnet struct {
	network string
	prefix  netip.Prefix
}

// pinnedSubnets lists the subnets the networks of frags pin, by node.
func pinnedSubnets(frags map[string]*model.Assignment) map[string][]pinnedSubnet {
	out := map[string][]pinnedSubnet{}
	for nodeID, f := range frags {
		if f == nil {
			continue
		}
		if ps := networkSubnets(f.Networks); len(ps) > 0 {
			out[nodeID] = ps
		}
	}
	return out
}

// networkSubnets lists the IPv4 and IPv6 subnets nets pin, each under its
// network's spec name (its stored name when it has none). A subnet that
// does not parse pins nothing here (a spec's is validated before).
func networkSubnets(nets []model.NetworkSpec) []pinnedSubnet {
	var out []pinnedSubnet
	for _, n := range nets {
		name := n.Labels[resolve.LabelNetwork]
		if name == "" {
			name = n.Name
		}
		for _, sub := range []string{n.IPv4Subnet, n.IPv6Subnet} {
			if sub == "" {
				continue
			}
			p, err := netip.ParsePrefix(sub)
			if err != nil {
				continue
			}
			out = append(out, pinnedSubnet{network: name, prefix: p.Masked()})
		}
	}
	return out
}

// hostBoundary returns why org may not serve hosts, "" when it may, read
// through tx (the store, or a transaction). An organisation other than
// the default serves only the hosts an operator assigned to it; any other
// host is refused with one text, whether another organisation holds it,
// serves it, or nobody does. Every organisation is refused a host another
// organisation's app serves.
func (s *Service) hostBoundary(ctx context.Context, tx *store.Store, org string, hosts []string) (string, error) {
	if len(hosts) == 0 {
		return "", nil
	}
	canon := make([]string, 0, len(hosts))
	for _, h := range hosts {
		canon = append(canon, hostname.Canonical(h))
	}
	hosts = slices.Compact(slices.Sorted(slices.Values(canon)))
	def := s.settings.DefaultOrg()
	if org == def {
		// The default organisation's zones hold the hosts an operator
		// assigned to other organisations: it cannot take one while the
		// assignment stands (read here, in the deploy's or the domain
		// change's transaction, so it is ordered against AssignHost). The
		// refusal names no organisation.
		for _, h := range hosts {
			held, ok, err := tx.HostHolder(ctx, h)
			if err != nil {
				return "", err
			}
			if ok && held.Org != def {
				return assignedElsewhere(h), nil
			}
		}
	}
	if org != def {
		assigned, err := s.systemScope(org).In(tx).AssignedHosts(ctx)
		if err != nil {
			return "", err
		}
		for _, h := range hosts {
			if !slices.ContainsFunc(assigned, func(a store.HostAssignment) bool { return store.HostCovers(a, h) }) {
				o, err := tx.Org(ctx, org)
				if err != nil {
					return "", err
				}
				return fmt.Sprintf("domain %s is not assigned to this organisation; an operator assigns it with sheerglass platform hosts assign %s --to %s",
					h, h, o.Slug), nil
			}
		}
	}
	// The hosts other organisations' apps serve: the routes of their apps
	// on the box's ingress node, the one node that serves any.
	_, ingID, err := s.boxIngress(ctx, tx)
	if err != nil {
		return "", err
	}
	if ingID == "" {
		return "", nil
	}
	grants, err := tx.NodeGrants(ctx, ingID)
	if err != nil {
		return "", err
	}
	for _, o := range grants {
		if o == org {
			continue
		}
		routes, err := nodeRoutes(ctx, tx, s.systemScope(o).In(tx), ingID, "")
		if err != nil {
			return "", err
		}
		for _, h := range hosts {
			if slices.ContainsFunc(routes, func(r hostedRoute) bool { return hostname.Canonical(r.route.Domain) == h }) {
				return fmt.Sprintf("domain %s is served by another organisation", h), nil
			}
		}
	}
	return "", nil
}

// assignedElsewhere refuses the default organisation a host an operator
// assigned to another organisation; it names none.
func assignedElsewhere(host string) string {
	return fmt.Sprintf("domain %s is assigned to another organisation by an operator", host)
}

// assignedZoneDropped returns why the default organisation may not save
// zones in place of cur, "" when it may: a zone of cur that holds a host
// an operator assigned to another organisation, which no zone of zones
// holds, would leave the assigned host unpublished. The refusal names the
// zone and no organisation.
func (s *Service) assignedZoneDropped(ctx context.Context, cur, zones []config.ZoneConf) (string, error) {
	hs, err := s.st.HostAssignments(ctx)
	if err != nil {
		return "", err
	}
	for _, h := range hs {
		was, ok := zoneFor(cur, h.Host)
		if !ok {
			continue
		}
		if _, still := zoneFor(zones, h.Host); !still {
			return fmt.Sprintf("zone %s holds hosts an operator assigned to other organisations; an operator unassigns them first (sheerglass platform hosts unassign)", was.Name), nil
		}
	}
	return "", nil
}

// zoneBoundary returns why org may not manage zones, "" when it may: a
// zone whose id or name another organisation lists in its
// cloudflare.zones is refused, without naming that organisation. A zone
// org already lists (cur) is let through: a save that keeps it changes
// nothing about who manages it.
func (s *Service) zoneBoundary(ctx context.Context, org string, cur, zones []config.ZoneConf) (string, error) {
	var added []config.ZoneConf
	for _, z := range zones {
		if !slices.ContainsFunc(cur, func(c config.ZoneConf) bool { return sameZone(c, z) }) {
			added = append(added, z)
		}
	}
	if len(added) == 0 {
		return "", nil
	}
	orgs, err := s.st.Orgs(ctx)
	if err != nil {
		return "", err
	}
	for _, o := range orgs {
		if o.ID == org {
			continue
		}
		snap, err := s.snapshot(ctx, o.ID)
		if unreadable(err) {
			return "the settings of another organisation can't be read, so which zones it manages can't be told; it saves the damaged one again first", nil
		}
		if err != nil {
			return "", err
		}
		for _, z := range added {
			if slices.ContainsFunc(snap.Cloudflare.Zones, func(c config.ZoneConf) bool { return sameZone(c, z) }) {
				name := z.Name
				if name == "" {
					name = z.ID
				}
				return fmt.Sprintf("zone %s is managed by another organisation", name), nil
			}
		}
	}
	return "", nil
}

// sameZone reports whether a and b name one zone: the same id, or the
// same name.
func sameZone(a, b config.ZoneConf) bool {
	return (a.ID != "" && strings.EqualFold(a.ID, b.ID)) || (a.Name != "" && hostname.Canonical(a.Name) == hostname.Canonical(b.Name))
}
