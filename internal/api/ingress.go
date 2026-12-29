package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Public ingress in deploys. One node (setting ingress.node) holds it; its
// assignment always ends with the platform containers (sg-caddy, and
// sg-cloudflared once a tunnel token exists), routing every exposed domain
// of the apps on it. Cloudflare's tunnel routes and DNS records are changed
// after the deploy is stored; failures there are warnings, never rollbacks.

// platform is what compose needs to add the box's platform containers.
// They are the box's, made once whichever organisations a node serves:
// labelled with org, the default organisation, from its settings.
type platform struct {
	org        string // the default organisation
	conf       config.IngressConf
	nodeID     string // the ingress node; "" when there is none
	deployment string
	// keepDeployment: the platform containers and networks keep the
	// deployment label they have in the node's stored assignment (a deploy
	// of an organisation other than the default, deployment "").
	keepDeployment bool
	token          string // tunnel token; "" means no cloudflared yet
	// telemetry places the telemetry containers; nil without telemetry.
	telemetry *telemetryPlatform
	// public is the public entry's route and pin in tunnel mode; nil while
	// the entry is off or direct.
	public *ingress.PublicEntry
	// direct is the public entry in direct mode: sg-caddypublic and its
	// volume join the ingress node's assignment; nil in every other mode.
	// Its Apps are filled in at compose, from the routes the node hosts
	// (directServe).
	direct *ingress.DirectEntry
	// snap is the default organisation's settings, which the platform was
	// made from.
	snap *settings.Snapshot
	// publicAddrs are the public hostname's addresses in direct mode, last
	// looked up: sg-caddy marks them as the box's (CaddyOptions.BoxRanges).
	publicAddrs []netip.Addr
	// box is the nodes granted to the default organisation, where the
	// control plane may share the machine; reaches is what the control
	// plane reaches beyond it that no pin there may take
	// (model.Assignment.Reaches).
	box     map[string]bool
	reaches []model.Reach
	// verifyKey is the ingress node's verifier key (verify.go) as stored,
	// nil when it has none or it can't be read: a list with a token is
	// then the fixed 403. verifyKeyState says which (verifierKeyState).
	verifyKey      []byte
	verifyKeyState string
	// tailnet is the box's tailnet pair as the settings make it
	// (tailnetEntry), nil when it can't be: tailnetWord says why.
	tailnet     *ingress.TailnetEntry
	tailnetWord string
	// tailnetDrop are the pair's state volumes of servers the device left,
	// which the node drops; tailnetClosed closes the routes on the tailnet
	// until the device joined the server the settings name.
	tailnetDrop   []string
	tailnetClosed bool
}

// selfReaches is what the control plane reaches beyond the box under
// snap, the default organisation's settings: the host of its own backup
// target (backup.self_target), told as the server's restic reaches it (an
// sftp host alias through the server's ssh config, an rclone remote through
// its rclone config: backup.RepoHosts, with the server's tools), as a
// Reach with no Host when it can't be told, whose What says why. An alias
// is never taken for its host. A local repository reaches nothing.
func (s *Service) selfReaches(ctx context.Context, snap *settings.Snapshot) []model.Reach {
	t, ok := backup.SelfTargetConf(snap.Backup)
	if !ok {
		return nil
	}
	const what = "the control plane's backup target"
	if err := backup.RcloneRemoteOK(t.Repo); err != nil {
		// Its options are not looked at, and not said: they may hold a
		// password.
		return []model.Reach{{What: what + ", whose host can't be told: " + err.Error() + selfTargetHint}}
	}
	h, known, why := backup.RepoHosts{Getenv: s.getenv, Output: s.toolOutput}.Host(ctx, t.Repo)
	switch {
	case !known:
		if i := strings.Index(why, "; name the host it reaches under backup_hosts"); i >= 0 {
			why = why[:i] // the node's agent.yaml names hosts for the node's own targets
		}
		if why == "" {
			why = "its host can't be told from the repository"
		}
		return []model.Reach{{What: what + ", whose host can't be told: " + why + selfTargetHint}}
	case h == "":
		return nil
	}
	return []model.Reach{{Host: h, What: what}}
}

// selfTargetHint is what to do about a control plane's backup target whose
// host can't be told: the node then makes no pin on the box.
const selfTargetHint = "; give backup.self_target a repository whose host the server's ssh or rclone config names (or a URL with its host), or pin no range on the box's nodes"

// publicEntry is the tunnel-mode public entry of snap: its hostname and the
// public listener's address. nil unless public.mode is tunnel (direct mode
// is its own container) and this server has a public_listen to route to.
func (s *Service) publicEntry(org string, snap *settings.Snapshot) *ingress.PublicEntry {
	if snap.Public.Mode != settings.PublicTunnel || snap.Public.Hostname == "" || s.publicListen == "" || org != s.settings.DefaultOrg() {
		return nil
	}
	return &ingress.PublicEntry{Hostname: snap.Public.Hostname, Listen: s.publicListen}
}

// directEntry is the direct-mode public entry of snap: its hostname, the
// public listener's address and, for DNS-01, the Cloudflare API token read
// from the vault (it reaches only the container's env). It exists only for
// the default org (the public entry is the server's, and server settings
// are copied into every org's snapshot) and only when nodeID, the ingress
// node, resolved: any other org's deploy, or a box with no ingress node,
// builds none and reads no secret. nil unless public.mode is direct and
// this server has a public_listen. An error is a vault failure, or a
// missing token with DNS-01 on. The token is public.dns01_token, never the
// Cloudflare API token SheerGlass itself uses.
func (s *Service) directEntry(ctx context.Context, org string, snap *settings.Snapshot, nodeID string) (*ingress.DirectEntry, error) {
	if snap.Public.Mode != settings.PublicDirect || snap.Public.Hostname == "" || s.publicListen == "" ||
		nodeID == "" || org != s.settings.DefaultOrg() {
		return nil, nil
	}
	d := &ingress.DirectEntry{Hostname: snap.Public.Hostname, Listen: s.publicListen, DNS01: snap.Public.DNS01}
	if d.DNS01 {
		e, _ := settings.Lookup("public.dns01_token")
		tok, err := s.vault.Resolve(ctx, s.systemScope(org), settings.PlatformApp, e.VaultName)
		if err != nil {
			return nil, fmt.Errorf("public.dns01_token (the DNS challenge token): %w", err)
		}
		d.CFToken = tok
	}
	return d, nil
}

// boxSnapshot is the default organisation's settings: snap when org, whose
// settings snap is, is the default organisation, else read; nil when they
// can't be read (logged: a deploy's warning never fails it).
func (s *Service) boxSnapshot(ctx context.Context, org string, snap *settings.Snapshot) *settings.Snapshot {
	def := s.settings.DefaultOrg()
	if org == def {
		return snap
	}
	d, err := s.snapshot(ctx, def)
	if err != nil {
		log.Printf("sheerglassd: api: the default organisation's settings: %v", err)
		return nil
	}
	return d
}

// directWarning is what a deploy of app says of its domains ds that do not
// point at the box in direct mode with Cloudflare off: their records are
// the owner's to write.
func directWarning(app string, ds []string) string {
	return fmt.Sprintf("app %s exposes %s, which the box serves itself in direct mode: point an A (or AAAA) record for %s at the box; SheerGlass writes none in direct mode",
		app, strings.Join(ds, ", "), strings.Join(ds, ", "))
}

// ingressNodeID is the id of snap's ingress node, "" when none is set or
// it is not registered.
func ingressNodeID(snap *settings.Snapshot, nodes []store.Node) string {
	if snap.Ingress.Node == "" {
		return ""
	}
	for _, n := range nodes {
		if n.Name == snap.Ingress.Node {
			return n.ID
		}
	}
	return ""
}

// hostedRoute is a route with the organisation and app that own it and the
// network its upstream container is on ("" for a route to the ingress
// host, which joins none). host is the name of a route to the ingress host
// (spec.App.Routes), "" for a service's; closed is the word of why such a
// route is closed (hostroutes.go), "" when it is served.
//
// tailnet is the route's list as the tailnet edge checks it
// (ingress.NewTailnetAllow), nil when it is not served on the tailnet (no
// tailnet entry, or one that can't be told); allTailnet says every entry of
// its list holds tailnet (no tunnel, CNAME or direct route), and tailnetDNS
// that its service asks for the tailnet address in public DNS. A route
// carried from the node's assignment (its spec or access override can't be
// read) has its tailnet edge as sg-caddytailnet serves it: tailnetRoute,
// with the verifier table's entries of the tailnet for it (tailnetEntries),
// which hold what the config does not (a tag, a token's MAC).
type hostedRoute struct {
	org        string
	app        string
	route      ingress.Route
	network    string
	host       string
	closed     string
	tailnet    *ingress.Allow
	allTailnet bool
	tailnetDNS bool

	tailnetRoute   *ingress.Route
	tailnetEntries []model.VerifyEntry
}

// onTailnet is h's route as the tailnet edge serves it, its list the
// tailnet's (h.tailnet non-nil).
func (h hostedRoute) onTailnet() ingress.Route {
	r := h.route
	if h.tailnetRoute != nil {
		r = *h.tailnetRoute
	}
	r.Allow = h.tailnet
	return r
}

// nodeRoutes lists the routes of every app of all's organisation with a
// fragment on nodeID, from each app's latest spec (sorted by app, then
// domain), skipping app skip. all is a handle on every app of the
// organisation: the ingress serves every app's routes, and a clash check
// must see them all, so a handle on fewer apps is refused. compose reads
// it once for each organisation the ingress node is granted to. Each
// upstream dials the service's container by its fragment's name: the new
// one while a rename is pending.
//
// st is the store that all is bound to. What can't be read of an app comes
// from the node's stored assignment (damaged.go), and skip's is not read. An
// app whose containers can't be told still holds its spec's domains: their
// routes have no upstream, and compose, which refuses such an app, never gets
// them.
func nodeRoutes(ctx context.Context, st *store.Store, all *store.Scoped, nodeID, skip string) ([]hostedRoute, error) {
	return nodeRoutesAs(ctx, st, all, nodeID, skip, true, nil)
}

// nodeRoutesAs is nodeRoutes for a node whose agent can rename a running
// container (renames) or not: for one that cannot, an upstream dials a
// container being renamed by its PriorName, the name it keeps there
// (keepOldNames), never the new one nothing runs under, and no fallback;
// for one that can, a container with a pending rename is dialled by its
// new name with its old one as the route's Fallback.
//
// An app's routes to the ingress host (spec.App.Routes) come with its
// services' (hostRoutesOf): with hr, each dials sg-edge's gateway or is
// closed with its word; with hr nil (the checks), the domains alone.
func nodeRoutesAs(ctx context.Context, st *store.Store, all *store.Scoped, nodeID, skip string, renames bool, hr *hostRouting) ([]hostedRoute, error) {
	if !all.AppSet().All {
		return nil, fmt.Errorf("routes on %s: the ingress needs a handle on every app of the organisation", nodeID)
	}
	rows, err := nodeFragmentRows(ctx, all, nodeID)
	if err != nil {
		return nil, err
	}
	rows = slices.DeleteFunc(rows, func(r fragmentRow) bool { return r.app == skip })
	if rows, err = carryRows(ctx, st, all, rows); err != nil {
		return nil, err
	}
	frags := map[string]model.Assignment{}
	damaged := map[string]error{}
	var apps []string
	for _, r := range rows {
		if r.damaged != nil {
			damaged[r.app] = r.damaged
			apps = append(apps, r.app)
			continue
		}
		var f model.Assignment
		if err := json.Unmarshal([]byte(r.fragment), &f); err != nil {
			return nil, fmt.Errorf("fragment %s on %s: %w", r.app, nodeID, err)
		}
		frags[r.app] = f
		apps = append(apps, r.app)
	}
	appIDs, err := appIDsOf(ctx, all)
	if err != nil {
		return nil, err
	}
	var out []hostedRoute
	for _, app := range apps {
		raw, _, err := all.LatestSpec(ctx, app)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		f := frags[app]
		var a *spec.App
		if err == nil {
			// A domain override that can't be read hides a host as the spec does.
			a, err = effectiveSpec(ctx, all, app, raw)
		}
		// An access override that can't be read holds back its service's
		// route alone, which keeps the list it was served with
		// (carriedServiceRoute); the app's other routes are built.
		unreadAcc := unreadAccessOf(err)
		if unreadAcc != nil {
			err = nil
		}
		if unreadable(err) {
			if damaged[app] != nil {
				return nil, fmt.Errorf("fragment %s on %s: %w", app, nodeID, damaged[app])
			}
			hs, cerr := carriedRoutes(ctx, st, all, app, nodeID, &f)
			if cerr != nil {
				return nil, fmt.Errorf("spec of %s: %w; %w", app, err, cerr)
			}
			out = append(out, hs...)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("spec of %s: %w", app, err)
		}
		if damaged[app] != nil {
			for _, e := range ingress.ExposedDomains(a) {
				out = append(out, hostedRoute{org: all.Org(), app: app, route: e.Route})
			}
			continue
		}
		var pending map[string]string // a pending rename's target by the name the container has
		if renames {
			if pending, err = pendingRenames(ctx, all, app); err != nil {
				return nil, err
			}
		}
		// The upstream is the service's container as the fragment holds it,
		// under the name the node runs it by. While a rename is pending on
		// a node that renames, it dials the new name first and the old one
		// as its fallback (Route.Fallback), before the rename is sent (the
		// fragment holds the old name, its record the new) and until it is
		// confirmed (the fragment holds the new name, its PriorName the old).
		fallback := map[string]string{}
		exps, err := ingress.Exposures(withoutServices(a, unreadAcc), func(sn string) string {
			i := labelled(&f, resolve.LabelService, sn)
			if i < 0 {
				return ""
			}
			c := f.Containers[i]
			switch {
			case !renames && c.PriorName != "":
				return c.PriorName
			case c.PriorName != "":
				fallback[sn] = c.PriorName
			case pending[c.Name] != "":
				fallback[sn] = c.Name
				return pending[c.Name]
			}
			return c.Name
		})
		if err != nil {
			// A list that can't be built (one Validate refuses, stored by
			// an older server) holds back this app's routes alone, closed:
			// the fixed 403 for each of its hosts. It never stops the
			// ingress of the other apps, of any organisation.
			for _, e := range ingress.ExposedDomains(a) {
				if hostname.Valid(e.Route.Domain) {
					h := hostedRoute{org: all.Org(), app: app, route: ingress.Route{Domain: e.Route.Domain, Closed: true}}
					if e.HostRoute != "" {
						h.host, h.closed = e.HostRoute, RouteListUnbuildable
					}
					out = append(out, h)
				}
			}
			continue
		}
		for _, e := range exps {
			i := labelled(&f, resolve.LabelService, e.Service)
			if i < 0 || len(f.Containers[i].Networks) == 0 {
				continue // not on this node (refused at deploy)
			}
			if !hostname.Valid(e.Route.Domain) {
				// Not a plain host (a spec stored before deploys refused
				// one): never routed, and it does not stop the box's other
				// routes from composing.
				continue
			}
			if fb := fallback[e.Service]; fb != "" {
				e.Route.Fallback = fb + e.Route.Upstream[strings.LastIndex(e.Route.Upstream, ":"):]
			}
			h := hostedRoute{org: all.Org(), app: app, route: e.Route, network: f.Containers[i].Networks[0], allTailnet: allTailnet(e.List(a))}
			h.tailnet, h.tailnetDNS = hostedTailnet(a, e)
			h.stampRouteIDs(appIDs[app])
			out = append(out, h)
		}
		for _, sn := range unreadAcc {
			hs, err := carriedServiceRoute(ctx, st, all, app, nodeID, &f, a, sn)
			if err != nil {
				return nil, err
			}
			out = append(out, hs...)
		}
		for _, h := range hostRoutesOf(all.Org(), app, a, hr) {
			h.stampRouteIDs(appIDs[app])
			out = append(out, h)
		}
	}
	return out, nil
}

// routeIDOf is the route id r is served with (its list's, Sg-Route), the
// key of the node's verifier table; its domain when it has no list.
func routeIDOf(r ingress.Route) string {
	if r.Allow != nil && r.Allow.RouteID != "" {
		return r.Allow.RouteID
	}
	return r.Domain
}

// appIDsOf are the ids of all's apps by name.
func appIDsOf(ctx context.Context, all *store.Scoped) (map[string]string, error) {
	as, err := all.Apps(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(as))
	for _, a := range as {
		out[a.Name] = a.ID
	}
	return out, nil
}

// stampRouteIDs gives h's lists, built from its app's spec now, their
// route id: the domain with the app's id (ingress.RouteID), which Sg-Route
// says and the node's table keys. A list carried from the node's stored
// config keeps the id it was served with.
func (h *hostedRoute) stampRouteIDs(appID string) {
	for _, l := range []*ingress.Allow{h.route.Allow, h.tailnet} {
		if l != nil && l.RouteID == h.route.Domain {
			l.RouteID = ingress.RouteID(h.route.Domain, appID)
		}
	}
}

// add appends the box's platform containers and network to a, the
// composed assignment of the ingress node, routing hosted: the routes of
// every organisation's apps on the node (each read with nodeRoutesAs for
// the node's renames flag, so that on a node that cannot rename every
// route dials the name the node keeps, as keepOldNames composes it).
// rolling is whether the node's agent can roll a container: its connector
// then has two slots (ingress.Platform). verifier is the address sg-caddy
// asks the node's verifier at, "" for none (nodeVerifier). In direct mode
// sg-caddy trusts sg-caddypublic, whatever names it serves, and marks a
// client on the box (the app networks' ranges in a, sg-edge's and
// Docker's pools).
//
// tail is the tailnet edge's routes (tailnetPartOf): when it runs, the
// tailnet pair joins the assignment, asking the verifier at verifier too.
func (p *platform) add(hosted []hostedRoute, rolling bool, verifier string, tail *tailnetPart, a *model.Assignment) error {
	org := p.org
	var routes []ingress.Route
	var nets []string
	for _, h := range hosted {
		routes = append(routes, h.route)
		if h.network != "" { // a closed route joins no network
			nets = append(nets, h.network)
		}
	}
	cs, ns, err := ingress.Platform(p.conf, org, p.deployment, routes, nets, p.token, p.public, rolling,
		ingress.PlatformOptions{Verifier: verifier, Direct: p.direct != nil, BoxRanges: p.boxRanges(a)})
	if err != nil {
		return err
	}
	a.Containers = append(a.Containers, cs...)
	a.Networks = append(a.Networks, ns...)
	if p.direct != nil {
		c, v, err := ingress.DirectPlatform(p.conf, org, p.deployment, *p.direct)
		if err != nil {
			return err
		}
		a.Containers = append(a.Containers, c)
		a.Volumes = append(a.Volumes, v)
	}
	if tail.runs() && p.tailnet != nil {
		t := *p.tailnet
		t.Verifier = verifier
		cs, vs, err := ingress.TailnetPlatform(org, p.deployment, t, tail.routes, tail.nets, p.conf.CaddyImage)
		if err != nil {
			return err
		}
		a.Containers = append(a.Containers, cs...)
		a.Volumes = append(a.Volumes, vs...)
		for _, v := range p.tailnetDrop {
			a.DropVolumes = append(a.DropVolumes, ingress.TailnetStateSpec(org, v))
		}
	}
	return nil
}

// publicHostTaken returns why app may not route domain under snap ("" if
// it may): the public entry's hostname is the panel's, never an app's.
func publicHostTaken(snap *settings.Snapshot, domain, app string) string {
	h := hostname.Canonical(snap.Public.Hostname)
	if snap.Public.Mode == settings.PublicOff || h == "" || hostname.Canonical(domain) != h {
		return ""
	}
	return fmt.Sprintf("domain %s is the public entry's hostname (public.hostname); choose another domain for app %s", h, app)
}

// checkExposed returns why a's domains cannot be routed under snap ("" if
// they can): no ingress node, a service exposed on another node, or a
// domain another app on the ingress node already has. ingID is the box's
// ingress node among nodes (the organisation's, by id; "" when it has
// none of the default organisation's of that name). It reads the other
// apps' routes through all, a handle on every app (bound to a deploy's
// transaction, or not).
func (s *Service) checkExposed(ctx context.Context, tx *store.Store, by Actor, all *store.Scoped, snap *settings.Snapshot, a *spec.App, frags map[string]*model.Assignment, nodes []store.Node, ingID string) (string, error) {
	exps := ingress.ExposedDomains(a)
	if len(exps) == 0 {
		return "", nil
	}
	ing := snap.Ingress.Node
	if ing == "" {
		return fmt.Sprintf("app %s exposes %s but no ingress node is set: sheerglass settings set ingress.node=<node>, or Settings › Ingress",
			a.Name, exps[0].Route.Domain), nil
	}
	if ingID == "" {
		return fmt.Sprintf("app %s exposes %s but the ingress node %s is not registered", a.Name, exps[0].Route.Domain, ing), nil
	}
	for _, e := range exps {
		if msg := publicHostTaken(snap, e.Route.Domain, a.Name); msg != "" {
			return msg, nil
		}
	}
	names := map[string]string{}
	for _, n := range nodes {
		names[n.ID] = n.Name
	}
	for _, e := range exps {
		if e.HostRoute != "" {
			continue // the ingress node's own host: placed nowhere
		}
		for nodeID, f := range frags {
			if nodeID == ingID {
				continue
			}
			if labelled(f, resolve.LabelService, e.Service) >= 0 {
				return fmt.Sprintf("service %q exposes %s but is placed on %s; public ingress is on %s in this release",
					e.Service, e.Route.Domain, names[nodeID], ing), nil
			}
		}
	}
	others, err := nodeRoutes(ctx, tx, all, ingID, a.Name)
	if err != nil {
		return "", err
	}
	for _, e := range exps {
		for _, o := range others {
			if o.route.Domain == e.Route.Domain {
				return s.hostTaken(ctx, tx, by, e.Route.Domain, o.app)
			}
		}
	}
	return "", nil
}

// tunnel is the tunnel a deploy publishes through; id is "" when it could
// not be ensured (warnings say why).
type tunnel struct {
	id       string
	warnings []string
	// publicHost is the public entry's hostname in tunnel mode when the
	// tunnel was prepared, "" otherwise. The routes and the record are
	// not built from it: routeTunnel reads the hostname again under
	// tunnelMu, after the caller's commit.
	publicHost string
}

// prepareTunnel ensures the tunnel of snap's ingress node through cf (nil
// when Cloudflare is off) when the app has (or had) domains, storing a new
// token in the vault. It returns the tunnel (nil if not attempted) and the
// token compose gives cloudflared (from the vault; "" if there is none).
// Cloudflare failures become warnings; only vault errors are returned.
func (s *Service) prepareTunnel(ctx context.Context, org string, snap *settings.Snapshot, cf ingress.Cloudflare, domains bool) (*tunnel, string, error) {
	var t *tunnel
	if domains && cf != nil {
		t = &tunnel{}
		if pe := s.publicEntry(org, snap); pe != nil {
			t.publicHost = pe.Hostname
		}
		name := ingress.TunnelName(snap.Ingress.Node)
		id, token, err := cf.EnsureTunnel(ctx, name)
		if err != nil {
			t.warnings = append(t.warnings, fmt.Sprintf("tunnel %s: %v", name, err))
			if aerr := s.auditSystem(ctx, org, "tunnel.change", name, map[string]any{
				"tunnel": name, "action": "ensure", "outcome": "failed", "error": err.Error()}); aerr != nil {
				return nil, "", aerr
			}
		} else {
			t.id = id
			cur, err := s.vault.Resolve(ctx, s.systemScope(org), ingress.PlatformApp, ingress.TunnelTokenSecret)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, "", err
			}
			if token != "" && token != cur {
				if err := s.vault.Set(ctx, s.systemScope(org), ingress.PlatformApp, ingress.TunnelTokenSecret, token, auditSystemActor); err != nil {
					return nil, "", err
				}
			}
		}
	}
	token, err := s.tunnelToken(ctx, org)
	if err != nil {
		return nil, "", err
	}
	return t, token, nil
}

// tunnelToken is the stored tunnel token, "" when there is none.
func (s *Service) tunnelToken(ctx context.Context, org string) (string, error) {
	token, err := s.vault.Resolve(ctx, s.systemScope(org), ingress.PlatformApp, ingress.TunnelTokenSecret)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	return token, err
}

// auditSystemActor is the actor of tunnel and DNS entries.
const auditSystemActor = "sheerglass"

func (s *Service) auditSystem(ctx context.Context, org, action, target string, data map[string]any) error {
	_, err := s.log.Append(ctx, audit.Entry{OrgID: org, Actor: auditSystemActor, Action: action, Target: target, Data: data})
	return err
}

// tunnelHosts is the route list of the box's tunnel: the hosts routed on
// the ingress node ingID by the apps of every organisation granted it
// whose host is the default organisation's own or assigned to that
// organisation (an operator's assignment), plus publicHost when it is
// not ""; sorted, each once. Every PutTunnelIngress of the box's tunnel
// sends this whole list (it replaces the tunnel's routes), so a deploy or
// a public-entry save of one organisation never drops another's assigned
// host.
func (s *Service) tunnelHosts(ctx context.Context, ingID, publicHost string) ([]string, error) {
	def := s.settings.DefaultOrg()
	grants, err := s.st.NodeGrants(ctx, ingID)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(grants, def) {
		grants = append(grants, def)
	}
	var hosts []string
	for _, o := range grants {
		all := s.systemScope(o)
		routes, err := nodeRoutes(ctx, s.st, all, ingID, "")
		if err != nil {
			// One organisation's unreadable state holds every tunnel
			// update (fail closed): the log says whose.
			return nil, fmt.Errorf("routes of organisation %s on %s: %w", o, ingID, err)
		}
		var assigned []store.HostAssignment
		if o != def && len(routes) > 0 {
			if assigned, err = all.AssignedHosts(ctx); err != nil {
				return nil, fmt.Errorf("assigned hosts of organisation %s: %w", o, err)
			}
		}
		for _, r := range routes {
			if r.allTailnet {
				continue // served on the tailnet alone: no tunnel route
			}
			h := hostname.Canonical(r.route.Domain)
			if r.org == def || slices.ContainsFunc(assigned, func(a store.HostAssignment) bool { return store.HostCovers(a, h) }) {
				hosts = append(hosts, h)
			}
		}
	}
	if publicHost != "" {
		hosts = append(hosts, hostname.Canonical(publicHost))
	}
	slices.Sort(hosts)
	return slices.Compact(hosts), nil
}

// routeTunnel sets the routes of the box's tunnel t (on ingress node
// ingID) to tunnelHosts, through cf, the default organisation's client.
// Everything the list is built from is read under tunnelMu, after the
// caller's commit: the apps' routes, the assignments, and the public
// entry's hostname from the default organisation's settings as they are
// now (never t.publicHost, prepared before the caller's transaction: a
// public-entry save committed since would be lost, or a withdrawn
// hostname brought back). So of two writers the later one's list holds
// both. It returns the public hostname it routed ("" when the entry is
// not in tunnel mode). With ensurePublic set and a public hostname routed,
// ensurePublic(hostname) runs before the lock is released (the routes
// written or not), so its record is written in order with a public-entry
// save's removal of it (removePublicRecord holds tunnelMu too). A failure
// at Cloudflare is audited in the default organisation's log (org) and
// returned as failed; a failure to read the list is internal.
func (s *Service) routeTunnel(ctx context.Context, cf ingress.Cloudflare, org, ingID string, t *tunnel, ensurePublic func(host string)) (publicHost string, failed, internal error) {
	s.tunnelMu.Lock()
	defer s.tunnelMu.Unlock()
	defer func() {
		if internal == nil && publicHost != "" && ensurePublic != nil {
			ensurePublic(publicHost)
		}
	}()
	def := s.settings.DefaultOrg()
	snap, err := s.snapshot(ctx, def)
	if err != nil {
		return "", nil, err
	}
	if pe := s.publicEntry(def, snap); pe != nil {
		publicHost = hostname.Canonical(pe.Hostname)
	}
	hosts, err := s.tunnelHosts(ctx, ingID, publicHost)
	if err != nil {
		return "", nil, err
	}
	if err := cf.PutTunnelIngress(ctx, t.id, hosts, ingress.CaddyService); err != nil {
		if aerr := s.auditSystem(ctx, org, "tunnel.change", t.id, map[string]any{
			"tunnel": t.id, "action": "ingress", "outcome": "failed", "error": err.Error()}); aerr != nil {
			return publicHost, err, aerr
		}
		return publicHost, err, nil
	}
	return publicHost, nil, nil
}

// publish routes the ingress node's hosts through the tunnel (every
// organisation's hosts the box publishes: tunnelHosts) and points each of
// domains at it, in the managed zone that holds the host. org is the
// default organisation, whose Cloudflare cf is. It runs after the deploy
// is stored, so it never fails: what goes wrong (audited with outcome
// "refused" or "failed") is returned as warnings, and internal errors are
// logged and reported as a warning without their detail.
func (s *Service) publish(ctx context.Context, cf ingress.Cloudflare, org string, zones []config.ZoneConf, ingID string, t *tunnel, domains []string) []string {
	// Outside direct mode nothing reads what a record is found to be.
	direct := s.directOn(ctx)
	var warnings []string
	internal := func(what string, err error) {
		log.Printf("sheerglassd: api: %s: %v", what, err)
		warnings = append(warnings, what+": internal error (see the server log)")
	}
	audit := func(action, target string, data map[string]any) {
		if err := s.auditSystem(ctx, org, action, target, data); err != nil {
			internal("audit "+action+" "+target, err)
		}
	}
	ensure := func(d string) {
		z, ok := zoneFor(zones, d)
		if !ok {
			// Only if the zones changed since the deploy was checked.
			warnings = append(warnings, fmt.Sprintf("dns %s: no managed zone holds this host (cloudflare.zones); no record was written", d))
			audit("dns.change", d, map[string]any{"host": d, "action": "ensure", "outcome": "refused",
				"error": "no managed zone holds this host"})
			return
		}
		err := cf.EnsureCNAME(ctx, z.ID, d, t.id+".cfargotunnel.com")
		if direct && (err == nil || errors.Is(err, ingress.ErrNotOurs)) {
			// Direct mode's words tell a name its record holds elsewhere.
			s.direct.noteRecord(hostname.Canonical(d), err == nil)
		}
		if err == nil {
			return
		}
		outcome := "failed"
		msg := fmt.Sprintf("dns %s: %v", d, err)
		if errors.Is(err, ingress.ErrNotOurs) {
			outcome = "refused"
			msg = fmt.Sprintf("dns %s: a record exists that is not managed by SheerGlass; it was left unchanged", d)
		}
		warnings = append(warnings, msg)
		audit("dns.change", d, map[string]any{"host": d, "action": "ensure", "outcome": outcome, "error": err.Error()})
	}
	// The public hostname's record is ensured too: the one routed now,
	// read with the routes (never one withdrawn since t was prepared), and
	// written under the same lock, so a public-entry save that withdraws
	// it meanwhile removes it after, never before (removePublicRecord).
	var ensurePublic func(string)
	if org == s.settings.DefaultOrg() {
		ensurePublic = ensure
	}
	pub, failed, err := s.routeTunnel(ctx, cf, org, ingID, t, ensurePublic)
	if err != nil {
		internal("tunnel routes", err)
		pub = ""
	} else if failed != nil {
		warnings = append(warnings, fmt.Sprintf("tunnel routes: %v", failed))
	}
	for _, d := range domains {
		if d == pub && ensurePublic != nil {
			continue // ensured under the lock
		}
		ensure(d)
	}
	return warnings
}

// boxCloudflare is the default organisation's snapshot and Cloudflare
// client (nil when its Cloudflare is off): what publishes the hosts an
// operator assigned to another organisation.
func (s *Service) boxCloudflare(ctx context.Context) (*settings.Snapshot, ingress.Cloudflare, error) {
	def := s.settings.DefaultOrg()
	snap, err := s.snapshot(ctx, def)
	if err != nil {
		return nil, nil, err
	}
	return snap, s.cloudflare(def, snap), nil
}

// publishAssigned publishes hosts, the hosts app of org (an organisation
// other than the default) exposes after deployment, all assigned to org
// by an operator: with the default organisation's Cloudflare client,
// zones and tunnel t (prepareTunnel of the default organisation, before
// the deploy's transaction; when t is nil it is prepared here), the
// tunnel's routes set to tunnelHosts and each host's CNAME pointed at the
// tunnel. Each record is audited as dns.change in org's log (with app and
// deployment) and in the default organisation's (host, action, outcome,
// assigned: true: no app, no organisation). org never reads the box's
// credentials: its warnings and its log entries carry no Cloudflare error
// (which may name the account or a zone id); the default organisation's
// log and the server log carry the detail. It never fails.
func (s *Service) publishAssigned(ctx context.Context, org, app, deployment string, hosts []string, t *tunnel) []string {
	// Outside direct mode nothing reads what a record is found to be.
	direct := s.directOn(ctx)
	def := s.settings.DefaultOrg()
	var warnings []string
	seeLog := func(what string, err error) {
		log.Printf("sheerglassd: api: %s of an assigned host: %v", what, err)
		warnings = append(warnings, what+": could not be set; the box's operator sees why in the server log")
	}
	snap, cf, err := s.boxCloudflare(ctx)
	if err != nil {
		seeLog("tunnel routes and DNS", err)
		return warnings
	}
	if cf == nil {
		return []string{unconfiguredWarning(app, hosts, false)}
	}
	_, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil {
		seeLog("tunnel routes and DNS", err)
		return warnings
	}
	if ingID == "" {
		return []string{fmt.Sprintf("app %s exposes %s: the box has no ingress node, so tunnel routes and DNS were not set", app, strings.Join(hosts, ", "))}
	}
	if t == nil {
		if t, _, err = s.prepareTunnel(ctx, def, snap, cf, true); err != nil {
			seeLog("tunnel routes and DNS", err)
			return warnings
		}
	}
	if t.id == "" {
		// Why is in the default organisation's log (tunnel.change).
		return []string{fmt.Sprintf("app %s exposes %s: the box's tunnel could not be ensured, so tunnel routes and DNS were not set; "+
			"the box's operator sees why in the server log", app, strings.Join(hosts, ", "))}
	}
	if _, failed, err := s.routeTunnel(ctx, cf, def, ingID, t, nil); err != nil {
		seeLog("tunnel routes", err)
	} else if failed != nil {
		seeLog("tunnel routes", failed)
	}
	note := func(host, outcome string, cause error) {
		box := map[string]any{"host": host, "action": "ensure", "outcome": outcome, "assigned": true}
		if cause != nil {
			box["error"] = cause.Error()
		}
		if err := s.auditSystem(ctx, def, "dns.change", host, box); err != nil {
			log.Printf("sheerglassd: api: audit dns.change %s: %v", host, err)
		}
		own := map[string]any{"host": host, "action": "ensure", "outcome": outcome, "app": app, "deployment": deployment}
		if err := s.auditSystem(ctx, org, "dns.change", host, own); err != nil {
			log.Printf("sheerglassd: api: audit dns.change %s: %v", host, err)
		}
	}
	for _, h := range hosts {
		z, ok := zoneFor(snap.Cloudflare.Zones, h)
		if !ok {
			// Only if the box's zones changed since the deploy was checked.
			note(h, "refused", errors.New("no managed zone holds this host"))
			warnings = append(warnings, fmt.Sprintf("dns %s: no zone the box manages holds this host; no record was written", h))
			continue
		}
		err := cf.EnsureCNAME(ingress.WithoutAudit(ctx), z.ID, h, t.id+".cfargotunnel.com")
		if direct && (err == nil || errors.Is(err, ingress.ErrNotOurs)) {
			s.direct.noteRecord(hostname.Canonical(h), err == nil)
		}
		switch {
		case err == nil:
			note(h, "done", nil)
		case errors.Is(err, ingress.ErrNotOurs):
			note(h, "refused", err)
			warnings = append(warnings, fmt.Sprintf("dns %s: a record exists that is not managed by SheerGlass; it was left unchanged", h))
		default:
			note(h, "failed", err)
			seeLog("dns "+h, err)
		}
	}
	return warnings
}

// domains lists a's exposed domains.
func domains(a *spec.App) []string {
	var out []string
	for _, e := range ingress.ExposedDomains(a) {
		out = append(out, e.Route.Domain)
	}
	return out
}

// hostsOutsideZones lists the hosts of ds that no managed zone holds.
func hostsOutsideZones(zones []config.ZoneConf, ds []string) []string {
	var out []string
	for _, d := range ds {
		if _, ok := zoneFor(zones, d); !ok {
			out = append(out, d)
		}
	}
	return out
}

// unconfiguredWarning is the one warning of app's domains ds deployed with
// Cloudflare off; it names every domain. Outside the default organisation
// (def false), which cannot turn Cloudflare on (Service.cloudflare), it
// does not ask for the Cloudflare settings.
func unconfiguredWarning(app string, ds []string, def bool) string {
	if !def {
		return fmt.Sprintf("app %s exposes %s: tunnel routes and DNS were not set "+
			"(only the box's organisation uses Cloudflare for now)", app, strings.Join(ds, ", "))
	}
	return fmt.Sprintf("app %s exposes %s but Cloudflare is off: tunnel routes and DNS were not set "+
		"(set cloudflare.enabled, cloudflare.account_id, cloudflare.zones and cloudflare.api_token)",
		app, strings.Join(ds, ", "))
}

// storedApp is app's latest stored spec (the file, without overrides), nil
// if it has none.
func storedApp(ctx context.Context, sc *store.Scoped, app string) (*spec.App, error) {
	raw, _, err := sc.LatestSpec(ctx, app)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return spec.Parse(raw)
}

// replacedSpec is storedApp for a deploy, which replaces that spec: unread
// says that there is one and it can't be opened. A comparison with it must then
// refuse or hold, never pass.
func replacedSpec(ctx context.Context, sc *store.Scoped, app string) (prev *spec.App, unread bool, err error) {
	prev, err = storedApp(ctx, sc, app)
	if unreadable(err) {
		return nil, true, nil
	}
	return prev, false, err
}

// hadDomains reports whether the stored spec prev (nil if none), with the
// domain overrides ovr, exposes a domain, so a deploy that removes its last
// domain still updates the tunnel's routes.
func hadDomains(prev *spec.App, ovr []store.Override) bool {
	if prev == nil {
		return false
	}
	if eff, err := listsAside(effectiveApp(prev, ovr)); err == nil {
		prev = eff
	}
	return len(domains(prev)) > 0
}

// boxRanges are the client ranges on the box that sg-caddy marks in direct
// mode besides sg-edge's and Docker's pools: the app networks' ranges in a
// (boxNetRanges) and the box's own public addresses.
func (p *platform) boxRanges(a *model.Assignment) []netip.Prefix {
	out := boxNetRanges(a)
	for _, ad := range p.publicAddrs {
		if pf := netip.PrefixFrom(ad, ad.BitLen()); !slices.Contains(out, pf) {
			out = append(out, pf)
		}
	}
	return out
}
