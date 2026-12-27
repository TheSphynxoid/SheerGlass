package api

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The DNS and routes page: what SheerGlass created outside the box. It
// lists the DNS records of the managed zones that SheerGlass owns (tagged
// ManagedComment), the records of other owners for the same hosts
// (read-only), and the hosts in the tunnel's ingress. A tagged record that
// no deployed app uses can be deleted; nothing else can. Routes are not
// deleted: every deploy rewrites the tunnel's ingress from the deployed
// apps, so a stale route does not persist.

// DNSRow is one DNS record.
type DNSRow struct {
	Zone   string `json:"zone"` // the zone's name
	Host   string `json:"host"`
	Type   string `json:"type"`
	Target string `json:"target"`
	// Managed: the record is tagged as SheerGlass's. Others are shown
	// read-only and cannot be deleted here.
	Managed bool `json:"managed"`
	// App and Deployment are what last wrote the host (the newest
	// dns.change entry that names them), or the app using it now.
	App        string `json:"app,omitempty"`
	Deployment string `json:"deployment,omitempty"`
	// InUse: a deployed app is routed on this host, or SheerGlass itself
	// uses it (UsedBy).
	InUse bool `json:"in_use"`
	// UsedBy names what of SheerGlass's own uses the host when no app
	// does: UsedByPublicEntry for the public entry's hostname.
	UsedBy string `json:"used_by,omitempty"`
	// Assigned: the host is one an operator assigned to another
	// organisation (shown in the default organisation, whose zone holds
	// it). Its record is published for that organisation and cannot be
	// changed or deleted here while the assignment stands; which
	// organisation holds it is not shown.
	Assigned bool      `json:"assigned,omitempty"`
	Created  time.Time `json:"created,omitempty"`
	Modified time.Time `json:"modified,omitempty"`
	ID       string    `json:"id"`
	ZoneID   string    `json:"zone_id"`
}

// RouteRow is one host in the tunnel's ingress.
type RouteRow struct {
	Host   string `json:"host"`
	App    string `json:"app,omitempty"`
	UsedBy string `json:"used_by,omitempty"`
	InUse  bool   `json:"in_use"`
	// Assigned: as DNSRow.Assigned, a host an operator assigned to
	// another organisation, routed for it.
	Assigned bool `json:"assigned,omitempty"`
}

// AssignedHost is a host an operator assigned to the organisation: the
// host, whether every name under it goes with it, and whether one of its
// apps serves it (or a name under it). The box publishes it with its own
// Cloudflare; the organisation sees no record of it.
type AssignedHost struct {
	Host    string `json:"host"`
	Subtree bool   `json:"subtree,omitempty"`
	InUse   bool   `json:"in_use"`
}

// UsedByPublicEntry marks the public entry's hostname (public.hostname):
// SheerGlass routes it to its own sign-in and agent endpoints.
const UsedByPublicEntry = "public entry"

// platformHosts maps each host SheerGlass itself uses in org to what uses
// it: the public entry's hostname, in the default organisation, while the
// public entry is on (tunnel or direct). Such a host is in use even though
// no app is routed on it, so its record is never offered for deletion.
func (s *Service) platformHosts(org string, snap *settings.Snapshot) map[string]string {
	out := map[string]string{}
	if org == s.settings.DefaultOrg() && snap.Public.Mode != settings.PublicOff && snap.Public.Hostname != "" {
		out[hostname.Canonical(snap.Public.Hostname)] = UsedByPublicEntry
	}
	return out
}

// DNSView is the DNS and routes page. Warnings say what could not be
// listed (a zone, the tunnel); the rest is still shown.
type DNSView struct {
	Records []DNSRow   `json:"records"`
	Routes  []RouteRow `json:"routes"`
	// AssignedHosts are the hosts an operator assigned to the
	// organisation, outside the default organisation (read from the
	// store, without a Cloudflare call); BoxPublished says the
	// organisation is not the default, so its hosts are published by the
	// box, never through Cloudflare settings of its own.
	AssignedHosts []AssignedHost `json:"assigned_hosts,omitempty"`
	BoxPublished  bool           `json:"box_published,omitempty"`
	Warnings      []string       `json:"warnings,omitempty"`
}

// hostApps maps each host one of sc's deployed apps is routed on (by its
// effective domains, overrides applied) to the app.
func hostApps(ctx context.Context, sc *store.Scoped) (map[string]string, error) {
	ds, err := appDomains(ctx, sc)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for app, hosts := range ds {
		for _, h := range hosts {
			out[hostname.Canonical(h)] = app
		}
	}
	return out, nil
}

// hostAppsStrict is hostApps for a decision that must not fail open: any
// app whose effective spec cannot be computed (a spec that does not parse,
// an override that no longer fits, a failed read) is an error naming it, so
// a host it might use is never taken for unused.
func (s *Service) hostAppsStrict(ctx context.Context, org string) (map[string]string, error) {
	return hostAppsStrictIn(ctx, s.systemScope(org))
}

// hostAppsStrictIn is hostAppsStrict over sc, a handle on every app of an
// organisation (a transaction's, for a check that must hold with its
// write).
func hostAppsStrictIn(ctx context.Context, sc *store.Scoped) (map[string]string, error) {
	apps, err := specApps(ctx, sc)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, app := range apps {
		raw, _, err := sc.LatestSpec(ctx, app)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("app %s: %w", app, err)
		}
		a, err := listsAside(effectiveSpec(ctx, sc, app, raw))
		if err != nil {
			return nil, &appSpecError{app: app, err: err}
		}
		for _, h := range domains(a) {
			out[hostname.Canonical(h)] = app
		}
	}
	return out, nil
}

// appSpecError is an app whose effective spec could not be computed.
type appSpecError struct {
	app string
	err error
}

func (e *appSpecError) Error() string { return "app " + e.app + ": " + e.err.Error() }
func (e *appSpecError) Unwrap() error { return e.err }

// dnsClient returns the Cloudflare client for org's DNS page: the live one
// when Cloudflare is on, otherwise one built from the token (the page and
// the delete work with Cloudflare off, like the zone picker).
func (s *Service) dnsClient(org string, snap *settings.Snapshot) (ingress.Cloudflare, error) {
	if cf := s.cloudflare(org, snap); cf != nil {
		return cf, nil
	}
	return s.registrar(org, snap)
}

// tunnelID is the id of SheerGlass's tunnel, read from the connector token
// in the vault (its "t" field); "" when there is no token or it is not a
// tunnel token. The token is not kept or returned.
func (s *Service) tunnelID(ctx context.Context, org string) (string, error) {
	tok, err := s.tunnelToken(ctx, org)
	if err != nil || tok == "" {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(tok)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(tok)
	}
	if err != nil {
		return "", nil
	}
	var t struct {
		T string `json:"t"`
	}
	if json.Unmarshal(raw, &t) != nil {
		return "", nil
	}
	return t.T, nil
}

// lastWriter is the app and deployment named by the newest dns.change
// entry for host that names an app.
func (s *Service) lastWriter(ctx context.Context, org, host string) (app, deployment string) {
	es, err := s.log.List(ctx, s.systemScope(org), audit.Filter{Action: "dns.change", Target: host, Newest: true, Limit: 20})
	if err != nil {
		return "", ""
	}
	for _, e := range es {
		if a, _ := e.Data["app"].(string); a != "" {
			d, _ := e.Data["deployment"].(string)
			return a, d
		}
	}
	return "", ""
}

// DNS lists the managed zones' tagged records, the untagged records for
// the same hosts (those a deployed app uses, or that have a tagged
// record), and the tunnel's routes, each marked in use or not. With no
// managed zone it is empty without calling Cloudflare. A zone or the
// tunnel that cannot be listed is a warning, not an error; a missing token
// is KindInvalid. Neither the view nor an error carries a token. It needs
// org.read at organisation scope; a record or route names its app only
// when a may read that app (app.read), and is marked in use either way.
func (s *Service) DNS(ctx context.Context, a Actor) (DNSView, error) {
	v := DNSView{Records: []DNSRow{}, Routes: []RouteRow{}}
	if err := needPerm(a, authz.OrgRead); err != nil {
		return v, err
	}
	sc, err := s.scope(ctx, a, authz.OrgRead)
	if err != nil {
		return v, err
	}
	org := a.Org
	// The view names only the apps a may read.
	read, err := s.scope(ctx, a, authz.AppRead)
	var ke *ServiceError
	if errors.As(err, &ke) && ke.Kind == KindForbidden {
		read, err = nil, nil
	}
	if err != nil {
		return v, err
	}
	named := func(app string) bool { return read != nil && inScope(read, app) }
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return v, err
	}
	def := org == s.settings.DefaultOrg()
	var used map[string]string
	if !def {
		// The hosts an operator assigned to it, from the store: the box
		// publishes them, and their records are not this organisation's
		// to read.
		v.BoxPublished = true
		hs, err := sc.AssignedHosts(ctx)
		if err != nil {
			return v, err
		}
		if used, err = hostApps(ctx, sc); err != nil {
			return v, err
		}
		for _, h := range hs {
			v.AssignedHosts = append(v.AssignedHosts, AssignedHost{Host: h.Host, Subtree: h.Subtree, InUse: servingApp(h, used) != ""})
		}
	}
	zones := snap.Cloudflare.Zones
	if len(zones) == 0 {
		return v, nil
	}
	cf, err := s.dnsClient(org, snap)
	if err != nil {
		return v, err
	}
	if used == nil {
		if used, err = hostApps(ctx, sc); err != nil {
			return v, err
		}
	}
	// In the default organisation, the hosts its zones hold for other
	// organisations (never which one).
	var elsewhere []store.HostAssignment
	if def {
		if elsewhere, err = s.st.HostAssignments(ctx); err != nil {
			return v, err
		}
	}
	assignedHere := func(h string) bool {
		return slices.ContainsFunc(elsewhere, func(a store.HostAssignment) bool { return a.Org != org && store.HostCovers(a, h) })
	}
	platform := s.platformHosts(org, snap)
	for _, z := range zones {
		recs, err := cf.ManagedRecords(ctx, z.ID)
		if err != nil {
			v.Warnings = append(v.Warnings, fmt.Sprintf("zone %s: could not list its DNS records: %v", z.Name, err))
			continue
		}
		tagged := map[string]bool{}
		for _, r := range recs {
			if r.Managed {
				tagged[hostname.Canonical(r.Name)] = true
			}
		}
		for _, r := range recs {
			h := hostname.Canonical(r.Name)
			app, inUse := used[h]
			by := ""
			if !inUse {
				by = platform[h]
			}
			if !r.Managed && !inUse && by == "" && !tagged[h] {
				continue
			}
			row := DNSRow{Zone: z.Name, Host: h, Type: r.Type, Target: r.Content, Managed: r.Managed,
				InUse: r.Managed && (inUse || by != ""), Created: r.Created, Modified: r.Modified, ID: r.ID, ZoneID: z.ID}
			if r.Managed && by != "" {
				row.UsedBy = by
			}
			row.Assigned = assignedHere(h)
			if r.Managed {
				row.App, row.Deployment = s.lastWriter(ctx, org, r.Name)
				if inUse {
					// The last writer's deployment is another app's
					// when the host has changed hands.
					if row.App != app {
						row.Deployment = ""
					}
					row.App = app
				}
				if !named(row.App) {
					row.App, row.Deployment = "", ""
				}
			}
			v.Records = append(v.Records, row)
		}
	}
	slices.SortFunc(v.Records, func(a, b DNSRow) int {
		return cmp.Or(strings.Compare(a.Zone, b.Zone), strings.Compare(a.Host, b.Host), strings.Compare(a.Type, b.Type), strings.Compare(a.ID, b.ID))
	})
	id, err := s.tunnelID(ctx, org)
	if err != nil {
		return v, err
	}
	if id != "" {
		hosts, err := cf.TunnelRoutes(ctx, id)
		if err != nil {
			v.Warnings = append(v.Warnings, fmt.Sprintf("tunnel routes: could not be listed: %v", err))
		}
		for _, h := range hosts {
			app, ok := used[hostname.Canonical(h)]
			if !named(app) {
				app = ""
			}
			row := RouteRow{Host: h, App: app, InUse: ok, Assigned: assignedHere(hostname.Canonical(h))}
			if by := platform[hostname.Canonical(h)]; !ok && by != "" {
				row.UsedBy, row.InUse = by, true
			}
			v.Routes = append(v.Routes, row)
		}
		slices.SortFunc(v.Routes, func(a, b RouteRow) int { return strings.Compare(a.Host, b.Host) })
	}
	return v, nil
}

// zoneToDeleteIn is snap's managed zone with the id zoneID.
func zoneToDeleteIn(snap *settings.Snapshot, zoneID string) (config.ZoneConf, error) {
	for _, z := range snap.Cloudflare.Zones {
		if zoneID != "" && z.ID == zoneID {
			return z, nil
		}
	}
	return config.ZoneConf{}, serviceErr(KindInvalid, "zone %s is not a managed zone (cloudflare.zones): SheerGlass deletes records only in those", zoneID)
}

// DeleteDNS deletes one tagged DNS record of a managed zone that no
// deployed app is routed on, and audits it as dns.delete with the outcome
// "done", "refused" or "failed" (actor a). A record in use is KindConflict
// naming the app; an untagged one, an unknown zone is KindInvalid; an
// unknown record KindNotFound; Cloudflare failing KindUnavailable.
func (s *Service) DeleteDNS(ctx context.Context, a Actor, zoneID, id string) error {
	ctx = a.with(ctx)
	snap, err := s.snapshot(ctx, a.Org)
	if err != nil {
		return err
	}
	zone, err := zoneToDeleteIn(snap, zoneID)
	if err != nil {
		return err
	}
	cf, err := s.dnsClient(a.Org, snap)
	if err != nil {
		return err
	}
	note := func(host, outcome, msg string) {
		data := map[string]any{"host": host, "zone": zone.ID, "record": id, "outcome": outcome}
		if msg != "" {
			data["error"] = msg
		}
		if _, err := s.log.Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "dns.delete", Target: host, Data: data}); err != nil {
			log.Printf("sheerglassd: api: audit dns.delete %s: %v", host, err)
		}
	}
	recs, err := cf.ManagedRecords(ctx, zone.ID)
	if err != nil {
		note(id, "failed", err.Error())
		return serviceErr(KindUnavailable, "could not list the DNS records of %s: %v", zone.Name, err)
	}
	i := slices.IndexFunc(recs, func(r ingress.Record) bool { return r.ID == id })
	if i < 0 {
		return serviceErr(KindNotFound, "zone %s has no DNS record %s", zone.Name, id)
	}
	rec := recs[i]
	host := hostname.Canonical(rec.Name)
	if !rec.Managed {
		note(host, "refused", "not managed by SheerGlass")
		return serviceErr(KindInvalid, "the %s record of %s is not managed by SheerGlass (it lacks the %q comment); delete it in the Cloudflare dashboard if you mean to",
			rec.Type, host, ingress.ManagedComment)
	}
	// A host an operator assigned to another organisation: its record is
	// published for that organisation while the assignment stands. The
	// refusal names no organisation.
	if held, ok, err := s.st.HostHolder(ctx, host); err != nil {
		return err
	} else if ok && held.Org != a.Org {
		note(host, "refused", "assigned to another organisation")
		return serviceErr(KindConflict, "the record of %s belongs to a host an operator assigned to another organisation; it cannot be changed here", host)
	}
	used, err := s.hostAppsStrict(ctx, a.Org)
	if err != nil {
		note(host, "refused", "cannot tell whether the record is in use: "+err.Error())
		return serviceErr(KindUnavailable, "cannot tell whether %s is in use, so it was not deleted (%v); fix the app's spec or overrides first", host, err)
	}
	if by := s.platformHosts(a.Org, snap)[host]; by != "" {
		note(host, "refused", "in use by the "+by)
		return serviceErr(KindConflict, "%s is the public entry's hostname (public.hostname), so SheerGlass uses it: turn the public entry off (public.mode off) before deleting its record", host)
	}
	if app, ok := used[host]; ok {
		note(host, "refused", "in use by app "+app)
		return serviceErr(KindConflict, "%s is in use by app %s: change the app's domain first (sheerglass domain set), then delete the record", host, app)
	}
	// Again just before the delete: an operator may have assigned the
	// host since the check above.
	if held, ok, err := s.st.HostHolder(ctx, host); err != nil {
		return err
	} else if ok && held.Org != a.Org {
		note(host, "refused", "assigned to another organisation")
		return serviceErr(KindConflict, "the record of %s belongs to a host an operator assigned to another organisation; it cannot be changed here", host)
	}
	if err := cf.DeleteRecord(ingress.WithoutAudit(ctx), zone.ID, id); err != nil {
		if errors.Is(err, ingress.ErrNotOurs) {
			note(host, "refused", "not managed by SheerGlass")
			return serviceErr(KindInvalid, "the record of %s is not managed by SheerGlass", host)
		}
		note(host, "failed", err.Error())
		return serviceErr(KindUnavailable, "could not delete the DNS record of %s: %v", host, err)
	}
	note(host, "done", "")
	return nil
}

// handleDNS answers GET /v1/dns (Service.DNS).
func (s *Server) handleDNS(w http.ResponseWriter, r *http.Request, p principal) {
	v, err := s.DNS(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// handleDeleteDNS answers DELETE /v1/dns/{zone}/{id} (Service.DeleteDNS).
func (s *Server) handleDeleteDNS(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.DeleteDNS(r.Context(), p.as(r.Context()), r.PathValue("zone"), r.PathValue("id")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
