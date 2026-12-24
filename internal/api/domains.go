package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// An exposed service's domain can be overridden from the dashboard: the
// override is stored at "<service>.expose.domain" and applied on top of the
// spec file by every deploy and redeploy (effectiveApp), so a later deploy
// from the repo keeps it. Changing it is storing the override and
// redeploying the app's current images.

// domainPath is the override path of service's domain.
func domainPath(service string) string { return service + resolve.DomainOverrideSuffix }

// domainOverrides maps each service with a domain override to its value.
func domainOverrides(ovr []store.Override) map[string]store.Override {
	out := map[string]store.Override{}
	for _, o := range ovr {
		sn, ok := strings.CutSuffix(o.Path, resolve.DomainOverrideSuffix)
		if ok && sn != "" && !strings.Contains(sn, ".") {
			out[sn] = o
		}
	}
	return out
}

// errUnreadOverride is a domain override that can't be opened (unreadable
// reports it): the host the service answers on isn't known.
type errUnreadOverride struct {
	app, service string
	err          error
}

func (e errUnreadOverride) Error() string {
	return fmt.Sprintf("the stored domain override of service %q can't be read: set the domain again (`sheerglass domain set %s %s <host>`) or go back to the spec file's (`sheerglass domain reset %s %s`)",
		e.service, e.app, e.service, e.app, e.service)
}

func (e errUnreadOverride) Unwrap() error { return e.err }

// effectiveApp returns a copy of a with the domain overrides of ovr
// applied; a is not changed. One that can't be read is errUnreadOverride. An
// override whose service is gone or no longer
// has expose is an error naming the override, as is a domain two services
// would share.
func effectiveApp(a *spec.App, ovr []store.Override) (*spec.App, error) {
	out := *a
	out.Services = maps.Clone(a.Services)
	dom := domainOverrides(ovr)
	for _, sn := range slices.Sorted(maps.Keys(dom)) {
		o := dom[sn]
		if o.Err != nil {
			return nil, errUnreadOverride{app: a.Name, service: sn, err: o.Err}
		}
		s, ok := out.Services[sn]
		switch {
		case !ok:
			return nil, fmt.Errorf("override %s: the spec has no service %q; remove the override with `sheerglass domain reset %s %s`",
				o.Path, sn, a.Name, sn)
		case s.Expose == nil:
			return nil, fmt.Errorf("override %s: service %q has no expose in the spec; remove the override with `sheerglass domain reset %s %s`",
				o.Path, sn, a.Name, sn)
		}
		e := *s.Expose
		e.Domain = o.Value
		s.Expose = &e
		out.Services[sn] = s
	}
	seen := map[string]string{}
	for _, sn := range slices.Sorted(maps.Keys(out.Services)) {
		e := out.Services[sn].Expose
		if e == nil || e.Domain == "" {
			continue
		}
		d := hostname.Canonical(e.Domain)
		if other, ok := seen[d]; ok {
			return nil, fmt.Errorf("services %q and %q are both exposed on domain %q (with the dashboard's domain overrides)", other, sn, e.Domain)
		}
		seen[d] = sn
	}
	return &out, nil
}

// effectiveSpec parses app's stored spec raw and applies its domain
// overrides, read through sc (bound to the store, or a transaction).
func effectiveSpec(ctx context.Context, sc *store.Scoped, app string, raw []byte) (*spec.App, error) {
	a, err := spec.Parse(raw)
	if err != nil {
		return nil, err
	}
	ovr, err := sc.Overrides(ctx, app)
	if err != nil {
		return nil, err
	}
	return effectiveApp(a, ovr)
}

// literalSecretWarnings flags each env variable of sp that by its name or its
// value is a secret and is written in the file, where anyone who reads the repository
// reads it too. The value is never named. It keeps nothing from being deployed.
func literalSecretWarnings(sp *spec.App) []string {
	var out []string
	for _, l := range sp.LiteralSecrets() {
		if l.InAddress {
			out = append(out, fmt.Sprintf("the password in %s of %s is written in sheerglass.yaml: put it in a secret instead (sheerglass secret set) and name it there as ${secrets.NAME}", l.Name, l.Where))
			continue
		}
		out = append(out, fmt.Sprintf("%s of %s is written in sheerglass.yaml: put it in a secret instead (sheerglass secret set)", l.Name, l.Where))
	}
	return out
}

// domainOverrideWarnings flags each domain override whose service's domain
// in the file changed from prev (the stored spec; nil if none) to next:
// the override still wins, but the owner should know the file moved.
func domainOverrideWarnings(prev, next *spec.App, ovr []store.Override) []string {
	if prev == nil {
		return nil
	}
	fileDomain := func(a *spec.App, sn string) string {
		if s, ok := a.Services[sn]; ok && s.Expose != nil {
			return s.Expose.Domain
		}
		return ""
	}
	var out []string
	dom := domainOverrides(ovr)
	for _, sn := range slices.Sorted(maps.Keys(dom)) {
		o := dom[sn]
		now := fileDomain(next, sn)
		if now == fileDomain(prev, sn) || now == o.Value {
			continue
		}
		if now == "" {
			now = "no domain"
		}
		out = append(out, fmt.Sprintf("%s is overridden in the dashboard (%s); the file now says %s", o.Path, o.Value, now))
	}
	return out
}

// domainChange is a planned domain change: the plan, and the override it
// replaces (to put back if the redeploy is refused).
type domainChange struct {
	plan    DomainPlan
	prev    string
	hadPrev bool
	unread  bool // prev can't be opened: the change replaces it, whatever it was
}

// hostTaken refuses a host that another app of a's organisation serves. It
// names the app to who reaches it, and to nobody else.
func (s *Service) hostTaken(ctx context.Context, tx *store.Store, a Actor, host, app string) (string, error) {
	id, err := tx.AppIDByName(ctx, a.Org, app)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if err == nil && reaches(a.Access, a.Org, id) {
		return fmt.Sprintf("domain %s is already exposed by app %s", host, app), nil
	}
	return fmt.Sprintf("domain %s is already in use", host), nil
}

// planDomain checks and plans moving app's service to host; host "" plans
// a reset to the spec file's domain. It writes nothing. Without records it
// asks nothing of Cloudflare, and the plan says nothing of the hosts'
// records: an agent isn't told of them before a person approved (domainRule).
func (s *Service) planDomain(ctx context.Context, a Actor, app, service, host string, records bool) (domainChange, error) {
	org := a.Org
	var ch domainChange
	if err := checkApp(app); err != nil {
		return ch, err
	}
	if !appNameRe.MatchString(service) {
		return ch, serviceErr(KindInvalid, "service name %q must match %s", service, appNameRe)
	}
	host = hostname.Canonical(host)
	if host != "" && !hostname.Valid(host) {
		return ch, serviceErr(KindInvalid, "%q is not a host name: use a lowercase name like app.example.com", host)
	}
	sc := s.systemScope(org)
	raw, _, err := sc.LatestSpec(ctx, app)
	if errors.Is(err, store.ErrNotFound) {
		return ch, s.noSpec(ctx, sc, app)
	}
	if err != nil {
		return ch, err
	}
	sp, err := spec.Parse(raw)
	if err != nil {
		return ch, err
	}
	sv, ok := sp.Services[service]
	if !ok {
		return ch, serviceErr(KindInvalid, "app %q has no service %q", app, service)
	}
	if sv.Expose == nil {
		return ch, serviceErr(KindInvalid, "service %q of app %q has no expose in its spec; only an exposed service has a domain", service, app)
	}
	ovr, err := sc.Overrides(ctx, app)
	if err != nil {
		return ch, err
	}
	from := sv.Expose.Domain
	if o, ok := domainOverrides(ovr)[service]; ok {
		from, ch.prev, ch.hadPrev, ch.unread = o.Value, o.Value, true, o.Err != nil
	}
	to := host
	if host == "" {
		if !ch.hadPrev {
			return ch, serviceErr(KindNotFound, "service %q of app %q has no domain override", service, app)
		}
		to = sv.Expose.Domain
	}
	if !ch.unread && hostname.Canonical(to) == hostname.Canonical(from) {
		return ch, serviceErr(KindInvalid, "service %q of app %q already answers on %s", service, app, to)
	}
	if to != "" {
		// First: an unassigned host is refused alike whatever else is true
		// of it.
		if msg, err := s.hostBoundary(ctx, s.st, org, []string{to}); err != nil {
			return ch, err
		} else if msg != "" {
			return ch, serviceErr(KindConflict, "%s", msg)
		}
	}
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return ch, err
	}
	// What publishes: the organisation's Cloudflare in the default
	// organisation; outside it, the box's (the default organisation's
	// client and zones) for the hosts an operator assigned to it, whose
	// zones, zone ids and errors this organisation is never shown.
	cf, zones, assigned := s.cloudflare(org, snap), snap.Cloudflare.Zones, false
	if org != s.settings.DefaultOrg() {
		dsnap, bcf, err := s.boxCloudflare(ctx)
		if err != nil {
			return ch, err
		}
		if bcf != nil {
			cf, zones, assigned = bcf, dsnap.Cloudflare.Zones, true
		}
	}
	if to != "" {
		if _, ok := zoneFor(zones, to); !ok && cf != nil {
			if assigned {
				return ch, serviceErr(KindInvalid, "%s is in no zone the box manages, so it cannot be published; an operator assigns hosts only in those", to)
			}
			return ch, serviceErr(KindInvalid, "%s is in no managed Cloudflare zone; SheerGlass writes DNS only in %s "+
				"(add the zone to cloudflare.zones, or use a host under one of them)",
				to, strings.Join(snap.Cloudflare.ZoneNames(), ", "))
		}
		// The panel's own host is refused here, before anything is stored,
		// as the redeploy would refuse it.
		if msg := publicHostTaken(snap, to, app); msg != "" {
			return ch, serviceErr(KindInvalid, "%s", msg)
		}
		for sn, other := range sp.Services {
			if sn == service || other.Expose == nil {
				continue
			}
			d := other.Expose.Domain
			if o, ok := domainOverrides(ovr)[sn]; ok {
				d = o.Value
			}
			if hostname.Canonical(d) == hostname.Canonical(to) {
				return ch, serviceErr(KindInvalid, "domain %s is already exposed by service %q of app %q", to, sn, app)
			}
		}
		nodes, err := s.st.Nodes(ctx, org)
		if err != nil {
			return ch, err
		}
		if nodes, err = s.platformNodes(ctx, s.st, nodes); err != nil {
			return ch, err
		}
		if ingID := ingressNodeID(snap, nodes); ingID != "" {
			others, err := nodeRoutes(ctx, s.st, sc, ingID, app)
			if err != nil {
				return ch, err
			}
			for _, o := range others {
				if o.route.Domain == hostname.Canonical(to) {
					msg, err := s.hostTaken(ctx, s.st, a, to, o.app)
					if err != nil {
						return ch, err
					}
					return ch, serviceErr(KindInvalid, "%s", msg)
				}
			}
		}
	}
	deps, err := sc.DeploymentsLimit(ctx, app, 1)
	if err != nil {
		return ch, err
	}
	if len(deps) == 0 {
		return ch, serviceErr(KindInvalid, "app %q has never been deployed, so there is nothing to redeploy on the new domain; "+
			"deploy it with `sheerglass deploy` first (a domain in sheerglass.yaml needs no override)", app)
	}
	zoneName := func(h string) string {
		if assigned {
			return "" // the box's zones are not this organisation's to see
		}
		z, _ := zoneFor(zones, h)
		return z.Name
	}
	ch.plan = DomainPlan{From: from, To: to, ZoneFrom: zoneName(from), ZoneTo: zoneName(to)}
	// The records in Cloudflare, last: the checks above cost nothing.
	if cf != nil && records {
		if zt, ok := zoneFor(zones, to); to != "" && ok {
			recs, err := hostRecords(ctx, cf, zt, to)
			if err != nil {
				if assigned {
					// The box's error may name its account or zone id.
					log.Printf("sheerglassd: api: check the DNS records of assigned host %s: %v", to, err)
					return ch, serviceErr(KindUnavailable, "could not check the DNS records of %s, so the domain was not changed; the box's operator sees why in the server log", to)
				}
				return ch, serviceErr(KindUnavailable, "could not check the DNS records of %s in zone %s, so the domain was not changed: %v",
					to, zt.Name, err)
			}
			if i := slices.IndexFunc(recs, func(r ingress.Record) bool { return !r.Managed }); i >= 0 {
				moving := ""
				if from != "" {
					moving = " (the move would take the route off " + from + " while the new host still pointed elsewhere)"
				}
				if assigned {
					return ch, serviceErr(KindConflict, "%s already has a %s record that is not managed by SheerGlass: "+
						"SheerGlass cannot point it at the tunnel, so the domain was not changed%s. "+
						"The box's operator removes that record first", to, recs[i].Type, moving)
				}
				return ch, serviceErr(KindConflict, "%s already has a %s record in zone %s that is not managed by SheerGlass: "+
					"SheerGlass cannot point it at the tunnel, so the domain was not changed%s. "+
					"Remove that record in the Cloudflare dashboard first, then change the domain", to, recs[i].Type, zt.Name, moving)
			}
		}
		// The old host's record of an assigned host is the box's: this
		// organisation does not delete it.
		if zf, ok := zoneFor(zones, from); from != "" && ok && !assigned {
			ch.plan.OldRecordKept = true
			// Only to offer deleting it: not knowing is not fatal.
			if recs, err := hostRecords(ctx, cf, zf, from); err == nil {
				ch.plan.OldRecordManaged = slices.ContainsFunc(recs, func(r ingress.Record) bool { return r.Managed })
			}
		}
	}
	kept := ""
	if ch.plan.OldRecordKept {
		kept = " Its DNS record is kept unless you choose to delete it; later, `sheerglass dns delete` removes it once nothing uses it."
	}
	switch {
	case from == "":
		ch.plan.Gap = fmt.Sprintf("App %s is redeployed with its current images; %s answers once its tunnel route and DNS record are set.", app, to)
	case to == "":
		ch.plan.Gap = fmt.Sprintf("App %s is redeployed with its current images; %s stops answering when its tunnel route is removed.", app, from) + kept
	default:
		ch.plan.Gap = fmt.Sprintf("App %s is redeployed with its current images; %s stops answering when the tunnel route moves to %s.", app, from, to) + kept
	}
	return ch, nil
}

// recordLookupTimeout bounds one look-up of a host's DNS records while a
// domain change is planned or its old record deleted.
const recordLookupTimeout = 8 * time.Second

// hostRecords is host's DNS records in zone z, looked up within
// recordLookupTimeout.
func hostRecords(ctx context.Context, cf ingress.Cloudflare, z config.ZoneConf, host string) ([]ingress.Record, error) {
	ctx, cancel := context.WithTimeout(ctx, recordLookupTimeout)
	defer cancel()
	return cf.HostRecords(ctx, z.ID, host)
}

// PlanDomainChange reports what moving app's exposed service to host
// would do; host "" plans a reset to the spec file's domain. It writes
// nothing. The checks are SetDomain's: the service is exposed, host is a
// host name (in a managed zone when Cloudflare is on) no other service
// exposes, the app has a deployment to redeploy, and (Cloudflare on) the
// host has no DNS record SheerGlass does not manage: KindConflict if it
// has, KindUnavailable if its records cannot be looked up.
func (s *Service) PlanDomainChange(ctx context.Context, a Actor, app, service, host string) (DomainPlan, error) {
	ch, err := s.planDomain(ctx, a, app, service, host, true)
	return ch.plan, err
}

// SetDomain overrides app's exposed service's domain with host (audited
// override.set) and redeploys the latest deployment's images with it
// (Redeploy: deploy.start). If the redeploy is refused, the previous
// override (or none) is put back, audited too, and the refusal returned.
// The old host's DNS record is left in place unless deleteOld: then, once
// the redeploy is accepted, its tagged record is deleted through DeleteDNS
// (same gates, same dns.delete audit). A delete that is refused or fails
// is a warning in the answer; the domain change stands.
func (s *Service) SetDomain(ctx context.Context, a Actor, app, service, host string, deleteOld bool) (DomainChangeResponse, error) {
	if host == "" {
		return DomainChangeResponse{}, serviceErr(KindInvalid, "no host given; to go back to the spec file's domain, reset the override")
	}
	return s.changeDomain(ctx, a, app, service, host, deleteOld)
}

// ResetDomain removes the domain override of app's exposed service
// (audited override.reset) and redeploys the latest deployment's images on
// the spec file's domain, as SetDomain does, deleting the old host's record
// when deleteOld. KindNotFound if there is no override.
func (s *Service) ResetDomain(ctx context.Context, a Actor, app, service string, deleteOld bool) (DomainChangeResponse, error) {
	return s.changeDomain(ctx, a, app, service, "", deleteOld)
}

// revertTimeout bounds putting back the override a refused redeploy
// leaves, which is done whether or not its caller is still there.
const revertTimeout = 30 * time.Second

// changeDomain is SetDomain (host set) and ResetDomain (host "").
func (s *Service) changeDomain(ctx context.Context, a Actor, app, service, host string, deleteOld bool) (DomainChangeResponse, error) {
	ctx = a.with(ctx)
	host = hostname.Canonical(host) // stored as planDomain checks it
	// The app's id first (see refuseChanging), before planDomain reads
	// the app. It is read as the permission check reads it, before the
	// caller's handle (planDomain's refusals come first), and only
	// compared: it never reaches the caller.
	appID, err := s.st.AppIDByName(ctx, a.Org, app)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return DomainChangeResponse{}, err
	}
	s.heldHook(heldRead, app)
	ch, err := s.planDomain(ctx, a, app, service, host, true)
	if err != nil {
		return DomainChangeResponse{}, err
	}
	path := domainPath(service)
	sc, err := s.scope(ctx, a, authz.DomainWrite)
	if err != nil {
		return DomainChangeResponse{}, err
	}
	if appID == "" {
		return DomainChangeResponse{}, serviceErr(KindNotFound, "app %q not found", app)
	}
	// put stores value at path ("" removes the override) and audits it.
	// The revert of a refused redeploy is made even when the caller has
	// gone meanwhile: a change given up half-way would otherwise stay.
	put := func(value string, data map[string]any) error {
		s.heldHook(heldTx, app)
		ctx := ctx
		if data["reverted"] != nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), revertTimeout)
			defer cancel()
		}
		return s.st.Tx(ctx, func(tx *store.Store) error {
			// An app being renamed or moved takes no domain change. The
			// revert of one its redeploy refused is let through, but only
			// onto the app it was made for: never under a name a rename
			// or move freed since (which would make the app again).
			check := s.refuseChanging
			if data["reverted"] != nil {
				check = s.sameApp
			}
			if err := check(ctx, sc.In(tx), app, appID); err != nil {
				return err
			}
			if value != "" && data["reverted"] == nil {
				// Again in the write's transaction, so a host assigned (or
				// taken by another organisation) since the plan is
				// refused, ordered against AssignHost.
				if msg, err := s.hostBoundary(ctx, tx, a.Org, []string{value}); err != nil {
					return err
				} else if msg != "" {
					return serviceErr(KindConflict, "%s", msg)
				}
			}
			action := "override.set"
			if value == "" {
				action = "override.reset"
				if err := sc.In(tx).DeleteOverride(ctx, app, path); err != nil {
					return err
				}
			} else if err := sc.In(tx).PutOverride(ctx, app, path, value, a.Name); err != nil {
				return err
			}
			d := map[string]any{"app": app, "service": service, "path": path}
			if value != "" {
				d["value"] = value
			}
			maps.Copy(d, data)
			_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: action,
				Target: app + "/" + path, App: app, Data: d})
			return err
		})
	}
	if err := put(host, map[string]any{"from": ch.plan.From}); err != nil {
		return DomainChangeResponse{}, err
	}
	// The tunnel's routes are rewritten even when neither side leaves a
	// domain behind (a reset to a file with no domain).
	var depID string
	res, err := s.redeployApp(ctx, a, app, RedeployRequest{}, true, &depID)
	if h := s.afterDomainRedeploy.Load(); h != nil {
		err = (*h)(err)
	}
	if err != nil && ch.unread {
		// Nothing to go back to: what is stored now is better than a value
		// that can't be read, and the next deploy applies it.
		return DomainChangeResponse{}, err
	}
	if err != nil {
		// Put back only when the redeploy's deployment was not stored: one
		// that was carries the new domain, and the override stays with it.
		if stored, serr := s.deploymentStored(ctx, sc, depID); serr != nil {
			return DomainChangeResponse{}, errors.Join(err, serr)
		} else if stored {
			log.Printf("sheerglassd: api: domain change of %s/%s: its deployment %s was stored, then: %v; the new domain stays", app, service, depID, err)
			return DomainChangeResponse{}, err
		}
		prev := ""
		if ch.hadPrev {
			prev = ch.prev
		}
		if rerr := put(prev, map[string]any{"reverted": true, "reason": "the redeploy was refused"}); rerr != nil {
			return DomainChangeResponse{}, errors.Join(err, rerr)
		}
		return DomainChangeResponse{}, err
	}
	out := DomainChangeResponse{DeployResponse: res.DeployResponse}
	if deleteOld {
		var warnings []string
		out.OldRecordDeleted, warnings = s.deleteOldRecord(ctx, a, ch.plan.From)
		out.Warnings = append(out.Warnings, warnings...)
	}
	return out, nil
}

// deploymentStored reports whether deployment id ("" for none) of sc's
// organisation is stored, read on a context that outlives the caller's (as
// a revert is made).
func (s *Service) deploymentStored(ctx context.Context, sc *store.Scoped, id string) (bool, error) {
	if id == "" {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), revertTimeout)
	defer cancel()
	_, err := sc.Deployment(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// deleteOldRecord deletes the tagged DNS records of host, the host a domain
// change left, through DeleteDNS. It reports whether one was deleted, and
// as warnings why one was not: the change stands either way.
func (s *Service) deleteOldRecord(ctx context.Context, a Actor, host string) (bool, []string) {
	notDeleted := func(why string) []string {
		return []string{fmt.Sprintf("the old DNS record of %s was not deleted: %s; the domain change stands", host, why)}
	}
	if host == "" {
		return false, []string{"there was no old host, so no DNS record was deleted"}
	}
	snap, err := s.snapshot(ctx, a.Org)
	if err != nil {
		log.Printf("sheerglassd: api: delete the old record of %s: %v", host, err)
		return false, notDeleted("internal error (see the server log)")
	}
	cf := s.cloudflare(a.Org, snap)
	z, ok := zoneFor(snap.Cloudflare.Zones, host)
	switch {
	case a.Org != s.settings.DefaultOrg():
		return false, notDeleted("its record is in a zone the box manages, which this organisation does not change")
	case cf == nil:
		return false, notDeleted("Cloudflare is off")
	case !ok:
		return false, notDeleted("no managed zone holds it (cloudflare.zones)")
	}
	recs, err := hostRecords(ctx, cf, z, host)
	if err != nil {
		return false, notDeleted(fmt.Sprintf("its records could not be looked up (%v); delete it on the DNS page", err))
	}
	deleted := false
	var warnings []string
	for _, r := range recs {
		if !r.Managed {
			continue
		}
		if err := s.DeleteDNS(ctx, a, z.ID, r.ID); err != nil {
			warnings = append(warnings, notDeleted(err.Error())...)
			continue
		}
		deleted = true
	}
	if !deleted && len(warnings) == 0 {
		warnings = []string{fmt.Sprintf("%s has no DNS record managed by SheerGlass, so none was deleted", host)}
	}
	return deleted, warnings
}

// handleDomain answers PUT /v1/apps/{app}/domains/{service} (SetDomain;
// with ?dry_run=true, PlanDomainChange) and DELETE on the same path
// (ResetDomain; with ?dry_run=true, the reset's plan). ?delete_old=true
// deletes the old host's DNS record once the change is applied.
func (s *Server) handleDomain(w http.ResponseWriter, r *http.Request, p principal) {
	dryRun, ok := dryRunParam(w, r)
	if !ok {
		return
	}
	deleteOld, ok := boolParam(w, r, "delete_old")
	if !ok {
		return
	}
	host := ""
	if r.Method == http.MethodPut {
		var req ValueRequest
		if !readJSON(w, r, &req) {
			return
		}
		if req.Value == "" {
			writeError(w, http.StatusBadRequest, "no host given")
			return
		}
		host = req.Value
	}
	app, service := r.PathValue("app"), r.PathValue("service")
	if dryRun {
		plan, err := s.PlanDomainChange(r.Context(), p.as(r.Context()), app, service, host)
		if err != nil {
			serviceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, plan)
		return
	}
	var res DomainChangeResponse
	var err error
	if host == "" {
		res, err = s.ResetDomain(r.Context(), p.as(r.Context()), app, service, deleteOld)
	} else {
		res, err = s.SetDomain(r.Context(), p.as(r.Context()), app, service, host, deleteOld)
	}
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
