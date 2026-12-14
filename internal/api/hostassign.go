package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Assigned hostnames: the box's zones and Cloudflare are the default
// organisation's, and an operator assigns a host in them (or a subtree:
// the host and every name under it) to another organisation, the only
// hosts it may serve. Only an operator sees which organisation holds a
// host; an organisation's own log names the host alone.

// HostAssignRequest is the body of PUT /v1/platform/hosts/{host}: the
// organisation (a slug) the host is assigned to, and whether every name
// under it goes with it.
type HostAssignRequest struct {
	Org     string `json:"org"`
	Subtree bool   `json:"subtree,omitempty"`
}

// PlatformHost is an assigned host as the operator sees it: the
// organisation (a slug) it is assigned to and whether an app of that
// organisation serves it (or, for a subtree, a name under it).
type PlatformHost struct {
	Host      string    `json:"host"`
	Subtree   bool      `json:"subtree"`
	Org       string    `json:"org"`
	InUse     bool      `json:"in_use"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

// hostLabelRe is one label of a hostname in canonical form.
var hostLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// validHost reports whether h, in canonical form, is a hostname of at
// least two labels: no wildcard, scheme, port or path.
func validHost(h string) bool {
	if len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if !hostLabelRe.MatchString(l) {
			return false
		}
	}
	return true
}

// PlatformHosts lists every assigned host, by host, with the organisation
// it is assigned to and whether that organisation's apps use it. It needs
// PermOperator. Audited as platform.hosts in the platform log: it names
// organisations.
func (s *Service) PlatformHosts(ctx context.Context, a Actor) ([]PlatformHost, error) {
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return nil, err
	}
	hs, err := s.st.HostAssignments(ctx)
	if err != nil {
		return nil, fmt.Errorf("api: platform hosts: %w", err)
	}
	slugs, err := s.orgSlugs(ctx)
	if err != nil {
		return nil, fmt.Errorf("api: platform hosts: %w", err)
	}
	type orgHosts struct {
		used    map[string]string // a host an app serves -> the app
		unknown bool              // the apps' hosts could not be told
	}
	served := map[string]orgHosts{} // by organisation id
	out := make([]PlatformHost, 0, len(hs))
	for _, h := range hs {
		oh, ok := served[h.Org]
		if !ok {
			// An organisation whose apps' hosts cannot be told is taken to
			// use every host it holds: never shown free when it may not be.
			used, err := hostAppsStrictIn(ctx, s.systemScope(h.Org))
			oh = orgHosts{used: used, unknown: err != nil}
			served[h.Org] = oh
		}
		inUse := oh.unknown || servingApp(h, oh.used) != ""
		out = append(out, platformHost(h, slugOf(slugs, h.Org), inUse))
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: "platform.hosts", Target: platformOrg,
		Data: map[string]any{"method": "PlatformHosts", "hosts": len(out)}}); err != nil {
		return nil, fmt.Errorf("api: platform hosts: %w", err)
	}
	return out, nil
}

// platformHost is h as the operator sees it, its organisation by slug.
func platformHost(h store.HostAssignment, slug string, inUse bool) PlatformHost {
	return PlatformHost{Host: h.Host, Subtree: h.Subtree, Org: slug, InUse: inUse, CreatedAt: h.CreatedAt, CreatedBy: h.CreatedBy}
}

// servingApp is the first host (by host) of used, a map of the hosts an
// organisation's apps serve to the app, that h covers, as "host app";
// "" when h covers none.
func servingApp(h store.HostAssignment, used map[string]string) string {
	hosts := make([]string, 0, len(used))
	for host := range used {
		if store.HostCovers(h, host) {
			hosts = append(hosts, host)
		}
	}
	if len(hosts) == 0 {
		return ""
	}
	slices.Sort(hosts)
	return hosts[0] + " " + used[hosts[0]]
}

// AssignHost assigns host (and, with req.Subtree, every name under it) to
// organisation req.Org (a slug). It needs PermOperator and is never an
// agent's. It is refused when the default organisation's Cloudflare is
// off, when host lies in no zone it manages, for an unknown organisation
// or the default one, for the public entry's hostname, for a host the
// default organisation's apps serve (it would move a live route: the app
// changes its domain first), and for a host that overlaps another
// assignment (the same host or a subtree covering either). The same host
// to the same organisation again is idempotent, its subtree updated. The
// checks and the write share one transaction. Audited as host.assign in
// the platform log (host, subtree, organisation) and in the organisation's
// log (the host only). Nothing is published here.
func (s *Service) AssignHost(ctx context.Context, a Actor, host string, req HostAssignRequest) (PlatformHost, error) {
	ctx = a.with(ctx)
	if err := refuseAgent(a, "AssignHost"); err != nil {
		return PlatformHost{}, err
	}
	if err := needOperator(a); err != nil {
		return PlatformHost{}, err
	}
	host = hostname.Canonical(strings.TrimSpace(host))
	if !validHost(host) {
		return PlatformHost{}, serviceErr(KindInvalid, "%q is not a hostname such as app.example.com (no wildcard, scheme, port or path; --subtree assigns the names under it)", typedName(host))
	}
	def := s.settings.DefaultOrg()
	// The zones and the public hostname read below stay as they are until
	// the assignment is written: their saves hold boundaryMu too.
	s.boundaryMu.Lock()
	defer s.boundaryMu.Unlock()
	snap, err := s.snapshot(ctx, def)
	if err != nil {
		return PlatformHost{}, fmt.Errorf("api: assign host: %w", err)
	}
	if s.cloudflare(def, snap) == nil {
		return PlatformHost{}, serviceErr(KindInvalid, "Cloudflare is off on this box (the default organisation's cloudflare.enabled): a host is assigned only in a zone the box manages")
	}
	if _, ok := zoneFor(snap.Cloudflare.Zones, host); !ok {
		return PlatformHost{}, serviceErr(KindInvalid, "%s is in no zone the box manages (the default organisation's cloudflare.zones)", host)
	}
	// A zone itself is never assigned: its apex, or a subtree holding a
	// whole zone, would hand it over and freeze the default organisation
	// out of its own zone.
	for _, z := range snap.Cloudflare.Zones {
		zn := hostname.Canonical(z.Name)
		if zn == "" {
			continue
		}
		if zn == host {
			return PlatformHost{}, serviceErr(KindInvalid, "%s is a zone the box manages, not a host in it: assign a host under it (a subtree with --subtree)", host)
		}
		if req.Subtree && strings.HasSuffix(zn, "."+host) {
			return PlatformHost{}, serviceErr(KindInvalid, "the subtree %s holds the zone %s the box manages: assign a host under the zone (a subtree with --subtree)", host, zn)
		}
	}
	o, err := s.st.OrgBySlug(ctx, req.Org)
	if errors.Is(err, store.ErrNotFound) {
		return PlatformHost{}, serviceErr(KindNotFound, "organisation %q not found", typedName(req.Org))
	}
	if err != nil {
		return PlatformHost{}, fmt.Errorf("api: assign host: %w", err)
	}
	if o.ID == def {
		return PlatformHost{}, serviceErr(KindInvalid, "%s is the default organisation: it serves the box's zones without an assignment", o.Slug)
	}
	want := store.HostAssignment{Host: host, Subtree: req.Subtree, Org: o.ID, CreatedAt: s.now(), CreatedBy: a.Name}
	if pub := hostname.Canonical(snap.Public.Hostname); pub != "" && store.HostCovers(want, pub) {
		if pub == host {
			return PlatformHost{}, serviceErr(KindConflict, "%s is the public entry's hostname (public.hostname): the box serves it", host)
		}
		return PlatformHost{}, serviceErr(KindConflict, "the subtree %s holds the public entry's hostname %s (public.hostname): the box serves it", host, pub)
	}
	var out PlatformHost
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		// Resolved again here: an organisation deleted since is not given
		// a host (its row could not be unassigned by name).
		if now, err := orgBySlugIn(ctx, tx, req.Org); err != nil {
			return err
		} else if now.ID != o.ID {
			return serviceErrCode(KindConflict, CodeRetry, "organisation %s changed while %s was being assigned; assign it again", o.Slug, host)
		}
		used, err := hostAppsStrictIn(ctx, s.systemScope(def).In(tx))
		if err != nil {
			return serviceErr(KindUnavailable, "cannot tell whether the default organisation's apps serve %s, so it was not assigned (%v); fix the app's spec or overrides first", host, err)
		}
		if hs := servingApp(want, used); hs != "" {
			served, app, _ := strings.Cut(hs, " ")
			return serviceErr(KindConflict, "%s is served by the default organisation's app %s; change its domain first", served, app)
		}
		all, err := tx.HostAssignments(ctx)
		if err != nil {
			return err
		}
		slugs, err := orgSlugsIn(ctx, tx)
		if err != nil {
			return err
		}
		for _, h := range all {
			if h.Host == host {
				if h.Org != o.ID {
					return serviceErr(KindConflict, "%s is assigned to %s; unassign it first", host, slugOf(slugs, h.Org))
				}
				continue
			}
			if store.HostCovers(h, host) || store.HostCovers(want, h.Host) {
				return serviceErr(KindConflict, "%s overlaps %s, assigned to %s; unassign it first", host, describeAssignment(h), slugOf(slugs, h.Org))
			}
		}
		if err := tx.PutHostAssignment(ctx, want); err != nil {
			if errors.Is(err, store.ErrHostHeld) {
				return serviceErr(KindConflict, "%s is assigned to another organisation; unassign it first", host)
			}
			return err
		}
		inUse, err := s.orgServes(ctx, tx, want)
		if err != nil {
			return err
		}
		out = platformHost(want, o.Slug, inUse)
		return s.auditHost(ctx, tx, a, "host.assign", want, o, nil)
	})
	if err != nil {
		var se *ServiceError
		if errors.As(err, &se) {
			return PlatformHost{}, err
		}
		return PlatformHost{}, fmt.Errorf("api: assign host: %w", err)
	}
	return out, nil
}

// describeAssignment is h for a refusal: its host, and "and every name
// under it" for a subtree.
func describeAssignment(h store.HostAssignment) string {
	if h.Subtree {
		return h.Host + " (and every name under it)"
	}
	return h.Host
}

// orgServes reports whether an app of h's organisation serves a host h
// covers, read through tx; an organisation whose apps' hosts cannot be
// told is taken to.
func (s *Service) orgServes(ctx context.Context, tx *store.Store, h store.HostAssignment) (bool, error) {
	used, err := hostAppsStrictIn(ctx, s.systemScope(h.Org).In(tx))
	if err != nil {
		var ae *appSpecError
		if errors.As(err, &ae) {
			return true, nil
		}
		return false, err
	}
	return servingApp(h, used) != "", nil
}

// UnassignHost ends the assignment of host. It needs PermOperator and is
// never an agent's. It is refused (KindConflict, naming the app: the
// caller is an operator) while an app of the organisation serves a host
// the assignment covers, or when that cannot be told; KindNotFound when
// host is not assigned. The check and the delete share one transaction.
// Audited as host.unassign in the platform log (host, subtree,
// organisation) and in the organisation's log (the host only).
func (s *Service) UnassignHost(ctx context.Context, a Actor, host string) error {
	ctx = a.with(ctx)
	if err := refuseAgent(a, "UnassignHost"); err != nil {
		return err
	}
	if err := needOperator(a); err != nil {
		return err
	}
	host = hostname.Canonical(strings.TrimSpace(host))
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		all, err := tx.HostAssignments(ctx)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(all, func(h store.HostAssignment) bool { return h.Host == host })
		if i < 0 {
			return serviceErr(KindNotFound, "host %q is not assigned", typedName(host))
		}
		h := all[i]
		o, err := tx.Org(ctx, h.Org)
		if errors.Is(err, store.ErrNotFound) {
			// Its organisation is gone (deleted as it was assigned, before
			// assignments were checked in their transaction): nothing
			// serves the host; the row goes, recorded in the platform log.
			if err := tx.DeleteHostAssignment(ctx, host); err != nil {
				return err
			}
			_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: "host.unassign", Target: h.Host,
				Data: map[string]any{"host": h.Host, "subtree": h.Subtree, "org": h.Org}})
			return err
		}
		if err != nil {
			return err
		}
		used, err := hostAppsStrictIn(ctx, s.systemScope(h.Org).In(tx))
		if err != nil {
			return serviceErr(KindUnavailable, "cannot tell whether %s still serves %s, so it was not unassigned (%v); fix the app's spec or overrides first", o.Slug, host, err)
		}
		if hs := servingApp(h, used); hs != "" {
			served, app, _ := strings.Cut(hs, " ")
			return serviceErr(KindConflict, "%s still serves %s with its app %s; it must change its domain first", o.Slug, served, app)
		}
		if err := tx.DeleteHostAssignment(ctx, host); err != nil {
			return err
		}
		return s.auditHost(ctx, tx, a, "host.unassign", h, o, nil)
	})
	if err != nil {
		var se *ServiceError
		if errors.As(err, &se) {
			return err
		}
		return fmt.Errorf("api: unassign host: %w", err)
	}
	return nil
}

// auditHost records action (host.assign, host.unassign) of h for o, by a,
// in the platform log (host, subtree and organisation) and in o's log (the
// host and subtree: an organisation's log names no organisation). extra
// (nil for none: a move's {"move": true}) is added to both entries' data;
// it must name no organisation.
func (s *Service) auditHost(ctx context.Context, tx *store.Store, a Actor, action string, h store.HostAssignment, o store.Org, extra map[string]any) error {
	l := s.log.In(tx)
	if _, err := l.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: action, Target: h.Host,
		Data: withData(map[string]any{"host": h.Host, "subtree": h.Subtree, "org": o.Slug}, extra)}); err != nil {
		return err
	}
	_, err := l.Append(ctx, audit.Entry{OrgID: o.ID, Actor: a.Name, Action: action, Target: h.Host,
		Data: withData(map[string]any{"host": h.Host, "subtree": h.Subtree}, extra)})
	return err
}

// The HTTP handlers of the host assignment routes.

func (s *Server) handlePlatformHosts(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.PlatformHosts(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAssignHost(w http.ResponseWriter, r *http.Request, p principal) {
	var req HostAssignRequest
	if !readJSON(w, r, &req) {
		return
	}
	out, err := s.AssignHost(r.Context(), p.as(r.Context()), r.PathValue("host"), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleUnassignHost(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.UnassignHost(r.Context(), p.as(r.Context()), r.PathValue("host")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
