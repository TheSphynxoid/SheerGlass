package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Who may reach an exposed service can be changed outside the spec file,
// as its domain can: the list is stored as an override at
// "<service>.expose.allow" and applied on top of the file by every deploy,
// redeploy and compose (effectiveApp), so a later deploy from the repo
// keeps it. Changing it is storing the override and redeploying the app's
// current images; a redeploy that is refused puts the previous one back.
// A route's list (routes.<name>.allow) changes by the file alone.

// accessPath is the override path of who may reach service.
func accessPath(service string) string { return service + resolve.AllowOverrideSuffix }

// accessOverrides maps each service with an access override to it.
func accessOverrides(ovr []store.Override) map[string]store.Override {
	out := map[string]store.Override{}
	for _, o := range ovr {
		sn, ok := strings.CutSuffix(o.Path, resolve.AllowOverrideSuffix)
		if ok && sn != "" && !strings.Contains(sn, ".") {
			out[sn] = o
		}
	}
	return out
}

// accessValue is an access override's value: everybody, or the list.
type accessValue struct {
	everybody bool
	allow     []spec.AllowEntry // nil when everybody
}

// list is the list the override serves: nil for everybody.
func (v accessValue) list() []spec.AllowEntry {
	if v.everybody {
		return nil
	}
	return slices.Clone(v.allow)
}

// encode is the value as it is stored, sealed in overrides.value_enc:
// {"everybody":true} or {"everybody":false,"allow":[...]}.
func (v accessValue) encode() string {
	var b []byte
	if v.everybody {
		b, _ = json.Marshal(struct {
			Everybody bool `json:"everybody"`
		}{true})
	} else {
		b, _ = json.Marshal(struct {
			Everybody bool              `json:"everybody"`
			Allow     []spec.AllowEntry `json:"allow"`
		}{false, v.allow})
	}
	return string(b)
}

// parseAccessValue reads a stored value as encode writes it, checking the
// list as a file's is checked (spec.ParseAllowJSON).
func parseAccessValue(s string) (accessValue, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(s), &fields); err != nil || fields == nil {
		return accessValue{}, errors.New("it is not an object")
	}
	for k := range fields {
		if k != "everybody" && k != "allow" {
			return accessValue{}, errors.New("it holds a key SheerGlass does not write")
		}
	}
	var v accessValue
	if err := json.Unmarshal(fields["everybody"], &v.everybody); err != nil {
		return accessValue{}, errors.New("its everybody is not true or false")
	}
	raw, given := fields["allow"]
	given = given && string(bytes.TrimSpace(raw)) != "null"
	switch {
	case v.everybody && given:
		return accessValue{}, errors.New("it is everybody and a list")
	case v.everybody:
		return v, nil
	}
	l, err := spec.ParseAllowJSON(raw)
	if err != nil {
		return accessValue{}, err
	}
	v.allow = l
	return v, nil
}

// errUnreadAccess is an access override that can't be opened, or opens to
// something that is no list: who may reach the service is not known. The
// app does not deploy, and its route keeps the list it was served with
// (carriedRoutes: it unwraps to an unreadable error either way), never
// served open.
type errUnreadAccess struct {
	app, service string
	err          error
}

func (e errUnreadAccess) Error() string {
	return fmt.Sprintf("the stored access override of service %q can't be read, so who may reach it is not known; its route keeps the list it was served with: "+
		"set who may reach it again (`sheerglass access set %s %s ...`) or go back to the spec file's (`sheerglass access clear %s %s`)",
		e.service, e.app, e.service, e.app, e.service)
}

func (e errUnreadAccess) Unwrap() error { return e.err }

// openAccess reads o, an access override of app's service: an error is
// errUnreadAccess. A value that opens but is no list will never be read
// either: it counts as one that can't be opened.
func openAccess(app, service string, o store.Override) (accessValue, error) {
	if o.Err != nil {
		return accessValue{}, errUnreadAccess{app: app, service: service, err: o.Err}
	}
	v, err := parseAccessValue(o.Value)
	if err != nil {
		return accessValue{}, errUnreadAccess{app: app, service: service, err: fmt.Errorf("%v: %w", err, atrest.ErrCannotOpen)}
	}
	return v, nil
}

// applyAccess gives out's services the lists of their access overrides in
// ovr. It changes out.Services, which the caller has cloned, and no
// Expose that out shares with another app.
func applyAccess(out *spec.App, ovr []store.Override) error {
	acc := accessOverrides(ovr)
	for _, sn := range slices.Sorted(maps.Keys(acc)) {
		o := acc[sn]
		v, err := openAccess(out.Name, sn, o)
		if err != nil {
			return err
		}
		s, ok := out.Services[sn]
		switch {
		case !ok:
			return fmt.Errorf("override %s: the spec has no service %q; remove the override with `sheerglass access clear %s %s`",
				o.Path, sn, out.Name, sn)
		case s.Expose == nil:
			return fmt.Errorf("override %s: service %q has no expose in the spec; remove the override with `sheerglass access clear %s %s`",
				o.Path, sn, out.Name, sn)
		}
		e := *s.Expose
		e.Allow = v.list()
		s.Expose = &e
		out.Services[sn] = s
	}
	return nil
}

// sameAllow reports whether lists a and b admit the same requests.
func sameAllow(a, b []spec.AllowEntry) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	opens, closes := spec.AllowDiff(a, b)
	return len(opens) == 0 && len(closes) == 0
}

// describeList is l as a warning names it: each entry as `access set`
// takes it, or everybody.
func describeList(l []spec.AllowEntry) string {
	if l == nil {
		return "everybody"
	}
	parts := make([]string, len(l))
	for i, e := range l {
		parts[i] = e.String()
	}
	return strings.Join(parts, "; ")
}

// accessOverrideWarnings flags each access override whose service's list in
// the file changed from prev (the stored spec; nil if none) to next, and
// differs from the override: the override still wins, but the owner should
// know the file moved. One that can't be read refuses the deploy already.
func accessOverrideWarnings(prev, next *spec.App, ovr []store.Override) []string {
	if prev == nil {
		return nil
	}
	fileList := func(a *spec.App, sn string) []spec.AllowEntry {
		if s, ok := a.Services[sn]; ok && s.Expose != nil {
			return s.Expose.Allow
		}
		return nil
	}
	var out []string
	acc := accessOverrides(ovr)
	for _, sn := range slices.Sorted(maps.Keys(acc)) {
		o := acc[sn]
		v, err := openAccess(next.Name, sn, o)
		if err != nil {
			continue
		}
		now := fileList(next, sn)
		if sameAllow(now, fileList(prev, sn)) || sameAllow(now, v.list()) {
			continue
		}
		out = append(out, fmt.Sprintf("%s is overridden in the dashboard (%s); the file now says %s", o.Path, describeList(v.list()), describeList(now)))
	}
	return out
}

// serviceAccessWire is ServiceAccessRequest as JSON: the list is read by
// spec.ParseAllowJSON.
type serviceAccessWire struct {
	Allow     json.RawMessage `json:"allow"`
	Everybody bool            `json:"everybody"`
}

// UnmarshalJSON reads a ServiceAccessRequest, its keys in their own case
// alone, and its list as spec.ParseAllowJSON does: an empty condition or
// entry is refused, never read as none. No error repeats a value given.
func (r *ServiceAccessRequest) UnmarshalJSON(b []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil || fields == nil {
		return errors.New("the body is not an object of allow and everybody")
	}
	for k := range fields {
		if k != "allow" && k != "everybody" {
			return fmt.Errorf("the body names an unknown key %s: give allow and everybody, in lowercase", jsonKeyShown(k))
		}
	}
	var w serviceAccessWire
	if err := json.Unmarshal(b, &w); err != nil {
		return errors.New("everybody is not true or false")
	}
	*r = ServiceAccessRequest{Everybody: w.Everybody}
	switch t := string(bytes.TrimSpace(w.Allow)); t {
	case "", "null":
	case "[]":
		r.Allow = []AccessEntry{}
	default:
		l, err := spec.ParseAllowJSON(w.Allow)
		if err != nil {
			return err
		}
		r.Allow = toAccessEntries(l)
	}
	return nil
}

// jsonKeyShown is the start of key k, as an error quotes it.
func jsonKeyShown(k string) string {
	if len(k) > 32 {
		k = k[:32] + "…"
	}
	return fmt.Sprintf("%q", k)
}

func toAccessEntries(l []spec.AllowEntry) []AccessEntry {
	if l == nil {
		return nil
	}
	out := make([]AccessEntry, len(l))
	for i, e := range l {
		out[i] = AccessEntry{IPs: slices.Clone(e.IPs), Token: e.Token, Header: e.Header}
	}
	return out
}

func toAllowEntries(l []AccessEntry) []spec.AllowEntry {
	if l == nil {
		return nil
	}
	out := make([]spec.AllowEntry, len(l))
	for i, e := range l {
		out[i] = spec.AllowEntry{IPs: slices.Clone(e.IPs), Token: e.Token, Header: e.Header}
	}
	return out
}

// wireList is l for an answer: [] for none.
func wireList(l []spec.AllowEntry) []AccessEntry {
	if l == nil {
		return []AccessEntry{}
	}
	return toAccessEntries(l)
}

// serviceAccess is who may reach sv, app's exposed service, with the
// overrides ovr; list is the list it is served with (nil: everybody), and
// unread says the override can't be read.
type serviceAccess struct {
	ServiceAccess
	list   []spec.AllowEntry
	stored store.Override // the override, when Overridden
}

func accessOf(app, service string, sv spec.Service, ovr []store.Override) serviceAccess {
	x := serviceAccess{ServiceAccess: ServiceAccess{Service: service, Domain: sv.Expose.Domain,
		FileEverybody: sv.Expose.Allow == nil, FileAllow: wireList(sv.Expose.Allow)}}
	if o, ok := domainOverrides(ovr)[service]; ok {
		x.Domain = o.Value // "" for one that can't be read
	}
	x.list = sv.Expose.Allow
	if o, ok := accessOverrides(ovr)[service]; ok {
		x.Overridden, x.stored = true, o
		if v, err := openAccess(app, service, o); err != nil {
			x.Unreadable, x.list = true, nil
		} else {
			x.list = v.list()
		}
	}
	x.Everybody = x.list == nil && !x.Unreadable
	x.Allow = wireList(x.list)
	return x
}

// readAccessApp is app's stored spec and overrides, read through sc.
func (s *Service) readAccessApp(ctx context.Context, sc *store.Scoped, app string) (*spec.App, []store.Override, error) {
	raw, _, err := sc.LatestSpec(ctx, app)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, s.noSpec(ctx, sc, app)
	}
	if unreadable(err) {
		return nil, nil, serviceErr(KindConflict, "the stored spec of app %q can't be read: deploy it again from its file", app)
	}
	if err != nil {
		return nil, nil, err
	}
	sp, err := spec.Parse(raw)
	if err != nil {
		return nil, nil, err
	}
	ovr, err := sc.Overrides(ctx, app)
	if err != nil {
		return nil, nil, err
	}
	return sp, ovr, nil
}

// AppAccess lists who may reach each exposed service of app: the list it is
// served with, the file's, and whether a person's override replaces it.
func (s *Service) AppAccess(ctx context.Context, a Actor, app string) ([]ServiceAccess, error) {
	if err := checkApp(app); err != nil {
		return nil, err
	}
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return nil, err
	}
	sp, ovr, err := s.readAccessApp(ctx, sc, app)
	if err != nil {
		return nil, err
	}
	out := []ServiceAccess{}
	for _, sn := range slices.Sorted(maps.Keys(sp.Services)) {
		if sv := sp.Services[sn]; sv.Expose != nil {
			out = append(out, accessOf(app, sn, sv, ovr).ServiceAccess)
		}
	}
	return out, nil
}

// accessChange is a planned change of who may reach a service: the plan,
// the value stored ("" clears the override), the override it replaces (to
// put back if the redeploy is refused) and the ingress node.
type accessChange struct {
	plan    AccessPlan
	value   string
	to      []spec.AllowEntry
	from    serviceAccess
	ingress string
}

// planAccess checks and plans app's service's list becoming req's (nil:
// the file's again, the clear). It writes nothing, and reads no secret's
// value: a token's size is checked when the change is made (SetAccess).
func (s *Service) planAccess(ctx context.Context, a Actor, app, service string, req *ServiceAccessRequest) (accessChange, error) {
	var ch accessChange
	if err := checkApp(app); err != nil {
		return ch, err
	}
	if !appNameRe.MatchString(service) {
		return ch, serviceErr(KindInvalid, "service name %q must match %s", service, appNameRe)
	}
	// The request's own form first: what no service could take.
	var v accessValue
	if req != nil {
		switch {
		case req.Everybody && req.Allow != nil:
			return ch, serviceErr(KindInvalid, "give allow or everybody, not both: everybody lets anyone reach the service")
		case !req.Everybody && req.Allow == nil:
			return ch, serviceErr(KindInvalid, "give the entries of allow, or everybody: true to let anyone reach the service")
		}
		v = accessValue{everybody: req.Everybody, allow: toAllowEntries(req.Allow)}
		if !v.everybody {
			if err := spec.CheckAllow("allow", v.allow); err != nil {
				return ch, serviceErr(KindInvalid, "%s", err.Error())
			}
		}
	}
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return ch, err
	}
	sp, ovr, err := s.readAccessApp(ctx, sc, app)
	if err != nil {
		return ch, err
	}
	sv, ok := sp.Services[service]
	if !ok {
		return ch, serviceErr(KindInvalid, "app %q has no service %q", app, service)
	}
	if sv.Expose == nil {
		return ch, serviceErr(KindInvalid, "service %q of app %q has no expose in its spec; only an exposed service is reached through the edge", service, app)
	}
	ch.from = accessOf(app, service, sv, ovr)
	_, domainOverridden := domainOverrides(ovr)[service]
	if ch.from.Domain == "" && !domainOverridden {
		return ch, serviceErr(KindInvalid, "service %q of app %q has no domain, so nothing reaches it through the edge: "+
			"give it expose.domain in sheerglass.yaml, or a domain (`sheerglass domain set %s %s <host>`)", service, app, app, service)
	}
	next := slices.DeleteFunc(slices.Clone(ovr), func(o store.Override) bool { return o.Path == accessPath(service) })
	if req == nil {
		if !ch.from.Overridden {
			return ch, serviceErr(KindNotFound, "service %q of app %q has no access override: who may reach it is the spec file's", service, app)
		}
		ch.to = sv.Expose.Allow
	} else {
		ch.value, ch.to = v.encode(), v.list()
		if ch.from.Overridden && !ch.from.Unreadable && ch.from.stored.Value == ch.value {
			return ch, serviceErr(KindInvalid, "who may reach service %q of app %q is that already", service, app)
		}
		next = append(next, store.Override{Path: accessPath(service), Value: ch.value})
	}
	deps, err := sc.DeploymentsLimit(ctx, app, 1)
	if err != nil {
		return ch, err
	}
	if len(deps) == 0 {
		return ch, serviceErr(KindInvalid, "app %q has never been deployed, so there is nothing to redeploy with the new list; "+
			"deploy it with `sheerglass deploy` first (a list in sheerglass.yaml needs no override)", app)
	}
	// The app as the redeploy will run it: another override that can't be
	// read refuses it, and a token in the new list needs the ingress
	// node's verifier (verify.go), as a deploy does.
	eff, err := effectiveApp(sp, next)
	if err != nil {
		return ch, serviceErr(KindConflict, "%s", err.Error())
	}
	// Who may not read the app's secrets names none as a token the app's
	// lists did not name: the gate would tell them whether a guess is its
	// value (addedSecretsRefusal, for a deploy).
	if s.can(ctx, a, authz.SecretsRead, app) != nil {
		was := sp
		if cur, err := effectiveApp(sp, ovr); err == nil {
			was = cur
		}
		had := secretRefs(was)
		var added []string
		for n := range secretRefs(eff) {
			if !had[n] {
				added = append(added, n)
			}
		}
		if len(added) > 0 {
			slices.Sort(added)
			return ch, serviceErr(KindForbidden, "forbidden: this list names the secret(s) %s as a token, which the app does not use yet; "+
				"naming a secret as a gate token needs the %s permission (ask an owner or admin to change it)",
				strings.Join(added, ", "), authz.SecretsRead)
		}
	}
	snap, err := s.snapshot(ctx, a.Org)
	if err != nil {
		return ch, err
	}
	nodes, err := s.st.Nodes(ctx, a.Org)
	if err != nil {
		return ch, err
	}
	if nodes, err = s.platformNodes(ctx, s.st, nodes); err != nil {
		return ch, err
	}
	ch.ingress = ingressNodeID(snap, nodes)
	if msg, err := s.allowRefusal(ctx, s.st, sc, eff, ch.ingress); err != nil {
		return ch, err
	} else if msg != "" {
		return ch, serviceErr(KindInvalid, "%s", msg)
	}
	if _, ok := eff.Services[service]; !ok {
		return ch, fmt.Errorf("service %q of app %q is not in the app as it would deploy", service, app)
	}
	to := ServiceAccess{Service: service, Domain: ch.from.Domain, Everybody: ch.to == nil, Allow: wireList(ch.to),
		FileEverybody: ch.from.FileEverybody, FileAllow: ch.from.FileAllow, Overridden: req != nil}
	ch.plan = AccessPlan{Service: service, From: ch.from.ServiceAccess, To: to}
	if ch.from.Unreadable {
		ch.plan.Closes = []string{"the stored list can't be read, so what this opens and closes is not known: who may reach it becomes " + spec.DescribeAllow(ch.to)}
	} else {
		ch.plan.Opens, ch.plan.Closes = spec.AllowDiff(ch.from.list, ch.to)
	}
	ch.plan.Opens, ch.plan.Closes = nonNil(ch.plan.Opens), nonNil(ch.plan.Closes)
	return ch, nil
}

// PlanAccessChange reports what changing who may reach app's exposed
// service to req would do (req nil: what clearing its override would). It
// writes nothing. The checks are SetAccess's: the service is exposed on a
// domain, the list is one a file may hold, the app has a deployment to
// redeploy, and a token can be checked on the ingress node.
func (s *Service) PlanAccessChange(ctx context.Context, a Actor, app, service string, req *ServiceAccessRequest) (AccessPlan, error) {
	ch, err := s.planAccess(ctx, a, app, service, req)
	return ch.plan, err
}

// SetAccess overrides who may reach app's exposed service with req
// (audited access.set) and redeploys the latest deployment's images with
// it (Redeploy: deploy.start). If the redeploy is refused, the previous
// override (or none) is put back, audited too, and the refusal returned.
// A token must be a secret of the app, long enough to be one, as a deploy
// checks; nothing is stored otherwise.
func (s *Service) SetAccess(ctx context.Context, a Actor, app, service string, req ServiceAccessRequest) (AccessChangeResponse, error) {
	return s.changeAccess(ctx, a, app, service, &req)
}

// ClearAccess removes the access override of app's exposed service
// (audited access.clear) and redeploys the latest deployment's images with
// the spec file's list, as SetAccess does. KindNotFound if there is none.
func (s *Service) ClearAccess(ctx context.Context, a Actor, app, service string) (AccessChangeResponse, error) {
	return s.changeAccess(ctx, a, app, service, nil)
}

// auditList is l as the audit log keeps it: each entry by its kinds, its
// ranges as written and its token's name, never a value; "everybody" for
// none.
func auditList(l []spec.AllowEntry) any {
	if l == nil {
		return "everybody"
	}
	out := make([]map[string]any, len(l))
	for i, e := range l {
		m := map[string]any{"kinds": e.Kinds()}
		if len(e.IPs) > 0 {
			m["ips"] = slices.Clone(e.IPs)
		}
		if e.Token != "" {
			m["token"] = e.Token
		}
		if e.Header != "" {
			m["header"] = e.Header
		}
		out[i] = m
	}
	return out
}

// accessTokenRefusal is why a token of l, a list for app, can't be one,
// "" when each can: the secret is missing, short or no header's value
// (verify.go's sentences, which name the secret, never its value).
func (s *Service) accessTokenRefusal(ctx context.Context, sc *store.Scoped, app, service string, l []spec.AllowEntry) (string, error) {
	place := gateOwner{service: service}.place()
	for _, e := range l {
		if e.Token == "" {
			continue
		}
		v, err := s.vault.Resolve(ctx, sc, app, e.Token)
		if errors.Is(err, store.ErrNotFound) {
			return missingTokenRefusal(place, e.Token, app), nil
		}
		if err != nil {
			return "", fmt.Errorf("the gate token %s of service %s: %w", e.Token, service, err)
		}
		if msg := tokenValueRefusal(place, e.Token, v); msg != "" {
			return msg, nil
		}
	}
	return "", nil
}

// changeAccess is SetAccess (req set) and ClearAccess (req nil).
func (s *Service) changeAccess(ctx context.Context, a Actor, app, service string, req *ServiceAccessRequest) (AccessChangeResponse, error) {
	ctx = a.with(ctx)
	// The app's id first (see refuseChanging), as changeDomain reads it.
	appID, err := s.st.AppIDByName(ctx, a.Org, app)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return AccessChangeResponse{}, err
	}
	s.heldHook(heldRead, app)
	ch, err := s.planAccess(ctx, a, app, service, req)
	if err != nil {
		return AccessChangeResponse{}, err
	}
	sc, err := s.scope(ctx, a, authz.Deploy)
	if err != nil {
		return AccessChangeResponse{}, err
	}
	if appID == "" {
		return AccessChangeResponse{}, serviceErr(KindNotFound, "app %q not found", app)
	}
	if msg, err := s.accessTokenRefusal(ctx, sc, app, service, ch.to); err != nil {
		return AccessChangeResponse{}, err
	} else if msg != "" {
		return AccessChangeResponse{}, serviceErr(KindInvalid, "%s", msg)
	}
	path := accessPath(service)
	was := any("unreadable")
	if !ch.from.Unreadable {
		was = auditList(ch.from.list)
	}
	// put stores value at path ("" removes the override) and audits it. The
	// revert of a refused redeploy is made even when the caller has gone
	// meanwhile: a change given up half-way would otherwise stay.
	put := func(value string, data map[string]any) error {
		s.heldHook(heldTx, app)
		ctx := ctx
		if data["reverted"] != nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), revertTimeout)
			defer cancel()
		}
		return s.st.Tx(ctx, func(tx *store.Store) error {
			// An app being renamed or moved takes no change. The revert of
			// one its redeploy refused is let through, but only onto the app
			// it was made for.
			check := s.refuseChanging
			if data["reverted"] != nil {
				check = s.sameApp
			}
			if err := check(ctx, sc.In(tx), app, appID); err != nil {
				return err
			}
			action := "access.set"
			if value == "" {
				action = "access.clear"
				if err := sc.In(tx).DeleteOverride(ctx, app, path); err != nil && !errors.Is(err, store.ErrNotFound) {
					return err
				}
			} else if err := sc.In(tx).PutOverride(ctx, app, path, value, a.Name); err != nil {
				return err
			}
			d := map[string]any{"app": app, "service": service, "path": path}
			maps.Copy(d, data)
			_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: action,
				Target: app + "/" + path, App: app, Data: d})
			return err
		})
	}
	if err := put(ch.value, map[string]any{"entries": auditList(ch.to), "was": was}); err != nil {
		return AccessChangeResponse{}, err
	}
	var depID string
	res, err := s.redeployApp(ctx, a, app, RedeployRequest{}, false, &depID)
	if err != nil && ch.from.Unreadable {
		// Nothing to go back to: what is stored now is better than a value
		// that can't be read, and the next deploy applies it.
		return AccessChangeResponse{}, err
	}
	if err != nil {
		// Put back only when the redeploy's deployment was not stored: one
		// that was carries the new list, and the override stays with it.
		if stored, serr := s.deploymentStored(ctx, sc, depID); serr != nil {
			return AccessChangeResponse{}, errors.Join(err, serr)
		} else if stored {
			log.Printf("sheerglassd: api: access change of %s/%s: its deployment %s was stored, then: %v; the new list stays", app, service, depID, err)
			return AccessChangeResponse{}, err
		}
		prev := ""
		if ch.from.Overridden {
			prev = ch.from.stored.Value
		}
		if rerr := put(prev, map[string]any{"entries": was, "was": auditList(ch.to), "reverted": true, "reason": "the redeploy was refused"}); rerr != nil {
			return AccessChangeResponse{}, errors.Join(err, rerr)
		}
		// A compose of the ingress node meanwhile (another app's deploy)
		// served the new list: it serves the old one again now.
		if ch.ingress != "" {
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), revertTimeout)
			if _, rerr := s.recompose(rctx, []string{ch.ingress}, nil, false); rerr != nil {
				log.Printf("sheerglassd: api: recompose %s after the access change of %s/%s was put back: %v", ch.ingress, app, service, rerr)
			}
			cancel()
		}
		return AccessChangeResponse{}, err
	}
	return AccessChangeResponse{DeployResponse: res.DeployResponse, Plan: ch.plan}, nil
}

// handleAppAccess answers GET /v1/apps/{app}/access (AppAccess).
func (s *Server) handleAppAccess(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.AppAccess(r.Context(), p.as(r.Context()), r.PathValue("app"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleSetAccess answers PUT /v1/apps/{app}/access/{service} (SetAccess;
// with ?dry_run=true, PlanAccessChange).
func (s *Server) handleSetAccess(w http.ResponseWriter, r *http.Request, p principal) {
	dryRun, ok := dryRunParam(w, r)
	if !ok {
		return
	}
	var req ServiceAccessRequest
	if !readJSON(w, r, &req) {
		return
	}
	s.answerAccess(w, r, p, dryRun, &req)
}

// handleClearAccess answers DELETE /v1/apps/{app}/access/{service}
// (ClearAccess; with ?dry_run=true, the clear's plan).
func (s *Server) handleClearAccess(w http.ResponseWriter, r *http.Request, p principal) {
	dryRun, ok := dryRunParam(w, r)
	if !ok {
		return
	}
	s.answerAccess(w, r, p, dryRun, nil)
}

// answerAccess is the plan or the change of req (nil: the clear).
func (s *Server) answerAccess(w http.ResponseWriter, r *http.Request, p principal, dryRun bool, req *ServiceAccessRequest) {
	app, service := r.PathValue("app"), r.PathValue("service")
	if dryRun {
		plan, err := s.PlanAccessChange(r.Context(), p.as(r.Context()), app, service, req)
		if err != nil {
			serviceError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, plan)
		return
	}
	var res AccessChangeResponse
	var err error
	if req == nil {
		res, err = s.ClearAccess(r.Context(), p.as(r.Context()), app, service)
	} else {
		res, err = s.SetAccess(r.Context(), p.as(r.Context()), app, service, *req)
	}
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
