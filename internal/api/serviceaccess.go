package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Who may reach an exposed service can be changed outside the spec file,
// as its domain can: the list is stored as an override at
// "<service>.expose.allow" and applied on top of the file by every deploy,
// redeploy and compose (effectiveApp), so a later deploy from the repo
// keeps it. Changing it is redeploying the app's current images with it,
// the override stored in the redeploy's transaction (accessWrite): nothing
// is stored, or served, before the redeploy is accepted. A route's list
// (routes.<name>.allow) changes by the file alone.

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
// (nodeRoutesAs carries it from the stored sg-caddy), never served open.
// Status warns WarnAccessUnreadable. What reads no list goes on
// (listsAside): the app's domains and routes, the box's DNS work. A rename
// or a move is refused by the store, as for any value of the app that
// can't be opened (the row stays where a backup can put it back).
type errUnreadAccess struct {
	app, service string
	err          error
	// all is every service of the app whose access override can't be read
	// (effectiveApp sets it; service is the first).
	all []string
}

func (e errUnreadAccess) Error() string {
	return fmt.Sprintf("the stored access override of service %q can't be read, so who may reach it is not known; its route keeps the list it was served with: "+
		"set who may reach it again (`sheerglass access set %s %s ...`) or go back to the spec file's (`sheerglass access clear %s %s`)",
		e.service, e.app, e.service, e.app, e.service)
}

func (e errUnreadAccess) Unwrap() error { return e.err }

// listsAside is effectiveApp's answer (a, err) for a caller that reads no
// service's list: an access override that can't be read is no error to it.
// The list of such a service in a is empty, which every list built from it
// refuses (ingress.NewAllow): it admits nobody, never everybody.
func listsAside(a *spec.App, err error) (*spec.App, error) {
	var u errUnreadAccess
	if errors.As(err, &u) && a != nil {
		return a, nil
	}
	return a, err
}

// unreadAccessOf is the services of err's app whose access override can't
// be read, nil when err is no errUnreadAccess.
func unreadAccessOf(err error) []string {
	var u errUnreadAccess
	if errors.As(err, &u) {
		return u.all
	}
	return nil
}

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
// Expose that out shares with another app. An override whose service is
// gone, or has no expose, is an error naming it. One that can't be read
// leaves its service an empty list, which admits nobody, and is
// errUnreadAccess naming every such service, once the others are applied.
func applyAccess(out *spec.App, ovr []store.Override) error {
	acc := accessOverrides(ovr)
	var unread *errUnreadAccess
	for _, sn := range slices.Sorted(maps.Keys(acc)) {
		o := acc[sn]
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
		v, err := openAccess(out.Name, sn, o)
		var u errUnreadAccess
		switch {
		case errors.As(err, &u):
			if unread == nil {
				unread = &u
			}
			unread.all = append(unread.all, sn)
			e.Allow = []spec.AllowEntry{}
		case err != nil:
			return err
		default:
			e.Allow = v.list()
		}
		s.Expose = &e
		out.Services[sn] = s
	}
	if unread != nil {
		return *unread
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
	From      string          `json:"from"`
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
		if k != "allow" && k != "everybody" && k != "from" {
			return fmt.Errorf("the body names an unknown key %s: give allow, everybody and from, in lowercase", jsonKeyShown(k))
		}
	}
	if f, ok := fields["from"]; ok {
		var v string
		if json.Unmarshal(f, &v) != nil {
			return errors.New("from is not a string: give the digest of the plan shown")
		}
	}
	var w serviceAccessWire
	if err := json.Unmarshal(b, &w); err != nil {
		return errors.New("everybody is not true or false")
	}
	*r = ServiceAccessRequest{Everybody: w.Everybody, From: w.From}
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

// AccessEntryOf is e on the wire: every condition of it, so that no copy
// of a list drops one.
func AccessEntryOf(e spec.AllowEntry) AccessEntry {
	return AccessEntry{IPs: slices.Clone(e.IPs), Token: e.Token, Header: e.Header, Tailnet: e.Tailnet, TailnetTags: slices.Clone(e.TailnetTags)}
}

// AllowEntry is e as the spec holds it, every condition of it.
func (e AccessEntry) AllowEntry() spec.AllowEntry {
	return spec.AllowEntry{IPs: slices.Clone(e.IPs), Token: e.Token, Header: e.Header, Tailnet: e.Tailnet, TailnetTags: slices.Clone(e.TailnetTags)}
}

func toAccessEntries(l []spec.AllowEntry) []AccessEntry {
	if l == nil {
		return nil
	}
	out := make([]AccessEntry, len(l))
	for i, e := range l {
		out[i] = AccessEntryOf(e)
	}
	return out
}

func toAllowEntries(l []AccessEntry) []spec.AllowEntry {
	if l == nil {
		return nil
	}
	out := make([]spec.AllowEntry, len(l))
	for i, e := range l {
		out[i] = e.AllowEntry()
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
	list    []spec.AllowEntry
	file    []spec.AllowEntry // the file's list
	stored  store.Override    // the override, when Overridden
	version string            // the override's overrideVersion, "" for none
}

func accessOf(app, service string, sv spec.Service, ovr []store.Override) serviceAccess {
	x := serviceAccess{ServiceAccess: ServiceAccess{Service: service, Domain: sv.Expose.Domain,
		FileEverybody: sv.Expose.Allow == nil, FileAllow: wireList(sv.Expose.Allow)}}
	if o, ok := domainOverrides(ovr)[service]; ok {
		x.Domain = o.Value // "" for one that can't be read
	}
	x.list, x.file = sv.Expose.Allow, sv.Expose.Allow
	if o, ok := accessOverrides(ovr)[service]; ok {
		x.Overridden, x.stored, x.version = true, o, overrideVersion(&o)
		if v, err := openAccess(app, service, o); err != nil {
			x.Unreadable, x.list = true, nil
		} else {
			x.list = v.list()
		}
	}
	x.Everybody = x.list == nil && !x.Unreadable
	x.Allow = wireList(x.list)
	x.Digest = accessDigest(x.version, x.Overridden, x.file)
	return x
}

// accessDigest names who may reach a service and what it would go back
// to: its override (version, its overrideVersion; "" for none) and the
// file's list, both, each in its own frame. A change of either changes it,
// so a clear is bound to the file's list its plan showed too. Opaque, and
// telling nothing of either.
func accessDigest(version string, overridden bool, file []spec.AllowEntry) string {
	h := sha256.New()
	b, _ := json.Marshal(file)
	fmt.Fprintf(h, "override\x00%t\x00%d\x00%s\x00file\x00%d\x00", overridden, len(version), version, len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// nowText names who may reach x's service now, as a refusal says it.
func (x serviceAccess) nowText() string {
	switch {
	case x.Unreadable:
		return "a list that can't be read"
	case x.Overridden:
		return describeList(x.list) + ", set in the dashboard over the spec file's: " + describeList(x.file)
	}
	return "the spec file's, " + describeList(x.file)
}

// accessMeanwhile is the refusal of a change of app's service planned on
// who may reach it before x, as it is now.
func accessMeanwhile(app, service, now string) string {
	return fmt.Sprintf("who may reach service %q of app %q was changed meanwhile, so nothing was changed: it is now %s; plan the change again from that",
		service, app, now)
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
	gates, err := s.serviceGates(ctx, sc, app)
	if err != nil {
		return nil, err
	}
	out := []ServiceAccess{}
	for _, sn := range slices.Sorted(maps.Keys(sp.Services)) {
		if sv := sp.Services[sn]; sv.Expose != nil {
			x := accessOf(app, sn, sv, ovr).ServiceAccess
			x.Gate = gates[sn]
			out = append(out, x)
		}
	}
	return out, nil
}

// accessChange is a planned change of who may reach a service: the plan,
// the value stored ("" clears the override), the list it serves, who may
// reach the service now and the ingress node.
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
func (s *Service) planAccess(ctx context.Context, a Actor, app, service string, req *ServiceAccessRequest, from string) (accessChange, error) {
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
	if _, route := sp.Routes[service]; !ok && route {
		return ch, serviceErr(KindNotFound, "%s is a route of app %s, not a service: its list (routes.%s.allow) changes by its file alone; edit sheerglass.yaml and deploy it", service, app, service)
	}
	if !ok {
		return ch, serviceErr(KindNotFound, "app %q has no service %q", app, service)
	}
	if sv.Expose == nil {
		return ch, serviceErr(KindNotFound, "service %q of app %q has no expose in its spec; only an exposed service is reached through the edge", service, app)
	}
	ch.from = accessOf(app, service, sv, ovr)
	if from != "" && from != ch.from.Digest {
		return ch, serviceErrCode(KindConflict, CodePlanChanged, "%s", accessMeanwhile(app, service, ch.from.nowText()))
	}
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
	// The box's tailnet is the default organisation's alone, whoever asks;
	// and a public record of its address only for an all-tailnet list.
	if a.Org != s.settings.DefaultOrg() && eff.UsesTailnet() {
		return ch, serviceErr(KindForbidden, "%s", tailnetRefusedOutsideBoxOrg)
	}
	if msg := tailnetDNSRefusal(eff); msg != "" {
		return ch, serviceErr(KindInvalid, "%s", msg)
	}
	// Who may not read the app's secrets names none as a token the app
	// does not use yet: the gate would tell them whether a guess is its
	// value (addedSecretsRefusal, for a deploy). The file's references are
	// the app's, as a deploy of it compares them, and so are those of the
	// lists served now: a clear back to the file adds none.
	if s.can(ctx, a, authz.SecretsRead, app) != nil {
		had := secretRefs(sp)
		if cur, err := effectiveApp(sp, ovr); err == nil {
			maps.Copy(had, secretRefs(cur))
		}
		// The new tokens are named by their entries' places, never by what
		// was written: it may be a value pasted for a name.
		var added []string
		owner := gateOwner{service: service}
		for i, e := range v.allow {
			if e.Token != "" && !had[e.Token] {
				added = append(added, owner.entryText(i))
			}
		}
		if len(added) > 0 {
			return ch, serviceErr(KindForbidden, "forbidden: %s names as a token a secret the app does not use yet; "+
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
// from, when not "", is the digest of the plan shown: the plan is refused,
// CodePlanChanged, if who may reach the service is no longer that.
func (s *Service) PlanAccessChange(ctx context.Context, a Actor, app, service string, req *ServiceAccessRequest, from string) (AccessPlan, error) {
	ch, err := s.planAccess(ctx, a, app, service, req, from)
	return ch.plan, err
}

// SetAccess overrides who may reach app's exposed service with req
// (audited access.set), stored with the redeploy of the latest
// deployment's images with it (Redeploy: deploy.start), in one
// transaction: a refused redeploy stores nothing, and neither does a
// change planned on a list someone replaced meanwhile (CodePlanChanged,
// naming the list as it is now). A token must be a secret of the app, long
// enough to be one, as a deploy checks.
func (s *Service) SetAccess(ctx context.Context, a Actor, app, service string, req ServiceAccessRequest) (AccessChangeResponse, error) {
	return s.changeAccess(ctx, a, app, service, &req, req.From)
}

// ClearAccess removes the access override of app's exposed service
// (audited access.clear) and redeploys the latest deployment's images with
// the spec file's list, as SetAccess does. KindNotFound if there is none.
// from, when not "", is the digest of the plan shown (ServiceAccess.Digest):
// the clear is refused, CodePlanChanged, if who may reach the service is no
// longer that.
func (s *Service) ClearAccess(ctx context.Context, a Actor, app, service, from string) (AccessChangeResponse, error) {
	return s.changeAccess(ctx, a, app, service, nil, from)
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
		if len(e.TailnetTags) > 0 {
			m["tailnet_tags"] = slices.Clone(e.TailnetTags)
		}
		out[i] = m
	}
	return out
}

// accessTokenRefusal is why a token of l, a list for app, can't be one,
// "" when each can: the secret is missing, short or no header's value
// (verify.go's sentences, which name the secret, never its value).
func (s *Service) accessTokenRefusal(ctx context.Context, sc *store.Scoped, app, service string, l []spec.AllowEntry) (string, error) {
	owner := gateOwner{service: service}
	place := owner.place()
	for i, e := range l {
		if e.Token == "" {
			continue
		}
		v, err := s.vault.Resolve(ctx, sc, app, e.Token)
		if errors.Is(err, store.ErrNotFound) {
			return missingTokenRefusal(owner, i, app), nil
		}
		if err != nil {
			return "", fmt.Errorf("%s: %w", owner.entryText(i), err)
		}
		if msg := tokenValueRefusal(place, e.Token, v); msg != "" {
			return msg, nil
		}
	}
	return "", nil
}

// changeAccess is SetAccess (req set) and ClearAccess (req nil). Nothing is
// stored before the redeploy is accepted: the override is written in the
// redeploy's own transaction, with its deployment, if it is still the one
// the change was planned on (accessWrite). The redeploy runs every check a
// deploy of the app as it would become meets (who may deploy it, its
// routes, its holds, its secrets, its hosts); one refused stores nothing,
// and no compose ever serves the list.
func (s *Service) changeAccess(ctx context.Context, a Actor, app, service string, req *ServiceAccessRequest, from string) (AccessChangeResponse, error) {
	ctx = a.with(ctx)
	s.heldHook(heldRead, app)
	ch, err := s.planAccess(ctx, a, app, service, req, from)
	if err != nil {
		return AccessChangeResponse{}, err
	}
	sc, err := s.scope(ctx, a, authz.Deploy)
	if err != nil {
		return AccessChangeResponse{}, err
	}
	if msg, err := s.accessTokenRefusal(ctx, sc, app, service, ch.to); err != nil {
		return AccessChangeResponse{}, err
	} else if msg != "" {
		return AccessChangeResponse{}, serviceErr(KindInvalid, "%s", msg)
	}
	was := any("unreadable")
	if !ch.from.Unreadable {
		was = auditList(ch.from.list)
	}
	w := &accessWrite{app: app, service: service, value: ch.value, was: ch.from.version, from: from, file: ch.from.file,
		audit: map[string]any{"entries": auditList(ch.to), "was": was}}
	res, err := s.redeployApp(ctx, a, app, RedeployRequest{}, redeploy{access: w})
	if err != nil {
		return AccessChangeResponse{}, err
	}
	return AccessChangeResponse{DeployResponse: res.DeployResponse, Plan: ch.plan}, nil
}

// accessWrite is an access change that a redeploy stores with its
// deployment, in the deploy's transaction: the override of app's service
// becomes value ("" removes it), and is audited, as long as it is still
// the one the change was planned on (was, its overrideVersion). A change
// planned on a list replaced since is refused, with the list as it is now,
// and stores nothing.
type accessWrite struct {
	app, service string
	value        string
	was          string
	from         string            // the digest the caller was shown, "" when not given
	file         []spec.AllowEntry // the file's list, to name the list when no override replaces it
	audit        map[string]any
}

// overrideVersion is what tells o, an override, from any other value it
// had or will have: its time, its writer and its value ("" for none).
func overrideVersion(o *store.Override) string {
	if o == nil {
		return ""
	}
	return fmt.Sprintf("%d\x00%s\x00%t\x00%s", o.At.UnixNano(), o.Actor, o.Err != nil, o.Value)
}

// current is w's override in ovr, nil if there is none.
func (w *accessWrite) current(ovr []store.Override) *store.Override {
	i := slices.IndexFunc(ovr, func(o store.Override) bool { return o.Path == accessPath(w.service) })
	if i < 0 {
		return nil
	}
	return &ovr[i]
}

// changed is "" when cur is still the override w was planned on, else the
// refusal, naming the list as it is now.
func (w *accessWrite) changed(cur *store.Override) string {
	if overrideVersion(cur) == w.was {
		return ""
	}
	now := "the spec file's, " + describeList(w.file)
	if cur != nil {
		if v, err := openAccess(w.app, w.service, *cur); err != nil {
			now = "a list that can't be read"
		} else {
			now = describeList(v.list())
		}
	}
	return fmt.Sprintf("who may reach service %q of app %q was changed meanwhile, so nothing was changed: it is now %s; plan the change again from that",
		w.service, w.app, now)
}

// apply is ovr, the app's overrides, with w's change made: what the deploy
// checks and composes. It refuses when the override changed since w was
// planned.
func (w *accessWrite) apply(ovr []store.Override) ([]store.Override, string) {
	if msg := w.changed(w.current(ovr)); msg != "" {
		return nil, msg
	}
	out := slices.DeleteFunc(slices.Clone(ovr), func(o store.Override) bool { return o.Path == accessPath(w.service) })
	if w.value != "" {
		out = append(out, store.Override{Path: accessPath(w.service), Value: w.value})
	}
	return out, ""
}

// changedIn is changed of the override as txs, the deploy's transaction on
// the app, reads it.
func (w *accessWrite) changedIn(ctx context.Context, txs *store.Scoped) (string, error) {
	ovr, err := txs.Overrides(ctx, w.app)
	if err != nil {
		return "", err
	}
	if msg := w.changed(w.current(ovr)); msg != "" || w.from == "" {
		return msg, nil
	}
	// The digest the caller was shown covers the file's list too: a file
	// deploy since may have changed it.
	raw, _, err := txs.LatestSpec(ctx, w.app)
	if err != nil {
		return "", err
	}
	sp, err := spec.Parse(raw)
	if err != nil {
		return "", err
	}
	sv, ok := sp.Services[w.service]
	if !ok || sv.Expose == nil {
		return fmt.Sprintf("service %q of app %q is no longer exposed, so nothing was changed", w.service, w.app), nil
	}
	if x := accessOf(w.app, w.service, sv, ovr); x.Digest != w.from {
		return accessMeanwhile(w.app, w.service, x.nowText()), nil
	}
	return "", nil
}

// storeAccess writes w through txs, the deploy's transaction on the app,
// and audits it (access.set, or access.clear): refused, CodePlanChanged,
// when the override is no longer the one w was planned on.
func (s *Service) storeAccess(ctx context.Context, tx *store.Store, txs *store.Scoped, a Actor, w *accessWrite) error {
	if msg, err := w.changedIn(ctx, txs); err != nil {
		return err
	} else if msg != "" {
		return errDeployRetry{msg: msg, code: CodePlanChanged}
	}
	path := accessPath(w.service)
	action := "access.set"
	if w.value == "" {
		action = "access.clear"
		if err := txs.DeleteOverride(ctx, w.app, path); err != nil {
			return err
		}
	} else if err := txs.PutOverride(ctx, w.app, path, w.value, a.Name); err != nil {
		return err
	}
	d := map[string]any{"app": w.app, "service": w.service, "path": path}
	maps.Copy(d, w.audit)
	_, err := s.log.In(tx).With(txs).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: action,
		Target: w.app + "/" + path, App: w.app, Data: d})
	return err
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
	s.answerAccess(w, r, p, dryRun, &req, req.From)
}

// handleClearAccess answers DELETE /v1/apps/{app}/access/{service}
// (ClearAccess; with ?dry_run=true, the clear's plan).
func (s *Server) handleClearAccess(w http.ResponseWriter, r *http.Request, p principal) {
	dryRun, ok := dryRunParam(w, r)
	if !ok {
		return
	}
	s.answerAccess(w, r, p, dryRun, nil, r.URL.Query().Get("from"))
}

// answerAccess is the plan or the change of req (nil: the clear), from the
// digest from ("" when not given).
func (s *Server) answerAccess(w http.ResponseWriter, r *http.Request, p principal, dryRun bool, req *ServiceAccessRequest, from string) {
	app, service := r.PathValue("app"), r.PathValue("service")
	if dryRun {
		plan, err := s.PlanAccessChange(r.Context(), p.as(r.Context()), app, service, req, from)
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
		res, err = s.ClearAccess(r.Context(), p.as(r.Context()), app, service, from)
	} else {
		res, err = s.SetAccess(r.Context(), p.as(r.Context()), app, service, *req)
	}
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// withoutServices is a with the services names exposed nowhere: the app as
// its other routes are built, beside services whose list is not known. a
// itself when names is empty.
func withoutServices(a *spec.App, names []string) *spec.App {
	if len(names) == 0 {
		return a
	}
	out := *a
	out.Services = maps.Clone(a.Services)
	for _, sn := range names {
		if s, ok := out.Services[sn]; ok {
			s.Expose = nil
			out.Services[sn] = s
		}
	}
	return &out
}

// carriedServiceRoute is the route of app's service sn on the ingress node
// nodeID, whose access override can't be read: as the node's stored sg-caddy
// serves it, its list kept, dialling the service's container as f, the
// app's fragment there, has it, and on the tailnet as the stored
// sg-caddytailnet serves it (carriedTailnet). Without one (no stored config
// that can be read, or none that dials the service) it is closed, the fixed
// 403: never served open. None when the service is not routed on the node.
func carriedServiceRoute(ctx context.Context, st *store.Store, all *store.Scoped, app, nodeID string, f *model.Assignment, a *spec.App, sn string) ([]hostedRoute, error) {
	e := a.Services[sn].Expose
	if e == nil || e.Domain == "" {
		return nil, nil
	}
	domain := hostname.Canonical(e.Domain)
	i := labelled(f, resolve.LabelService, sn)
	if !hostname.Valid(domain) || i < 0 || len(f.Containers[i].Networks) == 0 {
		return nil, nil
	}
	c := f.Containers[i]
	closed := []hostedRoute{{org: all.Org(), app: app, route: ingress.Route{Domain: domain, Closed: true}}}
	stored, _, err := sealedNow(ctx, st, nodeID)
	var nc errNotCarried
	if errors.As(err, &nc) {
		return closed, nil
	}
	if err != nil {
		return nil, err
	}
	j := slices.IndexFunc(stored.Containers, func(c model.Container) bool { return c.Name == ingress.CaddyName })
	if j < 0 {
		return closed, nil
	}
	routes, err := ingress.StoredRoutes(stored.Containers[j])
	if err != nil {
		return closed, nil
	}
	ct := storedTailnetOf(stored)
	for _, r := range routes {
		if r.Domain == domain && !r.Closed && (r.Dials(c.Name) || (c.PriorName != "" && r.Dials(c.PriorName))) {
			return ct.carry([]hostedRoute{{org: all.Org(), app: app, route: r, network: c.Networks[0]}}, all.Org(), app, []model.Container{c}, domain), nil
		}
	}
	// Served on the tailnet alone (or its public route can't be told): the
	// public edge has it closed, the tailnet as it was.
	if hs := ct.carry(nil, all.Org(), app, []model.Container{c}, domain); len(hs) > 0 {
		return hs, nil
	}
	return closed, nil
}

// accessUnreadableWarnings are the WarnAccessUnreadable warnings of sc's
// apps (only app's unless app is ""): one for each service whose access
// override can't be read.
func accessUnreadableWarnings(ctx context.Context, sc *store.Scoped, app string) ([]Warning, error) {
	apps := []string{app}
	if app == "" {
		var err error
		if apps, err = specApps(ctx, sc); err != nil {
			return nil, err
		}
	}
	var out []Warning
	for _, ap := range apps {
		ovr, err := sc.Overrides(ctx, ap)
		if err != nil {
			return nil, err
		}
		acc := accessOverrides(ovr)
		for _, sn := range slices.Sorted(maps.Keys(acc)) {
			if _, err := openAccess(ap, sn, acc[sn]); err == nil {
				continue
			}
			out = append(out, Warning{Kind: WarnAccessUnreadable, Key: ap, Message: fmt.Sprintf(
				"app %s: who may reach service %q can't be read (%s): its route keeps the list it was served with, and the app is not deployed until it is set again "+
					"(`sheerglass access set %s %s ...`) or goes back to the spec file's (`sheerglass access clear %s %s`)",
				ap, sn, WarnAccessUnreadable, ap, sn, ap, sn)})
		}
	}
	return out, nil
}

// unreadAccessRefusal is why app, read through sc, can't be renamed or moved
// (done: "renamed" or "moved") while the access override of one of its
// services can't be read: the store moves no value that can't be opened,
// so that its row can be put back from a backup where it is. A conflict
// naming the service and the way out; nil when every one can be read.
func unreadAccessRefusal(ctx context.Context, sc *store.Scoped, app, done string) error {
	ovr, err := sc.Overrides(ctx, app)
	if err != nil {
		return err
	}
	acc := accessOverrides(ovr)
	for _, sn := range slices.Sorted(maps.Keys(acc)) {
		if _, err := openAccess(app, sn, acc[sn]); err == nil {
			continue
		}
		return serviceErr(KindConflict, "the stored access override of service %q of app %q can't be read, so the app can't be %s: "+
			"set who may reach it again (`sheerglass access set %s %s ...`) or go back to the spec file's (`sheerglass access clear %s %s`), then try again",
			sn, app, done, app, sn, app, sn)
	}
	return nil
}
