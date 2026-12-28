package api

import (
	"context"
	"slices"
	"strconv"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/hostname"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/volumeread"
)

// The rules of the methods whose every request is held. What is asked names
// what it changes, so that nobody has to read the request to know
// (TestEverySummaryNamesWhatItChanges).

// asks makes a rule that holds every request of its method, with ask's words
// for it. A request that could never go through is ask's *ServiceError.
func asks(ask func(ctx context.Context, s *Service, a Actor, req HeldRequest) (string, error)) RiskRule {
	return func(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
		summary, err := ask(ctx, s, a, req)
		if err != nil {
			return Risk{}, err
		}
		return Risk{Risky: true, Summary: summary}, nil
	}
}

// ---- apps ----

// domainRule holds a change of the domain an app is served on, or its reset
// to the spec's. An approval is for the domain it goes from, too: deleting
// the old record deletes that one's.
func domainRule(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
	host := ""
	if req.Method != "DELETE" {
		var body ValueRequest
		if err := readHeld(req, &body); err != nil {
			return Risk{}, err
		}
		if host = body.Value; host == "" {
			return Risk{}, serviceErr(KindInvalid, "no host given")
		}
	}
	app, service := req.Path["app"], req.Path["service"]
	ch, err := s.planDomain(ctx, a, app, service, host, false)
	if err != nil {
		return Risk{}, err
	}
	plan := ch.plan
	what := "change the domain of " + codeIn(app, service)
	if del, err := strconv.ParseBool(req.Query.Get("delete_old")); err == nil && del {
		what += " and delete the DNS record of the old one:"
	}
	return Risk{Risky: true, Summary: what + " from " + hostOrNone(plan.From) + " to " + hostOrNone(plan.To),
		TargetGen: "domain " + hostname.Canonical(plan.From)}, nil
}

// accessRule holds every change an agent makes to who may reach a service:
// a list set, widened, narrowed or cleared, and everybody. A dry run is the
// plan alone, and changes nothing. The approval says what the change closes
// first, then what it opens (spec.AllowDiff), each range, token and header
// as code: a first list on a public service cuts everybody else off, live
// users included, and the last one taken away opens it to everybody. What
// could never go through (planAccess refuses it) is refused, not held.
func accessRule(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
	if dryRun(req) {
		return Risk{}, nil
	}
	var body *ServiceAccessRequest
	from := req.Query.Get("from")
	if req.Method != "DELETE" {
		var b ServiceAccessRequest
		if err := readHeld(req, &b); err != nil {
			return Risk{}, err
		}
		body, from = &b, b.From
	}
	app, service := req.Path["app"], req.Path["service"]
	ch, err := s.planAccess(ctx, a, app, service, body, from)
	if err != nil {
		return Risk{}, err
	}
	lines := append(slices.Clone(ch.plan.Closes), ch.plan.Opens...)
	return Risk{Risky: true, Summary: "change who may reach " + codeIn(app, service), Lines: nonNil(lines),
		// Void once who may reach the service changes, by an override or
		// the file, or what a clear goes back to (the file's list, under an
		// override): what the approval said it opens and closes is then
		// another change. The digest covers both.
		TargetGen: "access " + ch.from.version + "\x00" + describeList(ch.from.list) + "\x00" + ch.from.Digest}, nil
}

// revealRule holds every reveal of a secret but the platform's, which the
// method refuses whoever asks.
func revealRule(_ context.Context, _ *Service, _ Actor, req HeldRequest) (Risk, error) {
	app, name := req.Path["app"], req.Path["name"]
	if app == backup.PlatformApp {
		return Risk{}, nil
	}
	if err := checkApp(app); err != nil {
		return Risk{}, err
	}
	if err := checkSecretName(name); err != nil {
		return Risk{}, err
	}
	return Risk{Risky: true, Summary: "reveal the value of the secret " + code(name) + " of " + code(app)}, nil
}

// exportRule holds an agent's export of every secret of an app.
func exportRule(_ context.Context, _ *Service, _ Actor, req HeldRequest) (Risk, error) {
	app := req.Path["app"]
	if app == backup.PlatformApp {
		return Risk{}, nil
	}
	if err := checkApp(app); err != nil {
		return Risk{}, err
	}
	return Risk{Risky: true, Summary: "reveal the value of every secret of " + code(app) + ", as a .env file"}, nil
}

func copyOutAsk(_ context.Context, _ *Service, _ Actor, req HeldRequest) (string, error) {
	app, volume := req.Path["app"], req.Path["volume"]
	if err := checkApp(app); err != nil {
		return "", err
	}
	if err := checkVolumeName(volume); err != nil {
		return "", err
	}
	path, err := volumeread.CleanPath(req.Query.Get("path"))
	if err != nil {
		return "", serviceErr(KindInvalid, "%s", err.Error())
	}
	what := "everything"
	if path != "." {
		what = codeUpTo(path, maxCodeImage)
	}
	return "copy " + what + " out of the volume " + codeIn(app, volume), nil
}

func renameAppAsk(_ context.Context, _ *Service, _ Actor, req HeldRequest) (string, error) {
	var body RenameRequest
	if err := readHeld(req, &body); err != nil {
		return "", err
	}
	app := req.Path["app"]
	if err := checkRename(app, body.Name); err != nil {
		return "", err
	}
	return "rename the app " + code(app) + " to " + code(body.Name), nil
}

// ---- DNS ----

// dnsLookup is how long an approval waits to learn a record's name.
const dnsLookup = 10 * time.Second

func deleteDNSAsk(ctx context.Context, s *Service, a Actor, req HeldRequest) (string, error) {
	snap, err := s.snapshot(ctx, a.Org)
	if err != nil {
		return "", err
	}
	zone, err := zoneToDeleteIn(snap, req.Path["zone"])
	if err != nil {
		return "", err
	}
	cf, err := s.dnsClient(a.Org, snap)
	if err != nil {
		return "", err
	}
	id := req.Path["id"]
	ctx, cancel := context.WithTimeout(ctx, dnsLookup)
	defer cancel()
	recs, err := cf.ManagedRecords(ctx, zone.ID)
	if err != nil {
		return "delete the DNS record with the id " + code(id) + " in the zone " + codeHost(zone.Name) + " (its name could not be looked up)", nil
	}
	i := slices.IndexFunc(recs, func(r ingress.Record) bool { return r.ID == id })
	if i < 0 {
		return "", serviceErr(KindNotFound, "zone %s has no DNS record %s", zone.Name, id)
	}
	return "delete the " + code(recs[i].Type) + " DNS record of " + codeHost(hostname.Canonical(recs[i].Name)), nil
}

// ---- organisations and members ----

// orgCode is the slug of a's organisation, as code.
func (s *Service) orgCode(ctx context.Context, a Actor) (string, error) {
	o, err := s.st.Org(ctx, a.Org)
	if err != nil {
		return "", err
	}
	return code(o.Slug), nil
}

func leaveOrgAsk(ctx context.Context, s *Service, a Actor, _ HeldRequest) (string, error) {
	org, err := s.orgCode(ctx, a)
	return "leave the organisation " + org, err
}

func deleteOrgAsk(ctx context.Context, s *Service, a Actor, _ HeldRequest) (string, error) {
	if a.Org == s.settings.DefaultOrg() {
		return "", errDefaultOrgStays
	}
	org, err := s.orgCode(ctx, a)
	return "delete the organisation " + org + " and everything in it", err
}

func createOrgAsk(_ context.Context, _ *Service, _ Actor, req HeldRequest) (string, error) {
	var body CreateOrgRequest
	if err := readHeld(req, &body); err != nil {
		return "", err
	}
	if err := checkNewOrg(body.Slug, body.Name); err != nil {
		return "", err
	}
	what := "create the organisation " + code(body.Slug)
	if body.Name != "" && body.Name != body.Slug {
		what += ", called " + codeUpTo(body.Name, maxNameLen)
	}
	return what, nil
}

func setMemberAccessAsk(ctx context.Context, s *Service, a Actor, req HeldRequest) (string, error) {
	var body AccessRequest
	if err := readHeld(req, &body); err != nil {
		return "", err
	}
	if err := validRole(body.Role); err != nil {
		return "", err
	}
	if body.Apps != nil && len(body.Apps) == 0 {
		return "", errNoApps
	}
	_, apps, err := s.resolveApps(ctx, s.st, a, authz.MembersManage, body.Apps)
	if err != nil {
		return "", err
	}
	where := " in the whole organisation"
	if len(apps) > 0 {
		where = " on " + joinAnd(codes(apps)) // all: each is more access
	}
	return "give " + code(req.Path["account"]) + " the role " + code(string(body.Role)) + where, nil
}

func removeMemberAccessAsk(_ context.Context, _ *Service, _ Actor, req HeldRequest) (string, error) {
	who := code(req.Path["account"])
	if app := req.Query.Get("app"); app != "" {
		return "take away the access of " + who + " to " + code(app), nil
	}
	return "take away the role of " + who + " in the whole organisation", nil
}

func removeMemberAsk(ctx context.Context, s *Service, a Actor, req HeldRequest) (string, error) {
	org, err := s.orgCode(ctx, a)
	return "remove " + code(req.Path["account"]) + " from the organisation " + org, err
}

// ---- notifications ----

func deleteChannelAsk(_ context.Context, _ *Service, _ Actor, req HeldRequest) (string, error) {
	name := req.Path["name"]
	return "remove the notification channel " + code(name), checkNotifyName("channel", name)
}

func saveRuleAsk(_ context.Context, _ *Service, _ Actor, req HeldRequest) (string, error) {
	var body RuleRequest
	if err := readHeld(req, &body); err != nil {
		return "", err
	}
	what := "save the notification rule " + code(req.Path["name"])
	if body.Enabled != nil && !*body.Enabled {
		what += ", turned off"
	}
	return what, checkNotifyName("rule", req.Path["name"])
}

func deleteRuleAsk(_ context.Context, _ *Service, _ Actor, req HeldRequest) (string, error) {
	name := req.Path["name"]
	return "remove the notification rule " + code(name), checkNotifyName("rule", name)
}

// muteOf says what a mute of kind and app keeps quiet.
func muteOf(kind, app string) string {
	what := "all notifications"
	if kind != "" {
		what = "notifications of " + code(kind)
	}
	if app != "" {
		what += " about " + code(app)
	}
	return what
}

func setMuteAsk(_ context.Context, _ *Service, _ Actor, req HeldRequest) (string, error) {
	var body MuteRequest
	if err := readHeld(req, &body); err != nil {
		return "", err
	}
	if _, err := checkMute(body); err != nil {
		return "", err
	}
	until := " until they are unmuted"
	if body.For != "" {
		until = " for " + code(body.For)
	}
	return "mute " + muteOf(body.Kind, body.App) + until, nil
}

func deleteMuteAsk(ctx context.Context, s *Service, a Actor, req HeldRequest) (string, error) {
	sc, err := s.muteScope(ctx, a)
	if err != nil {
		return "", err
	}
	ms, err := s.muteViews(ctx, sc, a, s.now())
	if err != nil {
		return "", err
	}
	for _, m := range ms {
		if m.ID == req.Path["id"] {
			return "unmute " + muteOf(m.Kind, m.App), nil
		}
	}
	return "", errNoMute
}
