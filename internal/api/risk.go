package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/jsonin"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Risky actions. An agent acts with the person's own permissions, so what
// it may do on its own is bounded by what is easy to undo or contain: the
// rest waits for the person to approve it. This file says, per *Service
// method and per request, whether an agent's call is risky. It holds
// nothing itself: the API's choke point asks assessRisk and holds the call.
//
// A rule reads the request as the handler would (path values, query, JSON
// body) and the state it would change. It never reads a secret's value
// into anything it returns: Summary is words, and SecretFields name the
// JSON paths whose values are secret, so that whoever holds the request
// hashes and masks them.

// HeldRequest is an API request as the risk rules read it: the method and
// route pattern, the path values the pattern names, the query and the
// body as sent.
type HeldRequest struct {
	Method, Pattern string
	Path            map[string]string
	Query           url.Values
	Body            json.RawMessage
}

// Risk is a rule's verdict on one request. Summary says in plain words what
// the call would do ("deploy galerie: web image changes to ..."), never a
// value. TargetGen is the generation of what the call acts on when it was
// judged (the app's current deployment id for a deploy), so that an
// approval is void once the target moves. SecretFields are the JSON paths
// (such as "value" or "env.TOKEN") whose values are secret. Lines, when not
// nil, are what follows from the call, each on a line of its own below
// Summary, what is lost first, with every name in both between backticks: a
// plan's (plannedRisk), a deploy's and those of many settings.
//
// A name or a value that came from the request stands in Summary only as code,
// codeImage or codeHost make it (TestRequestTextIsCode asks every rule).
// holdSummary takes its line breaks, for all.
type Risk struct {
	Risky        bool
	Summary      string
	Lines        []string
	TargetGen    string
	SecretFields []string
	// Shown are JSON paths (as SecretFields) whose values the person is
	// shown in part, as the function makes them (a backup target list with
	// each repository's credentials masked); the approval is bound to the
	// whole value.
	Shown map[string]func(any) any
}

// holdSummary is r's summary as an approval keeps it and shows it, to whoever
// decides by it. Text that an agent wrote can't begin a line, and only the
// rules that set Lines have more than the one: a break in it is a space here,
// whichever rule it comes from.
func holdSummary(r Risk) string {
	if r.Lines == nil {
		return oneLine(r.Summary)
	}
	out := []string{oneLine(r.Summary)}
	for _, l := range r.Lines {
		out = append(out, oneLine(l))
	}
	return strings.Join(out, "\n")
}

// oneLine is s with every run of white space, line breaks too, as one space,
// and without characters that aren't seen but move or hide others, or take
// room as a space does without being one. A combining mark stays on the
// letter it belongs to, up to three of them, as scripts use them: more would
// cover the lines around, and one on a space stands as a sign of its own.
func oneLine(s string) string {
	marks := maxMarks // none at the start
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r), r == '\u2800': // an empty braille cell
			marks = maxMarks
			return ' '
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector):
			return -1
		case unicode.In(r, unicode.Mn, unicode.Me):
			if marks >= maxMarks {
				return -1
			}
			marks++
			return r
		}
		marks = 0
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// maxMarks is how many combining marks a letter keeps.
const maxMarks = 3

// backticks are the backtick and the characters that look like one.
const backticks = "`\u02cb\u02ce\u02f4\u1fef\u2018\u201b\u2035\u275b\uff40"

// fewMax is how many names a plan shows of what an agent can make many of,
// maxCode how much of one name. An image has maxCodeImage in a sentence and
// maxShownImage, all of any real one, in the approval's list of images. A
// host is shown whole (DNS allows 253): its end says whose it is (codeHost).
const (
	fewMax        = 3
	maxCode       = 64
	maxCodeImage  = 160
	maxShownImage = 512
	maxCodeHost   = 253
)

// shorten is s on one line and at most n characters long, "…" after what is
// cut.
func shorten(s string, n int) string {
	s = oneLine(s)
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// code is name, which somebody chose, set off from the words of SheerGlass
// around it, between backticks: the web UI shows it as code.
func code(name string) string { return codeUpTo(name, maxCode) }

// codeImage is code for an image reference.
func codeImage(image string) string { return codeUpTo(image, maxCodeImage) }

// codeHost is code for a host name, codeTarget for a service and the host it
// sends to, as notify.Describe gives them ("ntfy · ntfy.example.net"). What is
// too long to be a host is cut at its start, "…" before the rest.
func codeHost(host string) string { return "`" + hostText(host) + "`" }

func codeTarget(shown string) string {
	service, host, ok := strings.Cut(shown, " · ")
	if !ok {
		return code(shown)
	}
	return "`" + noBackticks(shorten(service, maxCode)) + " · " + hostText(host) + "`"
}

func hostText(host string) string {
	host = noBackticks(oneLine(host))
	if r := []rune(host); len(r) > maxCodeHost {
		return "…" + string(r[len(r)-maxCodeHost:])
	}
	return host
}

// codeIn is a part of an app, "app/part".
func codeIn(app, part string) string { return codeUpTo(app+"/"+part, 2*maxCode) }

func codeUpTo(s string, n int) string { return "`" + noBackticks(shorten(s, n)) + "`" }

// noBackticks is s with an apostrophe for each backtick, and for each
// character that looks like one: where a summary is plain text (the CLI, the
// audit log), it would seem to end the name.
func noBackticks(s string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(backticks, r) {
			return '\''
		}
		return r
	}, s)
}

// codes is code of each name.
func codes(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = code(n)
	}
	return out
}

// fewNames is the first names, as code, and how many more there are.
func fewNames(names []string) string {
	if len(names) <= fewMax {
		return joinAnd(codes(names))
	}
	return fmt.Sprintf("%s and %d more", strings.Join(codes(names[:fewMax]), ", "), len(names)-fewMax)
}

// RiskRule judges a request to one *Service method made by actor a. An
// error means the request could not be judged (the store failed), not that
// it is refused: a request its method would refuse anyway (a body that does
// not parse, an unknown app) is not risky, since it does nothing. What is
// wrong in the request itself, so that it could never go through (a spec that
// Validate refuses, an image that isn't one or holds a password), the rule refuses with the
// method's own *ServiceError, which the gate answers with: nobody is asked
// about it, and no hold shows its text. So it does with an app's former name,
// which could become an app again before the method runs.
type RiskRule func(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error)

// unreadableSettingsHeld ends the summary of a request held because the
// organisation's settings can't be read.
const unreadableSettingsHeld = " (this organisation's settings can't be read, so every action is held for approval)"

// always makes a rule that holds every request of its method.
func always(summary string) RiskRule {
	return func(context.Context, *Service, Actor, HeldRequest) (Risk, error) {
		return Risk{Risky: true, Summary: summary}, nil
	}
}

// channelRule holds every request of a channel write whose body may carry
// the channel's URL, a secret: the "url" field is masked and hashed. An
// agent's new webhook is not held: CreateChannel refuses it whatever the
// person approves (an agent never mints a webhook secret), so it is not
// risky, as a request its method refuses anyway does nothing, and the
// agent hears the refusal at once instead of after an approval. The
// summary names the channel, and the service and host its new URL sends
// to: the URL is masked, and whoever approves must see where the
// organisation's messages would go. Every
// verdict names "url" secret, the not-risky one too: an organisation's
// agents.extra_risky may still hold the request, and its stored body must
// not carry the URL.
func channelRule(summary string) RiskRule {
	return func(_ context.Context, _ *Service, a Actor, req HeldRequest) (Risk, error) {
		if a.IsAgent() && req.Method == http.MethodPost && req.Path["name"] == "" {
			var body ChannelRequest
			if decodeBody(req, &body) && body.Service == notify.KindWebhook {
				return Risk{SecretFields: []string{"url"}}, nil
			}
		}
		sum, err := channelSummary(summary, req)
		if err != nil {
			return Risk{}, err
		}
		return Risk{Risky: true, Summary: sum, SecretFields: []string{"url"}}, nil
	}
}

// channelSummary is summary with what req, a channel write, would do: the
// channel's name, and for a URL the service and host it sends to, never
// more of it. A request its method would refuse for what is in it gets that
// refusal.
func channelSummary(summary string, req HeldRequest) (string, error) {
	name := req.Path["name"]
	if name == "" {
		var body ChannelRequest
		if err := readHeld(req, &body); err != nil {
			return "", err
		}
		if err := checkNewChannel(body); err != nil {
			return "", err
		}
		to, err := notify.Describe(body.URL)
		if err != nil {
			return "", serviceErr(KindInvalid, "%v", err)
		}
		return summary + " " + code(body.Name) + ", sending to " + codeTarget(to), nil
	}
	var body ChannelUpdate
	if err := readHeld(req, &body); err != nil {
		return "", err
	}
	if err := checkChannelUpdate(body); err != nil {
		return "", err
	}
	summary += " " + code(name)
	if body.Enabled != nil {
		summary += map[bool]string{true: ", turn it on", false: ", turn it off"}[*body.Enabled]
	}
	if body.Name != nil {
		summary += ", rename it to " + code(*body.Name)
	}
	if body.URL != nil {
		to, err := notify.Describe(*body.URL)
		if err != nil {
			return "", serviceErr(KindInvalid, "%v", err)
		}
		summary += ", sending to " + codeTarget(to)
	}
	return summary, nil
}

// notRisky is the rule of reads and of writes an agent may do on its own.
func notRisky(context.Context, *Service, Actor, HeldRequest) (Risk, error) { return Risk{}, nil }

// ruleIsNotRisky reports whether r is notRisky itself.
func ruleIsNotRisky(r RiskRule) bool {
	return reflect.ValueOf(r).Pointer() == reflect.ValueOf(RiskRule(notRisky)).Pointer()
}

// assessRisk judges req, a request to method made by a. The method's rule
// speaks first; an organisation's agents.extra_risky then makes the method
// risky when the rule did not. An unknown method is an error: nothing may
// pass unjudged.
func (s *Service) assessRisk(ctx context.Context, a Actor, method string, req HeldRequest) (Risk, error) {
	rule := RiskRules[method]
	if rule == nil {
		return Risk{}, fmt.Errorf("risk: no rule for %s", method)
	}
	r, err := rule(ctx, s, a, req)
	if err != nil || r.Risky || a.Org == "" {
		return r, err
	}
	snap, err := s.snapshot(ctx, a.Org)
	why := ""
	switch {
	case unreadable(err):
		why = unreadableSettingsHeld
	case err != nil:
		return Risk{}, err
	case slices.Contains(snap.AgentExtraRisky, method):
		why = " (this organisation holds this kind of action for approval)"
	}
	if why != "" {
		r.Risky = true
		if r.Summary == "" {
			r.Summary = method
			if names := pathNames(req); len(names) > 0 {
				r.Summary += " of " + strings.Join(codes(names), ", ")
			}
		}
		r.Summary += why
	}
	return r, nil
}

// checkExtraRisky refuses an agents.extra_risky save that names something
// that is not an API action, so a typo does not read as protection.
func checkExtraRisky(values map[string]json.RawMessage) error {
	raw, ok := values["agents.extra_risky"]
	if !ok {
		return nil
	}
	var names []string
	if json.Unmarshal(raw, &names) != nil {
		return nil // null resets it; a wrong shape is the registry's to refuse
	}
	for _, n := range names {
		if RiskRules[n] == nil {
			return serviceErr(KindInvalid, "agents.extra_risky: %q is not an API action (names look like RunJob or Deploy)", n)
		}
	}
	return nil
}

// decodeBody reads req's body into v as the handlers do (unknown fields
// refused); false when a handler would refuse it, so the call does nothing.
func decodeBody(req HeldRequest, v any) bool {
	return jsonin.Decode(req.Body, v) == nil
}

// readHeld is decodeBody for a rule that holds whatever it is asked: a body
// that doesn't parse is refused, as readJSON refuses it.
func readHeld(req HeldRequest, v any) error {
	if err := jsonin.Decode(req.Body, v); err != nil {
		return serviceErr(KindInvalid, "bad request body: %s", strings.TrimPrefix(err.Error(), "json: "))
	}
	return nil
}

// pathNames are the names in req's path, in their order.
func pathNames(req HeldRequest) []string {
	var out []string
	for _, m := range pathValueRe.FindAllStringSubmatch(req.Pattern, -1) {
		if v := req.Path[m[1]]; v != "" {
			out = append(out, v)
		}
	}
	return out
}

// dryRun reports the request's ?dry_run=true.
func dryRun(req HeldRequest) bool {
	v, err := strconv.ParseBool(req.Query.Get("dry_run"))
	return err == nil && v
}

// secretPaths are the JSON paths of the entries of m, under prefix, sorted.
func secretPaths(prefix string, m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, prefix+"."+k)
	}
	return out
}

// commandKey is what KnownCommand and RecordCommand key a command by: the
// SHA-256, as JSON, of the argv, the sorted secret names, the service it
// runs in and the env pairs (each name with the SHA-256 of its value). No
// two commands share a key by where their words split ("sh -c x" is not
// "sh -c x "); a known argv in another service, with a new secret or with
// another env value is a new command (it could print or send what it
// receives). The values are never kept, only their hashes.
func commandKey(service string, argv, secretNames []string, env map[string]string) string {
	names := slices.Compact(slices.Sorted(slices.Values(secretNames)))
	pairs := make([][2]string, 0, len(env))
	for _, k := range slices.Sorted(maps.Keys(env)) {
		h := sha256.Sum256([]byte(env[k]))
		pairs = append(pairs, [2]string{k, hex.EncodeToString(h[:])})
	}
	b, _ := json.Marshal([]any{argv, names, service, pairs})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// reqKey is the commandKey of a run request.
func reqKey(req RunRequest) string {
	return commandKey(req.Service, req.Command, req.Secrets, req.Env)
}

// refusedAnyway reports whether err is the call's own refusal (an unknown
// app, an invalid request), which means the call does nothing.
func refusedAnyway(err error) bool {
	var se *ServiceError
	var ref errRefused
	return errors.As(err, &se) || errors.As(err, &ref)
}

// ruleScope is the handle a risk rule judges a's request through: where a
// may do perm, the permission of the method held. A principal that may do
// it nowhere gets nil: the method refuses it whatever the rule says, so
// the rule finds nothing risky. A rule reads no more than a may reach, so
// whether a request is held never tells of an app outside a's scope.
func (s *Service) ruleScope(ctx context.Context, a Actor, perm authz.Permission) (*store.Scoped, error) {
	sc, err := s.scope(ctx, a, perm)
	var se *ServiceError
	if errors.As(err, &se) {
		return nil, nil
	}
	return sc, err
}

// ---- deploys ----

func deployRule(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
	var body DeployRequest
	if !decodeBody(req, &body) {
		return Risk{}, nil
	}
	app := req.Path["app"]
	if checkApp(app) != nil {
		return Risk{}, nil
	}
	sc, err := s.ruleScope(ctx, a, authz.Deploy)
	if sc == nil || err != nil {
		return Risk{}, err
	}
	// The name before the spec, as the method asks.
	fresh, err := s.checkNewApp(ctx, s.st, a, app, body.NewApp)
	if err != nil {
		return Risk{}, err
	}
	snap, err := s.snapshot(ctx, a.Org)
	if unreadable(err) {
		// The spec can't be made without them, nor what the organisation
		// holds told: held, as every action then is (assessRisk).
		return Risk{Risky: true, Summary: "deploy " + code(app) + unreadableSettingsHeld}, nil
	}
	if err != nil {
		return Risk{}, err
	}
	slug, err := s.orgSlug(ctx, a.Org)
	if err != nil {
		return Risk{}, err
	}
	sp, msg := deploySpec(snap, slug, app, body)
	if msg != "" {
		return Risk{}, serviceErr(KindInvalid, "%s", msg)
	}
	// Refused here, not only by the deploy: the hold's summary and the audit
	// log name the image. A stored spec that can't be opened lets no image
	// through for having been there.
	prev, _, err := replacedSpec(ctx, sc, app)
	if err != nil {
		return Risk{}, err
	}
	if msg, err := newImagesRefusal(ctx, sc, app, prev, sp, body.Images); err != nil {
		return Risk{}, err
	} else if msg != "" {
		return Risk{}, serviceErr(KindInvalid, "%s", msg)
	}
	r, err := s.deployRisk(ctx, a, app, "deploy", sp, body.Images)
	if err != nil || !fresh {
		return r, err
	}
	// Whoever approves it must see that it makes an app, and whose name that
	// was. Asking for one (new_app) is always held.
	r.Risky = r.Risky || body.NewApp
	was, err := s.whoseName(ctx, a, app)
	if err != nil {
		return Risk{}, err
	}
	head := "deploy " + code(app)
	makes := head + ": this makes a new app" + was
	if rest := strings.TrimPrefix(strings.TrimPrefix(r.Summary, head), ": "); rest != "" {
		makes += "; " + rest
	}
	r.Summary = makes
	return r, nil
}

func redeployRule(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
	if dryRun(req) {
		return Risk{}, nil // the plan only
	}
	var body RedeployRequest
	if !decodeBody(req, &body) {
		return Risk{}, nil
	}
	app := req.Path["app"]
	sc, err := s.ruleScope(ctx, a, authz.Deploy)
	if sc == nil || err != nil {
		return Risk{}, err
	}
	in, err := s.planRedeploy(ctx, sc, app, body.DeploymentID)
	if refusedAnyway(err) {
		return Risk{}, nil
	}
	if err != nil {
		return Risk{}, err
	}
	sp, err := spec.Parse(in.spec)
	if err != nil {
		return Risk{}, nil
	}
	return s.deployRisk(ctx, a, app, "redeploy", sp, in.images)
}

// deployRisk judges putting sp (the spec as sent, before the domain
// overrides) with the images sent live in app: risky when a service is removed, its
// image is not one running now, a volume or database is removed or changed
// (resourceChanges), a service's domain or exposed port changes, its access
// log starts keeping request paths, the set of secret names of a
// service changes, where one runs does (placementOf, nodeChange), a network's
// pinned address range does (subnetChanges), or one of the changes below.
// Its lines say what is lost first, each thing on one of its own, then what
// is new or changes, a few of each kind: an agent can add much, and must not
// push a loss out of sight with it.
// TargetGen is the app's current deployment.
func (s *Service) deployRisk(ctx context.Context, a Actor, app, verb string, sp *spec.App, sent map[string]string) (Risk, error) {
	if checkApp(app) != nil {
		return Risk{}, nil
	}
	sc, err := s.ruleScope(ctx, a, authz.Deploy)
	if sc == nil || err != nil {
		return Risk{}, err
	}
	pl, err := s.planDeploy(ctx, sc, app, sp)
	if err != nil {
		return Risk{}, err
	}
	if pl.next == nil {
		return Risk{}, serviceErr(KindInvalid, "%s", pl.refused)
	}
	// An agent's deploy of an app with routes waits for its person's
	// approval, who must be an operator: one no approval could let through
	// is refused at once, with the deploy's own reason.
	if a.IsAgent() {
		if err := s.judgeAgentRoutes(ctx, sc, a, app, pl.next); err != nil {
			return Risk{}, err
		}
	}
	deps, live, was, next := pl.deps, pl.live, pl.was, pl.next
	// The services that were there come before the ones that are added,
	// however an agent names those.
	var services, added []string
	for _, sn := range slices.Sorted(maps.Keys(next.Services)) {
		if _, ok := was[sn]; ok {
			services = append(services, sn)
		} else {
			added = append(added, sn)
		}
	}
	services = append(services, added...)
	isAdded := func(sn string) bool { return slices.Contains(added, sn) }

	// What is lost. A service the new spec drops stops, and its domain is
	// served no more: the ingress is rewritten on every deploy.
	var lost []string
	res := resourceChanges(pl.prev, next)
	if pl.unread {
		lost = append(lost, "its stored spec can't be read, so what this removes or changes can't be told (a volume, a database, a service, a route)")
	}
	lost = append(lost, slices.Concat(res.databases, res.volumes)...)
	gone := 0
	for _, sn := range slices.Sorted(maps.Keys(was)) {
		if _, ok := next.Services[sn]; ok {
			continue
		}
		gone++
		if d := domainOf(was[sn]); d != "" {
			lost = append(lost, fmt.Sprintf("service %s is removed and its domain %s goes", code(sn), codeHost(d)))
		} else {
			lost = append(lost, fmt.Sprintf("service %s is removed", code(sn)))
		}
	}
	lost = slices.Concat(lost, res.altered, res.backups)
	moves, err := s.nodeChange(ctx, sc, app, next)
	if err != nil {
		return Risk{}, err
	}
	lost = append(lost, moves...)
	// Who may reach the app: a list that cuts somebody off, a route taken
	// away or moved, is lost; one that opens, a route added, is new. Every
	// route the app keeps is named too: an app with routes is deployed only
	// with an operator's approval.
	access, routes := deployAccess(pl.prev, next, pl.served)
	closed, addedRoutes, opened := accessLines(access, routes)
	opened = slices.Concat(addedRoutes, fewLines(opened, "opening"), s.tailnetDNSRisk(ctx, pl.prev, next), keptRoutes(next, routes))

	// What is new or changes. Code that runs and data it reaches: a job
	// added or changed (it runs with its secrets, free of approval once
	// stored), a health command or a mount changed. A removed job is not a
	// change. An app that holds secrets: a changed env could repoint where
	// they go. Any app: a service moved to another network reaches other
	// services.
	// A secret a request that waits for approval would bring (a fill-in, say)
	// counts as one the app holds.
	secrets, err := s.appHoldsSecrets(ctx, sc, app, next, pl.prev)
	if err != nil {
		return Risk{}, err
	}
	if !secrets {
		if secrets, err = s.pendingSecret(ctx, sc, app); err != nil {
			return Risk{}, err
		}
	}
	// Whether the app held secrets before: a deploy that gives it its first
	// shows whoever approves it each service's whole env, as does one that
	// gives a service a secret it did not have.
	before, err := s.appHoldsSecrets(ctx, sc, app, pl.prev)
	if err != nil {
		return Risk{}, err
	}
	// The env an agent set that no person has seen meets the secrets here.
	seen, err := s.readEnvSeen(ctx, sc, app)
	if err != nil {
		return Risk{}, err
	}
	var unseen []string
	if secrets {
		unseen = seen.now(next, pl.ovr)
	}
	// Each variable is shown with its value (as it will be: an override wins
	// over the file); one unseen says so (unseenMention), and listed keeps
	// the names that a line said so of.
	vals := envValues(next, pl.ovr)
	listed := map[string]bool{}
	var gaining []string
	var images, addedImages, domains, ports, paths, names, envs, nets, places, modes, healths, mounts []string
	for _, sn := range services {
		svc, old := next.Services[sn], was[sn]
		img := sent[sn]
		if img == "" {
			img = svc.Image
		}
		if img != "" && img != live[sn] {
			if isAdded(sn) {
				addedImages = append(addedImages, fmt.Sprintf("service %s is added with the image %s", code(sn), codeTag(shownImage(img))))
			} else {
				images = append(images, fmt.Sprintf("%s image changes to %s", code(sn), otherImage(shownImage(live[sn]), shownImage(img))))
			}
		}
		if from, to := domainOf(old), domainOf(svc); from != "" && from != to {
			lost = append(lost, fmt.Sprintf("%s domain changes from %s to %s", code(sn), codeHost(from), hostOrNone(to)))
		} else if from != to {
			domains = append(domains, fmt.Sprintf("%s domain changes to %s", code(sn), codeHost(to)))
		}
		// The port a domain serves: another port of the same image can be a
		// debugger or an admin page. And an access log that starts keeping
		// request paths keeps what they carry (a token in a link).
		if !isAdded(sn) && portOf(svc) != portOf(old) {
			ports = append(ports, fmt.Sprintf("the exposed port of %s changes to %s", code(sn), portText(portOf(svc))))
		}
		if logsPaths(svc) && !logsPaths(old) {
			paths = append(paths, sn)
		}
		if !slices.Equal(specSecretNames(svc), specSecretNames(old)) {
			names = append(names, sn)
		}
		if gains := secretSources(next, sn); slices.ContainsFunc(gains, func(x string) bool {
			return !before || !slices.Contains(secretSources(pl.prev, sn), x)
		}) {
			gaining = append(gaining, fmt.Sprintf("%s gets a secret, and with it this env: %s", code(sn),
				envOfService(sn, svc, old, pl.ovr, vals, unseen, listed)))
		} else if secrets && !maps.Equal(svc.Env, old.Env) {
			envs = append(envs, fmt.Sprintf("the env of %s changes: %s", code(sn), changedEnv(sn, svc, old, pl.ovr, vals, unseen, listed)))
		}
		if netOf(svc) != netOf(old) {
			nets = append(nets, fmt.Sprintf("the network of %s changes to %s", code(sn), code(netOf(svc))))
		}
		// In any app, and for a service the stored spec does not name too:
		// it decides which host gets the app's networks, data and secrets.
		if placementOf(svc) != placementOf(old) {
			places = append(places, fmt.Sprintf("the placement of %s changes to %s", code(sn), placementOf(svc)))
		}
		// A service that existed is compared by the mode its spec gives
		// (updateMode), so a change from no update to the mode it already
		// had is no change; a new one, by what it sets.
		if (!isAdded(sn) && updateMode(svc) != updateMode(old)) || (isAdded(sn) && svc.Update != "") {
			modes = append(modes, sn)
		}
		if !slices.Equal(healthCmd(svc), healthCmd(old)) {
			healths = append(healths, sn)
		}
		if !maps.Equal(svc.Mounts, old.Mounts) {
			mounts = append(mounts, sn)
		}
	}
	var jobs, addedJobs []string
	for _, jn := range slices.Sorted(maps.Keys(next.Jobs)) {
		if _, ok := pl.jobs[jn]; !ok {
			addedJobs = append(addedJobs, fmt.Sprintf("job %s is added", code(jn)))
		} else if c := jobChange(next.Jobs[jn], pl.jobs[jn], jn); c != "" {
			jobs = append(jobs, c)
		}
	}
	lost = append(lost, closed...)
	changed := slices.Concat(opened,
		fewLines(images, "changed image"), fewLines(addedImages, "added service"), fewLines(domains, "new domain"),
		fewLines(ports, "changed port"), ofFew("the access log of %s starts keeping request paths", paths),
		ofFew("the secret names of %s change", names), gaining, envs, unseenLine(unseen, vals, listed), unknownSeenLine(seen, unseen), ofFew("the mounts of %s change", mounts),
		ofFew("the health command of %s changes", healths), fewLines(jobs, "changed job"), fewLines(addedJobs, "added job"),
		fewLines(nets, "changed network"), fewLines(places, "changed placement"), ofFew("the update mode of %s changes", modes),
		// All of them: any one could cut the box off.
		subnetChanges(pl.prev, next))

	r := Risk{Risky: len(lost)+len(changed) > 0}
	if len(deps) > 0 {
		r.TargetGen = deps[0].ID
	}
	if !r.Risky {
		r.Summary = fmt.Sprintf("%s %s: nothing removed, and no new image, domain, exposed port, access log of paths, secret, job, job schedule, health command, update mode, mount, network, placement, node, volume, database, backup policy, address range, list of who may reach a service, route or (with secrets) env", verb, code(app))
		return r, nil
	}
	summary := verb + " " + code(app)
	var counts []string
	for _, c := range []struct {
		n    int
		what string
	}{{len(res.databases), "database"}, {len(res.volumes), "volume"}, {gone, "service"}} {
		if c.n > 0 {
			counts = append(counts, plural(c.n, c.what))
		}
	}
	if counts != nil {
		summary += ", which takes away " + joinAnd(counts)
	}
	return Risk{Risky: true, Summary: summary, Lines: append(lost, changed...), TargetGen: r.TargetGen}, nil
}

// fewLines is the first lines, and one that says how many more there are of
// what: an agent can make many.
func fewLines(lines []string, what string) []string {
	if len(lines) <= fewMax {
		return lines
	}
	return append(slices.Clone(lines[:fewMax]), "and "+plural(len(lines)-fewMax, "more "+what))
}

// ofFew is one line about names, format with a few of them; none without.
func ofFew(format string, names []string) []string {
	if len(names) == 0 {
		return nil
	}
	return []string{fmt.Sprintf(format, fewNames(names))}
}

// codeTag is codeImage without the digest of an image whose tag says which it
// is: the approval's list of images has all of it.
func codeTag(image string) string {
	name, _, pinned := strings.Cut(image, "@")
	if pinned && strings.Contains(name[strings.LastIndex(name, "/")+1:], ":") {
		image = name
	}
	return codeImage(image)
}

// otherImage is image, which takes the place of was.
func otherImage(was, image string) string {
	if t := codeTag(image); t != codeTag(was) || t == codeImage(image) {
		return t
	}
	return "another one with the same tag, " + codeTag(image)
}

// deployPlan is what judging a deploy of a spec reads of app: its
// deployments, the images running now, the services of the spec stored
// last (with the domain overrides) and the ones the new spec would have.
// next is nil when the spec cannot take the overrides, and refused then why
// not, as the deploy says it.
type deployPlan struct {
	deps []store.Deployment
	live map[string]string
	was  map[string]spec.Service
	jobs map[string]spec.Job // the jobs of the spec stored last
	prev *spec.App           // the spec stored last, nil for a new app
	// unread says that the spec stored last can't be read: was, jobs and prev
	// are then empty, and what the deploy changes can't be told.
	unread bool
	// served says that prev is as it was served, with the overrides: false
	// when they can't be applied to it (an access override that can't be
	// read), so what was served can't be told.
	served bool
	next   *spec.App
	ovr    []store.Override // the app's overrides now

	refused string
}

func (s *Service) planDeploy(ctx context.Context, sc *store.Scoped, app string, sp *spec.App) (deployPlan, error) {
	var pl deployPlan
	var err error
	if pl.deps, err = sc.Deployments(ctx, app); err != nil {
		return pl, err
	}
	if pl.live, err = liveImages(ctx, sc, app, pl.deps); err != nil {
		return pl, err
	}
	ovr, err := sc.Overrides(ctx, app)
	if err != nil {
		return pl, err
	}
	prev, unread, err := replacedSpec(ctx, sc, app)
	if err != nil {
		return pl, err
	}
	pl.unread = unread
	next, err := effectiveApp(sp, ovr)
	if err != nil {
		pl.refused = err.Error()
		return pl, nil
	}
	pl.next, pl.ovr = next, ovr
	pl.served = prev != nil || !unread
	if prev != nil {
		if eff, err := effectiveApp(prev, ovr); err == nil {
			prev = eff
		} else {
			pl.served = false
		}
		pl.was = prev.Services
		pl.jobs = prev.Jobs
		pl.prev = prev
	}
	return pl, nil
}

// HoldImage is one service's image in a held deploy: the reference running
// now and the one the request would deploy. Change is "changed", "added"
// (nothing runs now), "removed" (the new spec drops the service) or "same".
type HoldImage struct {
	Service, Old, New, Change string
}

// deployImages lists, per service, the image running now and the one the
// deploy would put, by the same live images and image-or-spec rule as
// deployRisk.
func deployImages(pl deployPlan, images map[string]string) []HoldImage {
	names := map[string]bool{}
	for sn := range pl.live {
		names[sn] = true
	}
	for sn := range pl.next.Services {
		names[sn] = true
	}
	var out []HoldImage
	for _, sn := range slices.Sorted(maps.Keys(names)) {
		h := HoldImage{Service: sn, Old: pl.live[sn]}
		svc, in := pl.next.Services[sn]
		if in {
			if h.New = images[sn]; h.New == "" {
				h.New = svc.Image
			}
		}
		switch {
		case !in:
			h.Change = "removed"
		case h.New == "" && h.Old == "":
			continue // a service without an image
		case h.Old == "":
			h.Change = "added"
		case h.New == "" || h.New == h.Old:
			h.New, h.Change = h.Old, "same"
		default:
			h.Change = "changed"
		}
		out = append(out, h)
	}
	return out
}

// jobChange says how job j (named jn) differs from the stored one in what
// it runs or receives, or when, by names only but for its new schedule; ""
// when it does not.
func jobChange(j, old spec.Job, jn string) string {
	var what []string
	if j.Service != old.Service {
		what = append(what, "service")
	}
	if !slices.Equal(j.Command, old.Command) {
		what = append(what, "command")
	}
	if !slices.Equal(specSecretNames(spec.Service{Secrets: j.Secrets}), specSecretNames(spec.Service{Secrets: old.Secrets})) {
		what = append(what, "secrets")
	}
	if !maps.Equal(j.Env, old.Env) {
		what = append(what, "env")
	}
	// When and how often it runs, with its secrets, after the agent's grant
	// is gone too.
	if j.Schedule != old.Schedule {
		what = append(what, "schedule to "+code(j.Schedule))
	}
	if j.Timezone != old.Timezone {
		what = append(what, "timezone")
	}
	if j.Timeout != old.Timeout {
		what = append(what, "timeout")
	}
	if j.Concurrency != old.Concurrency {
		what = append(what, "concurrency")
	}
	if j.StartingDeadline != old.StartingDeadline {
		what = append(what, "starting deadline")
	}
	if len(what) == 0 {
		return ""
	}
	return fmt.Sprintf("job %s changes (%s)", code(jn), strings.Join(what, ", "))
}

// portOf is the port s exposes, 0 for none; logsPaths whether its access log
// keeps request paths.
func portOf(s spec.Service) int {
	if s.Expose == nil {
		return 0
	}
	return s.Expose.Port
}

func logsPaths(s spec.Service) bool { return s.Expose != nil && s.Expose.LogPaths }

func portText(p int) string {
	if p == 0 {
		return "none"
	}
	return code(strconv.Itoa(p))
}

// updateMode is how the spec has s replaced: its update, or with none,
// start-first when it has a health check and stop-first otherwise (the
// agent may still go stop-first, for a host port or a resource).
func updateMode(s spec.Service) string {
	switch {
	case s.Update != "":
		return s.Update
	case s.Health != nil:
		return "start-first"
	}
	return "stop-first"
}

// resourceLoss is what a deploy does to the volumes and databases an app has,
// a line for each: those it removes (or makes the other kind), those whose owner or version it changes,
// and those whose backups it turns off or (after them) whose policy it
// changes.
type resourceLoss struct {
	databases, volumes, altered, backups []string
}

// resourceChanges says what next does to the volumes and databases of prev
// (nil for a new app). A volume's size is a figure nothing enforces, so it is
// no change, and a new one is none.
func resourceChanges(prev, next *spec.App) resourceLoss {
	var out resourceLoss
	if prev == nil {
		return out
	}
	var policies []string
	for _, rn := range slices.Sorted(maps.Keys(prev.Resources)) {
		old := prev.Resources[rn]
		r, ok := next.Resources[rn]
		switch {
		case !ok && old.Postgres != "":
			out.databases = append(out.databases, fmt.Sprintf("database %s is removed", code(rn)))
			continue
		case !ok:
			out.volumes = append(out.volumes, fmt.Sprintf("volume %s is removed", code(rn)))
			continue
		case old.Postgres != "" && r.Postgres == "":
			out.databases = append(out.databases, fmt.Sprintf("database %s is removed: a volume takes its name", code(rn)))
			continue
		case old.Postgres == "" && r.Postgres != "":
			out.volumes = append(out.volumes, fmt.Sprintf("volume %s is removed: a database takes its name", code(rn)))
			continue
		}
		if r.Postgres != old.Postgres {
			out.altered = append(out.altered, fmt.Sprintf("the postgres version of %s changes", code(rn)))
		}
		if r.Volume != nil && old.Volume != nil && r.Volume.Owner != old.Volume.Owner {
			out.altered = append(out.altered, fmt.Sprintf("the volume of %s changes", code(rn)))
		}
		switch {
		case r.Backup != nil && r.Backup.Off && (old.Backup == nil || !old.Backup.Off):
			out.backups = append(out.backups, fmt.Sprintf("the backups of %s are turned off", code(rn)))
		case (r.Backup == nil) != (old.Backup == nil) || (r.Backup != nil && *r.Backup != *old.Backup):
			policies = append(policies, fmt.Sprintf("the backup policy of %s changes", code(rn)))
		}
	}
	out.backups = append(out.backups, policies...)
	return out
}

// subnetChanges says which address ranges next's networks pin that prev's
// (nil for a new app) do not, and which they no longer pin. A network's
// range takes its route on the node's host, so any range could cut the box
// off from it, and a changed one recreates the network. A network a spec
// does not name is compared as an empty one: the default network exists
// in every app without being named. A change on a network the app has
// (prev's, or the default one of an app that exists) ends with
// remakesNetwork: the node makes it again. A new network's pin does not.
func subnetChanges(prev, next *spec.App) []string {
	var was map[string]spec.Network
	if prev != nil {
		was = prev.Networks
	}
	names := map[string]bool{}
	for n := range was {
		names[n] = true
	}
	for n := range next.Networks {
		names[n] = true
	}
	var out []string
	for _, n := range slices.Sorted(maps.Keys(names)) {
		old, now := was[n], next.Networks[n]
		_, had := was[n]
		remakes := ""
		if prev != nil && (had || n == resolve.DefaultNetwork) {
			remakes = ": " + remakesNetwork
		}
		for _, p := range [][2]string{{old.IPv4Subnet, now.IPv4Subnet}, {old.IPv6Subnet, now.IPv6Subnet}} {
			switch {
			case p[0] == p[1]:
			case p[1] == "":
				out = append(out, fmt.Sprintf("network %s no longer pins %s", code(n), rangeText(p[0]))+remakes)
			default:
				out = append(out, fmt.Sprintf("network %s pins %s", code(n), rangeText(p[1]))+remakes)
			}
		}
	}
	return out
}

// remakesNetwork ends a pin's change on a network the app has: the node
// makes the network again (runtime/docker's networkMatches).
const remakesNetwork = "the node makes this network again, which stops and starts the app's containers on it once"

// rangeText is a pinned range as Docker would make it, with its host bits
// cleared. One that does not parse is said in our own words: nothing has
// checked it yet, so it may be any text.
func rangeText(s string) string {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return "an address range that is not one"
	}
	return "the address range " + p.Masked().String()
}

func healthCmd(s spec.Service) []string {
	if s.Health == nil {
		return nil
	}
	return s.Health.Cmd
}

func domainOf(s spec.Service) string {
	if s.Expose == nil {
		return ""
	}
	return s.Expose.Domain
}

func hostOrNone(s string) string {
	if s == "" {
		return "none"
	}
	return codeHost(s)
}

// placementOf is where the spec has s run, "any node" when it does not say.
// Nothing has checked its values yet, so they may be any text.
func placementOf(s spec.Service) string {
	var out []string
	for _, v := range [][2]string{{"node", s.Placement.Node}, {"arch", s.Placement.Arch}, {"location", s.Placement.Location}} {
		if v[1] != "" {
			out = append(out, v[0]+" "+code(v[1]))
		}
	}
	if len(s.Placement.Needs) > 0 {
		out = append(out, "needs "+fewNames(s.Placement.Needs))
	}
	if out == nil {
		return "any node"
	}
	return strings.Join(out, ", ")
}

// nodeChange says that a deploy of next would put app on another node than
// the one it runs on (nothing otherwise, nor for an app that runs nowhere):
// the spec may say what it said, and the nodes not be what they were. It is
// judged as the deploy chooses, from the organisation's nodes as they are
// now. A deploy no node fits is refused anyway.
func (s *Service) nodeChange(ctx context.Context, sc *store.Scoped, app string, next *spec.App) ([]string, error) {
	// Where it runs: the fragment its routes keep on the ingress node alone
	// places nothing.
	current, err := placedNodeIDs(ctx, sc, app)
	if err != nil || len(current) == 0 {
		return nil, err
	}
	nodes, err := s.st.Nodes(ctx, sc.Org())
	if err != nil {
		return nil, err
	}
	chosen, err := resolve.ServiceNodes(next, nodes, current)
	if err != nil {
		return nil, nil
	}
	has := func(ns []store.Node, id string) int {
		return slices.IndexFunc(ns, func(n store.Node) bool { return n.ID == id })
	}
	var from, to []string
	for _, id := range current {
		if has(chosen, id) >= 0 {
			continue
		}
		if i := has(nodes, id); i >= 0 {
			from = append(from, "node "+code(nodes[i].Name))
		} else {
			from = append(from, "a node that is no longer the organisation's")
		}
	}
	if len(from) == 0 {
		return nil, nil
	}
	for _, n := range chosen {
		to = append(to, code(n.Name))
	}
	return []string{fmt.Sprintf("the app moves from %s to %s", strings.Join(from, ", "), strings.Join(to, ", "))}, nil
}

// netOf is the network a service is on, "default" when the spec names none.
func netOf(s spec.Service) string {
	if s.Network == "" {
		return "default"
	}
	return s.Network
}

// appHoldsSecrets reports whether app holds secrets: any in the vault, or
// any a service or job of the given specs (nil ones skipped), the stored
// spec too when none is given, names or reaches (specHoldsSecrets). A
// failed read is an error, so a rule that asks never takes an app for
// secretless when it cannot tell. It reads through sc, the rule's handle,
// or the transaction's when a write judges again (envNeedsHold).
func (s *Service) appHoldsSecrets(ctx context.Context, sc *store.Scoped, app string, specs ...*spec.App) (bool, error) {
	ms, err := s.vault.List(ctx, sc, app)
	if errors.Is(err, store.ErrOutOfScope) {
		return false, nil // the method refuses an app outside sc
	}
	if err != nil {
		return false, err
	}
	if len(ms) > 0 {
		return true, nil
	}
	if len(specs) == 0 {
		prev, err := storedApp(ctx, sc, app)
		if err != nil {
			return false, err
		}
		specs = []*spec.App{prev}
	}
	return slices.ContainsFunc(specs, specHoldsSecrets), nil
}

// specHoldsSecrets reports whether sp (nil for none) gives its containers a
// secret: a service's or a job's secrets, an env value that names one, or a
// database, whose password SheerGlass makes at the first deploy and whose
// url output is secret (the vault has no row for it before then).
func specHoldsSecrets(sp *spec.App) bool {
	if sp == nil {
		return false
	}
	for _, r := range sp.Resources {
		if r.Postgres != "" {
			return true
		}
	}
	return len(secretRefs(sp)) > 0
}

// envNeedsHold reports whether an agent's env change of app, to value ("" for
// a reset), waits for approval: app holds secrets (appHoldsSecrets), a
// request that waits for approval, or is approved and not yet used, would
// bring it one (pendingSecret), or value names a secret. The rule asks it
// with its own handle; SetEnv and ResetEnv ask it again in the transaction
// that writes, so that a secret that came meanwhile is seen. It never
// answers false when it cannot tell.
func (s *Service) envNeedsHold(ctx context.Context, sc *store.Scoped, app, value string) (bool, error) {
	// Any form the resolver expands (refRe), and more: a resource's output
	// may be its password.
	if strings.Contains(value, "${secrets.") || strings.Contains(value, "${resources.") {
		return true, nil
	}
	if held, err := s.appHoldsSecrets(ctx, sc, app); err != nil || held {
		return held, err
	}
	return s.pendingSecret(ctx, sc, app)
}

// pendingSecret reports whether an agent's request that waits for approval,
// or is approved and not yet used, would bring app a secret once it runs: a
// secret set, copied or asked to be filled in, or a deploy of a spec that
// holds secrets (specHoldsSecrets). A redeploy brings none: it deploys the
// stored spec, which appHoldsSecrets reads, with the secrets there are. A hold
// whose request cannot be read counts, unless its app id is another app's
// (a hold on an app not made yet has none).
func (s *Service) pendingSecret(ctx context.Context, sc *store.Scoped, app string) (bool, error) {
	hs, err := sc.Holds(ctx, "", "pending", "approved")
	if err != nil {
		return false, err
	}
	id, err := readAppID(ctx, sc, app)
	if err != nil {
		return false, err
	}
	now := s.now()
	for _, h := range hs {
		if !holdWaits(h, now) {
			continue
		}
		var doc struct {
			Path map[string]string `json:"path"`
			Body json.RawMessage   `json:"body"`
		}
		if json.Unmarshal(h.MaskedRequest, &doc) != nil {
			// Unreadable: it counts, unless its app id says it is another app's.
			if h.AppID != "" && h.AppID != id {
				continue
			}
			return true, nil
		}
		if doc.Path["app"] != app && (id == "" || h.AppID != id) {
			continue
		}
		switch h.Method {
		case "SetSecret", "MakeApp", fillMethod:
			return true, nil
		case "Deploy":
			var body DeployRequest
			if json.Unmarshal(doc.Body, &body) != nil {
				return true, nil
			}
			sp, err := spec.Parse([]byte(body.Spec))
			if err != nil || specHoldsSecrets(sp) {
				return true, nil
			}
		}
	}
	return false, nil
}

// secretSources are what gives service sn of sp (nil for none) a secret:
// its secrets, the secrets and resources its env names, and the secrets of
// its jobs. Sorted.
func secretSources(sp *spec.App, sn string) []string {
	if sp == nil {
		return nil
	}
	svc, ok := sp.Services[sn]
	if !ok {
		return nil
	}
	var out []string
	out = append(out, svc.Secrets...)
	for _, v := range svc.Env {
		for _, m := range secretRefRe.FindAllStringSubmatch(v, -1) {
			out = append(out, m[1])
		}
		if strings.Contains(v, "${resources.") {
			out = append(out, "${resources}")
		}
	}
	for _, j := range sp.Jobs {
		if j.Service == sn {
			out = append(out, j.Secrets...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// envOfService lists every env variable of service sn, from its file entries
// (svc, old as the stored spec had it) and the overrides, each named whole with
// its value (vals), and what changes: new or changed in the file, an override
// that wins, and set by an agent and seen by no person (unseen,
// unseenMention). The unseen names it says so of go into listed.
func envOfService(sn string, svc, old spec.Service, ovr []store.Override, vals map[string]string, unseen []string, listed map[string]bool) string {
	notes := map[string]string{}
	for k, v := range svc.Env {
		n := sn + "." + k
		switch was, ok := old.Env[k]; {
		case !ok:
			notes[n] = " (new)"
		case was != v:
			notes[n] = " (changes)"
		default:
			notes[n] = ""
		}
	}
	for _, o := range ovr {
		if osn, k, ok := strings.Cut(o.Path, ".env."); ok && osn == sn {
			n := sn + "." + k
			if _, inFile := notes[n]; inFile {
				notes[n] = " (an override set on the Env page wins over the file)"
			} else {
				notes[n] = " (set on the Env page)"
			}
		}
	}
	if len(notes) == 0 {
		return "none"
	}
	var out []string
	for _, n := range slices.Sorted(maps.Keys(notes)) {
		if slices.Contains(unseen, n) {
			listed[n] = true
			out = append(out, unseenMention(n, vals[n])+notes[n])
		} else {
			out = append(out, seenMention(n, vals[n])+notes[n])
		}
	}
	return strings.Join(out, ", ")
}

// changedEnv names, whole and with its value, each file entry of service sn
// that svc adds, changes or drops against old. Where an override wins over
// the entry it says so, with the override's value; an unseen one
// (unseenMention) goes into listed.
func changedEnv(sn string, svc, old spec.Service, ovr []store.Override, vals map[string]string, unseen []string, listed map[string]bool) string {
	var out []string
	say := func(n, line string) string {
		if _, over := overrideValue(ovr, n); !over {
			return line
		}
		line += "; the override wins: "
		if slices.Contains(unseen, n) {
			listed[n] = true
			return line + unseenMention(n, vals[n])
		}
		return line + seenMention(n, vals[n])
	}
	for _, k := range slices.Sorted(maps.Keys(svc.Env)) {
		n := sn + "." + k
		if was, ok := old.Env[k]; !ok || was != svc.Env[k] {
			out = append(out, say(n, seenMention(n, svc.Env[k])))
		}
	}
	for _, k := range slices.Sorted(maps.Keys(old.Env)) {
		if _, ok := svc.Env[k]; !ok {
			n := sn + "." + k
			out = append(out, say(n, codeVar(n)+" (removed)"))
		}
	}
	return strings.Join(out, ", ")
}

// unknownSeenLine says why every variable counts as unseen, when it does
// (envSeen.unknown) and one goes out beside the app's secrets.
func unknownSeenLine(seen envSeen, unseen []string) []string {
	if !seen.unknown || len(unseen) == 0 {
		return nil
	}
	return []string{"every env value counts as unseen: " + unseenUnknownWhy}
}

// unseenLine names, every one with its value, the unseen variables no other
// line said were unseen.
func unseenLine(unseen []string, vals map[string]string, listed map[string]bool) []string {
	var out []string
	for _, n := range unseen {
		if !listed[n] {
			out = append(out, unseenMention(n, vals[n]))
		}
	}
	if len(out) == 0 {
		return nil
	}
	return []string{"env an agent set that no person has seen goes out beside the app's secrets: " + strings.Join(out, ", ")}
}

// resetShows says what a reset of app's override name leaves: the spec
// file's value it returns to (unseenMention when no person has seen it), or
// that the variable goes.
func (s *Service) resetShows(ctx context.Context, sc *store.Scoped, app, name string) (string, error) {
	sp, err := storedApp(ctx, sc, app)
	if err != nil {
		return "", err
	}
	v, ok := fileValue(sp, name)
	if !ok {
		return "; the variable goes: the spec file has none", nil
	}
	seen, err := s.readEnvSeen(ctx, sc, app)
	if err != nil {
		return "", err
	}
	if seen.file[name] {
		return "; it returns to the spec file's " + unseenMention(name, v), nil
	}
	return "; it returns to the spec file's " + seenMention(name, v), nil
}

// envRule holds setting or resetting an env override of an app that holds
// secrets, or would once a request that waits for approval runs, and a
// value that names a secret (envNeedsHold): an env value could repoint the
// app's outbound URL so that it sends them elsewhere. The summary names the
// variable, never its value. The write judges again in its transaction.
func envRule(verb string) RiskRule {
	return func(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
		app, name := req.Path["app"], req.Path["name"]
		if checkApp(app) != nil {
			return Risk{}, nil
		}
		if _, _, err := envName(name); err != nil {
			return Risk{}, err
		}
		var body ValueRequest
		if req.Method == http.MethodPut && !decodeBody(req, &body) {
			return Risk{}, nil // the handler refuses it
		}
		if err := checkEnvValue(name, body.Value); err != nil {
			return Risk{}, err
		}
		sc, err := s.ruleScope(ctx, a, authz.EnvWrite)
		if sc == nil || err != nil {
			return Risk{}, err
		}
		held, err := s.envNeedsHold(ctx, sc, app, body.Value)
		if err != nil || !held {
			return Risk{}, err
		}
		summary := fmt.Sprintf("%s the env variable %s of %s, an app that holds secrets", verb, code(name), code(app))
		if req.Method == http.MethodDelete {
			back, err := s.resetShows(ctx, sc, app, name)
			if err != nil {
				return Risk{}, err
			}
			summary += back
		}
		return Risk{Risky: true, Summary: summary}, nil
	}
}

// specSecretNames are a service's secret names, sorted and without repeats.
func specSecretNames(s spec.Service) []string {
	return slices.Compact(slices.Sorted(slices.Values(s.Secrets)))
}

// ---- runs ----

// startRunRule holds a run with an image of its own, of a command the person
// has not run in the app before (RecordCommand, by StartRun), or with an env
// the agent sets: a value can carry code (NODE_OPTIONS, BASH_ENV) or point
// the service's secrets elsewhere, so each such run is held, whatever ran
// before. The values are the agent's own, never a secret's: the summary
// names each variable with its value, as code, and the request shown to the
// approver holds them whole (no secret fields). Secrets are named, never
// valued.
func startRunRule(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
	var body RunRequest
	if !decodeBody(req, &body) {
		return Risk{}, nil
	}
	// Refused here, not only by the run: the hold's summary and the audit log
	// name the image.
	if err := checkRunImage(body.Image); err != nil {
		return Risk{}, err
	}
	if len(body.Command) == 0 {
		return Risk{}, nil
	}
	app := req.Path["app"]
	if err := checkApp(app); err != nil {
		return Risk{}, err
	}
	if err := checkRunForm(body.Image); err != nil {
		return Risk{}, err
	}
	sc, err := s.ruleScope(ctx, a, authz.Deploy)
	if sc == nil || err != nil {
		return Risk{}, err
	}
	sp, err := storedApp(ctx, sc, app)
	if err != nil {
		return Risk{}, err
	}
	if sp == nil {
		return Risk{}, s.noSpec(ctx, sc, app)
	}
	if _, err := checkRun(app, sp, body); err != nil {
		return Risk{}, err
	}
	var r Risk
	target := codeIn(app, body.Service)
	if body.Image != "" || len(body.Env) > 0 {
		// An approval covers this run, with these values: one with env is
		// never a known command.
		r.Risky, r.Summary = true, runSetSummary(app, body, shownEnvValue, envShownNote)
		return r, nil
	}
	with := runEnvText(body, shownEnvValue, envShownNote)
	known := false
	if a.Account != "" {
		if known, err = sc.KnownCommand(ctx, a.Account, app, reqKey(body)); err != nil {
			return Risk{}, err
		}
	}
	if known {
		r.Summary = fmt.Sprintf("run a command in %s that has run before", target)
		return r, nil
	}
	r.Risky, r.Summary = true, fmt.Sprintf("run a command in %s that has not run before%s", target, with)
	return r, nil
}

// runEnvText is what a run sets beside its command, for its summary: each env
// variable the agent set with its value, and the secrets it asks for by name,
// all as code ("" for none). A value too long for the line is cut there; the
// request shown with the summary holds it whole.
func runEnvText(body RunRequest, value func(name, v string) string, note string) string {
	var parts []string
	if len(body.Env) > 0 {
		var vars []string
		for _, k := range slices.Sorted(maps.Keys(body.Env)) {
			vars = append(vars, code(k)+" = "+value(k, body.Env[k]))
		}
		parts = append(parts, "the env the agent set: "+strings.Join(vars, ", ")+" ("+note+")")
	}
	if names := slices.Compact(slices.Sorted(slices.Values(body.Secrets))); len(names) > 0 {
		var cs []string
		for _, n := range names {
			cs = append(cs, code(n))
		}
		parts = append(parts, "the secrets "+strings.Join(cs, ", "))
	}
	if parts == nil {
		return ""
	}
	return ", with " + strings.Join(parts, "; and ")
}

// runSetSummary is the summary of a run whose image or env the agent set,
// which is always held: value words each env value, and note says how.
func runSetSummary(app string, body RunRequest, value func(name, v string) string, note string) string {
	target, with := codeIn(app, body.Service), runEnvText(body, value, note)
	if body.Image != "" {
		return fmt.Sprintf("run a command in %s with the image %s%s", target, codeImage(body.Image), with)
	}
	return fmt.Sprintf("run a command in %s%s", target, with)
}

// An env value as the person who decides reads it: as code, cut to the
// line; the request shown beside it holds it whole.
func shownEnvValue(_, v string) string { return codeUpTo(v, maxCodeImage) }

const envShownNote = "each value whole in the request"

// hashRunEnv is what the audit log's fingerprint of a run's env value is of.
const hashRunEnv = "audit-run-env"

// auditedSummary is h's summary as the audit log keeps it. The env values of
// a run that the person deciding reads in it are, there, each a keyed
// fingerprint, bound to the organisation, the app and the variable's name:
// whoever reads the log (a viewer too) reads no value, and can tell only
// whether two runs set the same one.
func (s *Service) auditedSummary(ctx context.Context, h store.ApprovalHold) (string, error) {
	if h.Method == "DBQuery" {
		return s.auditedQuery(ctx, h)
	}
	if h.Method != "StartRun" {
		return h.Summary, nil
	}
	var doc struct {
		Path map[string]string `json:"path"`
		Body json.RawMessage   `json:"body"`
	}
	var body RunRequest
	if json.Unmarshal(h.MaskedRequest, &doc) != nil || json.Unmarshal(doc.Body, &body) != nil {
		return "run a command (what it sets is not kept here)", nil
	}
	if len(body.Env) == 0 {
		return h.Summary, nil
	}
	k, err := s.st.HashKey(ctx)
	if err != nil {
		return "", err
	}
	fp := func(name, v string) string {
		b, _ := json.Marshal([]string{h.OrgID, h.AppID, doc.Path["app"], name, v})
		sum := k.Hash(hashRunEnv, string(b))
		return "fingerprint " + code(sum[strings.LastIndexByte(sum, '.')+1:][:16])
	}
	return holdSummary(Risk{Summary: runSetSummary(doc.Path["app"], body, fp, "each value as a keyed fingerprint; the value is not kept")}), nil
}

// auditedQuery is an agent's held query as the audit log keeps it: the SQL's
// keyed fingerprint, the one db.query will hold, in place of the SQL.
func (s *Service) auditedQuery(ctx context.Context, h store.ApprovalHold) (string, error) {
	var doc struct {
		Path map[string]string `json:"path"`
		Body json.RawMessage   `json:"body"`
	}
	var body DBQueryRequest
	if json.Unmarshal(h.MaskedRequest, &doc) != nil || json.Unmarshal(doc.Body, &body) != nil {
		return "run SQL (its text is not kept here)", nil
	}
	fp, err := s.sqlFingerprint(ctx, h.OrgID, h.AppID, body.SQL)
	if err != nil {
		return "", err
	}
	// How it runs is what the rule said when it held the request, told
	// from the words before the SQL, which its text can't change.
	reader := !body.Write && strings.HasPrefix(h.Summary, readerSummaryStart)
	return holdSummary(Risk{Summary: querySummary(doc.Path["app"], body, reader, "fingerprint "+code(fp[strings.LastIndexByte(fp, '.')+1:][:16])+" (the SQL is not kept)")}), nil
}

// ---- imports, secrets, tokens, settings ----

func importRule(_ context.Context, _ *Service, _ Actor, req HeldRequest) (Risk, error) {
	var body ImportRequest
	if !decodeBody(req, &body) || !body.Replace {
		return Risk{}, nil
	}
	if err := checkImport(body); err != nil {
		return Risk{}, err
	}
	if body.FromBackup != "" {
		return Risk{Risky: true, Summary: fmt.Sprintf("restore %s from backup target %s, replacing what it holds", codeIn(req.Path["app"], req.Path["resource"]), code(body.FromBackup))}, nil
	}
	return Risk{Risky: true, Summary: fmt.Sprintf("import into %s, replacing what it holds", codeIn(req.Path["app"], req.Path["resource"]))}, nil
}

// setSecretRule holds the secrets of the platform itself (the tunnel token,
// backup passwords), any copy of another secret ({"from":...}: pipes.go),
// and a new value for a secret the app already holds or its spec names: a
// secret can be a destination (a database URL, a mail host, a webhook), so
// a new value could send the app's other secrets elsewhere, as an env value
// could (envRule). A first value of a secret nothing names yet stays free.
// The value is a secret field.
func setSecretRule(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
	app, name := req.Path["app"], req.Path["name"]
	if err := secretValueRefusal(req, app == backup.PlatformApp); err != nil {
		return Risk{}, err
	}
	r := secretWriteRule(req, code(app), app == backup.PlatformApp,
		"set the secret "+code(name)+" of the platform itself")
	if app == backup.PlatformApp || checkApp(app) != nil || checkSecretName(name) != nil {
		return r, nil
	}
	var body SecretValueRequest
	newApp := decodeBody(req, &body) && body.NewApp
	if err := s.oldName(ctx, s.st, a, app); newApp && IsOldName(err) {
		// A second app under another's former name, as a deploy's new_app:
		// whoever approves it must see whose name it was.
		was, err := s.whoseName(ctx, a, app)
		if err != nil {
			return r, err
		}
		if !r.Risky {
			r.Risky, r.Summary = true, "set the secret "+code(name)+" of "+code(app)
		}
		r.Summary += ": this makes a new app" + was
		return r, nil
	} else if err != nil {
		return r, err
	}
	sc, err := s.ruleScope(ctx, a, authz.SecretsWrite)
	if sc == nil || err != nil {
		return r, err
	}
	// A gate token admits whoever holds its value: set, copied, deleted or
	// never set, its new value is a person's to approve, who is told which
	// service and entry it admits (a copy: whoever holds the source's value).
	gates, err := s.gateTokenLines(ctx, sc, app, name)
	if err != nil {
		return r, err
	}
	if gates != nil {
		summary := r.Summary
		if !r.Risky {
			summary = "set the gate token " + code(name) + " of " + code(app)
		}
		return Risk{Risky: true, Summary: summary, Lines: gates,
			TargetGen: r.TargetGen, SecretFields: r.SecretFields, Shown: r.Shown}, nil
	}
	if r.Risky {
		return r, nil // a copy: held already
	}
	used, err := s.secretInUse(ctx, sc, app, name)
	if err != nil || !used {
		return r, err
	}
	r.Risky, r.Summary = true, fmt.Sprintf("replace the secret %s of %s, which the app already uses", code(name), code(app))
	return r, nil
}

// gateTokenLines are, when a list of app names the secret name as a token,
// a line for each entry that does: the stored spec's (the file's) and an
// access override's, which service or route, which entry, and the domain
// whoever holds the value may then reach, every name as code. The lists are
// the access overrides applied on their own, so that a domain override that
// can't be read hides no token. Then one line, for any name, when the
// stored spec, or an override of the app's access (a list's or a domain's),
// can't be read: its lists may name it. Nil when no list names it. An app
// outside sc is the method's to refuse: nil.
func (s *Service) gateTokenLines(ctx context.Context, sc *store.Scoped, app, name string) ([]string, error) {
	file, unread, err := replacedSpec(ctx, sc, app)
	if errors.Is(err, store.ErrOutOfScope) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if unread {
		return []string{"the stored spec of " + code(app) + " can't be read: its lists may name " + code(name) + " as a token"}, nil
	}
	if file == nil {
		return nil, nil
	}
	ovr, err := sc.Overrides(ctx, app)
	if err != nil {
		return nil, err
	}
	// The lists the app is served with, whatever its domains.
	lists := *file
	lists.Services = maps.Clone(file.Services)
	listErr := applyAccess(&lists, ovr)
	// The domains, for the lines: the file's where an override can't be
	// applied, and none where a service's own can't be read.
	served, _ := effectiveApp(file, ovr)
	if served == nil {
		served = file
	}
	badDomain := map[string]bool{}
	for sn, o := range domainOverrides(ovr) {
		if o.Err != nil {
			badDomain[sn] = true
		}
	}
	overridden := accessOverrides(ovr)
	domain := func(g gateOwner) string {
		if g.route != "" {
			return codeHost(served.Routes[g.route].Domain)
		}
		if badDomain[g.service] {
			return "a domain whose override can't be read"
		}
		return codeHost(domainOf(served.Services[g.service]))
	}
	line := func(t gateToken, where string) string {
		whose := code(app + "/" + t.service)
		if t.route != "" {
			whose = "route " + code(t.route)
		}
		return fmt.Sprintf("%s is the token of entry %d of %s's list in the %s, at %s: whoever holds its value may reach it",
			code(name), t.entry+1, whose, where, domain(t.gateOwner))
	}
	var out []string
	for _, t := range gateTokens(file) {
		if t.name == name {
			out = append(out, line(t, "spec file"))
		}
	}
	for _, t := range gateTokens(&lists) {
		if _, ok := overridden[t.service]; ok && t.route == "" && t.name == name {
			out = append(out, line(t, "access override"))
		}
	}
	if listErr != nil || len(badDomain) > 0 {
		out = append(out, "the access of "+code(app)+" can't be read: an override of who may reach a service of it, or of its domain, can't be read or no longer fits its spec; its lists may name "+code(name)+" as a token")
	}
	return out, nil
}

// secretInUse tells whether app already holds a value for the secret name
// or its stored spec names it (a service's or a job's secrets).
func (s *Service) secretInUse(ctx context.Context, sc *store.Scoped, app, name string) (bool, error) {
	ms, err := s.vault.List(ctx, sc, app)
	if errors.Is(err, store.ErrOutOfScope) {
		return false, nil // the method refuses an app outside sc
	}
	if err != nil {
		return false, err
	}
	for _, m := range ms {
		if m.Name == name {
			return true, nil
		}
	}
	prev, err := storedApp(ctx, sc, app)
	if err != nil || prev == nil {
		return false, err
	}
	for _, svc := range prev.Services {
		if slices.Contains(svc.Secrets, name) {
			return true, nil
		}
	}
	for _, j := range prev.Jobs {
		if slices.Contains(j.Secrets, name) {
			return true, nil
		}
	}
	return false, nil
}

// secretValueRefusal is checkSecretValue (checkPlatformSecretValue for a
// secret of _platform) of the value a secret write's body gives, which no
// approval could make go through; nil when it gives none (a copy, or a body
// the handler refuses).
func secretValueRefusal(req HeldRequest, platform bool) error {
	var body SecretValueRequest
	if !decodeBody(req, &body) || body.Value == "" {
		return nil
	}
	if platform {
		return checkPlatformSecretValue(body.Value)
	}
	return checkSecretValue(body.Value)
}

// setBackupSecretRule holds every write of a backup target's password, a
// value or a copy; the value is a secret field.
func setBackupSecretRule(_ context.Context, _ *Service, _ Actor, req HeldRequest) (Risk, error) {
	if err := secretValueRefusal(req, true); err != nil {
		return Risk{}, err
	}
	return secretWriteRule(req, "the backup secret "+code(req.Path["name"]), true, "set the password "+code(req.Path["name"])+" of a backup target"), nil
}

// setPlatformSecretRule holds every write of a secret of the box itself.
// Agents cannot reach the route (it is the operator's), but a held request
// must never store the value: it is a secret field, masked and hashed.
func setPlatformSecretRule(_ context.Context, _ *Service, _ Actor, req HeldRequest) (Risk, error) {
	if err := secretValueRefusal(req, true); err != nil {
		return Risk{}, err
	}
	return Risk{Risky: true, Summary: "set the platform secret " + code(req.Path["name"]), SecretFields: []string{"value"}}, nil
}

// revokeTokenRule holds revoking a token that is not the person's own.
func revokeTokenRule(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
	sc, err := s.memberScope(ctx, a)
	var se *ServiceError
	if errors.As(err, &se) {
		return Risk{}, nil // RevokeToken refuses a, whatever the rule says
	}
	if err != nil {
		return Risk{}, err
	}
	t, err := sc.APITokenByID(ctx, req.Path["id"])
	if errors.Is(err, store.ErrNotFound) {
		return Risk{}, nil
	}
	if err != nil {
		return Risk{}, err
	}
	if a.Account != "" && t.AccountID == a.Account {
		return Risk{}, nil
	}
	// Who may not revoke it isn't told of it either.
	if manager, err := isManager(ctx, s.st, a); err != nil {
		return Risk{}, err
	} else if !manager {
		return Risk{}, serviceErr(KindNotFound, "no token %q", req.Path["id"])
	}
	summary := "revoke the access token " + code(t.Name)
	switch acc, err := s.st.Account(ctx, t.AccountID); {
	case err == nil:
		summary += " of " + code(acc.Name)
	case !errors.Is(err, store.ErrNotFound):
		return Risk{}, err
	}
	return Risk{Risky: true, Summary: summary + ", which is not the person's own"}, nil
}

// safeSettings are the settings an agent may save with no approval, each
// with why that is safe. Every other one waits for the person: a setting
// added later is held until someone decides it need not be.
var safeSettings = map[string]string{
	"ui.checklist.dismissed": "hides the setup checklist on a page; it changes nothing else, and is undone the same way",
	"cleanup.time":           "when in the day the nodes look for images to remove, not which or how many",
}

// riskySetting reports whether an agent's save of key waits for approval:
// it does unless key is in safeSettings. A key that is no setting is
// refused, and answers as one hidden on the public listener does.
func riskySetting(key string) bool {
	_, known := settings.Lookup(key)
	_, safe := safeSettings[key]
	return known && !safe
}

// maskTargetRepos is a backup target list, as a held save shows it: each
// target's repo with its credentials masked (settings.MaskRepo). Anything
// that is not such a list is shown as it is: the save refuses it.
func maskTargetRepos(v any) any {
	ts, ok := v.([]any)
	if !ok {
		return v
	}
	for _, t := range ts {
		if t, ok := t.(map[string]any); ok {
			if repo, ok := t["repo"].(string); ok {
				t["repo"] = settings.MaskRepo(repo)
			}
		}
	}
	return ts
}

// saveSettingsRule holds a save of any setting but the safe ones. The value
// of each secret setting is a secret field; the summary names settings,
// never their values. On the public listener a save naming a server setting
// is not held: SaveSettings refuses it whole, as an unknown key
// (refuseHiddenOnPublic), and so must the gate before it.
func saveSettingsRule(ctx context.Context, s *Service, a Actor, req HeldRequest) (risk Risk, err error) {
	var body SettingsRequest
	if !decodeBody(req, &body) || len(body.Values) == 0 {
		return Risk{}, nil
	}
	if refuseHiddenOnPublic(ctx, body.Values) != nil {
		return Risk{}, nil
	}
	var r Risk
	var risky, all, reset, changed []string
	for _, k := range slices.Sorted(maps.Keys(body.Values)) {
		all = append(all, k)
		if riskySetting(k) {
			risky = append(risky, k)
			if string(body.Values[k]) == "null" {
				reset = append(reset, code(k)+" goes back to its default")
			} else {
				changed = append(changed, code(k)+" changes")
			}
		}
		if e, ok := settings.Lookup(k); ok && e.Secret {
			r.SecretFields = append(r.SecretFields, "values."+k)
		}
		if k == "backup.targets" {
			r.Shown = map[string]func(any) any{"values." + k: maskTargetRepos}
		}
	}
	if dryRun(req) {
		return r, nil // nothing is saved
	}
	// The tailnet's key is a masked field: a held save says where it goes.
	defer func() {
		if err != nil || !risk.Risky {
			return
		}
		if _, ok := body.Values["tailnet.auth_key"]; !ok && body.Values["tailnet.control_url"] == nil {
			return
		}
		var cur *settings.Snapshot
		if snap, err := s.snapshot(ctx, s.settings.DefaultOrg()); err == nil {
			cur = snap
		}
		if host := tailnetKeyHost(body.Values, cur); host != "" {
			risk.Summary += "; the tailnet key goes to " + code(host)
		}
	}()
	stops, err := s.stopsOfSave(ctx, a.Org, body.Values)
	if err != nil {
		return Risk{}, err
	}
	if !stopsAccepted(stops, body.AcceptStop) {
		// It can never go through as asked: refused at once, as the save
		// would refuse it, and again at an approval's replay once the
		// domains served changed.
		return Risk{}, stopsRefusal(stops, body.AcceptStop)
	}
	switch {
	case len(stops) > 0:
		// What can't be brought back first: each domain that stops, on a
		// line of its own.
		lines := make([]string, 0, len(stops)+len(risky))
		for _, d := range stops {
			lines = append(lines, "stops serving "+code(d))
		}
		return Risk{Risky: true, Summary: "change the public entry, which stops " + plural(len(stops), "app domain") + " the box serves itself",
			Lines: append(append(lines, reset...), changed...), SecretFields: r.SecretFields, Shown: r.Shown}, nil
	case len(risky) > fewMax:
		// Each on its line. There are no more than there are settings.
		return Risk{Risky: true, Summary: "change " + plural(len(risky), "setting"), Lines: append(reset, changed...), SecretFields: r.SecretFields, Shown: r.Shown}, nil
	case len(risky) > 0:
		r.Risky, r.Summary = true, "change the settings "+fewNames(risky)
	default:
		r.Summary = "change the settings " + fewNames(all)
	}
	return r, nil
}

// tailnetDNSRisk are the lines of a deploy that gives a service
// tailnet_dns: public it did not have (prev to next): its name and the box's
// tailnet address become visible in public DNS, which a person approves.
func (s *Service) tailnetDNSRisk(ctx context.Context, prev, next *spec.App) []string {
	was := tailnetPublicDomains(prev)
	var out []string
	for _, d := range tailnetPublicDomains(next) {
		if slices.Contains(was, d) {
			continue
		}
		at := "the box's tailnet address"
		if _, ing, err := s.boxIngress(ctx, s.st); err == nil {
			if addrs := tailnetAddrs(s.tailnetFacts(ctx, ing)); len(addrs) > 0 {
				var ss []string
				for _, x := range addrs {
					ss = append(ss, code(x.String()))
				}
				at = "the tailnet address " + strings.Join(ss, " and ")
			}
		}
		out = append(out, fmt.Sprintf("the name %s and %s become visible in public DNS", codeHost(d), at))
	}
	return out
}
