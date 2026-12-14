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
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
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
// (such as "value" or "env.TOKEN") whose values are secret.
type Risk struct {
	Risky        bool
	Summary      string
	TargetGen    string
	SecretFields []string
}

// RiskRule judges a request to one *Service method made by actor a. An
// error means the request could not be judged (the store failed), not that
// it is refused: a request its method would refuse anyway (a body that does
// not parse, an unknown app) is not risky, since it does nothing.
type RiskRule func(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error)

// always makes a rule that holds every request of its method.
func always(summary string) RiskRule {
	return func(context.Context, *Service, Actor, HeldRequest) (Risk, error) {
		return Risk{Risky: true, Summary: summary}, nil
	}
}

// notRisky is the rule of reads and of writes an agent may do on its own.
func notRisky(context.Context, *Service, Actor, HeldRequest) (Risk, error) { return Risk{}, nil }

// ruleIsNotRisky reports whether r is notRisky itself.
func ruleIsNotRisky(r RiskRule) bool {
	return reflect.ValueOf(r).Pointer() == reflect.ValueOf(RiskRule(notRisky)).Pointer()
}

// RiskRules is the risk rule of each exported *Service method
// (TestEveryMethodHasARiskRule). An organisation adds methods to the risky
// ones with agents.extra_risky (assessRisk); it cannot take one away.
var RiskRules = map[string]RiskRule{
	// Reads, and what only the box's own scheduler and upgrade reach.
	"Authenticate": notRisky, "AuditRefusal": notRisky, "Admit": notRisky, "AccountOrgs": notRisky, "HasAccounts": notRisky, "SessionActor": notRisky,
	"ApprovalState": notRisky, "App": notRisky, "AppContainerStates": notRisky, "AppDomains": notRisky, "Apps": notRisky, "Audit": notRisky,
	"BackupNights": notRisky, "Backups": notRisky, "Checklist": notRisky, "DataVolumes": notRisky, "Deployment": notRisky,
	"Deployments": notRisky, "DNS": notRisky, "Env": notRisky, "Grants": notRisky, "IgnoredKeys": notRisky, "ImportStatus": notRisky,
	"Info": notRisky, "ListSecrets": notRisky, "Logs": notRisky, "Members": notRisky, "Roles": notRisky, "Metrics": notRisky, "MetricsSeries": notRisky,
	"Nodes": notRisky, "PS": notRisky, "PlanDomainChange": notRisky, "PlanRedeploy": notRisky, "ReportedContainers": notRisky, "RunInfo": notRisky,
	"RunOutput": notRisky, "Runs": notRisky, "SecretApps": notRisky, "Setting": notRisky, "Settings": notRisky, "Status": notRisky,
	"TelemetryOn": notRisky, "TokenChoices": notRisky, "Tokens": notRisky, "UpdateAvailable": notRisky, "UpdateInfo": notRisky, "UpdatesOrg": notRisky,
	"VerifyAudit": notRisky, "Zones": notRisky,
	"AutoUpdate": notRisky, "JobTick": notRisky, "PublicHostnameReady": notRisky, "RecomposeStale": notRisky, "RecordSelfBackup": notRisky,
	"RecordUpgrade": notRisky, "RenamePrefixes": notRisky, "ResealAll": notRisky, "SelfBackupTarget": notRisky, "SweepOAuth": notRisky,
	"Accounts": notRisky, "PendingInvites": notRisky, "PlatformAudit": notRisky, "PlatformOrgs": notRisky,
	"PlatformNodes": notRisky, "PlatformHosts": notRisky, "PlatformPS": notRisky,

	// Writes an agent may do on its own: they are bounded (a run of a
	// command the person has run, an env value, a backup now) or they only
	// start what the spec already says.
	"CheckBackup": notRisky, "ConfirmRecoveryKey": notRisky, "RenameOrg": notRisky,
	"RunBackup": notRisky, "RunJob": notRisky, "StopRun": notRisky,

	// Held for an app that holds secrets: an env value could repoint the
	// app's outbound URL so that it sends them elsewhere.
	"SetEnv":   envRule("set"),
	"ResetEnv": envRule("reset"),

	// Always held.
	"RevealSecret":       always("reveal a secret's value"),
	"CopyOut":            always("copy files out of an app's volume"),
	"SetBackupSecret":    setBackupSecretRule,
	"CreateOrg":          always("create an organisation"),
	"DeleteOrg":          always("delete the organisation and everything in it"),
	"SetMemberAccess":    always("change a member's access"),
	"RemoveMemberAccess": always("remove a member's access to an app"),
	"RemoveMember":       always("remove a member from the organisation"),
	"LeaveOrg":           always("leave the organisation"),
	"SetDomain":          always("change the domain an app is served on"),
	"ResetDomain":        always("reset the domain an app is served on to the one in its spec"),
	"DeleteDNS":          always("delete a DNS record"),

	// Refused to agents whatever they ask (neverForAgents); held too, so a
	// loosened refusal would not let them through. And the operator's own
	// account and box controls, which an agent's grant never carries.
	"CreateToken":          always("create an access token"),
	"CreateInvite":         always("invite someone to the organisation"),
	"CreatePlatformInvite": always("invite someone to the box"),
	"RotateTOTP":           always("replace the account's authenticator"),
	"ConfirmRotateTOTP":    always("replace the account's authenticator"),
	"AcceptInvite":         always("accept an invitation"),
	"JoinOrg":              always("accept an invitation"),
	"PendingCode":          always("look up a consent request"),
	"PendingAuthorize":     always("look up a consent request"),
	"ConsentDevice":        always("grant an agent access"),
	"ConsentCode":          always("grant an agent access"),
	"RevokeGrant":          always("revoke an agent's access"),
	"Approvals":            always("list the requests waiting for approval"),
	"Reauthenticate":       always("confirm a person with their authenticator"),
	"FillSecret":           always("type the value of a requested secret"),
	"ApproveHold":          always("approve a held request"),
	"DenyHold":             always("deny a held request"),
	"SetOperator":          always("change who operates the box"),
	"ResetTOTP":            always("reset an account's authenticator"),
	"UnlockAccount":        always("unlock an account"),
	"MintJoinToken":        always("let a machine join the box"),
	"RequestUpdate":        always("update the box"),
	"SetPlatformSecret":    setPlatformSecretRule,
	"GrantNode":            always("let an organisation use a node"),
	"RevokeNodeGrant":      always("take a node away from an organisation"),
	"AssignHost":           always("assign a hostname to an organisation"),
	"UnassignHost":         always("take a hostname from an organisation"),

	// The sign-in and OAuth protocol: the caller has no principal yet, so
	// an agent cannot be the caller.
	"SignIn": notRisky, "ConfirmSignIn": notRisky, "RegisterClient": notRisky, "StartDevice": notRisky, "ExchangeCode": notRisky,
	"PollDevice": notRisky, "RefreshGrant": notRisky, "RevokeOAuthToken": notRisky,

	// Held when the request makes them so.
	"Deploy":            deployRule,
	"Redeploy":          redeployRule,
	"StartRun":          startRunRule,
	"Import":            importRule,
	"SaveSettings":      saveSettingsRule,
	"SetSecret":         setSecretRule,
	"RequestSecretFill": fillRule,
	"RevokeToken":       revokeTokenRule,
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
	if err != nil {
		return Risk{}, err
	}
	if slices.Contains(snap.AgentExtraRisky, method) {
		r.Risky = true
		if r.Summary == "" {
			r.Summary = method
		}
		r.Summary += " (this organisation holds this kind of action for approval)"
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
	dec := json.NewDecoder(bytes.NewReader(req.Body))
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil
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
	sp, err := spec.Parse([]byte(body.Spec))
	if err != nil {
		return Risk{}, nil
	}
	return s.deployRisk(ctx, a, req.Path["app"], "deploy", sp, body.Images)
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
// overrides) with images live in app: risky when a service's image is not
// one running now, a service's domain changes, or the set of secret names
// of a service changes. TargetGen is the app's current deployment.
func (s *Service) deployRisk(ctx context.Context, a Actor, app, verb string, sp *spec.App, images map[string]string) (Risk, error) {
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
		return Risk{}, nil // the deploy refuses it
	}
	deps, live, was, next := pl.deps, pl.live, pl.was, pl.next
	var changes []string
	// A service with a domain that the new spec drops loses its public
	// host: the ingress is rewritten on every deploy.
	for _, sn := range slices.Sorted(maps.Keys(was)) {
		if _, ok := next.Services[sn]; !ok && domainOf(was[sn]) != "" {
			changes = append(changes, fmt.Sprintf("%s is removed and its domain %s goes", sn, domainOf(was[sn])))
		}
	}
	for _, sn := range slices.Sorted(maps.Keys(next.Services)) {
		svc := next.Services[sn]
		img := images[sn]
		if img == "" {
			img = svc.Image
		}
		if img != "" && img != live[sn] {
			changes = append(changes, fmt.Sprintf("%s image changes to %s", sn, img))
		}
		old := was[sn]
		if domainOf(svc) != domainOf(old) {
			changes = append(changes, fmt.Sprintf("%s domain changes to %s", sn, orNone(domainOf(svc))))
		}
		if !slices.Equal(specSecretNames(svc), specSecretNames(old)) {
			changes = append(changes, fmt.Sprintf("the secret names of %s change", sn))
		}
	}
	// Code that runs and data it reaches: a job added or changed (it runs
	// with its secrets, free of approval once stored), a health command or
	// a mount changed. A removed job is not a change.
	for _, jn := range slices.Sorted(maps.Keys(next.Jobs)) {
		if c := jobChange(next.Jobs[jn], pl.jobs, jn); c != "" {
			changes = append(changes, c)
		}
	}
	// An app that holds secrets: a changed env could repoint where they go.
	// Any app: a service moved to another network reaches other services.
	secrets, err := s.appHoldsSecrets(ctx, sc, app, next, pl.prev)
	if err != nil {
		return Risk{}, err
	}
	for _, sn := range slices.Sorted(maps.Keys(next.Services)) {
		svc, old := next.Services[sn], was[sn]
		if secrets && !maps.Equal(svc.Env, old.Env) {
			changes = append(changes, fmt.Sprintf("the env of %s changes", sn))
		}
		if _, existed := was[sn]; existed && netOf(svc) != netOf(old) {
			changes = append(changes, fmt.Sprintf("the network of %s changes to %s", sn, netOf(svc)))
		}
		// A service that existed is compared by the mode its spec gives
		// (updateMode), so a change from no update to the mode it already
		// had is no change; a new one, by what it sets.
		if _, existed := was[sn]; (existed && updateMode(svc) != updateMode(old)) || (!existed && svc.Update != "") {
			changes = append(changes, fmt.Sprintf("the update mode of %s changes", sn))
		}
		if !slices.Equal(healthCmd(svc), healthCmd(old)) {
			changes = append(changes, fmt.Sprintf("the health command of %s changes", sn))
		}
		if !maps.Equal(svc.Mounts, old.Mounts) {
			changes = append(changes, fmt.Sprintf("the mounts of %s change", sn))
		}
	}
	r := Risk{Risky: len(changes) > 0}
	if len(deps) > 0 {
		r.TargetGen = deps[0].ID
	}
	if r.Risky {
		r.Summary = fmt.Sprintf("%s %s: %s", verb, app, strings.Join(changes, "; "))
	} else {
		r.Summary = fmt.Sprintf("%s %s: no new image, domain, secret, job, health command, update mode, mount, network or (with secrets) env", verb, app)
	}
	return r, nil
}

// deployPlan is what judging a deploy of a spec reads of app: its
// deployments, the images running now, the services of the spec stored
// last (with the domain overrides) and the ones the new spec would have.
// next is nil when the spec cannot take the overrides (the deploy refuses
// it).
type deployPlan struct {
	deps []store.Deployment
	live map[string]string
	was  map[string]spec.Service
	jobs map[string]spec.Job // the jobs of the spec stored last
	prev *spec.App           // the spec stored last, nil for a new app
	next *spec.App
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
	prev, err := storedApp(ctx, sc, app)
	if err != nil {
		return pl, err
	}
	next, err := effectiveApp(sp, ovr)
	if err != nil {
		return pl, nil
	}
	pl.next = next
	if prev != nil {
		if eff, err := effectiveApp(prev, ovr); err == nil {
			prev = eff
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

// jobChange says how job j (named jn) differs from the stored jobs in what
// it runs or receives, by names only; "" when it does not.
func jobChange(j spec.Job, was map[string]spec.Job, jn string) string {
	old, ok := was[jn]
	if !ok {
		return fmt.Sprintf("job %s is added", jn)
	}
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
	if len(what) == 0 {
		return ""
	}
	return fmt.Sprintf("job %s changes (%s)", jn, strings.Join(what, ", "))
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

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// specSecretNames are a service's secret names, sorted and without repeats.
// netOf is the network a service is on, "default" when the spec names none.
func netOf(s spec.Service) string {
	if s.Network == "" {
		return "default"
	}
	return s.Network
}

// appHoldsSecrets reports whether app holds secrets: any in the vault, or
// any named by a service or job of the given specs (nil ones skipped), the
// stored spec too when none is given. A failed read is an error, so a
// rule that asks never takes an app for secretless when it cannot tell. It
// reads through sc, the rule's handle.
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
	for _, sp := range specs {
		if sp == nil {
			continue
		}
		for _, svc := range sp.Services {
			if len(svc.Secrets) > 0 {
				return true, nil
			}
		}
		for _, j := range sp.Jobs {
			if len(j.Secrets) > 0 {
				return true, nil
			}
		}
	}
	return false, nil
}

// envRule holds setting or resetting an env override of an app that holds
// secrets. The summary names the variable, never its value.
func envRule(verb string) RiskRule {
	return func(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
		app, name := req.Path["app"], req.Path["name"]
		if checkApp(app) != nil {
			return Risk{}, nil
		}
		sc, err := s.ruleScope(ctx, a, authz.EnvWrite)
		if sc == nil || err != nil {
			return Risk{}, err
		}
		held, err := s.appHoldsSecrets(ctx, sc, app)
		if err != nil || !held {
			return Risk{}, err
		}
		return Risk{Risky: true, Summary: fmt.Sprintf("%s the env variable %s of %s, an app that holds secrets", verb, name, app)}, nil
	}
}

func specSecretNames(s spec.Service) []string {
	return slices.Compact(slices.Sorted(slices.Values(s.Secrets)))
}

// ---- runs ----

// startRunRule holds a run with an image of its own, or of a command the
// person has not run in the app before (RecordCommand, by StartRun). The
// env values are secret fields.
func startRunRule(ctx context.Context, s *Service, a Actor, req HeldRequest) (Risk, error) {
	var body RunRequest
	if !decodeBody(req, &body) || len(body.Command) == 0 {
		return Risk{}, nil
	}
	app := req.Path["app"]
	r := Risk{SecretFields: secretPaths("env", body.Env)}
	target := app + "/" + body.Service
	if body.Image != "" {
		r.Risky, r.Summary = true, fmt.Sprintf("run a command in %s with the image %s", target, body.Image)
		return r, nil
	}
	known := false
	if a.Account != "" {
		sc, err := s.ruleScope(ctx, a, authz.Deploy)
		if sc == nil || err != nil {
			return Risk{}, err
		}
		if known, err = sc.KnownCommand(ctx, a.Account, app, reqKey(body)); err != nil {
			return Risk{}, err
		}
	}
	if known {
		r.Summary = fmt.Sprintf("run a command in %s that has run before", target)
		return r, nil
	}
	r.Risky, r.Summary = true, fmt.Sprintf("run a command in %s that has not run before", target)
	return r, nil
}

// ---- imports, secrets, tokens, settings ----

func importRule(_ context.Context, _ *Service, _ Actor, req HeldRequest) (Risk, error) {
	var body backup.ImportSpec
	if !decodeBody(req, &body) || !body.Replace {
		return Risk{}, nil
	}
	if probe := body; probe.FromBackup != "" {
		if probe.Kind == "" {
			probe.Kind = backup.ImportVolume
		}
		if probe.Validate() != nil {
			// Shown to the person as it is only once it is well formed.
			return Risk{Risky: true, Summary: fmt.Sprintf("restore %s/%s from a backup, replacing what it holds", req.Path["app"], req.Path["resource"])}, nil
		}
		return Risk{Risky: true, Summary: fmt.Sprintf("restore %s/%s from backup target %s, replacing what it holds", req.Path["app"], req.Path["resource"], body.FromBackup)}, nil
	}
	return Risk{Risky: true, Summary: fmt.Sprintf("import into %s/%s, replacing what it holds", req.Path["app"], req.Path["resource"])}, nil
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
	r := secretWriteRule(req, app, app == backup.PlatformApp,
		"set the secret "+name+" of the platform itself")
	if r.Risky || app == backup.PlatformApp || checkApp(app) != nil || checkSecretName(name) != nil {
		return r, nil
	}
	sc, err := s.ruleScope(ctx, a, authz.SecretsWrite)
	if sc == nil || err != nil {
		return r, err
	}
	used, err := s.secretInUse(ctx, sc, app, name)
	if err != nil || !used {
		return r, err
	}
	r.Risky, r.Summary = true, fmt.Sprintf("replace the secret %s of %s, which the app already uses", name, app)
	return r, nil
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

// setBackupSecretRule holds every write of a backup target's password, a
// value or a copy; the value is a secret field.
func setBackupSecretRule(_ context.Context, _ *Service, _ Actor, req HeldRequest) (Risk, error) {
	return secretWriteRule(req, "the backup secret "+req.Path["name"], true, "set the password of a backup target"), nil
}

// setPlatformSecretRule holds every write of a secret of the box itself.
// Agents cannot reach the route (it is the operator's), but a held request
// must never store the value: it is a secret field, masked and hashed.
func setPlatformSecretRule(_ context.Context, _ *Service, _ Actor, req HeldRequest) (Risk, error) {
	return Risk{Risky: true, Summary: "set the platform secret " + req.Path["name"], SecretFields: []string{"value"}}, nil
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
	return Risk{Risky: true, Summary: "revoke an access token that is not the person's own"}, nil
}

// riskySetting reports whether changing key can move the box's traffic,
// DNS, entry points or backups, repoint where the registry token goes, or
// change which images the box runs as its own telemetry.
func riskySetting(key string) bool {
	switch key {
	case "domain", "backup.targets", "backup.self_target", "backup.offbox_default", "registry", "telemetry.images":
		return true
	}
	for _, p := range []string{"cloudflare.", "public.", "ingress.", "listen.", "agents.", "registry."} {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

// saveSettingsRule holds a save of a setting that moves traffic, DNS or
// backups. The value of each secret setting is a secret field; the summary
// names settings, never their values.
func saveSettingsRule(_ context.Context, _ *Service, _ Actor, req HeldRequest) (Risk, error) {
	var body SettingsRequest
	if !decodeBody(req, &body) || len(body.Values) == 0 {
		return Risk{}, nil
	}
	var r Risk
	var risky, all []string
	for _, k := range slices.Sorted(maps.Keys(body.Values)) {
		all = append(all, k)
		if riskySetting(k) {
			risky = append(risky, k)
		}
		if e, ok := settings.Lookup(k); ok && e.Secret {
			r.SecretFields = append(r.SecretFields, "values."+k)
		}
	}
	if dryRun(req) {
		return r, nil // nothing is saved
	}
	if len(risky) > 0 {
		r.Risky, r.Summary = true, "change the settings "+strings.Join(risky, ", ")
	} else {
		r.Summary = "change the settings " + strings.Join(all, ", ")
	}
	return r, nil
}
