package api

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/redact"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Runs. The owner (or, later, the job scheduler) queues a run of a command
// in a throwaway container of one service; the node holding the app fetches
// it after its next poll (it is woken at once), and the server resolves the
// container only then, so no secret value is ever stored with the run.
// `--env` values wait in the run's pending_env until that fetch, then are
// cleared. The node reports the start, posts the output in chunks at their
// byte offset, and reports the end once. Owners follow the output by
// offset with a long-poll. Run records, listings, audit entries and errors
// carry env and secret names, never their values. The command is in the run
// alone: an audit entry has its program and a fingerprint.

const (
	// maxRunChunk caps one output chunk the node posts.
	maxRunChunk = 1 << 20
	// maxRunWait caps how long RunOutput waits for new bytes.
	maxRunWait = 25 * time.Second
	// lostRunGrace is how long past its deadline a run may stay running
	// before it is taken as lost.
	lostRunGrace = 10 * time.Minute
	// notStartedGrace is how long a fetched run may go without being
	// started. The node posts started after StartRun, which includes the
	// image pull, so this must outlast a slow pull of a large image.
	notStartedGrace = time.Hour
	// unfetchedRunTTL is how long a queued run may wait for its node.
	unfetchedRunTTL = 24 * time.Hour
)

func newRunID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "rn-" + hex.EncodeToString(b), nil
}

// runKey is the wake key of a run's followers (distinct from nodeKey: run
// ids start with "rn-" behind a "run" prefix no org or node id has).
func runKey(org, id string) string { return "run\x00" + org + "\x00" + id }

// runContainerName is the container name of run id of the app nm names
// (names.Run: its organisation's prefix, or the legacy form for an app
// that keeps it). Service names cannot hold "_", so it cannot clash with a
// service's container.
func runContainerName(nm *names.Table, id string) string {
	return nm.Run(id)
}

// The permission checks of runs, by the actor's access.

// canRun admits who may start or stop a run of app: deploy on it.
func (s *Service) canRun(ctx context.Context, a Actor, app string) error {
	return s.can(ctx, a, authz.Deploy, app)
}

// canRunWithSecrets admits who may add app's secrets to a run: secrets.read
// on it too.
func (s *Service) canRunWithSecrets(ctx context.Context, a Actor, app string) error {
	return s.can(ctx, a, authz.SecretsRead, app)
}

// runRecordErr is a refusal of run r's record: an app the actor does not
// reach answers as an unknown run, so a run's id never tells another
// app's run exists.
func runRecordErr(err error) error {
	var se *ServiceError
	if errors.As(err, &se) && se.Kind == KindNotFound {
		return serviceErr(KindNotFound, "no such run")
	}
	return err
}

// canReadRunOutput admits who may read run r's output (which may print the
// run's env): db.read on its app for a query run as the read-only role
// (readerQuery), whatever else is held; for any other, logs.read on its
// app, and secrets.read too when r's env held
// a secret: secrets the run was given, or its service's own (its
// secrets, and env from a secret or a resource's secret output), which
// every run of the service carries. Output that needs secrets.read needs,
// from a web session, a recent proof of its person too (needProof), as a
// secret's value does. Membership of the org is checked on top of it
// (memberOnly).
func (s *Service) canReadRunOutput(ctx context.Context, a Actor, r store.Run) error {
	if readerQuery(r) {
		// What the read-only role read is db.read's, logs.read or not.
		if err := s.can(ctx, a, authz.DBRead, r.App); err != nil {
			var se *ServiceError
			if errors.As(err, &se) && se.Kind == KindForbidden {
				return serviceErr(KindForbidden, "this run's output is a database's content: reading it needs the %s permission", authz.DBRead)
			}
			return runRecordErr(err)
		}
		return s.needProof(ctx, a)
	}
	if err := s.can(ctx, a, authz.LogsRead, r.App); err != nil {
		return runRecordErr(err)
	}
	if r.QueryFP != "" {
		need := queryPerm(r)
		if err := s.can(ctx, a, need, r.App); err != nil {
			var se *ServiceError
			if errors.As(err, &se) && se.Kind == KindForbidden {
				return serviceErr(KindForbidden, "this run's output is a database's content: reading it needs the %s permission", need)
			}
			return runRecordErr(err)
		}
		return s.needProof(ctx, a)
	}
	if len(r.SecretNames) > 0 || s.serviceHoldsSecrets(ctx, a.Org, r.App, r.Service) {
		if err := s.can(ctx, a, authz.SecretsRead, r.App); err != nil {
			var se *ServiceError
			if errors.As(err, &se) && se.Kind == KindForbidden {
				return serviceErr(KindForbidden, "this run's env held secrets: reading its output needs the %s permission", authz.SecretsRead)
			}
			return runRecordErr(err)
		}
		return s.needProof(ctx, a)
	}
	return nil
}

// plainOutputs are the resource outputs that hold no secret (a postgres
// resource's url, which embeds its password, is not among them). Any other
// output counts as secret, so a new one is guarded until listed here.
var plainOutputs = map[string]bool{"host": true, "port": true, "user": true, "database": true}

// serviceHoldsSecrets reports whether service's container in app's
// effective spec carries a secret in its env, told from names alone
// (resolve.SecretEnvNames): its secrets, and env from a secret or a
// resource output that is not plain. A spec that cannot be read, or a
// service no longer in it, counts as holding secrets.
func (s *Service) serviceHoldsSecrets(ctx context.Context, org, app, service string) bool {
	sc := s.systemScope(org) // reads the spec only; the caller is checked on the app already
	sp, err := storedApp(ctx, sc, app)
	if err != nil || sp == nil {
		return true
	}
	ovr, err := sc.Overrides(ctx, app)
	if err != nil {
		return true
	}
	if sp, err = effectiveApp(sp, ovr); err != nil {
		return true
	}
	names, err := resolve.SecretEnvNames(sp, ovr, service, func(_, out string) (bool, error) {
		return !plainOutputs[out], nil
	})
	return err != nil || len(names) > 0
}

// runOpts are what a queued run carries beyond the request: who or what
// started it.
type runOpts struct {
	job, trigger string
	at           time.Time // when it was queued; zero means now
	// inTx, if set, runs in the transaction that stores the run (the
	// scheduler saves the job's last fire there).
	inTx func(*store.Store) error
	// queryFP marks a database query (DBQuery): its SQL's fingerprint.
	queryFP string
	// query is a database query's run (DBQuery), which checked its caller
	// itself (db.read, and secrets.read and deploy for one that may write)
	// and carries nothing of its service but its networks (prepareRun).
	query bool
	// system is a run of SheerGlass's own (endReaderSessions), for no
	// caller: it reaches the app through the system's handle.
	system bool
}

// runInputs is what resolving a service of an app needs, read from the
// store: the effective spec and the resolver's input (images from the
// latest done deployment).
type runInputs struct {
	app  *spec.App
	in   resolve.Input
	live map[string]string // service -> live image; empty without a done deployment
}

// runInputs reads app's latest spec and what resolving one of its services
// needs, through sc. An app with no spec is refused (noSpec).
func (s *Service) runInputs(ctx context.Context, sc *store.Scoped, app string) (*runInputs, error) {
	org := sc.Org()
	raw, _, err := sc.LatestSpec(ctx, app)
	if errors.Is(err, store.ErrNotFound) {
		return nil, s.noSpec(ctx, sc, app)
	}
	if err != nil {
		return nil, err
	}
	a, err := spec.Parse(raw)
	if err != nil {
		return nil, err
	}
	ovr, err := sc.Overrides(ctx, app)
	if err != nil {
		return nil, err
	}
	if a, err = effectiveApp(a, ovr); err != nil {
		return nil, &ServiceError{Kind: KindConflict, Message: err.Error()}
	}
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil {
		return nil, err
	}
	deps, err := sc.Deployments(ctx, app)
	if err != nil {
		return nil, err
	}
	live, err := liveImages(ctx, sc, app, deps)
	if err != nil {
		return nil, err
	}
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return nil, err
	}
	current, err := appNodeIDs(ctx, sc, app)
	if err != nil {
		return nil, err
	}
	nm, err := s.appNames(ctx, sc, app)
	if err != nil {
		return nil, err
	}
	dataID, err := sc.AppData(ctx, app)
	if errors.Is(err, store.ErrNotFound) {
		// Gone since its spec was read: renamed or moved.
		return nil, appGone(app)
	}
	if err != nil {
		return nil, err
	}
	return &runInputs{app: a, live: live, in: resolve.Input{
		Org: org, App: a, Images: maps.Clone(live), Overrides: ovr, Nodes: nodes, Current: current, Names: nm,
		Sizes: snap.Sizes, Vault: s.vault.Source(sc), DataDriver: s.data, Data: dataID, PlatformEnv: platformEnv(snap, org, app),
	}}, nil
}

// liveImages are the services' images in app's latest done deployment
// (none without one): its built images, and for a service that builds
// none the image of the spec that deployment deployed.
func liveImages(ctx context.Context, sc *store.Scoped, app string, deps []store.Deployment) (map[string]string, error) {
	live := map[string]string{}
	i := slices.IndexFunc(deps, func(d store.Deployment) bool { return d.State == DeployDone })
	if i < 0 {
		return live, nil
	}
	d := deps[i]
	maps.Copy(live, d.Images)
	raw, err := sc.Spec(ctx, app, d.SpecVersion)
	if errors.Is(err, store.ErrNotFound) {
		return live, nil
	}
	if unreadable(err) {
		return live, nil // the images its spec named are not known: a change to one shows as a change
	}
	if err != nil {
		return nil, err
	}
	sp, err := spec.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("spec %d of %s: %w", d.SpecVersion, app, err)
	}
	for sn, svc := range sp.Services {
		if live[sn] == "" && svc.Build == nil && svc.Image != "" {
			live[sn] = svc.Image
		}
	}
	return live, nil
}

// serviceSetup resolves service's container of app with image.
func (ri *runInputs) serviceSetup(ctx context.Context, service, image string) (resolve.ServiceSetup, error) {
	in := ri.in
	in.Images = maps.Clone(ri.live)
	in.Images[service] = image
	return resolve.ServiceContainer(ctx, in, service)
}

// appNodeIDs are the nodes holding app's live fragments, read through sc:
// none for an app outside sc's apps. It opens no fragment, so a deploy
// replaces one that can't be opened.
func appNodeIDs(ctx context.Context, sc *store.Scoped, app string) ([]string, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT node_id FROM app_fragments
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app
		ORDER BY node_id`, sql.Named("app", app))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// handleStartRun answers POST /v1/apps/{app}/runs (Service.StartRun).
func (s *Server) handleStartRun(w http.ResponseWriter, r *http.Request, p principal) {
	app, ok := appName(w, r)
	if !ok {
		return
	}
	var req RunRequest
	if !readJSON(w, r, &req) {
		return
	}
	info, err := s.StartRun(r.Context(), p.as(r.Context()), app, req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

// StartRun queues a one-off run of req.Command in a container of
// req.Service of app, audits run.started (names only, and of the command its program) and wakes the node.
// It refuses, in order: an unknown app or service (KindNotFound); no live
// image and none given (KindConflict); an empty command or one with NUL
// (KindInvalid); a bad env name, one the service lists as a secret, or a
// value with NUL (KindInvalid); a bad secret name (KindInvalid) or one not
// set for the app (KindNotFound); a bad timeout or one over 24h
// (KindInvalid). A service that cannot be resolved, or whose placement no
// longer matches the app's last deploy, is KindConflict.
func (s *Service) StartRun(ctx context.Context, a Actor, app string, req RunRequest) (RunInfo, error) {
	info, err := s.startRun(ctx, a, app, req, runOpts{trigger: store.TriggerManual})
	if err != nil {
		return info, err
	}
	// The person has now run this command in the app: an agent may run it
	// again without asking (startRunRule). A run with an image of its own
	// says nothing about the app's, so it is not recorded. Failing to
	// record costs only a later question, never the run.
	if a.Account != "" && req.Image == "" {
		sc, err := s.scope(ctx, a, authz.Deploy)
		if err == nil {
			err = sc.RecordCommand(ctx, a.Account, app, reqKey(req))
		}
		if err != nil {
			log.Printf("sheerglassd: api: record a command of %s: %v", app, err)
		}
	}
	return info, nil
}

// checkRun refuses req, a run in the app whose spec is sp, for what is in it,
// and gives its timeout otherwise. An agent's is refused by it before anybody
// is asked (startRunRule). An env value is never quoted.
func checkRun(app string, sp *spec.App, req RunRequest) (time.Duration, error) {
	svc, ok := sp.Services[req.Service]
	if !ok {
		return 0, serviceErr(KindNotFound, "app %q has no service %q", app, req.Service)
	}
	if len(req.Command) == 0 {
		return 0, serviceErr(KindInvalid, "command is empty")
	}
	for i, arg := range req.Command {
		if strings.IndexByte(arg, 0) >= 0 {
			return 0, serviceErr(KindInvalid, "command argument %d holds a NUL byte", i)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(req.Env)) {
		switch {
		case !spec.EnvNameRe.MatchString(k):
			return 0, serviceErr(KindInvalid, "env name %q must match %s", k, spec.EnvNameRe)
		case slices.Contains(svc.Secrets, k):
			return 0, serviceErr(KindInvalid, "env %s is a secret of %s/%s: set it with sheerglass secret set", k, app, req.Service)
		case slices.Contains(req.Secrets, k):
			return 0, serviceErr(KindInvalid, "env %s is also asked for as a secret", k)
		case strings.IndexByte(req.Env[k], 0) >= 0:
			return 0, serviceErr(KindInvalid, "env %s: the value holds a NUL byte", k)
		case spec.EnvTooLong(k, req.Env[k]):
			return 0, serviceErr(KindInvalid, "env %s: the value is longer than one variable of a process's environment may be (%d bytes with its name)", k, spec.MaxEnvEntry)
		}
	}
	for _, n := range req.Secrets {
		if err := checkSecretName(n); err != nil {
			return 0, err
		}
	}
	timeout := spec.DefaultJobTimeout
	if req.Timeout != "" {
		d, err := time.ParseDuration(req.Timeout)
		if err != nil || d <= 0 {
			return 0, serviceErr(KindInvalid, "timeout %q must be a positive duration like 30m or 2h", req.Timeout)
		}
		timeout = d
	}
	if timeout > spec.MaxRunTimeout {
		return 0, serviceErr(KindInvalid, "timeout %s is over the maximum of 24h", timeout)
	}
	return timeout, nil
}

func (s *Service) startRun(ctx context.Context, a Actor, app string, req RunRequest, o runOpts) (RunInfo, error) {
	ctx = a.with(ctx)
	if o.trigger != store.TriggerSchedule && !o.query && !o.system { // the scheduler acts for the spec's author; DBQuery checked its caller
		if err := s.canRun(ctx, a, app); err != nil {
			return RunInfo{}, err
		}
		if len(req.Secrets) > 0 {
			if err := s.canRunWithSecrets(ctx, a, app); err != nil {
				return RunInfo{}, err
			}
		}
	}
	if err := checkApp(app); err != nil {
		return RunInfo{}, err
	}
	var sc *store.Scoped
	if o.trigger == store.TriggerSchedule || o.system {
		sc = s.systemScope(a.Org) // the scheduler, for the spec's author; SheerGlass's own run
	} else {
		perm := authz.Deploy
		if o.query {
			perm = authz.DBRead
		}
		var err error
		if sc, err = s.scope(ctx, a, perm); err != nil {
			return RunInfo{}, err
		}
	}
	// The app's id first: the run is written only if the app is still
	// this one in its transaction (refuseChanging), whatever is read
	// between.
	appID, err := readAppID(ctx, sc, app)
	if err != nil {
		return RunInfo{}, err
	}
	if len(req.Secrets) > 0 && o.trigger == store.TriggerManual && !o.query {
		// A command given secrets can print them: from a web session, as
		// showing one does (needProof). DBQuery asked for it already.
		if err := s.needProof(ctx, a); err != nil {
			return RunInfo{}, err
		}
	}
	s.heldHook(heldRead, app)
	// 1. The app and the service.
	ri, err := s.runInputs(ctx, sc, app)
	if err != nil {
		return RunInfo{}, err
	}
	// 2. The request itself, and the image.
	timeout, err := checkRun(app, ri.app, req)
	if err != nil {
		return RunInfo{}, err
	}
	image := req.Image
	if image == "" {
		if image = ri.live[req.Service]; image == "" {
			return RunInfo{}, serviceErr(KindConflict, "%s/%s has no live image (no finished deployment): deploy the app first or give an image", app, req.Service)
		}
	} else if err := checkRunForm(image); err != nil {
		return RunInfo{}, err
	} else if err := checkRunImage(image); err != nil {
		return RunInfo{}, err
	}
	// The live image too: one stored before the rule may hold a password.
	// Its form is the app's own (an app stored with an odd image goes on).
	if !plainImageRef.MatchString(image) {
		return RunInfo{}, serviceErr(KindInvalid, "the image %s", oddAt)
	}
	envNames := slices.Sorted(maps.Keys(req.Env))
	// 3. The secrets, checked through the vault; the values are discarded.
	secretNames := slices.Clone(req.Secrets)
	slices.Sort(secretNames)
	secretNames = slices.Compact(secretNames)
	for _, n := range secretNames {
		if _, err := s.vault.Resolve(ctx, sc, app, n); errors.Is(err, store.ErrNotFound) {
			return RunInfo{}, serviceErr(KindNotFound, "secret %s is not set for %s", n, app)
		} else if err != nil {
			return RunInfo{}, fmt.Errorf("run: secret %s of %s: %w", n, app, err)
		}
	}
	// The service's node, as it resolves now and as it was last deployed.
	setup, err := ri.serviceSetup(ctx, req.Service, image)
	if err != nil {
		return RunInfo{}, &ServiceError{Kind: KindConflict, Message: err.Error()}
	}
	// A run starts with its service's env, secrets included, and a command
	// (and image) its caller chose: so a run of a service that holds
	// secrets needs secrets.read, as asking for secrets does. A job's
	// command and image are its spec's. A query's run carries none of its
	// service's env (prepareRun).
	if o.trigger == store.TriggerManual && !o.query && len(setup.Container.SecretEnv) > 0 {
		if err := s.canRunWithSecrets(ctx, a, app); err != nil {
			var se *ServiceError
			if errors.As(err, &se) && se.Kind == KindForbidden {
				return RunInfo{}, serviceErr(KindForbidden, "%s/%s holds secrets (%s), which a run's env carries: running a command in it needs the %s permission",
					app, req.Service, strings.Join(setup.Container.SecretEnv, ", "), authz.SecretsRead)
			}
			return RunInfo{}, err
		}
		// Its command can print them: from a web session, as showing one
		// does (needProof), whether or not it is given more.
		if err := s.needProof(ctx, a); err != nil {
			return RunInfo{}, err
		}
	}
	held, err := appNodeIDs(ctx, sc, app)
	if err != nil {
		return RunInfo{}, err
	}
	if len(held) == 0 {
		return RunInfo{}, serviceErr(KindConflict, "app %q is not deployed on any node: deploy it first", app)
	}
	if !slices.Contains(held, setup.NodeID) {
		return RunInfo{}, serviceErr(KindConflict, "the app's placement changed since its last deploy; redeploy first")
	}

	id, err := newRunID()
	if err != nil {
		return RunInfo{}, err
	}
	run := store.Run{
		Org: a.Org, ID: id, App: app, Service: req.Service, Job: o.job, Trigger: o.trigger, Actor: a.Name,
		NodeID: setup.NodeID, Image: image, Command: slices.Clone(req.Command), EnvNames: envNames,
		SecretNames: secretNames, PendingEnv: maps.Clone(req.Env), Timeout: timeout, State: store.RunQueued,
		CreatedAt: o.at, QueryFP: o.queryFP,
	}
	if run.CreatedAt.IsZero() {
		run.CreatedAt = time.Now()
	}
	fp, err := s.commandFingerprint(ctx, a.Org, appID, run.Service, run.Command)
	if err != nil {
		return RunInfo{}, err
	}
	s.heldHook(heldTx, app)
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := s.refuseChanging(ctx, sc.In(tx), app, appID); err != nil {
			return err
		}
		if err := sc.In(tx).InsertRun(ctx, run); err != nil {
			return err
		}
		if o.inTx != nil {
			if err := o.inTx(tx); err != nil {
				return err
			}
		}
		if o.trigger == store.TriggerSchedule {
			return nil // audited only if it fails (finishRun)
		}
		data := map[string]any{"run": id, "app": app, "service": req.Service, "image": shownImage(image),
			"program": audit.Program(run.Command), "command_fp": fp,
			"env": nonNil(envNames), "secrets": nonNil(secretNames), "timeout": timeout.String(), "trigger": o.trigger,
			"node": setup.NodeID}
		if o.job != "" {
			data["job"] = o.job
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "run.started",
			Target: app + "/" + req.Service, App: app, Data: data})
		return err
	})
	if err != nil {
		return RunInfo{}, err
	}
	s.wake.notify(nodeKey(setup.NodeID)) // the node fetches it now, not at its next poll
	return runInfo(run), nil
}

// hashAuditCommand is what an audit entry's command_fp is of.
const hashAuditCommand = "audit-command"

// commandFingerprint tells in org's audit log whether two runs of a service had
// the same command. It is keyed: without the server nobody can test a guess
// with it. And it is bound to the app, by its id, and the service: who may run
// commands in one app can't test a guess of another's by running it.
func (s *Service) commandFingerprint(ctx context.Context, org, appID, service string, argv []string) (string, error) {
	k, err := s.st.HashKey(ctx)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal([]any{org, appID, service, argv})
	if err != nil {
		return "", err
	}
	return k.Hash(hashAuditCommand, string(b)), nil
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

// runInfo is r as the owner sees it: never its pending env.
func runInfo(r store.Run) RunInfo {
	info := RunInfo{
		ID: r.ID, App: r.App, Service: r.Service, Job: r.Job, Trigger: r.Trigger, Actor: r.Actor, Image: r.Image,
		Command: nonNil(r.Command), EnvNames: nonNil(r.EnvNames), SecretNames: nonNil(r.SecretNames),
		State: r.State, ExitCode: r.ExitCode, Error: r.Error,
		CreatedAt: timePtr(r.CreatedAt), StartedAt: timePtr(r.StartedAt), FinishedAt: timePtr(r.FinishedAt),
		OutputLen: r.OutputLen, Query: r.QueryFP != "", QueryFingerprint: r.QueryFP,
	}
	if r.QueryFP != "" {
		info.QueryNeeds = string(queryPerm(r))
	}
	return info
}

// shownRunInfo is r as a reads it: a database query's command, fingerprint
// and output length only for whoever may read its output's kind on its app
// (queryPerm: db.read for one run as the read-only role, secrets.read for
// any other); anyone else sees that it exists and its state.
func (s *Service) shownRunInfo(ctx context.Context, a Actor, r store.Run) RunInfo {
	info := runInfo(r)
	if r.QueryFP != "" && s.can(ctx, a, queryPerm(r), r.App) != nil {
		info.Command, info.EnvNames, info.SecretNames = []string{}, []string{}, []string{}
		info.QueryFingerprint, info.OutputLen, info.Error = "", 0, ""
	}
	return info
}

// runFinished reports whether state is an end state.
func runFinished(state string) bool {
	return state != store.RunQueued && state != store.RunRunning
}

// sweepLostRuns finishes as failed the runs of sc's apps that will never
// be reported: fetched and not started within notStartedGrace, running
// more than lostRunGrace past their deadline, or queued and unfetched for
// unfetchedRunTTL, all judged at now (the scheduler's clock in JobTick,
// the real time elsewhere). A person's read sweeps the runs of the apps
// they read; the scheduler and a node's fetch sweep every app's. It writes
// no audit entry (Runs and RunInfo, which call it, are reads). A lost run
// of a scheduled job raises job.failed, on its own (not in a transaction):
// whoever sweeps it, a person's read included.
func (s *Service) sweepLostRuns(ctx context.Context, sc *store.Scoped, now time.Time) error {
	org := sc.Org()
	rows, err := sc.Q().QueryContext(ctx, `SELECT id, app, job, trigger, created_at, COALESCE(fetched_at,0), COALESCE(started_at,0), timeout_ns
		FROM runs WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
		AND state IN ('queued','running')`)
	if err != nil {
		return err
	}
	type lost struct{ id, app, job, trigger, why string }
	var found []lost
	for rows.Next() {
		var id, app, job, trigger string
		var created, fetched, started, timeout int64
		if err := rows.Scan(&id, &app, &job, &trigger, &created, &fetched, &started, &timeout); err != nil {
			rows.Close()
			return err
		}
		from := fetched
		if from == 0 {
			from = started
		}
		switch {
		case fetched != 0 && started == 0 && now.After(time.Unix(0, fetched).Add(notStartedGrace)):
			found = append(found, lost{id, app, job, trigger, "lost: the node took the run but never started it"})
		case from != 0 && now.After(time.Unix(0, from).Add(time.Duration(timeout)+lostRunGrace)):
			found = append(found, lost{id, app, job, trigger, "lost: the node did not report the run's end by its deadline"})
		case from == 0 && now.After(time.Unix(0, created).Add(unfetchedRunTTL)):
			found = append(found, lost{id, app, job, trigger, "lost: no node fetched the run within 24h"})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, l := range found {
		err := sc.FinishRun(ctx, l.id, store.RunFailed, nil, l.why, now)
		if err != nil && !errors.Is(err, store.ErrRunFinished) && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err == nil && l.trigger == store.TriggerSchedule {
			s.raiseJobFailed(ctx, nil, s.eventScope(org, nil), l.app, l.job, l.id, l.why)
		}
		if err == nil {
			if r, rerr := sc.Run(ctx, l.id); rerr == nil {
				s.endReaderSessions(ctx, org, r)
			}
		}
		s.wake.notify(runKey(org, l.id))
	}
	return nil
}

// handleRuns answers GET /v1/apps/{app}/runs?job= (Service.Runs).
func (s *Server) handleRuns(w http.ResponseWriter, r *http.Request, p principal) {
	app, ok := appName(w, r)
	if !ok {
		return
	}
	runs, err := s.Runs(r.Context(), p.as(r.Context()), app, r.URL.Query().Get("job"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, RunsResponse{Runs: runs})
}

// Runs lists app's runs, newest first; a non-empty job keeps that job's.
// Lost runs are marked failed first. An app a may not read (app.read) has
// none, as an unknown one has none.
func (s *Service) Runs(ctx context.Context, a Actor, app, job string) ([]RunInfo, error) {
	if err := checkApp(app); err != nil {
		return nil, err
	}
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return nil, err
	}
	if err := s.sweepLostRuns(ctx, sc, time.Now()); err != nil {
		return nil, err
	}
	rs, err := sc.Runs(ctx, app, job, 0)
	if err != nil {
		return nil, err
	}
	out := make([]RunInfo, 0, len(rs))
	for _, r := range rs {
		out = append(out, s.shownRunInfo(ctx, a, r))
	}
	return out, nil
}

// handleRunInfo answers GET /v1/runs/{id} (Service.RunInfo).
func (s *Server) handleRunInfo(w http.ResponseWriter, r *http.Request, p principal) {
	info, err := s.RunInfo(r.Context(), p.as(r.Context()), r.PathValue("id"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

// RunInfo returns one run; an unknown id is KindNotFound, and so is a run
// of an app a may not read (app.read).
func (s *Service) RunInfo(ctx context.Context, a Actor, id string) (RunInfo, error) {
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return RunInfo{}, err
	}
	if err := s.sweepLostRuns(ctx, sc, time.Now()); err != nil {
		return RunInfo{}, err
	}
	r, err := sc.Run(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return RunInfo{}, serviceErr(KindNotFound, "no such run")
	}
	if err != nil {
		return RunInfo{}, err
	}
	return s.shownRunInfo(ctx, a, r), nil
}

// handleRunOutput answers GET /v1/runs/{id}/output?from=&wait=
// (Service.RunOutput).
func (s *Server) handleRunOutput(w http.ResponseWriter, r *http.Request, p principal) {
	q := r.URL.Query()
	var from int64
	if v := q.Get("from"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "from must be a byte offset (0 or more)")
			return
		}
		from = n
	}
	var wait time.Duration
	if v := q.Get("wait"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			writeError(w, http.StatusBadRequest, "wait must be a duration like 25s")
			return
		}
		wait = d
	}
	out, err := s.RunOutput(r.Context(), p.as(r.Context()), r.PathValue("id"), from, wait)
	if err != nil {
		if ctxErr := r.Context().Err(); ctxErr != nil {
			return // the follower left
		}
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// RunOutput returns a run's kept output from offset from. It waits, up to
// wait (capped at 25 s), until there are bytes past from or the run has
// finished; a wait that runs out sweeps lost runs first, so a follower of a
// lost run sees it done. An unknown id is KindNotFound.
func (s *Service) RunOutput(ctx context.Context, a Actor, id string, from int64, wait time.Duration) (RunOutput, error) {
	// logs.read reads a run's output; db.read alone reads only that of a
	// query run as the read-only role (canReadRunOutput), which it starts.
	logsErr := s.canAny(ctx, a, authz.LogsRead)
	if logsErr != nil && s.canAny(ctx, a, authz.DBRead) != nil {
		return RunOutput{}, logsErr
	}
	if err := s.requireMember(a.with(ctx), a, "RunOutput"); err != nil {
		return RunOutput{}, err
	}
	org := a.Org
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return RunOutput{}, err
	}
	read := func() (RunOutput, error) {
		r, err := sc.Run(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return RunOutput{}, serviceErr(KindNotFound, "no such run")
		}
		if err != nil {
			return RunOutput{}, err
		}
		if err := s.canReadRunOutput(ctx, a, r); err != nil {
			return RunOutput{}, err
		}
		data, start, total, err := sc.RunOutput(ctx, id, from)
		if err != nil {
			return RunOutput{}, err
		}
		if data == nil {
			data = []byte{}
		}
		return RunOutput{Data: data, Start: start, Total: total, Done: runFinished(r.State)}, nil
	}
	ready := func(o RunOutput) bool { return len(o.Data) > 0 || o.Done }
	wait = min(max(wait, 0), maxRunWait)
	timer := s.waitClock().NewTimer(wait)
	defer timer.Stop()
	for {
		// Read before taking the wake channel, so an unknown or finished
		// run leaves no entry behind; read again after taking it, so a
		// write in between is not missed.
		out, err := read()
		if err != nil || ready(out) {
			return out, err
		}
		// The wake channel is released on every way out, so a follower
		// that is answered without a notify leaves no entry behind.
		woken, release := s.wake.hold(runKey(org, id))
		if out, err = read(); err != nil || ready(out) {
			release()
			return out, err
		}
		select {
		case <-woken:
			release()
		case <-timer.C():
			release()
			if err := s.sweepLostRuns(ctx, sc, time.Now()); err != nil {
				return RunOutput{}, err
			}
			return read()
		case <-ctx.Done():
			release()
			return RunOutput{}, ctx.Err()
		}
	}
}

// handleStopRun answers POST /v1/runs/{id}/stop (Service.StopRun).
func (s *Server) handleStopRun(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.StopRun(r.Context(), p.as(r.Context()), r.PathValue("id")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// StopRun asks for a run to be stopped and audits run.stop. A run no node
// has fetched yet is finished as stopped at once; otherwise its node is
// woken and stops it (SIGTERM, then SIGKILL after 10 s). An unknown run is
// KindNotFound, a finished one KindConflict.
func (s *Service) StopRun(ctx context.Context, a Actor, id string) error {
	ctx = a.with(ctx)
	if err := s.canAny(ctx, a, authz.Deploy); err != nil {
		return err
	}
	sc, err := s.scope(ctx, a, authz.Deploy)
	if err != nil {
		return err
	}
	r, err := sc.Run(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return serviceErr(KindNotFound, "no such run")
	}
	if err != nil {
		return err
	}
	if err := s.canRun(ctx, a, r.App); err != nil {
		return runRecordErr(err)
	}
	if runFinished(r.State) {
		return serviceErr(KindConflict, "run %s already finished (%s)", id, r.State)
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := requestRunStop(ctx, sc.In(tx), r, time.Now()); err != nil {
			return err
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "run.stop",
			Target: r.App + "/" + r.Service, App: r.App, Data: map[string]any{"run": id, "state": r.State}})
		return err
	})
	if err != nil {
		return err
	}
	s.wake.notify(runKey(a.Org, id))
	s.wake.notify(nodeKey(r.NodeID))
	return nil
}

// requestRunStop asks in tx for r to be stopped; a run no node has fetched
// yet is finished as stopped at once. The caller wakes r's followers and
// node once tx commits. sc is the caller's handle, bound to tx.
func requestRunStop(ctx context.Context, sc *store.Scoped, r store.Run, now time.Time) error {
	if err := sc.RequestStop(ctx, r.ID); err != nil {
		return err
	}
	if r.State == store.RunQueued && r.FetchedAt.IsZero() {
		if err := sc.FinishRun(ctx, r.ID, store.RunStopped, nil, "stopped before it started", now); err != nil &&
			!errors.Is(err, store.ErrRunFinished) {
			return err
		}
	}
	return nil
}

// Node side. A node sees and changes only its own runs; another node's run
// is answered as unknown.

// nodeRun returns the node's run id, through its handle nc; KindNotFound
// when it is unknown or another node's.
func (s *Service) nodeRun(ctx context.Context, nc *store.NodeScoped, id string) (store.Run, error) {
	r, err := nc.Run(ctx, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && r.NodeID != nc.Node()) {
		return store.Run{}, serviceErr(KindNotFound, "no such run")
	}
	return r, err
}

// handleNodeRuns answers GET /v1/nodes/{id}/runs?max= (Service.nodeRuns).
// Without max, every queued run is handed out.
func (s *Server) handleNodeRuns(w http.ResponseWriter, r *http.Request, p principal) {
	limit := -1
	if v := r.URL.Query().Get("max"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "max must be a number of runs (0 or more)")
			return
		}
		limit = n
	}
	if !s.requireSealCapability(w, r, p.nodeID) {
		return
	}
	out, err := s.nodeRuns(r.Context(), s.nodeScope(p), limit)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// nodeRuns hands the node its queued runs, oldest first and at most limit
// of them (limit is the node's free slots; negative means no limit), each resolved
// now (its pending env applied, then cleared from the row) and claimed so
// it is delivered once; the others stay queued for a later fetch. It also
// lists the ids of its running runs to stop, and hands out its pending
// copy-outs (copy.go) and log reads (nodelogs.go), which max does not
// cap. A queued run whose stop
// was asked for is finished as stopped instead; one that no longer
// resolves is finished as failed, its error naming names only.
func (s *Service) nodeRuns(ctx context.Context, nc *store.NodeScoped, limit int) (NodeRuns, error) {
	nodeID := nc.Node()
	orgs, err := nc.Orgs(ctx)
	if err != nil {
		return NodeRuns{}, err
	}
	// A node's fetch sweeps every app's lost runs, for SheerGlass, in each
	// organisation it serves.
	for _, org := range orgs {
		if err := s.sweepLostRuns(ctx, s.systemScope(org), time.Now()); err != nil {
			return NodeRuns{}, err
		}
	}
	// What is sent of an organisation goes only to a node whose key it
	// approved (unheldOrgs).
	open, held, err := s.unheldOrgs(ctx, nodeID, orgs)
	if err != nil {
		return NodeRuns{}, err
	}
	pending, err := nc.PendingRuns(ctx)
	if err != nil {
		return NodeRuns{}, err
	}
	out := NodeRuns{Runs: []NodeRun{}, Stops: []string{}}
	inputs := map[string]*runInputs{}
	for _, r := range pending {
		switch {
		case r.State == store.RunRunning:
			// Sent whatever the hold (unheldOrgs): the run's id alone.
			out.Stops = append(out.Stops, r.ID)
			continue
		case r.StopRequested:
			if err := s.endRun(ctx, nc, r.Org, r.ID, store.RunStopped, "stopped before it started"); err != nil {
				log.Printf("sheerglassd: run %s: stop before start: %v", r.ID, err)
			}
			continue
		case !r.FetchedAt.IsZero():
			continue // delivered already; the node reports it
		case held[r.Org]:
			if err := s.endRun(ctx, nc, r.Org, r.ID, store.RunFailed, keyHeldWhy); err != nil {
				log.Printf("sheerglassd: run %s: fail: %v", r.ID, err)
			}
			continue
		case r.Unopened:
			continue // its key may be back before it runs out
		case limit >= 0 && len(out.Runs) >= limit:
			continue // no free slot: stays queued
		}
		// A failure from here on is this run's alone: it is logged (store
		// errors carry no values) and the run skipped, and the runs
		// already claimed are still handed over. An unclaimed run is
		// offered again at the next fetch; a claimed one that is not
		// handed over is swept as lost.
		now := time.Now()
		claimed, err := nc.ClaimRun(ctx, r.ID, now)
		if err != nil {
			log.Printf("sheerglassd: run %s: claim: %v", r.ID, err)
			continue
		}
		if !claimed {
			continue
		}
		nr, why, err := s.prepareRun(ctx, inputs, r, now)
		switch {
		case errors.Is(err, store.ErrKeyHeld):
			why = "the node re-registered with a new key that awaits approval, and is sent nothing until it is approved"
		case err != nil:
			log.Printf("sheerglassd: run %s: prepare: %v", r.ID, err)
			why = "could not prepare the run: internal error"
		}
		if why != "" {
			// The server's own words, but for an error of the spec's that
			// may quote what it read.
			why = truncateText(s.redactError(ctx, s.eventScope(r.Org, nil), r.App, why), maxRunError)
			if err := s.endRun(ctx, nc, r.Org, r.ID, store.RunFailed, why); err != nil {
				log.Printf("sheerglassd: run %s: fail: %v", r.ID, err)
			} else if r.Trigger == store.TriggerSchedule {
				s.raiseJobFailed(ctx, nil, s.eventScope(r.Org, nil), r.App, r.Job, r.ID, why)
			}
			continue
		}
		out.Runs = append(out.Runs, nr)
	}
	out.Copies = s.copies.take(open, nodeID) // last: a failure above loses none
	out.Logs = s.logReads.take(open, nodeID)
	return out, nil
}

// endRun finishes a run of the node's (nc), of organisation org, that it
// never got and wakes its followers.
func (s *Service) endRun(ctx context.Context, nc *store.NodeScoped, org, id, state, why string) error {
	err := nc.FinishRun(ctx, id, state, nil, why, time.Now())
	if err != nil && !errors.Is(err, store.ErrRunFinished) {
		return err
	}
	s.wake.notify(runKey(org, id))
	return nil
}

// prepareRun resolves r's container. why is set (names only, never a
// value) when the run cannot be prepared; err is for store failures.
func (s *Service) prepareRun(ctx context.Context, inputs map[string]*runInputs, r store.Run, now time.Time) (NodeRun, string, error) {
	if r.Damaged {
		return NodeRun{}, "could not prepare the run: its stored command or env can't be read; start it again", nil
	}
	// Keyed by organisation and app: two organisations a node serves may
	// each have an app of the name.
	key := r.Org + "\x00" + r.App
	ri, ok := inputs[key]
	if !ok {
		var err error
		if ri, err = s.runInputs(ctx, s.systemScope(r.Org), r.App); err != nil {
			var se *ServiceError
			if errors.As(err, &se) {
				return NodeRun{}, "could not prepare the run: " + se.Message, nil
			}
			log.Printf("sheerglassd: run %s: %v", r.ID, err)
			return NodeRun{}, "could not prepare the run: internal error", nil
		}
		inputs[key] = ri
	}
	svc, ok := ri.app.Services[r.Service]
	if !ok {
		return NodeRun{}, fmt.Sprintf("could not prepare the run: service %q is no longer in the app", r.Service), nil
	}
	for _, k := range slices.Sorted(maps.Keys(r.PendingEnv)) {
		if slices.Contains(svc.Secrets, k) {
			return NodeRun{}, fmt.Sprintf("could not prepare the run: env %s is now a secret of %s/%s; start the run again without it", k, r.App, r.Service), nil
		}
	}
	setup, err := ri.serviceSetup(ctx, r.Service, r.Image)
	if err != nil {
		return NodeRun{}, "could not prepare the run: " + redact.Secrets(err.Error(), slices.Collect(maps.Values(r.PendingEnv))...), nil // every --env value is secret
	}
	if setup.NodeID != r.NodeID {
		return NodeRun{}, "could not prepare the run: the app's placement changed since its last deploy; redeploy first", nil
	}
	c := setup.Container
	// A database query (QueryFP) runs psql beside its service on the
	// service's networks, with nothing else of it: none of its env (its
	// secrets among it), none of its mounts. Any other run starts from its
	// service's container.
	env := maps.Clone(c.Env)
	mounts, volumes, secretEnv := c.Mounts, setup.Volumes, c.SecretEnv
	if r.QueryFP != "" {
		env, mounts, volumes, secretEnv = nil, nil, nil, nil
	}
	if env == nil {
		env = map[string]string{}
	}
	maps.Copy(env, r.PendingEnv)
	for _, n := range r.SecretNames {
		v, err := s.vault.Resolve(ctx, s.systemScope(r.Org), r.App, n)
		if errors.Is(err, store.ErrNotFound) {
			return NodeRun{}, fmt.Sprintf("could not prepare the run: secret %s is not set for %s", n, r.App), nil
		}
		if err != nil {
			return NodeRun{}, fmt.Sprintf("could not prepare the run: secret %s could not be read", n), nil
		}
		env[n] = v
	}
	deadline := now.Add(r.Timeout)
	run := model.Container{
		Name:     runContainerName(ri.in.Names, r.ID),
		Image:    c.Image,
		Env:      env,
		Mounts:   mounts,
		Networks: c.Networks,
		Labels: map[string]string{
			resolve.LabelManaged: "true", resolve.LabelOrg: r.Org, resolve.LabelApp: r.App,
			resolve.LabelRun: r.ID, resolve.LabelRunDeadline: strconv.FormatInt(deadline.Unix(), 10),
		},
		CPUs:     c.CPUs,
		MemoryMB: c.MemoryMB,
		Cmd:      slices.Clone(r.Command),
	}
	// Everything a run is given by name is sealed for a keyed node: the
	// service's secrets, the run's own secrets and its --env values (not
	// declared secret, but not for the wire in the clear either).
	run.SecretEnv = slices.Sorted(maps.Keys(secretNames(secretEnv, r.SecretNames, r.PendingEnv)))
	pub, keyed, err := nodePublicKey(ctx, s.st, r.NodeID)
	if err != nil {
		return NodeRun{}, "", err
	}
	if keyed {
		if err := sealContainerEnv(pub, &run); err != nil {
			return NodeRun{}, "", err
		}
	}
	return NodeRun{ID: r.ID, Container: run, Networks: setup.Networks, Volumes: volumes, Deadline: deadline.UTC()}, "", nil
}

// handleRunStarted answers POST /v1/nodes/{id}/runs/{run}/started
// (Service.startedRun).
func (s *Server) handleRunStarted(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.startedRun(r.Context(), s.nodeScope(p), r.PathValue("run")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// startedRun records that the node started its run. It is idempotent: a
// run already running on the node is accepted again (an agent that
// restarted reports the runs it adopts), and a run fetched long ago is
// accepted late as long as it has not finished. A finished (or stopped)
// run is KindConflict: the node must stop its container.
func (s *Service) startedRun(ctx context.Context, nc *store.NodeScoped, id string) error {
	r, err := s.nodeRun(ctx, nc, id)
	if err != nil {
		return err
	}
	org := r.Org
	if r.State == store.RunRunning {
		return nil
	}
	err = nc.StartRun(ctx, id, time.Now())
	if errors.Is(err, store.ErrRunFinished) {
		// Lost a race with another report of the start, finished, or
		// never fetched (it cannot be running before its node took it).
		r, rerr := nc.Run(ctx, id)
		if rerr == nil && r.State == store.RunRunning {
			return nil
		}
		if rerr == nil && r.State == store.RunQueued && r.FetchedAt.IsZero() {
			return serviceErr(KindConflict, "run %s was not handed to the node yet", id)
		}
		return serviceErr(KindConflict, "run %s already finished", id)
	}
	if err != nil {
		return err
	}
	s.wake.notify(runKey(org, id))
	return nil
}

// handleRunOutputChunk answers POST /v1/nodes/{id}/runs/{run}/output?offset=
// (Service.appendRunOutput): a raw body of at most 1 MiB.
func (s *Server) handleRunOutputChunk(w http.ResponseWriter, r *http.Request, p principal) {
	offset, err := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	if err != nil || offset < 0 {
		writeError(w, http.StatusBadRequest, "offset must be a byte offset (0 or more)")
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRunChunk))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "an output chunk is at most 1 MiB")
			return
		}
		writeError(w, http.StatusBadRequest, "could not read the chunk")
		return
	}
	total, err := s.appendRunOutput(r.Context(), s.nodeScope(p), r.PathValue("run"), offset, b)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, RunChunkResult{Total: total})
}

// appendRunOutput appends the node's chunk b at offset to its run's
// output (only at the current end; a resent or early chunk changes
// nothing) and returns the bytes accepted so far. Chunks after the finish
// are still kept: the last ones may arrive after it.
func (s *Service) appendRunOutput(ctx context.Context, nc *store.NodeScoped, id string, offset int64, b []byte) (int64, error) {
	r, err := s.nodeRun(ctx, nc, id)
	if err != nil {
		return 0, err
	}
	total, err := nc.AppendRunOutput(ctx, id, offset, b)
	if err != nil {
		return 0, err
	}
	s.wake.notify(runKey(r.Org, id))
	return total, nil
}

// handleRunFinish answers POST /v1/nodes/{id}/runs/{run}/finish
// (Service.finishRun).
func (s *Server) handleRunFinish(w http.ResponseWriter, r *http.Request, p principal) {
	var f runFinishIn
	if !readJSON(w, r, &f) {
		return
	}
	if err := s.finishRun(r.Context(), p.as(r.Context()), s.nodeScope(p), r.PathValue("run"), f); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// finishRun records how the node's run ended, once (KindConflict after
// that). It audits run.finished, in the run's organisation, for runs an
// owner started (one-off or a job run now) and for scheduled runs that
// failed or timed out, and raises job.failed for the latter in the same
// transaction.
func (s *Service) finishRun(ctx context.Context, a Actor, nc *store.NodeScoped, id string, f runFinishIn) error {
	ctx = a.with(ctx)
	switch f.State {
	case store.RunSucceeded, store.RunFailed, store.RunTimedOut, store.RunStopped:
	default:
		return serviceErr(KindInvalid, "state %q must be succeeded, failed, timed_out or stopped", f.State)
	}
	r, err := s.nodeRun(ctx, nc, id)
	if err != nil {
		return err
	}
	org := r.Org
	whyEnded := takeRunError(f.Error, r.Image)
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := nc.In(tx).FinishRun(ctx, id, f.State, f.ExitCode, whyEnded, time.Now()); err != nil {
			return err
		}
		failed := f.State == store.RunFailed || f.State == store.RunTimedOut
		if r.Trigger == store.TriggerSchedule && failed {
			why := whyEnded
			if why == "" && f.State == store.RunTimedOut {
				why = "timed out"
			}
			s.raiseJobFailed(ctx, tx, s.eventScope(org, tx), r.App, r.Job, id, why)
		}
		if r.Trigger == store.TriggerSchedule && !failed {
			return nil
		}
		data := map[string]any{"run": id, "state": f.State, "trigger": r.Trigger}
		if f.ExitCode != nil {
			data["exit_code"] = *f.ExitCode
		}
		if r.Job != "" {
			data["job"] = r.Job
		}
		if whyEnded != "" {
			data["error"] = whyEnded
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: a.Name, Action: "run.finished",
			Target: r.App + "/" + r.Service, App: r.App, Data: data})
		return err
	})
	if errors.Is(err, store.ErrRunFinished) {
		return serviceErr(KindConflict, "run %s was already finished", id)
	}
	if err != nil {
		return err
	}
	s.wake.notify(runKey(org, id))
	if f.State == store.RunStopped || f.State == store.RunTimedOut {
		s.endReaderSessions(ctx, org, r)
	}
	return nil
}

// truncateText cuts s to at most n bytes on a rune boundary, marking the
// cut with "...".
func truncateText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

// secretNames is the set of the names in lists and the keys of env.
func secretNames(lists ...any) map[string]bool {
	out := map[string]bool{}
	for _, l := range lists {
		switch v := l.(type) {
		case []string:
			for _, n := range v {
				out[n] = true
			}
		case map[string]string:
			for n := range v {
				out[n] = true
			}
		}
	}
	return out
}
