package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Env a person has not seen. An agent may change the env of an app that
// holds no secrets without approval (envRule, deployRisk). Such a value must
// not meet a secret unseen later: it is remembered as unseen, per variable
// ("<service>.<NAME>") and per layer (an override, or the spec file's
// entry), until a person sets it, confirms it with its value (ConfirmEnv), or
// approves a deploy whose approval said, with its value, that it is unseen
// (unseenMention). It is named with its value in the approval of an agent's
// deploy of the app once the app holds secrets, in the warnings of a person's
// deploy, and on the Env page and in `env`.
//
// The state is kept in the audit log, in the entries of envSeenActions about
// the app (by its id), each with the change it makes: the names it marks
// (envAddKey) and clears (envDelKey), as "ov:<service>.<NAME>" or
// "file:<service>.<NAME>". The first entry of an app with none, and the
// entry a move writes in the target organisation (env.carry), hold the whole
// state instead (envBaseKey), which replaces what came before. Each entry is
// read and written in the transaction that changes the state, and an entry
// stays small whatever the app holds.
//
// An app with no recorded state yet (one from before v0.19.0) starts with
// the overrides an agent set (its latest env.set carries an agent's grant)
// as unseen: those versions let such a value through.
const (
	envBaseKey     = "env_unseen_base"
	envAddKey      = "env_unseen_add"
	envDelKey      = "env_unseen_del"
	envCarryAction = "env.carry"
)

var envSeenActions = []string{"env.set", "env.reset", "env.confirm", "deploy.start", envCarryAction}

// envSeen is the state: the unseen overrides and spec file entries. base:
// nothing recorded it yet, so the next entry writes it whole; was, the
// state as read, from which an entry's change is taken.
type envSeen struct {
	ov, file map[string]bool
	base     bool
	was      map[string]bool
	// unknown: an entry since the last whole state can't be opened, so what
	// a person has seen can't be told: every variable of the app counts as
	// unseen (fails closed) until a person confirms it, and base writes the
	// state whole again then.
	unknown bool
}

// unseenUnknownWhy is why every variable counts as unseen when an entry
// can't be opened.
const unseenUnknownWhy = "an entry of the audit log that records which values a person has seen can't be opened, " +
	"so no value of this app counts as seen until a person confirms it"

func newEnvSeen() envSeen {
	return envSeen{ov: map[string]bool{}, file: map[string]bool{}, was: map[string]bool{}}
}

// layered is the state as "ov:" and "file:" names.
func (e envSeen) layered() map[string]bool {
	out := map[string]bool{}
	for n := range e.ov {
		out["ov:"+n] = true
	}
	for n := range e.file {
		out["file:"+n] = true
	}
	return out
}

func (e *envSeen) apply(names []string, on bool) {
	for _, n := range names {
		layer, v, _ := strings.Cut(n, ":")
		set := e.ov
		if layer == "file" {
			set = e.file
		}
		if on {
			set[v] = true
		} else {
			delete(set, v)
		}
	}
}

func dataNames(v any) []string {
	var out []string
	switch l := v.(type) {
	case []any:
		for _, x := range l {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	case []string:
		out = l
	}
	return out
}

// readEnvSeen reads app's state through sc (a transaction's handle when the
// caller changes it). An app with no id has none.
func (s *Service) readEnvSeen(ctx context.Context, sc *store.Scoped, app string) (envSeen, error) {
	id, err := readAppID(ctx, sc, app)
	if err != nil || id == "" {
		e := newEnvSeen()
		e.base = true
		return e, err
	}
	return s.readEnvSeenOf(ctx, sc, app, id)
}

// readEnvSeenOf is readEnvSeen of the app called app with id.
func (s *Service) readEnvSeenOf(ctx context.Context, sc *store.Scoped, app, id string) (envSeen, error) {
	e := newEnvSeen()
	var es []audit.Entry
	for _, act := range envSeenActions {
		l, err := s.log.List(ctx, sc, audit.Filter{Action: act, AppID: id})
		if err != nil {
			return e, err
		}
		es = append(es, l...)
	}
	slices.SortFunc(es, func(a, b audit.Entry) int { return int(a.Seq - b.Seq) })
	found := false
	for _, x := range es {
		if x.Unreadable {
			e.unknown, found = true, true
			continue
		}
		if b, ok := x.Data[envBaseKey]; ok {
			e.ov, e.file = map[string]bool{}, map[string]bool{}
			e.apply(dataNames(b), true)
			e.unknown, found = false, true
		}
		if v, ok := x.Data[envAddKey]; ok {
			e.apply(dataNames(v), true)
			found = true
		}
		if v, ok := x.Data[envDelKey]; ok {
			e.apply(dataNames(v), false)
			found = true
		}
	}
	if e.unknown {
		// Every variable of the app, as it is now, is unseen.
		e.base = true
		ovr, err := sc.Overrides(ctx, app)
		if err != nil {
			return e, err
		}
		for _, o := range ovr {
			if sn, name, ok := strings.Cut(o.Path, ".env."); ok {
				e.ov[sn+"."+name] = true
			}
		}
		if sp, err := storedApp(ctx, sc, app); err == nil && sp != nil {
			for sn, svc := range sp.Services {
				for k := range svc.Env {
					e.file[sn+"."+k] = true
				}
			}
		} else if err != nil && !unreadable(err) {
			return e, err
		}
		e.was = e.layered()
		return e, nil
	}
	if !found {
		// Nothing recorded: an override whose latest env.set an agent made
		// starts as unseen.
		e.base = true
		ovr, err := sc.Overrides(ctx, app)
		if err != nil {
			return e, err
		}
		latest := map[string]audit.Entry{}
		for _, x := range es {
			if x.Action != "env.set" {
				continue
			}
			sn, _ := x.Data["service"].(string)
			name, _ := x.Data["name"].(string)
			latest[sn+"."+name] = x // ascending: the last is the latest
		}
		for _, o := range ovr {
			if sn, name, ok := strings.Cut(o.Path, ".env."); ok {
				if x, ok := latest[sn+"."+name]; ok && x.Data["grant"] != nil {
					e.ov[sn+"."+name] = true
				}
			}
		}
	}
	e.was = e.layered()
	return e, nil
}

// put writes the state's change into an entry's data: the whole state when
// none was recorded, else what it marks and clears (nothing when neither).
func (e envSeen) put(data map[string]any) {
	now := e.layered()
	if e.base {
		data[envBaseKey] = slices.Sorted(maps.Keys(now))
		return
	}
	var add, del []string
	for n := range now {
		if !e.was[n] {
			add = append(add, n)
		}
	}
	for n := range e.was {
		if !now[n] {
			del = append(del, n)
		}
	}
	if len(add) > 0 {
		slices.Sort(add)
		data[envAddKey] = add
	}
	if len(del) > 0 {
		slices.Sort(del)
		data[envDelKey] = del
	}
}

// clear marks names seen.
func (e envSeen) clear(names ...string) {
	for _, n := range names {
		delete(e.ov, n)
		delete(e.file, n)
	}
}

// now are the unseen variables of sp (the spec file, nil for none) under
// ovr: an override marked unseen, and a file entry marked unseen that no
// override hides. Sorted.
func (e envSeen) now(sp *spec.App, ovr []store.Override) []string {
	over := map[string]bool{}
	var out []string
	for _, o := range ovr {
		if sn, name, ok := strings.Cut(o.Path, ".env."); ok {
			n := sn + "." + name
			over[n] = true
			if e.ov[n] {
				out = append(out, n)
			}
		}
	}
	if sp != nil {
		for sn, svc := range sp.Services {
			for k := range svc.Env {
				if n := sn + "." + k; !over[n] && e.file[n] {
					out = append(out, n)
				}
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// envValues are the raw values of the variables of sp under ovr, by
// "<service>.<NAME>": an override wins over the file's entry.
func envValues(sp *spec.App, ovr []store.Override) map[string]string {
	out := map[string]string{}
	if sp != nil {
		for sn, svc := range sp.Services {
			for k, v := range svc.Env {
				out[sn+"."+k] = v
			}
		}
	}
	for _, o := range ovr {
		if sn, name, ok := strings.Cut(o.Path, ".env."); ok {
			out[sn+"."+name] = o.Value
		}
	}
	return out
}

// valueSHA256 is the hex SHA-256 of an env value: what a confirmation names.
func valueSHA256(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// maxCodeValue is how much of an env value an approval shows.
const maxCodeValue = 120

// codeValue is an env value as an approval shows it, cut and escaped as other
// request text is; one shown otherwise than it is carries the start of its
// hash, so that the text names one value only.
func codeValue(v string) string {
	c := codeUpTo(v, maxCodeValue)
	if c != "`"+v+"`" {
		c += " (sha256 " + valueSHA256(v)[:16] + ")"
	}
	return c
}

// shownWhole reports whether an approval shows v whole: one cut at
// maxCodeValue is seen only in part, and no approval clears it (only a
// confirmation, where the Env page shows it whole).
func shownWhole(v string) bool { return len([]rune(oneLine(v))) <= maxCodeValue }

// approvalShows reports whether the approved summary says mention of a value
// shown whole.
func approvalShows(summary, mention, v string) bool {
	return shownWhole(v) && strings.Contains(summary, mention)
}

// seenMention is a variable with its value, as an approval shows it.
func seenMention(n, v string) string { return codeVar(n) + " = " + codeValue(v) }

// unseenTag follows a variable's value where it was set by an agent and seen
// by no person.
const unseenTag = " (set by an agent, seen by no person)"

// unseenMention says, with its value, that a variable is unseen: only an
// approval that says this clears it.
func unseenMention(n, v string) string { return seenMention(n, v) + unseenTag }

// fileEnvChanges are the spec file env entries ("<service>.<NAME>") next adds
// or changes against prev (nil for none). Sorted.
func fileEnvChanges(prev, next *spec.App) []string {
	var out []string
	for sn, svc := range next.Services {
		var old map[string]string
		if prev != nil {
			old = prev.Services[sn].Env
		}
		for k, v := range svc.Env {
			if was, ok := old[k]; !ok || was != v {
				out = append(out, sn+"."+k)
			}
		}
	}
	slices.Sort(out)
	return out
}

// codeVar is a variable's name between backticks, whole: an approval must
// name every one exactly. The names are checked forms (service names and
// envName), which hold no backtick; any other is shown as code shows it.
func codeVar(n string) string {
	if _, _, err := envName(n); err != nil {
		return code(n)
	}
	return "`" + n + "`"
}

// deployEnvSeen updates the state of app in a deploy's transaction txs: prev
// is the spec stored before it (nil for none), sp the one it stores. What an
// agent's deploy adds or changes in the file is unseen, unless the approved
// summary showed it with its value; a mark the summary said was unseen, with
// the value it has, is cleared; what a person's deploy changes is theirs. It
// returns the state as it is after the deploy.
func (s *Service) deployEnvSeen(ctx context.Context, a Actor, txs *store.Scoped, app string, prev, sp *spec.App) (envSeen, error) {
	e, err := s.readEnvSeen(ctx, txs, app)
	if err != nil {
		return e, err
	}
	ovr, err := txs.Overrides(ctx, app)
	if err != nil {
		return e, err
	}
	changed := fileEnvChanges(prev, sp)
	summary, approvedReq := approvalSummary(ctx)
	if a.IsAgent() && approvedReq {
		for n := range e.ov {
			if v, ok := overrideValue(ovr, n); ok && approvalShows(summary, unseenMention(n, v), v) {
				delete(e.ov, n)
			}
		}
		for n := range e.file {
			if v, ok := fileValue(sp, n); ok && !slices.Contains(changed, n) && approvalShows(summary, unseenMention(n, v), v) {
				delete(e.file, n)
			}
		}
	}
	for _, n := range changed {
		v, _ := fileValue(sp, n)
		switch {
		case !a.IsAgent():
			delete(e.file, n) // the person's own file
		case approvedReq && approvalShows(summary, seenMention(n, v), v):
			delete(e.file, n) // shown with its value, and approved
		default:
			e.file[n] = true
		}
	}
	for n := range e.file {
		if _, ok := fileValue(sp, n); !ok {
			delete(e.file, n)
		}
	}
	return e, nil
}

func overrideValue(ovr []store.Override, n string) (string, bool) {
	for _, o := range ovr {
		if sn, name, ok := strings.Cut(o.Path, ".env."); ok && sn+"."+name == n {
			return o.Value, true
		}
	}
	return "", false
}

func fileValue(sp *spec.App, n string) (string, bool) {
	if sp == nil {
		return "", false
	}
	sn, k, _ := strings.Cut(n, ".")
	v, ok := sp.Services[sn].Env[k]
	return v, ok
}

// unseenMeetsSecrets are the variables of sp (as stored now, under the
// overrides read through txs) that no person has seen, each with its value
// (seenMention), when the app holds secrets; none otherwise. names are the
// variables alone.
func (s *Service) unseenMeetsSecrets(ctx context.Context, txs *store.Scoped, app string, sp *spec.App, seen envSeen) (names, shown []string, err error) {
	ovr, err := txs.Overrides(ctx, app)
	if err != nil {
		return nil, nil, err
	}
	names = seen.now(sp, ovr)
	if len(names) == 0 {
		return nil, nil, nil
	}
	held, err := s.appHoldsSecrets(ctx, txs, app, sp)
	if err != nil || !held {
		return nil, nil, err
	}
	vals := envValues(sp, ovr)
	for _, n := range names {
		shown = append(shown, seenMention(n, vals[n]))
	}
	return names, shown, nil
}

// unseenWarning is the warning of a deploy that carries the unseen variables
// names (shown with their values) into an app that holds secrets.
func unseenWarning(app string, names, shown []string) string {
	return fmt.Sprintf("an agent set %s without approval, and no person has seen %s since; the app holds secrets now: "+
		"check them on the Env page, then confirm them there or with `sheerglass env confirm %s %s`",
		strings.Join(shown, ", "), pronoun(len(names)), app, strings.Join(names, " "))
}

func pronoun(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

// handleConfirmEnv answers POST /v1/apps/{app}/env/confirm
// (Service.ConfirmEnv).
func (s *Server) handleConfirmEnv(w http.ResponseWriter, r *http.Request, p principal) {
	var req EnvConfirmRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.ConfirmEnv(r.Context(), p.as(r.Context()), r.PathValue("app"), req.Vars); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ConfirmEnv records that a person has seen app's env variables vars as they
// are: each names the SHA-256 of the value the person saw (EnvVar's
// UnseenSHA256), and one whose value is another now is refused, so that what
// changed since is not confirmed unseen. The variables are named no more. An
// agent may not (it would clear its own mark). Audited as env.confirm, with
// the names.
func (s *Service) ConfirmEnv(ctx context.Context, a Actor, app string, vars []EnvConfirmVar) error {
	ctx = a.with(ctx)
	if a.IsAgent() {
		return serviceErr(KindForbidden, "agents cannot confirm env variables; ask the person to do it")
	}
	if err := checkApp(app); err != nil {
		return err
	}
	if len(vars) == 0 {
		return serviceErr(KindInvalid, "name at least one variable, as <service>.<NAME>, with the SHA-256 of its value")
	}
	names := make([]string, len(vars))
	for i, v := range vars {
		if _, _, err := envName(v.Name); err != nil {
			return err
		}
		names[i] = v.Name
	}
	sc, err := s.scope(ctx, a, authz.EnvWrite)
	if err != nil {
		return err
	}
	return s.st.Tx(ctx, func(tx *store.Store) error {
		txs := sc.In(tx)
		id, err := readAppID(ctx, txs, app)
		if err != nil {
			return err
		}
		if id == "" {
			return serviceErr(KindNotFound, "no app %q", app)
		}
		sp, err := storedApp(ctx, txs, app)
		if err != nil {
			return err
		}
		ovr, err := txs.Overrides(ctx, app)
		if err != nil {
			return err
		}
		vals := envValues(sp, ovr)
		for _, v := range vars {
			now, ok := vals[v.Name]
			if !ok {
				return serviceErr(KindInvalid, "app %q has no env variable %s", app, v.Name)
			}
			if valueSHA256(now) != strings.ToLower(v.ValueSHA256) {
				return serviceErrCode(KindConflict, CodeRetry, "the value of %s changed since it was shown: look at it again, then confirm", v.Name)
			}
		}
		e, err := s.readEnvSeen(ctx, txs, app)
		if err != nil {
			return err
		}
		// Only the layer whose value was checked: the override where there
		// is one (the file entry behind it stays as it is), else the file's.
		for _, n := range names {
			if _, over := overrideValue(ovr, n); over {
				delete(e.ov, n)
			} else {
				delete(e.file, n)
			}
		}
		data := map[string]any{"app": app, "names": slices.Sorted(slices.Values(names))}
		e.put(data)
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "env.confirm", Target: app, App: app, Data: data})
		return err
	})
}

// carryEnvSeen writes e, an app's state read in the source organisation of a
// move, whole into the target's log through to (bound to the move's
// transaction), for the app now called app.
func (s *Service) carryEnvSeen(ctx context.Context, to *store.Scoped, app string, e envSeen) error {
	data := map[string]any{"app": app}
	e.base = true
	e.put(data)
	_, err := s.log.With(to).Append(ctx, audit.Entry{OrgID: to.Org(), Actor: ActorSystem, Action: envCarryAction, Target: app, App: app, Data: data})
	return err
}
