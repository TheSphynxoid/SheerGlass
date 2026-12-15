package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Proposals. An agent proposes a diagnosis and ordered actions on one app;
// each action is an API request it could make, judged by the gate on the
// proposal door and stored in full with the basis it was judged against.
// The agent's person decides the proposal (Task 14) and the server runs
// what they approve (Task 15). A proposal never carries a secret value.

const (
	// proposalTTL is how long an open proposal waits for its person.
	proposalTTL = 24 * time.Hour
	// maxProposalActions is the most actions one proposal holds.
	maxProposalActions = 10
	// maxDiagnosis and maxWhy are the longest diagnosis and why, in bytes.
	maxDiagnosis = 16 << 10
	maxWhy       = 1 << 10
)

// carefulWhyNot is why no action of a proposal runs on its own yet.
const carefulWhyNot = "careful mode: every action waits for the person"

// ProposalRequest is an agent's proposal: what it found and what it would
// do, in order.
type ProposalRequest struct {
	Diagnosis string           `json:"diagnosis"`
	Actions   []ProposedAction `json:"actions"`
}

// ProposedAction is one request a proposal would make: an HTTP method, a
// request path on /v1/ (with its query) and a JSON body, and why.
type ProposedAction struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
	Why    string          `json:"why"`
}

// ProposalView is a stored proposal as its agent and its person see it.
type ProposalView struct {
	ID      string `json:"id"`
	App     string `json:"app"`
	AppID   string `json:"app_id"`
	GrantID string `json:"grant_id"`
	Label   string `json:"label"`
	Client  string `json:"client"`
	// Person is the name of the grant's person, who alone decides; Mode
	// the grant's mode now (careful or auto); CanDecide is set for that
	// person, on a proposal still open. Read paths fill them.
	Person    string `json:"person,omitempty"`
	Mode      string `json:"mode,omitempty"`
	CanDecide bool   `json:"can_decide,omitempty"`
	Diagnosis string `json:"diagnosis"`
	// DiagnosisOmitted says why Diagnosis is empty: the reader lacks
	// logs.read on the app, and the diagnosis quotes its logs (Call 12).
	DiagnosisOmitted string               `json:"diagnosis_omitted,omitempty"`
	State            string               `json:"state"`
	CreatedAt        time.Time            `json:"created_at"`
	ExpiresAt        time.Time            `json:"expires_at"`
	DecidedAt        time.Time            `json:"decided_at,omitzero"`
	DecidedBy        string               `json:"decided_by,omitempty"`
	FinishedAt       time.Time            `json:"finished_at,omitzero"`
	Actions          []ProposalActionView `json:"actions"`
}

// ProposalActionView is one action of a proposal: its route, the request
// as stored (it carries no secret value), why, and the gate's verdict: Tag
// is "safe" or "risky", Reason what the request does (a risk rule's
// summary for a risky one), Auto whether it runs on its own and AutoWhyNot
// why not. Plan is what it would do, where the server can tell ahead.
type ProposalActionView struct {
	Idx        int             `json:"idx"`
	Method     string          `json:"method"`
	Route      string          `json:"route"`
	Request    json.RawMessage `json:"request"`
	Why        string          `json:"why"`
	Tag        string          `json:"tag"`
	Reason     string          `json:"reason"`
	Auto       bool            `json:"auto"`
	AutoWhyNot string          `json:"auto_why_not,omitempty"`
	Plan       any             `json:"plan,omitempty"`
	State      string          `json:"state"`
	Result     string          `json:"result,omitempty"`
	MadeID     string          `json:"made_id,omitempty"`
}

// handlePropose stores an agent's proposal on an app.
func (s *Server) handlePropose(w http.ResponseWriter, r *http.Request, p principal) {
	app, ok := appName(w, r)
	if !ok {
		return
	}
	var req ProposalRequest
	if !readJSON(w, r, &req) {
		return
	}
	res, err := s.Propose(r.Context(), p.as(r.Context()), app, req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}

// Propose stores a's proposal req on app, open for a's person for 24
// hours, replacing a's open proposal on the app. Only an agent proposes.
// Each action must be a request to a route of a proposable method, on
// this app, that a could make: the gate judges it on the proposal door
// (its tag and reason), and a request the gate or the route would refuse,
// or one carrying a secret value, refuses the whole proposal, naming the
// action ("action <n>: "). The diagnosis and each why are redacted with
// the app's vault values before they are stored.
func (s *Service) Propose(ctx context.Context, a Actor, app string, req ProposalRequest) (ProposalView, error) {
	ctx = a.with(ctx)
	if err := checkApp(app); err != nil {
		return ProposalView{}, err
	}
	if !a.IsAgent() {
		return ProposalView{}, serviceErr(KindForbidden, "only an agent proposes; a person acts directly")
	}
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return ProposalView{}, err
	}
	appID, err := readAppID(ctx, sc, app)
	if err != nil {
		return ProposalView{}, err
	}
	if appID == "" {
		return ProposalView{}, serviceErr(KindNotFound, "app %q not found", app)
	}
	if strings.TrimSpace(req.Diagnosis) == "" {
		return ProposalView{}, serviceErr(KindInvalid, "a proposal needs a diagnosis: what you found")
	}
	if len(req.Diagnosis) > maxDiagnosis {
		return ProposalView{}, serviceErr(KindInvalid, "the diagnosis is at most 16 KiB (%d bytes)", maxDiagnosis)
	}
	switch n := len(req.Actions); {
	case n == 0:
		return ProposalView{}, serviceErr(KindInvalid, "a proposal needs at least one action")
	case n > maxProposalActions:
		return ProposalView{}, serviceErr(KindInvalid, "a proposal holds at most %d actions", maxProposalActions)
	}
	for i, pa := range req.Actions {
		if len(pa.Why) > maxWhy {
			return ProposalView{}, serviceErr(KindInvalid, "action %d: why is at most 1 KiB (%d bytes)", i+1, maxWhy)
		}
	}
	redactFn, _, err := s.agentRedactor(ctx, a, app, authz.AppRead)
	if err != nil {
		return ProposalView{}, err
	}
	redactText := func(t string) string {
		if redactFn == nil {
			return t
		}
		return redactFn(t)
	}
	now := s.now()
	id, err := newToken()
	if err != nil {
		return ProposalView{}, err
	}
	prop := store.Proposal{ID: id, AppID: appID, GrantID: a.GrantID, AccountID: a.Account, Label: a.AgentLabel,
		ClientName: a.ClientName, Diagnosis: redactText(req.Diagnosis), State: store.ProposalOpen,
		CreatedAt: now, ExpiresAt: now.Add(proposalTTL)}
	for i, pa := range req.Actions {
		act, err := s.judgeAction(ctx, a, app, appID, i, pa)
		if err != nil {
			return ProposalView{}, err
		}
		act.Why = redactText(pa.Why)
		prop.Actions = append(prop.Actions, act)
	}
	b, err := s.basisOf(ctx, sc, a, appID)
	if err != nil {
		return ProposalView{}, err
	}
	if prop.Basis, err = marshalCanonical(b); err != nil {
		return ProposalView{}, err
	}
	methods := make([]string, 0, len(prop.Actions))
	for _, act := range prop.Actions {
		methods = append(methods, act.Method)
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := sc.In(tx).PutProposal(ctx, prop); err != nil {
			return err
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "proposal.create", Target: id, App: app,
			Data: map[string]any{"app": app, "actions": methods}})
		return err
	})
	if err != nil {
		return ProposalView{}, err
	}
	return proposalView(prop, app, now), nil
}

// judgeAction checks the proposal's action i (pa) on app (id appID) as a's
// request, and answers it as stored: its route, its request in full and
// its hash, and the gate's tag and reason. Every refusal names the action.
func (s *Service) judgeAction(ctx context.Context, a Actor, app, appID string, i int, pa ProposedAction) (store.ProposalAction, error) {
	n := i + 1
	refuse := func(kind Kind, format string, args ...any) (store.ProposalAction, error) {
		return store.ProposalAction{}, serviceErr(kind, "action %d: %s", n, fmt.Sprintf(format, args...))
	}
	rt, req, msg := matchAction(ctx, pa)
	if msg != "" {
		return refuse(KindInvalid, "%s", msg)
	}
	dec, err := s.agentGate(ctx, a, rt, req, doorProposal)
	if err != nil {
		return store.ProposalAction{}, err
	}
	if dec.Verdict == gateRefuse {
		return refuse(KindForbidden, "%s", dec.Reason)
	}
	if !methodTable[rt.method].proposable {
		return refuse(KindInvalid, "%s %s cannot be proposed: a proposal holds an app's deploys, restarts, runs, backups, env changes and piped secrets; read directly",
			req.Method, rt.pattern)
	}
	got, err := s.holdAppID(ctx, a, req)
	if err != nil {
		return store.ProposalAction{}, err
	}
	if got != appID {
		return refuse(KindInvalid, "every action of a proposal acts on its app, %s", app)
	}
	if perm, err := s.admits(ctx, a, rt.access, req.Path["app"]); err != nil {
		if code, _ := ErrorStatus(err); code == http.StatusInternalServerError {
			return store.ProposalAction{}, err
		}
		_, m := refusal(err, perm)
		return refuse(KindForbidden, "%s", m)
	}
	if !holdAllowed(ctx, a.Access, a.Org, rt.method, appID) {
		return refuse(KindForbidden, "forbidden: this needs the %s permission", MethodPerms[rt.method].Perm)
	}
	if dec.Risk.Refused {
		return refuse(KindInvalid, "the server would refuse this request as it stands")
	}
	if hasSecretValue(req.Body, dec.Risk.SecretFields) {
		return refuse(KindForbidden, "forbidden: a proposal never carries a secret value; pipe the secret instead (from)")
	}
	if rt.method == "SetSecret" {
		var body SecretValueRequest
		if !decodeBody(req, &body) || body.From == "" {
			return refuse(KindInvalid, "a proposed secret is piped: give from, never value")
		}
	}
	full, _, err := canonicalRequest(req, nil)
	if err != nil {
		return store.ProposalAction{}, err
	}
	_, hash, err := canonicalRequest(req, dec.Risk.SecretFields)
	if err != nil {
		return store.ProposalAction{}, err
	}
	summary := dec.Risk.Summary
	if !dec.Risk.Risky {
		summary = carefulSummary(rt, req)
	}
	return store.ProposalAction{Idx: i, AppID: appID, Method: rt.method, Pattern: rt.pattern, Request: full, RequestHash: hash,
		Summary: summary, Risky: dec.Risk.Risky, AutoReason: carefulWhyNot, State: store.ActionWaiting}, nil
}

// proposalView is p, on the app named app, as its agent and person see it.
func proposalView(p store.Proposal, app string, now time.Time) ProposalView {
	v := ProposalView{ID: p.ID, App: app, AppID: p.AppID, GrantID: p.GrantID, Label: p.Label, Client: p.ClientName,
		Diagnosis: p.Diagnosis, State: p.State, CreatedAt: p.CreatedAt, ExpiresAt: p.ExpiresAt, DecidedAt: p.DecidedAt,
		DecidedBy: p.DecidedBy, FinishedAt: p.FinishedAt, Actions: []ProposalActionView{}}
	if v.State == store.ProposalOpen && !p.ExpiresAt.After(now) {
		v.State = store.ProposalExpired // the sweep has not reached it yet
	}
	for _, act := range p.Actions {
		tag := "safe"
		if act.Risky {
			tag = "risky"
		}
		av := ProposalActionView{Idx: act.Idx, Method: act.Method, Route: act.Pattern, Request: act.Request, Why: act.Why,
			Tag: tag, Reason: act.Summary, Auto: act.State == store.ActionAuto, State: act.State, Result: act.Result, MadeID: act.MadeID}
		if !av.Auto {
			av.AutoWhyNot = act.AutoReason
		}
		v.Actions = append(v.Actions, av)
	}
	return v
}

// hasSecretValue reports whether body holds a value at any of fields (a
// value other than null, "", {} or []).
func hasSecretValue(body json.RawMessage, fields []string) bool {
	if len(bytes.TrimSpace(body)) == 0 || len(fields) == 0 {
		return false
	}
	var v any
	if json.Unmarshal(body, &v) != nil {
		return true // not judged: the handler refuses it, and nothing of it is kept
	}
	found := false
	for _, f := range fields {
		replaceAt(v, strings.Split(f, "."), func(x any) any {
			switch t := x.(type) {
			case nil:
			case string:
				found = found || t != ""
			case map[string]any:
				found = found || len(t) > 0
			case []any:
				found = found || len(t) > 0
			default:
				found = true
			}
			return x
		})
	}
	return found
}

// Matching a proposed action to its route: a mux of every perm route,
// whose handlers only record the pattern they matched, as ServeMux would
// for the same request.

type actionMatchKey struct{}

type actionMatch struct {
	rt   route
	path map[string]string
}

var (
	actionMuxOnce sync.Once
	actionMux     *http.ServeMux
	// actionRoutes is routeTable, set at init: routeTable's handlers reach
	// matchAction, so it cannot name routeTable itself.
	actionRoutes []route
)

func init() { actionRoutes = routeTable }

func proposalMux() *http.ServeMux {
	actionMuxOnce.Do(func() {
		actionMux = http.NewServeMux()
		seen := map[string]bool{}
		for _, rt := range actionRoutes {
			if rt.method == "" || seen[rt.pattern] {
				continue
			}
			seen[rt.pattern] = true
			rt := rt
			actionMux.HandleFunc(rt.pattern, func(_ http.ResponseWriter, r *http.Request) {
				if m, ok := r.Context().Value(actionMatchKey{}).(*actionMatch); ok {
					m.rt = rt
					m.path = map[string]string{}
					for _, pv := range pathValueRe.FindAllStringSubmatch(rt.pattern, -1) {
						m.path[pv[1]] = r.PathValue(pv[1])
					}
				}
			})
		}
	})
	return actionMux
}

// discardWriter is a ResponseWriter that keeps nothing.
type discardWriter struct{ h http.Header }

func (d *discardWriter) Header() http.Header {
	if d.h == nil {
		d.h = http.Header{}
	}
	return d.h
}
func (*discardWriter) Write(b []byte) (int, error) { return len(b), nil }
func (*discardWriter) WriteHeader(int)             {}

// matchAction finds pa's route, as the API's mux would, and reads pa as
// that route's request. A message says why it has none.
func matchAction(ctx context.Context, pa ProposedAction) (route, HeldRequest, string) {
	method := pa.Method
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
	default:
		return route{}, HeldRequest{}, fmt.Sprintf("method %q is not GET, POST, PUT, PATCH or DELETE", pa.Method)
	}
	u, err := url.Parse(pa.Path)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Fragment != "" || !strings.HasPrefix(u.Path, "/v1/") {
		return route{}, HeldRequest{}, "path must be an API path on /v1/, with its query and nothing else"
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return route{}, HeldRequest{}, "the query does not parse: " + err.Error()
	}
	for k, vs := range q {
		if len(vs) > 1 {
			return route{}, HeldRequest{}, fmt.Sprintf("the query gives %q more than once: give each parameter once", k)
		}
	}
	body := bytes.TrimSpace(pa.Body)
	if len(body) > 0 {
		if len(body) > maxHeldBody {
			return route{}, HeldRequest{}, "the body is at most 1 MiB"
		}
		if !json.Valid(body) || trailingJSON(body) {
			return route{}, HeldRequest{}, "the body is one JSON value"
		}
	}
	m := &actionMatch{}
	r, err := http.NewRequestWithContext(context.WithValue(ctx, actionMatchKey{}, m), method, "http://proposal.invalid"+u.RequestURI(), nil)
	if err != nil {
		return route{}, HeldRequest{}, "path must be an API path on /v1/, with its query and nothing else"
	}
	proposalMux().ServeHTTP(&discardWriter{}, r)
	if m.rt.pattern == "" {
		return route{}, HeldRequest{}, fmt.Sprintf("no API route takes %s %s", method, u.Path)
	}
	return m.rt, HeldRequest{Method: method, Pattern: m.rt.pattern, Path: m.path, Query: q, Body: json.RawMessage(body)}, ""
}
