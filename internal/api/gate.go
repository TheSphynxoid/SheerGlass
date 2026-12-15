package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The agent gate. Every door an agent's request comes through (the HTTP
// API today; proposals and /mcp later) asks agentGate first, and only a
// gateRun (or a spent ticket on a gateHold) reaches the handler.

// agentDoors names every function that takes an agent's request to a
// handler or a service method: each calls the gate (agentGate, directly or
// through holdGate) before it (TestAgentDoorsListed).
var agentDoors = map[string]string{
	"Server.perm":         "HTTP: holdGate → agentGate",
	"Service.judgeAction": "proposal: agentGate on doorProposal judges each action of a proposal; nothing runs",
	"Service.startAction": "proposal worker: agentGate(doorProposal) judges an approved action again, then runAction",
	"Service.runAction":   "proposal worker: agentGate(doorProposal) → dispatchAs (startAction judged it just before)",
	"mcpServer.callTool":  "MCP: agentGate(doorMCP) → dispatchAs",
}

// gateDoor is the door a request came through.
type gateDoor string

const (
	doorHTTP     gateDoor = "http"
	doorProposal gateDoor = "proposal"
	doorMCP      gateDoor = "mcp"
)

// gateVerdict is what the gate decided.
type gateVerdict int

const (
	gateRun    gateVerdict = iota + 1 // the request runs
	gateHold                          // it waits for a person's approval (a hold and a ticket)
	gateWait                          // on the proposal door: it waits for the person's decision on the proposal
	gateRefuse                        // never for agents
	gateAuto                          // runs under an auto entry (Release 3)
)

func (v gateVerdict) String() string {
	switch v {
	case gateRun:
		return "run"
	case gateHold:
		return "hold"
	case gateWait:
		return "wait"
	case gateRefuse:
		return "refuse"
	case gateAuto:
		return "auto"
	}
	return fmt.Sprintf("gateVerdict(%d)", int(v))
}

// gateDecision is the gate's answer about one request.
type gateDecision struct {
	Verdict   gateVerdict
	Risk      Risk   // the rule's verdict, agents.extra_risky applied
	Reads     bool   // the request only reads (gateReads)
	Reason    string // shown to the person and the agent; never a value
	AutoEntry string // the auto entry it runs under (Release 3)
}

// carefulSuffix ends the summary of a write that careful mode holds and
// no risk rule would have.
const carefulSuffix = " (careful mode: every write waits for the person)"

// agentGate judges an agent's request req to route rt. Order:
// never-for-agents, the risk rules (agents.extra_risky included), reads,
// then the mode. A request the rules hold is held whatever the mode; a
// read runs; any other write waits for the person in careful mode (and,
// until auto mode lands, in every mode). doorProposal answers gateWait
// where the other doors answer gateHold. A non-agent actor is an error.
func (s *Service) agentGate(ctx context.Context, a Actor, rt route, req HeldRequest, door gateDoor) (gateDecision, error) {
	if !a.IsAgent() {
		return gateDecision{}, errors.New("api: agent gate: the actor is not an agent")
	}
	method := rt.method
	if method == "" {
		return gateDecision{}, fmt.Errorf("api: agent gate: route %q names no service method", rt.pattern)
	}
	if neverForAgents[method] {
		err := refuseAgent(a, method)
		var se *ServiceError
		reason := err.Error()
		if errors.As(err, &se) {
			reason = se.Message
		}
		return gateDecision{Verdict: gateRefuse, Reason: reason}, nil
	}
	if gateDirect[method] {
		return gateDecision{Verdict: gateRun}, nil
	}
	risk, err := s.assessRisk(ctx, a, method, req)
	if err != nil {
		return gateDecision{}, err
	}
	wait := gateHold
	if door == doorProposal {
		wait = gateWait
	}
	risk.SecretFields = withBodySecrets(method, req, risk.SecretFields)
	reads := gateReads(rt, req)
	if risk.Risky {
		return gateDecision{Verdict: wait, Risk: risk, Reads: reads, Reason: risk.Summary}, nil
	}
	if reads {
		return gateDecision{Verdict: gateRun, Risk: risk, Reads: true}, nil
	}
	if risk.Refused {
		return gateDecision{Verdict: gateRun, Risk: risk}, nil // to the call's own refusal
	}
	switch gateMode(a) {
	default: // careful
		risk.Summary = carefulSummary(rt, req) + carefulSuffix
		return gateDecision{Verdict: wait, Risk: risk, Reason: risk.Summary}, nil
	}
}

// gateDirect are the agent's own writes that ask the person for a
// decision rather than act: holding one for approval would ask the person
// to approve the asking. A proposal changes nothing until its person
// decides it, and each of its actions is judged by this gate on the
// proposal door. Withdrawing its own open proposal only takes the asking
// back.
var gateDirect = map[string]bool{"Propose": true, "WithdrawProposal": true}

// gateMode is the mode the gate applies to a: careful for anything but
// auto, and careful for auto too until auto mode lands (Release 3).
func gateMode(Actor) string { return store.ModeCareful }

// gateReads reports whether req to rt only reads: its method changes
// nothing (MethodReads), it is PlanRedeploy, or it carries dry_run=true on
// a route whose doc lists dry_run.
func gateReads(rt route, req HeldRequest) bool {
	if MethodReads[rt.method] || rt.method == "PlanRedeploy" {
		return true
	}
	if req.Query.Get("dry_run") != "true" {
		return false
	}
	for _, q := range rt.doc.Query {
		if q.Name == qDryRun.Name {
			return true
		}
	}
	return false
}

// carefulDescribe names, for the writes an agent makes most, what a held
// request does, from its path values; any other write is described by its
// route doc's summary.
var carefulDescribe = map[string]func(req HeldRequest) string{
	"RunJob": func(req HeldRequest) string {
		return fmt.Sprintf("run job %s on %s", req.Path["job"], req.Path["app"])
	},
	"SetEnv": func(req HeldRequest) string {
		return fmt.Sprintf("set the env variable %s of %s", req.Path["name"], req.Path["app"])
	},
	"ResetEnv": func(req HeldRequest) string {
		return fmt.Sprintf("reset the env variable %s of %s", req.Path["name"], req.Path["app"])
	},
	"Redeploy": func(req HeldRequest) string { return "redeploy " + req.Path["app"] },
	"StopRun":  func(req HeldRequest) string { return "stop run " + req.Path["id"] },
}

// carefulSummary describes a write careful mode holds.
func carefulSummary(rt route, req HeldRequest) string {
	if d := carefulDescribe[rt.method]; d != nil {
		return d(req)
	}
	sum := strings.TrimSuffix(strings.TrimSpace(rt.doc.Summary), ".")
	if sum == "" {
		return rt.method
	}
	return strings.ToLower(sum[:1]) + sum[1:]
}

// errHoldCap is holdRequest's answer when the grant has too many pending
// holds.
var errHoldCap = errors.New("too many pending holds")

// holdBasis is what binds a held request: its masked canonical form and
// hash, the generation of what it acts on and the id of its app.
func (s *Service) holdBasis(ctx context.Context, a Actor, req HeldRequest, risk Risk) (masked []byte, hash string, gen int64, appID string, err error) {
	m, hash, err := canonicalRequest(req, risk.SecretFields)
	if err != nil {
		return nil, "", 0, "", err
	}
	appID, err = s.holdAppID(ctx, a, req)
	if err != nil {
		return nil, "", 0, "", err
	}
	return m, hash, genNumber(risk.TargetGen), appID, nil
}

// holdRequest stores a pending hold for dec, a's request req to rt, and
// answers its id and the URL where the person decides it. errHoldCap when
// the grant has maxPendingHolds pending already.
func (s *Service) holdRequest(ctx context.Context, a Actor, rt route, req HeldRequest, dec gateDecision) (id, url string, err error) {
	masked, hash, gen, appID, err := s.holdBasis(ctx, a, req, dec.Risk)
	if err != nil {
		return "", "", err
	}
	snap, err := s.snapshot(ctx, a.Org)
	if err != nil {
		return "", "", err
	}
	id, err = newToken()
	if err != nil {
		return "", "", err
	}
	now := time.Now()
	hold := store.ApprovalHold{ID: id, OrgID: a.Org, GrantID: a.GrantID, AccountID: a.Account, Method: rt.method, Pattern: rt.pattern,
		Summary: dec.Risk.Summary, RequestHash: hash, MaskedRequest: masked, TargetGen: gen, AppID: appID, State: "pending",
		CreatedAt: now, ExpiresAt: now.Add(holdTTL)}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		ok, err := s.systemScope(a.Org).In(tx).PutHoldCapped(ctx, hold, maxPendingHolds)
		if err != nil {
			return err
		}
		if !ok {
			return errHoldCap
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "approval.held", Target: id,
			Data: map[string]any{"method": rt.method, "summary": dec.Risk.Summary}})
		return err
	})
	if err != nil {
		return "", "", err
	}
	url = "/approvals/" + id
	if h := snap.Public.Hostname; h != "" {
		url = "https://" + h + url
	}
	return id, url, nil
}

// bodySecretMethods are the methods whose body can carry a secret value,
// with the body paths that may hold one. A rule names its secret fields
// on the requests it judges; a hold also masks these, so no hold (careful
// mode's included, of a request the rule did not look into) ever keeps a
// value.
var bodySecretMethods = map[string][]string{
	"SetSecret":         {"value"},
	"SetBackupSecret":   {"value"},
	"SetPlatformSecret": {"value"},
	"RequestSecretFill": {"value"},
	"StartRun":          {"env"},
}

// withBodySecrets adds to fields the paths of req's body that may hold a
// secret value: bodySecretMethods, and for SaveSettings each value of a
// secret setting or of a key the box does not know.
func withBodySecrets(method string, req HeldRequest, fields []string) []string {
	out := slices.Clone(fields)
	add := func(p string) {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, p := range bodySecretMethods[method] {
		add(p)
	}
	if method == "SaveSettings" {
		var body map[string]any
		if json.Unmarshal(req.Body, &body) == nil {
			for k, v := range body {
				vals, ok := v.(map[string]any)
				if !ok || !strings.EqualFold(k, "values") {
					continue
				}
				for _, key := range slices.Sorted(maps.Keys(vals)) {
					if e, ok := settings.Lookup(key); !ok || e.Secret {
						add("values." + key)
					}
				}
			}
		}
	}
	return out
}
