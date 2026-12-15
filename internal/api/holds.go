package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Holds. An agent's risky request (risk.go) does not run: the API holds it
// and answers 403 with an approval id. A person approves it (Approvals
// page), which gives the hold a ticket; the agent sends the same request
// again with the header "Approval: <id>" and it runs, once.

const (
	// holdTTL is how long a pending hold waits for a decision.
	holdTTL = 15 * time.Minute
	// maxPendingHolds is how many undecided holds one grant may have.
	maxPendingHolds = 20
	// maxHeldBody is the largest request body of an agent that is read to
	// be judged; a risky request with a larger one is refused.
	maxHeldBody = 1 << 20
)

// holdRefused is the answer to a ticket that does not fit its request. It
// does not say which check failed.
const holdRefused = "forbidden: this approval does not cover this request (it may be unapproved, used, expired, or the request or what it acts on changed)"

var pathValueRe = regexp.MustCompile(`\{([a-z]+)\}`)

// heldRequest reads r, a request to the route pattern with body, as the risk
// rules do.
func heldRequest(r *http.Request, pattern string, body []byte) HeldRequest {
	path := map[string]string{}
	for _, m := range pathValueRe.FindAllStringSubmatch(pattern, -1) {
		path[m[1]] = r.PathValue(m[1])
	}
	return HeldRequest{Method: r.Method, Pattern: pattern, Path: path, Query: r.URL.Query(), Body: body}
}

// genNumber turns a risk's TargetGen (an id) into the number a hold stores;
// "" is 0 and nothing else is.
func genNumber(g string) int64 {
	if g == "" {
		return 0
	}
	sum := sha256.Sum256([]byte(g))
	n := int64(binary.BigEndian.Uint64(sum[:8]) & (1<<63 - 1))
	if n == 0 {
		n = 1
	}
	return n
}

// mayBeRisky reports whether requests to method can be held at all: its
// rule is not "never risky", or the organisation holds it.
func (s *Service) mayBeRisky(ctx context.Context, org, method string) (bool, error) {
	rule := RiskRules[method]
	if rule == nil || !ruleIsNotRisky(rule) {
		return true, nil
	}
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return false, err
	}
	return slices.Contains(snap.AgentExtraRisky, method), nil
}

// holdGate is the agent's gate at the choke point. It reads the request,
// judges it, and either lets it run (returning the request with its body
// restored) or answers it itself.
func (s *Server) holdGate(w http.ResponseWriter, r *http.Request, rt route, p principal) (*http.Request, bool) {
	ctx := r.Context()
	pattern, method := rt.pattern, rt.method
	if method == "" {
		internalError(w, fmt.Errorf("holds: route %q names no service method", pattern))
		return nil, false
	}
	// A handler reads a query key's first value, but an approval shows
	// (and binds) the request's values without their order: a key given
	// twice could run with the value the person did not mean. No agent
	// route needs one, so it is refused before anything is judged.
	for k, vs := range r.URL.Query() {
		if len(vs) > 1 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("the query gives %q more than once: give each parameter once", k))
			return nil, false
		}
	}
	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		b, err := io.ReadAll(io.LimitReader(r.Body, maxHeldBody+1))
		if err != nil {
			writeError(w, http.StatusBadRequest, "reading the request: "+err.Error())
			return nil, false
		}
		if len(b) > maxHeldBody {
			may, err := s.mayBeRisky(ctx, p.org, method)
			if err != nil {
				internalError(w, err)
				return nil, false
			}
			if may {
				writeError(w, http.StatusRequestEntityTooLarge, "request too large for an agent: a request that may need approval carries at most 1 MiB")
				return nil, false
			}
			r.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(b), r.Body), r.Body}
			return r, true
		}
		body = b
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	a := p.as(ctx)
	req := heldRequest(r, pattern, body)
	risk, err := s.assessRisk(ctx, a, method, req)
	if err != nil {
		internalError(w, err)
		return nil, false
	}
	if !risk.Risky {
		return r, true
	}
	if trailingJSON(body) {
		// The handlers read the first value; the approver would be shown
		// no body. Refuse before anything is held.
		writeError(w, http.StatusBadRequest, "the request body has data after its JSON value")
		return nil, false
	}
	masked, hash, err := canonicalRequest(req, risk.SecretFields)
	if err != nil {
		internalError(w, err)
		return nil, false
	}
	gen := genNumber(risk.TargetGen)
	appID, err := s.holdAppID(ctx, a, req)
	if err != nil {
		internalError(w, err)
		return nil, false
	}
	now := time.Now()
	if id := r.Header.Get("Approval"); id != "" {
		if !s.useTicket(w, ctx, p, a, id, method, hash, gen, appID, now) {
			return nil, false
		}
		return r, true
	}
	hostname := ""
	if snap, err := s.snapshot(ctx, p.org); err == nil {
		hostname = snap.Public.Hostname
	} else {
		internalError(w, err)
		return nil, false
	}
	id, err := newToken()
	if err != nil {
		internalError(w, err)
		return nil, false
	}
	hold := store.ApprovalHold{ID: id, OrgID: p.org, GrantID: p.grantID, AccountID: p.accountID, Method: method, Pattern: pattern,
		Summary: risk.Summary, RequestHash: hash, MaskedRequest: masked, TargetGen: gen, AppID: appID, State: "pending",
		CreatedAt: now, ExpiresAt: now.Add(holdTTL)}
	errCap := errors.New("too many pending holds")
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		ok, err := s.systemScope(p.org).In(tx).PutHoldCapped(ctx, hold, maxPendingHolds)
		if err != nil {
			return err
		}
		if !ok {
			return errCap
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: p.org, Actor: a.Name, Action: "approval.held", Target: id,
			Data: map[string]any{"method": method, "summary": risk.Summary}})
		return err
	})
	if errors.Is(err, errCap) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, fmt.Sprintf("too many requests waiting for approval (%d for this grant): wait for a decision or let them expire", maxPendingHolds))
		return nil, false
	}
	if err != nil {
		internalError(w, err)
		return nil, false
	}
	url := "/approvals/" + id
	if hostname != "" {
		url = "https://" + hostname + url
	}
	writeJSON(w, http.StatusForbidden, map[string]string{"error": "approval_required", "code": CodeApprovalRequired, "approval_id": id, "approval_url": url})
	return nil, false
}

// recordRoutes are the routes whose request names a record by id rather
// than an app: a hold on one acts on the record's app.
var recordRoutes = map[string]bool{
	"GET /v1/deployments/{id}": true, "GET /v1/imports/{id}": true, "GET /v1/runs/{id}": true,
	"GET /v1/runs/{id}/output": true, "POST /v1/runs/{id}/stop": true,
}

// holdAppID is the id of the app a's request req acts on: its route's
// {app}, the app of the record an id route names (as a's handle sees it),
// or the app an on-demand backup's body names; "" for none, and for an
// app that does not exist (yet) or that a cannot see.
func (s *Server) holdAppID(ctx context.Context, a Actor, req HeldRequest) (string, error) {
	app := req.Path["app"]
	switch {
	case app != "":
	case recordRoutes[req.Pattern]:
		sc, err := s.scope(ctx, a, authz.AppRead)
		if err != nil {
			return "", nil // the route refuses it
		}
		id := req.Path["id"]
		var lerr error
		switch {
		case req.Pattern == "GET /v1/deployments/{id}":
			var d store.Deployment
			d, lerr = sc.Deployment(ctx, id)
			app = d.App
		case req.Pattern == "GET /v1/imports/{id}":
			var ir *importRow
			if ir, lerr = scopedImportRow(ctx, sc, id); lerr == nil {
				app = ir.app
			}
		default:
			var run store.Run
			run, lerr = sc.Run(ctx, id)
			app = run.App
		}
		if errors.Is(lerr, store.ErrNotFound) {
			return "", nil
		}
		if lerr != nil {
			return "", lerr
		}
	case req.Pattern == "POST /v1/backups/run" || req.Pattern == "POST /v1/backups/check":
		var body BackupRunRequest
		if !decodeBody(req, &body) {
			return "", nil
		}
		app = body.App
	}
	if app == "" || checkApp(app) != nil {
		return "", nil
	}
	id, err := s.st.AppIDByName(ctx, a.Org, app)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	return id, err
}

// holdAllowed reports whether p may still do method on the app with id
// appID ("" at organisation scope) in org: the permission the method needs
// (MethodPerms), on the app for a method that acts on one. A method that
// needs only membership needs nothing more here.
func holdAllowed(ctx context.Context, p authz.Principal, org, method, appID string) bool {
	c, ok := MethodPerms[method]
	if !ok {
		return false
	}
	if c.Perm == "" {
		return c.Kind == CheckMember || c.Kind == CheckNone
	}
	app := ""
	if c.Kind == CheckApp || c.Kind == CheckRecord || c.Kind == CheckFilter {
		app = appID
	}
	return authorizer.Can(ctx, authz.Request{Principal: p, Permission: c.Perm, Org: org, App: app}).Allow
}

// ciHoldMethod and ciHoldPattern are what a CI hold stores as its method
// and route: the request it holds is a CI deploy's.
const (
	ciHoldMethod  = "DeployFromCI"
	ciHoldPattern = "POST /v1/ci/deploy"
)

// ciMayDecide reports whether p may decide a CI hold on the app with id
// appID in org (Ruling 14): deploy on that app and ci.manage at
// organisation scope. A hold with no app is no one's to decide.
func ciMayDecide(ctx context.Context, p authz.Principal, org, appID string) bool {
	if appID == "" || p.Agent {
		return false
	}
	return authorizer.Can(ctx, authz.Request{Principal: p, Permission: authz.Deploy, Org: org, App: appID}).Allow &&
		authorizer.Can(ctx, authz.Request{Principal: p, Permission: authz.CIManage, Org: org}).Allow
}

// useTicket spends the ticket id for the request just judged. The hold
// must be the grant's own for this method, on the same app (appID, by id,
// so an app deleted and made again is not the same), and what the request
// acts on must be where it was; the person's access, read again in the
// transaction that spends the ticket and narrowed by the grant, must still
// allow the method there; the store then checks the state, the time and
// the request hash in one statement. A ticket that does not fit is refused
// without saying which check failed.
func (s *Server) useTicket(w http.ResponseWriter, ctx context.Context, p principal, a Actor, id, method, hash string, gen int64, appID string,
	now time.Time) bool {
	refuse := func() bool {
		writeErrorCode(w, http.StatusForbidden, CodeApprovalRefused, holdRefused)
		return false
	}
	h, err := s.st.Hold(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return refuse()
	}
	if err != nil {
		internalError(w, err)
		return false
	}
	if h.OrgID != p.org || h.GrantID != p.grantID || h.AccountID != p.accountID || h.Method != method || h.TargetGen != gen ||
		h.AppID != appID {
		return refuse()
	}
	if hook := s.beforeTicketTx.Load(); hook != nil {
		(*hook)()
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		// The person's access now, narrowed by the grant: a binding
		// removed since the approval (or since this request's own check)
		// refuses the ticket.
		access, err := loadAccessIn(ctx, tx, p.org, p.accountID, a.Access.Limits...)
		if errors.Is(err, errNotMember) {
			return store.ErrTicketRefused
		}
		if err != nil {
			return err
		}
		access.Agent = true
		if !holdAllowed(ctx, access, p.org, method, appID) {
			return store.ErrTicketRefused
		}
		if _, err := tx.UseTicket(ctx, id, hash, now); err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: p.org, Actor: a.Name, Action: "approval.used", Target: id,
			Data: map[string]any{"method": method, "summary": h.Summary}})
		return err
	})
	if errors.Is(err, store.ErrTicketRefused) {
		return refuse()
	}
	if err != nil {
		internalError(w, err)
		return false
	}
	return true
}

// ApprovalStateView is a hold as its agent and its person see it.
type ApprovalStateView struct {
	ID      string `json:"id"`
	State   string `json:"state"` // pending, approved, denied, used, set (a fill-in answered) or expired
	Summary string `json:"summary"`
	// ExpiresAt is when a pending hold stops waiting; TicketUntil, when an
	// approved hold's ticket stops working (zero before approval).
	ExpiresAt   time.Time `json:"expires_at"`
	TicketUntil time.Time `json:"ticket_until,omitzero"`
}

// ApprovalState reports a hold: for the agent whose grant it is held under,
// or the person whose grant that is; a CI hold, for who may decide it and
// who decided it while they hold deploy on its app. Anyone else is told it
// does not exist.
// A hold past its time reads as expired whether or not it has been swept.
func (s *Service) ApprovalState(ctx context.Context, a Actor, id string) (ApprovalStateView, error) {
	if err := needMember(a); err != nil {
		return ApprovalStateView{}, err
	}
	h, err := s.st.Hold(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return ApprovalStateView{}, serviceErr(KindNotFound, "no approval %q", id)
	}
	if err != nil {
		return ApprovalStateView{}, fmt.Errorf("api: approval: %w", err)
	}
	own := h.OrgID == a.Org && a.Account != "" && h.AccountID == a.Account
	if a.IsAgent() {
		own = own && h.GrantID == a.GrantID
	}
	if h.CIRule != "" {
		// A CI hold: for who may decide it, and who did while they still
		// hold deploy on its app (a decider narrowed to another app is
		// told it does not exist).
		decided := h.DecidedBy == a.Account && h.AppID != "" &&
			authorizer.Can(ctx, authz.Request{Principal: a.Access, Permission: authz.Deploy, Org: a.Org, App: h.AppID}).Allow
		own = h.OrgID == a.Org && a.Account != "" && !a.IsAgent() &&
			(decided || ciMayDecide(ctx, a.Access, a.Org, h.AppID))
	}
	if !own {
		return ApprovalStateView{}, serviceErr(KindNotFound, "no approval %q", id)
	}
	if h.CIRule != "" {
		return approvalView(h, s.now()), nil // a CI hold's times are the service clock's
	}
	return approvalView(h, time.Now()), nil
}

// approvalView is hold h as its requester sees it at now: a hold past its
// time reads as expired whether or not it has been swept.
func approvalView(h store.ApprovalHold, now time.Time) ApprovalStateView {
	state := h.State
	if state == "used" && h.Method == fillMethod {
		state = "set" // the person typed the value; the agent has nothing to re-send
	}
	if (state == "pending" && !h.ExpiresAt.After(now)) || (state == "approved" && !h.TicketUntil.After(now)) {
		state = "expired"
	}
	return ApprovalStateView{ID: h.ID, State: state, Summary: h.Summary, ExpiresAt: h.ExpiresAt, TicketUntil: h.TicketUntil}
}

const (
	// reauthFor is how long one authenticator code covers approving: an
	// approval needs the session's last code to be no older than this.
	reauthFor = 5 * time.Minute
	// ticketFor is how long an approved hold's ticket works.
	ticketFor = 5 * time.Minute
)

var (
	errReauthNeeded = serviceErr(KindForbidden, "Enter a code from your authenticator first: approving needs one from the last 5 minutes.")
	errReauthRefuse = serviceErr(KindForbidden, "That code was not accepted.")
	errReauthLocked = serviceErr(KindForbidden, "Too many wrong codes. Try again in 15 minutes.")
	errHoldDecided  = serviceErr(KindConflict, "This request is no longer waiting for a decision: it was decided, or it ran out.")
)

// HoldView is a pending hold as the Approvals page shows it. Masked is the
// request with every secret value replaced (canonicalRequest): never a
// value. CanDecide is set for the hold's own person only.
type HoldView struct {
	ID, Agent, Person, Summary string
	Masked                     json.RawMessage
	Created, Expires           time.Time
	CanDecide                  bool
	// Fill: the request asks the person to type a value (App and Name say
	// which secret), not to approve anything. App is, for any request, the
	// app it acts on, "" for none or one the caller does not reach.
	Fill      bool
	App, Name string
	// Images is, for a held Deploy or Redeploy (or CI deploy), each
	// service's image running now and the one the request would deploy;
	// nil otherwise.
	Images []HoldImage
	// CI is, for a CI deploy held for the organisation (Agent names its
	// trust rule), the run that sent it: the rule, repository, ref,
	// commit, workflow and run. Never the token. nil otherwise.
	CI *CIProvenance
}

// holdImages reads a held deploy's images from its masked request (the
// spec and image references are not secret fields) against what runs now.
// Anything it cannot read gives none: the page still shows the request.
// sc is the approver's handle: what a request names outside it shows none.
func (s *Service) holdImages(ctx context.Context, sc *store.Scoped, h store.ApprovalHold) []HoldImage {
	if h.Method != "Deploy" && h.Method != "Redeploy" && h.Method != ciHoldMethod {
		return nil
	}
	var doc struct {
		Path map[string]string `json:"path"`
		Body json.RawMessage   `json:"body"`
	}
	if json.Unmarshal(h.MaskedRequest, &doc) != nil || checkApp(doc.Path["app"]) != nil {
		return nil
	}
	app := doc.Path["app"]
	var sp *spec.App
	var images map[string]string
	switch h.Method {
	case ciHoldMethod:
		var body CIDeployRequest
		if !decodeBody(HeldRequest{Body: doc.Body}, &body) || body.App != app {
			return nil
		}
		var err error
		if sp, err = spec.Parse([]byte(body.Spec)); err != nil {
			return nil
		}
		images = body.Images
	case "Deploy":
		var body DeployRequest
		if !decodeBody(HeldRequest{Body: doc.Body}, &body) {
			return nil
		}
		var err error
		if sp, err = spec.Parse([]byte(body.Spec)); err != nil {
			return nil
		}
		images = body.Images
	default:
		var body RedeployRequest
		if len(doc.Body) > 0 && !decodeBody(HeldRequest{Body: doc.Body}, &body) {
			return nil
		}
		in, err := s.planRedeploy(ctx, sc, app, body.DeploymentID)
		if err != nil {
			return nil
		}
		if sp, err = spec.Parse(in.spec); err != nil {
			return nil
		}
		images = in.images
	}
	pl, err := s.planDeploy(ctx, sc, app, sp)
	if err != nil || pl.next == nil {
		return nil
	}
	return deployImages(pl, images)
}

// Approvals lists the pending holds of the person's agents; an owner also
// sees the organisation's, marked by their person and not decidable. A CI
// deploy held for the organisation (Ruling 14) is listed, decidable, to
// whoever may decide it (ciMayDecide), and to no one else, with the run
// that sent it. Oldest first.
func (s *Service) Approvals(ctx context.Context, a Actor) ([]HoldView, error) {
	if err := refuseAgent(a, "Approvals"); err != nil {
		return nil, err
	}
	if err := needMember(a); err != nil {
		return nil, err
	}
	if a.Account == "" {
		return []HoldView{}, nil // an integration token has no agents
	}
	account := a.Account
	// An organisation owner sees every person's holds, unless what it acts
	// through is narrowed to apps: a hold's summary is free text that may
	// name any app, so an app-scoped principal sees only its own.
	if owner, err := isOrgOwner(ctx, s.st, a); err != nil {
		return nil, fmt.Errorf("api: approvals: %w", err)
	} else if owner && a.Holds(authz.OrgRead) {
		account = ""
	}
	sc, err := s.memberScope(ctx, a)
	if err != nil {
		return nil, err
	}
	hs, err := sc.Holds(ctx, "", "pending")
	if err != nil {
		return nil, fmt.Errorf("api: approvals: %w", err)
	}
	names, err := appNames(ctx, sc) // the apps the caller reaches: no other is named
	if err != nil {
		return nil, fmt.Errorf("api: approvals: %w", err)
	}
	now := s.now()
	people, agents := map[string]string{}, map[string]string{}
	out := []HoldView{}
	for _, h := range hs {
		if !h.ExpiresAt.After(now) {
			continue
		}
		if h.CIRule != "" {
			if !ciMayDecide(ctx, a.Access, a.Org, h.AppID) {
				continue
			}
			out = append(out, s.ciHoldView(ctx, sc, h, names))
			continue
		}
		if account != "" && h.AccountID != account {
			continue
		}
		person, ok := people[h.AccountID]
		if !ok {
			if acc, err := s.st.Account(ctx, h.AccountID); err == nil {
				person = acc.Name
			}
			people[h.AccountID] = person
		}
		agent, ok := agents[h.GrantID]
		if !ok {
			agent = "an agent"
			if g, err := s.st.Grant(ctx, h.GrantID); err == nil {
				agent = g.ClientID
				if c, err := s.st.OAuthClient(ctx, g.ClientID); err == nil {
					agent = c.Name
				}
			}
			agents[h.GrantID] = agent
		}
		v := HoldView{ID: h.ID, Agent: agent, Person: person, Summary: h.Summary, Masked: h.MaskedRequest,
			Created: h.CreatedAt, Expires: h.ExpiresAt, CanDecide: h.AccountID == a.Account, Images: s.holdImages(ctx, sc, h), App: names[h.AppID]}
		if h.Method == fillMethod {
			v.Fill = true
			v.App, v.Name, _ = fillTarget(h)
		}
		out = append(out, v)
	}
	return out, nil
}

// ciHoldView is the CI hold h as the Approvals page shows it to who may
// decide it: its trust rule in place of an agent, no person, and the run
// that sent it, read from the CI deploy it holds (through sc, the
// approver's handle).
func (s *Service) ciHoldView(ctx context.Context, sc *store.Scoped, h store.ApprovalHold, names map[string]string) HoldView {
	v := HoldView{ID: h.ID, Agent: "a CI trust rule", Summary: h.Summary, Masked: h.MaskedRequest, Created: h.CreatedAt,
		Expires: h.ExpiresAt, CanDecide: true, App: names[h.AppID], Images: s.holdImages(ctx, sc, h)}
	if row, err := sc.CIDeployByHold(ctx, h.ID); err == nil {
		v.Agent = "CI rule " + row.RuleName
		v.CI = ciProvenance(row)
	}
	return v
}

// decider checks that a is a person in a web session whose hash is
// sessionHash (the browser that is deciding).
func decider(a Actor, method, sessionHash string) error {
	if err := refuseAgent(a, method); err != nil {
		return err
	}
	if err := needMember(a); err != nil {
		return err
	}
	if a.Account == "" || a.SessionHash == "" || a.SessionHash != sessionHash {
		return serviceErr(KindForbidden, "forbidden: approvals are decided by a person signed in to the web UI")
	}
	return nil
}

// Reauthenticate proves the person at the session sessionHash holds their
// authenticator: a current code, counted against the account's sign-in lock
// as a sign-in's are, and never accepted twice. It records the time on the
// session, which covers approving for reauthFor. The code reaches no log,
// error or audit entry.
func (s *Service) Reauthenticate(ctx context.Context, a Actor, sessionHash, code string) error {
	if err := decider(a, "Reauthenticate", sessionHash); err != nil {
		return err
	}
	ctx = a.with(ctx)
	acc, err := s.st.Account(ctx, a.Account)
	if err != nil {
		return fmt.Errorf("api: reauthenticate: %w", err)
	}
	now := s.now()
	n, ok, err := s.reserve(ctx, accountKey(ctx, acc.ID), now, accountLockAfter)
	if err != nil {
		return err
	}
	refuse := func(reason string, e error) error {
		if _, err := s.log.Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "approval.reauth.refused", Target: a.Name,
			Data: map[string]any{"reason": reason}}); err != nil {
			return fmt.Errorf("api: reauthenticate: %w", err)
		}
		return e
	}
	if !ok {
		return refuse("locked", errReauthLocked)
	}
	good := false
	if acc.TOTP == totpConfirmed {
		if good, err = s.useCode(ctx, acc, code, now); err != nil {
			return err
		}
	}
	if !good {
		if err := s.failed(ctx, acc, n, now); err != nil {
			return err
		}
		return refuse("code", errReauthRefuse)
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := tx.SetReauth(ctx, sessionHash, now); err != nil {
			return err
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "approval.reauth", Target: a.Name})
		return err
	})
	if errors.Is(err, store.ErrNotFound) {
		return serviceErr(KindForbidden, "forbidden: this session has ended")
	}
	return memberErr("reauthenticate", err)
}

// ownHold is the pending, unexpired hold id of a's own agents, or a CI
// hold of a's organisation that a may decide (ciMayDecide, by a's access
// read from tx now); anyone else's is not found, and one no longer
// waiting is a conflict.
func (s *Service) ownHold(ctx context.Context, tx *store.Store, a Actor, id string, now time.Time) (store.ApprovalHold, error) {
	notFound := serviceErr(KindNotFound, "no approval %q", id)
	h, err := tx.Hold(ctx, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && h.OrgID != a.Org) {
		return store.ApprovalHold{}, notFound
	}
	if err != nil {
		return store.ApprovalHold{}, err
	}
	if h.CIRule != "" {
		p, err := freshAccess(ctx, tx, a)
		if notAMember(err) {
			return store.ApprovalHold{}, notFound
		}
		if err != nil {
			return store.ApprovalHold{}, err
		}
		if !ciMayDecide(ctx, p, a.Org, h.AppID) {
			return store.ApprovalHold{}, notFound
		}
	} else if h.AccountID != a.Account {
		return store.ApprovalHold{}, notFound
	}
	if h.State != "pending" || !h.ExpiresAt.After(now) {
		return store.ApprovalHold{}, errHoldDecided
	}
	return h, nil
}

// errHoldNotAllowed refuses approving a hold the person's access no
// longer allows (their role, or their binding on the hold's app, changed).
var errHoldNotAllowed = serviceErr(KindForbidden, "forbidden: your access no longer allows this request, so it cannot be approved")

// decide moves a's own hold id to state and audits action, with the
// method and summary, never the request. Approving (a ticket) needs the
// person's access, read again in the same transaction, to still allow the
// held method on the hold's app.
func (s *Service) decide(ctx context.Context, a Actor, id, state, action string, ticket time.Duration, check func(tx *store.Store, now time.Time, h store.ApprovalHold) error) error {
	ctx = a.with(ctx)
	sc, err := s.memberScope(ctx, a)
	if err != nil {
		return err
	}
	now := s.now()
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		h, err := s.ownHold(ctx, tx, a, id, now)
		if err != nil {
			return err
		}
		if check != nil {
			if err := check(tx, now, h); err != nil {
				return err
			}
		}
		if ticket > 0 {
			p, err := freshAccess(ctx, tx, a)
			if notAMember(err) {
				return errHoldNotAllowed
			}
			if err != nil {
				return err
			}
			allowed := holdAllowed(ctx, p, a.Org, h.Method, h.AppID)
			if h.CIRule != "" {
				allowed = ciMayDecide(ctx, p, a.Org, h.AppID)
			}
			if !allowed {
				return errHoldNotAllowed
			}
		}
		var until time.Time
		if ticket > 0 {
			until = now.Add(ticket)
		}
		if err := sc.In(tx).DecideHold(ctx, id, state, a.Account, until); err != nil {
			return err
		}
		data := map[string]any{"method": h.Method, "summary": h.Summary, "grant": h.GrantID}
		if h.CIRule != "" {
			data["ci_rule"], data["sha"] = h.CIRule, h.CISHA
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: action, Target: id, Data: data})
		return err
	})
	if errors.Is(err, store.ErrNotFound) {
		return errHoldDecided
	}
	return memberErr("decide hold", err)
}

// ApproveHold approves the person's own pending hold: the session must
// have re-authenticated in the last reauthFor, and the hold gives its agent
// a ticket for ticketFor. Audited as approval.approve.
func (s *Service) ApproveHold(ctx context.Context, a Actor, sessionHash, id string) error {
	if err := decider(a, "ApproveHold", sessionHash); err != nil {
		return err
	}
	return s.decide(ctx, a, id, "approved", "approval.approve", ticketFor, func(tx *store.Store, now time.Time, h store.ApprovalHold) error {
		if h.Method == fillMethod {
			return serviceErr(KindInvalid, "this request asks you to type a value, not to approve: fill it in or deny it")
		}
		return s.reauthFresh(ctx, tx, sessionHash, now)
	})
}

// reauthFresh checks that the session proved its person's authenticator in
// the last reauthFor.
func (s *Service) reauthFresh(ctx context.Context, tx *store.Store, sessionHash string, now time.Time) error {
	at, err := tx.SessionReauth(ctx, sessionHash)
	if errors.Is(err, store.ErrNotFound) {
		return serviceErr(KindForbidden, "forbidden: this session has ended")
	}
	if err != nil {
		return err
	}
	if at.IsZero() || now.Sub(at) > reauthFor || at.After(now) {
		return errReauthNeeded
	}
	return nil
}

// DenyHold denies the person's own pending hold. It needs no code: saying
// no is always safe. Audited as approval.deny.
func (s *Service) DenyHold(ctx context.Context, a Actor, sessionHash, id string) error {
	if err := decider(a, "DenyHold", sessionHash); err != nil {
		return err
	}
	return s.decide(ctx, a, id, "denied", "approval.deny", 0, nil)
}

func (s *Server) handleApprovalState(w http.ResponseWriter, r *http.Request, p principal) {
	v, err := s.ApprovalState(r.Context(), p.as(r.Context()), r.PathValue("id"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// trailingJSON reports whether body starts with a JSON value and has more
// than whitespace after it.
func trailingJSON(body []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	var v json.RawMessage
	if dec.Decode(&v) != nil {
		return false
	}
	var rest json.RawMessage
	return dec.Decode(&rest) != io.EOF
}
