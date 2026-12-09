package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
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
func (s *Server) holdGate(w http.ResponseWriter, r *http.Request, pattern string, p principal) (*http.Request, bool) {
	ctx := r.Context()
	method := routeMethod[pattern]
	if method == "" {
		internalError(w, fmt.Errorf("holds: route %q names no service method", pattern))
		return nil, false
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
	masked, hash, err := canonicalRequest(req, risk.SecretFields)
	if err != nil {
		internalError(w, err)
		return nil, false
	}
	gen := genNumber(risk.TargetGen)
	now := time.Now()
	if id := r.Header.Get("Approval"); id != "" {
		if !s.useTicket(w, ctx, p, a, id, method, hash, gen, now) {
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
		Summary: risk.Summary, RequestHash: hash, MaskedRequest: masked, TargetGen: gen, State: "pending",
		CreatedAt: now, ExpiresAt: now.Add(holdTTL)}
	errCap := errors.New("too many pending holds")
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		ok, err := tx.PutHoldCapped(ctx, hold, maxPendingHolds)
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
	writeJSON(w, http.StatusForbidden, map[string]string{"error": "approval_required", "approval_id": id, "approval_url": url})
	return nil, false
}

// useTicket spends the ticket id for the request just judged. The hold
// must be the grant's own for this method, and what the request acts on
// must be where it was; the store then checks the state, the time and the
// request hash in one statement. A ticket that does not fit is refused
// without saying which check failed.
func (s *Server) useTicket(w http.ResponseWriter, ctx context.Context, p principal, a Actor, id, method, hash string, gen int64, now time.Time) bool {
	refuse := func() bool {
		writeError(w, http.StatusForbidden, holdRefused)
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
	if h.OrgID != p.org || h.GrantID != p.grantID || h.AccountID != p.accountID || h.Method != method || h.TargetGen != gen {
		return refuse()
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if _, err := tx.UseTicket(ctx, id, hash, now); err != nil {
			return err
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: p.org, Actor: a.Name, Action: "approval.used", Target: id,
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
	State   string `json:"state"` // pending, approved, denied, used or expired
	Summary string `json:"summary"`
	// ExpiresAt is when a pending hold stops waiting; TicketUntil, when an
	// approved hold's ticket stops working (zero before approval).
	ExpiresAt   time.Time `json:"expires_at"`
	TicketUntil time.Time `json:"ticket_until,omitzero"`
}

// ApprovalState reports a hold: for the agent whose grant it is held under,
// or the person whose grant that is. Anyone else is told it does not exist.
// A hold past its time reads as expired whether or not it has been swept.
func (s *Service) ApprovalState(ctx context.Context, a Actor, id string) (ApprovalStateView, error) {
	if err := needPerm(a, PermRead); err != nil {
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
	if !own {
		return ApprovalStateView{}, serviceErr(KindNotFound, "no approval %q", id)
	}
	state, now := h.State, time.Now()
	if (state == "pending" && !h.ExpiresAt.After(now)) || (state == "approved" && !h.TicketUntil.After(now)) {
		state = "expired"
	}
	return ApprovalStateView{ID: h.ID, State: state, Summary: h.Summary, ExpiresAt: h.ExpiresAt, TicketUntil: h.TicketUntil}, nil
}

func (s *Server) handleApprovalState(w http.ResponseWriter, r *http.Request, p principal) {
	v, err := s.ApprovalState(r.Context(), p.as(r.Context()), r.PathValue("id"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}
