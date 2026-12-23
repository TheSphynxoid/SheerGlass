package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// maxReasonLen bounds an account write's reason, in characters.
const maxReasonLen = 500

// errNoOrg refuses an actor of no organisation (a platform token) anything
// that acts on one.
var errNoOrg = &ServiceError{Kind: KindForbidden,
	Message: "forbidden: this token belongs to no organisation; it reaches only the platform routes (/v1/platform/...)"}

// PlatformOrg is an organisation as the operator sees it: names, members,
// apps with their state and counts. Never env, secrets, logs or settings
// values.
type PlatformOrg struct {
	Slug    string       `json:"slug"`
	Name    string       `json:"name"`
	Members []MemberView `json:"members"`
	Apps    []AppState   `json:"apps"`
	Usage   Usage        `json:"usage"`
}

// AppState is an app's name, status and node.
type AppState struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Node   string `json:"node,omitempty"`
}

// Usage is what an organisation holds, counted.
type Usage struct {
	Apps    int `json:"apps"`
	Nodes   int `json:"nodes"`
	Members int `json:"members"`
}

// AccountView is an account as the operator sees it. TOTP is whether it is
// confirmed; LockedUntil is zero unless a lock set by a release before
// v0.20.0 is in force (nothing locks an account since); Orgs are the
// organisations it is a member of, by slug.
type AccountView struct {
	Name        string    `json:"name"`
	Operator    bool      `json:"operator"`
	TOTP        bool      `json:"totp"`
	LockedUntil time.Time `json:"locked_until,omitzero"`
	// WrongCodes is how many wrong authenticator codes followed the
	// account's right password in the last loginWindow (checkCode).
	WrongCodes int      `json:"wrong_codes"`
	Orgs       []string `json:"orgs"`
	// Email is the account's address for notifications ("" none), and
	// EmailVerified whether it was verified: shown to operators and to the
	// account itself, never to other members.
	Email         string `json:"email,omitempty"`
	EmailVerified bool   `json:"email_verified"`
}

// Wire bodies of the platform account routes.
type (
	// AccountReasonRequest is the body of the unlock and reset-totp routes.
	AccountReasonRequest struct {
		Reason string `json:"reason"`
	}
	// OperatorRequest is PUT /v1/platform/accounts/{account}/operator's body.
	OperatorRequest struct {
		On     bool   `json:"on"`
		Reason string `json:"reason"`
	}
)

// requireMember refuses a the content of its org (the memberOnly methods)
// unless it is a member there: its access holds a binding in the org
// (Access.Member) and its membership row is there now. An actor with no
// account (the legacy owner token, an integration token) belongs to its
// org. An actor of no org is refused (errNoOrg). An operator refused here
// is recorded in the platform log as operator.refuse, naming the org and
// method: the operator flag never gives content.
func (s *Service) requireMember(ctx context.Context, a Actor, method string) error {
	if a.Org == "" {
		return errNoOrg
	}
	if a.Account == "" {
		return nil
	}
	_, err := s.systemScope(a.Org).Member(ctx, a.Account)
	if err == nil && (!a.Access.Member() || a.Access.Org != a.Org) {
		err = store.ErrNotFound
	}
	if err == nil {
		return nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if a.Operator {
		if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: "operator.refuse", Target: a.Org,
			Data: map[string]any{"method": method}}); err != nil {
			return fmt.Errorf("api: %s: %w", method, err)
		}
	}
	return serviceErr(KindForbidden, "forbidden: only a member of this organisation reads its content; an operator sees its names, not its content")
}

// CheckReason refuses an empty, overlong or unprintable reason: what the
// platform actions ask for. The UI checks one before it previews an action.
func CheckReason(r string) error { return checkReason(r) }

// checkReason refuses an empty, overlong or unprintable reason.
func checkReason(r string) error {
	switch {
	case strings.TrimSpace(r) == "":
		return serviceErr(KindInvalid, "a reason is required (--reason)")
	case !utf8.ValidString(r) || utf8.RuneCountInString(r) > maxReasonLen:
		return serviceErr(KindInvalid, "the reason must be at most %d characters", maxReasonLen)
	}
	for _, c := range r {
		if !unicode.IsPrint(c) {
			return serviceErr(KindInvalid, "the reason must be printable")
		}
	}
	return nil
}

// PlatformOrgs lists every organisation by slug with its members (names
// and their bindings, as accessLine shows them), its apps with their state, and counts. It needs
// PermOperator. Audited as platform.orgs in the platform log, naming the
// organisations listed.
func (s *Service) PlatformOrgs(ctx context.Context, a Actor) ([]PlatformOrg, error) {
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return nil, err
	}
	all, err := s.st.Orgs(ctx)
	if err != nil {
		return nil, fmt.Errorf("api: platform orgs: %w", err)
	}
	out := make([]PlatformOrg, 0, len(all))
	slugs := make([]string, 0, len(all))
	for _, o := range all {
		p := PlatformOrg{Slug: o.Slug, Name: o.Name, Members: []MemberView{}, Apps: []AppState{}}
		sys := s.systemScope(o.ID)
		ms, err := sys.Members(ctx)
		if err != nil {
			return nil, fmt.Errorf("api: platform orgs: %w", err)
		}
		names, err := appNames(ctx, sys)
		if err != nil {
			return nil, fmt.Errorf("api: platform orgs: %w", err)
		}
		for _, m := range ms {
			acc, err := s.st.Account(ctx, m.AccountID)
			if err != nil {
				return nil, fmt.Errorf("api: platform orgs: %w", err)
			}
			bs, err := sys.Bindings(ctx, m.AccountID)
			if err != nil {
				return nil, fmt.Errorf("api: platform orgs: %w", err)
			}
			p.Members = append(p.Members, MemberView{Account: acc.Name, Role: accessLine(bs, names)})
		}
		apps, err := s.apps(ctx, s.systemScope(o.ID))
		if err != nil {
			return nil, fmt.Errorf("api: platform orgs: %w", err)
		}
		for _, app := range apps {
			p.Apps = append(p.Apps, AppState{Name: app.Name, Status: app.Status, Node: app.Node})
		}
		nodes, err := s.st.NodeCount(ctx, o.ID)
		if err != nil {
			return nil, fmt.Errorf("api: platform orgs: %w", err)
		}
		p.Usage = Usage{Apps: len(p.Apps), Nodes: nodes, Members: len(p.Members)}
		out = append(out, p)
		slugs = append(slugs, o.Slug)
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: "platform.orgs", Target: platformOrg,
		Data: map[string]any{"method": "PlatformOrgs", "orgs": strings.Join(slugs, ",")}}); err != nil {
		return nil, fmt.Errorf("api: platform orgs: %w", err)
	}
	return out, nil
}

// PendingInvites counts the invites made and neither used nor expired, in
// every organisation and for operators, for the operator's overview. It
// needs PermOperator and changes nothing.
func (s *Service) PendingInvites(ctx context.Context, a Actor) (int, error) {
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return 0, err
	}
	n, err := s.st.PendingInvites(ctx, s.now())
	if err != nil {
		return 0, fmt.Errorf("api: pending invites: %w", err)
	}
	return n, nil
}

// Accounts lists every account by name: operator, TOTP confirmed, its email
// address and whether it is verified, a lock an older release left, its
// wrong codes in the window and its organisations. It needs PermOperator. Audited as
// platform.accounts in the platform log: it names every organisation's
// members.
func (s *Service) Accounts(ctx context.Context, a Actor) ([]AccountView, error) {
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return nil, err
	}
	as, err := s.st.Accounts(ctx)
	if err != nil {
		return nil, fmt.Errorf("api: accounts: %w", err)
	}
	now := s.now()
	out := make([]AccountView, 0, len(as))
	for _, acc := range as {
		v := AccountView{Name: acc.Name, Operator: acc.Operator, TOTP: acc.TOTP == totpConfirmed, Orgs: []string{},
			Email: acc.Email, EmailVerified: acc.Email != "" && !acc.EmailVerifiedAt.IsZero()}
		if acc.LockedUntil.After(now) {
			v.LockedUntil = acc.LockedUntil.UTC()
		}
		if v.WrongCodes, err = s.st.LoginFailures(ctx, codeKey(acc.ID), now, loginWindow); err != nil {
			return nil, fmt.Errorf("api: accounts: %w", err)
		}
		orgs, err := s.accountOrgs(ctx, acc.ID)
		if err != nil {
			return nil, fmt.Errorf("api: accounts: %w", err)
		}
		for _, o := range orgs {
			v.Orgs = append(v.Orgs, o.Slug)
		}
		out = append(out, v)
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: "platform.accounts", Target: platformOrg,
		Data: map[string]any{"method": "Accounts", "accounts": len(out)}}); err != nil {
		return nil, fmt.Errorf("api: accounts: %w", err)
	}
	return out, nil
}

// accountWrite checks an operator's account write (PermOperator, a reason),
// then runs fn on the account named in one transaction, after which it
// records action in the platform log with the reason and data. Nothing is
// recorded in the account's organisations: it is a platform action.
func (s *Service) accountWrite(ctx context.Context, a Actor, account, reason, action string,
	fn func(tx *store.Store, acc store.Account, data map[string]any) error) error {
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return err
	}
	if err := checkReason(reason); err != nil {
		return err
	}
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		if err := freshOperator(ctx, tx, a); err != nil {
			return err
		}
		acc, err := tx.AccountByName(ctx, account)
		if errors.Is(err, store.ErrNotFound) {
			return serviceErr(KindNotFound, "no account %q", typedName(account))
		}
		if err != nil {
			return err
		}
		data := map[string]any{"reason": reason}
		if err := fn(tx, acc, data); err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: action, Target: acc.Name, Data: data})
		return err
	})
	var se *ServiceError
	if err != nil && !errors.As(err, &se) {
		return fmt.Errorf("api: %s: %w", action, err)
	}
	return err
}

// SetOperator turns account's operator flag on or off, for reason. It
// needs PermOperator. It refuses removing the last working operator (an
// operator account whose TOTP is confirmed: one that can sign in) and
// making an operator of an account whose TOTP is not confirmed
// (KindConflict). Turning it off revokes the account's platform tokens.
// Audited as account.operator in the platform log.
func (s *Service) SetOperator(ctx context.Context, a Actor, account string, on bool, reason string) error {
	if on {
		// An operator reaches the platform secrets (needProof).
		if err := needOperator(a); err != nil {
			return err
		}
		if err := s.needProof(a.with(ctx), a); err != nil {
			return err
		}
	}
	return s.accountWrite(ctx, a, account, reason, "account.operator", func(tx *store.Store, acc store.Account, data map[string]any) error {
		data["on"] = on
		if on && acc.TOTP != totpConfirmed {
			return serviceErr(KindConflict, "%s has not confirmed TOTP; an operator must", acc.Name)
		}
		if !on && acc.Operator && acc.TOTP == totpConfirmed {
			n, err := tx.OperatorCount(ctx)
			if err != nil {
				return err
			}
			if n <= 1 {
				return serviceErr(KindConflict, "%s is the last operator; make another account an operator first", acc.Name)
			}
		}
		if err := tx.SetAccountOperator(ctx, acc.ID, on); err != nil {
			return err
		}
		if !on {
			n, err := tx.RevokePlatformTokens(ctx, acc.ID)
			if err != nil {
				return err
			}
			data["tokens_revoked"] = n
			if n, err = voidPlatformInvites(ctx, tx, acc.ID, s.now()); err != nil {
				return err
			}
			data["invites_revoked"] = n
		}
		return nil
	})
}

// UnlockAccount clears account's failed sign-ins, for reason: the
// attempts counted under the account and under its pairs with an address
// or a credential, so its answers stop waiting, its wrong codes and their
// pairs (so no address's code checks are refused), and
// accounts.locked_until, which only a release before v0.20.0 set and
// nothing reads. It needs PermOperator, and from a web session the proof. Audited as account.unlock in the platform log.
func (s *Service) UnlockAccount(ctx context.Context, a Actor, account, reason string) error {
	if err := needOperator(a); err != nil {
		return err
	}
	// An unlocked account can be signed in to again: from a web session,
	// the proof first (needProof).
	if err := s.needProof(ctx, a); err != nil {
		return err
	}
	return s.accountWrite(ctx, a, account, reason, "account.unlock", func(tx *store.Store, acc store.Account, _ map[string]any) error {
		if err := tx.LockAccount(ctx, acc.ID, time.Time{}); err != nil {
			return err
		}
		if err := tx.ClearLoginFailuresUnder(ctx, "account:"+acc.ID); err != nil {
			return err
		}
		if err := tx.ClearLoginFailuresUnder(ctx, codeKey(acc.ID)); err != nil {
			return err
		}
		return tx.ClearLoginFailuresUnder(ctx, "account:public:"+acc.ID)
	})
}

// ResetTOTP is for a lost device: it sets account's TOTP to none, deletes
// its seed, ends its sessions, API tokens and open invites in every
// organisation and clears its wrong codes, for reason. The next POST /v1/account/totp with the password sets TOTP up
// again. It needs PermOperator, and from a web session the proof. Audited as account.totp.reset in the
// platform log.
func (s *Service) ResetTOTP(ctx context.Context, a Actor, account, reason string) error {
	if err := needOperator(a); err != nil {
		return err
	}
	// A reset lets the next sign-in with the password enrol a new
	// authenticator: from a web session, the proof first (needProof).
	if err := s.needProof(ctx, a); err != nil {
		return err
	}
	if s.vault == nil {
		return errors.New("api: reset TOTP: no vault for TOTP seeds")
	}
	return s.accountWrite(ctx, a, account, reason, "account.totp.reset", func(tx *store.Store, acc store.Account, data map[string]any) error {
		if err := tx.SetAccountTOTP(ctx, acc.ID, totpNone); err != nil {
			return err
		}
		if _, err := s.vault.Delete(ctx, s.seeds(tx), accountsApp, totpSecretName(acc.ID), a.Name); err != nil {
			return err
		}
		if _, err := s.vault.Delete(ctx, s.seeds(tx), accountsApp, totpNextName(acc.ID), a.Name); err != nil {
			return err // a pending replacement dies with the seed it was to replace
		}
		toks, err := tx.RevokeAccountTokens(ctx, acc.ID)
		if err != nil {
			return err
		}
		sess, err := tx.RevokeAccountSessions(ctx, acc.ID)
		if err != nil {
			return err
		}
		// An approval the agent has not redeemed yet is no grant; it ends
		// with the credentials that could have given it.
		if _, err := tx.DenyApprovedCodes(ctx, acc.ID); err != nil {
			return err
		}
		// The wrong codes counted were of the old seed.
		if err := tx.ClearLoginFailuresUnder(ctx, codeKey(acc.ID)); err != nil {
			return err
		}
		// What whoever held the account handed out ends with it.
		invs, err := tx.RevokeAccountInvites(ctx, acc.ID)
		if err != nil {
			return err
		}
		data["tokens_revoked"], data["sessions_revoked"], data["invites_revoked"] = toks, sess, invs
		return nil
	})
}

// PlatformAudit lists the platform log filtered by q. It needs
// PermOperator. The read is itself recorded there, after the listing, as
// platform.audit.read.
//
// With q.more set, it also says there whether entries follow the page,
// before the read is audited: a reader paging through the log never chases
// the entries its own reads add.
func (s *Service) PlatformAudit(ctx context.Context, a Actor, q AuditQuery) ([]AuditEntry, error) {
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return nil, err
	}
	sc := s.systemScope(platformOrg)
	es, err := s.auditList(ctx, sc, q)
	if err != nil {
		return nil, err
	}
	if q.more != nil {
		if *q.more, err = auditMore(es, q, func(q AuditQuery) ([]AuditEntry, error) { return s.auditList(ctx, sc, q) }); err != nil {
			return nil, err
		}
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: "platform.audit.read", Target: platformOrg,
		Data: map[string]any{"method": "PlatformAudit", "action": q.Action}}); err != nil {
		return nil, fmt.Errorf("api: platform audit: %w", err)
	}
	return es, nil
}

// The HTTP handlers of the platform routes.

func (s *Server) handlePlatformOrgs(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.PlatformOrgs(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handlePlatformAccounts(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.Accounts(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleSetOperator(w http.ResponseWriter, r *http.Request, p principal) {
	var req OperatorRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.SetOperator(r.Context(), p.as(r.Context()), r.PathValue("account"), req.On, req.Reason); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUnlockAccount(w http.ResponseWriter, r *http.Request, p principal) {
	var req AccountReasonRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.UnlockAccount(r.Context(), p.as(r.Context()), r.PathValue("account"), req.Reason); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleResetTOTP(w http.ResponseWriter, r *http.Request, p principal) {
	var req AccountReasonRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.ResetTOTP(r.Context(), p.as(r.Context()), r.PathValue("account"), req.Reason); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handlePlatformAudit answers GET /v1/platform/audit?action=&target=&actor=&order=&limit=.
// seqParam reads v, the query parameter name, as a seq into at; it writes a
// 400 and returns false if it is not one.
func seqParam(w http.ResponseWriter, name, v string, at *int64) bool {
	if v == "" {
		return true
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		writeError(w, http.StatusBadRequest, name+" must be a non-negative number")
		return false
	}
	*at = n
	return true
}

func (s *Server) handlePlatformAudit(w http.ResponseWriter, r *http.Request, p principal) {
	q := r.URL.Query()
	aq := AuditQuery{Action: q.Get("action"), Target: q.Get("target"), Actor: q.Get("actor"), Source: q.Get("source")}
	switch q.Get("order") {
	case "", "asc":
	case "desc":
		aq.Newest = true
	default:
		writeError(w, http.StatusBadRequest, "order must be asc or desc")
		return
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "limit must be a non-negative number")
			return
		}
		aq.Limit = n
	}
	if !seqParam(w, "before", q.Get("before"), &aq.Before) || !seqParam(w, "after", q.Get("after"), &aq.After) {
		return
	}
	aq.Limit = auditPage(aq.Limit)
	var more bool
	aq.more = &more
	es, err := s.PlatformAudit(r.Context(), p.as(r.Context()), aq)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, AuditResponse{Entries: es, More: more})
}
