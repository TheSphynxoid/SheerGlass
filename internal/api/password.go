package api

import (
	"context"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/identity"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Changing your own password: the current password and a current
// authenticator code prove it is the account, checked as RotateTOTP checks
// them (per sign-in, and the account's wrong codes), then the new password
// is hashed and stored, and every other sign-in of the account ends, and
// so does the access it granted agents unless it asks to keep it. The
// tokens the person made keep working, and the answer says so.

// errPasswordRefused is every refusal of the proof: a wrong password or
// code, a sign-in over its limit of failed checks or of wrong codes, a
// password changed meanwhile, or the sign-in used ended
// meanwhile.
var errPasswordRefused = serviceErr(KindForbidden, "refused: wrong password or code, or too many attempts "+
	"(after 5 failures this sign-in is refused for 15 minutes; sign in again or wait; "+
	"after 10 wrong codes that followed your right password from one sign-in, its codes are refused for 15 minutes)")

// errPasswordNoAuthenticator refuses a change by an account whose
// authenticator is not set up (an operator reset it): no proof is counted.
var errPasswordNoAuthenticator = serviceErr(KindConflict,
	"your authenticator is not set up (an operator reset it): set it up first with `sheerglass login --confirm` "+
		"or the sign-in page's set-up link, then change your password; nothing was changed")

// errPasswordCodeForm refuses a code that is not six digits before it is
// counted: it is no guess at the authenticator, most likely a line out of
// place.
var errPasswordCodeForm = serviceErr(KindInvalid,
	"the code is the 6 digits your authenticator shows now; nothing was checked or changed")

// errCredentialGone is the transaction's word for a caller whose session
// or token ended while its change was checked.
var errCredentialGone = errors.New("the sign-in used ended")

// mailTimeout bounds the mail that tells an account of a change.
const mailTimeout = 30 * time.Second

type (
	// ChangePasswordBody is POST /v1/account/password's body: the current
	// password, a current authenticator code and the new password.
	// KeepGrants keeps the access the account granted agents, which a
	// change otherwise ends.
	ChangePasswordBody struct {
		Password    string `json:"password"`
		TOTP        string `json:"totp"`
		NewPassword string `json:"new_password"`
		KeepGrants  bool   `json:"keep_grants,omitempty"`
	}
	// PasswordChanged is what a change ended and kept: the account's other
	// UI sessions and sign-in tokens ended, the agents' grants ended (by
	// agent and organisation) or kept, the tokens it made (kept), and a
	// note on those, with the commands to list and revoke them.
	PasswordChanged struct {
		SessionsEnded     int          `json:"sessions_ended"`
		SignInTokensEnded int          `json:"sign_in_tokens_ended"`
		GrantsEnded       []EndedGrant `json:"grants_ended"`
		GrantsKept        int          `json:"grants_kept"`
		TokensKept        int          `json:"tokens_kept"`
		Note              string       `json:"note"`
	}
	// EndedGrant is an agent's access that a password change ended: the
	// agent's name, as it registered, and the organisation's slug.
	EndedGrant struct {
		Agent string `json:"agent"`
		Org   string `json:"org"`
	}
)

// ChangePassword replaces the signed-in account's password. Refused first,
// counting nothing: anything but the person's own sign-in (ownCredential);
// a new password against the rules of invites (checkPassword) or equal to
// the current one; a code that is not six digits; an account whose
// authenticator is not set up. Then the current password and the code
// prove the account: the attempt counts per sign-in (credentialLimitAfter
// failures refuse this sign-in's checks for loginWindow) and the code
// toward the account's wrong codes after its right password (checkCode);
// any refusal is errPasswordRefused, audited as
// account.password_change.refuse. On success, in one transaction: the
// caller's session or token must still exist; the new hash is stored (only
// over the hash that was checked); the counts are cleared (the account's
// code count too); every other UI session and sign-in token of the account
// ends (a sign-in token is one ownSignIn would take, or one named so and
// made after its records were read: a token made by hand before that
// prefix was refused stays); its agents' grants end unless KeepGrants;
// the open invites it made, in every organisation and of none, end;
// and account.password_changed goes to the platform log and to each
// organisation the account is a member of. The tokens the account made
// stay and are counted. Then, when the account has a verified address, a
// mail tells it, sent in the background: it never fails nor holds the
// change. Never an agent's: no one changes another's password here.
func (s *Service) ChangePassword(ctx context.Context, a Actor, req ChangePasswordBody) (PasswordChanged, error) {
	if err := refuseAgent(a, "ChangePassword"); err != nil {
		return PasswordChanged{}, err
	}
	ctx = a.with(ctx)
	if err := s.ownCredential(ctx, a, serviceErr(KindForbidden,
		"only your own sign-in (sheerglass login, or the web UI) can change your password, not a token made with tokens create")); err != nil {
		return PasswordChanged{}, err
	}
	if err := checkPassword(req.NewPassword); err != nil {
		return PasswordChanged{}, err
	}
	if req.NewPassword == req.Password {
		return PasswordChanged{}, serviceErr(KindInvalid, "the new password must differ from the current one")
	}
	if !codeForm(req.TOTP) {
		return PasswordChanged{}, errPasswordCodeForm
	}
	acc, err := s.st.Account(ctx, a.Account)
	if errors.Is(err, store.ErrNotFound) {
		return PasswordChanged{}, errPasswordRefused
	}
	if err != nil {
		return PasswordChanged{}, fmt.Errorf("api: change password: %w", err)
	}
	if acc.TOTP != totpConfirmed {
		return PasswordChanged{}, errPasswordNoAuthenticator
	}
	now := s.now()
	at, ok, err := s.beginAttempt(ctx, acc.ID, a.credential(), now, credentialLimitAfter, false)
	if err != nil {
		return PasswordChanged{}, err
	}
	if !ok {
		// As long as a check of the password: the timing says nothing.
		if _, err := s.checkPasswordOf(ctx, dummyHash, req.Password); err != nil {
			return PasswordChanged{}, err
		}
		return PasswordChanged{}, s.passwordRefused(ctx, acc, "limited")
	}
	good := false
	if len(req.Password) <= maxPasswordLen {
		s.pwEvaluated.Add(1)
		if good, err = s.checkPasswordOf(ctx, acc.Password, req.Password); err != nil {
			return PasswordChanged{}, err
		}
	}
	codesLimited := false
	if good {
		// The password is right: the code counts as a sign-in's does
		// toward the account's limit of wrong codes.
		if good, codesLimited, err = s.checkCode(ctx, acc, req.TOTP, a.credential(), "", now, true); err != nil {
			return PasswordChanged{}, err
		}
	}
	if codesLimited {
		return PasswordChanged{}, s.passwordRefused(ctx, acc, "codes limited")
	}
	if !good {
		return PasswordChanged{}, s.passwordRefused(ctx, acc, "credentials")
	}
	var hash string
	var herr error
	if err := s.hashing(ctx, func() { s.pwHashes.Add(1); hash, herr = identity.HashPassword(req.NewPassword) }); err != nil {
		return PasswordChanged{}, err
	}
	if herr != nil {
		return PasswordChanged{}, fmt.Errorf("api: change password: %w", herr)
	}
	handMade, err := s.handMadeSignInNames(ctx, acc.ID)
	if err != nil {
		return PasswordChanged{}, err
	}
	if h := s.beforePasswordTx.Load(); h != nil {
		(*h)()
	}
	var out PasswordChanged
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := ownCredentialLives(ctx, tx, a); err != nil {
			return err
		}
		swapped, err := tx.SetAccountPassword(ctx, acc.ID, acc.Password, hash)
		if err != nil {
			return err
		}
		if !swapped {
			return errPasswordRefused // changed since it was checked
		}
		if err := s.cleared(ctx, tx, at); err != nil {
			return err
		}
		if err := tx.ClearLoginFailures(ctx, codeKey(acc.ID)); err != nil {
			return err
		}
		if out.SessionsEnded, err = tx.RevokeAccountSessionsExcept(ctx, acc.ID, a.SessionHash); err != nil {
			return err
		}
		if a.SessionHash != "" {
			// The session kept proves its person no more (needProof).
			if err := tx.ClearSessionProof(ctx, a.SessionHash); err != nil {
				return err
			}
		}
		if err := s.endSignInTokens(ctx, tx, acc.ID, a.TokenHash, handMade, &out); err != nil {
			return err
		}
		if err := endGrants(ctx, tx, acc.ID, req.KeepGrants, &out); err != nil {
			return err
		}
		// Whoever knew the old password may have handed out invites.
		invs, err := tx.RevokeAccountInvites(ctx, acc.ID)
		if err != nil {
			return err
		}
		ms, err := tx.Memberships(ctx, acc.ID)
		if err != nil {
			return err
		}
		lg := s.log.In(tx)
		if _, err := lg.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: acc.Name, Action: "account.password_changed", Target: acc.Name,
			Data: map[string]any{"sessions_ended": out.SessionsEnded, "sign_in_tokens_ended": out.SignInTokensEnded,
				"grants_ended": len(out.GrantsEnded), "grants_kept": out.GrantsKept, "tokens_kept": out.TokensKept, "invites_revoked": invs}}); err != nil {
			return err
		}
		for _, m := range ms {
			if _, err := lg.Append(ctx, audit.Entry{OrgID: m.OrgID, Actor: acc.Name, Action: "account.password_changed", Target: acc.Name}); err != nil {
				return err
			}
		}
		return nil
	})
	switch {
	case errors.Is(err, errPasswordRefused):
		return PasswordChanged{}, s.passwordRefused(ctx, acc, "changed meanwhile")
	case errors.Is(err, errCredentialGone):
		return PasswordChanged{}, s.passwordRefused(ctx, acc, "sign-in ended")
	case err != nil:
		return PasswordChanged{}, fmt.Errorf("api: change password: %w", err)
	}
	if out.GrantsEnded == nil {
		out.GrantsEnded = []EndedGrant{}
	}
	out.Note = TokensKeptNote(out.TokensKept, out.GrantsKept)
	s.mailPasswordChanged(ctx, acc, now, len(out.GrantsEnded), out.GrantsKept)
	return out, nil
}

// codeForm reports whether code looks like an authenticator code: six
// ASCII digits.
func codeForm(code string) bool {
	if len(code) != 6 {
		return false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// ownCredentialLives refuses, in tx, a change whose caller's session or
// token ended meanwhile (errCredentialGone).
func ownCredentialLives(ctx context.Context, tx *store.Store, a Actor) error {
	if a.TokenHash != "" {
		t, err := tx.APIToken(ctx, a.TokenHash)
		if errors.Is(err, store.ErrNotFound) || (err == nil && t.AccountID != a.Account) {
			return errCredentialGone
		}
		return err
	}
	row, err := tx.SessionByHash(ctx, a.SessionHash)
	if errors.Is(err, store.ErrNotFound) || (err == nil && row.AccountID != a.Account) {
		return errCredentialGone
	}
	return err
}

// handMadeSignInNames are the ids of the account's personal tokens whose
// names begin with signInPrefix but that no sign-in made: made by hand
// before CreateToken refused the prefix. Read before the change's
// transaction, so that a sign-in token made meanwhile is ended too.
func (s *Service) handMadeSignInNames(ctx context.Context, account string) (map[string]bool, error) {
	ts, err := s.st.AccountTokens(ctx, account)
	if err != nil {
		return nil, fmt.Errorf("api: change password: %w", err)
	}
	out := map[string]bool{}
	records := map[string]map[string]bool{}
	for _, t := range ts {
		if t.Kind != kindPersonal || t.AccountID != account || !strings.HasPrefix(t.Name, signInPrefix) {
			continue
		}
		ids, ok := records[t.OrgID]
		if !ok {
			if ids, err = s.signInTokenIDs(ctx, t.OrgID); err != nil {
				return nil, err
			}
			records[t.OrgID] = ids
		}
		if !ids[t.ID] {
			out[t.ID] = true
		}
	}
	return out, nil
}

// endSignInTokens ends, in tx, the account's sign-in tokens but keep (the
// caller's), and counts the tokens it keeps that the account made: its
// other personal tokens, its linked legacy owner tokens and the
// integration tokens it created.
func (s *Service) endSignInTokens(ctx context.Context, tx *store.Store, account, keep string, handMade map[string]bool, out *PasswordChanged) error {
	ts, err := tx.AccountTokens(ctx, account)
	if err != nil {
		return err
	}
	var end []string
	for _, t := range ts {
		switch {
		case t.Hash == keep || t.Kind == kindAgent:
		case t.Kind == kindPersonal && t.AccountID == account && strings.HasPrefix(t.Name, signInPrefix) && !handMade[t.ID]:
			end = append(end, t.Hash)
		default:
			out.TokensKept++
		}
	}
	out.SignInTokensEnded, err = tx.DeleteAccountTokens(ctx, account, end)
	return err
}

// endGrants ends, in tx, the account's agents' grants, naming each, and
// denies its approved codes not redeemed yet; with keep it counts the
// grants and leaves both.
func endGrants(ctx context.Context, tx *store.Store, account string, keep bool, out *PasswordChanged) error {
	gs, err := tx.AccountGrants(ctx, account)
	if err != nil {
		return err
	}
	if keep {
		out.GrantsKept = len(gs)
		return nil
	}
	// A consent no agent redeemed yet would become a grant after the change.
	if _, err := tx.DenyApprovedCodes(ctx, account); err != nil {
		return err
	}
	for _, g := range gs {
		e := EndedGrant{Agent: g.ClientID}
		if c, err := tx.OAuthClient(ctx, g.ClientID); err == nil {
			e.Agent = c.Name
		}
		if o, err := tx.Org(ctx, g.OrgID); err == nil {
			e.Org = o.Slug
		}
		out.GrantsEnded = append(out.GrantsEnded, e)
	}
	_, err = tx.RevokeAccountGrants(ctx, account)
	return err
}

// passwordRefused audits a refused change (account and reason, never a
// secret) and returns errPasswordRefused.
func (s *Service) passwordRefused(ctx context.Context, acc store.Account, reason string) error {
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: acc.Name, Action: "account.password_change.refuse",
		Target: acc.Name, Data: map[string]any{"reason": reason}}); err != nil {
		return fmt.Errorf("api: change password: %w", err)
	}
	return errPasswordRefused
}

// TokensKeptNote is what a password change says of the tokens the account
// made (n of them), which it never ends, and of the agents' grants it kept
// (kept of them), with the commands that list and revoke them.
func TokensKeptNote(n, kept int) string {
	made := "You created no API token"
	switch {
	case n == 1:
		made = "1 API token you created still works"
	case n > 1:
		made = fmt.Sprintf("%d API tokens you created still work", n)
	}
	grants := "agents you had granted access must ask you again"
	switch {
	case kept == 1:
		grants = "1 agent you granted access keeps it, as you asked"
	case kept > 1:
		grants = fmt.Sprintf("%d agents you granted access keep it, as you asked", kept)
	}
	return made + ", and " + grants + ". " +
		"List them with `sheerglass tokens` and `sheerglass grants` (or on the Tokens page) in each organisation, " +
		"and revoke one with `sheerglass tokens revoke <id>` or `sheerglass grants revoke <id>`."
}

// mailPasswordChanged tells acc's verified address, in the background,
// that its password was changed at at, and what became of its agents'
// grants. It never fails nor holds the change: a box without an SMTP
// server, or a mail that could not be sent, is logged.
func (s *Service) mailPasswordChanged(ctx context.Context, acc store.Account, at time.Time, grantsEnded, grantsKept int) {
	if acc.Email == "" || acc.EmailVerifiedAt.IsZero() {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mailTimeout)
		defer cancel()
		def := s.settings.DefaultOrg()
		snap, err := s.snapshot(ctx, def)
		if err != nil {
			log.Printf("sheerglassd: account password: the mail to %s about the change: %v", acc.Name, err)
			return
		}
		cfg, ok, err := s.mailServer(ctx, def, true, snap)
		if err != nil || !ok {
			log.Printf("sheerglassd: account password: no mail to %s about the change: the box has no SMTP server (%v)", acc.Name, err)
			return
		}
		if o := s.sendEmailCheck(ctx, snap, cfg, acc.Email, passwordChangedMessage(acc.Name, at, grantsEnded, grantsKept)); !o.OK {
			log.Printf("sheerglassd: account password: the mail to %s about the change could not be sent: %s", acc.Name, o.Detail)
		}
	}()
}

// passwordChangedMessage is the mail that tells an account its password
// was changed: when, what ended, and what to do if it wasn't the person.
func passwordChangedMessage(name string, at time.Time, grantsEnded, grantsKept int) notify.Message {
	agents := "Agents you had granted access must ask you again."
	switch {
	case grantsKept > 0:
		agents = "Agents you granted access keep it, as was asked with the change."
	case grantsEnded == 0:
		agents = "No agent had access."
	}
	paras := []string{
		"The password of your SheerGlass account " + name + " was changed at " + at.UTC().Format("2006-01-02 15:04 UTC") + ".",
		"Your other sessions and sign-in tokens were ended. " + agents + " API tokens you created still work.",
		"If you did not change it, tell an operator of this SheerGlass at once: whoever did knows your password and a code from your authenticator.",
	}
	text, body := "", ""
	for i, p := range paras {
		if i > 0 {
			text += "\n\n"
		}
		text += p
		body += "<p>" + html.EscapeString(p) + "</p>"
	}
	return notify.Message{Subject: "Your SheerGlass password was changed", Text: text, HTML: body}
}

// handleChangePassword answers POST /v1/account/password.
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, p principal) {
	var body ChangePasswordBody
	if !readJSON(w, r, &body) {
		return
	}
	out, err := s.ChangePassword(r.Context(), p.as(r.Context()), body)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
