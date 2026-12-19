package api

import (
	"context"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/identity"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Changing your own password: the current password and a current
// authenticator code prove it is the account, checked as RotateTOTP checks
// them (per sign-in, and the account's wrong codes), then the new password
// is hashed and stored, and every other sign-in of the account ends. The
// tokens the person made and the agents they granted access keep working,
// and the answer says so.

// errPasswordRefused is every refusal of the proof: a wrong password or
// code, a sign-in over its limit of failed checks, the account's codes
// limited, or a password changed meanwhile.
var errPasswordRefused = serviceErr(KindForbidden, "refused: wrong password or code, or too many attempts "+
	"(after 5 failures this sign-in is refused for 15 minutes; sign in again or wait; "+
	"after 10 wrong codes that followed your right password, your codes are refused for 15 minutes)")

// mailTimeout bounds the mail that tells an account of a change.
const mailTimeout = 30 * time.Second

type (
	// ChangePasswordBody is POST /v1/account/password's body: the current
	// password, a current authenticator code and the new password.
	ChangePasswordBody struct {
		Password    string `json:"password"`
		TOTP        string `json:"totp"`
		NewPassword string `json:"new_password"`
	}
	// PasswordChanged is what a change ended and kept: the account's other
	// UI sessions and sign-in tokens ended, the tokens it made (kept), and
	// a note on those, with the commands to list and revoke them.
	PasswordChanged struct {
		SessionsEnded     int    `json:"sessions_ended"`
		SignInTokensEnded int    `json:"sign_in_tokens_ended"`
		TokensKept        int    `json:"tokens_kept"`
		Note              string `json:"note"`
	}
)

// ChangePassword replaces the signed-in account's password. The new one
// follows the rules of invites (checkPassword) and differs from the
// current one; such a refusal counts nothing. Then the current password
// and a current code prove the account: the attempt counts per sign-in
// (credentialLimitAfter failures refuse this sign-in's checks for
// loginWindow) and the code toward the account's wrong codes after its
// right password (checkCode); any refusal is errPasswordRefused, audited
// as account.password_change.refuse. On success, in one transaction: the
// new hash is stored (only over the hash that was checked), the counts
// are cleared (the account's code count too), every other UI session and
// sign-in token of the account ends (the caller's own stays), and
// account.password_changed goes to the platform log and to each
// organisation the account is a member of. The tokens the account made
// (personal and integration) and its agents' grants stay. Then, when the
// account has a verified address, a mail tells it, which never fails the
// change. Only the account's own sign-in (a personal token, a UI session)
// may call it, never an agent: no one changes another's password here.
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
	acc, err := s.st.Account(ctx, a.Account)
	if errors.Is(err, store.ErrNotFound) {
		return PasswordChanged{}, errPasswordRefused
	}
	if err != nil {
		return PasswordChanged{}, fmt.Errorf("api: change password: %w", err)
	}
	now := s.now()
	at, ok, err := s.beginAttempt(ctx, acc.ID, a.credential(), now, credentialLimitAfter)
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
	if good && acc.TOTP == totpConfirmed {
		// The password is right: the code counts as a sign-in's does
		// toward the account's limit of wrong codes.
		if good, codesLimited, err = s.checkCode(ctx, acc, req.TOTP, "", now); err != nil {
			return PasswordChanged{}, err
		}
	} else {
		good = false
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
	var out PasswordChanged
	err = s.st.Tx(ctx, func(tx *store.Store) error {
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
		if out.SignInTokensEnded, err = tx.RevokeSignInTokensExcept(ctx, acc.ID, signInPrefix, a.TokenHash); err != nil {
			return err
		}
		if out.TokensKept, err = tx.TokensMadeBy(ctx, acc.ID, signInPrefix); err != nil {
			return err
		}
		ms, err := tx.Memberships(ctx, acc.ID)
		if err != nil {
			return err
		}
		lg := s.log.In(tx)
		if _, err := lg.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: acc.Name, Action: "account.password_changed", Target: acc.Name,
			Data: map[string]any{"sessions_ended": out.SessionsEnded, "sign_in_tokens_ended": out.SignInTokensEnded, "tokens_kept": out.TokensKept}}); err != nil {
			return err
		}
		for _, m := range ms {
			if _, err := lg.Append(ctx, audit.Entry{OrgID: m.OrgID, Actor: acc.Name, Action: "account.password_changed", Target: acc.Name}); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, errPasswordRefused) {
		return PasswordChanged{}, s.passwordRefused(ctx, acc, "changed meanwhile")
	}
	if err != nil {
		return PasswordChanged{}, fmt.Errorf("api: change password: %w", err)
	}
	out.Note = TokensKeptNote(out.TokensKept)
	s.mailPasswordChanged(ctx, acc, now)
	return out, nil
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
// made (n of them) and of its agents' access, which it ends neither of,
// with the commands that list and revoke them.
func TokensKeptNote(n int) string {
	made := "You created no API token"
	switch {
	case n == 1:
		made = "1 API token you created still works"
	case n > 1:
		made = fmt.Sprintf("%d API tokens you created still work", n)
	}
	return made + ", and agents you granted access keep it: a password change ends neither. " +
		"List them with `sheerglass tokens` and `sheerglass grants` (or on the Tokens page) in each organisation, " +
		"and revoke one with `sheerglass tokens revoke <id>` or `sheerglass grants revoke <id>`."
}

// mailPasswordChanged tells acc's verified address that its password was
// changed at at. It never fails the change: a box without an SMTP server,
// or a mail that could not be sent, is logged.
func (s *Service) mailPasswordChanged(ctx context.Context, acc store.Account, at time.Time) {
	if acc.Email == "" || acc.EmailVerifiedAt.IsZero() {
		return
	}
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
	if o := s.sendEmailCheck(ctx, snap, cfg, acc.Email, passwordChangedMessage(acc.Name, at)); !o.OK {
		log.Printf("sheerglassd: account password: the mail to %s about the change could not be sent: %s", acc.Name, o.Detail)
	}
}

// passwordChangedMessage is the mail that tells an account its password
// was changed: when, what ended, and what to do if it wasn't the person.
func passwordChangedMessage(name string, at time.Time) notify.Message {
	paras := []string{
		"The password of your SheerGlass account " + name + " was changed at " + at.UTC().Format("2006-01-02 15:04 UTC") + ".",
		"Your other sessions and sign-in tokens were ended. API tokens you created and agents you granted access still work.",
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
