package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"log"
	"math/big"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// An account's own email address, where notifications reach the person
// once it is verified. Setting one needs a current authenticator code; it
// is then checked by a 6-digit code (always mailed) or the mail's link
// (only with the public entry on), each stored as a SHA-256 hash, good
// for emailCheckTTL and emailMaxWrong wrong codes, and used once. The
// address is shown only to its account and to operators; the code and the
// token appear nowhere but in the mail.

const (
	// emailCheckTTL is how long a pending check may be answered.
	emailCheckTTL = 24 * time.Hour
	// emailMaxWrong is how many wrong codes void a pending check.
	emailMaxWrong = 5
	// maxEmailLen bounds an address (RFC 5321's path limit).
	maxEmailLen = 254
	// EmailVerifyPath is the UI page the mail's link opens: it shows a
	// button that verifies, and verifies nothing itself.
	EmailVerifyPath = "/account/email/verify"
)

var (
	// errEmailRefused is every refusal of the authenticator code that
	// proves a change: wrong, used, or too many tried.
	errEmailRefused = serviceErr(KindForbidden, "refused: wrong authenticator code, or too many attempts (after 5 failures this sign-in is refused for 15 minutes; sign in again or wait)")
	errEmailNoSMTP  = serviceErr(KindConflict, "the box has no SMTP server yet; an operator sets smtp.host in the default organisation's settings")
	errEmailNoCheck = serviceErr(KindConflict, "no address is waiting for a code; set the email first")
	errEmailExpired = serviceErr(KindConflict, "the code has expired; set the email again")
	errEmailTooMany = serviceErr(KindForbidden, "too many wrong codes; set the email again")
	errEmailWrong   = serviceErr(KindForbidden, "wrong code")
)

// EmailView is the caller's own address and where it stands: Verified once
// a code or link confirmed it; Pending while a check waits for its code;
// PromptDismissed once the person put off adding one.
type EmailView struct {
	Email           string `json:"email"`
	Verified        bool   `json:"verified"`
	Pending         bool   `json:"pending"`
	PromptDismissed bool   `json:"prompt_dismissed"`
}

// EmailRequest is PUT /v1/account/email's body: the new address ("" to
// remove it) and a current code from the account's authenticator.
type EmailRequest struct {
	Email string `json:"email"`
	Code  string `json:"code"`
}

// EmailVerifyRequest is POST /v1/account/email/verify's body: the code the
// mail carried, or its link's token (one of them).
type EmailVerifyRequest struct {
	Code  string `json:"code,omitempty"`
	Token string `json:"token,omitempty"`
}

// emailAccount is the account an email call acts on: the actor's own,
// reached by a credential of its own (a personal token or a UI session;
// a change needs its own sign-in, SetAccountEmail).
func (s *Service) emailAccount(ctx context.Context, a Actor) (store.Account, error) {
	if a.IsAgent() {
		return store.Account{}, serviceErr(KindForbidden, "forbidden: agents never read or change a person's email; ask the person")
	}
	if a.Account == "" || a.credential() == "" {
		return store.Account{}, serviceErr(KindForbidden, "only your own sign-in (sheerglass login, or the web UI) reads or changes your email")
	}
	acc, err := s.st.Account(ctx, a.Account)
	if errors.Is(err, store.ErrNotFound) {
		return store.Account{}, serviceErr(KindForbidden, "no such account")
	}
	if err != nil {
		return store.Account{}, fmt.Errorf("api: account email: %w", err)
	}
	return acc, nil
}

// AccountEmail is the caller's own address and its state. No one else's
// address is ever answered here; operators see every account's in
// Accounts.
func (s *Service) AccountEmail(ctx context.Context, a Actor) (EmailView, error) {
	acc, err := s.emailAccount(ctx, a)
	if err != nil {
		return EmailView{}, err
	}
	v := EmailView{Email: acc.Email, Verified: acc.Email != "" && !acc.EmailVerifiedAt.IsZero(),
		PromptDismissed: acc.EmailPromptDismissed}
	if acc.Email != "" && !v.Verified {
		chk, err := s.st.EmailVerificationOf(ctx, acc.ID)
		switch {
		case err == nil:
			v.Pending = chk.Email == acc.Email && s.now().Before(chk.ExpiresAt) && chk.Attempts < emailMaxWrong
		case !errors.Is(err, store.ErrNotFound):
			return EmailView{}, fmt.Errorf("api: account email: %w", err)
		}
	}
	return v, nil
}

// SetAccountEmail sets the caller's own address, unverified, after a
// current authenticator code. Only the person's own sign-in may
// (ownCredential: a sign-in token or a UI session, not a token made with
// tokens create). The code is checked as RotateTOTP checks one: the
// attempt counts per sign-in (credentialLimitAfter), the code toward the
// account's wrong codes and their alert (checkCode), and a code is good
// once. It stores a check (a 6-digit code, and with the public entry on a
// link's token, both hashed, for 24 hours, replacing any earlier check),
// mails them through the box's SMTP server, and only once the server took
// the mail stores the address, unverified: a refused send leaves the old
// address and its verified state as they were. An empty address removes it and
// mails nothing. Without a box SMTP server it is refused before the code
// is used. Audited as account.email_set in the platform log, never with
// the address.
func (s *Service) SetAccountEmail(ctx context.Context, a Actor, req EmailRequest) error {
	if err := refuseAgent(a, "SetAccountEmail"); err != nil {
		return err
	}
	ctx = a.with(ctx)
	acc, err := s.emailAccount(ctx, a)
	if err != nil {
		return err
	}
	if err := s.ownCredential(ctx, a, serviceErr(KindForbidden,
		"only your own sign-in (sheerglass login, or the web UI) can change your email, not a token made with tokens create")); err != nil {
		return err
	}
	addr := strings.TrimSpace(req.Email)
	if addr != "" {
		if err := validEmail(addr); err != nil {
			return err
		}
	}
	var (
		smtp notify.SMTP
		snap *settings.Snapshot
	)
	if addr != "" {
		def := s.settings.DefaultOrg()
		if snap, err = s.snapshot(ctx, def); err != nil {
			return fmt.Errorf("api: account email: %w", err)
		}
		cfg, ok, err := s.mailServer(ctx, def, true, snap)
		if err != nil {
			return fmt.Errorf("api: account email: %w", err)
		}
		if !ok {
			return errEmailNoSMTP
		}
		smtp = cfg
	}
	now := s.now()
	at, ok, err := s.beginAttempt(ctx, acc.ID, a.credential(), now, credentialLimitAfter, false)
	if err != nil {
		return err
	}
	if !ok {
		return s.emailRefused(ctx, acc, "limited")
	}
	good, codesLimited := false, false
	if acc.TOTP == totpConfirmed {
		// The code counts as a sign-in's does toward the account's limit
		// of wrong codes, and its alert.
		if good, codesLimited, err = s.checkCode(ctx, acc, req.Code, a.credential(), "", now, true); err != nil {
			return err
		}
	}
	if codesLimited {
		return s.emailRefused(ctx, acc, "codes limited")
	}
	if !good {
		return s.emailRefused(ctx, acc, "code")
	}
	if err := s.cleared(ctx, s.st, at); err != nil {
		return fmt.Errorf("api: account email: %w", err)
	}

	var code, token string
	var chk store.EmailVerification
	if addr != "" {
		if code, token, err = newEmailSecrets(); err != nil {
			return fmt.Errorf("api: account email: %w", err)
		}
		chk = store.EmailVerification{AccountID: acc.ID, Email: addr, TokenHash: emailHash(acc.ID, "token", token),
			CodeHash: emailHash(acc.ID, "code", code), ExpiresAt: now.Add(emailCheckTTL)}
	}
	link := ""
	if addr != "" && snap.Public.Mode != settings.PublicOff && snap.Public.Hostname != "" {
		link = "https://" + snap.Public.Hostname + EmailVerifyPath + "?token=" + url.QueryEscape(token)
	}
	// setAddr stores the address (unverified) and audits the change.
	setAddr := func(tx *store.Store) error {
		if err := tx.SetAccountEmail(ctx, acc.ID, addr); err != nil {
			return err
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: platformOrg, Actor: acc.Name, Action: "account.email_set",
			Target: acc.Name, Data: map[string]any{"removed": addr == "", "link": link != ""}})
		return err
	}
	if addr == "" {
		err = s.st.Tx(ctx, func(tx *store.Store) error {
			if err := tx.DeleteEmailVerification(ctx, acc.ID); err != nil {
				return err
			}
			return setAddr(tx)
		})
		if err != nil {
			return fmt.Errorf("api: account email: %w", err)
		}
		return nil
	}
	// The check is stored before the mail goes, so its code works on
	// arrival; the address changes only once the mail server took the
	// mail. A refused send leaves the old address, verified or not, as it
	// was, and drops only this check.
	if chk, err = s.st.PutEmailVerification(ctx, chk); err != nil {
		return fmt.Errorf("api: account email: %w", err)
	}
	o := s.sendEmailCheck(ctx, snap, smtp, addr, emailCheckMessage(code, link))
	if !o.OK {
		if err := s.st.DropEmailVerification(ctx, acc.ID, chk.CodeHash); err != nil {
			log.Printf("sheerglassd: account email: removing an unsent check: %v", err)
		}
		// What the mail server said is the operator's to read, not the
		// person's who may not know the box's mail server at all.
		log.Printf("sheerglassd: account email: the verification mail could not be sent: %s", o.Detail)
		return serviceErr(KindUnavailable, "the verification mail could not be sent, so your address was not changed; the owner of this SheerGlass finds the reason in its log")
	}
	if err := s.st.Tx(ctx, setAddr); err != nil {
		return fmt.Errorf("api: account email: %w", err)
	}
	return nil
}

// sendEmailCheck mails m to addr through cfg: the box's senders, or the
// tests' hook.
func (s *Service) sendEmailCheck(ctx context.Context, snap *settings.Snapshot, cfg notify.SMTP, addr string, m notify.Message) notify.Outcome {
	if h := s.notify.mail; h != nil {
		return h(ctx, cfg, addr, m)
	}
	return s.notifySenders(snap).Mail(ctx, cfg, addr, m)
}

// VerifyAccountEmail confirms the caller's pending address with the code
// or the link's token the mail carried. A wrong one counts against the
// check; the fifth voids it. An expired check, or one for an address no
// longer the account's, is void. A good one verifies the address and is
// used up. Audited as account.email_verified in the platform log, never
// with the address.
func (s *Service) VerifyAccountEmail(ctx context.Context, a Actor, req EmailVerifyRequest) error {
	if err := refuseAgent(a, "VerifyAccountEmail"); err != nil {
		return err
	}
	ctx = a.with(ctx)
	acc, err := s.emailAccount(ctx, a)
	if err != nil {
		return err
	}
	code, token := strings.TrimSpace(req.Code), strings.TrimSpace(req.Token)
	if (code == "") == (token == "") {
		return serviceErr(KindInvalid, "give the code from the mail, or its link's token (one of them)")
	}
	chk, err := s.st.EmailVerificationOf(ctx, acc.ID)
	if errors.Is(err, store.ErrNotFound) {
		return errEmailNoCheck
	}
	if err != nil {
		return fmt.Errorf("api: verify email: %w", err)
	}
	now := s.now()
	if !now.Before(chk.ExpiresAt) || chk.Email != acc.Email || chk.Attempts >= emailMaxWrong {
		if err := s.st.DropEmailVerification(ctx, acc.ID, chk.CodeHash); err != nil {
			return fmt.Errorf("api: verify email: %w", err)
		}
		if chk.Attempts >= emailMaxWrong {
			return errEmailTooMany
		}
		return errEmailExpired
	}
	var good bool
	if code != "" {
		good, err = s.st.EmailHashMatches(ctx, chk.CodeHash, emailHash(acc.ID, "code", code))
	} else {
		good, err = s.st.EmailHashMatches(ctx, chk.TokenHash, emailHash(acc.ID, "token", token))
	}
	if err != nil {
		return fmt.Errorf("api: verify email: %w", err)
	}
	if !good {
		n, err := s.st.BumpEmailAttempts(ctx, acc.ID)
		if errors.Is(err, store.ErrNotFound) {
			return errEmailNoCheck // answered or replaced meanwhile
		}
		if err != nil {
			return fmt.Errorf("api: verify email: %w", err)
		}
		if n >= emailMaxWrong {
			if err := s.st.DropEmailVerification(ctx, acc.ID, chk.CodeHash); err != nil {
				return fmt.Errorf("api: verify email: %w", err)
			}
			return errEmailTooMany
		}
		return errEmailWrong
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		// Taken once: a second answer finds nothing.
		again, err := tx.EmailVerificationOf(ctx, acc.ID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && again != chk) {
			return errEmailNoCheck
		}
		if err != nil {
			return err
		}
		if err := tx.DeleteEmailVerification(ctx, acc.ID); err != nil {
			return err
		}
		if err := tx.MarkEmailVerified(ctx, acc.ID, now); err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: platformOrg, Actor: acc.Name, Action: "account.email_verified",
			Target: acc.Name, Data: map[string]any{"by": map[bool]string{true: "code", false: "link"}[code != ""]}})
		return err
	})
	if errors.Is(err, errEmailNoCheck) {
		return errEmailNoCheck
	}
	if err != nil {
		return fmt.Errorf("api: verify email: %w", err)
	}
	return nil
}

// DismissEmailPrompt puts off the prompt to add an address: it is not
// shown to the caller again. The address can still be set at any time.
func (s *Service) DismissEmailPrompt(ctx context.Context, a Actor) error {
	acc, err := s.emailAccount(ctx, a)
	if err != nil {
		return err
	}
	if err := s.st.DismissEmailPrompt(ctx, acc.ID); err != nil {
		return fmt.Errorf("api: dismiss email prompt: %w", err)
	}
	return nil
}

// emailRefused audits a refused change (account and reason, never the
// address or the code) and returns errEmailRefused.
func (s *Service) emailRefused(ctx context.Context, acc store.Account, reason string) error {
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: acc.Name, Action: "account.email_set.refuse",
		Target: acc.Name, Data: map[string]any{"reason": reason}}); err != nil {
		return fmt.Errorf("api: account email: %w", err)
	}
	return errEmailRefused
}

// validEmail refuses anything but a bare address (no name, no angle
// brackets) of at most maxEmailLen bytes. The refusal does not repeat it.
func validEmail(addr string) error {
	if len(addr) > maxEmailLen {
		return serviceErr(KindInvalid, "an email address is at most %d bytes", maxEmailLen)
	}
	p, err := mail.ParseAddress(addr)
	if err != nil || p.Name != "" || p.Address != addr {
		return serviceErr(KindInvalid, "not an email address: give a bare address such as ada@example.net")
	}
	return nil
}

// newEmailSecrets makes a check's 6-digit code and its link's 32-byte
// token (base64url).
func newEmailSecrets() (code, token string, err error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", "", err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), base64.RawURLEncoding.EncodeToString(b), nil
}

// emailHash is what the store keys of a check's code or token: SHA-256 over
// the account, what it is and the value, hex.
func emailHash(accountID, what, value string) string {
	sum := sha256.Sum256([]byte("sheerglass-email\x00" + accountID + "\x00" + what + "\x00" + value))
	return hex.EncodeToString(sum[:])
}

// emailCheckMessage is the verification mail: the code, and the link when
// there is one.
func emailCheckMessage(code, link string) notify.Message {
	text := "Your SheerGlass verification code is " + code + ". It expires in 24 hours."
	body := "<p>" + html.EscapeString(text) + "</p>"
	if link != "" {
		text += "\n\nOr open this link and confirm: " + link
		body += `<p>Or open this link and confirm: <a href="` + html.EscapeString(link) + `">` + html.EscapeString(link) + "</a></p>"
	}
	text += "\n\nIf you did not ask for this, ignore this mail: nothing changes until the code is given."
	body += "<p>If you did not ask for this, ignore this mail: nothing changes until the code is given.</p>"
	return notify.Message{Subject: "Verify your email for SheerGlass", Text: text, HTML: body}
}

// handleAccountEmail answers GET /v1/account/email.
func (s *Server) handleAccountEmail(w http.ResponseWriter, r *http.Request, p principal) {
	v, err := s.AccountEmail(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// handleSetAccountEmail answers PUT /v1/account/email.
func (s *Server) handleSetAccountEmail(w http.ResponseWriter, r *http.Request, p principal) {
	var req EmailRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.SetAccountEmail(r.Context(), p.as(r.Context()), req); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleVerifyAccountEmail answers POST /v1/account/email/verify.
func (s *Server) handleVerifyAccountEmail(w http.ResponseWriter, r *http.Request, p principal) {
	var req EmailVerifyRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.VerifyAccountEmail(r.Context(), p.as(r.Context()), req); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
