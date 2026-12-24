package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/identity"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Replacing your own authenticator: a new seed is kept pending, under its
// own vault name, beside the working one, so a code that never works
// cannot lock the account out. The new seed takes over only when a code
// from it is given, by the credential (token or session) that started the
// replacement, within rotatePendingTTL.

// rotatePendingTTL is how long a pending seed may be confirmed.
const rotatePendingTTL = 15 * time.Minute

// errRotateRefused is every refusal of a rotation step: a wrong password or
// code, a sign-in over its limit of failed checks, nothing pending, a pending seed started by
// another sign-in or too old.
var errRotateRefused = serviceErr(KindForbidden, "refused: wrong password or code, or too many attempts (after 5 failures this sign-in is refused for 15 minutes; sign in again or wait)")

func totpNextName(accountID string) string { return totpSecretName(accountID) + "_NEXT" }

// pendingSeed is what the vault keeps under totpNextName: the new seed, when
// it was made and by which credential (its hash).
type pendingSeed struct {
	Secret  string `json:"secret"`
	Created int64  `json:"created"`
	By      string `json:"by"`
}

// credential identifies the sign-in an actor acts by: a personal token's or
// a UI session's hash.
func (a Actor) credential() string {
	if a.TokenHash != "" {
		return "t:" + a.TokenHash
	}
	if a.SessionHash != "" {
		return SessionCredential(a.SessionHash)
	}
	return ""
}

// SessionCredential is the name under which the limits on codes and
// passwords count the attempts of the web session whose id hashes to hash.
func SessionCredential(hash string) string { return "s:" + hash }

// RotateTOTP starts replacing the signed-in account's authenticator: the
// password and a current code prove it is the account (the attempt counts
// toward the sign-in limits and uses the same hashing slots; any
// refusal is errRotateRefused), then a new seed is stored as pending, for
// this credential only, and its URI returned, shown once. The current seed
// keeps working until ConfirmRotateTOTP. A new start replaces an
// unconfirmed seed. Only an account's own sign-in (a personal token, a UI
// session) may call it, and only while its authenticator is confirmed.
// Audited as account.totp.rotate.start in the platform log.
func (s *Service) RotateTOTP(ctx context.Context, a Actor, password, code string) (string, error) {
	if err := refuseAgent(a, "RotateTOTP"); err != nil {
		return "", err
	}
	ctx = a.with(ctx)
	acc, err := s.rotatingAccount(ctx, a)
	if err != nil {
		return "", err
	}
	now := s.now()
	at, ok, err := s.beginAttempt(ctx, acc.ID, a.credential(), now, credentialLimitAfter, false)
	if err != nil {
		return "", err
	}
	if !ok {
		// As long as a check of the password: the timing says nothing.
		if _, err := s.checkPasswordOf(ctx, dummyHash, password); err != nil {
			return "", err
		}
		return "", s.rotateRefused(ctx, acc, "limited")
	}
	pwOK := false
	if len(password) <= maxPasswordLen {
		s.pwEvaluated.Add(1)
		if pwOK, err = s.checkPasswordOf(ctx, acc.Password, password); err != nil {
			return "", err
		}
	}
	codesLimited := false
	if pwOK && acc.TOTP == totpConfirmed {
		// The password is right: the code counts as a sign-in's does
		// toward the account's limit of wrong codes.
		if pwOK, codesLimited, err = s.checkCode(ctx, acc, code, a.credential(), "", now, true); err != nil {
			return "", err
		}
	} else {
		pwOK = false
	}
	if codesLimited {
		return "", s.rotateRefused(ctx, acc, "codes limited")
	}
	if !pwOK {
		return "", s.rotateRefused(ctx, acc, "credentials")
	}
	if err := s.cleared(ctx, s.st, at); err != nil {
		return "", fmt.Errorf("api: rotate TOTP: %w", err)
	}
	secret, _, err := identity.NewTOTPSecret()
	if err != nil {
		return "", err
	}
	pending, err := json.Marshal(pendingSeed{Secret: base64.RawStdEncoding.EncodeToString(secret), Created: now.Unix(), By: a.credential()})
	if err != nil {
		return "", err
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := s.vault.Set(ctx, s.seeds(tx), accountsApp, totpNextName(acc.ID), string(pending), acc.Name); err != nil {
			return err
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: platformOrg, Actor: acc.Name, Action: "account.totp.rotate.start", Target: acc.Name})
		return err
	})
	if err != nil {
		return "", fmt.Errorf("api: rotate TOTP: %w", err)
	}
	return identity.TOTPURI(acc.Name, secret), nil
}

// readPending is accountID's pending seed as the vault holds it (raw, to
// compare later) and parsed; ok is false when there is none.
// It reads through seeds (see Service.seeds).
func (s *Service) readPending(ctx context.Context, seeds *store.Scoped, accountID string) (raw string, p pendingSeed, secret []byte, ok bool) {
	raw, err := s.vault.Resolve(ctx, seeds, accountsApp, totpNextName(accountID))
	if err != nil || json.Unmarshal([]byte(raw), &p) != nil {
		return "", pendingSeed{}, nil, false
	}
	secret, err = base64.RawStdEncoding.DecodeString(p.Secret)
	return raw, p, secret, err == nil && len(secret) > 0
}

// ConfirmRotateTOTP finishes the replacement: a code from the pending seed,
// from the credential that started it and within fifteen minutes, makes it
// the account's authenticator (the old seed stops working, and the code
// just used cannot be used again), and ends every other session and
// personal sign-in token of the account, so whoever held the old
// authenticator is out. The caller's own session or token stays;
// integration tokens the account made are untouched, and their number is
// returned. Attempts count toward the sign-in limits; any refusal,
// with nothing pending too, is errRotateRefused. Audited as
// account.totp.rotate.confirm in the platform log.
func (s *Service) ConfirmRotateTOTP(ctx context.Context, a Actor, code string) (integrationKept int, err error) {
	if err := refuseAgent(a, "ConfirmRotateTOTP"); err != nil {
		return 0, err
	}
	ctx = a.with(ctx)
	acc, err := s.rotatingAccount(ctx, a)
	if err != nil {
		return 0, err
	}
	now := s.now()
	at, ok, err := s.beginAttempt(ctx, acc.ID, a.credential(), now, credentialLimitAfter, false)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, s.rotateRefused(ctx, acc, "limited")
	}
	step, matched := int64(0), false
	raw, p, secret, found := s.readPending(ctx, s.seeds(s.st), acc.ID)
	if found && acc.TOTP == totpConfirmed && p.By == a.credential() && now.Sub(time.Unix(p.Created, 0)) <= rotatePendingTTL {
		step, matched = identity.CheckTOTP(secret, code, now, 0)
	}
	if !matched {
		return 0, s.rotateRefused(ctx, acc, "code")
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if again, _, _, ok := s.readPending(ctx, s.seeds(tx), acc.ID); !ok || again != raw {
			return errRotateRefused // replaced, reset or taken since it was read
		}
		if _, err := s.vault.Delete(ctx, s.seeds(tx), accountsApp, totpNextName(acc.ID), acc.Name); err != nil {
			return err
		}
		if err := s.vault.Set(ctx, s.seeds(tx), accountsApp, totpSecretName(acc.ID),
			base64.RawStdEncoding.EncodeToString(secret), acc.Name); err != nil {
			return err
		}
		if swapped, err := tx.SetTOTPStep(ctx, acc.ID, step); err != nil {
			return err
		} else if !swapped {
			return errRotateRefused // its TOTP is no longer confirmed
		}
		if err := s.cleared(ctx, tx, at); err != nil {
			return err
		}
		sess, err := tx.RevokeAccountSessionsExcept(ctx, acc.ID, a.SessionHash)
		if err != nil {
			return err
		}
		toks, err := tx.RevokePersonalTokensExcept(ctx, acc.ID, a.TokenHash)
		if err != nil {
			return err
		}
		// Agents hold the old authenticator's trust too: their grants end.
		grants, err := tx.RevokeAccountGrants(ctx, acc.ID)
		if err != nil {
			return err
		}
		// And a consent no agent redeemed yet would become a grant after.
		if _, err := tx.DenyApprovedCodes(ctx, acc.ID); err != nil {
			return err
		}
		if integrationKept, err = tx.IntegrationTokensBy(ctx, acc.ID); err != nil {
			return err
		}
		// An invite the old authenticator's holder made ends too.
		invs, err := tx.RevokeAccountInvites(ctx, acc.ID)
		if err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: platformOrg, Actor: acc.Name, Action: "account.totp.rotate.confirm",
			Target: acc.Name, Data: map[string]any{"sessions_ended": sess, "tokens_revoked": toks, "grants_revoked": grants, "integration_tokens_kept": integrationKept,
				"invites_revoked": invs}})
		return err
	})
	if errors.Is(err, errRotateRefused) {
		return 0, s.rotateRefused(ctx, acc, "pending")
	}
	if err != nil {
		return 0, fmt.Errorf("api: confirm TOTP rotation: %w", err)
	}
	return integrationKept, nil
}

// rotatingAccount is the account a rotation step acts on: the actor's own,
// reached by its own sign-in (ownCredential: a sign-in token or a UI
// session; not a token made with tokens create, nor an integration, box or
// old owner token).
func (s *Service) rotatingAccount(ctx context.Context, a Actor) (store.Account, error) {
	if err := s.ownCredential(ctx, a, serviceErr(KindForbidden,
		"only your own sign-in (sheerglass login, or the web UI) can replace your authenticator, not a token made with tokens create")); err != nil {
		return store.Account{}, err
	}
	acc, err := s.st.Account(ctx, a.Account)
	if errors.Is(err, store.ErrNotFound) {
		return store.Account{}, errRotateRefused
	}
	if err != nil {
		return store.Account{}, fmt.Errorf("api: rotate TOTP: %w", err)
	}
	return acc, nil
}

// rotateRefused audits a refused step (account and reason, never a secret)
// and returns errRotateRefused.
func (s *Service) rotateRefused(ctx context.Context, acc store.Account, reason string) error {
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: acc.Name, Action: "account.totp.rotate.refuse",
		Target: acc.Name, Data: map[string]any{"reason": reason}}); err != nil {
		return fmt.Errorf("api: rotate TOTP: %w", err)
	}
	return errRotateRefused
}

type (
	// RotateTOTPBody is the body of POST /v1/account/totp/rotate.
	RotateTOTPBody struct {
		Password string `json:"password"`
		TOTP     string `json:"totp"`
	}
	// RotateTOTPResponse carries the new seed's URI; it is shown once.
	RotateTOTPResponse struct {
		TOTPURI string `json:"totp_uri"`
	}
	// ConfirmRotateBody is the body of POST /v1/account/totp/rotate/confirm.
	ConfirmRotateBody struct {
		TOTP string `json:"totp"`
	}
	// ConfirmRotateResponse says how many integration tokens the account
	// made still work: the replacement does not end them.
	ConfirmRotateResponse struct {
		IntegrationTokensKept int `json:"integration_tokens_kept"`
	}
)

// handleRotateTOTP answers POST /v1/account/totp/rotate with the new seed's
// URI, uncached.
func (s *Server) handleRotateTOTP(w http.ResponseWriter, r *http.Request, p principal) {
	var body RotateTOTPBody
	if !readJSON(w, r, &body) {
		return
	}
	uri, err := s.RotateTOTP(r.Context(), p.as(r.Context()), body.Password, body.TOTP)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeOnce(w, RotateTOTPResponse{TOTPURI: uri})
}

// handleConfirmRotateTOTP answers POST /v1/account/totp/rotate/confirm.
func (s *Server) handleConfirmRotateTOTP(w http.ResponseWriter, r *http.Request, p principal) {
	var body ConfirmRotateBody
	if !readJSON(w, r, &body) {
		return
	}
	kept, err := s.ConfirmRotateTOTP(r.Context(), p.as(r.Context()), body.TOTP)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ConfirmRotateResponse{IntegrationTokensKept: kept})
}

// IntegrationKeptNote is what a confirmed replacement says about the
// integration tokens the account made, which it does not end ("" for
// none); where is how to review them, such as "the Tokens page".
func IntegrationKeptNote(n int, where string) string {
	switch n {
	case 0:
		return ""
	case 1:
		return "1 integration token you created still works; review it on " + where + "."
	}
	return fmt.Sprintf("%d integration tokens you created still work; review them on %s.", n, where)
}
