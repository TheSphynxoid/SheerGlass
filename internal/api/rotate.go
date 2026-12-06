package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/identity"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Replacing your own authenticator: a new seed is kept pending, under its
// own vault name, beside the working one, so a code that never works
// cannot lock the account out. The new seed takes over only when a code
// from it is given.

// errRotateRefused is every refusal of a rotation step: a wrong password or
// code, a locked account, a step with nothing pending.
var errRotateRefused = serviceErr(KindForbidden, "refused: wrong password or code, or too many attempts (an account locks for 15 minutes after 5 failures)")

func totpNextName(accountID string) string { return totpSecretName(accountID) + "_NEXT" }

// RotateTOTP starts replacing the signed-in account's authenticator: the
// password and a current code prove it is the account (they count toward
// the sign-in limits and use the same hashing slots; any refusal is
// errRotateRefused), then a new seed is stored as pending and its URI
// returned, shown once. The current seed keeps working until
// ConfirmRotateTOTP. A new start replaces an unconfirmed seed. Only an
// account's own sign-in (a personal token, a UI session) may call it.
// Audited as account.totp.rotate.start in the platform log.
func (s *Service) RotateTOTP(ctx context.Context, a Actor, password, code string) (string, error) {
	ctx = a.with(ctx)
	acc, err := s.rotatingAccount(ctx, a)
	if err != nil {
		return "", err
	}
	now := s.now()
	n, ok, err := s.reserve(ctx, "account:"+acc.ID, now, accountLockAfter)
	if err != nil {
		return "", err
	}
	if !ok {
		// As long as a check of the password: the timing says nothing.
		if _, err := s.checkPasswordOf(ctx, dummyHash, password); err != nil {
			return "", err
		}
		return "", s.rotateRefused(ctx, acc, "locked")
	}
	pwOK := false
	if len(password) <= maxPasswordLen {
		s.pwEvaluated.Add(1)
		if pwOK, err = s.checkPasswordOf(ctx, acc.Password, password); err != nil {
			return "", err
		}
	}
	if pwOK && acc.TOTP == totpConfirmed {
		if pwOK, err = s.useCode(ctx, acc, code, now); err != nil {
			return "", err
		}
	}
	if !pwOK {
		if err := s.failed(ctx, acc, n, now); err != nil {
			return "", err
		}
		return "", s.rotateRefused(ctx, acc, "credentials")
	}
	secret, _, err := identity.NewTOTPSecret()
	if err != nil {
		return "", err
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := s.vault.In(tx).Set(ctx, platformOrg, accountsApp, totpNextName(acc.ID),
			base64.RawStdEncoding.EncodeToString(secret), acc.Name); err != nil {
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

// ConfirmRotateTOTP finishes the replacement: a code from the pending seed
// makes it the account's authenticator (the old seed stops working, and the
// code just used cannot be used again), and ends every other session and
// personal sign-in token of the account, so whoever held the old
// authenticator is out. The caller's own session or token stays;
// integration tokens are untouched. Attempts count toward the sign-in
// limits; any refusal, with nothing pending too, is errRotateRefused.
// Audited as account.totp.rotate.confirm in the platform log.
func (s *Service) ConfirmRotateTOTP(ctx context.Context, a Actor, code string) error {
	ctx = a.with(ctx)
	acc, err := s.rotatingAccount(ctx, a)
	if err != nil {
		return err
	}
	now := s.now()
	n, ok, err := s.reserve(ctx, "account:"+acc.ID, now, accountLockAfter)
	if err != nil {
		return err
	}
	if !ok {
		return s.rotateRefused(ctx, acc, "locked")
	}
	var secret []byte
	step, matched := int64(0), false
	if v, err := s.vault.Resolve(ctx, platformOrg, accountsApp, totpNextName(acc.ID)); err == nil {
		if secret, err = base64.RawStdEncoding.DecodeString(v); err == nil {
			step, matched = identity.CheckTOTP(secret, code, now, 0)
		}
	}
	if !matched {
		if err := s.failed(ctx, acc, n, now); err != nil {
			return err
		}
		return s.rotateRefused(ctx, acc, "code")
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		gone, err := s.vault.In(tx).Delete(ctx, platformOrg, accountsApp, totpNextName(acc.ID), acc.Name)
		if err != nil {
			return err
		}
		if !gone { // a concurrent confirm took it
			return errRotateRefused
		}
		if err := s.vault.In(tx).Set(ctx, platformOrg, accountsApp, totpSecretName(acc.ID),
			base64.RawStdEncoding.EncodeToString(secret), acc.Name); err != nil {
			return err
		}
		if err := tx.SetTOTPStep(ctx, acc.ID, step); err != nil {
			return err
		}
		if err := tx.ClearLoginFailures(ctx, "account:"+acc.ID); err != nil {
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
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: platformOrg, Actor: acc.Name, Action: "account.totp.rotate.confirm",
			Target: acc.Name, Data: map[string]any{"sessions_ended": sess, "tokens_revoked": toks}})
		return err
	})
	if errors.Is(err, errRotateRefused) {
		return err
	}
	if err != nil {
		return fmt.Errorf("api: confirm TOTP rotation: %w", err)
	}
	return nil
}

// rotatingAccount is the account a rotation step acts on: the actor's own,
// reached by its own sign-in (not an integration, box or old owner token).
func (s *Service) rotatingAccount(ctx context.Context, a Actor) (store.Account, error) {
	if a.Account == "" || (a.TokenHash == "" && a.SessionHash == "") {
		return store.Account{}, serviceErr(KindForbidden, "only your own sign-in (sheerglass login, or the web UI) can replace your authenticator")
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
	if err := s.ConfirmRotateTOTP(r.Context(), p.as(r.Context()), body.TOTP); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
