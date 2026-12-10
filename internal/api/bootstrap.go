package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/identity"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The functions here run on the box, from sheerglassd's own subcommands
// (init, claim-owner, box-token, revoke-legacy-tokens), over the state
// database directly: no API token is involved.

// actorBox is the audit actor of box-token requests.
const actorBox = "box"

// boxRoutes are the only routes a box token reaches: those the root
// upgrade path (sheerglassd upgrade and rollback) calls for its health
// checks and its audit records. The server's guard refuses every other
// route before any handler runs.
var boxRoutes = []string{"GET /v1/info", "GET /v1/status", "GET /v1/audit/verify", "POST /v1/upgrades"}

// errOperatorExists refuses ClaimOwner once any operator account exists.
var errOperatorExists = errors.New("an operator account already exists: claim-owner is only for a box that has none " +
	"(an operator can invite more with `sheerglass invite --platform`)")

// CreateInitInvite makes org's row if there is none (EnsureOrg) and issues
// the invite a new box's owner accepts: single use, valid for InviteTTL,
// making an operator account that is the owner of org. The code is
// returned only here; only its hash is stored. Audited as
// invite.platform.create in the platform log.
func CreateInitInvite(ctx context.Context, st *store.Store, log *audit.Log, org string) (string, error) {
	if org == "" {
		return "", errors.New("api: org required")
	}
	code, err := newToken()
	if err != nil {
		return "", err
	}
	err = st.Tx(ctx, func(tx *store.Store) error {
		if _, err := tx.EnsureOrg(ctx, org); err != nil {
			return err
		}
		// The box's first invite is written before any principal exists:
		// invites is the organisation's, reached with no app.
		own := tx.For(store.NewScope(org, store.AppSet{}))
		if err := own.PutInvite(ctx, store.Invite{Hash: hashToken(code), OrgID: org, Role: string(RoleOwner), Operator: true,
			CreatedBy: systemActor, ExpiresAt: time.Now().Add(InviteTTL).UTC()}); err != nil {
			return err
		}
		_, err := log.In(tx).Append(ctx, audit.Entry{OrgID: platformOrg, Actor: systemActor, Action: "invite.platform.create",
			Target: platformOrg, Data: map[string]any{"org": org, "role": string(RoleOwner), "inviter": systemActor}})
		return err
	})
	if err != nil {
		return "", fmt.Errorf("api: create invite: %w", err)
	}
	return code, nil
}

// CreateBoxToken issues the box token of org, replacing every earlier box
// token, in one transaction. stage is handed the token inside the
// transaction (to write it where root keeps it); an error from it rolls
// the transaction back and leaves the earlier token working. The token is
// never returned otherwise, logged or audited. Audited as token.box.create
// in the platform log.
func CreateBoxToken(ctx context.Context, st *store.Store, log *audit.Log, org string, stage func(string) error) error {
	if org == "" {
		return errors.New("api: org required")
	}
	tok, err := newToken()
	if err != nil {
		return err
	}
	err = st.Tx(ctx, func(tx *store.Store) error {
		if _, err := tx.EnsureOrg(ctx, org); err != nil {
			return err
		}
		n, err := tx.DeleteTokensOfKind(ctx, kindBox)
		if err != nil {
			return err
		}
		// The box token is written by root before any principal exists:
		// api_tokens is the organisation's, reached with no app.
		own := tx.For(store.NewScope(org, store.AppSet{}))
		if _, err := own.PutAPIToken(ctx, store.APIToken{Hash: hashToken(tok), OrgID: org, Kind: kindBox, Name: actorBox,
			CreatedBy: systemActor, Scopes: []string{string(ScopeRead)}}); err != nil {
			return err
		}
		if _, err := log.In(tx).Append(ctx, audit.Entry{OrgID: platformOrg, Actor: systemActor, Action: "token.box.create",
			Target: org, Data: map[string]any{"replaced": n}}); err != nil {
			return err
		}
		return stage(tok)
	})
	if err != nil {
		return fmt.Errorf("api: create box token: %w", err)
	}
	return nil
}

// BoxTokenWorks reports whether tok is a current box token, read from the
// store directly.
func BoxTokenWorks(ctx context.Context, st *store.Store, tok string) (bool, error) {
	if tok == "" {
		return false, nil
	}
	h := hashToken(tok)
	t, err := st.APIToken(ctx, h)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	ok := sameHash(h, t.Hash) && t.Kind == kindBox && t.AccountID == "" && t.OrgID != "" &&
		(t.ExpiresAt.IsZero() || t.ExpiresAt.After(time.Now()))
	return ok, nil
}

// ClaimResult is what ClaimOwner made: the account, its TOTP URI (shown
// once) and how many legacy owner tokens now act as it.
type ClaimResult struct {
	AccountID, TOTPURI string
	Linked             int
}

// ClaimOwner turns an older box's owner into an operator account: it
// creates account name with password, operator, owner of org, with a new
// TOTP seed pending confirmation (`sheerglass login --confirm`), and links
// every account-less legacy owner token of org to it, so they act as the
// account from then on. It refuses while any operator account exists. All
// of it happens in one transaction. Audited as account.claim in the
// platform log (no password, hash or seed).
func ClaimOwner(ctx context.Context, st *store.Store, log *audit.Log, vault *secrets.Vault, org, name, password string) (ClaimResult, error) {
	if org == "" {
		return ClaimResult{}, errors.New("api: org required")
	}
	if vault == nil {
		return ClaimResult{}, errors.New("api: claim owner: no vault for the TOTP seed")
	}
	if err := checkAccountName(name); err != nil {
		return ClaimResult{}, err
	}
	if err := checkPassword(password); err != nil {
		return ClaimResult{}, err
	}
	if exists, err := st.AnyOperator(ctx); err != nil {
		return ClaimResult{}, fmt.Errorf("api: claim owner: %w", err)
	} else if exists {
		return ClaimResult{}, errOperatorExists
	}
	hash, err := identity.HashPassword(password)
	if err != nil {
		return ClaimResult{}, err
	}
	secret, _, err := identity.NewTOTPSecret()
	if err != nil {
		return ClaimResult{}, err
	}
	var res ClaimResult
	err = st.Tx(ctx, func(tx *store.Store) error {
		// Checked again inside the transaction: the authority.
		if exists, err := tx.AnyOperator(ctx); err != nil {
			return err
		} else if exists {
			return errOperatorExists
		}
		if _, err := tx.EnsureOrg(ctx, org); err != nil {
			return err
		}
		acc, err := tx.CreateAccount(ctx, name, hash, true)
		if err != nil {
			return err
		}
		res.AccountID = acc.ID
		if err := tx.SetAccountTOTP(ctx, acc.ID, totpPending); err != nil {
			return err
		}
		// The account's TOTP seed lives in the platform organisation's
		// pseudo-app, which only an all-apps handle reaches.
		seeds := tx.For(store.NewScope(platformOrg, store.AppSet{All: true}))
		if err := vault.Set(ctx, seeds, accountsApp, totpSecretName(acc.ID),
			base64.RawStdEncoding.EncodeToString(secret), name); err != nil {
			return err
		}
		// The box's first operator becomes the organisation's owner before
		// any principal exists: a handle on no app reaches the membership.
		own := tx.For(store.NewScope(org, store.AppSet{}))
		if err := own.SetMember(ctx, acc.ID, string(RoleOwner), systemActor); err != nil {
			return err
		}
		if res.Linked, err = own.LinkLegacyOwnerTokens(ctx, acc.ID); err != nil {
			return err
		}
		l := log.In(tx)
		if _, err := l.Append(ctx, audit.Entry{OrgID: org, Actor: name, Action: "member.join", Target: name,
			Data: map[string]any{"role": string(RoleOwner)}}); err != nil {
			return err
		}
		_, err = l.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: systemActor, Action: "account.claim", Target: name,
			Data: map[string]any{"operator": true, "org": org, "role": string(RoleOwner), "linked": res.Linked}})
		return err
	})
	switch {
	case errors.Is(err, errOperatorExists):
		return ClaimResult{}, err
	case errors.Is(err, store.ErrExists):
		return ClaimResult{}, fmt.Errorf("the account name %q is taken", name)
	case err != nil:
		return ClaimResult{}, fmt.Errorf("api: claim owner: %w", err)
	}
	res.TOTPURI = identity.TOTPURI(name, secret)
	return res, nil
}

// RevokeLegacyOwnerTokens deletes every legacy owner token, linked or not,
// in every organisation, and returns how many there were. The caller
// checks first that the box token works: the upgrade path falls back to
// the owner token without it. Audited as token.legacy.revoke in the
// platform log.
func RevokeLegacyOwnerTokens(ctx context.Context, st *store.Store, log *audit.Log) (int, error) {
	var n int
	err := st.Tx(ctx, func(tx *store.Store) error {
		var err error
		if n, err = tx.DeleteTokensOfKind(ctx, kindLegacyOwner); err != nil {
			return err
		}
		_, err = log.In(tx).Append(ctx, audit.Entry{OrgID: platformOrg, Actor: systemActor, Action: "token.legacy.revoke",
			Target: platformOrg, Data: map[string]any{"revoked": n}})
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("api: revoke legacy owner tokens: %w", err)
	}
	return n, nil
}
