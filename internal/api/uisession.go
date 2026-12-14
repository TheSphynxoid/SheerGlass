package api

import (
	"context"
	"errors"
	"fmt"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// What the web UI needs of accounts: who a browser session acts as, which
// organisations it may switch to, and the sign-in steps that start one.

// PlatformSessionOrg is the organisation of a UI session of an operator that
// is a member of no organisation: it is the platform log's own id, which no
// organisation can have.
const PlatformSessionOrg = platformOrg

// SessionActor is who a UI session of account in org acts as: the account
// with its bindings in org, unnarrowed (a UI session carries every scope,
// as an admin-scoped token does), and the operator flag for an operator
// account. The bindings are read at every request, so a changed role or a
// removed member takes effect at once. An account that is gone or no longer a member of
// org is errNoToken (IsUnauthenticated): the session is not valid.
//
// A session of org PlatformSessionOrg is an operator's of no organisation:
// the actor of an operator account has the operator flag only and no org
// (what a platform token has), and an account that is not an operator is not valid.
func (s *Service) SessionActor(ctx context.Context, accountID, org string) (Actor, error) {
	if accountID == "" || org == "" {
		return Actor{}, errNoToken
	}
	acc, err := s.st.Account(ctx, accountID)
	if errors.Is(err, store.ErrNotFound) {
		return Actor{}, errNoToken
	}
	if err != nil {
		return Actor{}, fmt.Errorf("api: session actor: %w", err)
	}
	// A session on the public listener never acts as an operator: operator
	// powers stay on the private listener. An operator's session of no
	// organisation is not valid there at all.
	public := IsPublic(ctx)
	if org == PlatformSessionOrg {
		if !acc.Operator || public {
			return Actor{}, errNoToken
		}
		return Actor{Name: acc.Name, Account: acc.ID, Source: SourceUI, Operator: true}, nil
	}
	access, err := s.loadAccess(ctx, org, accountID)
	if errors.Is(err, errNotMember) {
		return Actor{}, errNoToken
	}
	if err != nil {
		return Actor{}, fmt.Errorf("api: session actor: %w", err)
	}
	return Actor{Org: org, Name: acc.Name, Account: acc.ID, Source: SourceUI, Access: access, Operator: acc.Operator && !public}, nil
}

// AccountOrgs lists the organisations account is a member of, by name: what
// the UI's organisation switcher offers.
func (s *Service) AccountOrgs(ctx context.Context, accountID string) ([]OrgView, error) {
	out, err := s.accountOrgs(ctx, accountID)
	if err != nil {
		return nil, fmt.Errorf("api: account organisations: %w", err)
	}
	return out, nil
}

// HasAccounts reports whether any account exists. The sign-in page asks, to
// point a box that has none at `sheerglassd claim-owner`.
func (s *Service) HasAccounts(ctx context.Context) (bool, error) {
	as, err := s.st.Accounts(ctx)
	if err != nil {
		return false, fmt.Errorf("api: accounts: %w", err)
	}
	return len(as) > 0, nil
}

// ConfirmSignIn is the first sign-in of an account whose authenticator is
// not confirmed: the password proves the account, and then either (TOTP
// pending) the code confirms the seed AcceptInvite issued and the sign-in
// succeeds, or (TOTP reset by an operator) the password alone enrols a new
// seed, whose URI the result carries, shown once, with no sign-in yet.
// Refusals, limits and audit are SignIn's; a success is audited as signin
// in the platform log.
func (s *Service) ConfirmSignIn(ctx context.Context, req SignInRequest) (SignInResult, error) {
	res, name, err := s.signIn(ctx, req, true)
	if err != nil {
		return SignInResult{}, err
	}
	if res.TOTPURI != "" {
		return res, nil
	}
	if _, err := s.log.Append(ctx, signinEntry(name, req.Addr)); err != nil {
		return SignInResult{}, fmt.Errorf("api: sign in: %w", err)
	}
	return res, nil
}
