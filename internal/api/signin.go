package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/identity"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Sign-in limits: accountLockAfter failures of one account within
// loginWindow lock it for loginWindow; addressLimitAfter failures from one
// address within loginWindow refuse that address for loginWindow.
const (
	loginWindow       = 15 * time.Minute
	accountLockAfter  = 5
	addressLimitAfter = 20
)

// SignInTokenTTL is how long the token a sign-in returns works.
const SignInTokenTTL = 12 * time.Hour

// maxPasswordLen bounds a password, in bytes: argon2 hashes all of it.
const maxPasswordLen = 1024

// The vault holds TOTP seeds under org platformOrg, app accountsApp, name
// TOTP_<account id, upper case>.
const accountsApp = "_accounts"

// TOTP states, as accounts.totp stores them.
const (
	totpNone      = 0
	totpPending   = 1
	totpConfirmed = 2
)

// reservedNames are account names refused: they are, or look like, the
// audit's own actors.
var reservedNames = []string{"owner", "sheerglass", "system", "operator", "root"}

// dummyHash is an argon2id hash (of nothing anyone knows, with the pinned
// parameters) checked against when the account named does not exist, so an
// unknown name costs as long as a wrong password.
const dummyHash = "$argon2id$v=19$m=65536,t=2,p=2$EQURZ7bw6gDzBCUxnzGnxA$24jYcpe1AeNdXzJG1N6moNBpzf44Gni8CM8Qh/MucbY"

// SignInRequest is a sign-in: the account's name, its password and a TOTP
// code, from the network address Addr (an IP, no port).
type SignInRequest struct {
	Account, Password, TOTP, Addr string
}

// SignInResult is a successful sign-in: the account and the organisations
// it is a member of, by name.
type SignInResult struct {
	AccountID string
	Orgs      []OrgView
}

// Wire bodies of the sign-in routes.
type (
	// SignInBody is POST /v1/signin's and POST /v1/account/totp's body.
	// Org is the organisation's slug ("": the first by name).
	SignInBody struct {
		Account  string `json:"account"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
		Org      string `json:"org,omitempty"`
	}
	// SignInResponse carries a new token; it is shown once.
	SignInResponse struct {
		Token     string    `json:"token"`
		Account   string    `json:"account"`
		Org       OrgView   `json:"org"`
		Orgs      []OrgView `json:"orgs"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	// AcceptInviteBody is POST /v1/invites/accept's body.
	AcceptInviteBody struct {
		Code     string `json:"code"`
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	// AcceptInviteResponse carries the new account's TOTP URI; it is shown
	// once.
	AcceptInviteResponse struct {
		AccountID string `json:"account_id"`
		TOTPURI   string `json:"totp_uri"`
	}
)

// now is the service's clock.
func (s *Service) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

func totpSecretName(accountID string) string { return "TOTP_" + strings.ToUpper(accountID) }

// typedName is a sign-in's account name as the audit records it: at most
// maxNameLen characters, valid UTF-8.
func typedName(name string) string {
	name = strings.ToValidUTF8(name, "?")
	if utf8.RuneCountInString(name) > maxNameLen {
		name = string([]rune(name)[:maxNameLen])
	}
	return name
}

// checkAccountName refuses a name that is not a slug or is reserved.
func checkAccountName(name string) error {
	if !identity.ValidSlug(name) {
		return serviceErr(KindInvalid, "invalid account name %q: a lowercase letter, then lowercase letters, digits and dashes (at most 31)", typedName(name))
	}
	if slices.Contains(reservedNames, name) {
		return serviceErr(KindInvalid, "the account name %q is reserved", name)
	}
	return nil
}

// checkPassword refuses a password that is too short or too long.
func checkPassword(pw string) error {
	if utf8.RuneCountInString(pw) < identity.MinPasswordLen {
		return serviceErr(KindInvalid, "the password must be at least %d characters", identity.MinPasswordLen)
	}
	if len(pw) > maxPasswordLen {
		return serviceErr(KindInvalid, "the password must be at most %d bytes", maxPasswordLen)
	}
	return nil
}

// AcceptInvite takes the invite code (single use) and creates the account
// name with password and a new TOTP seed, pending confirmation
// (ConfirmTOTP). An organisation invite makes it a member with the
// invite's role; a platform invite makes it an operator of no
// organisation. It returns the account's id and the TOTP URI, which is
// shown only here. Everything happens in one transaction: a refused name
// leaves the invite unused. Audited as account.create in the platform log
// and member.join in the organisation's.
func (s *Service) AcceptInvite(ctx context.Context, code, name, password string) (string, string, error) {
	if s.vault == nil {
		return "", "", errors.New("api: accept invite: no vault for TOTP seeds")
	}
	if err := checkAccountName(name); err != nil {
		return "", "", err
	}
	if err := checkPassword(password); err != nil {
		return "", "", err
	}
	if code == "" {
		return "", "", serviceErr(KindNotFound, "no such invite")
	}
	hash, err := identity.HashPassword(password)
	if err != nil {
		return "", "", err
	}
	secret, _, err := identity.NewTOTPSecret()
	if err != nil {
		return "", "", err
	}
	var id string
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		inv, err := tx.TakeInvite(ctx, hashToken(code), s.now())
		if err != nil {
			return err
		}
		acc, err := tx.CreateAccount(ctx, name, hash, inv.Operator)
		if err != nil {
			return err
		}
		id = acc.ID
		if err := tx.SetAccountTOTP(ctx, id, totpPending); err != nil {
			return err
		}
		if err := s.vault.In(tx).Set(ctx, platformOrg, accountsApp, totpSecretName(id),
			base64.RawStdEncoding.EncodeToString(secret), name); err != nil {
			return err
		}
		log := s.log.In(tx)
		data := map[string]any{"operator": inv.Operator}
		if inv.OrgID != "" {
			if validRole(Role(inv.Role)) != nil {
				return serviceErr(KindConflict, "this invite names no valid role; ask for a new one")
			}
			if err := tx.SetMember(ctx, inv.OrgID, id, inv.Role); err != nil {
				return err
			}
			data["org"], data["role"] = inv.OrgID, inv.Role
			if _, err := log.Append(ctx, audit.Entry{OrgID: inv.OrgID, Actor: name, Action: "member.join", Target: name,
				Data: map[string]any{"role": inv.Role}}); err != nil {
				return err
			}
		}
		_, err = log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: name, Action: "account.create", Target: name, Data: data})
		return err
	})
	var se *ServiceError
	switch {
	case err == nil:
		return id, identity.TOTPURI(name, secret), nil
	case errors.As(err, &se):
		return "", "", err
	case errors.Is(err, store.ErrInviteInvalid):
		return "", "", serviceErr(KindNotFound, "no such invite")
	case errors.Is(err, store.ErrInviteUsed):
		return "", "", serviceErr(KindConflict, "this invite has already been used")
	case errors.Is(err, store.ErrInviteExpired):
		return "", "", serviceErr(KindConflict, "this invite has expired; ask for a new one")
	case errors.Is(err, store.ErrExists):
		return "", "", serviceErr(KindConflict, "the account name %q is taken", name)
	}
	return "", "", fmt.Errorf("api: accept invite: %w", err)
}

// totpSecret is accountID's TOTP seed from the vault.
func (s *Service) totpSecret(ctx context.Context, accountID string) ([]byte, error) {
	v, err := s.vault.Resolve(ctx, platformOrg, accountsApp, totpSecretName(accountID))
	if err != nil {
		return nil, err
	}
	return base64.RawStdEncoding.DecodeString(v)
}

// countAccountFailure counts a failed sign-in of acc; the
// accountLockAfter-th in a window locks it for loginWindow.
func (s *Service) countAccountFailure(ctx context.Context, acc store.Account, now time.Time) error {
	key := "account:" + acc.ID
	n, err := s.st.RecordLoginFailure(ctx, key, now, loginWindow)
	if err != nil {
		return err
	}
	if n < accountLockAfter {
		return nil
	}
	if err := s.st.LockAccount(ctx, acc.ID, now.Add(loginWindow)); err != nil {
		return err
	}
	return s.st.ClearLoginFailures(ctx, key)
}

// countAddressFailure counts a failed sign-in from addr; the
// addressLimitAfter-th in a window refuses it for a whole loginWindow.
func (s *Service) countAddressFailure(ctx context.Context, addr string, now time.Time) error {
	key := "addr:" + addr
	n, err := s.st.RecordLoginFailure(ctx, key, now, loginWindow)
	if err != nil {
		return err
	}
	if n >= addressLimitAfter {
		return s.st.RestartLoginWindow(ctx, key, now)
	}
	return nil
}

// auditSignIn records a sign-in (refused: why) in the platform log with
// the name as typed and the address, never the password or the code.
func (s *Service) auditSignIn(ctx context.Context, name, addr, action, reason string) error {
	actor := "anonymous"
	data := map[string]any{"addr": addr}
	if reason == "" {
		actor = name
	} else {
		data["reason"] = reason
	}
	_, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: actor, Action: action, Target: typedName(name), Data: data})
	return err
}

// SignIn checks an account's password and TOTP code. Any refusal (unknown
// account, wrong password or code, a replayed code, TOTP not confirmed, a
// locked account, a limited address) is errNoToken, the same for all.
// Five failures of an account in 15 minutes lock it for 15 minutes; twenty
// from an address refuse that address for 15 minutes. A success clears the
// account's failures. Both are audited in the platform log, by the name as
// typed and the address.
func (s *Service) SignIn(ctx context.Context, req SignInRequest) (SignInResult, error) {
	return s.signIn(ctx, req, false)
}

// signIn is SignIn; with confirm it accepts only an account whose TOTP is
// pending, and confirms it.
func (s *Service) signIn(ctx context.Context, req SignInRequest, confirm bool) (SignInResult, error) {
	now := s.now()
	action := "signin"
	reason, err := s.checkSignIn(ctx, req, confirm, now)
	if err != nil {
		return SignInResult{}, err
	}
	if reason != "" {
		if err := s.auditSignIn(ctx, req.Account, req.Addr, action+".refuse", reason); err != nil {
			return SignInResult{}, fmt.Errorf("api: sign in: %w", err)
		}
		return SignInResult{}, errNoToken
	}
	acc, err := s.st.AccountByName(ctx, req.Account)
	if err != nil {
		return SignInResult{}, fmt.Errorf("api: sign in: %w", err)
	}
	if confirm {
		if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: acc.Name, Action: "account.totp.confirm",
			Target: acc.Name}); err != nil {
			return SignInResult{}, fmt.Errorf("api: sign in: %w", err)
		}
	}
	if err := s.auditSignIn(ctx, acc.Name, req.Addr, action, ""); err != nil {
		return SignInResult{}, fmt.Errorf("api: sign in: %w", err)
	}
	orgs, err := s.accountOrgs(ctx, acc.ID)
	if err != nil {
		return SignInResult{}, fmt.Errorf("api: sign in: %w", err)
	}
	return SignInResult{AccountID: acc.ID, Orgs: orgs}, nil
}

// checkSignIn checks req at now and returns why it is refused ("" when it
// is not). It counts the failures, and on success records the code's step
// and clears the account's failures. An error is internal.
func (s *Service) checkSignIn(ctx context.Context, req SignInRequest, confirm bool, now time.Time) (string, error) {
	limited, err := s.st.LoginFailures(ctx, "addr:"+req.Addr, now, loginWindow)
	if err != nil {
		return "", fmt.Errorf("api: sign in: %w", err)
	}
	if limited >= addressLimitAfter {
		return "address limited", nil
	}
	fail := func(acc *store.Account, reason string) (string, error) {
		if err := s.countAddressFailure(ctx, req.Addr, now); err != nil {
			return "", fmt.Errorf("api: sign in: %w", err)
		}
		if acc != nil {
			if err := s.countAccountFailure(ctx, *acc, now); err != nil {
				return "", fmt.Errorf("api: sign in: %w", err)
			}
		}
		return reason, nil
	}
	if len(req.Password) > maxPasswordLen {
		return fail(nil, "credentials")
	}
	acc, err := s.st.AccountByName(ctx, req.Account)
	if errors.Is(err, store.ErrNotFound) {
		_, _ = identity.CheckPassword(dummyHash, req.Password)
		return fail(nil, "credentials")
	}
	if err != nil {
		return "", fmt.Errorf("api: sign in: %w", err)
	}
	// A malformed stored hash is a wrong password.
	pwOK, _ := identity.CheckPassword(acc.Password, req.Password)
	if acc.LockedUntil.After(now) {
		return fail(nil, "locked")
	}
	if !pwOK {
		return fail(&acc, "credentials")
	}
	want := totpConfirmed
	if confirm {
		want = totpPending
	}
	if acc.TOTP != want {
		if acc.TOTP == totpPending {
			return fail(nil, "totp not confirmed")
		}
		return fail(nil, "totp not set up")
	}
	return s.useCode(ctx, acc, req.TOTP, now, func() (string, error) { return fail(&acc, "credentials") })
}

// useCode checks code against acc's seed at now and records its step, so
// it is never accepted again; it clears acc's failures. A wrong or used
// code answers refuse().
func (s *Service) useCode(ctx context.Context, acc store.Account, code string, now time.Time, refuse func() (string, error)) (string, error) {
	secret, err := s.totpSecret(ctx, acc.ID)
	if err != nil {
		return "", fmt.Errorf("api: sign in: TOTP seed of account %s: %w", acc.ID, err)
	}
	step, ok := identity.CheckTOTP(secret, code, now, acc.TOTPLastStep)
	if !ok {
		return refuse()
	}
	used, err := s.st.UseTOTPStep(ctx, acc.ID, acc.TOTP, step)
	if err != nil {
		return "", fmt.Errorf("api: sign in: %w", err)
	}
	if !used {
		return refuse()
	}
	if err := s.st.ClearLoginFailures(ctx, "account:"+acc.ID); err != nil {
		return "", fmt.Errorf("api: sign in: %w", err)
	}
	return "", nil
}

// ConfirmTOTP confirms the pending TOTP seed of accountID with a code from
// it (the web UI, right after AcceptInvite). A wrong code counts as a
// failed sign-in of the account; any refusal is errNoToken. Audited as
// account.totp.confirm in the platform log.
func (s *Service) ConfirmTOTP(ctx context.Context, accountID, code string) error {
	now := s.now()
	acc, err := s.st.Account(ctx, accountID)
	if errors.Is(err, store.ErrNotFound) {
		return errNoToken
	}
	if err != nil {
		return fmt.Errorf("api: confirm TOTP: %w", err)
	}
	if acc.TOTP != totpPending || acc.LockedUntil.After(now) {
		return errNoToken
	}
	reason, err := s.useCode(ctx, acc, code, now, func() (string, error) {
		if err := s.countAccountFailure(ctx, acc, now); err != nil {
			return "", err
		}
		return "credentials", nil
	})
	if err != nil {
		return fmt.Errorf("api: confirm TOTP: %w", err)
	}
	if reason != "" {
		return errNoToken
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: acc.Name, Action: "account.totp.confirm",
		Target: acc.Name}); err != nil {
		return fmt.Errorf("api: confirm TOTP: %w", err)
	}
	return nil
}

// accountOrgs lists the organisations accountID is a member of, by name.
func (s *Service) accountOrgs(ctx context.Context, accountID string) ([]OrgView, error) {
	ms, err := s.st.Memberships(ctx, accountID)
	if err != nil {
		return nil, err
	}
	out := []OrgView{}
	for _, m := range ms {
		o, err := s.st.Org(ctx, m.OrgID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, orgView(o))
	}
	slices.SortFunc(out, func(a, b OrgView) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Slug, b.Slug)
	})
	return out, nil
}

// roleScopes are every scope role r allows: what a sign-in's token carries.
func roleScopes(r Role) []string {
	var out []string
	for _, sc := range []Scope{ScopeRead, ScopeDeploy, ScopeWrite, ScopeSecrets, ScopeBuilds, ScopeAdmin} {
		if sc == ScopeBuilds && !r.Perms().Has(PermDeploy) {
			continue
		}
		if r.Perms().Has(scopeNeeds(sc)) {
			out = append(out, string(sc))
		}
	}
	return out
}

// signInToken issues the token of a sign-in: a personal token of the
// account in the organisation slug (one of res.Orgs; "" for the first),
// with every scope its role allows, for SignInTokenTTL. Audited as
// token.create in that organisation's log.
func (s *Service) signInToken(ctx context.Context, res SignInResult, slug string) (SignInResponse, error) {
	if len(res.Orgs) == 0 {
		return SignInResponse{}, serviceErr(KindInvalid,
			"no organisation: this account is a member of none; ask an organisation's owner or admin for an invite")
	}
	o := res.Orgs[0]
	if slug != "" {
		i := slices.IndexFunc(res.Orgs, func(v OrgView) bool { return v.Slug == slug })
		if i < 0 {
			return SignInResponse{}, serviceErr(KindNotFound, "you are not a member of an organisation %q", typedName(slug))
		}
		o = res.Orgs[i]
	}
	acc, err := s.st.Account(ctx, res.AccountID)
	if err != nil {
		return SignInResponse{}, fmt.Errorf("api: sign-in token: %w", err)
	}
	tok, err := newToken()
	if err != nil {
		return SignInResponse{}, err
	}
	now := s.now()
	out := SignInResponse{Token: tok, Account: acc.Name, Org: o, Orgs: res.Orgs, ExpiresAt: now.Add(SignInTokenTTL).UTC()}
	name := "signin " + now.UTC().Format(time.RFC3339)
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		m, err := tx.Member(ctx, o.ID, acc.ID)
		if err != nil {
			return err
		}
		scopes := roleScopes(Role(m.Role))
		if len(scopes) == 0 {
			return serviceErr(KindForbidden, "forbidden: your role in %q allows no token", o.Slug)
		}
		put, err := tx.PutAPIToken(ctx, store.APIToken{Hash: hashToken(tok), OrgID: o.ID, AccountID: acc.ID, Kind: kindPersonal,
			Name: name, Scopes: scopes, CreatedBy: acc.ID, ExpiresAt: out.ExpiresAt, CreatedAt: now.UTC()})
		if err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: o.ID, Actor: acc.Name, Action: "token.create", Target: name,
			Data: map[string]any{"id": put.ID, "kind": kindPersonal, "scopes": strings.Join(scopes, ","), "signin": true}})
		return err
	})
	if err != nil {
		return SignInResponse{}, memberErr("sign-in token", err)
	}
	return out, nil
}

// PublicHostnameReady reports whether every owner, admin and operator
// account has confirmed TOTP, and lists, by name, those that have not. It
// fails closed: an error reading the accounts is not ready.
func (s *Service) PublicHostnameReady(ctx context.Context) (bool, []string) {
	as, err := s.st.Accounts(ctx)
	if err != nil {
		log.Printf("sheerglassd: api: public hostname check: %v", err)
		return false, nil
	}
	missing := []string{}
	for _, a := range as {
		if a.TOTP == totpConfirmed {
			continue
		}
		need := a.Operator
		if !need {
			ms, err := s.st.Memberships(ctx, a.ID)
			if err != nil {
				log.Printf("sheerglassd: api: public hostname check: %v", err)
				return false, nil
			}
			for _, m := range ms {
				if r := Role(m.Role); r == RoleOwner || r == RoleAdmin {
					need = true
				}
			}
		}
		if need {
			missing = append(missing, a.Name)
		}
	}
	return len(missing) == 0, missing
}

// remoteIP is r's peer address without its port. X-Forwarded-For is not
// trusted.
func remoteIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// The HTTP handlers of the sign-in routes. They need no token.

// signInRequest is body as a SignInRequest from r's address.
func signInRequest(r *http.Request, body SignInBody) SignInRequest {
	return SignInRequest{Account: body.Account, Password: body.Password, TOTP: body.TOTP, Addr: remoteIP(r)}
}

// answerSignIn answers a sign-in: 401 for any refusal, otherwise a token
// for body.Org, uncached.
func (s *Server) answerSignIn(w http.ResponseWriter, r *http.Request, res SignInResult, err error, org string) {
	if errors.Is(err, errNoToken) {
		writeError(w, http.StatusUnauthorized, errNoToken.Error())
		return
	}
	if err != nil {
		serviceError(w, err)
		return
	}
	out, err := s.signInToken(r.Context(), res, org)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeOnce(w, out)
}

// handleSignIn answers POST /v1/signin.
func (s *Server) handleSignIn(w http.ResponseWriter, r *http.Request, _ principal) {
	var body SignInBody
	if !readJSON(w, r, &body) {
		return
	}
	ctx := audit.WithSource(r.Context(), audit.SourceCLI)
	res, err := s.SignIn(ctx, signInRequest(r, body))
	s.answerSignIn(w, r.WithContext(ctx), res, err, body.Org)
}

// handleConfirmTOTP answers POST /v1/account/totp: a sign-in of an account
// whose TOTP is pending, which the code confirms.
func (s *Server) handleConfirmTOTP(w http.ResponseWriter, r *http.Request, _ principal) {
	var body SignInBody
	if !readJSON(w, r, &body) {
		return
	}
	ctx := audit.WithSource(r.Context(), audit.SourceCLI)
	res, err := s.signIn(ctx, signInRequest(r, body), true)
	s.answerSignIn(w, r.WithContext(ctx), res, err, body.Org)
}

// handleAcceptInvite answers POST /v1/invites/accept with the TOTP URI,
// uncached.
func (s *Server) handleAcceptInvite(w http.ResponseWriter, r *http.Request, _ principal) {
	var body AcceptInviteBody
	if !readJSON(w, r, &body) {
		return
	}
	ctx := audit.WithSource(r.Context(), audit.SourceCLI)
	id, uri, err := s.AcceptInvite(ctx, body.Code, body.Name, body.Password)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeOnce(w, AcceptInviteResponse{AccountID: id, TOTPURI: uri})
}
