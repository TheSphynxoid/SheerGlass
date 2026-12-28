package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/identity"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Sign-in limits. Nothing locks an account: a stranger who knows its name
// must not keep its owner out. Every check of an account's password or
// code is counted before it is evaluated, under the account and the
// address it came from (or, for a signed-in check, the credential), and
// under the account alone, each in a window of loginWindow:
//   - addressLimitAfter failures from one address refuse that address for
//     loginWindow, whatever account it names;
//   - from the pairDelayAfter-th failure of one account from one address,
//     that pair's next answers wait, twice as long each time, up to
//     pairDelayMax;
//   - from the accountSlowAfter-th failure of one account from anywhere,
//     its answers wait a second more each time, up to accountDelayMax.
//     This only slows: a right password and code still get in;
//   - credentialLimitAfter failures of one signed-in credential (a session
//     or a token re-proving its account) refuse that credential's checks
//     for loginWindow; the account's other credentials and sign-ins are
//     untouched;
//   - wrong authenticator codes of one account after its right password
//     are counted as passwords are: codeLimitAfter from one address (or,
//     for a signed-in check, one credential) refuse that address's code
//     checks for loginWindow from the last of them; nothing refuses the
//     account's codes from elsewhere, whose answers are only slowed (the
//     account's count above). The codeLimitAfter-th of the account from
//     anywhere tells the operators and the account (account.codes_guessed):
//     whoever sent them knows the password;
//   - a code from a place the account signed in from before (its password
//     and code right, within the store's placeTTL: store.NotePlace), or from
//     one of its own signed-in credentials, is checked at once, and its
//     sign-in is not slowed by the account's count. A code from anywhere
//     else goes through the account's queue of such codes on its listener
//     (strangers.go): bounded, shared out between source networks, checked
//     one at a time, and a minute apart for each source once codeSlowAfter
//     wrong codes came from new places within codeSlowWindow. The owner,
//     from a known place, does not queue at all.
//
// A success clears its pair's count and the account's (not the count of
// codes from new places: only an unlock, or time, clears that).
const (
	loginWindow          = 15 * time.Minute
	addressLimitAfter    = 20
	pairDelayAfter       = 3
	pairDelayMax         = 30 * time.Second
	accountSlowAfter     = 5
	accountDelayMax      = 5 * time.Second
	credentialLimitAfter = 5
	codeLimitAfter       = 10
	codeSlowAfter        = 20
	codeSlowWindow       = 24 * time.Hour
	strangerDelayMax     = 60 * time.Second
)

// SignInTokenTTL is how long the token a sign-in returns works.
const SignInTokenTTL = 12 * time.Hour

// maxPasswordLen bounds a password, in bytes: argon2 hashes all of it.
const maxPasswordLen = 1024

// The vault holds TOTP seeds under org platformOrg, app accountsApp, name
// TOTP_<account id, upper case>.
const accountsApp = "_accounts"

// maxConcurrentHashes bounds the argon2id computations (64 MiB each) that
// sign-ins and invites run at once, server-wide.
const maxConcurrentHashes = 4

// errBadInvite is every refusal of an invite code: unknown, used, expired,
// or tried from an address over its limit.
var errBadInvite = &ServiceError{Kind: KindInvalid, Message: "invalid invite: it is unknown, used or expired (or this address tried too many)"}

// TOTP states, as accounts.totp stores them.
const (
	totpNone      = 0
	totpPending   = 1
	totpConfirmed = 2
)

// actorAnonymous is the audit actor of an entry no account made (a refused
// sign-in, an OAuth step before a sign-in).
const actorAnonymous = "anonymous"

// reservedNames are account names refused: they are, or look like, the
// audit's own actors (TestFixedActorsReserved keeps every one listed).
var reservedNames = []string{ActorOwner, ActorSystem, actorBox, actorAnonymous, "sheerglass", "operator", "root"}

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
// it is a member of, by name. TOTPURI is set instead, on POST
// /v1/account/totp, when the password re-enrolled an account whose TOTP an
// operator reset: the new seed's URI, shown once; no token is issued.
type SignInResult struct {
	AccountID string
	Orgs      []OrgView
	TOTPURI   string
	// Operator is whether the account is an operator: one of no
	// organisation may use the platform views.
	Operator bool
	// pwHash is the password hash the sign-in checked, and ended the
	// account's sessions_ended when it read the account: what it issues
	// is issued only while both are still so (StillValid).
	pwHash string
	ended  int64
}

// StillValid refuses (errNoToken, as a wrong password is), in tx, a
// sign-in whose account's password changed since it was checked, or
// whose every session something ended since (a password change, an
// authenticator replaced or reset, "sign out everywhere"): a token or
// session it issues in tx would outlive that. A result no sign-in made is
// refused too.
func (r SignInResult) StillValid(ctx context.Context, tx *store.Store) error {
	if r.pwHash == "" {
		return errNoToken
	}
	acc, err := tx.Account(ctx, r.AccountID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (acc.Password != r.pwHash || acc.SessionsEnded != r.ended)) {
		return errNoToken
	}
	return err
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
	// SignInResponse carries a new token; it is shown once. After a TOTP
	// reset, POST /v1/account/totp answers the password with TOTPURI (the
	// new seed, shown once) and no token; the next call, with a code from
	// it, confirms it and carries the token.
	SignInResponse struct {
		Token     string    `json:"token,omitempty"`
		Account   string    `json:"account"`
		Org       OrgView   `json:"org"`
		Orgs      []OrgView `json:"orgs"`
		ExpiresAt time.Time `json:"expires_at,omitzero"`
		TOTPURI   string    `json:"totp_uri,omitempty"`
	}
	// JoinOrgBody is POST /v1/account/join's body: an organisation
	// invite's code, taken by the signed-in account.
	JoinOrgBody struct {
		Code string `json:"code"`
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

// inviteBindings are the bindings an app-scoped invite gives: its role on
// each of its apps that still exists in sc's organisation (sc on every
// app), with their names. An invite left with no app (every one deleted
// since, or none stored) gives nothing: it is refused, never widened to
// the organisation.
func inviteBindings(ctx context.Context, sc *store.Scoped, inv store.Invite) ([]store.RoleBinding, []string, error) {
	names, err := appNames(ctx, sc)
	if err != nil {
		return nil, nil, err
	}
	var bs []store.RoleBinding
	var kept []string
	for _, id := range inv.Apps {
		name, ok := names[id]
		if !ok || slices.Contains(kept, name) {
			continue
		}
		bs = append(bs, store.RoleBinding{RoleID: inv.Role, ScopeKind: store.ScopeKindApp, ScopeID: id, CreatedBy: inv.CreatedBy})
		kept = append(kept, name)
	}
	if len(bs) == 0 {
		return nil, nil, serviceErr(KindConflict, "the apps this invite names no longer exist; ask for a new one")
	}
	return bs, kept, nil
}

// takeInviteAccess gives account the access an organisation invite carries
// in sc's organisation (sc on every app): the invite's role at
// organisation scope, or on each of its apps that still exists
// (inviteBindings: never widened to the organisation). It returns the
// member.join entry's data: the role, and the apps' names when it names
// apps.
func takeInviteAccess(ctx context.Context, sc *store.Scoped, account string, inv store.Invite) (map[string]any, error) {
	if validRole(Role(inv.Role)) != nil {
		return nil, serviceErr(KindConflict, "this invite names no valid role; ask for a new one")
	}
	join := map[string]any{"role": inv.Role}
	if inv.Apps == nil {
		return join, sc.SetMember(ctx, account, inv.Role, inv.CreatedBy)
	}
	bs, names, err := inviteBindings(ctx, sc, inv)
	if err != nil {
		return nil, err
	}
	if err := sc.SetBindings(ctx, account, bs); err != nil {
		return nil, err
	}
	join["apps"] = names
	return join, nil
}

// AcceptInvite takes the invite code (single use) and creates the account
// name with password and a new TOTP seed, pending confirmation
// (ConfirmSignIn, or POST /v1/account/totp: each with the password). An
// organisation invite makes it a member with the invite's role; a
// platform invite makes it an operator of no organisation. It returns the account's id and the TOTP URI, which is
// shown only here. addr is the caller's network address: every code
// tried counts under it, with sign-in's limit (twenty in 15 minutes), and
// a code that is unknown, used or expired, or tried from a limited address,
// is the one errBadInvite. The code is checked before the password is
// hashed. Everything happens in one transaction, where TakeInvite is the
// authority: a refused name leaves the invite unused. Audited as
// account.create in the platform log and member.join in the
// organisation's.
func (s *Service) AcceptInvite(ctx context.Context, code, name, password, addr string) (string, string, error) {
	if s.vault == nil {
		return "", "", errors.New("api: accept invite: no vault for TOTP seeds")
	}
	if err := checkAccountName(name); err != nil {
		return "", "", err
	}
	if err := checkPassword(password); err != nil {
		return "", "", err
	}
	now := s.now()
	key := "addr:" + limitAddr(ctx, addr)
	n, err := s.st.ReserveLoginAttempt(ctx, key, now, loginWindow, addressLimitAfter)
	if err != nil {
		return "", "", fmt.Errorf("api: accept invite: %w", err)
	}
	if n > addressLimitAfter {
		return "", "", errBadInvite
	}
	if err := s.st.PeekInvite(ctx, hashToken(code), now); err != nil {
		if errors.Is(err, store.ErrInviteInvalid) || errors.Is(err, store.ErrInviteUsed) || errors.Is(err, store.ErrInviteExpired) {
			return "", "", errBadInvite
		}
		return "", "", fmt.Errorf("api: accept invite: %w", err)
	}
	var hash string
	if err := s.hashing(ctx, func() { s.pwHashes.Add(1); hash, err = identity.HashPassword(password) }); err != nil {
		return "", "", err
	}
	if err != nil {
		return "", "", err
	}
	secret, _, err := identity.NewTOTPSecret()
	if err != nil {
		return "", "", err
	}
	var id string
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		inv, err := tx.TakeInvite(ctx, hashToken(code), now)
		if err != nil {
			return err
		}
		if err := inviteMakerHolds(ctx, tx, inv); err != nil {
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
		if err := s.vault.Set(ctx, s.seeds(tx), accountsApp, totpSecretName(id),
			base64.RawStdEncoding.EncodeToString(secret), name); err != nil {
			return err
		}
		log := s.log.In(tx)
		data := map[string]any{"operator": inv.Operator}
		if inv.OrgID != "" {
			join, err := takeInviteAccess(ctx, s.systemScope(inv.OrgID).In(tx), id, inv)
			if err != nil {
				return err
			}
			if apps, ok := join["apps"]; ok {
				data["apps"] = apps
			}
			data["org"], data["role"] = inv.OrgID, inv.Role
			if _, err := log.Append(ctx, audit.Entry{OrgID: inv.OrgID, Actor: name, Action: "member.join", Target: name,
				Data: join}); err != nil {
				return err
			}
		}
		_, err = log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: name, Action: "account.create", Target: name, Data: data})
		return err
	})
	var se *ServiceError
	switch {
	case err == nil:
		// An accepted invite does not count against the address; a failed
		// transaction (a taken name) does, so a valid code cannot be
		// replayed for free password hashes.
		if err := s.st.ReleaseLoginAttempt(ctx, key); err != nil {
			return "", "", fmt.Errorf("api: accept invite: %w", err)
		}
		return id, identity.TOTPURI(name, secret), nil
	case errors.As(err, &se):
		return "", "", err
	case errors.Is(err, store.ErrInviteInvalid), errors.Is(err, store.ErrInviteUsed), errors.Is(err, store.ErrInviteExpired):
		return "", "", errBadInvite
	case errors.Is(err, store.ErrExists):
		return "", "", serviceErr(KindConflict, "the account name %q is taken", name)
	}
	return "", "", fmt.Errorf("api: accept invite: %w", err)
}

// errPlatformInviteJoin refuses an operator invite taken by an existing
// account: it makes a new account, of no organisation.
var errPlatformInviteJoin = serviceErr(KindInvalid,
	"this invite makes a new operator account, not a membership: accept it signed out (`sheerglass accept-invite` without a saved token, or the invite page in a private window)")

// JoinOrg takes an organisation invite code (single use) for the signed-in
// account a, which joins the invite's organisation with the invite's
// access (takeInviteAccess: its role at organisation scope, or on its apps
// that still exist, never widened), as AcceptInvite gives a new account.
// The account's memberships, sessions and tokens elsewhere are untouched.
// Only an account's own sign-in (a personal token, a UI session) may call
// it, never an agent. Every code tried counts under the account, with
// AcceptInvite's limit (twenty in 15 minutes), and a code that is unknown,
// used or expired, or tried past the limit, is the one errBadInvite, as
// AcceptInvite answers; no password is hashed. An operator invite is
// refused (it makes a new account), and so is an account already a member
// of the organisation: in both cases the invite stays unused. Audited as
// member.join in the invite's organisation.
func (s *Service) JoinOrg(ctx context.Context, a Actor, code string) (OrgView, error) {
	if err := refuseAgent(a, "JoinOrg"); err != nil {
		return OrgView{}, err
	}
	ctx = a.with(ctx)
	if a.Account == "" || a.credential() == "" {
		return OrgView{}, serviceErr(KindForbidden,
			"forbidden: only your own sign-in (sheerglass login, or the web UI) can accept an invitation for your account")
	}
	now := s.now()
	key := "invite:" + accountKey(ctx, a.Account)
	n, err := s.st.ReserveLoginAttempt(ctx, key, now, loginWindow, addressLimitAfter)
	if err != nil {
		return OrgView{}, fmt.Errorf("api: join org: %w", err)
	}
	if n > addressLimitAfter {
		return OrgView{}, errBadInvite
	}
	var o store.Org
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		inv, err := tx.TakeInvite(ctx, hashToken(code), now)
		if err != nil {
			return err
		}
		if inv.Operator || inv.OrgID == "" {
			return errPlatformInviteJoin
		}
		if err := inviteMakerHolds(ctx, tx, inv); err != nil {
			return err
		}
		if o, err = tx.Org(ctx, inv.OrgID); err != nil {
			return err
		}
		sc := s.systemScope(inv.OrgID).In(tx)
		switch _, err := sc.Member(ctx, a.Account); {
		case err == nil:
			return serviceErr(KindConflict, "you are already a member of %s", o.Slug)
		case !errors.Is(err, store.ErrNotFound):
			return err
		}
		join, err := takeInviteAccess(ctx, sc, a.Account, inv)
		if err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: inv.OrgID, Actor: a.Name, Action: "member.join", Target: a.Name, Data: join})
		return err
	})
	var se *ServiceError
	switch {
	case err == nil:
		// A joined invite does not count against the account; a refused
		// one does.
		if err := s.st.ReleaseLoginAttempt(ctx, key); err != nil {
			return OrgView{}, fmt.Errorf("api: join org: %w", err)
		}
		return orgView(o), nil
	case errors.As(err, &se):
		return OrgView{}, err
	case errors.Is(err, store.ErrInviteInvalid), errors.Is(err, store.ErrInviteUsed), errors.Is(err, store.ErrInviteExpired):
		return OrgView{}, errBadInvite
	}
	return OrgView{}, fmt.Errorf("api: join org: %w", err)
}

// seeds is the vault's handle on the accounts' TOTP seeds: the platform
// organisation's pseudo-app accountsApp, which only an all-apps handle
// reaches, on q (a transaction's store, which it joins, or s.st).
func (s *Service) seeds(q *store.Store) *store.Scoped {
	return s.systemScope(platformOrg).In(q)
}

// totpSecret is accountID's TOTP seed from the vault.
func (s *Service) totpSecret(ctx context.Context, accountID string) ([]byte, error) {
	v, err := s.vault.Resolve(ctx, s.seeds(s.st), accountsApp, totpSecretName(accountID))
	if err != nil {
		return nil, err
	}
	return base64.RawStdEncoding.DecodeString(v)
}

// reserve counts one attempt under key before it is evaluated (the
// attempt is its own failure record) and returns the count with it, and
// whether the attempt may be evaluated: not once limit attempts are
// counted in the window.
func (s *Service) reserve(ctx context.Context, key string, now time.Time, limit int) (int, bool, error) {
	n, err := s.st.ReserveLoginAttempt(ctx, key, now, loginWindow, limit)
	if err != nil {
		return 0, false, fmt.Errorf("api: sign in: %w", err)
	}
	return n, n <= limit, nil
}

// attempt is one check of an account's password or code, counted by
// beginAttempt before it is evaluated.
type attempt struct {
	pair, account string // the keys it is counted under
}

// unknownSubject is what attempts on name, which no account has, are
// counted by in place of an account's id: a hash of the name keyed with
// nameKey, which lives in memory only, so login_attempts never holds a
// typed name (it could be a password typed in the wrong field). Counted
// and slowed as an account is, a name that does not exist answers as late
// as one that does.
func (s *Service) unknownSubject(name string) string {
	m := hmac.New(sha256.New, s.nameKey[:])
	m.Write([]byte(name))
	return "anon:" + hex.EncodeToString(m.Sum(nil)[:16])
}

// beginAttempt counts one attempt on subject (an account's id, or
// unknownSubject) from from (an address as limitAddr gives it, or a
// credential) at now, under the pair and under the account, and waits as
// long as those counts say (pairDelay, accountDelay) on attemptClk, or
// until ctx ends. When limit is over 0 and the pair's count is over it,
// it counts nothing under the account, waits for nothing and reports
// false: the attempt is not evaluated.
//
// From a known place (the account signed in from it before) nothing
// slows it: neither the account's count nor its network's, which another
// subscriber of its carrier can fill.
func (s *Service) beginAttempt(ctx context.Context, subject, from string, now time.Time, limit int, known bool) (attempt, bool, error) {
	acc := accountKey(ctx, subject)
	at := attempt{pair: acc + "|" + from, account: acc}
	np, err := s.st.ReserveLoginAttempt(ctx, at.pair, now, loginWindow, limit)
	if err != nil {
		return at, false, fmt.Errorf("api: sign in: %w", err)
	}
	if limit > 0 && np > limit {
		return at, false, nil
	}
	na, err := s.st.ReserveLoginAttempt(ctx, acc, now, loginWindow, 0)
	if err != nil {
		return at, false, fmt.Errorf("api: sign in: %w", err)
	}
	var d time.Duration
	if !known {
		d = max(pairDelay(np-1), accountDelay(na-1))
	}
	if err := s.waitAttempt(ctx, d); err != nil {
		return at, false, err
	}
	return at, true, nil
}

// waitAttempt waits d (none for 0) on attemptClk, or until ctx ends.
func (s *Service) waitAttempt(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	c := s.attemptClk
	if c == nil {
		c = s.waitClock()
	}
	return c.Sleep(ctx, d)
}

// pairDelay is how long an attempt waits after earlier attempts of its
// account from its address or credential in the window: nothing before
// pairDelayAfter, then a second, doubled with each one, up to pairDelayMax.
func pairDelay(earlier int) time.Duration {
	if earlier < pairDelayAfter {
		return 0
	}
	return min(time.Second<<min(earlier-pairDelayAfter, 6), pairDelayMax)
}

// accountDelay is how long an attempt waits after earlier attempts of its
// account from anywhere in the window: nothing before accountSlowAfter,
// then a second more with each one, up to accountDelayMax. It never
// refuses.
func accountDelay(earlier int) time.Duration {
	if earlier < accountSlowAfter {
		return 0
	}
	return min(time.Duration(earlier-accountSlowAfter+1)*time.Second, accountDelayMax)
}

// cleared forgets the counts at was counted under, on q: it succeeded.
func (s *Service) cleared(ctx context.Context, q *store.Store, at attempt) error {
	if err := q.ClearLoginFailures(ctx, at.pair); err != nil {
		return err
	}
	return q.ClearLoginFailures(ctx, at.account)
}

// hashing runs fn, an argon2id computation, in one of maxConcurrentHashes
// slots shared by every sign-in and invite; waiting for a slot ends with
// ctx.
func (s *Service) hashing(ctx context.Context, fn func()) error {
	select {
	case s.hashSem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-s.hashSem }()
	fn()
	return nil
}

// checkPasswordOf reports whether pw is hash's password (a malformed hash
// is a wrong password), in a hashing slot.
func (s *Service) checkPasswordOf(ctx context.Context, hash, pw string) (bool, error) {
	var ok bool
	err := s.hashing(ctx, func() {
		s.pwChecks.Add(1)
		ok, _ = identity.CheckPassword(hash, pw)
	})
	return ok, err
}

// auditSignInRefusal records a refused sign-in in the platform log: the name as
// typed when it is a valid account name (else "(invalid name)"), the
// address and why; never the password or the code.
//
// It is written once per address, name, reason and 15-minute window
// (refusalTally); the next window's first entry of the same counts the
// others in "counted", and the first refusal after a window writes
// signin.refuse.counted with all the window counted and did not write. A
// limited address's refusals (IPv6 per /64) are one key, whatever names they
// give: the others are bounded by its limit.
func (s *Service) auditSignInRefusal(ctx context.Context, name, addr, action, reason string) error {
	target := "(invalid name)"
	if identity.ValidSlug(name) {
		target = name
	}
	key := refusalKey{log: platformOrg, addr: action + " " + addr, name: target, reason: reason}
	if reason == "address limited" {
		// Its limit's key: the address, IPv6 its /64.
		key.addr, key.name = action+" "+limitAddr(ctx, addr), ""
	}
	// Past the tally's keys, one per network (IPv6 its /48) and reason.
	coarse := refusalKey{log: platformOrg, addr: action + " " + slowAddr(ctx, addr), reason: reason}
	write, counted, summary := s.refused.take(s.now(), key, coarse)
	if summary > 0 {
		if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: actorAnonymous, Action: action + ".counted",
			Target: "(window)", Data: map[string]any{"counted": summary}}); err != nil {
			return err
		}
	}
	if !write {
		return nil
	}
	data := map[string]any{"addr": addr, "reason": reason}
	if counted > 0 {
		data["counted"] = counted
	}
	_, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: actorAnonymous, Action: action, Target: target, Data: data})
	return err
}

// signinEntry is the platform log's record of a successful sign-in.
func signinEntry(name, addr string) audit.Entry {
	return audit.Entry{OrgID: platformOrg, Actor: name, Action: "signin", Target: name, Data: map[string]any{"addr": addr}}
}

// SignIn checks an account's password and TOTP code. Any refusal (unknown
// account, wrong password or code, a replayed code, TOTP not confirmed, a
// limited address) is errNoToken, the same for all.
// Each attempt is counted before it is evaluated, atomically, under the
// address, under the account and the address, and under the account (see
// the sign-in limits above): twenty in 15 minutes refuse the address for
// 15 minutes, however many arrive at once; the others only make answers
// wait, so whatever other addresses do, the right password and code get
// in. A success clears the account's and the pair's counts and takes the
// attempt back from the address's. Refusals are audited
// (signin.refuse) in the platform log, and so is the success (signin):
// this method's callers issue no token. The token routes record the
// success when the token is issued.
func (s *Service) SignIn(ctx context.Context, req SignInRequest) (SignInResult, error) {
	res, name, err := s.signIn(ctx, req, false)
	if err != nil {
		return SignInResult{}, err
	}
	if _, err := s.log.Append(ctx, signinEntry(name, req.Addr)); err != nil {
		return SignInResult{}, fmt.Errorf("api: sign in: %w", err)
	}
	return res, nil
}

// signIn is SignIn without the success's audit entry; it also returns the
// account's name. With confirm it accepts only an account whose TOTP is
// pending, and confirms it (audited as account.totp.confirm), or one whose
// TOTP is none (an operator reset it), which the password alone re-enrols:
// a new seed, pending, whose URI the result carries (audited as
// account.totp.enrol).
func (s *Service) signIn(ctx context.Context, req SignInRequest, confirm bool) (SignInResult, string, error) {
	now := s.now()
	action := "signin"
	acc, reason, err := s.checkSignIn(ctx, req, confirm, now)
	if err != nil {
		return SignInResult{}, "", err
	}
	if reason != "" {
		if err := s.auditSignInRefusal(ctx, req.Account, req.Addr, action+".refuse", reason); err != nil {
			return SignInResult{}, "", fmt.Errorf("api: sign in: %w", err)
		}
		return SignInResult{}, "", errNoToken
	}
	if confirm && acc.TOTP == totpNone {
		uri, err := s.enrolTOTP(ctx, acc)
		if err != nil {
			return SignInResult{}, "", err
		}
		return SignInResult{AccountID: acc.ID, TOTPURI: uri}, acc.Name, nil
	}
	if confirm {
		if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: acc.Name, Action: "account.totp.confirm",
			Target: acc.Name}); err != nil {
			return SignInResult{}, "", fmt.Errorf("api: sign in: %w", err)
		}
	}
	orgs, err := s.accountOrgs(ctx, acc.ID)
	if err != nil {
		return SignInResult{}, "", fmt.Errorf("api: sign in: %w", err)
	}
	return SignInResult{AccountID: acc.ID, Orgs: orgs, Operator: acc.Operator, pwHash: acc.Password, ended: acc.SessionsEnded}, acc.Name, nil
}

// attemptsKept is how long a count of attempts is kept after its window
// began: more than the longest window (codeSlowWindow).
const attemptsKept = 2 * codeSlowWindow

// pruneAttempts deletes, at most once an hour, the counts of attempts whose
// windows ended long ago. A failure is logged; it refuses nothing.
func (s *Service) pruneAttempts(ctx context.Context, now time.Time) {
	last := s.attemptsPruned.Load()
	if now.UnixNano()-last < int64(time.Hour) || !s.attemptsPruned.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	if _, err := s.st.PruneLoginAttempts(ctx, now.Add(-attemptsKept)); err != nil {
		LogInternal("signin", fmt.Errorf("prune login attempts: %w", err))
	}
}

// checkSignIn checks req at now and returns the account and why it is
// refused ("" when it is not). The attempt is reserved first under the
// address: a refused address reservation evaluates nothing (it applies to
// known and unknown names alike). Then beginAttempt counts it under the
// account (or, for a name no account has, unknownSubject) and the
// address, and waits what those counts say; an unknown name's password is
// then checked against dummyHash, as long as an account's check. Every
// counted attempt stays a failure unless it succeeds: a correct password
// on an account whose TOTP is pending (on /v1/signin) or unset counts
// too. On success it records the code's step, clears the account's and
// the pair's counts and takes the attempt back from the address. An error
// is internal.
func (s *Service) checkSignIn(ctx context.Context, req SignInRequest, confirm bool, now time.Time) (store.Account, string, error) {
	s.pruneAttempts(ctx, now)
	from := limitAddr(ctx, req.Addr)
	addrKey := "addr:" + from
	_, ok, err := s.reserve(ctx, addrKey, now, addressLimitAfter)
	if err != nil || !ok {
		return store.Account{}, "address limited", err
	}
	if len(req.Password) > maxPasswordLen {
		return store.Account{}, "credentials", nil
	}
	acc, err := s.st.AccountByName(ctx, req.Account)
	if errors.Is(err, store.ErrNotFound) {
		if _, _, err := s.beginAttempt(ctx, s.unknownSubject(req.Account), slowAddr(ctx, req.Addr), now, 0, false); err != nil {
			return store.Account{}, "", err
		}
		if _, err := s.checkPasswordOf(ctx, dummyHash, req.Password); err != nil {
			return store.Account{}, "", err
		}
		return store.Account{}, "credentials", nil
	}
	if err != nil {
		return store.Account{}, "", fmt.Errorf("api: sign in: %w", err)
	}
	known, err := s.st.KnownPlace(ctx, acc.ID, placeOf(ctx, from), now)
	if err != nil {
		return store.Account{}, "", fmt.Errorf("api: sign in: %w", err)
	}
	// What only slows counts the wider network (slowAddr).
	at, _, err := s.beginAttempt(ctx, acc.ID, slowAddr(ctx, req.Addr), now, 0, known)
	if err != nil {
		return store.Account{}, "", err
	}
	refuse := func(reason string) (store.Account, string, error) {
		return store.Account{}, reason, nil
	}
	s.pwEvaluated.Add(1)
	pwOK, err := s.checkPasswordOf(ctx, acc.Password, req.Password)
	if err != nil {
		return store.Account{}, "", err
	}
	if !pwOK {
		return refuse("credentials")
	}
	if confirm && acc.TOTP == totpNone {
		// A reset account: the password re-enrols it (enrolTOTP).
		if err := s.cleared(ctx, s.st, at); err != nil {
			return store.Account{}, "", fmt.Errorf("api: sign in: %w", err)
		}
		if err := s.st.ReleaseLoginAttempt(ctx, addrKey); err != nil {
			return store.Account{}, "", fmt.Errorf("api: sign in: %w", err)
		}
		return acc, "", nil
	}
	want := totpConfirmed
	if confirm {
		want = totpPending
	}
	if acc.TOTP != want {
		if acc.TOTP == totpPending {
			return refuse("totp not confirmed")
		}
		return refuse("totp not set up")
	}
	if ok, limited, err := s.checkCode(ctx, acc, req.TOTP, from, req.Addr, now, known); err != nil || !ok {
		if err != nil {
			return store.Account{}, "", err
		}
		if limited {
			return refuse("codes limited")
		}
		return refuse("credentials")
	}
	if err := s.cleared(ctx, s.st, at); err != nil {
		return store.Account{}, "", fmt.Errorf("api: sign in: %w", err)
	}
	if err := s.st.ReleaseLoginAttempt(ctx, addrKey); err != nil {
		return store.Account{}, "", fmt.Errorf("api: sign in: %w", err)
	}
	// Its password and code were right here: a known place from now on.
	if err := s.st.NotePlace(ctx, acc.ID, placeOf(ctx, from), now); err != nil {
		return store.Account{}, "", fmt.Errorf("api: sign in: %w", err)
	}
	return acc, "", nil
}

// enrolTOTP gives acc, whose TOTP is none, a new seed, pending
// confirmation, and returns its URI (shown once). A concurrent enrolment
// leaves the first one's seed: this one is errNoToken. Audited as
// account.totp.enrol in the platform log.
func (s *Service) enrolTOTP(ctx context.Context, acc store.Account) (string, error) {
	secret, _, err := identity.NewTOTPSecret()
	if err != nil {
		return "", err
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		ok, err := tx.EnrolTOTP(ctx, acc.ID)
		if err != nil {
			return err
		}
		if !ok {
			return errNoToken
		}
		if _, err := s.vault.Delete(ctx, s.seeds(tx), accountsApp, totpNextName(acc.ID), acc.Name); err != nil {
			return err // a pending replacement of the earlier seed
		}
		if err := s.vault.Set(ctx, s.seeds(tx), accountsApp, totpSecretName(acc.ID),
			base64.RawStdEncoding.EncodeToString(secret), acc.Name); err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: platformOrg, Actor: acc.Name, Action: "account.totp.enrol", Target: acc.Name})
		return err
	})
	if errors.Is(err, errNoToken) {
		return "", err
	}
	if err != nil {
		return "", fmt.Errorf("api: enrol TOTP: %w", err)
	}
	return identity.TOTPURI(acc.Name, secret), nil
}

// codeKey is the key the wrong codes of an account whose password was
// right are counted under, whatever the listener or address; its pairs
// with an address or a credential are codeKey(id)+"|"+from.
func codeKey(accountID string) string { return "code:" + accountID }

// codeSlowKey is the key an account's codes from new places on ctx's
// listener are counted under, in codeSlowWindow (a right one is taken
// back): an unlock clears it with the account's pairs
// (ClearLoginFailuresUnder).
func codeSlowKey(ctx context.Context, accountID string) string {
	return codeKey(accountID) + "|new places " + listenerOf(ctx)
}

// checkCode checks code for acc at now, once acc's password was found
// right. It is counted first under acc's pair with from (an address as
// limitAddr gives it, or a signed-in check's credential): once
// codeLimitAfter are counted there in the window, it is refused
// unevaluated (limited), for that pair only. A code from a known place
// (known: the account signed in from from before, or from is one of its
// signed-in credentials) is then counted under codeKey and checked at
// once. One from a new place goes through the account's queue of such
// codes on its listener (strangers.go), which may refuse it unevaluated
// (limited too) and checks them one at a time; it counts under codeSlowKey
// too. A right code clears its pair's count and the account's. The wrong
// code that brings the account's count to codeLimitAfter is audited and
// raises account.codes_guessed (codesGuessed); addr is where it came from
// ("" for a signed-in check).
func (s *Service) checkCode(ctx context.Context, acc store.Account, code, from, addr string, now time.Time, known bool) (ok, limited bool, err error) {
	pair := codeKey(acc.ID) + "|" + from
	np, err := s.st.ReserveLoginAttempt(ctx, pair, now, loginWindow, codeLimitAfter)
	if err != nil {
		return false, false, fmt.Errorf("api: sign in: %w", err)
	}
	if np > codeLimitAfter {
		return false, true, nil
	}
	if !known {
		// From a new place: the account's queue of such codes.
		key := acc.ID + "|" + listenerOf(ctx)
		last, leave, err := s.strangers.admit(key, slowAddr(ctx, addr), now)
		if errors.Is(err, errCodesBusy) {
			return false, true, nil
		}
		checked := time.Time{}
		defer func() { leave(checked) }()
		day, err := s.st.ReserveLoginAttempt(ctx, codeSlowKey(ctx, acc.ID), now, codeSlowWindow, 0)
		if err != nil {
			return false, false, fmt.Errorf("api: sign in: %w", err)
		}
		slowed := day-1 >= codeSlowAfter
		if slowed && !last.IsZero() {
			// Slowed: this source's next code a minute after its last.
			if err := s.waitAttempt(ctx, last.Add(strangerDelayMax).Sub(now)); err != nil {
				return false, false, err
			}
		}
		release, err := s.strangers.turn(ctx, key)
		if err != nil {
			return false, false, err
		}
		defer release()
		earlier, err := s.st.LoginFailures(ctx, codeKey(acc.ID), now, loginWindow)
		if err != nil {
			return false, false, fmt.Errorf("api: sign in: %w", err)
		}
		if err := s.waitAttempt(ctx, accountDelay(earlier)); err != nil {
			return false, false, err
		}
		if slowed {
			// Slowed: the account's codes strangerSpacing apart, from
			// whichever sources they come.
			if prev := s.strangers.lastChecked(key); !prev.IsZero() {
				if err := s.waitAttempt(ctx, prev.Add(strangerSpacing).Sub(s.now())); err != nil {
					return false, false, err
				}
			}
		}
		checked = s.now()
	}
	n, err := s.st.ReserveLoginAttempt(ctx, codeKey(acc.ID), now, loginWindow, 0)
	if err != nil {
		return false, false, fmt.Errorf("api: sign in: %w", err)
	}
	if ok, err = s.useCode(ctx, acc, code, now); err != nil {
		return false, false, err
	}
	if ok {
		if err := s.st.ClearLoginFailures(ctx, pair); err != nil {
			return false, false, fmt.Errorf("api: sign in: %w", err)
		}
		if err := s.st.ClearLoginFailures(ctx, codeKey(acc.ID)); err != nil {
			return false, false, fmt.Errorf("api: sign in: %w", err)
		}
		if !known {
			// A right code is no stranger's wrong one.
			if err := s.st.ReleaseLoginAttempt(ctx, codeSlowKey(ctx, acc.ID)); err != nil {
				return false, false, fmt.Errorf("api: sign in: %w", err)
			}
		}
		return true, false, nil
	}
	if n == codeLimitAfter {
		s.codesGuessed(ctx, acc, addr)
	}
	return false, false, nil
}

// codesGuessed records that codeLimitAfter wrong codes followed acc's right
// password within loginWindow: account.codes_limited in the platform log,
// and account.codes_guessed to the operators and, by email, to the
// account. Neither fails the sign-in.
func (s *Service) codesGuessed(ctx context.Context, acc store.Account, addr string) {
	data := map[string]any{"wrong_codes": codeLimitAfter, "within": loginWindow.String()}
	if addr != "" {
		data["addr"] = addr
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: actorAnonymous, Action: "account.codes_limited",
		Target: acc.Name, Data: data}); err != nil {
		log.Printf("sheerglassd: api: audit account.codes_limited for %s: %v", acc.Name, err)
	}
	from := ""
	if addr != "" {
		from = ", the last from " + addr
	}
	s.raise(ctx, nil, notify.Event{Kind: notify.CodesGuessed, Box: true, Subject: acc.Name, Link: "/platform/accounts",
		Body: codesGuessedBody(acc.Name, from)})
}

// codesGuessedBody is account.codes_guessed's text for the account name;
// from says where the last code came from ("" when not known).
func codesGuessedBody(name, from string) string {
	return fmt.Sprintf("%d wrong authenticator codes followed the right password of account %s within %s%s. "+
		"Whoever sent them knows the password: treat it as known. "+
		"An address that sent %d is refused for %s, and the account's answers are slowed; "+
		"the person's right password and code still get in from where they signed in before. The person changes the password now with "+
		"`sheerglass account password` or on the Account page (that ends the account's other sign-ins), "+
		"and wherever else they used it.", codeLimitAfter, name, loginWindow, from, codeLimitAfter, loginWindow)
}

// useCode checks code against acc's seed at now and records its step, so
// it is never accepted again. It reports whether the code was accepted;
// the caller clears its attempt's counts.
func (s *Service) useCode(ctx context.Context, acc store.Account, code string, now time.Time) (bool, error) {
	secret, err := s.totpSecret(ctx, acc.ID)
	if err != nil {
		return false, fmt.Errorf("api: sign in: TOTP seed of account %s: %w", acc.ID, err)
	}
	step, ok := identity.CheckTOTP(secret, code, now, acc.TOTPLastStep)
	if !ok {
		return false, nil
	}
	used, err := s.st.UseTOTPStep(ctx, acc.ID, acc.TOTP, step)
	if err != nil || !used {
		return false, err
	}
	return true, nil
}

// confirmTOTP confirms the pending TOTP seed of accountID with a code from
// it, without the password: no route calls it (the routes confirm through
// signIn, with the password), and it is unexported so none can; an account
// and a code alone would make the code the only factor. The package's
// tests use it to set up confirmed accounts. Each attempt counts
// under the account as a sign-in's does; any refusal is errNoToken.
// Audited as account.totp.confirm in the platform log.
func (s *Service) confirmTOTP(ctx context.Context, accountID, code string) error {
	now := s.now()
	acc, err := s.st.Account(ctx, accountID)
	if errors.Is(err, store.ErrNotFound) {
		return errNoToken
	}
	if err != nil {
		return fmt.Errorf("api: confirm TOTP: %w", err)
	}
	if acc.TOTP != totpPending {
		return errNoToken
	}
	at, ok, err := s.beginAttempt(ctx, acc.ID, "confirm", now, credentialLimitAfter, false)
	if err != nil {
		return err
	}
	if !ok {
		return errNoToken
	}
	ok, err = s.useCode(ctx, acc, code, now)
	if err != nil {
		return fmt.Errorf("api: confirm TOTP: %w", err)
	}
	if !ok {
		return errNoToken
	}
	if err := s.cleared(ctx, s.st, at); err != nil {
		return fmt.Errorf("api: confirm TOTP: %w", err)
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

// setScopes are every scope the permissions of set allow.
func setScopes(set authz.Set) []string {
	var out []string
	for _, sc := range []Scope{ScopeRead, ScopeDeploy, ScopeWrite, ScopeSecrets, ScopeDBRead, ScopeBuilds, ScopeAdmin} {
		if sc == ScopeBuilds && !set.Has(authz.Deploy) {
			continue
		}
		if set.Covers(scopeNeeds(sc)) {
			out = append(out, string(sc))
		}
	}
	return out
}

// boundScopes are the scopes a sign-in's token carries for a member bound
// as bs: every scope allowed by the roles it holds, at any scope (an app
// binding's role counts whole). The token never acts beyond the bindings:
// its permissions are the scopes' limited to the member's access, so a
// role held on an app reaches that app alone and nothing at organisation
// scope. No binding, no scope.
func boundScopes(bs []store.RoleBinding) []string {
	var set authz.Set
	for _, b := range bs {
		set |= roleSet(Role(b.RoleID))
	}
	return setScopes(set)
}

// signInToken issues the token of a sign-in: a personal token of the
// account in the organisation slug (one of res.Orgs; "" for the first),
// with every scope its roles allow (boundScopes), for SignInTokenTTL. Audited as
// token.create in that organisation's log and, in the same transaction,
// signin (from addr) in the platform log.
func (s *Service) signInToken(ctx context.Context, res SignInResult, slug, addr string) (SignInResponse, error) {
	if len(res.Orgs) == 0 {
		return s.platformToken(ctx, res, slug, addr)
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
	name := signInPrefix + now.UTC().Format(time.RFC3339)
	if h := s.beforeSignInIssue.Load(); h != nil {
		(*h)()
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := res.StillValid(ctx, tx); err != nil {
			return err
		}
		own := s.systemScope(o.ID).In(tx)
		// The role still clamps an operator's org perms (Clamp).
		scopes, err := signInScopes(ctx, own, acc)
		if err != nil {
			return err
		}
		if len(scopes) == 0 {
			return serviceErr(KindForbidden, "forbidden: your role in %q allows no token", o.Slug)
		}
		put, err := own.PutAPIToken(ctx, store.APIToken{Hash: hashToken(tok), OrgID: o.ID, AccountID: acc.ID, Kind: kindPersonal,
			Name: name, Scopes: scopes, CreatedBy: acc.ID, ExpiresAt: out.ExpiresAt, CreatedAt: now.UTC()})
		if err != nil {
			return err
		}
		log := s.log.In(tx)
		if _, err := log.Append(ctx, audit.Entry{OrgID: o.ID, Actor: acc.Name, Action: "token.create", Target: name,
			Data: map[string]any{"id": put.ID, "kind": kindPersonal, "scopes": strings.Join(scopes, ","), "signin": true}}); err != nil {
			return err
		}
		// The sign-in is recorded with the token it issued.
		_, err = log.Append(ctx, signinEntry(acc.Name, addr))
		return err
	})
	if errors.Is(err, errNoToken) {
		return SignInResponse{}, errNoToken
	}
	if err != nil {
		return SignInResponse{}, memberErr("sign-in token", err)
	}
	return out, nil
}

// platformToken issues the sign-in token of an operator account that is a
// member of no organisation: a personal token of no organisation, with
// PermOperator only (tokenPrincipal), for SignInTokenTTL. It reaches only
// the platform routes. Any other account of no organisation is refused.
// Audited as token.create and signin in the platform log, in one
// transaction.
func (s *Service) platformToken(ctx context.Context, res SignInResult, slug, addr string) (SignInResponse, error) {
	acc, err := s.st.Account(ctx, res.AccountID)
	if err != nil {
		return SignInResponse{}, fmt.Errorf("api: sign-in token: %w", err)
	}
	if !acc.Operator {
		return SignInResponse{}, serviceErr(KindInvalid,
			"no organisation: this account is a member of none; ask an organisation's owner or admin for an invite")
	}
	if slug != "" {
		return SignInResponse{}, serviceErr(KindNotFound, "you are not a member of an organisation %q", typedName(slug))
	}
	tok, err := newToken()
	if err != nil {
		return SignInResponse{}, err
	}
	now := s.now()
	out := SignInResponse{Token: tok, Account: acc.Name, Orgs: []OrgView{}, ExpiresAt: now.Add(SignInTokenTTL).UTC()}
	name := "signin " + now.UTC().Format(time.RFC3339)
	if h := s.beforeSignInIssue.Load(); h != nil {
		(*h)()
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := res.StillValid(ctx, tx); err != nil {
			return err
		}
		put, err := tx.PutPlatformToken(ctx, store.APIToken{Hash: hashToken(tok), OrgID: "", AccountID: acc.ID, Kind: kindPersonal,
			Name: name, Scopes: []string{string(ScopeAdmin)}, CreatedBy: acc.ID, ExpiresAt: out.ExpiresAt, CreatedAt: now.UTC()})
		if err != nil {
			return err
		}
		log := s.log.In(tx)
		if _, err := log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: acc.Name, Action: "token.create", Target: name,
			Data: map[string]any{"id": put.ID, "kind": kindPersonal, "platform": true, "signin": true}}); err != nil {
			return err
		}
		_, err = log.Append(ctx, signinEntry(acc.Name, addr))
		return err
	})
	if errors.Is(err, errNoToken) {
		return SignInResponse{}, errNoToken
	}
	if err != nil {
		return SignInResponse{}, fmt.Errorf("api: sign-in token: %w", err)
	}
	return out, nil
}

// PublicHostnameReady reports whether every owner, admin and operator
// account has confirmed TOTP, and lists, by name, those that have not. An
// owner or admin is an account bound owner or admin in any organisation,
// at any scope (an admin on one app included), read from its role
// bindings. It fails closed: an error reading the accounts or their
// bindings is not ready.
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
				bs, err := s.systemScope(m.OrgID).Bindings(ctx, a.ID)
				if err != nil {
					log.Printf("sheerglassd: api: public hostname check: %v", err)
					return false, nil
				}
				for _, b := range bs {
					if r := Role(b.RoleID); r == RoleOwner || r == RoleAdmin {
						need = true
					}
				}
			}
		}
		if need {
			missing = append(missing, a.Name)
		}
	}
	return len(missing) == 0, missing
}

// remoteIP is the client address of r (ClientAddr).
func remoteIP(r *http.Request) string { return ClientAddr(r) }

// The HTTP handlers of the sign-in routes. They need no token.

// signInRequest is body as a SignInRequest from r's address.
func signInRequest(r *http.Request, body SignInBody) SignInRequest {
	return SignInRequest{Account: body.Account, Password: body.Password, TOTP: body.TOTP, Addr: remoteIP(r)}
}

// answerSignIn answers a sign-in: 401 for any refusal, otherwise a token
// for body.Org, uncached.
func (s *Server) answerSignIn(w http.ResponseWriter, r *http.Request, res SignInResult, err error, org string) {
	addr := remoteIP(r)
	if errors.Is(err, errNoToken) {
		writeError(w, http.StatusUnauthorized, errNoToken.Error())
		return
	}
	if err != nil {
		serviceError(w, err)
		return
	}
	if res.TOTPURI != "" {
		acc, err := s.st.Account(r.Context(), res.AccountID)
		if err != nil {
			internalError(w, err)
			return
		}
		writeOnce(w, SignInResponse{Account: acc.Name, Orgs: []OrgView{}, TOTPURI: res.TOTPURI})
		return
	}
	out, err := s.signInToken(r.Context(), res, org, addr)
	if errors.Is(err, errNoToken) {
		// The password changed while this sign-in was checked.
		writeError(w, http.StatusUnauthorized, errNoToken.Error())
		return
	}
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
	res, _, err := s.signIn(ctx, signInRequest(r, body), false)
	s.answerSignIn(w, r.WithContext(ctx), res, err, body.Org)
}

// handleConfirmTOTP answers POST /v1/account/totp: a sign-in of an account
// whose TOTP is pending, which the code confirms; or, for an account whose
// TOTP an operator reset, the password alone, answered with a new seed's
// URI and no token.
func (s *Server) handleConfirmTOTP(w http.ResponseWriter, r *http.Request, _ principal) {
	var body SignInBody
	if !readJSON(w, r, &body) {
		return
	}
	ctx := audit.WithSource(r.Context(), audit.SourceCLI)
	res, _, err := s.signIn(ctx, signInRequest(r, body), true)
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
	id, uri, err := s.AcceptInvite(ctx, body.Code, body.Name, body.Password, remoteIP(r))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeOnce(w, AcceptInviteResponse{AccountID: id, TOTPURI: uri})
}

// handleJoinOrg answers POST /v1/account/join with the organisation the
// signed-in account joined.
func (s *Server) handleJoinOrg(w http.ResponseWriter, r *http.Request, p principal) {
	var body JoinOrgBody
	if !readJSON(w, r, &body) {
		return
	}
	o, err := s.JoinOrg(r.Context(), p.as(r.Context()), body.Code)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, o)
}
