package api

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Consent is the person's half of agent access: the UI's /device and
// /oauth/authorize pages, on the public entry only, call these. A person
// signed in to the web UI sees who asks (the client's own name, labelled
// unverified, its id, when and from where it registered), where access
// goes, and chooses the organisation, the scopes (never wider than asked)
// and the grant's lifetime (never past the organisation's maximum). The
// grant itself is made when the agent redeems the approved code.

const (
	// UnverifiedLabel is shown next to every client's name: clients name
	// themselves at registration, and the CLI's client id is public.
	UnverifiedLabel = "named by itself, unverified"
	// deviceGuessLimit wrong user codes in deviceGuessWindow lock the
	// session and the address that typed them.
	deviceGuessLimit  = 10
	deviceGuessWindow = 15 * time.Minute
	// maxStateLen caps an authorization request's state.
	maxStateLen = 1024
)

// grantLifetimes are the grant lifetimes offered below an organisation's
// maximum (agents.max_grant_days), which is offered too.
var grantLifetimes = []time.Duration{8 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour}

type (
	// Consent is a person's answer on a consent page: the organisation
	// (its id), the scopes (a subset of those asked), the grant's lifetime
	// and whether they approve. A denial needs nothing else.
	Consent struct {
		Org      string
		Scopes   []Scope
		Lifetime time.Duration
		Approve  bool
	}
	// AuthorizeRequest is an authorization request (RFC 6749 §4.1.1 with
	// PKCE, RFC 7636) as the authorize page received it. Issuer is this
	// box's issuer, https://<public hostname>, which the UI supplies.
	AuthorizeRequest struct {
		Issuer                                            string
		ResponseType, ClientID, RedirectURI, Scope, State string
		CodeChallenge, CodeChallengeMethod, Resource      string
	}
	// ConsentOrg is an organisation the person may grant access in, with
	// the lifetimes offered there (the longest is its maximum).
	ConsentOrg struct {
		OrgView
		Lifetimes []time.Duration
	}
	// ConsentView is what a consent page shows. RedirectOrigin is the
	// validated redirect's origin (authorize only): the one source the
	// page's form-action adds.
	ConsentView struct {
		ClientID, ClientName, Label string
		RegisteredAt                time.Time
		RegisteredFrom              string
		Destination                 string
		RedirectOrigin              string
		Scopes                      []Scope
		Orgs                        []ConsentOrg
	}
)

var (
	errWrongUserCode = serviceErr(KindInvalid, "That code is not valid. Check the code your terminal shows: a code lasts 10 minutes and is used once.")
	errUserCodeLock  = serviceErr(KindForbidden, "Too many wrong codes. Try again in 15 minutes.")
	errCodeDecided   = serviceErr(KindConflict, "This code was already approved or denied.")
)

// consentPerson refuses an actor that is not a person signed in to the
// web UI: consent is given on its pages only.
func consentPerson(a Actor, method string) error {
	if err := refuseAgent(a, method); err != nil {
		return err
	}
	if a.Account == "" || a.SessionHash == "" {
		return serviceErr(KindForbidden, "forbidden: consent is given by a person signed in to the web UI")
	}
	return nil
}

// clientAddrOf is the client address PublicEntry put in ctx, "" if none.
func clientAddrOf(ctx context.Context) string {
	if a, ok := ctx.Value(clientAddrKey{}).(netip.Addr); ok {
		return a.String()
	}
	return ""
}

// deviceCode is the pending device code the person typed. Every lookup
// counts against the session and the address (deviceGuessLimit in
// deviceGuessWindow); a right code is then not counted. Once either is
// over the limit, even a right code is refused.
func (s *Service) deviceCode(ctx context.Context, a Actor, userCode string) (store.OAuthCode, error) {
	addr := clientAddrOf(ctx)
	if addr == "" {
		return store.OAuthCode{}, errors.New("api: consent: no client address (not on the public entry)")
	}
	now := s.now()
	keys := []string{"device:a:" + limitAddr(ctx, addr), "device:s:" + a.SessionHash}
	release := func(ks []string) error {
		for _, k := range ks {
			if err := s.st.ReleaseLoginAttempt(ctx, k); err != nil {
				return fmt.Errorf("api: consent: %w", err)
			}
		}
		return nil
	}
	var under []string
	locked := false
	for _, k := range keys {
		n, err := s.st.ReserveLoginAttempt(ctx, k, now, deviceGuessWindow, deviceGuessLimit)
		if err != nil {
			return store.OAuthCode{}, fmt.Errorf("api: consent: %w", err)
		}
		if n > deviceGuessLimit {
			locked = true
		} else {
			under = append(under, k)
		}
	}
	if locked {
		// The counter that is not over the limit is not charged for an
		// attempt that was never evaluated.
		if err := release(under); err != nil {
			return store.OAuthCode{}, err
		}
		return store.OAuthCode{}, errUserCodeLock
	}
	c, err := s.st.CodeByUserCode(ctx, userCodeHash(userCode))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return store.OAuthCode{}, fmt.Errorf("api: consent: %w", err)
	}
	if err != nil || c.Kind != "device" || c.State != "pending" || c.Used || !now.Before(c.ExpiresAt) {
		return store.OAuthCode{}, errWrongUserCode
	}
	if err := release(keys); err != nil {
		return store.OAuthCode{}, err
	}
	return c, nil
}

// lifetimesUnder are the grant lifetimes offered under max: those of
// grantLifetimes below it, then max itself.
func lifetimesUnder(max time.Duration) []time.Duration {
	var out []time.Duration
	for _, d := range grantLifetimes {
		if d < max {
			out = append(out, d)
		}
	}
	return append(out, max)
}

// maxGrant is org's longest grant (agents.max_grant_days).
func (s *Service) maxGrant(ctx context.Context, org string) (time.Duration, error) {
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return 0, err
	}
	days := snap.AgentMaxGrantDays
	if days <= 0 {
		days = settings.DefaultMaxGrantDays
	}
	return time.Duration(days) * 24 * time.Hour, nil
}

// consentView is the view of client asking scopes, for a: the person's
// organisations (milestone 3 will keep only those whose sign-in rule
// their sign-in meets; today every membership).
func (s *Service) consentView(ctx context.Context, a Actor, client store.OAuthClient, scopes []string) (ConsentView, error) {
	v := ConsentView{ClientID: client.ID, ClientName: client.Name, Label: UnverifiedLabel, RegisteredAt: client.CreatedAt,
		RegisteredFrom: client.CreatedAddr, Destination: "the terminal or program that shows this code"}
	for _, sc := range scopes {
		v.Scopes = append(v.Scopes, Scope(sc))
	}
	orgs, err := s.accountOrgs(ctx, a.Account)
	if err != nil {
		return ConsentView{}, fmt.Errorf("api: consent: %w", err)
	}
	for _, o := range orgs {
		max, err := s.maxGrant(ctx, o.ID)
		if err != nil {
			return ConsentView{}, fmt.Errorf("api: consent: %w", err)
		}
		v.Orgs = append(v.Orgs, ConsentOrg{OrgView: o, Lifetimes: lifetimesUnder(max)})
	}
	return v, nil
}

// checkConsent checks a's approval c of a request for asked: a member of
// c.Org, scopes a non-empty subset of asked that a's access there allows
// (every permission a scope needs, at organisation scope), and a lifetime
// offered there. It returns the scopes and the lifetime in
// seconds.
func (s *Service) checkConsent(ctx context.Context, a Actor, asked []string, c Consent) ([]string, int64, error) {
	if c.Org == "" {
		return nil, 0, serviceErr(KindInvalid, "Choose an organisation.")
	}
	access, err := s.loadAccess(ctx, c.Org, a.Account)
	if errors.Is(err, errNotMember) {
		return nil, 0, serviceErr(KindForbidden, "forbidden: you are not a member of that organisation")
	}
	if err != nil {
		return nil, 0, fmt.Errorf("api: consent: %w", err)
	}
	if len(c.Scopes) == 0 {
		return nil, 0, serviceErr(KindInvalid, "Choose at least one scope.")
	}
	askedPerms := authz.ScopeSet(asked, false)
	var scopes []string
	for _, sc := range c.Scopes {
		// Narrower: a scope asked, or one whose permissions the asked
		// scopes cover (read under deploy). Never one that carries none.
		p := authz.ScopeSet([]string{string(sc)}, false)
		if !slices.Contains(oauthScopes, string(sc)) || p == 0 || !slices.Contains(asked, string(sc)) && !askedPerms.Covers(p) {
			return nil, 0, serviceErr(KindInvalid, "The agent did not ask for %q: a consent may narrow what it asked for, never widen it.", string(sc))
		}
		if !holdsAll(access, c.Org, scopeNeeds(sc)) {
			return nil, 0, serviceErr(KindInvalid, "Your access does not allow the %s scope.", sc)
		}
		if !slices.Contains(scopes, string(sc)) {
			scopes = append(scopes, string(sc))
		}
	}
	max, err := s.maxGrant(ctx, c.Org)
	if err != nil {
		return nil, 0, fmt.Errorf("api: consent: %w", err)
	}
	if !slices.Contains(lifetimesUnder(max), c.Lifetime) {
		return nil, 0, serviceErr(KindInvalid, "Access lasts 8 hours, 24 hours, 7 days or this organisation's maximum of %d days, never more.",
			int(max/(24*time.Hour)))
	}
	return scopes, int64(c.Lifetime / time.Second), nil
}

// auditConsent records a's consent (approved or denied) to client, in
// org, inside tx: the client, the flow, and for an approval the scopes and
// the lifetime. Never a code.
func (s *Service) auditConsent(ctx context.Context, tx *store.Store, a Actor, org string, client store.OAuthClient, kind string,
	approved bool, scopes []string, lifetimeS int64) error {
	action, data := "oauth.consent.deny", map[string]any{"client_id": client.ID, "client_name": client.Name, "kind": kind}
	if approved {
		action = "oauth.consent.approve"
		data["scopes"], data["lifetime_s"] = scopes, lifetimeS
	}
	_, err := s.log.In(tx).Append(a.with(ctx), audit.Entry{OrgID: org, Actor: a.Name, Action: action, Target: client.ID, Data: data})
	return err
}

// PendingCode is the consent view of the device code the person typed on
// the device page (RFC 8628 §3.3). A wrong code counts against the
// session and the address: deviceGuessLimit in deviceGuessWindow lock
// both.
func (s *Service) PendingCode(ctx context.Context, a Actor, userCode string) (ConsentView, error) {
	if err := consentPerson(a, "PendingCode"); err != nil {
		return ConsentView{}, err
	}
	c, err := s.deviceCode(ctx, a, userCode)
	if err != nil {
		return ConsentView{}, err
	}
	client, err := s.st.OAuthClient(ctx, c.ClientID)
	if err != nil {
		return ConsentView{}, fmt.Errorf("api: consent: %w", err)
	}
	return s.consentView(ctx, a, client, c.Scopes)
}

// ConsentDevice approves or denies the device code the person typed. An
// approval names the organisation, scopes (never wider than asked) and
// lifetime (never past the organisation's maximum); the agent's next poll
// then gets its grant. Audited as oauth.consent.approve or
// oauth.consent.deny.
func (s *Service) ConsentDevice(ctx context.Context, a Actor, userCode string, c Consent) error {
	if err := consentPerson(a, "ConsentDevice"); err != nil {
		return err
	}
	code, err := s.deviceCode(ctx, a, userCode)
	if err != nil {
		return err
	}
	client, err := s.st.OAuthClient(ctx, code.ClientID)
	if err != nil {
		return fmt.Errorf("api: consent: %w", err)
	}
	if !c.Approve {
		return s.st.Tx(ctx, func(tx *store.Store) error {
			if err := tx.SetCodeState(ctx, code.Hash, "denied", ""); err != nil {
				return err
			}
			return s.auditConsent(ctx, tx, a, a.Org, client, "device", false, nil, 0)
		})
	}
	scopes, life, err := s.checkConsent(ctx, a, code.Scopes, c)
	if err != nil {
		return err
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := tx.ApproveCode(ctx, code.Hash, c.Org, a.Account, scopes, life); err != nil {
			return err
		}
		return s.auditConsent(ctx, tx, a, c.Org, client, "device", true, scopes, life)
	})
	if errors.Is(err, store.ErrNotFound) {
		return errCodeDecided
	}
	return err
}

// matchRedirectURI reports whether got is one of registered: exactly, or,
// for an http loopback address, on any port (RFC 8252 §7.3).
func matchRedirectURI(registered []string, got string) bool {
	if slices.Contains(registered, got) {
		return true
	}
	u, err := url.Parse(got)
	if err != nil || u.Scheme != "http" || !loopbackHosts[strings.ToLower(u.Hostname())] {
		return false
	}
	for _, r := range registered {
		ru, err := url.Parse(r)
		if err != nil || ru.Scheme != "http" {
			continue
		}
		if strings.EqualFold(ru.Hostname(), u.Hostname()) && ru.Path == u.Path && ru.RawQuery == u.RawQuery &&
			ru.RawPath == u.RawPath && ru.User == nil && u.User == nil {
			return true
		}
	}
	return false
}

// cspSource is a redirect origin as it may appear in a CSP: a scheme and
// host[:port], or a private-use scheme alone.
var cspSource = regexp.MustCompile(`^[a-z][a-z0-9+.-]*:(//[a-z0-9.-]+(:[0-9]{1,5})?|//\[[0-9a-f:]+\](:[0-9]{1,5})?)?$`)

// redirectTarget is the origin of redirect u (what form-action adds) and
// where it sends access, as the page says it.
func redirectTarget(u *url.URL) (origin, destination string, err error) {
	switch u.Scheme {
	case "http":
		origin, destination = "http://"+strings.ToLower(u.Host), "this machine"
	case "https":
		origin, destination = "https://"+strings.ToLower(u.Host), strings.ToLower(u.Host)
	default:
		origin, destination = u.Scheme+":", "the app on this device that opens "+u.Scheme+": links"
	}
	if !cspSource.MatchString(origin) {
		return "", "", errors.New("the redirect address cannot be used")
	}
	return origin, destination, nil
}

// validChallenge reports whether c is an S256 code challenge: 43
// base64url characters.
func validChallenge(c string) bool {
	if len(c) != 43 {
		return false
	}
	for _, r := range c {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// authorizeCheck is a validated authorization request.
type authorizeCheck struct {
	client              store.OAuthClient
	redirect            *url.URL
	origin, destination string
	scopes              []string
	resource            string
}

// checkAuthorize validates req. Every refusal is shown on the page, and
// none redirects: a request with no valid client or redirect URI must not
// send the browser anywhere, and the others are refused the same way.
func (s *Service) checkAuthorize(ctx context.Context, req AuthorizeRequest) (authorizeCheck, error) {
	bad := func(format string, args ...any) (authorizeCheck, error) {
		return authorizeCheck{}, serviceErr(KindInvalid, format, args...)
	}
	if req.Issuer == "" {
		return bad("Agent access needs the public entry's hostname.")
	}
	client, err := s.oauthClient(ctx, req.ClientID)
	var oe *OAuthError
	if errors.As(err, &oe) {
		return bad("Unknown client: the program that sent you here is not registered on this box.")
	}
	if err != nil {
		return authorizeCheck{}, fmt.Errorf("api: authorize: %w", err)
	}
	if req.RedirectURI == "" {
		return bad("The request names no redirect address.")
	}
	if err := validRedirectURI(req.RedirectURI); err != nil {
		return bad("The redirect address is not allowed: %v.", err)
	}
	if !matchRedirectURI(client.RedirectURIs, req.RedirectURI) {
		return bad("The redirect address is not one this client registered.")
	}
	u, err := url.Parse(req.RedirectURI)
	if err != nil {
		return bad("The redirect address is not allowed.")
	}
	origin, dest, err := redirectTarget(u)
	if err != nil {
		return bad("The redirect address cannot be used.")
	}
	if req.ResponseType != "code" {
		return bad("Only the authorization code flow is supported (response_type=code).")
	}
	if req.CodeChallengeMethod != "S256" || !validChallenge(req.CodeChallenge) {
		return bad("The request must use PKCE with S256 (plain is refused).")
	}
	if len(req.State) > maxStateLen {
		return bad("The request's state is too long.")
	}
	scopes, err := parseOAuthScope(req.Scope)
	if err != nil {
		return bad("The request asks for an unknown scope; the scopes are %s.", strings.Join(oauthScopes, ", "))
	}
	resource := ""
	if req.Resource != "" {
		if strings.TrimSuffix(req.Resource, "/") != req.Issuer {
			return bad("The request names another resource: access here is to %s only.", req.Issuer)
		}
		resource = req.Issuer
	}
	return authorizeCheck{client: client, redirect: u, origin: origin, destination: dest, scopes: scopes, resource: resource}, nil
}

// PendingAuthorize is the consent view of an authorization request, after
// checking it (client, redirect URI, PKCE S256, scopes, resource). A
// refusal is shown on the page and never redirects.
func (s *Service) PendingAuthorize(ctx context.Context, a Actor, req AuthorizeRequest) (ConsentView, error) {
	if err := consentPerson(a, "PendingAuthorize"); err != nil {
		return ConsentView{}, err
	}
	chk, err := s.checkAuthorize(ctx, req)
	if err != nil {
		return ConsentView{}, err
	}
	v, err := s.consentView(ctx, a, chk.client, chk.scopes)
	if err != nil {
		return ConsentView{}, err
	}
	v.Destination, v.RedirectOrigin = chk.destination, chk.origin
	return v, nil
}

// withParams is u with params added to its query.
func withParams(u *url.URL, params [][2]string) string {
	out := *u
	q := out.Query()
	for _, p := range params {
		if p[1] != "" {
			q.Set(p[0], p[1])
		}
	}
	out.RawQuery = q.Encode()
	return out.String()
}

// ConsentCode answers an authorization request with the person's consent:
// the redirect back to the client, with code, state and iss (RFC 9207)
// when approved, error=access_denied, state and iss when denied. The code
// lives codeTTL, is used once and is bound to the client, the redirect
// URI, the challenge, the organisation, the scopes and the resource; it is
// stored hashed. A request that fails its checks is refused and redirects
// nowhere. Audited as oauth.consent.approve or oauth.consent.deny.
func (s *Service) ConsentCode(ctx context.Context, a Actor, req AuthorizeRequest, c Consent) (string, error) {
	if err := consentPerson(a, "ConsentCode"); err != nil {
		return "", err
	}
	chk, err := s.checkAuthorize(ctx, req)
	if err != nil {
		return "", err
	}
	if !c.Approve {
		if err := s.st.Tx(ctx, func(tx *store.Store) error {
			return s.auditConsent(ctx, tx, a, a.Org, chk.client, "code", false, nil, 0)
		}); err != nil {
			return "", err
		}
		return withParams(chk.redirect, [][2]string{{"error", "access_denied"}, {"state", req.State}, {"iss", req.Issuer}}), nil
	}
	scopes, life, err := s.checkConsent(ctx, a, chk.scopes, c)
	if err != nil {
		return "", err
	}
	raw, err := newToken()
	if err != nil {
		return "", err
	}
	now := s.now()
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := tx.PutCode(ctx, store.OAuthCode{Hash: hashToken(raw), Kind: "code", ClientID: chk.client.ID, OrgID: c.Org,
			AccountID: a.Account, Scopes: scopes, RedirectURI: req.RedirectURI, Challenge: req.CodeChallenge,
			Resource: chk.resource, LifetimeS: life, State: "approved", ExpiresAt: now.Add(codeTTL).UTC()}); err != nil {
			return err
		}
		return s.auditConsent(ctx, tx, a, c.Org, chk.client, "code", true, scopes, life)
	})
	if err != nil {
		return "", fmt.Errorf("api: consent: %w", err)
	}
	return withParams(chk.redirect, [][2]string{{"code", raw}, {"state", req.State}, {"iss", req.Issuer}}), nil
}
