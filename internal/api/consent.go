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
	"unicode"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Consent is the person's half of agent access: the UI's /device and
// /oauth/authorize pages, on the public entry only, call these. A person
// signed in to the web UI sees who asks (the client's own name, labelled
// unverified, its id, when and from where it registered), where access
// goes, and chooses the organisation, the scopes (never wider than asked),
// the apps when the agent named any (resource app:<name>: a subset of
// those, never more) and the grant's lifetime (never past the
// organisation's maximum). The grant itself is made when the agent redeems
// the approved code.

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
	// (its id), the scopes (a subset of those asked), OnApps, the apps by name (a
	// subset of those asked; at least one when any were), the grant's
	// lifetime and whether they approve, the label the access is known by
	// (1 to 64 characters), its mode ("" is careful; this release stores
	// careful only) and its auto entries. A denial needs nothing else.
	Consent struct {
		Org         string
		Scopes      []Scope
		OnApps      []string
		Lifetime    time.Duration
		Approve     bool
		Label, Mode string
		AutoActions []string
	}
	// AuthorizeRequest is an authorization request (RFC 6749 §4.1.1 with
	// PKCE, RFC 7636) as the authorize page received it. Issuer is this
	// box's issuer, https://<public hostname>, which the UI supplies.
	// Resources are the request's resource values (RFC 8707): this box,
	// and any number of app:<name>. Label and Mode are the agent's ask
	// (sg_label, sg_mode): they only preselect.
	AuthorizeRequest struct {
		Issuer                                            string
		ResponseType, ClientID, RedirectURI, Scope, State string
		CodeChallenge, CodeChallengeMethod                string
		Resources                                         []string
		Label, Mode                                       string
	}
	// ConsentOrg is an organisation the person may grant access in, with
	// the lifetimes offered there (the longest is its maximum).
	ConsentOrg struct {
		OrgView
		Lifetimes []time.Duration
	}
	// ConsentView is what a consent page shows. RedirectOrigin is the
	// validated redirect's origin (authorize only): the one source the
	// page's form-action adds. AskedApps are the apps the agent asked for that
	// the person reaches (app.read) in one of their organisations; nil when
	// it asked for none. Label is the unverified tag; SuggestedLabel is
	// the agent's ask (sg_label), else the client's name, which the person
	// may change. Modes are the modes offered, and NeverForAgents what no
	// agent may do in any mode, as "cannot ..." lines, sorted.
	ConsentView struct {
		ClientID, ClientName, Label string
		RegisteredAt                time.Time
		RegisteredFrom              string
		Destination                 string
		RedirectOrigin              string
		Scopes                      []Scope
		AskedApps                   []string
		Orgs                        []ConsentOrg
		SuggestedLabel              string
		Modes                       []string
		PreselectAuto               bool
		NeverForAgents              []string
	}
)

var (
	errWrongUserCode = serviceErr(KindInvalid, "That code is not valid. Check the code your terminal shows: a code lasts 10 minutes and is used once.")
	errUserCodeLock  = serviceErr(KindForbidden, "Too many wrong codes. Try again in 15 minutes.")
	errCodeDecided   = serviceErr(KindConflict, "This code was already approved or denied.")
	// errConsentApp refuses an app the person cannot give access to: one
	// they do not reach and one that does not exist alike, with the same
	// text, so consent never tells which apps exist.
	errConsentApp = serviceErr(KindInvalid, "The agent asked for an app you cannot give it access to. Ask it to name only apps you can reach.")
	errLabel      = serviceErr(KindInvalid, `A label is 1 to 64 characters, such as "Claude Code on my laptop".`)
	errMode       = serviceErr(KindInvalid, "Choose Careful or Auto; Auto is offered only when your organisation allows it and you may deploy every app you chose.")
)

// maxLabelRunes caps an access's label.
const maxLabelRunes = 64

// cleanLabel is label trimmed, when it is 1 to maxLabelRunes runes with no
// control character; else errLabel.
func cleanLabel(label string) (string, error) {
	l := strings.TrimSpace(label)
	if l == "" || utf8.RuneCountInString(l) > maxLabelRunes || !utf8.ValidString(l) {
		return "", errLabel
	}
	for _, r := range l {
		if unicode.IsControl(r) {
			return "", errLabel
		}
	}
	return l, nil
}

// askedMode reports whether mode is an agent's ask a request may carry
// (sg_mode): none, careful or auto. The ask only preselects.
func askedMode(mode string) bool {
	return mode == "" || mode == store.ModeCareful || mode == store.ModeAuto
}

// consentModes are the modes a consent may store in this release.
var consentModes = []string{store.ModeCareful}

// neverForAgentsLines are what no agent may do, as the consent page says
// it: "cannot ...", sorted, each once.
func neverForAgentsLines() []string {
	var out []string
	for _, what := range neverForAgentsWhat {
		out = append(out, "cannot "+what)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// consentAppID is the id of the app called name in org when access may
// read it (app.read), else "": an unknown app and one outside access
// answer alike.
func (s *Service) consentAppID(ctx context.Context, access authz.Principal, org, name string) (string, error) {
	id, err := s.st.AppIDByName(ctx, org, name)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("api: consent: %w", err)
	}
	if !authorizer.Can(ctx, authz.Request{Principal: access, Permission: authz.AppRead, Org: org, App: id}).Allow {
		return "", nil
	}
	return id, nil
}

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

// consentView is the view of client asking scopes and apps, for a: the
// person's organisations (milestone 3 will keep only those whose sign-in
// rule their sign-in meets; today every membership), and of the apps
// asked those the person reaches in one of them. When apps were asked and
// the person reaches none, the request is refused (errConsentApp).
func (s *Service) consentView(ctx context.Context, a Actor, client store.OAuthClient, scopes, apps []string, label string) (ConsentView, error) {
	v := ConsentView{ClientID: client.ID, ClientName: client.Name, Label: UnverifiedLabel, RegisteredAt: client.CreatedAt,
		RegisteredFrom: client.CreatedAddr, Destination: "the terminal or program that shows this code",
		SuggestedLabel: label, Modes: slices.Clone(consentModes), NeverForAgents: neverForAgentsLines()}
	if v.SuggestedLabel == "" {
		v.SuggestedLabel = client.Name
	}
	if l, err := cleanLabel(v.SuggestedLabel); err == nil {
		v.SuggestedLabel = l
	} else {
		v.SuggestedLabel = "" // a client name no label may be: the person types one
	}
	for _, sc := range scopes {
		v.Scopes = append(v.Scopes, Scope(sc))
	}
	orgs, err := s.accountOrgs(ctx, a.Account)
	if err != nil {
		return ConsentView{}, fmt.Errorf("api: consent: %w", err)
	}
	reached := map[string]bool{}
	for _, o := range orgs {
		max, err := s.maxGrant(ctx, o.ID)
		if err != nil {
			return ConsentView{}, fmt.Errorf("api: consent: %w", err)
		}
		v.Orgs = append(v.Orgs, ConsentOrg{OrgView: o, Lifetimes: lifetimesUnder(max)})
		if len(apps) == 0 {
			continue
		}
		access, err := s.loadAccess(ctx, o.ID, a.Account)
		if errors.Is(err, errNotMember) {
			continue
		}
		if err != nil {
			return ConsentView{}, fmt.Errorf("api: consent: %w", err)
		}
		for _, name := range apps {
			id, err := s.consentAppID(ctx, access, o.ID, name)
			if err != nil {
				return ConsentView{}, err
			}
			if id != "" {
				reached[name] = true
			}
		}
	}
	if len(apps) > 0 {
		v.AskedApps = []string{}
		for _, name := range apps {
			if reached[name] {
				v.AskedApps = append(v.AskedApps, name)
			}
		}
		if len(v.AskedApps) == 0 {
			return ConsentView{}, errConsentApp
		}
	}
	return v, nil
}

// consented is what checkConsent found a consent gives: the scopes, the
// apps by id (nil: every app, when none were asked for) and by name, and
// the lifetime in seconds, the label and the mode.
type consented struct {
	scopes           []string
	appIDs, appNames []string
	lifetimeS        int64
	label, mode      string
}

// checkConsent checks a's approval c of a request for asked scopes and
// askedApps: a member of c.Org, scopes a non-empty subset of asked, apps a
// non-empty subset of askedApps when any were asked (none otherwise), each
// an app a reaches in c.Org (one it does not, and one that does not exist,
// are refused alike: errConsentApp), scopes a's access there allows
// (every permission a scope needs, at organisation scope, or on each app
// when it is limited to apps), and a lifetime offered there.
func (s *Service) checkConsent(ctx context.Context, a Actor, asked, askedApps []string, c Consent) (consented, error) {
	var out consented
	if c.Org == "" {
		return out, serviceErr(KindInvalid, "Choose an organisation.")
	}
	access, err := s.loadAccess(ctx, c.Org, a.Account)
	if errors.Is(err, errNotMember) {
		return out, serviceErr(KindForbidden, "forbidden: you are not a member of that organisation")
	}
	if err != nil {
		return out, fmt.Errorf("api: consent: %w", err)
	}
	if len(c.Scopes) == 0 {
		return out, serviceErr(KindInvalid, "Choose at least one scope.")
	}
	if len(askedApps) > 0 && len(c.OnApps) == 0 {
		return out, serviceErr(KindInvalid, "Choose at least one app.")
	}
	for _, name := range c.OnApps {
		if !slices.Contains(askedApps, name) {
			return out, serviceErr(KindInvalid, "The agent did not ask for app %q: a consent may narrow what it asked for, never widen it.", name)
		}
		if slices.Contains(out.appNames, name) {
			continue
		}
		id, err := s.consentAppID(ctx, access, c.Org, name)
		if err != nil {
			return out, err
		}
		if id == "" {
			return out, errConsentApp
		}
		out.appIDs, out.appNames = append(out.appIDs, id), append(out.appNames, name)
	}
	askedPerms := authz.ScopeSet(asked, false)
	for _, sc := range c.Scopes {
		// Narrower: a scope asked, or one whose permissions the asked
		// scopes cover (read under deploy). Never one that carries none.
		p := authz.ScopeSet([]string{string(sc)}, false)
		if !slices.Contains(oauthScopes, string(sc)) || p == 0 || !slices.Contains(asked, string(sc)) && !askedPerms.Covers(p) {
			return out, serviceErr(KindInvalid, "The agent did not ask for %q: a consent may narrow what it asked for, never widen it.", string(sc))
		}
		if !holdsAllOn(ctx, access, c.Org, scopeNeeds(sc), out.appIDs) {
			return out, serviceErr(KindInvalid, "Your access does not allow the %s scope.", sc)
		}
		if !slices.Contains(out.scopes, string(sc)) {
			out.scopes = append(out.scopes, string(sc))
		}
	}
	max, err := s.maxGrant(ctx, c.Org)
	if err != nil {
		return out, fmt.Errorf("api: consent: %w", err)
	}
	if !slices.Contains(lifetimesUnder(max), c.Lifetime) {
		return out, serviceErr(KindInvalid, "Access lasts 8 hours, 24 hours, 7 days or this organisation's maximum of %d days, never more.",
			int(max/(24*time.Hour)))
	}
	out.lifetimeS = int64(c.Lifetime / time.Second)
	// Checked last, so an app's refusal is the same whatever the label.
	if out.label, err = cleanLabel(c.Label); err != nil {
		return out, err
	}
	mode := c.Mode
	if mode == "" {
		mode = store.ModeCareful
	}
	if !slices.Contains(consentModes, mode) || len(c.AutoActions) > 0 {
		return out, errMode
	}
	out.mode = mode
	return out, nil
}

// auditConsent records a's consent (approved or denied) to client, in
// org, inside tx: the client, the flow, and for an approval the scopes,
// the apps (when limited to apps) and the lifetime. Never a code.
func (s *Service) auditConsent(ctx context.Context, tx *store.Store, a Actor, org string, client store.OAuthClient, kind string,
	approved bool, c consented) error {
	action, data := "oauth.consent.deny", map[string]any{"client_id": client.ID, "client_name": client.Name, "kind": kind}
	if approved {
		action = "oauth.consent.approve"
		data["scopes"], data["lifetime_s"] = c.scopes, c.lifetimeS
		data["label"], data["mode"] = c.label, c.mode
		if c.appIDs != nil {
			data["apps"] = c.appNames
		}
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
	return s.consentView(ctx, a, client, c.Scopes, resourceApps(c.Resource), c.Label)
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
			return s.auditConsent(ctx, tx, a, a.Org, client, "device", false, consented{})
		})
	}
	got, err := s.checkConsent(ctx, a, code.Scopes, resourceApps(code.Resource), c)
	if err != nil {
		return err
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := tx.ApproveCode(ctx, code.Hash, c.Org, a.Account, got.scopes, got.appIDs, got.lifetimeS, got.label, got.mode, nil); err != nil {
			return err
		}
		return s.auditConsent(ctx, tx, a, c.Org, client, "device", true, got)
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
	resource            string   // boundResource: what the code binds
	apps                []string // the app names asked for
	label               string   // the agent's ask (sg_label), trimmed; "" for none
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
	iss, apps, why := parseResources(req.Issuer, req.Resources)
	if why != "" {
		return bad("The request names another resource: access here is to %s, or its apps (app:<name>), only.", req.Issuer)
	}
	label := ""
	if req.Label != "" {
		if label, err = cleanLabel(req.Label); err != nil {
			return bad("The request's sg_label is refused: a label is 1 to 64 characters, with no control character.")
		}
	}
	if !askedMode(req.Mode) {
		return bad("The request's sg_mode is unknown; it is careful or auto.")
	}
	return authorizeCheck{client: client, redirect: u, origin: origin, destination: dest, scopes: scopes,
		resource: boundResource(iss, apps), apps: apps, label: label}, nil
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
	v, err := s.consentView(ctx, a, chk.client, chk.scopes, chk.apps, chk.label)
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
// URI, the challenge, the organisation, the scopes, the resource and the
// apps consented to (the grant's: every app when none were asked for); it is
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
			return s.auditConsent(ctx, tx, a, a.Org, chk.client, "code", false, consented{})
		}); err != nil {
			return "", err
		}
		return withParams(chk.redirect, [][2]string{{"error", "access_denied"}, {"state", req.State}, {"iss", req.Issuer}}), nil
	}
	got, err := s.checkConsent(ctx, a, chk.scopes, chk.apps, c)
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
			AccountID: a.Account, Scopes: got.scopes, RedirectURI: req.RedirectURI, Challenge: req.CodeChallenge,
			Resource: chk.resource, Apps: got.appIDs, LifetimeS: got.lifetimeS, State: "approved", ExpiresAt: now.Add(codeTTL).UTC(),
			Label: got.label, Mode: got.mode}); err != nil {
			return err
		}
		return s.auditConsent(ctx, tx, a, c.Org, chk.client, "code", true, got)
	})
	if err != nil {
		return "", fmt.Errorf("api: consent: %w", err)
	}
	return withParams(chk.redirect, [][2]string{{"code", raw}, {"state", req.State}, {"iss", req.Issuer}}), nil
}
