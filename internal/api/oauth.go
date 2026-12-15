package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// SheerGlass is a small OAuth 2.1 authorization server on its public entry,
// so that an AI agent can ask a person for access (docs/agents.md). The
// issuer is https://<public.hostname>. Clients are public (no secrets),
// PKCE is S256 only, codes and device codes are single use and stored
// hashed, access tokens (sga_) last an hour and refresh tokens (sgr_)
// rotate. Consent itself is the UI's (the device and authorize pages).

const (
	// cliClientID is the first-party CLI's client (migration 0018).
	cliClientID = "sheerglass-cli"
	// grantDeviceCode is RFC 8628's grant type.
	grantDeviceCode = "urn:ietf:params:oauth:grant-type:device_code"
	// codeTTL is how long an authorisation code lives.
	codeTTL = 60 * time.Second
	// deviceTTL is how long a device code lives, and pollInterval how often
	// it may be polled (faster is slow_down).
	deviceTTL    = 10 * time.Minute
	pollInterval = 5 * time.Second
	// accessTTL is an access token's life (never past its grant's end).
	accessTTL = time.Hour
	// staleClientAge is when a client that never got a grant is deleted.
	staleClientAge = 24 * time.Hour
	// codeKeep is how long a code is kept past its expiry: a used code is
	// kept so that its reuse is seen (and revokes what it issued).
	codeKeep = time.Hour
	// registrationsPerHour is how many clients one address may register an
	// hour; maxUngrantedClients is how many clients with no grant the box
	// keeps before registration is refused for everyone.
	registrationsPerHour = 10
	maxUngrantedClients  = 1000
	// devicesPerHour is how many device authorisations one address may
	// start an hour; maxPendingDeviceCodes how many may wait for a person
	// at once, box-wide (the CLI's client id is public: anyone may ask).
	devicesPerHour        = 30
	maxPendingDeviceCodes = 1000
	// userCodeAlphabet is a device flow user code's letters: consonants
	// only, so a code spells no word, and none easily misread.
	userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
	userCodeLen      = 8
	// maxClientNameLen is a client name's length in characters.
	maxClientNameLen = 64
	// maxOAuthBody caps an OAuth request body.
	maxOAuthBody = 64 << 10
	// agentTokenPrefix and refreshTokenPrefix mark the two token kinds.
	agentTokenPrefix   = "sga_"
	refreshTokenPrefix = "sgr_"
)

// oauthScopes are the scopes an agent may ask for, in the order
// discovery lists them.
var oauthScopes = []string{string(ScopeRead), string(ScopeDeploy), string(ScopeWrite), string(ScopeSecrets), string(ScopeAdmin)}

// oauthPublicOnlyHint is the private listener's answer to an OAuth path.
const oauthPublicOnlyHint = "agent access (OAuth) is served on the public entry only: use https://<public hostname>"

// OAuthError is an OAuth protocol refusal (RFC 6749 §5.2): its code, a
// description and the HTTP status. The description never carries a code,
// token or verifier.
type OAuthError struct {
	Status      int
	Code        string
	Description string
	// RetryAfter, when set, is sent as Retry-After (seconds).
	RetryAfter int
}

func (e *OAuthError) Error() string { return "oauth: " + e.Code + ": " + e.Description }

func oauthErr(status int, code, desc string) *OAuthError {
	return &OAuthError{Status: status, Code: code, Description: desc}
}

func invalidGrant(desc string) *OAuthError {
	return oauthErr(http.StatusBadRequest, "invalid_grant", desc)
}

var errUnknownClient = oauthErr(http.StatusUnauthorized, "invalid_client", "unknown client")

type (
	// ClientRegistration is an RFC 7591 registration request. Only public
	// clients register: a secret, keys or a software statement is refused.
	// logo_uri and client_uri are accepted and never fetched (nor stored).
	ClientRegistration struct {
		ClientName              string          `json:"client_name"`
		RedirectURIs            []string        `json:"redirect_uris"`
		TokenEndpointAuthMethod string          `json:"token_endpoint_auth_method"`
		GrantTypes              []string        `json:"grant_types"`
		ResponseTypes           []string        `json:"response_types"`
		ClientSecret            string          `json:"client_secret"`
		JWKS                    json.RawMessage `json:"jwks"`
		JWKSURI                 string          `json:"jwks_uri"`
		SoftwareStatement       string          `json:"software_statement"`
	}
	// OAuthClientInfo is a registration's answer (RFC 7591 §3.2.1).
	OAuthClientInfo struct {
		ClientID                string   `json:"client_id"`
		ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		GrantTypes              []string `json:"grant_types"`
		ResponseTypes           []string `json:"response_types"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	}
	// DeviceStart is a device authorisation's answer (RFC 8628 §3.2),
	// without the verification URI, which the handler adds. UserCode is
	// shown XXXX-XXXX.
	DeviceStart struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
		ExpiresIn  int    `json:"expires_in"`
		Interval   int    `json:"interval"`
	}
	// CodeExchange is an authorization_code token request.
	CodeExchange struct {
		ClientID, Code, Verifier, RedirectURI, Resource string
	}
	// OAuthTokens is a token endpoint's answer (RFC 6749 §5.1).
	OAuthTokens struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
		Scope        string `json:"scope"`
		// Mode is the access's mode (sg_mode): careful or auto.
		Mode string `json:"sg_mode"`
	}
)

// newOAuthID is a random id for a client or a grant: not a secret.
func newOAuthID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("api: random id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// newUserCode draws userCodeLen letters of userCodeAlphabet, uniformly.
func newUserCode() (string, error) {
	const n = len(userCodeAlphabet)
	out := make([]byte, 0, userCodeLen)
	b := make([]byte, 16)
	for len(out) < userCodeLen {
		if _, err := rand.Read(b); err != nil {
			return "", fmt.Errorf("api: user code: %w", err)
		}
		for _, c := range b {
			if int(c) < 256-256%n && len(out) < userCodeLen {
				out = append(out, userCodeAlphabet[int(c)%n])
			}
		}
	}
	return string(out), nil
}

// normalizeUserCode is a user code as typed, without its dash or spaces,
// in capitals.
func normalizeUserCode(s string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(s))
}

// userCodeHash is the stored form of a user code, however it was typed.
func userCodeHash(s string) string { return hashToken(normalizeUserCode(s)) }

// pkceS256 is the S256 challenge of a verifier (RFC 7636 §4.2).
func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// validVerifier reports whether v is an RFC 7636 code verifier: 43 to 128
// unreserved characters.
func validVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for _, r := range v {
		ok := r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~", r)
		if !ok {
			return false
		}
	}
	return true
}

// parseOAuthScope parses a space-separated scope parameter: none asked is
// read; an unknown scope is invalid_scope.
func parseOAuthScope(s string) ([]string, error) {
	var out []string
	for _, f := range strings.Fields(s) {
		if !slices.Contains(oauthScopes, f) {
			return nil, oauthErr(http.StatusBadRequest, "invalid_scope", "unknown scope; the scopes are "+strings.Join(oauthScopes, ", "))
		}
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		out = []string{string(ScopeRead)}
	}
	return out, nil
}

// checkClientName refuses a name that is empty, longer than
// maxClientNameLen characters, not printable (control, format and bidi
// characters), or that names SheerGlass.
func checkClientName(name string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("client_name is required")
	}
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxClientNameLen {
		return fmt.Errorf("client_name must be at most %d characters", maxClientNameLen)
	}
	for _, r := range name {
		if !unicode.IsPrint(r) || unicode.Is(unicode.Bidi_Control, r) || unicode.Is(unicode.Cf, r) {
			return errors.New("client_name may carry only printable characters")
		}
	}
	if strings.Contains(strings.ToLower(name), "sheerglass") {
		return errors.New("client_name may not name SheerGlass")
	}
	return nil
}

// checkRegistration validates req and fills its defaults.
func checkRegistration(req *ClientRegistration) error {
	switch {
	case req.ClientSecret != "":
		return errors.New("only public clients register: no client_secret")
	case len(req.JWKS) > 0 && string(req.JWKS) != "null", req.JWKSURI != "":
		return errors.New("only public clients register: no jwks or jwks_uri")
	case req.SoftwareStatement != "":
		return errors.New("software statements are not accepted")
	case req.TokenEndpointAuthMethod != "" && req.TokenEndpointAuthMethod != "none":
		return errors.New("token_endpoint_auth_method must be none: only public clients register")
	}
	if err := checkClientName(req.ClientName); err != nil {
		return err
	}
	if len(req.GrantTypes) == 0 {
		req.GrantTypes = []string{"authorization_code"}
	}
	for _, g := range req.GrantTypes {
		if g != "authorization_code" && g != "refresh_token" && g != grantDeviceCode {
			return errors.New("grant_types may name authorization_code, refresh_token and " + grantDeviceCode + " only")
		}
	}
	if len(req.ResponseTypes) == 0 {
		req.ResponseTypes = []string{"code"}
	}
	for _, rt := range req.ResponseTypes {
		if rt != "code" {
			return errors.New("response_types may name code only")
		}
	}
	if len(req.RedirectURIs) > 10 {
		return errors.New("at most 10 redirect_uris")
	}
	for _, u := range req.RedirectURIs {
		if err := validRedirectURI(u); err != nil {
			return err
		}
	}
	if slices.Contains(req.GrantTypes, "authorization_code") && len(req.RedirectURIs) == 0 {
		return errors.New("the authorization_code grant needs at least one redirect_uri")
	}
	req.TokenEndpointAuthMethod = "none"
	return nil
}

// RegisterClient registers a public OAuth client (RFC 7591) from addr.
// Ten registrations an hour per address succeed, and none while
// maxUngrantedClients clients have no grant. The client name is the
// client's own, unverified. Audited oauth.client.register in the platform
// log. A refusal is an *OAuthError.
func (s *Service) RegisterClient(ctx context.Context, addr string, req ClientRegistration) (OAuthClientInfo, error) {
	if err := checkRegistration(&req); err != nil {
		return OAuthClientInfo{}, oauthErr(http.StatusBadRequest, "invalid_client_metadata", err.Error())
	}
	now := s.now()
	key := "reg:" + limitAddr(ctx, addr)
	n, err := s.st.ReserveLoginAttempt(ctx, key, now, time.Hour, registrationsPerHour)
	if err != nil {
		return OAuthClientInfo{}, fmt.Errorf("api: register client: %w", err)
	}
	if n > registrationsPerHour {
		e := oauthErr(http.StatusTooManyRequests, "invalid_request", "too many registrations from this address; try again in an hour")
		e.RetryAfter = int(time.Hour / time.Second)
		return OAuthClientInfo{}, e
	}
	release := func() {
		if err := s.st.ReleaseLoginAttempt(ctx, key); err != nil {
			log.Printf("sheerglassd: oauth: release registration count: %v", err)
		}
	}
	if c, err := s.st.CountUngrantedClients(ctx); err != nil || c >= maxUngrantedClients {
		release()
		if err != nil {
			return OAuthClientInfo{}, fmt.Errorf("api: register client: %w", err)
		}
		return OAuthClientInfo{}, oauthErr(http.StatusServiceUnavailable, "temporarily_unavailable",
			"too many clients are waiting for a person's approval; try again later")
	}
	id, err := newOAuthID()
	if err != nil {
		release()
		return OAuthClientInfo{}, err
	}
	c := store.OAuthClient{ID: id, Name: req.ClientName, RedirectURIs: req.RedirectURIs, CreatedAt: now.UTC(), CreatedAddr: addr}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := tx.PutOAuthClient(ctx, c); err != nil {
			return err
		}
		_, err := s.log.In(tx).Append(audit.WithSource(ctx, SourceOAuth), audit.Entry{OrgID: platformOrg, Actor: actorAnonymous,
			Action: "oauth.client.register", Target: id,
			Data: map[string]any{"client_name": req.ClientName, "addr": addr, "redirect_uris": req.RedirectURIs}})
		return err
	})
	if err != nil {
		release()
		return OAuthClientInfo{}, fmt.Errorf("api: register client: %w", err)
	}
	uris := req.RedirectURIs
	if uris == nil {
		uris = []string{}
	}
	return OAuthClientInfo{ClientID: id, ClientIDIssuedAt: now.Unix(), ClientName: req.ClientName, RedirectURIs: uris,
		GrantTypes: req.GrantTypes, ResponseTypes: req.ResponseTypes, TokenEndpointAuthMethod: "none"}, nil
}

// oauthClient is a registered client; errUnknownClient if there is none.
func (s *Service) oauthClient(ctx context.Context, id string) (store.OAuthClient, error) {
	if id == "" || id == pastedTokenClient {
		// The pasted-token client is first-party and speaks no OAuth: its
		// accesses come from ConsentToken alone, with no refresh token.
		return store.OAuthClient{}, errUnknownClient
	}
	c, err := s.st.OAuthClient(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return store.OAuthClient{}, errUnknownClient
	}
	return c, err
}

// StartDevice starts a device authorisation (RFC 8628) for client with
// the scopes asked (none is read) and the resource (boundResource of the
// checked values: this box, the apps asked for, or ""). The apps are shown
// to the person, who may untick them, never add one. The device code and
// user code are returned only here; both are stored hashed. Each request writes a row, and the CLI's client
// id is public: devicesPerHour succeed per address (from addr) an hour,
// and none while maxPendingDeviceCodes codes wait for a person. label and
// mode are the agent's ask (sg_label, sg_mode), kept on the code: they
// only preselect the consent page.
func (s *Service) StartDevice(ctx context.Context, addr, clientID, scope, resource, label, mode string) (DeviceStart, error) {
	if _, err := s.oauthClient(ctx, clientID); err != nil {
		return DeviceStart{}, err
	}
	if label != "" {
		l, err := cleanLabel(label)
		if err != nil {
			return DeviceStart{}, oauthErr(http.StatusBadRequest, "invalid_request", "sg_label is 1 to 64 characters, with no control character")
		}
		label = l
	}
	if !askedMode(mode) {
		return DeviceStart{}, oauthErr(http.StatusBadRequest, "invalid_request", "sg_mode is careful or auto")
	}
	scopes, err := parseOAuthScope(scope)
	if err != nil {
		return DeviceStart{}, err
	}
	now := s.now()
	key := "dev:" + limitAddr(ctx, addr)
	n, err := s.st.ReserveLoginAttempt(ctx, key, now, time.Hour, devicesPerHour)
	if err != nil {
		return DeviceStart{}, fmt.Errorf("api: device authorization: %w", err)
	}
	if n > devicesPerHour {
		e := oauthErr(http.StatusTooManyRequests, "temporarily_unavailable", "too many device authorizations from this address; try again in an hour")
		e.RetryAfter = int(time.Hour / time.Second)
		return DeviceStart{}, e
	}
	ok := false
	defer func() {
		if !ok { // only a code handed out counts against the address
			if err := s.st.ReleaseLoginAttempt(ctx, key); err != nil {
				log.Printf("sheerglassd: oauth: release device count: %v", err)
			}
		}
	}()
	waiting, err := s.st.CountPendingDeviceCodes(ctx, now)
	if err != nil {
		return DeviceStart{}, fmt.Errorf("api: device authorization: %w", err)
	}
	if waiting >= maxPendingDeviceCodes {
		e := oauthErr(http.StatusBadRequest, "temporarily_unavailable", "too many device codes are waiting for a person; try again later")
		e.RetryAfter = int(deviceTTL / time.Second)
		return DeviceStart{}, e
	}
	device, err := newToken()
	if err != nil {
		return DeviceStart{}, err
	}
	for range 5 { // a user code already taken: draw again
		user, err := newUserCode()
		if err != nil {
			return DeviceStart{}, err
		}
		err = s.st.PutCode(ctx, store.OAuthCode{Hash: hashToken(device), Kind: "device", UserCodeHash: userCodeHash(user),
			ClientID: clientID, Scopes: scopes, Resource: resource, State: "pending", ExpiresAt: now.Add(deviceTTL).UTC(),
			Label: label, Mode: mode})
		if errors.Is(err, store.ErrExists) {
			continue
		}
		if err != nil {
			return DeviceStart{}, fmt.Errorf("api: device authorization: %w", err)
		}
		ok = true
		return DeviceStart{DeviceCode: device, UserCode: user[:4] + "-" + user[4:],
			ExpiresIn: int(deviceTTL / time.Second), Interval: int(pollInterval / time.Second)}, nil
	}
	return DeviceStart{}, errors.New("api: device authorization: no free user code")
}

// agentCtx is ctx for an audit entry about grant g: source oauth,
// attributed to its client and grant (audit.WithAgent), and the person's
// name as the actor.
func (s *Service) agentCtx(ctx context.Context, g store.AgentGrant) (context.Context, string, error) {
	c, err := s.st.OAuthClient(ctx, g.ClientID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, "", err
	}
	actor := g.AccountID
	acc, err := s.st.Account(ctx, g.AccountID)
	switch {
	case err == nil:
		actor = acc.Name
	case !errors.Is(err, store.ErrNotFound):
		return nil, "", err
	}
	return audit.WithAgent(audit.WithSource(ctx, SourceOAuth), g.ClientID, c.Name, g.ID, g.Label, g.Mode), actor, nil
}

// endGrant deletes grant id with everything it issued and audits action
// (oauth.code_reuse, oauth.refresh_reuse, oauth.revoke) in its org. A
// grant that is already gone is nothing to end.
func (s *Service) endGrant(ctx context.Context, id, action string, data map[string]any) error {
	if id == "" {
		return nil
	}
	g, err := s.st.Grant(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	actx, actor, err := s.agentCtx(ctx, g)
	if err != nil {
		return err
	}
	return s.st.Tx(ctx, func(tx *store.Store) error {
		if err := s.systemScope(g.OrgID).In(tx).DeleteGrant(ctx, g.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		_, err := s.log.In(tx).Append(actx, audit.Entry{OrgID: g.OrgID, Actor: actor, Action: action, Target: g.ID, Data: data})
		return err
	})
}

// codeReused handles a code presented again after its first use: the
// grant it issued ends (oauth.code_reuse), or, when it issued none, the
// reuse is recorded.
func (s *Service) codeReused(ctx context.Context, c store.OAuthCode) error {
	if c.GrantID != "" {
		if _, err := s.st.Grant(ctx, c.GrantID); err == nil {
			return s.endGrant(ctx, c.GrantID, "oauth.code_reuse", map[string]any{"kind": c.Kind})
		}
	}
	org := c.OrgID
	if org == "" {
		org = platformOrg
	}
	_, err := s.log.Append(audit.WithSource(ctx, SourceOAuth), audit.Entry{OrgID: org, Actor: actorAnonymous, Action: "oauth.code_reuse",
		Target: c.ClientID, Data: map[string]any{"kind": c.Kind, "client_id": c.ClientID}})
	return err
}

// issueTokens stores a new access token for grant g (and, with refresh, a
// new refresh token) in tx and returns them. The access token lives
// accessTTL, never past the grant.
func (s *Service) issueTokens(ctx context.Context, tx *store.Store, g store.AgentGrant, refresh string, now time.Time) (OAuthTokens, error) {
	access, err := newToken()
	if err != nil {
		return OAuthTokens{}, err
	}
	access = agentTokenPrefix + access
	exp := now.Add(accessTTL)
	if g.ExpiresAt.Before(exp) {
		exp = g.ExpiresAt
	}
	if !exp.After(now) {
		return OAuthTokens{}, invalidGrant("the grant has ended")
	}
	if _, err := s.systemScope(g.OrgID).In(tx).PutAPIToken(ctx, store.APIToken{Hash: hashToken(access), OrgID: g.OrgID, AccountID: g.AccountID, Kind: kindAgent,
		Name: "agent:" + g.ClientID, Scopes: g.Scopes, GrantID: g.ID, ExpiresAt: exp.UTC(), CreatedBy: g.AccountID, CreatedAt: now.UTC()}); err != nil {
		return OAuthTokens{}, err
	}
	if refresh == "" {
		tok, err := newToken()
		if err != nil {
			return OAuthTokens{}, err
		}
		refresh = refreshTokenPrefix + tok
		if err := tx.PutRefresh(ctx, hashToken(refresh), g.ID); err != nil {
			return OAuthTokens{}, err
		}
	}
	return OAuthTokens{AccessToken: access, TokenType: "Bearer", ExpiresIn: int(exp.Sub(now).Round(time.Second) / time.Second),
		RefreshToken: refresh, Scope: strings.Join(g.Scopes, " "), Mode: grantModeOf(g.Mode)}, nil
}

// replaceAndPutGrant stores g in tx after ending the live access of the
// same client, person, organisation and label (Call 16): its scopes and
// tokens end with it, audited as oauth.grant_replaced (in actx, as
// actor). Another label is another agent, and stays.
func (s *Service) replaceAndPutGrant(ctx context.Context, tx *store.Store, actx context.Context, actor string, g store.AgentGrant, now time.Time) error {
	own := s.systemScope(g.OrgID).In(tx)
	old, err := own.Grants(ctx, g.AccountID)
	if err != nil {
		return err
	}
	for _, o := range old {
		if o.ClientID != g.ClientID || o.Label != g.Label || !o.ExpiresAt.After(now) {
			continue
		}
		if err := own.DeleteGrant(ctx, o.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if _, err := s.log.In(tx).Append(actx, audit.Entry{OrgID: g.OrgID, Actor: actor, Action: "oauth.grant_replaced", Target: g.ID,
			Data: map[string]any{"old_grant": o.ID, "new_grant": g.ID}}); err != nil {
			return err
		}
	}
	return own.PutGrant(ctx, g)
}

// grantFromCode makes the grant an approved (and just used) code stands
// for, records it on the code, issues its first tokens and audits
// oauth.grant.issue: all in one transaction.
func (s *Service) grantFromCode(ctx context.Context, c store.OAuthCode, now time.Time) (OAuthTokens, error) {
	if c.LifetimeS <= 0 || c.OrgID == "" || c.AccountID == "" {
		return OAuthTokens{}, invalidGrant("the code was not approved")
	}
	if resourceApps(c.Resource) != nil && c.Apps == nil {
		// Apps were asked for but none consented to: never every app.
		return OAuthTokens{}, invalidGrant("the code was not approved")
	}
	id, err := newOAuthID()
	if err != nil {
		return OAuthTokens{}, err
	}
	// The grant's apps are those consented to (ids; nil when none were
	// asked for: every app the person reaches).
	// The access carries the label and mode the person consented to. A
	// code with no label (approved before labels) is labelled with its
	// client's name (a client row that is gone: its id).
	label := c.Label
	if label == "" {
		label = c.ClientID
		if cl, err := s.st.OAuthClient(ctx, c.ClientID); err == nil {
			label = cl.Name
		} else if !errors.Is(err, store.ErrNotFound) {
			return OAuthTokens{}, err
		}
	}
	auto := c.AutoActions
	if auto == nil {
		auto = []string{}
	}
	g := store.AgentGrant{ID: id, OrgID: c.OrgID, AccountID: c.AccountID, ClientID: c.ClientID, Scopes: c.Scopes, Apps: c.Apps,
		CreatedAt: now.UTC(), ExpiresAt: now.Add(time.Duration(c.LifetimeS) * time.Second).UTC(),
		Label: label, Mode: grantModeOf(c.Mode), AutoActions: auto}
	actx, actor, err := s.agentCtx(ctx, g)
	if err != nil {
		return OAuthTokens{}, err
	}
	var res OAuthTokens
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := s.replaceAndPutGrant(ctx, tx, actx, actor, g, now); err != nil {
			return err
		}
		if err := tx.SetCodeState(ctx, c.Hash, "approved", g.ID); err != nil {
			return err
		}
		if res, err = s.issueTokens(ctx, tx, g, "", now); err != nil {
			return err
		}
		data := map[string]any{"kind": c.Kind, "scopes": g.Scopes, "expires_at": g.ExpiresAt.Format(time.RFC3339)}
		if g.Apps != nil {
			// The names as the consent and token entries record them, and
			// the ids the grant holds.
			names, err := s.systemScope(g.OrgID).In(tx).Apps(ctx)
			if err != nil {
				return err
			}
			byID := map[string]string{}
			for _, a := range names {
				byID[a.ID] = a.Name
			}
			apps := []string{}
			for _, id := range g.Apps {
				n := byID[id]
				if n == "" {
					n = id // an app gone since the consent: its id, never an empty name
				}
				apps = append(apps, n)
			}
			data["apps"], data["app_ids"] = apps, g.Apps
		}
		_, err = s.log.In(tx).Append(actx, audit.Entry{OrgID: g.OrgID, Actor: actor, Action: "oauth.grant.issue", Target: g.ID, Data: data})
		return err
	})
	return res, err
}

// ExchangeCode redeems an authorisation code (RFC 6749 §4.1.3 with PKCE):
// the code is used once, whatever the outcome. It must be the client's,
// approved, unexpired, for the same redirect URI, with the S256 verifier
// of its challenge, and name the same resource it was bound to (the same
// apps too; one that named none may name none). A code used before ends
// the grant it issued.
func (s *Service) ExchangeCode(ctx context.Context, req CodeExchange) (OAuthTokens, error) {
	if _, err := s.oauthClient(ctx, req.ClientID); err != nil {
		return OAuthTokens{}, err
	}
	if req.Code == "" {
		return OAuthTokens{}, oauthErr(http.StatusBadRequest, "invalid_request", "code is required")
	}
	now := s.now()
	h := hashToken(req.Code)
	// Only an authorisation code is used here: a device code sent as one
	// is refused and left as it was.
	if peek, err := s.st.CodeByHash(ctx, h); errors.Is(err, store.ErrNotFound) || err == nil && peek.Kind != "code" {
		return OAuthTokens{}, invalidGrant("unknown or used code")
	} else if err != nil {
		return OAuthTokens{}, fmt.Errorf("api: exchange code: %w", err)
	}
	c, first, err := s.st.UseCode(ctx, h)
	if err != nil {
		return OAuthTokens{}, fmt.Errorf("api: exchange code: %w", err)
	}
	if !first {
		if c.Hash != "" && c.Kind == "code" {
			if err := s.codeReused(ctx, c); err != nil {
				return OAuthTokens{}, err
			}
		}
		return OAuthTokens{}, invalidGrant("unknown or used code")
	}
	switch {
	case c.Kind != "code" || c.State != "approved":
		return OAuthTokens{}, invalidGrant("unknown or used code")
	case !now.Before(c.ExpiresAt):
		return OAuthTokens{}, invalidGrant("the code has expired")
	case c.ClientID != req.ClientID:
		return OAuthTokens{}, invalidGrant("the code was issued to another client")
	case c.RedirectURI != req.RedirectURI:
		return OAuthTokens{}, invalidGrant("redirect_uri differs from the authorization request's")
	case c.Challenge == "" || !validVerifier(req.Verifier) ||
		subtle.ConstantTimeCompare([]byte(pkceS256(req.Verifier)), []byte(c.Challenge)) != 1:
		return OAuthTokens{}, invalidGrant("code_verifier does not match the code challenge (S256)")
	case c.Resource != "" && req.Resource != c.Resource,
		c.Resource == "" && resourceApps(req.Resource) != nil: // apps the request did not name
		return OAuthTokens{}, invalidGrant("resource differs from the authorization request's")
	}
	return s.grantFromCode(ctx, c, now)
}

// PollDevice answers a device code poll (RFC 8628 §3.4–3.5):
// authorization_pending, slow_down (polled within pollInterval),
// access_denied, expired_token, or the tokens once the person approved.
// The code is used once; polled again after, it ends the grant it issued.
func (s *Service) PollDevice(ctx context.Context, clientID, deviceCode string) (OAuthTokens, error) {
	if _, err := s.oauthClient(ctx, clientID); err != nil {
		return OAuthTokens{}, err
	}
	if deviceCode == "" {
		return OAuthTokens{}, oauthErr(http.StatusBadRequest, "invalid_request", "device_code is required")
	}
	now := s.now()
	h := hashToken(deviceCode)
	c, err := s.st.CodeByHash(ctx, h)
	if errors.Is(err, store.ErrNotFound) {
		return OAuthTokens{}, invalidGrant("unknown device code")
	}
	if err != nil {
		return OAuthTokens{}, fmt.Errorf("api: poll device: %w", err)
	}
	if c.Kind != "device" || c.ClientID != clientID {
		return OAuthTokens{}, invalidGrant("unknown device code")
	}
	if c.Used {
		if err := s.codeReused(ctx, c); err != nil {
			return OAuthTokens{}, err
		}
		return OAuthTokens{}, invalidGrant("the device code was used")
	}
	if !now.Before(c.ExpiresAt) {
		return OAuthTokens{}, oauthErr(http.StatusBadRequest, "expired_token", "the device code has expired; start again")
	}
	if err := s.st.TouchCodePoll(ctx, h, now); err != nil {
		return OAuthTokens{}, fmt.Errorf("api: poll device: %w", err)
	}
	if !c.LastPoll.IsZero() && now.Sub(c.LastPoll) < pollInterval {
		return OAuthTokens{}, oauthErr(http.StatusBadRequest, "slow_down", fmt.Sprintf("poll at most every %d seconds", int(pollInterval/time.Second)))
	}
	switch c.State {
	case "pending":
		return OAuthTokens{}, oauthErr(http.StatusBadRequest, "authorization_pending", "the person has not approved the code yet")
	case "denied":
		return OAuthTokens{}, oauthErr(http.StatusBadRequest, "access_denied", "the person denied the request")
	case "approved":
	default:
		return OAuthTokens{}, invalidGrant("unknown device code")
	}
	c, first, err := s.st.UseCode(ctx, h)
	if err != nil {
		return OAuthTokens{}, fmt.Errorf("api: poll device: %w", err)
	}
	if !first {
		if err := s.codeReused(ctx, c); err != nil {
			return OAuthTokens{}, err
		}
		return OAuthTokens{}, invalidGrant("the device code was used")
	}
	return s.grantFromCode(ctx, c, now)
}

// errRefreshReused is RefreshGrant's signal, inside its transaction, that
// the refresh token was used meanwhile.
var errRefreshReused = errors.New("refresh token reused")

// RefreshGrant rotates a refresh token (RFC 6749 §6): the old one is used,
// a new pair is returned, in one transaction. A refresh token used before
// ends its grant (audited oauth.refresh_reuse). scope, when given, may not
// go beyond the grant's; the tokens carry the grant's scopes.
func (s *Service) RefreshGrant(ctx context.Context, clientID, refresh, scope string) (OAuthTokens, error) {
	if _, err := s.oauthClient(ctx, clientID); err != nil {
		return OAuthTokens{}, err
	}
	if refresh == "" {
		return OAuthTokens{}, oauthErr(http.StatusBadRequest, "invalid_request", "refresh_token is required")
	}
	now := s.now()
	h := hashToken(refresh)
	gid, used, err := s.st.RefreshToken(ctx, h)
	if errors.Is(err, store.ErrNotFound) {
		return OAuthTokens{}, invalidGrant("unknown refresh token")
	}
	if err != nil {
		return OAuthTokens{}, fmt.Errorf("api: refresh: %w", err)
	}
	g, err := s.st.Grant(ctx, gid)
	if errors.Is(err, store.ErrNotFound) {
		return OAuthTokens{}, invalidGrant("the grant has ended")
	}
	if err != nil {
		return OAuthTokens{}, fmt.Errorf("api: refresh: %w", err)
	}
	if g.ClientID != clientID {
		return OAuthTokens{}, invalidGrant("unknown refresh token")
	}
	reused := func() (OAuthTokens, error) {
		if err := s.endGrant(ctx, g.ID, "oauth.refresh_reuse", nil); err != nil {
			return OAuthTokens{}, err
		}
		return OAuthTokens{}, invalidGrant("the refresh token was used before: the grant has ended")
	}
	if used {
		return reused()
	}
	if !g.ExpiresAt.After(now) {
		return OAuthTokens{}, invalidGrant("the grant has ended")
	}
	if scope != "" {
		asked, err := parseOAuthScope(scope)
		if err != nil {
			return OAuthTokens{}, err
		}
		for _, sc := range asked {
			if !slices.Contains(g.Scopes, sc) {
				return OAuthTokens{}, oauthErr(http.StatusBadRequest, "invalid_scope", "scope goes beyond the grant's")
			}
		}
	}
	next, err := newToken()
	if err != nil {
		return OAuthTokens{}, err
	}
	next = refreshTokenPrefix + next
	var res OAuthTokens
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		_, reused, err := tx.RotateRefresh(ctx, h, hashToken(next), now)
		if err != nil {
			return err
		}
		if reused {
			return errRefreshReused
		}
		res, err = s.issueTokens(ctx, tx, g, next, now)
		return err
	})
	if errors.Is(err, errRefreshReused) {
		return reused()
	}
	if err != nil {
		var oe *OAuthError
		if errors.As(err, &oe) {
			return OAuthTokens{}, oe
		}
		return OAuthTokens{}, fmt.Errorf("api: refresh: %w", err)
	}
	return res, nil
}

// RevokeOAuthToken revokes a token of client (RFC 7009): a refresh token
// ends its grant, an access token stops on its own. A token that is
// unknown, or another client's, changes nothing and is no error. Audited
// oauth.revoke.
func (s *Service) RevokeOAuthToken(ctx context.Context, clientID, token string) error {
	if _, err := s.oauthClient(ctx, clientID); err != nil {
		return err
	}
	if token == "" {
		return oauthErr(http.StatusBadRequest, "invalid_request", "token is required")
	}
	h := hashToken(token)
	gid, _, err := s.st.RefreshToken(ctx, h)
	switch {
	case err == nil:
		g, err := s.st.Grant(ctx, gid)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if g.ClientID != clientID {
			return nil
		}
		return s.endGrant(ctx, g.ID, "oauth.revoke", map[string]any{"token": "refresh"})
	case !errors.Is(err, store.ErrNotFound):
		return err
	}
	t, err := s.st.APIToken(ctx, h)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if t.Kind != kindAgent || t.GrantID == "" {
		return nil // not an OAuth token: this endpoint does not revoke it
	}
	g, err := s.st.Grant(ctx, t.GrantID)
	if errors.Is(err, store.ErrNotFound) { // its grant is gone: so is the token's use
		return s.systemScope(t.OrgID).DeleteAPIToken(ctx, t.ID)
	}
	if err != nil {
		return err
	}
	if g.ClientID != clientID {
		return nil
	}
	actx, actor, err := s.agentCtx(ctx, g)
	if err != nil {
		return err
	}
	return s.st.Tx(ctx, func(tx *store.Store) error {
		if err := s.systemScope(t.OrgID).In(tx).DeleteAPIToken(ctx, t.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		_, err := s.log.In(tx).Append(actx, audit.Entry{OrgID: g.OrgID, Actor: actor, Action: "oauth.revoke", Target: g.ID,
			Data: map[string]any{"token": "access", "token_id": t.ID}})
		return err
	})
}

// SweepOAuth is the hourly clean-up: ended grants are deleted with all
// they issued, expired agent access tokens are deleted (a live grant's
// used refresh tokens stay while it lives, so their reuse is still seen),
// clients with no grant a day after registering are deleted, holds past their expiry and approved holds past their
// ticket time expire, open proposals past their time expire, and codes expired
// over codeKeep ago are deleted.
func (s *Service) SweepOAuth(ctx context.Context) error {
	now := s.now()
	// Ended grants first (with their tokens, refresh tokens, codes and
	// holds), so that a client whose grants all ended is stale too.
	if _, err := s.st.DeleteExpiredGrants(ctx, now); err != nil {
		return fmt.Errorf("api: sweep grants: %w", err)
	}
	if _, err := s.st.DeleteExpiredAgentTokens(ctx, now); err != nil {
		return fmt.Errorf("api: sweep agent tokens: %w", err)
	}
	if _, err := s.st.DeleteStaleClients(ctx, now.Add(-staleClientAge)); err != nil {
		return fmt.Errorf("api: sweep oauth clients: %w", err)
	}
	if _, err := s.st.ExpireHolds(ctx, now); err != nil {
		return fmt.Errorf("api: sweep holds: %w", err)
	}
	if _, err := s.st.ExpireTickets(ctx, now); err != nil {
		return fmt.Errorf("api: sweep tickets: %w", err)
	}
	if _, err := s.st.ExpireProposals(ctx, now); err != nil {
		return fmt.Errorf("api: sweep proposals: %w", err)
	}
	if _, err := s.st.DeleteExpiredCodes(ctx, now.Add(-codeKeep)); err != nil {
		return fmt.Errorf("api: sweep oauth codes: %w", err)
	}
	return nil
}

// ---- HTTP ----

type oauthHandler struct {
	s      *Service
	issuer func() string
}

// OAuthHandler serves the OAuth endpoints of the public entry: discovery
// (RFC 8414 and RFC 9728), registration (RFC 7591), device authorisation
// (RFC 8628), the token endpoint and revocation (RFC 7009). issuer is read
// at each request ("https://<public.hostname>", "" when there is none:
// then nothing is served). A request not on the public listener is
// answered as OAuthPrivateHandler answers it.
func OAuthHandler(s *Service, issuer func() string) http.Handler {
	h := &oauthHandler{s: s, issuer: issuer}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", h.serverMetadata)
	mux.HandleFunc("GET "+wellKnownResource, h.resourceMetadata)
	mux.HandleFunc("GET "+wellKnownResource+mcpPath, h.mcpResourceMetadata)
	mux.HandleFunc("POST /oauth/register", h.register)
	mux.HandleFunc("POST /oauth/device_authorization", h.device)
	mux.HandleFunc("POST /oauth/token", h.token)
	mux.HandleFunc("POST /oauth/revoke", h.revoke)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !IsPublic(r.Context()) {
			oauthPublicOnly(w)
			return
		}
		if issuer() == "" {
			http.NotFound(w, r)
			return
		}
		r = r.WithContext(audit.WithSource(r.Context(), SourceOAuth))
		mux.ServeHTTP(w, r)
	})
}

// OAuthPrivateHandler is the private listener's answer to /oauth/ and
// /.well-known/: 404 with a hint that agent access needs the public entry.
func OAuthPrivateHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		oauthPublicOnly(w)
	})
}

func oauthPublicOnly(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found", "error_description": oauthPublicOnlyHint})
}

// oauthError answers err: an *OAuthError as RFC 6749 §5.2 JSON, anything
// else as server_error (logged; it carries no secret).
func oauthError(w http.ResponseWriter, err error) {
	var oe *OAuthError
	if !errors.As(err, &oe) {
		oe = oauthErr(http.StatusInternalServerError, "server_error", "internal error (error "+LogInternal("oauth", err)+" in the server's log)")
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if oe.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(oe.RetryAfter))
	}
	body := map[string]string{"error": oe.Code}
	if oe.Description != "" {
		body["error_description"] = oe.Description
	}
	writeJSON(w, oe.Status, body)
}

// noStore answers v with the token endpoint's cache headers.
func noStore(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, code, v)
}

// form parses a form-encoded POST body; a parameter given twice is
// invalid_request (RFC 6749 §3.1), except resource, which RFC 8707 lets a
// request repeat (r.PostForm["resource"] has them all).
func oauthForm(w http.ResponseWriter, r *http.Request) (func(string) string, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthBody)
	if err := r.ParseForm(); err != nil {
		return nil, oauthErr(http.StatusBadRequest, "invalid_request", "the body must be a form (application/x-www-form-urlencoded)")
	}
	for k, v := range r.PostForm {
		if len(v) > 1 && k != "resource" {
			return nil, oauthErr(http.StatusBadRequest, "invalid_request", "a parameter is given more than once: "+k)
		}
	}
	return r.PostForm.Get, nil
}

const (
	// appResource prefixes a resource (RFC 8707) that names an app of the
	// organisation the person chooses: app:<name>.
	appResource = "app:"
	// maxResources caps the resource values of one request.
	maxResources = 32
)

// parseResources reads a request's resource values (RFC 8707): this box's
// issuer iss (a trailing slash allowed, or its MCP endpoint iss/mcp) and
// any number of app:<name>. It
// returns the issuer ("" when it is not named) and the app names, sorted
// and without repeats (nil for none). A value that is neither is refused
// with bad, the reason; whether an app exists is not looked at here.
func parseResources(iss string, values []string) (issuer string, apps []string, bad string) {
	if len(values) > maxResources {
		return "", nil, fmt.Sprintf("at most %d resources", maxResources)
	}
	for _, v := range values {
		switch {
		case v == "":
		case strings.HasPrefix(v, appResource):
			name := strings.TrimPrefix(v, appResource)
			if checkApp(name) != nil {
				return "", nil, "an app resource is app:<name>, with an app's name"
			}
			if !slices.Contains(apps, name) {
				apps = append(apps, name)
			}
		case iss != "" && (strings.TrimSuffix(v, "/") == iss || v == iss+mcpPath):
			// The MCP endpoint's resource is this box's.
			issuer = iss
		default:
			return "", nil, "resource must be this box (" + iss + ") or app:<name>"
		}
	}
	slices.Sort(apps)
	return issuer, apps, ""
}

// boundResource is what a code binds of a request's resources: the issuer
// ("" when not named) alone, as before apps could be named, or the issuer
// and each app:<name>, sorted, space-separated. An exchange must name the
// same.
func boundResource(issuer string, apps []string) string {
	if len(apps) == 0 {
		return issuer
	}
	parts := make([]string, 0, len(apps)+1)
	if issuer != "" {
		parts = append(parts, issuer)
	}
	for _, a := range apps {
		parts = append(parts, appResource+a)
	}
	return strings.Join(parts, " ")
}

// resourceApps are the app names a bound resource names (nil for none).
func resourceApps(bound string) []string {
	var apps []string
	for _, f := range strings.Fields(bound) {
		if name, ok := strings.CutPrefix(f, appResource); ok {
			apps = append(apps, name)
		}
	}
	return apps
}

// checkResource reads a request's resource values (RFC 8707): this box's
// issuer and any number of app:<name>. Anything else is invalid_target.
func (h *oauthHandler) checkResource(values []string) (issuer string, apps []string, err error) {
	issuer, apps, bad := parseResources(h.issuer(), values)
	if bad != "" {
		return "", nil, oauthErr(http.StatusBadRequest, "invalid_target", bad)
	}
	return issuer, apps, nil
}

func (h *oauthHandler) serverMetadata(w http.ResponseWriter, _ *http.Request) {
	iss := h.issuer()
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                         iss,
		"authorization_endpoint":                         iss + "/oauth/authorize",
		"token_endpoint":                                 iss + "/oauth/token",
		"registration_endpoint":                          iss + "/oauth/register",
		"device_authorization_endpoint":                  iss + "/oauth/device_authorization",
		"revocation_endpoint":                            iss + "/oauth/revoke",
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token", grantDeviceCode},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"scopes_supported":                               oauthScopes,
		"authorization_response_iss_parameter_supported": true,
	})
}

func (h *oauthHandler) resourceMetadata(w http.ResponseWriter, _ *http.Request) {
	h.writeResourceMetadata(w, h.issuer())
}

// mcpResourceMetadata is the metadata of the MCP endpoint, at the
// path-inserted well-known URL (RFC 9728 §3.1): its resource is
// <issuer>/mcp, which a token request may name for this box.
func (h *oauthHandler) mcpResourceMetadata(w http.ResponseWriter, _ *http.Request) {
	h.writeResourceMetadata(w, h.issuer()+mcpPath)
}

func (h *oauthHandler) writeResourceMetadata(w http.ResponseWriter, resource string) {
	iss := h.issuer()
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 resource,
		"authorization_servers":    []string{iss},
		"scopes_supported":         oauthScopes,
		"bearer_methods_supported": []string{"header"},
	})
}

func (h *oauthHandler) register(w http.ResponseWriter, r *http.Request) {
	var req ClientRegistration
	if err := json.NewDecoder(io.LimitReader(r.Body, maxOAuthBody)).Decode(&req); err != nil {
		oauthError(w, oauthErr(http.StatusBadRequest, "invalid_client_metadata", "the body must be a JSON object"))
		return
	}
	info, err := h.s.RegisterClient(r.Context(), ClientAddr(r), req)
	if err != nil {
		oauthError(w, err)
		return
	}
	noStore(w, http.StatusCreated, info)
}

func (h *oauthHandler) device(w http.ResponseWriter, r *http.Request) {
	get, err := oauthForm(w, r)
	if err != nil {
		oauthError(w, err)
		return
	}
	iss, apps, err := h.checkResource(r.PostForm["resource"])
	if err != nil {
		oauthError(w, err)
		return
	}
	d, err := h.s.StartDevice(r.Context(), ClientAddr(r), get("client_id"), get("scope"), boundResource(iss, apps),
		get("sg_label"), get("sg_mode"))
	if err != nil {
		oauthError(w, err)
		return
	}
	// No verification_uri_complete: the consent page never pre-fills the
	// code, so that a person types only a code they started themselves.
	noStore(w, http.StatusOK, map[string]any{
		"device_code": d.DeviceCode, "user_code": d.UserCode, "verification_uri": h.issuer() + "/device",
		"expires_in": d.ExpiresIn, "interval": d.Interval,
	})
}

func (h *oauthHandler) token(w http.ResponseWriter, r *http.Request) {
	get, err := oauthForm(w, r)
	if err != nil {
		oauthError(w, err)
		return
	}
	iss, apps, err := h.checkResource(r.PostForm["resource"])
	if err != nil {
		oauthError(w, err)
		return
	}
	res := boundResource(iss, apps)
	ctx, client := r.Context(), get("client_id")
	var tr OAuthTokens
	switch get("grant_type") {
	case "authorization_code":
		tr, err = h.s.ExchangeCode(ctx, CodeExchange{ClientID: client, Code: get("code"), Verifier: get("code_verifier"),
			RedirectURI: get("redirect_uri"), Resource: res})
	case grantDeviceCode:
		tr, err = h.s.PollDevice(ctx, client, get("device_code"))
	case "refresh_token":
		tr, err = h.s.RefreshGrant(ctx, client, get("refresh_token"), get("scope"))
	case "":
		err = oauthErr(http.StatusBadRequest, "invalid_request", "grant_type is required")
	default:
		err = oauthErr(http.StatusBadRequest, "unsupported_grant_type", "the grant types are authorization_code, refresh_token and "+grantDeviceCode)
	}
	if err != nil {
		oauthError(w, err)
		return
	}
	noStore(w, http.StatusOK, tr)
}

func (h *oauthHandler) revoke(w http.ResponseWriter, r *http.Request) {
	get, err := oauthForm(w, r)
	if err != nil {
		oauthError(w, err)
		return
	}
	if err := h.s.RevokeOAuthToken(r.Context(), get("client_id"), get("token")); err != nil {
		oauthError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

// grantModeOf is mode as an access holds it: auto, else careful.
func grantModeOf(mode string) string {
	if mode == store.ModeAuto {
		return store.ModeAuto
	}
	return store.ModeCareful
}
