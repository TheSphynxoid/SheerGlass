package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// ActorOwner is the audit actor of owner-token requests; nodes are
// "node:<name>".
const ActorOwner = "owner"

// systemActor records actions sheerglassd takes on its own (e.g. init).
const systemActor = "sheerglass"

// errNoSuchNode is CreateReplaceJoinToken's refusal of an unknown node name.
var errNoSuchNode = errors.New("no such node")

// tokenBytes is the random length of every token.
const tokenBytes = 32

// errNoToken is any authentication failure; the reason is not disclosed.
var errNoToken = errors.New("missing or invalid token")

// JoinTokenTTL is how long an unused join token stays valid after it is
// minted. A used token never works again.
const JoinTokenTTL = 24 * time.Hour

// JoinTokenValidity says how long a join token works, for the places that
// show one: "single use; expires 24 hours after it is minted".
var JoinTokenValidity = fmt.Sprintf("single use; expires %d hours after it is minted", int(JoinTokenTTL.Hours()))

// joinTokenExpiredMessage is the register refusal of an expired join token.
var joinTokenExpiredMessage = fmt.Sprintf("join token expired: an unused join token is valid for %d hours after it is minted; "+
	"mint a new one with `sheerglass join-token` (or the Nodes page, or `sheerglassd join-token` on the server)",
	int(JoinTokenTTL.Hours()))

// errJoinTokenExpired is an unused join token older than JoinTokenTTL.
var errJoinTokenExpired = errors.New("join token expired")

// Token kinds as api_tokens stores them, and kindNode for a node token.
const (
	kindPersonal    = "personal"
	kindIntegration = "integration"
	kindLegacyOwner = "legacy-owner"
	kindBox         = "box"
	kindNode        = "node"
	// kindAgent is an OAuth access token of an agent grant: its person,
	// bounded by the grant's scopes, never with a credential's powers.
	kindAgent = "agent"
)

// lastUsedEvery is how often a token's last_used is written at most.
const lastUsedEvery = time.Minute

// principal is who a request acts as: its access in its org (bindings
// and what narrows them) and the operator flag. A node principal has kind
// kindNode, its node and no org or access.
type principal struct {
	org, accountID, name string
	tokenHash            string // of a personal token only
	tokenID              string // of any API token; "" for a node's
	access               authz.Principal
	operator             bool
	kind                 string
	nodeID, nodeName     string
	// An agent principal (kindAgent) names its grant and client; it never
	// carries tokenHash or the operator flag.
	grantID, clientID, clientName string
}

// actor is p's audit actor name: the account's name, token:<name> for an
// integration token, owner for an unlinked legacy owner token and
// node:<name> for a node.
func (p principal) actor() string {
	if p.kind == kindNode {
		return "node:" + p.nodeName
	}
	return p.name
}

// as is p as a service Actor, with the audit source its transport put on
// ctx. A request on the public listener never carries the operator flag:
// operator powers stay on the private listener, whatever credential
// reached the public one.
func (p principal) as(ctx context.Context) Actor {
	return Actor{Org: p.org, Name: p.actor(), Account: p.accountID, Access: p.access, Operator: p.operator && !IsPublic(ctx), Source: audit.SourceFrom(ctx), TokenHash: p.tokenHash, TokenID: p.tokenID,
		GrantID: p.grantID, ClientID: p.clientID, ClientName: p.clientName}
}

// newToken returns 32 random bytes, URL-safe base64 without padding, never
// starting with "-": invite and claim codes are typed as command-line
// arguments, where a leading dash reads as a flag. That happens one draw in
// 64, so drawing again costs nothing and keeps the tokens uniform otherwise.
func newToken() (string, error) {
	b := make([]byte, tokenBytes)
	for {
		if _, err := rand.Read(b); err != nil {
			return "", fmt.Errorf("api: generate token: %w", err)
		}
		if tok := base64.RawURLEncoding.EncodeToString(b); tok[0] != '-' {
			return tok, nil
		}
	}
}

// hashToken is the stored form of a token: sha256, hex.
func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// sameHash compares two hex hashes in constant time.
func sameHash(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if tok, ok := strings.CutPrefix(h, "Bearer "); ok {
		return strings.TrimSpace(tok)
	}
	return ""
}

// CreateLegacyOwnerToken issues a new legacy owner token for org (linked to
// no account: it acts as the owner and the operator), makes org's row if
// there is none (EnsureOrg), stores the token's hash and audits
// token.owner.create. The token is returned only here.
func CreateLegacyOwnerToken(ctx context.Context, st *store.Store, log *audit.Log, org string) (string, error) {
	if org == "" {
		return "", errors.New("api: org required")
	}
	tok, err := newToken()
	if err != nil {
		return "", err
	}
	err = st.Tx(ctx, func(tx *store.Store) error {
		if _, err := tx.EnsureOrg(ctx, org); err != nil {
			return err
		}
		// The box's own credential, written before any principal exists:
		// api_tokens is the organisation's, reached with no app.
		own := tx.For(store.NewScope(org, store.AppSet{}))
		if _, err := own.PutAPIToken(ctx, store.APIToken{Hash: hashToken(tok), OrgID: org, Kind: kindLegacyOwner, Name: ActorOwner,
			Scopes: []string{"read", "deploy", "write", "secrets", "builds", "admin"}}); err != nil {
			return err
		}
		_, err := log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: systemActor, Action: "token.owner.create", Target: org})
		return err
	})
	if err != nil {
		return "", fmt.Errorf("api: create token: %w", err)
	}
	return tok, nil
}

// CreateJoinToken issues a single-use join token for org, stores its hash and
// audits token.join.create as actor. The token is returned only here and is
// never written to the audit log. A non-empty pin (the private listener's,
// "sha256:...") makes it the form that carries the pin (ParseJoinToken); ""
// is a token as before pinning.
func CreateJoinToken(ctx context.Context, st *store.Store, log *audit.Log, org, actor, pin string) (string, error) {
	pin, err := optionalPin(pin)
	if err != nil {
		return "", err
	}
	return createJoinToken(ctx, st, log, org, actor, pin)
}

// optionalPin normalises pin, "" staying "".
func optionalPin(pin string) (string, error) {
	if pin == "" {
		return "", nil
	}
	return NormalizePin(pin)
}

// CreateReplaceJoinToken issues a single-use join token that may re-bind the
// registered node name node (keeping its id; its old node token stops
// working). Other join tokens are refused for registered names. A name no
// node of org has (an unknown name, or one only another organisation's
// node has) fails with errNoSuchNode. The audit entry names actor.
func CreateReplaceJoinToken(ctx context.Context, st *store.Store, log *audit.Log, org, node, actor, pin string) (string, error) {
	if org == "" {
		return "", errors.New("api: org required")
	}
	pin, err := optionalPin(pin)
	if err != nil {
		return "", err
	}
	secret, err := newToken()
	if err != nil {
		return "", err
	}
	tok := joinToken(pin, secret)
	err = st.Tx(ctx, func(tx *store.Store) error {
		// Only a node granted to org: a name unknown and a name held by
		// another organisation's node are refused alike.
		nodes, err := tx.Nodes(ctx, org)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(nodes, func(n store.Node) bool { return n.Name == node })
		if i < 0 {
			return fmt.Errorf("%w: no node named %q is registered", errNoSuchNode, node)
		}
		id := nodes[i].ID
		// Re-registering takes the node's key as org's: only once org
		// approved the key its grant awaits.
		holds, err := tx.NodeGrantHolds(ctx, id)
		if err != nil {
			return err
		}
		if h, held := holds[org]; held {
			return grantHeldError{node: node, hold: h}
		}
		if err := tx.PutJoinToken(ctx, org, hashToken(tok), time.Now(), node); err != nil {
			return err
		}
		_, err = log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: actor, Action: "token.join.create",
			Target: org, Data: map[string]any{"replace": node, "node_id": id}})
		return err
	})
	if err != nil {
		return "", fmt.Errorf("api: create join token: %w", err)
	}
	return tok, nil
}

// grantHeldError refuses a replace token for a node whose grant to the
// organisation awaits its approval of the node's key (hold: the key id,
// or store.NoKeyHold).
type grantHeldError struct{ node, hold string }

func (e grantHeldError) Error() string {
	if e.hold == store.NoKeyHold {
		return fmt.Sprintf("node %q is granted to this organisation but awaits an owner's approval: "+
			"approve it first with `sheerglass nodes approve-key %s %s`, then mint the token", e.node, e.node, e.hold)
	}
	return fmt.Sprintf("node %q is granted to this organisation but its key awaits an owner's approval: "+
		"approve it first with `sheerglass nodes approve-key %s %s`, then mint the token", e.node, e.node, e.hold)
}

// createJoinToken issues a join token for org that re-binds no node.
func createJoinToken(ctx context.Context, st *store.Store, log *audit.Log, org, actor, pin string) (string, error) {
	if org == "" {
		return "", errors.New("api: org required")
	}
	secret, err := newToken()
	if err != nil {
		return "", err
	}
	tok := joinToken(pin, secret)
	err = st.Tx(ctx, func(tx *store.Store) error {
		if err := tx.PutJoinToken(ctx, org, hashToken(tok), time.Now(), ""); err != nil {
			return err
		}
		_, err := log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: actor, Action: "token.join.create", Target: org})
		return err
	})
	if err != nil {
		return "", fmt.Errorf("api: create token: %w", err)
	}
	return tok, nil
}

// authenticate maps a bearer token to a principal. The token's hash is
// looked up by key in api_tokens (the stored hash then compared with the
// computed one in constant time), then in node_tokens with its node
// (NodeTokenByHash). Every refusal (no such
// token, expired, unknown kind, an account that is gone or no longer a
// member of the token's org) is errNoToken.
func (s *Service) authenticate(ctx context.Context, tok string) (principal, error) {
	if tok == "" {
		return principal{}, errNoToken
	}
	h := hashToken(tok)
	t, err := s.st.APIToken(ctx, h)
	switch {
	case err == nil:
		if !sameHash(h, t.Hash) {
			return principal{}, errNoToken
		}
		p, err := s.tokenPrincipal(ctx, t, time.Now())
		if err != nil {
			return principal{}, err
		}
		s.touchToken(ctx, t, time.Now())
		p.tokenID = t.ID
		if t.Kind == kindPersonal && t.AccountID != "" {
			p.tokenHash = h
		}
		return p, nil
	case !errors.Is(err, store.ErrNotFound):
		return principal{}, err
	}
	p := principal{kind: kindNode}
	p.nodeID, p.nodeName, err = s.st.NodeTokenByHash(ctx, h)
	if errors.Is(err, store.ErrNotFound) {
		return principal{}, errNoToken
	}
	if err != nil {
		// A database failure is the server's (500, logged), not the
		// caller's: the error names no token.
		return principal{}, fmt.Errorf("api: node token lookup: %w", err)
	}
	// A node principal carries its node alone: a node is the box's, and
	// each node handler takes the organisation from the record it acts on.
	return p, nil
}

// tokenPrincipal is the principal of api token t at now:
//   - an unlinked legacy owner token is the built-in owner at organisation
//     scope, with the operator flag;
//   - a personal or linked legacy owner token acts as its account, with its
//     bindings in the token's org narrowed by the token's scopes and apps,
//     plus the operator flag for an operator account when its scopes
//     include admin (a read-scoped token of an operator has no operator
//     powers);
//   - an integration token (no account) is the built-in admin at
//     organisation scope narrowed by its scopes and apps, never with
//     tokens.manage, members.manage, org.delete or app.move, and never the
//     operator;
//   - a platform token (personal, of no org, scoped admin) acts as its
//     account with the operator flag only, while the account is an
//     operator;
//   - the box token (no account, of the default org) acts as box with the
//     operator flag and app.read, org.read and audit.read, on boxRoutes
//     only (the server's guard).
func (s *Service) tokenPrincipal(ctx context.Context, t store.APIToken, now time.Time) (principal, error) {
	if !t.ExpiresAt.IsZero() && !t.ExpiresAt.After(now) {
		return principal{}, errNoToken
	}
	scopes, err := ParseScopes(t.Scopes)
	if err != nil {
		return principal{}, errNoToken
	}
	p := principal{org: t.OrgID, accountID: t.AccountID, kind: t.Kind}
	switch {
	case t.Kind == kindLegacyOwner && t.AccountID == "":
		p.name, p.access, p.operator = ActorOwner, orgOwnerAccess(t.OrgID), true
		return p, nil
	case t.Kind == kindBox && t.AccountID == "" && t.OrgID != "":
		p.name, p.access, p.operator = actorBox, orgOwnerAccess(t.OrgID, authz.Limit{Perms: boxPerms}), true
		return p, nil
	case t.Kind == kindIntegration && t.AccountID == "":
		p.name = "token:" + t.Name
		p.access = authz.Principal{Org: t.OrgID, Integration: true,
			Bindings: []authz.Binding{{Role: RoleAdmin, Scope: authz.BindingScope{Kind: authz.ScopeOrg}}},
			Limits:   []authz.Limit{scopeLimit(scopes, true, t.Apps)}}
		return p, nil
	case (t.Kind == kindPersonal || t.Kind == kindLegacyOwner) && t.AccountID != "":
	case t.Kind == kindAgent && t.AccountID != "" && t.OrgID != "" && t.GrantID != "":
		if t.ExpiresAt.IsZero() { // an agent token always expires: fail closed
			return principal{}, errNoToken
		}
		return s.agentPrincipal(ctx, t, now)
	default:
		return principal{}, errNoToken
	}
	acc, err := s.st.Account(ctx, t.AccountID)
	if errors.Is(err, store.ErrNotFound) {
		return principal{}, errNoToken
	}
	if err != nil {
		return principal{}, err
	}
	admin := slices.Contains(scopes, ScopeAdmin)
	if t.OrgID == "" {
		if t.Kind != kindPersonal || !acc.Operator || !admin {
			return principal{}, errNoToken
		}
		p.name, p.operator = acc.Name, true
		return p, nil
	}
	access, err := s.loadAccess(ctx, t.OrgID, t.AccountID, scopeLimit(scopes, false, t.Apps))
	if errors.Is(err, errNotMember) {
		return principal{}, errNoToken
	}
	if err != nil {
		return principal{}, err
	}
	p.name, p.access = acc.Name, access
	p.operator = acc.Operator && admin
	return p, nil
}

// boxPerms are what the box token reads with on its routes (boxRoutes):
// the box's info, the apps' status and the audit chain's verification.
var boxPerms = authz.SetOf(authz.AppRead, authz.OrgRead, authz.AuditRead)

// agentPrincipal is the principal of agent token t: the person of its
// grant, in the grant's org, with their bindings narrowed by the grant's
// scopes and apps. The grant must exist, be unexpired and be the token's
// own (same account and org), and the person must still be a member. It
// never holds the operator flag, even for an operator account with the
// admin scope, and never carries a token hash.
func (s *Service) agentPrincipal(ctx context.Context, t store.APIToken, now time.Time) (principal, error) {
	g, err := s.st.Grant(ctx, t.GrantID)
	if errors.Is(err, store.ErrNotFound) {
		return principal{}, errNoToken
	}
	if err != nil {
		return principal{}, err
	}
	if g.AccountID != t.AccountID || g.OrgID != t.OrgID || !g.ExpiresAt.After(now) { // no expiry reads as expired: fail closed
		return principal{}, errNoToken
	}
	scopes, err := ParseScopes(g.Scopes)
	if err != nil {
		return principal{}, errNoToken
	}
	acc, err := s.st.Account(ctx, g.AccountID)
	if errors.Is(err, store.ErrNotFound) {
		return principal{}, errNoToken
	}
	if err != nil {
		return principal{}, err
	}
	access, err := s.loadAccess(ctx, g.OrgID, g.AccountID, scopeLimit(scopes, false, g.Apps))
	if errors.Is(err, errNotMember) {
		return principal{}, errNoToken
	}
	if err != nil {
		return principal{}, err
	}
	access.Agent = true
	// The client's name is for the audit log; a client row that is gone
	// does not end the grant.
	c, err := s.st.OAuthClient(ctx, g.ClientID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return principal{}, err
	}
	return principal{org: g.OrgID, accountID: g.AccountID, name: acc.Name, kind: kindAgent, access: access,
		grantID: g.ID, clientID: g.ClientID, clientName: c.Name}, nil
}

// touchToken records that t was used at now, at most once per
// lastUsedEvery. A failure is logged (by the token's id, never the token or
// its hash) and does not fail the request.
func (s *Service) touchToken(ctx context.Context, t store.APIToken, now time.Time) {
	if now.Sub(t.LastUsed) < lastUsedEvery {
		return
	}
	if err := s.st.TouchAPIToken(ctx, t.Hash, now, lastUsedEvery); err != nil {
		log.Printf("sheerglassd: api: record token %s last used: %v", t.ID, err)
	}
	// An agent's access token lives an hour; its grant is what the person
	// sees (grants, the Tokens page).
	if t.GrantID != "" {
		if err := s.st.TouchGrant(ctx, t.GrantID, now, lastUsedEvery); err != nil {
			log.Printf("sheerglassd: api: record grant %s last used: %v", t.GrantID, err)
		}
	}
}

// consumeJoinToken marks an unused join token used and returns its org and
// the node name it may re-bind ("" for none). The caller records which node
// used it. It must run inside a transaction, which the caller rolls back to
// leave a refused token unused. An unused token minted JoinTokenTTL or more
// ago is errJoinTokenExpired and stays unused (created_at counts, so tokens
// minted before expiry existed expire too).
func consumeJoinToken(ctx context.Context, tx *store.Store, tok string) (org, replace string, err error) {
	if tok == "" {
		return "", "", errNoToken
	}
	org, replace, err = tx.ConsumeJoinToken(ctx, hashToken(tok), time.Now(), JoinTokenTTL)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return "", "", errNoToken
	case errors.Is(err, store.ErrJoinTokenExpired):
		return "", "", errJoinTokenExpired
	case err != nil:
		return "", "", err
	}
	return org, replace, nil
}

// putNodeToken issues nodeID's token, replacing any previous one.
func putNodeToken(ctx context.Context, tx *store.Store, nodeID string) (string, error) {
	tok, err := newToken()
	if err != nil {
		return "", err
	}
	if err := tx.PutNodeToken(ctx, nodeID, hashToken(tok), time.Now()); err != nil {
		return "", err
	}
	return tok, nil
}

// refusal is the message of a refused check: the service's own message for
// a *ServiceError (it names the permission, never the token), else a plain
// one naming permission.
func refusal(err error, permission string) (int, string) {
	var se *ServiceError
	if errors.As(err, &se) {
		if code := se.Kind.status(); code == http.StatusForbidden || code == http.StatusNotFound {
			return code, se.Message
		}
	}
	return http.StatusForbidden, fmt.Sprintf("forbidden: this needs the %s permission", permission)
}

// AuditRefusal records that a refused route was a write: auth.refuse in
// a's org, naming the route (its pattern) and a's name, the permission it
// lacked ("operator" for the operator flag) and the app it named ("" for
// none). It never records a token or a request body. Both the API and the
// UI call it before answering; a refused read is not recorded.
func (s *Service) AuditRefusal(ctx context.Context, a Actor, route, permission, app string) error {
	return s.auditRefusal(a.with(ctx), a.Org, a.Name, route, permission, app)
}

// maxRefusedApp is the most of an app's name, as a refused request names it,
// that its auth.refuse entry keeps.
const maxRefusedApp = 128

// maxRefusedKeysPerCaller bounds the auth.refuse entries one caller writes
// in a window with an app of its own: past it, one per route and permission.
const maxRefusedKeysPerCaller = 64

func (s *Service) auditRefusal(ctx context.Context, org, actor, route, permission, app string) error {
	if org == "" {
		return errors.New("api: audit refusal: org required")
	}
	if len(app) > maxRefusedApp {
		// It is what the caller sent: a refused request writes little.
		app = cutAt(app, maxRefusedApp)
	}
	// Once per caller, route, permission and app in a window; a caller's
	// keys past maxRefusedKeysPerCaller are one per route and permission.
	key := refusalKey{log: org, group: org + "\x00" + actor, addr: route, name: app, reason: permission}
	coarse := key
	coarse.name = "*"
	write, counted, summary := s.refusedWrites.take(time.Now(), key, coarse)
	if summary > 0 {
		if _, err := s.log.Append(ctx, audit.Entry{OrgID: org, Actor: ActorSystem, Action: "auth.refuse.counted", Target: "(window)",
			Data: map[string]any{"counted": summary}}); err != nil {
			return fmt.Errorf("api: audit refusal: %w", err)
		}
	}
	if !write {
		return nil
	}
	data := map[string]any{"permission": permission, "app": app}
	if counted > 0 {
		data["counted"] = counted
	}
	_, err := s.log.Append(ctx, audit.Entry{OrgID: org, Actor: actor, Action: "auth.refuse", Target: route, Data: data})
	if err != nil {
		return fmt.Errorf("api: audit refusal: %w", err)
	}
	return nil
}
