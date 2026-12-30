package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The server's side of the verifier (v0.21.0), which checks the token
// entries of an allow list on the ingress node's agent (internal/agent's
// verify.go):
//
//   - The key. Each ingress node has one: 32 random bytes, made once
//     (verifierKey) in the default organisation's _platform vault under
//     verifierKeyName, and sent to the node only sealed to its key
//     (sealVerify). No secrets route sets, shows, copies or deletes it
//     (refuseVerifierKey).
//   - The hashes. An app's deploy reads each of its gate tokens from its
//     vault and keeps model.VerifyMAC of it, under the ingress node's key,
//     in the app's fragment on that node (gateEntries, Assignment.Verify of
//     the fragment, sealed at rest with the fragment). A compose for any
//     other reason (another app's deploy, another organisation's, a
//     setting) reads the stored hashes and never a token. A token set or
//     deleted takes effect at once: SetSecret, a pipe and DeleteSecret make its
//     hashes again in the same transaction (regate), and the ingress node
//     is recomposed after (regated; gate-pending until it is told).
//   - The table. compose merges every app's hashes for the routes it
//     serves into the ingress node's Assignment.Verify (nodeVerifier), with
//     the key, the port, the Caddys that may ask (Peers) and the entry
//     proxies (Proxies: cloudflared's slots, and sg-caddypublic's address
//     in direct mode), and gives sg-caddy the
//     verifier's address. A route
//     whose list needs the verifier where there is none (an older agent,
//     no node key, no key, sg-edge's gateway unknown, a port that clashes)
//     is the fixed 403: Caddy is given no verifier.
//   - The refusals. A deploy whose list needs what the ingress node can't
//     give is refused before anything is stored (allowRefusal), and so is a
//     token that is missing, short or not a header's value (gateEntries).
//     None names a value.

// verifierKeyLen is the verifier key's length, as the agent wants it.
const verifierKeyLen = 32

// verifierKeyPrefix begins every verifier key's name in the _platform
// vault.
const verifierKeyPrefix = "VERIFIER_KEY_"

// verifierKeyName is the vault name of nodeID's verifier key: the prefix
// and 16 upper hex digits of the SHA-256 of the node's id, a valid secret
// name whatever the id holds.
func verifierKeyName(nodeID string) string {
	sum := sha256.Sum256([]byte(nodeID))
	return verifierKeyPrefix + strings.ToUpper(hex.EncodeToString(sum[:8]))
}

// isVerifierKeyName reports whether name is a verifier key's (or could be
// one: any name with the prefix).
func isVerifierKeyName(name string) bool { return strings.HasPrefix(name, verifierKeyPrefix) }

// refuseVerifierKey refuses (KindForbidden) a _platform name that is a
// verifier key's: SheerGlass makes and keeps it itself, and nobody sets,
// shows, copies or deletes it, an operator neither.
func refuseVerifierKey(name string) error {
	if isVerifierKeyName(name) {
		return serviceErr(KindForbidden, "forbidden: %s is an ingress node's verifier key, which SheerGlass makes and keeps itself; it is never set, shown or deleted as a secret", name)
	}
	return nil
}

// verifierKey is nodeID's verifier key, made on first use: 32 random bytes
// in the default organisation's _platform vault, never changed after. The
// key is the box's, as the ingress node is.
func (s *Service) verifierKey(ctx context.Context, nodeID string) ([]byte, error) {
	v, err := s.vault.Generate(ctx, s.systemScope(s.settings.DefaultOrg()), ingress.PlatformApp, verifierKeyName(nodeID), verifierKeyLen)
	if err != nil {
		return nil, fmt.Errorf("the verifier key of node %s: %w", nodeID, err)
	}
	k, err := decodeVerifierKey(v)
	if err != nil {
		return nil, fmt.Errorf("the verifier key of node %s: %w", nodeID, err)
	}
	return k, nil
}

// storedVerifierKey is nodeID's verifier key as stored, nil when there is
// none or it can't be opened (the routes that need it are then the fixed
// 403, and the log says so once). It makes none: only a deploy does.
func (s *Service) storedVerifierKey(ctx context.Context, nodeID string) ([]byte, error) {
	k, _, err := s.verifierKeyState(ctx, nodeID)
	return k, err
}

// The states of a verifier key that verifierKeyState reports besides a
// key that is there: they are also gate words (gateProblem).
const (
	GateKeyMissing    = "verifier-key-missing"
	GateKeyUnreadable = "verifier-key-unreadable"
)

// verifierKeyState is storedVerifierKey, with why there is no key:
// GateKeyMissing (none was made, or it went) or GateKeyUnreadable (it is
// there and can't be opened, or is not one SheerGlass made); "" with the
// key.
func (s *Service) verifierKeyState(ctx context.Context, nodeID string) ([]byte, string, error) {
	return s.verifierKeyIn(ctx, s.systemScope(s.settings.DefaultOrg()), nodeID)
}

// verifierKeyIn is verifierKeyState through sys, a handle on the default
// organisation's every app: one bound to a transaction reads the key as
// that transaction sees it.
func (s *Service) verifierKeyIn(ctx context.Context, sys *store.Scoped, nodeID string) ([]byte, string, error) {
	v, err := s.vault.Resolve(ctx, sys, ingress.PlatformApp, verifierKeyName(nodeID))
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, GateKeyMissing, nil
	case unreadable(err):
		if _, seen := s.damagedSeen.LoadOrStore("verifier/"+nodeID, true); !seen {
			log.Printf("sheerglassd: the verifier key of node %s can't be read; the routes whose lists have a token answer 403 until an operator replaces it (sheerglass platform verifier-key replace)", nodeID)
		}
		return nil, GateKeyUnreadable, nil
	case err != nil:
		return nil, "", err
	}
	k, err := decodeVerifierKey(v)
	if err != nil {
		if _, seen := s.damagedSeen.LoadOrStore("verifier/"+nodeID, true); !seen {
			log.Printf("sheerglassd: the verifier key of node %s is not one SheerGlass made; the routes whose lists have a token answer 403 until an operator replaces it (sheerglass platform verifier-key replace)", nodeID)
		}
		return nil, GateKeyUnreadable, nil
	}
	return k, "", nil
}

// decodeVerifierKey is the key the vault keeps as v (Generate's form:
// URL-safe base64 without padding), when it is 32 bytes that are not all
// zero.
func decodeVerifierKey(v string) ([]byte, error) {
	k, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(k) != verifierKeyLen || !slices.ContainsFunc(k, func(b byte) bool { return b != 0 }) {
		clear(k)
		return nil, errors.New("it is not 32 bytes SheerGlass made")
	}
	return k, nil
}

// gateTokens are the token entries of a's lists: its services' by
// service in name order, then its routes' by route in name order, each in
// its list's order.
func gateTokens(a *spec.App) []gateToken {
	var out []gateToken
	if a == nil {
		return nil
	}
	for _, sn := range slices.Sorted(maps.Keys(a.Services)) {
		x := a.Services[sn].Expose
		if x == nil {
			continue
		}
		for i, e := range x.Allow {
			if e.Token != "" {
				out = append(out, gateToken{gateOwner: gateOwner{service: sn}, entry: i, name: e.Token, header: gateHeader(e)})
			}
		}
	}
	for _, rn := range slices.Sorted(maps.Keys(a.Routes)) {
		for i, e := range a.Routes[rn].Allow {
			if e.Token != "" {
				out = append(out, gateToken{gateOwner: gateOwner{route: rn}, entry: i, name: e.Token, header: gateHeader(e)})
			}
		}
	}
	return out
}

type gateToken struct {
	gateOwner
	entry  int
	name   string // the secret's name
	header string // canonical
}

// gateOwner is whose list a gate token is in: a service's, or a route's to
// the ingress host (route set).
type gateOwner struct {
	service, route string
}

// ownerOf is the owner of e's list.
func ownerOf(e ingress.Exposed) gateOwner {
	return gateOwner{service: e.Service, route: e.HostRoute}
}

// path is the list's path in the spec: "<service>.expose.allow" or
// "routes.<name>.allow".
func (g gateOwner) path() string {
	if g.route != "" {
		return "routes." + g.route + ".allow"
	}
	return g.service + ".expose.allow"
}

// place is where a refusal says the list is: `service "<s>": expose.allow`
// or `routes.<name>.allow`.
func (g gateOwner) place() string {
	if g.route != "" {
		return g.path()
	}
	return fmt.Sprintf("service %q: expose.allow", g.service)
}

// what names the owner in a sentence: "service <s>" or "route <name>".
func (g gateOwner) what() string {
	if g.route != "" {
		return "route " + g.route
	}
	return "service " + g.service
}

// gateHeader is the header e's token comes in, canonical: Authorization
// (as "Bearer <token>") when e names none.
func gateHeader(e spec.AllowEntry) string {
	if e.Header == "" {
		return "Authorization"
	}
	return spec.CanonicalHeader(e.Header)
}

// entryText names the token of entry i (from 0) of g's list by its place
// alone: "the token of entry 2 of service web". What was written there is
// never said, as it may be a value pasted where a name goes.
func (g gateOwner) entryText(i int) string {
	return fmt.Sprintf("the token of entry %d of %s", i+1, g.what())
}

// missingTokenRefusal is the refusal of the token of entry i of g's list,
// one of app's, when it names no secret the app has. It names the entry by
// its place, never by what was written (entryText).
func missingTokenRefusal(g gateOwner, i int, app string) string {
	return fmt.Sprintf("%s names no secret of app %s: set the secret it means first (`sheerglass secret set %s <NAME>`), "+
		"or correct the entry; a token names a secret, never its value", g.entryText(i), app, app)
}

// tokenValueRefusal is why v can't be a gate token, "" when it can: at
// least spec.MinTokenBytes, and a whole header value as a client sends it
// (no comma, which joins two headers into one; no space or tab at either
// end, which a server takes off; no control character). Neither the value
// nor a part of it is said.
func tokenValueRefusal(place, name, v string) string {
	if len(v) < spec.MinTokenBytes {
		return fmt.Sprintf("%s names the secret %s, which is %d bytes; a gate token needs %d or more (`openssl rand -base64 32`)",
			place, name, len(v), spec.MinTokenBytes)
	}
	bad := strings.ContainsRune(v, ',') || strings.TrimLeft(v, " \t") != v || strings.TrimRight(v, " \t") != v ||
		strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f })
	if bad {
		return fmt.Sprintf("%s names the secret %s, whose value has a comma, a space or tab at one end, or a control character, "+
			"so no request carries it whole in a header; set another (`openssl rand -base64 32`)", place, name)
	}
	return ""
}

// needsVerifier reports whether a's lists have an entry the verifier
// decides: one with a token, or one with tailnet (sg-caddytailnet asks the
// verifier, at sg-edge's gateway as sg-caddy does, of every tailnet entry).
func needsVerifier(a *spec.App) bool { return a != nil && (len(gateTokens(a)) > 0 || a.UsesTailnet()) }

// gateEntries are the verifier's entries of a, app's spec as deployed:
// for each exposed domain (the route id), each token entry of its list
// with the MAC of the token's value, read from app's vault through sc,
// under key. A token that is missing, short or no header's value is an
// errDeployInvalid that names the secret, never its value.
func (s *Service) gateEntries(ctx context.Context, sc *store.Scoped, app string, a *spec.App, key []byte) (map[string][]model.VerifyEntry, error) {
	if len(key) != verifierKeyLen {
		return nil, errors.New("the verifier key is not 32 bytes")
	}
	appID, err := sc.AppIDByName(ctx, app)
	if err != nil {
		return nil, fmt.Errorf("the id of app %s: %w", app, err)
	}
	out := map[string][]model.VerifyEntry{}
	for _, e := range ingress.ExposedDomains(a) {
		for i, en := range e.List(a) {
			if en.Token == "" {
				continue
			}
			// A tailnet entry's token is checked as any (gateEntry makes it
			// the tailnet edge's entry, never the public edge's).
			v, err := s.vault.Resolve(ctx, sc, app, en.Token)
			if errors.Is(err, store.ErrNotFound) {
				return nil, errDeployInvalid{missingTokenRefusal(ownerOf(e), i, app)}
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", ownerOf(e).entryText(i), err)
			}
			if msg := tokenValueRefusal(ownerOf(e).place(), en.Token, v); msg != "" {
				return nil, errDeployInvalid{msg}
			}
			if ve, ok := gateEntry(e.Route.Domain, appID, en, key, v); ok {
				out[e.Route.Domain] = append(out[e.Route.Domain], ve)
			}
		}
	}
	return out, nil
}

// gateEntry is the verifier's entry of en, a token entry of route's list,
// whose token's value is v, under key, named by its secret: the public
// edge's, marked Public, or for an entry with tailnet the tailnet edge's,
// marked Tailnet with its tags and never Public (its token admits only a
// device of the box's tailnet: matchEntries never gives it to the public
// edge). It is the only maker of an app's entries (a deploy's, a token's
// set or deletion, a key's replacement). An entry with no token makes none
// (a tailnet entry without one has no secret to keep).
//
// Its MAC is over the route id (ingress.RouteID of domain and the app's id
// appID), which Sg-Route says: never a token of another app's route.
func gateEntry(domain, appID string, en spec.AllowEntry, key []byte, v string) (model.VerifyEntry, bool) {
	route := ingress.RouteID(domain, appID)
	if en.Token == "" {
		return model.VerifyEntry{}, false
	}
	h := gateHeader(en)
	e := model.VerifyEntry{
		Prefixes: slices.Clone(en.IPs), Header: h, Bearer: h == "Authorization",
		MAC: hex.EncodeToString(model.VerifyMAC(key, route, h, v)), Secret: en.Token, Public: !en.Tailnet,
	}
	if en.Tailnet {
		e.Tailnet, e.TailnetTags = true, slices.Clone(en.TailnetTags)
	}
	return e, true
}

// markPublic marks every entry of t Public when t was made before entries
// were marked (PublicMarked unset): no list could hold a tailnet entry then.
func markPublic(t *model.VerifyTable) {
	if t == nil || t.PublicMarked {
		return
	}
	for _, es := range t.Routes {
		for i := range es {
			es[i].Public = true
		}
	}
	t.PublicMarked = true
}

// putGateEntries gives frags[ingID], the app's fragment on the ingress
// node, the verifier's entries of a (gateEntries) under the node's key,
// made now if it is the first: what compose merges into the node's table.
// An app without a token entry gets none.
//
// It returns the SHA-256 of the key its hashes are under (nil when it made
// none), which the deploy's transaction checks again (gateKeyChanged): a
// key replaced meanwhile would leave them under one the node no longer
// has.
func (s *Service) putGateEntries(ctx context.Context, sc *store.Scoped, app string, a *spec.App, ingID string, frags map[string]*model.Assignment) ([]byte, error) {
	if len(gateTokens(a)) == 0 {
		// A tailnet entry without a token has no secret to keep, but the
		// verifier decides it, and its table goes with a key: made here when
		// there is none yet (one that can't be read is never made again).
		if a.UsesTailnet() && ingID != "" {
			if _, state, err := s.verifierKeyState(ctx, ingID); err != nil {
				return nil, err
			} else if state == GateKeyUnreadable {
				// As for a token: never made again by a deploy.
				return nil, errDeployInvalid{fmt.Sprintf("app %s exposes a list with a tailnet entry, which the verifier decides, and the verifier key of the ingress node %s can't be read; "+
					"an operator replaces it with `sheerglass platform verifier-key replace <node>`", app, ingID)}
			} else if state == GateKeyMissing {
				key, err := s.verifierKey(ctx, ingID)
				if err != nil {
					return nil, err
				}
				clear(key)
			}
		}
		return nil, nil
	}
	f := frags[ingID]
	if f == nil {
		return nil, fmt.Errorf("app %s exposes a list with a token, and has no fragment on the ingress node %s", app, ingID)
	}
	if _, state, err := s.verifierKeyState(ctx, ingID); err != nil {
		return nil, err
	} else if state == GateKeyUnreadable {
		// Never made again by a deploy: an operator looks, then replaces it.
		return nil, errDeployInvalid{fmt.Sprintf("app %s exposes a list with a token, and the verifier key of the ingress node %s can't be read; "+
			"an operator replaces it with `sheerglass platform verifier-key replace <node>`, which makes every app's token entries there again", app, ingID)}
	}
	key, err := s.verifierKey(ctx, ingID)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	routes, err := s.gateEntries(ctx, sc, app, a, key)
	if err != nil {
		return nil, err
	}
	f.Verify = &model.VerifyTable{Routes: routes, PublicMarked: true}
	sum := sha256.Sum256(key)
	return sum[:], nil
}

// gateKeyChanged reports whether the verifier key of nodeID, as the
// transaction tx sees it, is no longer the one whose SHA-256 is sum.
func (s *Service) gateKeyChanged(ctx context.Context, tx *store.Store, nodeID string, sum []byte) (bool, error) {
	key, _, err := s.verifierKeyIn(ctx, s.systemScope(s.settings.DefaultOrg()).In(tx), nodeID)
	if err != nil {
		return false, err
	}
	defer clear(key)
	now := sha256.Sum256(key)
	return key == nil || !bytes.Equal(now[:], sum), nil
}

// allowRefusal is why a's lists can't be served on the ingress node ingID
// ("" when they can), read through tx (the store, or the deploy's
// transaction) and sc, a handle on a's app bound to it: a token the app's
// vault lacks, or a list that needs the verifier where the node can't run
// it (an agent older than v0.21.0, no node key to seal the verifier's key
// to, a verifier port that is another listener's). A list of addresses
// alone needs none of it.
func (s *Service) allowRefusal(ctx context.Context, tx *store.Store, sc *store.Scoped, a *spec.App, ingID string) (string, error) {
	if msg := tailnetDNSRefusal(a); msg != "" {
		return msg, nil
	}
	// A tailnet list needs the pair: an agent that runs it, a node key and
	// the box's tailnet key (tailnet.go).
	if msg, err := s.tailnetRefusal(ctx, tx, sc.Org(), a, ingID); err != nil || msg != "" {
		return msg, err
	}
	toks := gateTokens(a)
	if len(toks) == 0 && a.UsesTailnet() && ingID != "" {
		// A tailnet entry is the verifier's as a token is: its port must be
		// one it can take (tailnetRefusal checked its agent and node key).
		snap, err := s.snapshot(ctx, sc.Org())
		if err != nil {
			return "", err
		}
		if whose := s.verifyPortClash(snap.Ingress); whose != "" {
			return fmt.Sprintf("app %s has a tailnet entry, which the verifier decides, and ingress.verify_port %d is also %s; set ingress.verify_port to a free port",
				a.Name, snap.Ingress.VerifyPort, whose), nil
		}
		return "", nil
	}
	if len(toks) == 0 || ingID == "" {
		return "", nil
	}
	held, err := s.vault.List(ctx, sc, a.Name)
	if err != nil {
		return "", err
	}
	for _, t := range toks {
		if !slices.ContainsFunc(held, func(m secrets.Masked) bool { return m.Name == t.name }) {
			return missingTokenRefusal(t.gateOwner, t.entry, a.Name), nil
		}
	}
	first := toks[0].place()
	node, err := tx.NodeName(ctx, ingID)
	if err != nil {
		return "", err
	}
	on, err := tx.NodeVerify(ctx, ingID)
	if err != nil {
		return "", err
	}
	if !on {
		return fmt.Sprintf("%s has a token, and the ingress node %s runs an agent older than v0.21.0, which can't check tokens; "+
			"upgrade it (see \"Upgrading\" in docs/install.md)", first, node), nil
	}
	if enc, _, err := tx.NodeKey(ctx, ingID); err != nil {
		return "", err
	} else if enc == "" {
		return fmt.Sprintf("%s has a token, and the ingress node %s has no node key, so its verifier key can't be sealed; "+
			"its agent makes one when it starts (see \"Upgrading\" in docs/install.md)", first, node), nil
	}
	snap, err := s.snapshot(ctx, sc.Org())
	if err != nil {
		return "", err
	}
	if whose := s.verifyPortClash(snap.Ingress); whose != "" {
		return fmt.Sprintf("%s has a token, and ingress.verify_port %d is also %s; set ingress.verify_port to a free port",
			first, snap.Ingress.VerifyPort, whose), nil
	}
	return "", nil
}

// verifyPortClash is whose port conf's verifier port is besides the
// verifier's ("" when it is free and one the verifier may take): the
// private or public listener's, Caddy's local port, the public entry's,
// or one no agent listens on (not below 1024).
func (s *Service) verifyPortClash(conf config.IngressConf) string {
	p := conf.VerifyPort
	switch {
	case p < 1 || p > 1023:
		return "a port the verifier can't take (it listens below 1024)"
	case p == 80 || p == 443:
		return "the public entry's port " + strconv.Itoa(p)
	case p == conf.LocalPort:
		return "the port of ingress.local_port"
	}
	for _, l := range []struct{ addr, what string }{{s.listen, "listen"}, {s.publicListen, "public_listen"}} {
		if _, port, err := net.SplitHostPort(l.addr); err == nil && port == strconv.Itoa(p) {
			return "the port of " + l.what
		}
	}
	return ""
}

// checkVerifyPortSave refuses a save of ingress.verify_port or
// ingress.local_port (in values) that leaves the verifier's port another's
// under the proposed settings conf (verifyPortClash): the gated routes
// would answer the fixed 403.
func (s *Service) checkVerifyPortSave(values map[string]json.RawMessage, conf config.IngressConf) error {
	_, v := values["ingress.verify_port"]
	_, l := values["ingress.local_port"]
	if !v && !l {
		return nil
	}
	if whose := s.verifyPortClash(conf); whose != "" {
		return serviceErr(KindInvalid, "ingress.verify_port %d would be %s, and the services whose expose.allow has a token would answer 403; choose two free ports",
			conf.VerifyPort, whose)
	}
	return nil
}

// nodeVerifier is the ingress node's verifier table and the address Caddy
// asks it at, for the routes hosted there; nil and "" when no route's list
// needs it, or when the node can't have one (its agent did not say verify=1,
// it has no node key, the key can't be read, sg-edge's gateway is not
// known, the port clashes): those lists are then the fixed 403. The
// entries are each app's as its fragment holds them (fragOf), for the
// routes it serves, and only those its route's list has (matchEntries).
// Peers are filled in by the caller, once the platform's containers are
// there.
//
// When the tailnet pair runs (tail), the routes it serves have the tailnet
// edge's entries too (tailnetVerifyEntries), and the table names each
// route's organisation (VerifyTable.Orgs), which the verifier bounds the
// tailnet checks of.
func (s *Service) nodeVerifier(ctx context.Context, tx *store.Store, node *store.NodeScoped, plat *platform, hosted []hostedRoute, tail *tailnetPart, fragOf func(org, app string) *model.Assignment) (*model.VerifyTable, string, error) {
	var need, tailNeed []hostedRoute
	for _, h := range hosted {
		if !h.route.Closed && h.route.Allow.NeedsVerifier() {
			need = append(need, h)
		}
	}
	if tail.runs() {
		for _, h := range tail.hosted {
			if !h.onTailnet().Closed && h.tailnet.NeedsVerifier() {
				tailNeed = append(tailNeed, h)
			}
		}
	}
	if len(need)+len(tailNeed) == 0 {
		return nil, "", nil
	}
	nodeID := node.Node()
	if _, _, err := node.NodeKey(ctx); errors.Is(err, store.ErrKeyHeld) {
		return nil, "", nil // sealAssignment refuses the node, with the reason
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, "", err
	}
	keyState := plat.verifyKeyState
	if keyState == "" && len(plat.verifyKey) != verifierKeyLen {
		keyState = GateKeyUnreadable
	}
	if word, err := s.gateProblem(ctx, tx, nodeID, plat.conf, keyState); err != nil || word != "" {
		return nil, "", err
	}
	gw, why := s.edgeGatewayFor(nodeID, plat.conf.EdgeSubnet)
	if why != "" {
		return nil, "", nil
	}
	t := &model.VerifyTable{Port: plat.conf.VerifyPort, Key: hex.EncodeToString(plat.verifyKey), Routes: map[string][]model.VerifyEntry{}}
	// By route id (Sg-Route as the route's config says it: the domain with
	// its app's id), so that a config older than the table never asks of
	// another app's entries.
	add := func(id string, h hostedRoute, es []model.VerifyEntry) {
		if len(es) == 0 || id == "" {
			return
		}
		t.Routes[id] = append(t.Routes[id], es...)
		if t.Orgs == nil {
			t.Orgs = map[string]string{}
		}
		t.Orgs[id] = h.org
	}
	for _, h := range need {
		f := fragOf(h.org, h.app)
		if f == nil || f.Verify == nil {
			continue
		}
		markPublic(f.Verify)
		add(h.route.Allow.RouteID, h, matchEntries(h.route.Allow, f.Verify.Routes[h.route.Domain]))
	}
	for _, h := range tailNeed {
		if h.tailnetRoute != nil {
			// Carried: the entries the node's table has, as they are.
			add(h.onTailnet().Allow.RouteID, h, h.tailnetEntries)
			continue
		}
		var stored []model.VerifyEntry
		if f := fragOf(h.org, h.app); f != nil && f.Verify != nil {
			markPublic(f.Verify)
			stored = f.Verify.Routes[h.route.Domain]
		}
		// The list's public token entries (in the public edge's, above)
		// hold on the tailnet edge too: they are the same route's.
		add(h.tailnet.RouteID, h, tailnetVerifyEntries(h.tailnet, stored))
	}
	a, b, two, err := ingress.ConnectorAddresses(plat.conf.EdgeSubnet)
	if err != nil {
		return nil, "", err
	}
	t.Proxies = []string{a.String()}
	if two {
		t.Proxies = append(t.Proxies, b.String())
	}
	if plat.direct != nil {
		// sg-caddypublic stands in front of sg-caddy for the app domains.
		_, pub, err := ingress.ProxyAddresses(plat.conf.EdgeSubnet)
		if err != nil {
			return nil, "", err
		}
		t.Proxies = append(t.Proxies, pub.String())
	}
	return t, net.JoinHostPort(gw.String(), strconv.Itoa(t.Port)), nil
}

// The gate words: why an ingress node's routes whose lists have a token
// answer the fixed 403 (gateProblem), besides GateKeyMissing and
// GateKeyUnreadable. NodeStatus.Gate carries one, and WarnGateClosed's
// message names it.
const (
	GateAgentTooOld    = "agent-too-old"
	GateNoNodeKey      = "no-node-key"
	GatePortClash      = "verify-port-clash"
	GateGatewayUnknown = "gateway-unknown"
	GateGatewayRefused = "gateway-refused"
	// GateNotListening: the node's last report said its verifier, with a
	// table, has not listened at its port for a while (the port taken,
	// sg-edge's bridge not found). Only Status says it (gateStatus): the
	// table stands, so that the verifier keeps trying.
	GateNotListening = "verifier-not-listening"
	// The words of one app's gate, which the server closed itself.
	GateClosedUntilDeploy = "closed-until-deploy"
	GateTokenNotAdmitted  = "token-not-admitted"
)

// gateProblem is the gate word of why node nodeID can't check tokens, read
// through q, under the box's ingress settings conf and the state of its
// verifier key (verifierKeyState); "" when it can. Composition (nodeVerifier)
// and Status read it alike.
func (s *Service) gateProblem(ctx context.Context, q *store.Store, nodeID string, conf config.IngressConf, keyState string) (string, error) {
	on, err := q.NodeVerify(ctx, nodeID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if !on {
		return GateAgentTooOld, nil
	}
	enc, _, err := q.NodeKey(ctx, nodeID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	switch {
	case enc == "":
		return GateNoNodeKey, nil
	case keyState != "":
		return keyState, nil
	case s.verifyPortClash(conf) != "":
		return GatePortClash, nil
	}
	switch _, why := s.edgeGatewayFor(nodeID, conf.EdgeSubnet); why {
	case RouteGatewayUnknown:
		return GateGatewayUnknown, nil
	case RouteGatewayRefused:
		return GateGatewayRefused, nil
	}
	return "", nil
}

// gateStatus is the gate word Status and the app's page show of node
// nodeID: gateProblem's, else verifier-not-listening when the node's last
// report said so. Composition reads gateProblem alone: a table taken away
// for want of a listener would end the listener's tries.
func (s *Service) gateStatus(ctx context.Context, q *store.Store, nodeID string, conf config.IngressConf, keyState string) (string, error) {
	word, err := s.gateProblem(ctx, q, nodeID, conf, keyState)
	if err != nil || word != "" {
		return word, err
	}
	if s.verifierQuiet.said(nodeID) {
		return GateNotListening, nil
	}
	return "", nil
}

// quietVerifiers are the nodes whose last report said their verifier can't
// listen (Report.VerifierNotListening). Kept in memory: a restarted server
// hears it again at the node's next report.
type quietVerifiers struct {
	mu    sync.Mutex
	nodes map[string]bool
}

func (q *quietVerifiers) note(nodeID string, quiet bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !quiet {
		delete(q.nodes, nodeID)
		return
	}
	if q.nodes == nil {
		q.nodes = map[string]bool{}
	}
	q.nodes[nodeID] = true
}

func (q *quietVerifiers) said(nodeID string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.nodes[nodeID]
}

// gateWords are what WarnGateClosed says of each gate word.
var gateWords = map[string]string{
	GateAgentTooOld:    "the ingress node's agent is older than v0.21.0 and can't check tokens; upgrade it (see \"Upgrading\" in docs/install.md)",
	GateNoNodeKey:      "the ingress node has no node key, so its verifier key can't be sealed to it; its agent makes one when it starts (see \"Upgrading\" in docs/install.md)",
	GateKeyMissing:     "the ingress node's verifier key is gone; an operator makes a new one (`sheerglass platform verifier-key replace <node>`)",
	GateKeyUnreadable:  "the ingress node's verifier key can't be read; an operator replaces it (`sheerglass platform verifier-key replace <node>`)",
	GatePortClash:      "ingress.verify_port is also the port of another listener; set it to a free port",
	GateGatewayUnknown: "the ingress node has not reported sg-edge's gateway yet, where its verifier listens; it does at its next report",
	GateNotListening:   "the ingress node's verifier has not listened at ingress.verify_port on sg-edge's gateway for a while (another program has the port there, or sg-edge's bridge can't be found), so Caddy's checks of tokens fail; its agent tries again each second and its log says why (sudo journalctl -u sheerglass-agent), and its next report after it listens opens the gate",
	GateGatewayRefused: "the ingress node reported an address that is none of ingress.edge_subnet's gateway addresses as sg-edge's gateway, where its verifier listens, so it is not dialled; check the node (its next report of the real gateway opens the gate)",
}

// appGateWords are what WarnGateClosed says of the words of one app's
// gate, which the server closed itself.
var appGateWords = map[string]string{
	GateClosedUntilDeploy: "a token of it was set or deleted while its record on the ingress node, or its deployed spec, couldn't be read, so SheerGlass closed its gate there; deploy the app again to open it",
	GateTokenNotAdmitted:  "a token its list names is not admitted: its secret was deleted, or set to a value that can be no token, or set while the verifier key couldn't be read; set it again (`sheerglass secret set`)",
}

// appGate is one app's gate word (gateClosed), and its fragment on the
// ingress node (nil for a gate the server closed).
type appGate struct {
	app, word string
	f         *model.Assignment
}

// gateClosed is, for the apps of sc whose fragment on the box's ingress
// node holds a verifier table (their lists have a token) or whose gate
// there the server closed (verify_closed), each one's gate word when its
// gate refuses what its lists name, with the box's ingress node:
//   - the node's word (gateProblem) when the node can't check tokens,
//     whatever the app's own gate says;
//   - closed-until-deploy for a gate the server closed;
//   - token-not-admitted when a token of the deployed lists has no entry.
//
// Only app is read unless app is "".
func (s *Service) gateClosed(ctx context.Context, sc *store.Scoped, app string) (ingID string, closed []appGate, err error) {
	box, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil || ingID == "" {
		return "", nil, err
	}
	var rows []fragmentRow
	if app != "" {
		rows, err = appFragmentRows(ctx, sc, app)
	} else {
		rows, err = fragmentRows(ctx, sc)
	}
	if err != nil {
		return "", nil, err
	}
	type gated struct {
		app    string
		closed bool
		f      *model.Assignment
	}
	var gs []gated
	for _, r := range rows {
		if r.node != ingID {
			continue
		}
		if r.verifyClosed {
			gs = append(gs, gated{app: r.app, closed: true})
			continue
		}
		var f model.Assignment
		if r.damaged != nil || json.Unmarshal([]byte(r.fragment), &f) != nil {
			continue
		}
		// A list with a tailnet entry and no token is the verifier's too,
		// with no table in the fragment.
		if f.Verify == nil && !appUsesTailnet(ctx, sc, r.app) {
			continue
		}
		gs = append(gs, gated{app: r.app, f: &f})
	}
	if len(gs) == 0 {
		return "", nil, nil
	}
	_, keyState, err := s.verifierKeyState(ctx, ingID)
	if err != nil {
		return "", nil, err
	}
	node, err := s.gateStatus(ctx, s.st, ingID, box.Ingress, keyState)
	if err != nil {
		return "", nil, err
	}
	for _, g := range gs {
		// The node's word first: a node that can't check tokens closes the
		// whole host, which says more than the app's own closed gate.
		switch {
		case node != "":
			closed = append(closed, appGate{g.app, node, g.f})
		case g.closed:
			closed = append(closed, appGate{g.app, GateClosedUntilDeploy, nil})
		case tokenNotAdmitted(ctx, sc, g.app, g.f):
			closed = append(closed, appGate{g.app, GateTokenNotAdmitted, g.f})
		}
	}
	return ingID, closed, nil
}

// tokenNotAdmitted reports whether a token entry of app's deployed lists
// has no entry in f, its fragment on the ingress node. A spec that can't
// be read tells nothing.
func tokenNotAdmitted(ctx context.Context, sc *store.Scoped, app string, f *model.Assignment) bool {
	return slices.ContainsFunc(gatedLists(ctx, sc, app, f), func(g gatedList) bool { return g.missing })
}

// gatedList is an exposed list of an app's deployed spec that names a
// token: its owner, and whether one of its tokens has no entry in the
// app's fragment on the ingress node.
type gatedList struct {
	owner   gateOwner
	missing bool
}

// gatedLists are the lists of app's deployed spec (its effective lists)
// that name a token, each with whether f, its fragment on the ingress node,
// lacks an entry for one of them (nil f: none is looked for). A spec that
// can't be read tells nothing.
func gatedLists(ctx context.Context, sc *store.Scoped, app string, f *model.Assignment) []gatedList {
	raw, _, err := sc.LatestSpec(ctx, app)
	if err != nil {
		return nil
	}
	sp, err := effectiveSpec(ctx, sc, app, raw)
	if err != nil {
		return nil
	}
	var out []gatedList
	for _, e := range ingress.ExposedDomains(sp) {
		g, named := gatedList{owner: ownerOf(e)}, false
		for _, en := range e.List(sp) {
			if en.Token == "" {
				continue
			}
			named = true
			h := gateHeader(en)
			if f != nil && f.Verify != nil && !slices.ContainsFunc(f.Verify.Routes[e.Route.Domain], func(v model.VerifyEntry) bool {
				return v.Secret == en.Token && v.Header == h
			}) {
				g.missing = true
			}
		}
		if named {
			out = append(out, g)
		}
	}
	return out
}

// serviceGates are the gate words of app's exposed services, read through
// sc, by service (ServiceAccess.Gate): for each service whose deployed list
// names a token and whose gate refuses them, the ingress node's word when
// it can't check tokens (the whole host answers the fixed 403), or
// closed-until-deploy when the server closed the app's gate, on every such
// service; token-not-admitted only on a service one of whose own tokens has
// no entry. A service of addresses alone has none.
func (s *Service) serviceGates(ctx context.Context, sc *store.Scoped, app string) (map[string]string, error) {
	services, _, err := s.listGates(ctx, sc, app)
	return services, err
}

// listGates are serviceGates, and the same of app's routes by name.
func (s *Service) listGates(ctx context.Context, sc *store.Scoped, app string) (services, routes map[string]string, err error) {
	_, closed, err := s.gateClosed(ctx, sc, app)
	if err != nil || len(closed) == 0 {
		return nil, nil, err
	}
	g := closed[0]
	services, routes = map[string]string{}, map[string]string{}
	for _, l := range gatedLists(ctx, sc, app, g.f) {
		if g.word == GateTokenNotAdmitted && !l.missing {
			continue
		}
		switch {
		case l.owner.service != "":
			services[l.owner.service] = g.word
		case l.owner.route != "":
			routes[l.owner.route] = g.word
		}
	}
	return services, routes, nil
}

// gateWarning is WarnGateClosed's message of app's gate word: a node word
// closes every route whose list has a token; verifier-not-listening, with
// the routes as they are, refuses requests with a token and tailnet entries
// while ips entries still admit; one of the app's own refuses its tokens.
func gateWarning(app, word string) string {
	switch {
	case word == GateNotListening:
		return fmt.Sprintf("The services of %s whose expose.allow has a token or a tailnet entry refuse with 403 the requests that carry a token, and the tailnet entries, while their ips entries still admit (%s): %s", app, word, gateWords[word])
	case appGateWords[word] != "":
		return fmt.Sprintf("The gate of %s refuses tokens its expose.allow names (%s): %s", app, word, appGateWords[word])
	}
	return fmt.Sprintf("The services of %s whose expose.allow has a token or a tailnet entry answer 403 to every request (%s): %s", app, word, gateWords[word])
}

// gateClosedWarnings are the WarnGateClosed warnings of sc's apps (only
// app's unless app is ""), and the gate word is set on the ingress node
// in nodes: the node's own when it can't check tokens, else one app's
// (closed-until-deploy before token-not-admitted).
func (s *Service) gateClosedWarnings(ctx context.Context, sc *store.Scoped, app string, nodes []NodeStatus) ([]Warning, error) {
	ingID, closed, err := s.gateClosed(ctx, sc, app)
	if err != nil || len(closed) == 0 {
		return nil, err
	}
	rank := func(w string) int {
		switch w {
		case GateTokenNotAdmitted:
			return 0
		case GateClosedUntilDeploy:
			return 1
		}
		return 2
	}
	word := ""
	var out []Warning
	for _, c := range closed {
		if word == "" || rank(c.word) > rank(word) {
			word = c.word
		}
		out = append(out, Warning{Kind: WarnGateClosed, Key: c.app, Message: gateWarning(c.app, c.word)})
	}
	for i := range nodes {
		if nodes[i].ID == ingID {
			nodes[i].Gate = word
		}
	}
	return out, nil
}

// gatePendingWarnings are the WarnGatePending warnings of the nodes in
// nodes, whose GatePending they set: a node with a change due in the
// database (MarkRecomposeDue), where one of sc's apps has a fragment with a
// verifier table, one whose gate the server closed, or one that can't be
// read. A node no app of sc's is gated on says nothing of another
// organisation's change, and the words are the node's alone: they claim
// nothing of whose change it was, nor of the reader's own tokens.
func (s *Service) gatePendingWarnings(ctx context.Context, sc *store.Scoped, nodes []NodeStatus) ([]Warning, error) {
	var out []Warning
	var rows []fragmentRow
	read := false
	for i := range nodes {
		due, err := s.st.RecomposeDue(ctx, nodes[i].ID)
		if errors.Is(err, store.ErrNotFound) || err == nil && due == 0 {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !read {
			if rows, err = fragmentRows(ctx, sc); err != nil {
				return nil, err
			}
			read = true
		}
		if !slices.ContainsFunc(rows, func(r fragmentRow) bool {
			if r.node != nodes[i].ID {
				return false
			}
			var f model.Assignment
			return r.verifyClosed || r.damaged != nil || json.Unmarshal([]byte(r.fragment), &f) != nil || f.Verify != nil
		}) {
			continue
		}
		nodes[i].GatePending = true
		out = append(out, Warning{Kind: WarnGatePending, Key: nodes[i].Name, Message: fmt.Sprintf(
			"Node %s: this node's gate table is waiting for an update (gate-pending): a change to what its verifier admits could not be composed into its assignment yet, so the node checks by the table it has; each poll of the node tries again, and the server log says why it failed",
			nodes[i].Name)})
	}
	return out, nil
}

// matchEntries are those of es (an app's stored entries for a route,
// marked: markPublic) that are Public and that an entry of l, the route's
// list as the public edge's Caddy is given it, has: the same token's name
// (unless l was read back from Caddy's config, which holds none), the same
// header and the same address ranges. One the list no longer has (a list
// changed since the hashes were made) is left out: the verifier never
// admits more than the list says. One not marked Public, or marked Tailnet
// (a tailnet entry's), is left out whatever the list: a list read back
// holds no names to tell it by. The token's name and the mark stay with the
// fragment: the node is given neither.
func matchEntries(l *ingress.Allow, es []model.VerifyEntry) []model.VerifyEntry {
	var out []model.VerifyEntry
	for _, e := range es {
		if !e.Public || e.Tailnet || len(e.TailnetTags) > 0 || e.Bearer != (e.Header == "Authorization") {
			continue
		}
		if slices.ContainsFunc(l.Entries, func(r ingress.AllowRule) bool {
			if r.Slot < 0 || r.Slot >= len(l.TokenHeaders) || l.TokenHeaders[r.Slot] != e.Header || len(r.Prefixes) != len(e.Prefixes) {
				return false
			}
			if r.Token != "" && r.Token != e.Secret {
				return false
			}
			for i, p := range r.Prefixes {
				if p.String() != e.Prefixes[i] {
					return false
				}
			}
			return true
		}) {
			out = append(out, model.VerifyEntry{Prefixes: slices.Clone(e.Prefixes), Header: e.Header, Bearer: e.Bearer, MAC: e.MAC})
		}
	}
	return out
}

// verifyPeers are the names of a's containers whose address on sg-edge may
// ask the verifier: sg-caddy, sg-caddypublic, and sg-tailnet, whose
// namespace sg-caddytailnet shares (it has no address of its own); a
// tailnet entry holds only for a check from sg-tailnet's.
func verifyPeers(a *model.Assignment) []string {
	var out []string
	for _, c := range a.Containers {
		if c.Name == ingress.CaddyName || c.Name == ingress.CaddyPublicName || c.Name == ingress.TailnetName {
			out = append(out, c.Name)
		}
	}
	return out
}

// sealVerify seals t's key (the hex of its 32 bytes) to pub, bound to
// (seal.VerifierBinding, seal.VerifierKeyName); a nil t is nothing to seal.
// A key that is sealed already, or no key, is refused.
func sealVerify(pub seal.PublicKey, t *model.VerifyTable) error {
	if t == nil {
		return nil
	}
	if t.KeySealed {
		return errors.New("the verifier's key: already sealed")
	}
	if t.Key == "" {
		return errors.New("the verifier's table has no key")
	}
	sv, err := seal.Seal(pub, seal.VerifierBinding, seal.VerifierKeyName, t.Key)
	if err != nil {
		return fmt.Errorf("sealing the verifier's key: %w", err)
	}
	t.Key, t.KeySealed = sv, true
	return nil
}

// gateUses are the services and routes of a whose lists name the secret
// name.
func gateUses(a *spec.App, name string) []gateOwner {
	var out []gateOwner
	for _, t := range gateTokens(a) {
		if t.name == name && !slices.Contains(out, t.gateOwner) {
			out = append(out, t.gateOwner)
		}
	}
	return out
}

// gateOutcome is what regate did to a token's entries: how many it made
// the value's (admitted) or took out (removed), and why a value was not
// admitted: refused (the value can be no token), noKey (the ingress
// node's verifier key can't be read). damaged and specUnread say that the
// app's gate on a node was closed until its next deploy (verify_closed),
// as its record there can't be read, or its deployed spec can't, on a set.
// nodes are those whose fragments changed; paths the lists that name the
// token.
type gateOutcome struct {
	admitted, removed   int
	refused             string
	noKey               bool
	damaged, specUnread bool
	nodes               []string
	paths               []string
	places              []string // the lists' places, as a deploy names them
}

// valueRefused is the refusal of a set of name to value when a list of the
// app names it and value can be no gate token, in a deploy's words
// (tokenValueRefusal); nil otherwise. Returned inside the set's
// transaction, it stores nothing: the token keeps its value.
func (o gateOutcome) valueRefused(name, value string) error {
	if len(o.places) == 0 {
		return nil
	}
	if msg := tokenValueRefusal(o.places[0], name, value); msg != "" {
		return serviceErr(KindInvalid, "%s; nothing was stored, so %s keeps its value", msg, name)
	}
	return nil
}

// notice is what a set of the secret name of app says of o: what
// happened, never more; "" when no gate names it and nothing changed.
func (o gateOutcome) notice(app, name string) string {
	closedWhy := ""
	switch {
	case o.damaged:
		closedWhy = "its record on the ingress node can't be read"
	case o.specUnread:
		closedWhy = "its deployed spec can't be read"
	}
	if len(o.paths) == 0 {
		if closedWhy == "" {
			return ""
		}
		// The spec can't be read: whether a list names the secret isn't
		// known, so nothing calls it a gate token.
		return fmt.Sprintf("%s is set; %s's gate on the ingress node is closed until the app is deployed again, as %s", name, app, closedWhy)
	}
	var parts []string
	switch {
	case o.admitted > 0:
		parts = append(parts, "the gate admits the new value from now on, and no longer the old one; no container of "+app+" is recreated")
	case o.refused != "":
		parts = append(parts, "the gate does not admit it: "+o.refused+"; it admits no value of "+name+" until one that can be a token is set")
	case o.noKey:
		parts = append(parts, "the ingress node's verifier key can't be read, so the gate admits no value of "+name+" until an operator replaces it (`sheerglass platform verifier-key replace <node>`)")
	case closedWhy == "":
		parts = append(parts, "the gate takes the value at the app's next deploy")
	}
	if closedWhy != "" {
		parts = append(parts, "the app's gate is closed on a node until the app is deployed again, as "+closedWhy)
	}
	return name + " is a gate token of " + strings.Join(o.paths, ", ") + ": " + strings.Join(parts, "; ")
}

// tokenValueReason is why v can be no gate token, in a few words; "" when
// it can be one.
func tokenValueReason(v string) string {
	if len(v) < spec.MinTokenBytes {
		return fmt.Sprintf("it is too short (%d bytes; a gate token needs %d or more)", len(v), spec.MinTokenBytes)
	}
	if tokenValueRefusal("", "", v) != "" {
		return "it has a comma, a space or tab at one end, or a control character, so no request carries it whole in a header"
	}
	return ""
}

// holdsToken reports whether t holds an entry of the token name.
func holdsToken(t *model.VerifyTable, name string) bool {
	if t == nil {
		return false
	}
	for _, es := range t.Routes {
		if slices.ContainsFunc(es, func(e model.VerifyEntry) bool { return e.Secret == name }) {
			return true
		}
	}
	return false
}

// regate makes app's verifier entries of the token name what the secret is
// now, in the transaction tx that sets (value) or deletes (value nil) it,
// through in (app's handle bound to tx). Everything is read there: the
// app's fragments, its latest spec and each node's verifier key, so a
// deploy that committed before is seen. For each fragment that holds a
// verifier table, the token's entries are taken out and, on a set of a
// value that can be a token under a key that can be read, made again for
// each entry of the deployed lists that names it (so a set after a
// deletion admits it again). A fragment that can't be read, of an app
// whose lists may name the token, is closed: its entries carried from the
// node's stored table are dropped until the next deploy. Nothing else of
// a fragment changes, so the recompose that follows changes the
// verifier's table alone.
func (s *Service) regate(ctx context.Context, tx *store.Store, in *store.Scoped, app, name string, value *string) (gateOutcome, error) {
	var o gateOutcome
	var sp *spec.App
	if raw, _, err := in.LatestSpec(ctx, app); err == nil {
		if a, err := effectiveSpec(ctx, in, app, raw); err == nil {
			sp = a
		}
	} else if !errors.Is(err, store.ErrNotFound) && !unreadable(err) {
		return o, err
	}
	if sp != nil {
		for _, g := range gateUses(sp, name) {
			o.paths = append(o.paths, g.path())
			o.places = append(o.places, g.place())
		}
	}
	rows, err := appFragmentRows(ctx, in, app)
	if err != nil {
		return o, err
	}
	sys := s.systemScope(s.settings.DefaultOrg()).In(tx)
	for _, r := range rows {
		closeRow := func() error {
			if r.verifyClosed {
				return nil
			}
			if _, err := in.Q().ExecContext(ctx, `UPDATE app_fragments SET verify_closed=1
				WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND node_id=@node`,
				sql.Named("app", app), sql.Named("node", r.node)); err != nil {
				return err
			}
			o.nodes = append(o.nodes, r.node)
			return nil
		}
		if r.damaged != nil {
			if sp == nil || len(o.paths) > 0 {
				if err := closeRow(); err != nil {
					return o, err
				}
				o.damaged = true
			}
			continue
		}
		var f model.Assignment
		if err := json.Unmarshal([]byte(r.fragment), &f); err != nil || f.Verify == nil || r.verifyClosed {
			continue
		}
		if sp == nil && value != nil && holdsToken(f.Verify, name) {
			// A set whose deployed lists can't be read: the token's entries
			// can't be made again, so the app's gate here is closed until
			// its next deploy, as for a record that can't be read.
			if err := closeRow(); err != nil {
				return o, err
			}
			o.specUnread = true
			continue
		}
		if !holdsToken(f.Verify, name) && (value == nil || len(o.paths) == 0) {
			continue
		}
		var key []byte
		if value != nil {
			if key, _, err = s.verifierKeyIn(ctx, sys, r.node); err != nil {
				return o, err
			}
		}
		markPublic(f.Verify) // saved only with a change of its own
		before, _ := json.Marshal(f.Verify)
		for domain, es := range f.Verify.Routes {
			kept := slices.DeleteFunc(slices.Clone(es), func(e model.VerifyEntry) bool { return e.Secret == name })
			o.removed += len(es) - len(kept)
			f.Verify.Routes[domain] = kept
		}
		if value != nil {
			reason := tokenValueReason(*value)
			switch {
			case reason != "":
				o.refused = reason
			case len(key) != verifierKeyLen:
				o.noKey = true
			case sp != nil:
				appID, err := in.AppIDByName(ctx, app)
				if err != nil {
					return o, err
				}
				for _, e := range ingress.ExposedDomains(sp) {
					for _, en := range e.List(sp) {
						if en.Token != name {
							continue
						}
						if ve, ok := gateEntry(e.Route.Domain, appID, en, key, *value); ok {
							f.Verify.Routes[e.Route.Domain] = append(f.Verify.Routes[e.Route.Domain], ve)
							o.admitted++
						}
					}
				}
			}
			clear(key)
		}
		for domain, es := range f.Verify.Routes {
			if len(es) == 0 {
				delete(f.Verify.Routes, domain)
			}
		}
		if after, _ := json.Marshal(f.Verify); string(after) == string(before) {
			continue
		}
		b, err := json.Marshal(&f)
		if err != nil {
			return o, err
		}
		sealed, err := sealFragment(ctx, in, app, r.node, b)
		if err != nil {
			return o, err
		}
		if _, err := in.Q().ExecContext(ctx, `UPDATE app_fragments SET fragment_enc=@fragment
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND node_id=@node`,
			sql.Named("fragment", sealed), sql.Named("app", app), sql.Named("node", r.node)); err != nil {
			return o, err
		}
		o.nodes = append(o.nodes, r.node)
	}
	return o, nil
}

// gatePending is what a set, a deletion or a fill-in of a gate token says
// when its ingress node could not be composed after it committed: the
// change stands, and the old value is admitted until the node is told.
const gatePending = "the ingress node is not told yet, so until its table is updated the old value is still admitted (and a new one refused); it is tried again at each poll of the node, and `sheerglass status` says `gate-pending` until then"

// regated recomposes o's nodes, whose fragments regate changed for app's
// secret name, after the change committed: the verifier then checks the
// value as it is now. A failure is logged, the nodes are marked in the
// database for a recompose that each one's next poll makes before it is
// answered (MarkRecomposeDue: a restart keeps it, and Status says
// gate-pending until then), and gatePending is returned ("" when none
// failed).
func (s *Service) regated(ctx context.Context, app, name string, o gateOutcome) string {
	if len(o.nodes) == 0 {
		return ""
	}
	err := error(nil)
	if h := s.beforeRegatedRecompose.Load(); h != nil {
		err = (*h)()
	}
	if err == nil {
		_, err = s.recompose(ctx, o.nodes, nil, false)
	}
	if err != nil {
		log.Printf("sheerglassd: api: recompose %s after the gate token %s of %s changed: %v; it is made again at the node's next poll", strings.Join(o.nodes, ", "), name, app, err)
		for _, n := range o.nodes {
			s.markRecomposeDue(ctx, n)
		}
		return gatePending
	}
	return ""
}

// markRecomposeDue marks nodeID for a recompose at its next poll, in the
// database (MarkRecomposeDue); in memory too when that fails, so this
// server's polls still make it.
func (s *Service) markRecomposeDue(ctx context.Context, nodeID string) {
	if err := s.st.MarkRecomposeDue(context.WithoutCancel(ctx), nodeID); err != nil {
		log.Printf("sheerglassd: api: node %s: keep its due recompose: %v; this server's next poll of it makes it", nodeID, err)
		s.recomposeDue.Store(nodeID, true)
	}
}

// recomposeDueNode recomposes nodeID when a change to it could not be
// composed (marked in the database, or in recomposeDue): the node's poll
// calls it before it reads its assignment, so the node is never sent the
// older table after a poll that could compose. A failure keeps it due, for
// the next poll; a success clears the marks it saw.
func (s *Service) recomposeDueNode(ctx context.Context, nodeID string) {
	_, inMemory := s.recomposeDue.Load(nodeID)
	seen, err := s.st.RecomposeDue(ctx, nodeID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		log.Printf("sheerglassd: api: node %s: read whether a recompose is due: %v", nodeID, err)
	}
	if !inMemory && seen == 0 {
		return
	}
	if _, err := s.recompose(ctx, []string{nodeID}, nil, false); err != nil {
		// A lasting failure is logged at most once a minute.
		now := s.now()
		if last, ok := s.recomposeDueLogged.Load(nodeID); !ok || now.Sub(last.(time.Time)) >= time.Minute {
			s.recomposeDueLogged.Store(nodeID, now)
			log.Printf("sheerglassd: api: node %s: its due recompose failed again; it is tried at each poll: %v", nodeID, err)
		}
		return
	}
	s.recomposeDue.Delete(nodeID)
	s.recomposeDueLogged.Delete(nodeID)
	if seen > 0 {
		if err := s.st.ClearRecomposeDue(ctx, nodeID, seen); err != nil {
			log.Printf("sheerglassd: api: node %s: clear its due recompose: %v", nodeID, err)
		}
	}
}

// gateWarning is what a deploy of a, app's spec, says when its lists need
// the verifier of the ingress node ingID (called node: a token, or a
// tailnet entry, needsVerifier) and the route can't have it yet: the node has not reported sg-edge's gateway, where the
// verifier listens, so those services answer the fixed 403 until it does
// (its report recomposes the node). "" otherwise.
func (s *Service) gateWarning(app string, a *spec.App, ingID, node string) string {
	if ingID == "" || !needsVerifier(a) {
		return ""
	}
	if _, ok := s.edgeGW.get(ingID); ok {
		return ""
	}
	return fmt.Sprintf("app %s: the ingress node %s has not reported sg-edge's gateway yet, where its verifier listens, so the services whose lists have a token or tailnet answer 403 until it does (its agent reports it once sg-edge is made)",
		app, node)
}
