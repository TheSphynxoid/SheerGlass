package api

import (
	"context"
	"crypto/sha256"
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
//     setting) reads the stored hashes and never a token: a token's new
//     value takes effect at the app's next deploy, and SetSecret says so.
//   - The table. compose merges every app's hashes for the routes it
//     serves into the ingress node's Assignment.Verify (nodeVerifier), with
//     the key, the port, the Caddys that may ask (Peers) and cloudflared's
//     slots (Proxies), and gives sg-caddy the verifier's address. A route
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
	def := s.settings.DefaultOrg()
	v, err := s.vault.Resolve(ctx, s.systemScope(def), ingress.PlatformApp, verifierKeyName(nodeID))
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

// gateTokens are the token entries of a's services' lists, by service in
// name order, each in its list's order.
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
				out = append(out, gateToken{service: sn, entry: i, name: e.Token, header: gateHeader(e)})
			}
		}
	}
	return out
}

type gateToken struct {
	service string
	entry   int
	name    string // the secret's name
	header  string // canonical
}

// gateHeader is the header e's token comes in, canonical: Authorization
// (as "Bearer <token>") when e names none.
func gateHeader(e spec.AllowEntry) string {
	if e.Header == "" {
		return "Authorization"
	}
	return spec.CanonicalHeader(e.Header)
}

// missingTokenRefusal is the refusal of a list that names a secret the app
// does not have.
func missingTokenRefusal(service, name, app string) string {
	return fmt.Sprintf("service %q: expose.allow names the secret %s, which app %s does not have: `sheerglass secret set %s %s`",
		service, name, app, app, name)
}

// tokenValueRefusal is why v can't be a gate token, "" when it can: at
// least spec.MinTokenBytes, and a whole header value as a client sends it
// (no comma, which joins two headers into one; no space or tab at either
// end, which a server takes off; no control character). Neither the value
// nor a part of it is said.
func tokenValueRefusal(service, name, v string) string {
	if len(v) < spec.MinTokenBytes {
		return fmt.Sprintf("service %q: expose.allow names the secret %s, which is %d bytes; a gate token needs %d or more (`openssl rand -base64 32`)",
			service, name, len(v), spec.MinTokenBytes)
	}
	bad := strings.ContainsRune(v, ',') || strings.TrimLeft(v, " \t") != v || strings.TrimRight(v, " \t") != v ||
		strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f })
	if bad {
		return fmt.Sprintf("service %q: expose.allow names the secret %s, whose value has a comma, a space or tab at one end, or a control character, "+
			"so no request carries it whole in a header; set another (`openssl rand -base64 32`)", service, name)
	}
	return ""
}

// needsVerifier reports whether a's lists have an entry the verifier
// decides: one with a token.
func needsVerifier(a *spec.App) bool { return len(gateTokens(a)) > 0 }

// gateEntries are the verifier's entries of a, app's spec as deployed:
// for each exposed domain (the route id), each token entry of its list
// with the MAC of the token's value, read from app's vault through sc,
// under key. A token that is missing, short or no header's value is an
// errDeployInvalid that names the secret, never its value.
func (s *Service) gateEntries(ctx context.Context, sc *store.Scoped, app string, a *spec.App, key []byte) (map[string][]model.VerifyEntry, error) {
	if len(key) != verifierKeyLen {
		return nil, errors.New("the verifier key is not 32 bytes")
	}
	out := map[string][]model.VerifyEntry{}
	for _, e := range ingress.ExposedDomains(a) {
		for _, en := range a.Services[e.Service].Expose.Allow {
			if en.Token == "" {
				continue
			}
			v, err := s.vault.Resolve(ctx, sc, app, en.Token)
			if errors.Is(err, store.ErrNotFound) {
				return nil, errDeployInvalid{missingTokenRefusal(e.Service, en.Token, app)}
			}
			if err != nil {
				return nil, fmt.Errorf("the gate token %s of service %s: %w", en.Token, e.Service, err)
			}
			if msg := tokenValueRefusal(e.Service, en.Token, v); msg != "" {
				return nil, errDeployInvalid{msg}
			}
			h := gateHeader(en)
			out[e.Route.Domain] = append(out[e.Route.Domain], model.VerifyEntry{
				Prefixes: slices.Clone(en.IPs), Header: h, Bearer: h == "Authorization",
				MAC: hex.EncodeToString(model.VerifyMAC(key, e.Route.Domain, h, v)), Secret: en.Token,
			})
		}
	}
	return out, nil
}

// putGateEntries gives frags[ingID], the app's fragment on the ingress
// node, the verifier's entries of a (gateEntries) under the node's key,
// made now if it is the first: what compose merges into the node's table.
// An app without a token entry gets none.
func (s *Service) putGateEntries(ctx context.Context, sc *store.Scoped, app string, a *spec.App, ingID string, frags map[string]*model.Assignment) error {
	if !needsVerifier(a) {
		return nil
	}
	f := frags[ingID]
	if f == nil {
		return fmt.Errorf("app %s exposes a list with a token, and has no fragment on the ingress node %s", app, ingID)
	}
	if _, state, err := s.verifierKeyState(ctx, ingID); err != nil {
		return err
	} else if state == GateKeyUnreadable {
		// Never made again by a deploy: an operator looks, then replaces it.
		return errDeployInvalid{fmt.Sprintf("app %s exposes a list with a token, and the verifier key of the ingress node %s can't be read; "+
			"an operator replaces it with `sheerglass platform verifier-key replace <node>`, which makes every app's token entries there again", app, ingID)}
	}
	key, err := s.verifierKey(ctx, ingID)
	if err != nil {
		return err
	}
	defer clear(key)
	routes, err := s.gateEntries(ctx, sc, app, a, key)
	if err != nil {
		return err
	}
	f.Verify = &model.VerifyTable{Routes: routes}
	return nil
}

// allowRefusal is why a's lists can't be served on the ingress node ingID
// ("" when they can), read through tx (the store, or the deploy's
// transaction) and sc, a handle on a's app bound to it: a token the app's
// vault lacks, or a list that needs the verifier where the node can't run
// it (an agent older than v0.21.0, no node key to seal the verifier's key
// to, a verifier port that is another listener's). A list of addresses
// alone needs none of it.
func (s *Service) allowRefusal(ctx context.Context, tx *store.Store, sc *store.Scoped, a *spec.App, ingID string) (string, error) {
	toks := gateTokens(a)
	if len(toks) == 0 || ingID == "" {
		return "", nil
	}
	held, err := s.vault.List(ctx, sc, a.Name)
	if err != nil {
		return "", err
	}
	for _, t := range toks {
		if !slices.ContainsFunc(held, func(m secrets.Masked) bool { return m.Name == t.name }) {
			return missingTokenRefusal(t.service, t.name, a.Name), nil
		}
	}
	first := toks[0].service
	node, err := tx.NodeName(ctx, ingID)
	if err != nil {
		return "", err
	}
	on, err := tx.NodeVerify(ctx, ingID)
	if err != nil {
		return "", err
	}
	if !on {
		return fmt.Sprintf("service %q: expose.allow has a token, and the ingress node %s runs an agent older than v0.21.0, which can't check tokens; "+
			"upgrade it (see \"Upgrading\" in docs/install.md)", first, node), nil
	}
	if enc, _, err := tx.NodeKey(ctx, ingID); err != nil {
		return "", err
	} else if enc == "" {
		return fmt.Sprintf("service %q: expose.allow has a token, and the ingress node %s has no node key, so its verifier key can't be sealed; "+
			"its agent makes one when it starts (see \"Upgrading\" in docs/install.md)", first, node), nil
	}
	snap, err := s.snapshot(ctx, sc.Org())
	if err != nil {
		return "", err
	}
	if whose := s.verifyPortClash(snap.Ingress); whose != "" {
		return fmt.Sprintf("service %q: expose.allow has a token, and ingress.verify_port %d is also %s; set ingress.verify_port to a free port",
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
func (s *Service) nodeVerifier(ctx context.Context, tx *store.Store, node *store.NodeScoped, plat *platform, hosted []hostedRoute, fragOf func(org, app string) *model.Assignment) (*model.VerifyTable, string, error) {
	var need []hostedRoute
	for _, h := range hosted {
		if !h.route.Closed && h.route.Allow.NeedsVerifier() {
			need = append(need, h)
		}
	}
	if len(need) == 0 {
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
	gw, ok := s.edgeGW.get(nodeID)
	if !ok {
		return nil, "", nil
	}
	t := &model.VerifyTable{Port: plat.conf.VerifyPort, Key: hex.EncodeToString(plat.verifyKey), Routes: map[string][]model.VerifyEntry{}}
	for _, h := range need {
		f := fragOf(h.org, h.app)
		if f == nil || f.Verify == nil {
			continue
		}
		if es := matchEntries(h.route.Allow, f.Verify.Routes[h.route.Domain]); len(es) > 0 {
			t.Routes[h.route.Domain] = es
		}
	}
	a, b, two, err := ingress.ConnectorAddresses(plat.conf.EdgeSubnet)
	if err != nil {
		return nil, "", err
	}
	t.Proxies = []string{a.String()}
	if two {
		t.Proxies = append(t.Proxies, b.String())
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
	if _, ok := s.edgeGW.get(nodeID); !ok {
		return GateGatewayUnknown, nil
	}
	return "", nil
}

// gateWords are what WarnGateClosed says of each gate word.
var gateWords = map[string]string{
	GateAgentTooOld:    "the ingress node's agent is older than v0.21.0 and can't check tokens; upgrade it (see \"Upgrading\" in docs/install.md)",
	GateNoNodeKey:      "the ingress node has no node key, so its verifier key can't be sealed to it; its agent makes one when it starts (see \"Upgrading\" in docs/install.md)",
	GateKeyMissing:     "the ingress node's verifier key is gone; an operator makes a new one (`sheerglass platform verifier-key replace <node>`)",
	GateKeyUnreadable:  "the ingress node's verifier key can't be read; an operator replaces it (`sheerglass platform verifier-key replace <node>`)",
	GatePortClash:      "ingress.verify_port is also the port of another listener; set it to a free port",
	GateGatewayUnknown: "the ingress node has not reported sg-edge's gateway, where its verifier listens, since the server started; it does at its next report",
}

// gateClosed is, for the apps of sc whose fragment on the box's ingress
// node holds a verifier table (their lists have a token), the gate word of
// why those lists answer the fixed 403, and the ingress node: "" when they
// can be checked, or no app of sc has such a list. Only app is read unless
// app is "".
func (s *Service) gateClosed(ctx context.Context, sc *store.Scoped, app string) (word, ingID string, apps []string, err error) {
	box, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil || ingID == "" {
		return "", "", nil, err
	}
	var rows []fragmentRow
	if app != "" {
		rows, err = readableRows(appFragmentRows(ctx, sc, app))
	} else {
		rows, err = readableRows(fragmentRows(ctx, sc))
	}
	if err != nil {
		return "", "", nil, err
	}
	for _, r := range rows {
		var f model.Assignment
		if r.node != ingID || json.Unmarshal([]byte(r.fragment), &f) != nil || f.Verify == nil {
			continue
		}
		apps = append(apps, r.app)
	}
	if len(apps) == 0 {
		return "", "", nil, nil
	}
	_, keyState, err := s.verifierKeyState(ctx, ingID)
	if err != nil {
		return "", "", nil, err
	}
	if word, err = s.gateProblem(ctx, s.st, ingID, box.Ingress, keyState); err != nil || word == "" {
		return "", "", nil, err
	}
	return word, ingID, apps, nil
}

// gateClosedWarnings are the WarnGateClosed warnings of sc's apps (only
// app's unless app is ""), and the gate word is set on the ingress node
// in nodes.
func (s *Service) gateClosedWarnings(ctx context.Context, sc *store.Scoped, app string, nodes []NodeStatus) ([]Warning, error) {
	word, ingID, apps, err := s.gateClosed(ctx, sc, app)
	if err != nil || word == "" {
		return nil, err
	}
	for i := range nodes {
		if nodes[i].ID == ingID {
			nodes[i].Gate = word
		}
	}
	var out []Warning
	for _, a := range apps {
		out = append(out, Warning{Kind: WarnGateClosed, Key: a,
			Message: fmt.Sprintf("The services of %s whose expose.allow has a token answer 403 to every request (%s): %s", a, word, gateWords[word])})
	}
	return out, nil
}

// matchEntries are those of es (an app's stored entries for a route) that
// an entry of l, the route's list as Caddy is given it, has: the same
// token's name (unless l was read back from Caddy's config, which holds
// none), the same header and the same address ranges. One the list no
// longer has (a list changed since the hashes were made) is left out: the
// verifier never admits more than the list says. The token's name stays
// with the fragment: the node is given none.
func matchEntries(l *ingress.Allow, es []model.VerifyEntry) []model.VerifyEntry {
	var out []model.VerifyEntry
	for _, e := range es {
		if e.Bearer != (e.Header == "Authorization") {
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

// verifyPeers are the names of a's Caddys that may ask the verifier.
func verifyPeers(a *model.Assignment) []string {
	var out []string
	for _, c := range a.Containers {
		if c.Name == ingress.CaddyName || c.Name == ingress.CaddyPublicName {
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

// gateUses are the services of a whose lists name the secret name.
func gateUses(a *spec.App, name string) []string {
	var out []string
	for _, t := range gateTokens(a) {
		if t.name == name && !slices.Contains(out, t.service) {
			out = append(out, t.service)
		}
	}
	return out
}

// gateTokenNotice is what setting app's secret name says when a's lists
// name it ("" when none does): the gate takes its new value at once.
func gateTokenNotice(app, name string, a *spec.App) string {
	svcs := gateUses(a, name)
	if len(svcs) == 0 {
		return ""
	}
	paths := make([]string, len(svcs))
	for i, sn := range svcs {
		paths[i] = sn + ".expose.allow"
	}
	return fmt.Sprintf("%s is a gate token of %s: the gate admits the new value from now on, and no longer the old one; no container of %s is recreated",
		name, strings.Join(paths, ", "), app)
}

// gateHashes is what regate rewrites: for each node, the key under which
// app's fragment there holds the hashes of a token (nil: the key can't be
// read, and the token's entries are taken out).
type gateHashes map[string][]byte

// gateKeys are the verifier keys of the nodes where app has a fragment,
// read through sc before the transaction that changes the secret name
// (vault reads can't run inside one), when a fragment's gate holds the
// token or the app's latest spec names it as one; nil otherwise, so a
// secret no gate uses costs a read of the fragments and the spec.
func (s *Service) gateKeys(ctx context.Context, sc *store.Scoped, app, name string) (gateHashes, error) {
	rows, err := appFragments(ctx, sc, app)
	if err != nil {
		return nil, err
	}
	used := false
	for _, r := range rows {
		var f model.Assignment
		if err := json.Unmarshal([]byte(r.fragment), &f); err != nil {
			return nil, fmt.Errorf("fragment %s on %s: %w", app, r.node, err)
		}
		used = used || holdsToken(f.Verify, name)
	}
	if !used {
		raw, _, err := sc.LatestSpec(ctx, app)
		if err == nil {
			if a, err := effectiveSpec(ctx, sc, app, raw); err == nil {
				used = len(gateUses(a, name)) > 0
			}
		}
	}
	if !used || len(rows) == 0 {
		return nil, nil
	}
	out := gateHashes{}
	for _, r := range rows {
		key, err := s.storedVerifierKey(ctx, r.node)
		if err != nil {
			return nil, err
		}
		out[r.node] = key
	}
	return out, nil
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

// regate rewrites, through tx (in the transaction that sets or deletes the
// secret), the entries of the token name in app's fragments: each gets the
// hash of value under its node's key (keys), or is taken out when the
// secret is deleted (value nil), the value can't be a token, or the node's
// key was not read. Nothing else of a fragment changes, so the recompose
// that follows changes the verifier's table alone. It returns the nodes
// whose fragment changed.
func regate(ctx context.Context, tx *store.Scoped, app, name string, value *string, keys gateHashes) ([]string, error) {
	var nodes []string
	err := rewriteFragmentsOn(ctx, tx, app, func(node string, f *model.Assignment) (bool, error) {
		if !holdsToken(f.Verify, name) {
			return false, nil
		}
		key := keys[node]
		for domain, es := range f.Verify.Routes {
			var kept []model.VerifyEntry
			for _, e := range es {
				if e.Secret != name {
					kept = append(kept, e)
					continue
				}
				if value == nil || len(key) != verifierKeyLen || tokenValueRefusal("", name, *value) != "" {
					continue
				}
				e.MAC = hex.EncodeToString(model.VerifyMAC(key, domain, e.Header, *value))
				kept = append(kept, e)
			}
			if len(kept) == 0 {
				delete(f.Verify.Routes, domain)
			} else {
				f.Verify.Routes[domain] = kept
			}
		}
		nodes = append(nodes, node)
		return true, nil
	})
	return nodes, err
}

// regated recomposes nodes, whose fragments regate changed for app's
// secret name, after the change committed: the verifier then checks the
// value as it is now. what is "set" or "deleted". A failure is logged and
// said ("" when none): the fragments hold the change, and the node's next
// compose (a deploy, a save, the server's start) sends it.
func (s *Service) regated(ctx context.Context, app, name, what string, nodes []string) string {
	if len(nodes) == 0 {
		return ""
	}
	if _, err := s.recompose(ctx, nodes, nil, false); err != nil {
		log.Printf("sheerglassd: api: recompose %s after the gate token %s of %s was %s: %v", strings.Join(nodes, ", "), name, app, what, err)
		return fmt.Sprintf("the gate token %s of %s is %s, and the ingress node is not told yet: it is at its next compose (a deploy, a settings save or the server's start); the gate admits what it did until then", name, app, what)
	}
	return ""
}

// gateWarning is what a deploy of a, app's spec, says when its lists need
// the verifier of the ingress node ingID (called node) and the route can't
// have it yet: the node has not reported sg-edge's gateway, where the
// verifier listens, so those services answer the fixed 403 until it does
// (its report recomposes the node). "" otherwise.
func (s *Service) gateWarning(app string, a *spec.App, ingID, node string) string {
	if ingID == "" || !needsVerifier(a) {
		return ""
	}
	if _, ok := s.edgeGW.get(ingID); ok {
		return ""
	}
	return fmt.Sprintf("app %s: the ingress node %s has not reported sg-edge's gateway yet, where its verifier listens, so the services whose lists have a token answer 403 until it does (its agent reports it once sg-edge is made)",
		app, node)
}
