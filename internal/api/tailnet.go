package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The tailnet pair on the ingress node (Task 15). Once some route of the
// default organisation's apps there has a tailnet entry, the node's
// assignment carries sg-tailnet and sg-caddytailnet (ingress.TailnetPlatform),
// serving those routes to the box's tailnet, and the verifier's table the
// tailnet edge's entries. When no route needs it, the pair goes and its
// state volume stays on the node (sg-tailnetstate: the device comes back
// without a new key). sg-caddy and sg-caddypublic are never recreated for
// it: the one stop the pair causes is its own, for the tailnet routes
// alone (a new image, key, control server, host name or public.dns01).
//
// The pair is composed only on a node that can run it: its agent says
// tailnet=1, it has a node key (the auth key is sealed to it) and the key
// can be read. Otherwise its routes are served on no edge and the node's
// status says why (NodeStatus.Tailnet, WarnTailnetOff).

// The words of why the ingress node runs no tailnet pair though a route
// needs one (NodeStatus.Tailnet), and of a device that is not logged in.
const (
	TailnetAgentTooOld       = "tailnet-agent-too-old"
	TailnetNoNodeKey         = "tailnet-no-node-key"
	TailnetNoAuthKey         = "tailnet-no-auth-key"
	TailnetAuthKeyUnreadable = "tailnet-auth-key-unreadable"
	// TailnetServerChanged: tailnet.control_url names another server than
	// the one the device last joined; the pair runs to join it, and the
	// routes on the tailnet answer 403 until it has, so that the old
	// tailnet's devices never keep access.
	TailnetServerChanged = "tailnet-server-changed"
	// TailnetStateUnreadable: the record of the pair's state volumes can't
	// be read; the pair alone is held until a save of tailnet.auth_key
	// resets the record.
	TailnetStateUnreadable = "tailnet-state-unreadable"
	// TailnetOtherServer: the device has run for tailnetLoginGrace on
	// another control server than the settings name, or without telling
	// which (its prefs can't be read), so its join never counts.
	TailnetOtherServer = "tailnet-other-server"
)

// tailnetJoinHook and tailnetResetHook, when set (tests), run between what
// noteTailnetJoin and tailnetServerChanged read and their update.
var tailnetJoinHook, tailnetResetHook func()

// tailnetServerNote is what a save that changes the control server says
// once the device has joined one: the routes are closed until it joins the
// new one (tailnetJoin.closedFor). tailnetServerFreshNote says it when the
// device had joined none, and nothing closes.
const tailnetServerFreshNote = "the box's tailnet device starts anew on the new control server, from an empty state, with the key saved: it had joined no server yet, so its routes on the tailnet are served once it has joined there"

const tailnetServerNote = "the box's tailnet device starts anew on the new control server, from an empty state: the routes served on the tailnet answer 403 until it has joined there (tailnet-server-changed), " +
	"and its state of the old server is removed then; the old device stays in the old server's admin: delete it there"

// tailnetLoginGrace is how long the box's device may say it needs a login
// (needs-login, needs-machine-auth), on the server's clock, before status
// warns of it (WarnTailnetNeedsLogin).
const tailnetLoginGrace = 5 * time.Minute

// tailnetStopNote is what a save or a deploy that makes the pair anew says:
// its one announced stop, of the tailnet routes alone.
const tailnetStopNote = "the box's tailnet pair (sg-tailnet and sg-caddytailnet) is made anew: a short stop for the routes served on the tailnet only, while the new tailscaled starts (longer when the routes of its network namespace can't be read at once), during which they refuse (403); this stop doesn't affect SheerGlass's public routes or apps"

// tailnetGoneNote is what a deploy that takes the pair away says.
func tailnetGoneNote(host string) string {
	return fmt.Sprintf("no route needs the tailnet now, so the box's tailnet pair was removed; the tailnet device %s stays in your tailnet; delete it there if you won't use it again", host)
}

// tailnetHostname is the device name snap gives the box's tailnet node:
// tailnet.hostname, or sheerglass-<ingress node> as a DNS label.
func tailnetHostname(snap *settings.Snapshot) string {
	if snap.Tailnet.Hostname != "" {
		return snap.Tailnet.Hostname
	}
	var b strings.Builder
	for _, r := range strings.ToLower("sheerglass-" + snap.Ingress.Node) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	h := strings.Trim(b.String(), "-")
	if len(h) > 63 {
		h = strings.TrimRight(h[:63], "-")
	}
	return h
}

// tailnetEntry is the box's tailnet pair as snap, the default
// organisation's settings, makes it for the ingress node ingID: the auth
// key from the vault (it reaches only sg-tailnet's env, sealed to the
// node), the control server, the device's name, the image and, when
// public.dns01 is on with its token, DNS-01 in the managed zone that holds
// public.hostname. word says why there is none (TailnetNoAuthKey,
// TailnetAuthKeyUnreadable); an error is any other failure to read the
// vault. The verifier's address is the caller's.
//
// The key goes into sg-tailnet only until the device has joined
// (tailnetJoin.withKey): once joined, the entry is Joined, no key is read,
// and none is in the container's config.
func (s *Service) tailnetEntry(ctx context.Context, snap *settings.Snapshot, ingID string) (*ingress.TailnetEntry, string, error) {
	if snap == nil || ingID == "" {
		return nil, "", nil
	}
	j, err := s.tailnetJoinOf(ctx, ingID)
	if err != nil {
		return nil, "", err
	}
	if j.StatesUnreadable {
		// Which state volumes the pair had can't be told: the pair alone
		// is held, never the other routes (tailnetStatesRepaired).
		return nil, TailnetStateUnreadable, nil
	}
	def := s.settings.DefaultOrg()
	sys := s.systemScope(def)
	t := &ingress.TailnetEntry{ControlURL: snap.Tailnet.ControlURL, Hostname: tailnetHostname(snap), Image: snap.Tailnet.Image, Joined: !j.withKey()}
	if !t.Joined {
		if !snap.Tailnet.AuthKeySet {
			return nil, TailnetNoAuthKey, nil
		}
		key, err := s.vault.Resolve(ctx, sys, settings.PlatformApp, settings.TailnetAuthKeyVault)
		switch {
		case errors.Is(err, store.ErrNotFound):
			return nil, TailnetNoAuthKey, nil
		case unreadable(err):
			// A damaged key stops the pair alone: never the other routes.
			return nil, TailnetAuthKeyUnreadable, nil
		case err != nil:
			return nil, "", err
		}
		t.AuthKey = key
	}
	if z, ok := tailnetDNS01Zone(snap); ok && snap.Public.DNS01TokenSet {
		e, _ := settings.Lookup("public.dns01_token")
		tok, err := s.vault.Resolve(ctx, sys, settings.PlatformApp, e.VaultName)
		switch {
		case err == nil:
			t.DNS01, t.CFToken, t.DNS01Zone = true, tok, z
		case errors.Is(err, store.ErrNotFound), unreadable(err):
			// Caddy's internal CA instead (tailnetCAWarning says so).
		default:
			return nil, "", err
		}
	}
	return t, "", nil
}

// tailnetJoin is what decides whether sg-tailnet is given the auth key,
// and what the pair's state volumes are: the ingress node's join
// (store.TailnetJoin) and the time tailnet.auth_key was set (keyAt, 0 when
// there is none).
type tailnetJoin struct {
	store.TailnetJoin
	keyAt int64
}

// withKey reports whether sg-tailnet gets the key: before the device
// joined the current control server, and again only once a person saved a
// key after the device said it lost its state (needs a login). A key saved
// while it is joined is not sent: TS_AUTH_ONCE would not use it, and it
// would sit in the config.
func (j tailnetJoin) withKey() bool {
	return j.JoinedAt == 0 || j.LostAt > 0 && j.keyAt > j.LostAt
}

// closedFor reports whether the routes on the tailnet are closed under
// the control server whose hash is server: the device last joined
// another, and has not joined this one yet (TailnetServerChanged).
func (j tailnetJoin) closedFor(server string) bool {
	return j.Server != "" && j.Server != server
}

// dropsFor are the state volumes the node drops under the control server
// controlURL: once the device joined it, every other state it was composed
// with.
func (j tailnetJoin) dropsFor(controlURL string) []string {
	if j.JoinedAt == 0 || j.Server != ingress.TailnetServer(controlURL) {
		return nil
	}
	cur := ingress.TailnetStateVolume(controlURL)
	var out []string
	for _, v := range j.States {
		if v != cur && names.IsTailnetState(v) {
			out = append(out, v)
		}
	}
	return out
}

// tailnetJoinOf is the ingress node ingID's tailnetJoin. The key's time is
// its vault record's, read without opening the value.
func (s *Service) tailnetJoinOf(ctx context.Context, ingID string) (tailnetJoin, error) {
	var j tailnetJoin
	var err error
	if j.TailnetJoin, err = s.st.NodeTailnetJoin(ctx, ingID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return j, err
	}
	j.keyAt, err = s.tailnetKeyAt(ctx)
	return j, err
}

// tailnetJoinAwaited reports whether nodeID runs the tailnet pair with the
// auth key it was last sent and has not been told to have joined, or has
// not applied the pair without it since: its polls then ask for a report
// (ReportRequestHeader), so the join is recorded, and the spent key taken
// out of sg-tailnet's config, at the first report after the device runs,
// not when the node next has something else to say. A node that never
// carried the pair reads one row of its own.
func (s *Service) tailnetJoinAwaited(ctx context.Context, nodeID string) bool {
	tj, err := s.st.NodeTailnetJoin(ctx, nodeID)
	if err != nil {
		return false
	}
	if tj.RemovalDue {
		return true
	}
	if tj.KeyGen == 0 {
		return false
	}
	j := tailnetJoin{TailnetJoin: tj}
	if j.JoinedAt > 0 && j.LostAt == 0 {
		return false // joined: no key is sent
	}
	if j.keyAt, err = s.tailnetKeyAt(ctx); err != nil || j.keyAt == 0 {
		return false
	}
	return j.withKey() && j.KeyGenAt == j.keyAt
}

// tailnetKeyAt is the time (unix ns) tailnet.auth_key was set, 0 for none,
// from its vault record, read without opening the value.
func (s *Service) tailnetKeyAt(ctx context.Context) (int64, error) {
	ms, err := s.vault.List(ctx, s.systemScope(s.settings.DefaultOrg()), settings.PlatformApp)
	if err != nil {
		return 0, err
	}
	for _, m := range ms {
		if m.Name == settings.TailnetAuthKeyVault {
			return m.SetAt.UnixNano(), nil
		}
	}
	return 0, nil
}

// tailnetParts are what the ingress node's join makes of the pair under
// snap: the state volumes it drops, and whether the routes on the tailnet
// are closed (TailnetServerChanged).
func (s *Service) tailnetParts(ctx context.Context, snap *settings.Snapshot, ingID string) (drop []string, closed bool, err error) {
	if snap == nil || ingID == "" {
		return nil, false, nil
	}
	j, err := s.tailnetJoinOf(ctx, ingID)
	if err != nil {
		return nil, false, err
	}
	return j.dropsFor(snap.Tailnet.ControlURL), j.closedFor(ingress.TailnetServer(snap.Tailnet.ControlURL)), nil
}

// noteTailnetServed records what the ingress node nodeID was sent of the
// pair in a, its assignment as served: the state volume its sg-tailnet
// mounts, and, when sg-tailnet carries the key, the first generation that
// sent the key set now (a join counts only from a report at or after it).
func (s *Service) noteTailnetServed(ctx context.Context, nodeID string, a *model.Assignment) {
	c, ok := assignmentContainer(a, ingress.TailnetName)
	if !ok {
		return
	}
	state := pairStateOf(a)
	keyed := slices.Contains(c.SecretEnv, "TS_AUTHKEY")
	j, err := s.st.NodeTailnetJoin(ctx, nodeID)
	if err != nil {
		return
	}
	var keyAt int64
	if keyed {
		if keyAt, err = s.tailnetKeyAt(ctx); err != nil {
			log.Printf("sheerglassd: api: the tailnet join of %s: %v", nodeID, err)
			return
		}
	}
	newState := names.IsTailnetState(state) && !slices.Contains(j.States, state)
	newKey := keyed && keyAt > 0 && (j.KeyGen == 0 || j.KeyGenAt != keyAt)
	if !newState && !newKey {
		return
	}
	if _, err := s.st.UpdateNodeTailnetJoin(ctx, nodeID, func(j *store.TailnetJoin) {
		if names.IsTailnetState(state) && !slices.Contains(j.States, state) {
			j.States = append(j.States, state)
			if len(j.States) > maxTailnetStates {
				j.States = j.States[len(j.States)-maxTailnetStates:]
			}
		}
		if keyed && keyAt > 0 && (j.KeyGen == 0 || j.KeyGenAt != keyAt) {
			j.KeyGen, j.KeyGenAt = a.Generation, keyAt
		}
	}); err != nil {
		log.Printf("sheerglassd: api: the tailnet join of %s: %v", nodeID, err)
	}
}

// maxTailnetStates bounds the state volumes kept in a node's record: one
// for each control server the box used before it joined another.
const maxTailnetStates = 8

// pairStateOf is the state volume a's sg-tailnet mounts, "" for none.
func pairStateOf(a *model.Assignment) string {
	c, ok := assignmentContainer(a, ingress.TailnetName)
	if !ok {
		return ""
	}
	for _, m := range c.Mounts {
		if names.IsTailnetState(m.Volume) {
			return m.Volume
		}
	}
	return ""
}

// noteTailnetJoin takes what the ingress node nodeID's report, at applied
// generation gen, told of the device's join, after the report's
// transaction.
//
// A device that runs on the control server the settings name (its hash in
// the report), having been sent the key at or before gen, joined: that
// key's time and the server are recorded and the node composed again, so
// sg-tailnet is made without the key (the stop the save or the deploy
// announced), the routes on the tailnet open, and the old servers' state
// is dropped. A report from before the key was sent, or of another server,
// is no join. A device that needs a login, having joined, lost its state:
// recorded, so that a key a person saves after it is sent.
//
// Once the node applied the composition without the key, its removal is
// audited (node.tailnet_key_removed).
func (s *Service) noteTailnetJoin(ctx context.Context, nodeID string, gen int64, facts *TailnetFacts) {
	if facts == nil {
		return
	}
	_, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil || ingID != nodeID {
		return
	}
	snap, err := s.snapshot(ctx, s.settings.DefaultOrg())
	if err != nil {
		return
	}
	j, err := s.tailnetJoinOf(ctx, nodeID)
	if err != nil {
		log.Printf("sheerglassd: api: the tailnet join of %s: %v", nodeID, err)
		return
	}
	update := func(fn func(*store.TailnetJoin)) bool {
		changed, err := s.st.UpdateNodeTailnetJoin(ctx, nodeID, fn)
		if err != nil {
			log.Printf("sheerglassd: api: the tailnet join of %s: %v", nodeID, err)
		}
		return changed && err == nil
	}
	if j.RemovalDue && s.appliedWithoutKey(ctx, nodeID, gen) {
		if update(func(j *store.TailnetJoin) { j.RemovalDue = false }) {
			if err := s.auditSystem(ctx, platformOrg, "node.tailnet_key_removed", nodeID, map[string]any{"generation": gen}); err != nil {
				log.Printf("sheerglassd: api: audit node.tailnet_key_removed %s: %v", nodeID, err)
			}
		}
	}
	server := ingress.TailnetServer(snap.Tailnet.ControlURL)
	switch facts.State {
	case "running":
		if facts.Server != server {
			// On another server, or none told (its prefs can't be read): no
			// join here. While a join is awaited, status says so after a
			// while (TailnetOtherServer).
			s.tailnet.otherServer(nodeID, j.withKey(), s.now())
			return
		}
		s.tailnet.otherServer(nodeID, false, time.Time{})
		if !j.withKey() {
			if j.LostAt > 0 { // back without a key: as joined
				joinedAt := j.JoinedAt
				update(func(j *store.TailnetJoin) {
					if j.JoinedAt == joinedAt && j.JoinedAt > 0 {
						j.LostAt = 0
					}
				})
			}
			return
		}
		if j.keyAt == 0 || j.KeyGen == 0 || j.KeyGenAt != j.keyAt || gen < j.KeyGen {
			return // the key it runs with was not sent by then
		}
		keyAt, read := j.keyAt, j.TailnetJoin
		if tailnetJoinHook != nil {
			tailnetJoinHook()
		}
		// Compare and set: a save that reset the join (another server) or
		// a key served meanwhile since the read makes this report no join.
		if !update(func(j *store.TailnetJoin) {
			if !reflect.DeepEqual(*j, read) {
				return
			}
			// The configured server, as a save swaps it in before its
			// reset runs: a save since the read makes this no join here.
			if cur := s.settings.Held(s.settings.DefaultOrg()); cur == nil || ingress.TailnetServer(cur.Tailnet.ControlURL) != server {
				return
			}
			j.JoinedAt, j.LostAt, j.Server, j.RemovalDue = keyAt, 0, server, true
		}) {
			return
		}
		if _, err := s.recompose(ctx, []string{nodeID}, nil, false); err != nil {
			// The join is recorded: the node's next composition leaves the
			// key out.
			log.Printf("sheerglassd: api: node %s: sg-tailnet without its auth key is composed at the next poll: %v", nodeID, err)
			s.recomposeDue.Store(nodeID, true)
			if err := s.st.MarkRecomposeDue(ctx, nodeID); err != nil {
				log.Printf("sheerglassd: api: node %s: mark its recompose due: %v", nodeID, err)
			}
		}
		if err := s.auditSystem(ctx, platformOrg, "node.tailnet_joined", nodeID, map[string]any{"generation": gen}); err != nil {
			log.Printf("sheerglassd: api: audit node.tailnet_joined %s: %v", nodeID, err)
		}
	case "needs-login", "needs-machine-auth":
		s.tailnet.otherServer(nodeID, false, time.Time{})
		if j.JoinedAt > 0 && j.LostAt == 0 {
			// The vault's clock, which keyAt is on: a key saved after the
			// loss is newer than it.
			now := time.Now().UnixNano()
			update(func(j *store.TailnetJoin) {
				if j.JoinedAt > 0 && j.LostAt == 0 {
					j.LostAt = now
				}
			})
		}
	}
}

// appliedWithoutKey reports whether nodeID applied, at gen, its stored
// assignment, whose sg-tailnet carries no key (or that has none).
func (s *Service) appliedWithoutKey(ctx context.Context, nodeID string, gen int64) bool {
	body, stored, err := s.st.Assignment(ctx, nodeID)
	if err != nil || gen < stored {
		return false
	}
	var a model.Assignment
	if json.Unmarshal(body, &a) != nil {
		return false
	}
	c, ok := assignmentContainer(&a, ingress.TailnetName)
	return !ok || !slices.Contains(c.SecretEnv, "TS_AUTHKEY")
}

// tailnetServerChanged records, after a save that moved tailnet.control_url
// (old to cur) to another server, that the device has joined no tailnet of
// the new server: the key saved with it goes to sg-tailnet, on the new
// server's state volume, until it joins there; the server it last joined
// is kept, which closes the routes on the tailnet meanwhile. KeyGen is
// kept: the new key has a time of its own (KeyGenAt no longer matches it),
// and a generation already served with it counts.
func (s *Service) tailnetServerChanged(ctx context.Context, org string, old, cur *settings.Snapshot) {
	if org != s.settings.DefaultOrg() || old == nil || cur == nil ||
		ingress.TailnetServer(old.Tailnet.ControlURL) == ingress.TailnetServer(cur.Tailnet.ControlURL) {
		return
	}
	_, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil || ingID == "" {
		return
	}
	if tailnetResetHook != nil {
		tailnetResetHook()
	}
	if _, err := s.st.UpdateNodeTailnetJoin(ctx, ingID, func(j *store.TailnetJoin) {
		j.JoinedAt, j.LostAt = 0, 0
	}); err != nil && !errors.Is(err, store.ErrNotFound) {
		log.Printf("sheerglassd: api: the tailnet join of %s: %v", ingID, err)
	}
}

// tailnetStatesRepaired starts the record of the pair's state volumes
// anew after a save of tailnet.auth_key in values (the default
// organisation's) when it can't be read: the pair, held meanwhile
// (TailnetStateUnreadable), is composed again, on the control server's
// state volume. Volumes the lost record named stay on the node (see
// "Removing SheerGlass from a box" in docs/install.md).
func (s *Service) tailnetStatesRepaired(ctx context.Context, org string, values map[string]json.RawMessage) {
	if _, ok := values["tailnet.auth_key"]; !ok || org != s.settings.DefaultOrg() {
		return
	}
	_, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil || ingID == "" {
		return
	}
	if _, err := s.st.UpdateNodeTailnetJoin(ctx, ingID, func(j *store.TailnetJoin) {
		if j.StatesUnreadable {
			j.StatesUnreadable, j.States = false, nil
		}
	}); err != nil && !errors.Is(err, store.ErrNotFound) {
		log.Printf("sheerglassd: api: the tailnet join of %s: %v", ingID, err)
	}
}

// tailnetDNS01Zone is the zone whose names the tailnet edge proves by
// DNS-01 under snap (public.dns01_token's zone: the managed zone that holds
// public.hostname), false when DNS-01 is off.
func tailnetDNS01Zone(snap *settings.Snapshot) (string, bool) {
	if !snap.Public.DNS01 || snap.Public.Hostname == "" {
		return "", false
	}
	z, ok := zoneFor(snap.Cloudflare.Zones, snap.Public.Hostname)
	return z.Name, ok
}

// tailnetProblem is the word of why the ingress node nodeID can't run the
// tailnet pair, read through q, with t the pair's entry (tailnetEntry) and
// word why there is none; "" when it can.
func (s *Service) tailnetProblem(ctx context.Context, q *store.Store, nodeID string, t *ingress.TailnetEntry, word string) (string, error) {
	on, err := q.NodeTailnet(ctx, nodeID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if !on {
		return TailnetAgentTooOld, nil
	}
	enc, _, err := q.NodeKey(ctx, nodeID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if enc == "" {
		return TailnetNoNodeKey, nil
	}
	if t == nil {
		if word != "" {
			return word, nil
		}
		return TailnetNoAuthKey, nil
	}
	return "", nil
}

// tailnetPart is what the tailnet edge serves on the ingress node: its
// routes (each with its list as the tailnet edge checks it), the app
// networks they dial, and word, why the pair can't run ("" when it can).
type tailnetPart struct {
	routes []ingress.Route
	hosted []hostedRoute
	nets   []string
	word   string
}

// runs reports whether the pair is composed.
func (t *tailnetPart) runs() bool { return t != nil && t.word == "" }

// tailnetPartOf is the tailnet edge of hosted, the ingress node's routes:
// those of the default organisation's apps with a tailnet list (nil when
// there is none: no pair).
func (s *Service) tailnetPartOf(ctx context.Context, q *store.Store, nodeID string, plat *platform, hosted []hostedRoute) (*tailnetPart, error) {
	def := s.settings.DefaultOrg()
	var t tailnetPart
	for _, h := range hosted {
		if h.org != def || h.tailnet == nil {
			continue
		}
		r := h.onTailnet()
		if plat != nil && plat.tailnetClosed {
			// The device has not joined the server the settings name: the
			// old tailnet's devices never keep access meanwhile.
			r.Closed = true
		}
		t.routes = append(t.routes, r)
		t.hosted = append(t.hosted, h)
		if h.network != "" && !r.Closed {
			t.nets = append(t.nets, h.network)
		}
	}
	if len(t.routes) == 0 {
		return nil, nil
	}
	var entry *ingress.TailnetEntry
	var why string
	if plat != nil {
		entry, why = plat.tailnet, plat.tailnetWord
	}
	word, err := s.tailnetProblem(ctx, q, nodeID, entry, why)
	if err != nil {
		return nil, err
	}
	t.word = word
	return &t, nil
}

// tailnetVerifyEntries are the verifier's entries of the tailnet edge for
// the route h, whose stored entries (its app's fragment) are es: the token
// entries marked Tailnet that the tailnet list has (matchTailnetEntries),
// and each tailnet entry without a token, made from the list itself. The
// public entries the list also has come from matchEntries.
func tailnetVerifyEntries(l *ingress.Allow, es []model.VerifyEntry) []model.VerifyEntry {
	out := matchTailnetEntries(l, es)
	for _, r := range l.Entries {
		if !r.Tailnet || r.Slot >= 0 {
			continue
		}
		e := model.VerifyEntry{Tailnet: true, TailnetTags: slices.Clone(r.Tags)}
		for _, p := range r.Prefixes {
			e.Prefixes = append(e.Prefixes, p.String())
		}
		out = append(out, e)
	}
	return out
}

// matchTailnetEntries are those of es marked Tailnet (never Public) that a
// tailnet entry with a token of l, the route's list as the tailnet edge
// checks it, has: the same token, header, ranges and tags. As matchEntries
// for the public edge, an entry the list no longer has is left out.
func matchTailnetEntries(l *ingress.Allow, es []model.VerifyEntry) []model.VerifyEntry {
	var out []model.VerifyEntry
	for _, e := range es {
		if e.Public || !e.Tailnet || e.Bearer != (e.Header == "Authorization") {
			continue
		}
		if slices.ContainsFunc(l.Entries, func(r ingress.AllowRule) bool {
			if !r.Tailnet || r.Slot < 0 || r.Slot >= len(l.TokenHeaders) || l.TokenHeaders[r.Slot] != e.Header ||
				r.Token != e.Secret || len(r.Prefixes) != len(e.Prefixes) || !slices.Equal(r.Tags, e.TailnetTags) {
				return false
			}
			for i, p := range r.Prefixes {
				if p.String() != e.Prefixes[i] {
					return false
				}
			}
			return true
		}) {
			out = append(out, model.VerifyEntry{Prefixes: slices.Clone(e.Prefixes), Header: e.Header, Bearer: e.Bearer, MAC: e.MAC,
				Tailnet: true, TailnetTags: slices.Clone(e.TailnetTags)})
		}
	}
	return out
}

// allTailnet reports whether every entry of l holds tailnet: a service
// served on the tailnet alone, which gets no tunnel route, no CNAME and no
// direct route (Decision 9).
func allTailnet(l []spec.AllowEntry) bool {
	return len(l) > 0 && !slices.ContainsFunc(l, func(e spec.AllowEntry) bool { return !e.Tailnet })
}

// publicDomains is domains(a) without the services and routes served on
// the tailnet alone: what the tunnel and the public DNS carry.
func publicDomains(a *spec.App) []string {
	var out []string
	for _, e := range ingress.ExposedDomains(a) {
		if !allTailnet(e.List(a)) {
			out = append(out, e.Route.Domain)
		}
	}
	return out
}

// tailnetRefusal is why app a of org can't have its tailnet lists on the
// ingress node ingID, "" when it can (or it has none): another
// organisation's tailnet; an agent there that can't run the pair or the
// verifier; a node without a key, to seal the auth key to; no
// tailnet.auth_key; a tailnet_dns: public domain in no managed zone.
func (s *Service) tailnetRefusal(ctx context.Context, q *store.Store, org string, a *spec.App, ingID string) (string, error) {
	if a == nil || !a.UsesTailnet() {
		return "", nil
	}
	if org != s.settings.DefaultOrg() {
		return tailnetRefusedOutsideBoxOrg, nil
	}
	if ingID == "" {
		return "", nil // checkExposed says there is no ingress node
	}
	node, err := q.NodeName(ctx, ingID)
	if err != nil {
		return "", err
	}
	v, err := q.NodeVerify(ctx, ingID)
	if err != nil {
		return "", err
	}
	tn, err := q.NodeTailnet(ctx, ingID)
	if err != nil {
		return "", err
	}
	if !v || !tn {
		return fmt.Sprintf("app %s has a tailnet entry, and the ingress node %s runs an agent older than v0.21.0, which can't serve the tailnet; "+
			"upgrade it (see \"Upgrading\" in docs/install.md)", a.Name, node), nil
	}
	if enc, _, err := q.NodeKey(ctx, ingID); err != nil {
		return "", err
	} else if enc == "" {
		return fmt.Sprintf("app %s has a tailnet entry, and the ingress node %s has no node key, so the tailnet's auth key can't be sealed to it; "+
			"its agent makes one when it starts (see \"Upgrading\" in docs/install.md)", a.Name, node), nil
	}
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return "", err
	}
	if !snap.Tailnet.AuthKeySet {
		return fmt.Sprintf("app %s has a tailnet entry, and the box has no tailnet key: an operator sets tailnet.auth_key "+
			"(a single-use, tagged key of your tailnet; see \"The tailnet\" in docs/install.md)", a.Name), nil
	}
	if ds := tailnetPublicDomains(a); len(ds) > 0 {
		_, cf, err := s.boxCloudflare(ctx)
		if err != nil {
			return "", err
		}
		for _, d := range ds {
			if _, ok := zoneFor(snap.Cloudflare.Zones, d); !ok || cf == nil {
				return fmt.Sprintf("%s has tailnet_dns: public, and is in no managed Cloudflare zone, so its record can't be written; "+
					"use a host in cloudflare.zones, or leave tailnet_dns out for split DNS", d), nil
			}
		}
	}
	return "", nil
}

// tailnetPublicDomains are a's domains whose service asks for its tailnet
// address in public DNS (tailnet_dns: public), sorted.
func tailnetPublicDomains(a *spec.App) []string {
	var out []string
	if a == nil {
		return nil
	}
	for _, e := range ingress.ExposedDomains(a) {
		if e.HostRoute != "" {
			continue
		}
		if x := a.Services[e.Service].Expose; x != nil && x.TailnetDNS == spec.TailnetDNSPublic && allTailnet(x.Allow) {
			out = append(out, e.Route.Domain)
		}
	}
	return out
}

// tailnetMixedDomains are a's domains whose list mixes tailnet entries with
// others and asks for no public record: devices on the tailnet reach them
// there only with split DNS.
func tailnetMixedDomains(a *spec.App) []string {
	var out []string
	for _, e := range ingress.ExposedDomains(a) {
		l := e.List(a)
		if slices.ContainsFunc(l, func(x spec.AllowEntry) bool { return x.Tailnet }) && !allTailnet(l) {
			out = append(out, e.Route.Domain)
		}
	}
	return out
}

// tailnetFacts is what the ingress node nodeID last told of the box's
// tailnet device, from its stored report; nil when it told nothing.
func (s *Service) tailnetFacts(ctx context.Context, nodeID string) *TailnetFacts {
	body, _, err := s.st.NodeReportOf(ctx, nodeID)
	if err != nil {
		return nil
	}
	var r Report
	if json.Unmarshal([]byte(body), &r) != nil {
		return nil
	}
	return r.Tailnet
}

// tailnetAddrs are the addresses of facts, IPv4 first.
func tailnetAddrs(facts *TailnetFacts) []netip.Addr {
	var out []netip.Addr
	if facts == nil {
		return nil
	}
	for _, s := range []string{facts.IPv4, facts.IPv6} {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// tailnetWarnings are what a deploy of a says of its tailnet lists, under
// facts (the ingress node's last word of the device): the mixed lists that
// need split DNS, and the domains served on the tailnet with Caddy's
// internal CA (DNS-01 does not cover them).
func tailnetWarnings(a *spec.App, snap *settings.Snapshot, facts *TailnetFacts) []string {
	if a == nil || !a.UsesTailnet() {
		return nil
	}
	var out []string
	at := "the box's tailnet address (your tailnet's admin lists the device " + tailnetHostname(snap) + " with it)"
	if addrs := tailnetAddrs(facts); len(addrs) > 0 {
		at = addrs[0].String()
	}
	for _, d := range tailnetMixedDomains(a) {
		out = append(out, fmt.Sprintf("devices on the tailnet reach %s on the tailnet only with split DNS: add it in your tailnet's DNS settings pointing at %s", d, at))
	}
	zone, dns01 := tailnetDNS01Zone(snap)
	var internal []string
	for _, e := range ingress.ExposedDomains(a) {
		if !slices.ContainsFunc(e.List(a), func(x spec.AllowEntry) bool { return x.Tailnet }) {
			continue
		}
		d := e.Route.Domain
		if !dns01 || !snap.Public.DNS01TokenSet || d != zone && !strings.HasSuffix(d, "."+zone) {
			internal = append(internal, d)
		}
	}
	if len(internal) > 0 {
		out = append(out, fmt.Sprintf("%s is served on the tailnet with a certificate of the box's own CA (public.dns01_token covers no zone of it): "+
			"give the tailnet's devices that CA's root to trust (see \"The tailnet\" in docs/install.md)", strings.Join(internal, ", ")))
	}
	return out
}

// tailnetDNSLines are what a deploy of a, replacing prev, says of the
// domains it gives tailnet_dns: public (an agent's hold says it too,
// tailnetDNSRisk): each name and the tailnet address become visible in
// public DNS.
func tailnetDNSLines(a, prev *spec.App, facts *TailnetFacts) []string {
	at := "the box's tailnet address"
	if addrs := tailnetAddrs(facts); len(addrs) > 0 {
		var ss []string
		for _, x := range addrs {
			ss = append(ss, x.String())
		}
		at = strings.Join(ss, " and ")
	}
	var out []string
	was := tailnetPublicDomains(prev)
	for _, d := range tailnetPublicDomains(a) {
		if !slices.Contains(was, d) {
			out = append(out, fmt.Sprintf("the name %s and the tailnet address %s become visible in public DNS", d, at))
		}
	}
	return out
}

// pairHash is the config hashes of sg-tailnet and sg-caddytailnet in the
// ingress node's stored assignment, "" when it has no sg-tailnet (or it
// can't be read).
func (s *Service) pairHash(ctx context.Context, nodeID string) string {
	if nodeID == "" {
		return ""
	}
	b, _, err := s.st.Assignment(ctx, nodeID)
	if err != nil {
		return ""
	}
	var a model.Assignment
	if json.Unmarshal(b, &a) != nil {
		return ""
	}
	c, ok := assignmentContainer(&a, ingress.TailnetName)
	if !ok {
		return ""
	}
	ct, _ := assignmentContainer(&a, ingress.CaddyTailnetName)
	return c.ConfigHash + "/" + ct.ConfigHash
}

// assignmentContainer is a's container called name.
// hasTailnetPair reports whether a holds a container of the tailnet pair.
func hasTailnetPair(a *model.Assignment) bool {
	_, t := assignmentContainer(a, ingress.TailnetName)
	_, c := assignmentContainer(a, ingress.CaddyTailnetName)
	return t || c
}

// withoutTailnetPair is a copy of a without the tailnet pair: its two
// containers, the volumes only they mount, sg-tailnet among the
// verifier's peers, and the verifier's entries of the tailnet.
func withoutTailnetPair(a *model.Assignment) *model.Assignment {
	out := *a
	pair := func(c model.Container) bool {
		return c.Name == ingress.TailnetName || c.Name == ingress.CaddyTailnetName
	}
	out.Containers = slices.DeleteFunc(slices.Clone(a.Containers), pair)
	mounted := map[string]bool{}
	for _, c := range out.Containers {
		for _, m := range c.Mounts {
			mounted[m.Volume] = true
		}
	}
	var dropped []string
	for _, c := range a.Containers {
		if pair(c) {
			for _, m := range c.Mounts {
				if !mounted[m.Volume] {
					dropped = append(dropped, m.Volume)
				}
			}
		}
	}
	out.Volumes = slices.DeleteFunc(slices.Clone(a.Volumes), func(v model.VolumeSpec) bool { return slices.Contains(dropped, v.Name) })
	if a.Verify != nil {
		// No peer that isn't there, and no entry an older verifier would
		// read without its tailnet condition.
		t := *a.Verify
		t.Peers = slices.DeleteFunc(slices.Clone(t.Peers), func(p string) bool { return p == ingress.TailnetName })
		t.Routes = map[string][]model.VerifyEntry{}
		for d, es := range a.Verify.Routes {
			if es = slices.DeleteFunc(slices.Clone(es), func(e model.VerifyEntry) bool { return e.Tailnet }); len(es) > 0 {
				t.Routes[d] = es
			}
		}
		out.Verify = &t
	}
	return &out
}

func assignmentContainer(a *model.Assignment, name string) (model.Container, bool) {
	if i := slices.IndexFunc(a.Containers, func(c model.Container) bool { return c.Name == name }); i >= 0 {
		return a.Containers[i], true
	}
	return model.Container{}, false
}

// pairChangeNotes is what a change that moved the pair's hashes from
// before to after says: its stop when it was made anew, its device when it
// went, and, when it arrived with the auth key (withKey), the one stop of
// the setup still to come.
func pairChangeNotes(before, after string, withKey bool, snap *settings.Snapshot) []string {
	switch {
	case before != "" && after == "":
		return []string{tailnetGoneNote(tailnetHostname(snap))}
	case before == "" && after != "" && withKey:
		return []string{tailnetJoinNote}
	case before != "" && after != before:
		return []string{tailnetStopNote}
	}
	return nil
}

// tailnetJoinNote is what the deploy that brings the pair with its key
// says: the key leaves sg-tailnet's config once the device has joined,
// which is one more stop, of the tailnet routes alone.
const tailnetJoinNote = "once the box's device has joined the tailnet, sg-tailnet is made again without its auth key, so that the key stays in its config no longer than needed: a short stop then, once, for the routes served on the tailnet only, during which they refuse (403); SheerGlass's public routes and apps aren't affected"

// tailnetKeptNote is what saving a key says while the device is joined.
const tailnetKeptNote = "the box's tailnet device has joined, so the new key is not sent to it and nothing stops: a key is used only once the device must log in again, and only one saved after it said so (tailnet-needs-login)"

// pairStopNotes are what the recompose effects nes say of the pair: its
// stop when one of its containers is made anew.
func pairStopNotes(nes []NodeEffect) []string {
	for _, e := range nes {
		if slices.Contains(e.Recreated, ingress.TailnetName) || slices.Contains(e.Recreated, ingress.CaddyTailnetName) {
			return []string{tailnetStopNote}
		}
	}
	return nil
}

// tailnetSaveNotes are what a save of values (cur to proposed, of org)
// says of the pair beside what its recompose does (pairStopNotes): a key
// saved while the device is joined is not sent (tailnetKeptNote), and a
// preview, which composes with the secrets stored, says the stop a new key
// or DNS challenge token would bring.
func (s *Service) tailnetSaveNotes(ctx context.Context, org string, values map[string]json.RawMessage, cur, proposed *settings.Snapshot, dryRun bool) ([]string, error) {
	if org != s.settings.DefaultOrg() || cur == nil || proposed == nil {
		return nil, nil
	}
	_, keyGiven := values["tailnet.auth_key"]
	_, tokenGiven := values["public.dns01_token"]
	moved := ingress.TailnetServer(cur.Tailnet.ControlURL) != ingress.TailnetServer(proposed.Tailnet.ControlURL)
	if !keyGiven && !tokenGiven && !moved {
		return nil, nil
	}
	_, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil || ingID == "" || s.pairHash(ctx, ingID) == "" {
		return nil, err
	}
	j, err := s.tailnetJoinOf(ctx, ingID)
	if err != nil {
		return nil, err
	}
	var out []string
	switch {
	case moved && j.closedFor(ingress.TailnetServer(proposed.Tailnet.ControlURL)):
		out = append(out, tailnetServerNote)
	case moved:
		out = append(out, tailnetServerFreshNote)
	}
	// Whether the save sends a key: a new server's device has no join; a
	// key saved now is newer than any loss.
	sent := moved || keyGiven && (j.JoinedAt == 0 || j.LostAt > 0)
	switch {
	case keyGiven && !sent:
		out = append(out, tailnetKeptNote)
	case sent:
		// Its second stop, once the device joined, is announced with it.
		out = append(out, tailnetJoinNote)
		if dryRun {
			out = append(out, tailnetStopNote)
		}
	}
	if _, dns01 := tailnetDNS01Zone(proposed); tokenGiven && dns01 && dryRun && !slices.Contains(out, tailnetStopNote) {
		out = append(out, tailnetStopNote)
	}
	return out, nil
}

// tailnetSeen is what the server keeps of each ingress node's tailnet
// device between its reports, in memory: the addresses last written to
// public DNS, and since when it says it needs a login (on the server's
// clock).
//
// A write that failed leaves addrs without the node, so its next report
// tries again, until one goes through. What is audited of a domain is a
// change: a write that changed a record, or an outcome other than the
// domain's last (outcome), so a record that stays refused is one entry.
type tailnetSeen struct {
	mu        sync.Mutex
	addrs     map[string]string    // node id -> the addresses last ensured, as joined
	outcome   map[string]string    // domain -> the outcome last audited
	needLogin map[string]time.Time // node id -> since when
	elsewhere map[string]time.Time // node id -> since when it runs on another server (or none told), unjoined
	silent    map[string]bool      // node id -> its last report said not-answering
	keyOK     map[int64]keyCheck   // the auth key's time -> whether it opens
}

// keyCheck is whether a key opened, and until when that is kept.
type keyCheck struct {
	ok    bool
	until time.Time
}

// retryRecords makes the next report of nodeID write its records again.
func (t *tailnetSeen) retryRecords(nodeID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.addrs, nodeID)
}

// newOutcome records o as d's outcome, and reports whether it is not the
// one last recorded.
func (t *tailnetSeen) newOutcome(d, o string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.outcome == nil {
		t.outcome = map[string]string{}
	}
	was := t.outcome[d]
	t.outcome[d] = o
	return was != o
}

// noteTailnetReport takes what node nodeID's report told of the device,
// after the report's transaction: a login it needs is timed, and an
// address that changed has the tailnet_dns: public records written again
// (ensureTailnetRecords).
func (s *Service) noteTailnetReport(ctx context.Context, nodeID string, facts *TailnetFacts) {
	t := &s.tailnet
	t.mu.Lock()
	if facts != nil && (facts.State == "needs-login" || facts.State == "needs-machine-auth") {
		if t.needLogin == nil {
			t.needLogin = map[string]time.Time{}
		}
		if _, ok := t.needLogin[nodeID]; !ok {
			t.needLogin[nodeID] = s.now()
		}
	} else {
		delete(t.needLogin, nodeID)
	}
	if facts != nil && facts.State == "not-answering" {
		if t.silent == nil {
			t.silent = map[string]bool{}
		}
		t.silent[nodeID] = true
	} else {
		delete(t.silent, nodeID)
	}
	addrs := tailnetAddrs(facts)
	key := fmt.Sprint(addrs)
	moved := len(addrs) > 0 && t.addrs[nodeID] != key
	t.mu.Unlock()
	if !moved || !s.ensureTailnetRecords(ctx, nodeID, facts) {
		return // a failed write: the next report tries again
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.addrs == nil {
		t.addrs = map[string]string{}
	}
	t.addrs[nodeID] = key
}

// otherServer records whether the ingress node nodeID's device runs, not
// joined, on another control server than tailnet.control_url names (or
// does not say which), keeping since when it does.
func (t *tailnetSeen) otherServer(nodeID string, is bool, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !is {
		delete(t.elsewhere, nodeID)
		return
	}
	if t.elsewhere == nil {
		t.elsewhere = map[string]time.Time{}
	}
	if _, ok := t.elsewhere[nodeID]; !ok {
		t.elsewhere[nodeID] = now
	}
}

// otherServerSince is since when the ingress node's device has run on
// another control server, not joined; false when it does not.
func (s *Service) otherServerSince(nodeID string) (time.Time, bool) {
	s.tailnet.mu.Lock()
	defer s.tailnet.mu.Unlock()
	t, ok := s.tailnet.elsewhere[nodeID]
	return t, ok
}

// needsLoginSince is since when the ingress node's device has said it
// needs a login; false when it does not.
func (s *Service) needsLoginSince(nodeID string) (time.Time, bool) {
	s.tailnet.mu.Lock()
	defer s.tailnet.mu.Unlock()
	t, ok := s.tailnet.needLogin[nodeID]
	return t, ok
}

// ensureTailnetRecords writes, for every service of the default
// organisation's apps on the ingress node nodeID whose tailnet_dns is
// public, its DNS-only address records of facts in the managed zone
// (EnsureAddresses), each audited dns.change in the default organisation's
// log. It runs outside any transaction (after a report's, or a deploy's
// commit) and never fails: what goes wrong is audited and logged. It
// reports whether every record was written.
func (s *Service) ensureTailnetRecords(ctx context.Context, nodeID string, facts *TailnetFacts) bool {
	addrs := tailnetAddrs(facts)
	if len(addrs) == 0 {
		return false
	}
	snap, cf, err := s.boxCloudflare(ctx)
	if err != nil || cf == nil {
		return err == nil
	}
	_, ingID, err := s.boxIngress(ctx, s.st)
	if err != nil || ingID != nodeID {
		return err == nil
	}
	def := s.settings.DefaultOrg()
	routes, err := nodeRoutes(ctx, s.st, s.systemScope(def), nodeID, "")
	if err != nil {
		log.Printf("sheerglassd: api: the tailnet's public records on %s: %v", nodeID, err)
		return false
	}
	ok := true
	for _, d := range tailnetDNSDomains(routes) {
		ok = s.ensureTailnetRecord(ctx, cf, snap, d, addrs, nil) == "" && ok
	}
	return ok
}

// tailnetDNSDomains are the domains of routes whose service asks for a
// public record of the tailnet address.
func tailnetDNSDomains(routes []hostedRoute) []string {
	var out []string
	for _, r := range routes {
		if r.tailnetDNS && !slices.Contains(out, r.route.Domain) {
			out = append(out, r.route.Domain)
		}
	}
	slices.Sort(out)
	return out
}

// ensureTailnetRecord writes d's tailnet address records through cf, in
// the managed zone that holds it, audited dns.change (with extra, a
// deploy's app and deployment, besides) in the default organisation's
// log; it returns the warning of what went wrong, "" when they are there.
func (s *Service) ensureTailnetRecord(ctx context.Context, cf ingress.Cloudflare, snap *settings.Snapshot, d string, addrs []netip.Addr, extra map[string]any) string {
	def := s.settings.DefaultOrg()
	audit := func(outcome string, cause error) {
		if !s.tailnet.newOutcome(d, outcome) && outcome != "done" {
			return // as it was: audited once
		}
		data := map[string]any{"host": d, "action": "tailnet addresses", "outcome": outcome}
		for k, v := range extra {
			data[k] = v
		}
		if cause != nil {
			data["error"] = cause.Error()
		}
		if err := s.auditSystem(ctx, def, "dns.change", d, data); err != nil {
			log.Printf("sheerglassd: api: audit dns.change %s: %v", d, err)
		}
	}
	z, ok := zoneFor(snap.Cloudflare.Zones, d)
	if !ok {
		audit("refused", errors.New("no managed zone holds this host"))
		return fmt.Sprintf("dns %s: no managed zone holds this host (cloudflare.zones); its tailnet address was not written", d)
	}
	changed, err := cf.EnsureAddresses(ingress.WithoutAudit(ctx), z.ID, d, addrs)
	switch {
	case err == nil:
		if changed {
			audit("done", nil)
		} else {
			s.tailnet.newOutcome(d, "done")
		}
		return ""
	case errors.Is(err, ingress.ErrNotOurs):
		audit("refused", err)
		return fmt.Sprintf("dns %s: a record exists that is not managed by SheerGlass; it was left unchanged, and the tailnet address was not written", d)
	default:
		audit("failed", err)
		log.Printf("sheerglassd: api: tailnet address records of %s: %v", d, err)
		return fmt.Sprintf("dns %s: its tailnet address could not be written (see the server log); the node's next report tries again", d)
	}
}

// publishTailnet is what a deploy of app (its spec a, replacing prev) does
// with the tailnet's public records once committed: each tailnet_dns:
// public domain gets the address the ingress node reported (none yet: its
// report writes it), and each such domain prev had that a no longer has
// loses its records (DeleteAddresses). It returns the warnings.
func (s *Service) publishTailnet(ctx context.Context, app, depID, ingID string, a, prev *spec.App) []string {
	want := tailnetPublicDomains(a)
	var drop []string
	for _, d := range tailnetPublicDomains(prev) {
		if !slices.Contains(want, d) {
			drop = append(drop, d)
		}
	}
	if len(want)+len(drop) == 0 {
		return nil
	}
	snap, cf, err := s.boxCloudflare(ctx)
	if err != nil {
		log.Printf("sheerglassd: api: the tailnet's public records of %s: %v", app, err)
		return []string{"tailnet DNS: internal error (see the server log)"}
	}
	if cf == nil {
		return nil // refused at deploy (tailnetRefusal)
	}
	extra := map[string]any{"app": app, "deployment": depID}
	var warnings []string
	if addrs := tailnetAddrs(s.tailnetFacts(ctx, ingID)); len(addrs) > 0 {
		for _, d := range want {
			if w := s.ensureTailnetRecord(ctx, cf, snap, d, addrs, extra); w != "" {
				warnings = append(warnings, w)
				s.tailnet.retryRecords(ingID) // the node's next report writes it
			}
		}
	}
	def := s.settings.DefaultOrg()
	for _, d := range drop {
		z, ok := zoneFor(snap.Cloudflare.Zones, d)
		if !ok {
			continue
		}
		data := map[string]any{"host": d, "action": "tailnet addresses removed", "outcome": "done", "app": app, "deployment": depID}
		if err := cf.DeleteAddresses(ingress.WithoutAudit(ctx), z.ID, d); err != nil {
			data["outcome"], data["error"] = "failed", err.Error()
			log.Printf("sheerglassd: api: delete the tailnet address records of %s: %v", d, err)
			warnings = append(warnings, fmt.Sprintf("dns %s: its tailnet address records could not be removed (see the server log)", d))
		}
		if err := s.auditSystem(ctx, def, "dns.change", d, data); err != nil {
			log.Printf("sheerglassd: api: audit dns.change %s: %v", d, err)
		}
	}
	return warnings
}

// tailnetNodeWarnings are status's tailnet warnings for the default
// organisation's readers whose apps use the tailnet on the ingress node
// ingID (named node): why the pair does not run (WarnTailnetOff), and a
// device that has needed a login for tailnetLoginGrace (WarnTailnetNeedsLogin).
// word is the first's (NodeStatus.Tailnet).
//
// Each part stands alone: one that can't be read (the vault, the
// database) is a WarnTailnetUnknown of its own, logged, and the others are
// said as ever. The auth key is never opened for it: whether it can be is
// asked once for each key (tailnetKeyReadable).
func (s *Service) tailnetNodeWarnings(ctx context.Context, ingID, node string) (word string, out []Warning) {
	word, err := s.tailnetWord(ctx, ingID)
	switch {
	case err != nil:
		log.Printf("sheerglassd: api: the tailnet's status on %s: %v", ingID, err)
		out = append(out, Warning{Kind: WarnTailnetUnknown, Key: node, Message: fmt.Sprintf(
			"whether the box's tailnet pair on %s serves its routes can't be told now (%s): the server log says why", node, WarnTailnetUnknown)})
	case word != "":
		out = append(out, Warning{Kind: WarnTailnetOff, Key: node, Message: tailnetOffMessage(word, node)})
	default:
		if since, ok := s.otherServerSince(ingID); ok && s.now().Sub(since) >= tailnetLoginGrace {
			word = TailnetOtherServer
			out = append(out, Warning{Kind: WarnTailnetOtherServer, Key: node, Message: fmt.Sprintf(
				"the box's tailnet device on %s has run since %s on another control server than tailnet.control_url names, or without saying which (%s): "+
					"its join is not counted, so sg-tailnet keeps its auth key; check that tailnet.control_url names the server as the device logs in to it "+
					"(scheme, host and port), and that tailnet.image is a Tailscale release whose local API answers its prefs", node, since.UTC().Format(time.RFC3339), TailnetOtherServer)})
		}
	}
	s.tailnet.mu.Lock()
	silent := s.tailnet.silent[ingID]
	s.tailnet.mu.Unlock()
	if silent {
		out = append(out, Warning{Kind: WarnTailnetNotAnswering, Key: node, Message: fmt.Sprintf(
			"the box's tailnet device on %s did not answer its agent in time (%s): sg-tailnet's tailscaled may be stuck, "+
				"and the routes on the tailnet answer 403 while it is; its agent asks again within two minutes. If it lasts, look at sg-tailnet on that node (sudo docker logs sg-tailnet)", node, WarnTailnetNotAnswering)})
	}
	if since, ok := s.needsLoginSince(ingID); ok && s.now().Sub(since) >= tailnetLoginGrace {
		out = append(out, Warning{Kind: WarnTailnetNeedsLogin, Key: node, Message: fmt.Sprintf(
			"the box's tailnet device on %s has needed a login since %s (%s): its routes on the tailnet answer nobody; "+
				"give it a new single-use key in tailnet.auth_key, or approve it in your tailnet's admin", node, since.UTC().Format(time.RFC3339), WarnTailnetNeedsLogin)})
	}
	return word, out
}

// tailnetWord is why the ingress node ingID's routes with a tailnet entry
// are served on no edge, or answer 403 on the tailnet ("" when neither):
// the pair's word (tailnetProblem), else, while the pair runs, the gate's
// (gateProblem: the verifier can't decide them). It reads the auth key's
// record, never its value.
func (s *Service) tailnetWord(ctx context.Context, ingID string) (string, error) {
	if tailnetWordHook != nil {
		if err := tailnetWordHook(); err != nil {
			return "", err
		}
	}
	snap, err := s.snapshot(ctx, s.settings.DefaultOrg())
	if err != nil {
		return "", err
	}
	j, err := s.tailnetJoinOf(ctx, ingID)
	if err != nil {
		return "", err
	}
	var entry *ingress.TailnetEntry
	var why string
	switch {
	case j.StatesUnreadable:
		why = TailnetStateUnreadable
	case !j.withKey():
		entry = &ingress.TailnetEntry{Joined: true}
	case !snap.Tailnet.AuthKeySet || j.keyAt == 0:
		why = TailnetNoAuthKey
	default:
		ok, err := s.tailnetKeyReadable(ctx, j.keyAt)
		if err != nil {
			return "", err
		}
		if ok {
			entry = &ingress.TailnetEntry{}
		} else {
			why = TailnetAuthKeyUnreadable
		}
	}
	word, err := s.tailnetProblem(ctx, s.st, ingID, entry, why)
	if err != nil || word != "" {
		return word, err
	}
	if j.closedFor(ingress.TailnetServer(snap.Tailnet.ControlURL)) {
		return TailnetServerChanged, nil
	}
	_, keyState, err := s.verifierKeyState(ctx, ingID)
	if err != nil {
		return "", err
	}
	return s.gateStatus(ctx, s.st, ingID, snap.Ingress, keyState)
}

// tailnetWordHook, when set (tests), fails tailnetWord.
var tailnetWordHook func() error

// tailnetKeyRecheck is how long whether the auth key opens is kept.
const tailnetKeyRecheck = 10 * time.Minute

// tailnetKeyReadable reports whether the auth key set at keyAt can be
// opened. It is opened once for each key and tailnetKeyRecheck (the answer
// kept in memory), not at every status.
func (s *Service) tailnetKeyReadable(ctx context.Context, keyAt int64) (bool, error) {
	t := &s.tailnet
	t.mu.Lock()
	c, known := t.keyOK[keyAt]
	t.mu.Unlock()
	if known && s.now().Before(c.until) {
		return c.ok, nil
	}
	var ok bool
	v, err := s.vault.Resolve(ctx, s.systemScope(s.settings.DefaultOrg()), settings.PlatformApp, settings.TailnetAuthKeyVault)
	_ = v // only whether it opens is kept; a Go string cannot be cleared
	switch {
	case err == nil:
		ok = true
	case unreadable(err), errors.Is(err, store.ErrNotFound):
		ok = false
	default:
		return false, err
	}
	t.mu.Lock()
	t.keyOK = map[int64]keyCheck{keyAt: {ok: ok, until: s.now().Add(tailnetKeyRecheck)}}
	t.mu.Unlock()
	return ok, nil
}

// boxSnapshotOrNil is the default organisation's settings, nil when they
// can't be read.
func (s *Service) boxSnapshotOrNil(ctx context.Context) *settings.Snapshot {
	snap, err := s.snapshot(ctx, s.settings.DefaultOrg())
	if err != nil {
		return nil
	}
	return snap
}

// tailnetOffMessage is WarnTailnetOff's message for word on node: a
// pair's word, or a gate's (the verifier can't decide the tailnet's
// entries: they answer 403 on the tailnet).
func tailnetOffMessage(word, node string) string {
	if word == TailnetServerChanged {
		return fmt.Sprintf("the routes with a tailnet entry answer 403 to every request on the tailnet until the box's device on %s has joined the control server tailnet.control_url names (%s): "+
			"it was sent the new key; if it does not join, check the key and the server's admin (sheerglass status says tailnet-needs-login when it needs a login)", node, word)
	}
	if w, ok := gateWords[word]; ok {
		return fmt.Sprintf("the routes with a tailnet entry answer 403 to every request on the tailnet, as the ingress node %s's verifier can't decide them (%s): %s", node, word, w)
	}
	what := map[string]string{
		TailnetAgentTooOld:       "its agent is older than v0.21.0; upgrade it (see \"Upgrading\" in docs/install.md)",
		TailnetNoNodeKey:         "it has no node key to seal the tailnet's key to; its agent makes one when it starts",
		TailnetNoAuthKey:         "the box has no tailnet key; an operator sets tailnet.auth_key",
		TailnetAuthKeyUnreadable: "the tailnet's key (tailnet.auth_key) can't be read; an operator saves a new one",
		TailnetStateUnreadable:   "the record of its state volumes can't be read; an operator saves tailnet.auth_key again (a new single-use key if the device must join anew)",
	}[word]
	return fmt.Sprintf("the routes with a tailnet entry are served on no edge, as the ingress node %s can't run the tailnet pair (%s): %s", node, word, what)
}

// appUsesTailnet reports whether app's deployed lists (its latest spec,
// with its overrides) hold a tailnet entry; a spec that can't be read
// tells nothing.
func appUsesTailnet(ctx context.Context, sc *store.Scoped, app string) bool {
	raw, _, err := sc.LatestSpec(ctx, app)
	if err != nil {
		return false
	}
	a, err := listsAside(effectiveSpec(ctx, sc, app, raw))
	return err == nil && a.UsesTailnet()
}

// appsUseTailnet reports whether some app of sc on the ingress node has a
// tailnet list (its latest spec, with its overrides).
func appsUseTailnet(ctx context.Context, sc *store.Scoped) (bool, error) {
	apps, err := sc.Apps(ctx)
	if err != nil {
		return false, err
	}
	for _, app := range apps {
		raw, _, err := sc.LatestSpec(ctx, app.Name)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			continue // its own warnings say so
		}
		a, err := listsAside(effectiveSpec(ctx, sc, app.Name, raw))
		if err == nil && a.UsesTailnet() {
			return true, nil
		}
	}
	return false, nil
}

// hostedTailnet is the tailnet edge's list of an exposure e of a, nil when
// it holds no tailnet entry (or can't be built: the public edge closes the
// route then too), and whether its service asks for a public record of
// the tailnet address.
func hostedTailnet(a *spec.App, e ingress.Exposed) (*ingress.Allow, bool) {
	l, err := ingress.NewTailnetAllow(e.Route.Domain, e.List(a))
	if err != nil {
		return nil, false
	}
	dns := false
	if e.HostRoute == "" {
		if x := a.Services[e.Service].Expose; x != nil && x.TailnetDNS == spec.TailnetDNSPublic && allTailnet(x.Allow) {
			dns = true
		}
	}
	return l, dns
}
