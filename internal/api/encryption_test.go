package api

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// atRestBox is a fixture whose server knows its machine: a state folder,
// where its key came from, whether the machine has a TPM, and the root
// side's note of the older upgrade backups.
type atRestBox struct {
	*fixture
	dir  string
	note string
	tpm  int // the machine's systemd version with a TPM 2.0; 0 without one
}

func newAtRestBox(t *testing.T, keyFrom string, opt func(*fixtureConf)) *atRestBox {
	t.Helper()
	b := &atRestBox{dir: t.TempDir()}
	b.note = filepath.Join(b.dir, upgrade.OldBackupsNoteName)
	b.fixture = newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.AtRest = AtRestHost{StateDir: b.dir, KeyFrom: keyFrom, TPM: func(ctx context.Context) int {
			if ctx.Err() != nil {
				return 0 // a probe cut off says nothing
			}
			return b.tpm
		}}
		o.UpdatePaths.OldBackups = b.note
		if opt != nil {
			opt(o)
		}
	})
	return b
}

func (b *atRestBox) view(t *testing.T) EncryptionView {
	t.Helper()
	v, err := b.srv.Service().Encryption(context.Background(), grantOp())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// setScrub sets the database's scrub state as a start left it.
func setScrub(t *testing.T, f *fixture, pending bool, at time.Time) {
	t.Helper()
	state := "done"
	if pending {
		state = "pending"
	}
	var ns int64
	if !at.IsZero() {
		ns = at.UnixNano()
	}
	if _, err := store.Unscoped(f.st, "a test sets the scrub's state").ExecContext(context.Background(),
		`UPDATE at_rest SET scrub=?, scrubbed_at=?`, state, ns); err != nil {
		t.Fatal(err)
	}
}

// Each field of the view, from a state that has it and one that hasn't. The
// view names no key id and no path.
func TestEncryptionView(t *testing.T) {
	ctx := context.Background()
	cf := newFakeCloudflare()
	cf.zones = []ingress.Zone{
		{ID: zoneShop, Name: "example.com", Status: "active"},
		{ID: zoneOther, Name: "other.org", Status: "active"},
		{ID: zoneBlog, Name: "blog.example.net", Status: "active"},
	}
	b := newAtRestBox(t, "", func(o *fixtureConf) {
		o.Cloudflare = cf
		withTelemetry(telemetryConf)(o)
	})

	// A fresh box: the fixture's node has no key, sg-otel keeps the socket
	// until the node's agent says stats=1, no token, nothing else waits.
	v := b.view(t)
	if v.ScrubPending || v.ScrubbedAt != nil || v.RotationLeft != 0 || v.RotationSince != nil || v.MasterRotation ||
		v.MasterKey != "file" || v.TPM || v.OldBackups != 0 || v.CloudflareToken || v.UnmanagedZones != 0 {
		t.Errorf("a fresh box: %+v", v)
	}
	if !slices.Equal(v.UnkeyedNodes, []string{"box"}) {
		t.Errorf("unkeyed nodes = %q, want [box]", v.UnkeyedNodes)
	}
	if !v.Telemetry || !slices.Equal(v.SocketNodes, []string{"box"}) || v.SocketByChoice {
		t.Errorf("telemetry %v, socket nodes %q (by choice %v), want [box] until the agent measures", v.Telemetry, v.SocketNodes, v.SocketByChoice)
	}

	// The scrub.
	setScrub(t, b.fixture, true, time.Time{})
	if v := b.view(t); !v.ScrubPending || v.ScrubbedAt != nil {
		t.Errorf("pending: %v %v", v.ScrubPending, v.ScrubbedAt)
	}
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	setScrub(t, b.fixture, false, at)
	if v := b.view(t); v.ScrubPending || v.ScrubbedAt == nil || !v.ScrubbedAt.Equal(at) {
		t.Errorf("done: %v %v", v.ScrubPending, v.ScrubbedAt)
	}

	// A rotation of the data keys, until it is finished.
	if _, err := b.st.StartRotation(ctx); err != nil {
		t.Fatal(err)
	}
	if v := b.view(t); v.RotationLeft == 0 || v.RotationSince == nil {
		t.Errorf("under way: left %d since %v", v.RotationLeft, v.RotationSince)
	}
	for {
		left, err := b.st.RotateStep(ctx, 1000)
		if err != nil {
			t.Fatal(err)
		}
		if left == 0 {
			break
		}
	}
	if v := b.view(t); v.RotationLeft != 0 || v.RotationSince != nil {
		t.Errorf("finished: left %d since %v", v.RotationLeft, v.RotationSince)
	}

	// An unfinished rotation of the master key.
	next := filepath.Join(b.dir, secrets.NextMasterKeyFile)
	if err := os.WriteFile(next, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := b.view(t); !v.MasterRotation {
		t.Error("master.key.next is there: want master_rotation")
	}
	if err := os.Remove(next); err != nil {
		t.Fatal(err)
	}

	// Where the key is, and whether the machine could bind it: the machine
	// is asked once.
	withTPM := newAtRestBox(t, "tpm", nil)
	withTPM.tpm = 257
	// A request that is gone doesn't cut the probe off: its answer stays.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := withTPM.srv.Service().Encryption(gone, grantOp()); err != nil && gone.Err() == nil {
		t.Fatal(err)
	}
	if v := withTPM.view(t); !v.TPM || v.TPMSystemd != 257 || v.MasterKey != "tpm" {
		t.Errorf("tpm %v (systemd %d), master key %q; want a TPM, bound", v.TPM, v.TPMSystemd, v.MasterKey)
	}
	old := newAtRestBox(t, "", nil)
	old.tpm = 249
	if v := old.view(t); v.TPM {
		t.Error("systemd 249 counts as able to bind")
	}

	// The older upgrade backups.
	if err := upgrade.WriteOldBackupsNote(b.note, 3); err != nil {
		t.Fatal(err)
	}
	if v := b.view(t); v.OldBackups != 3 {
		t.Errorf("old backups = %d, want 3", v.OldBackups)
	}
	if err := upgrade.WriteOldBackupsNote(b.note, 0); err != nil {
		t.Fatal(err)
	}

	// A node with a key, an agent that measures.
	pub, keyID := newKey(t)
	if _, _, err := b.st.SetNodeKey(ctx, b.nodeID, pub, keyID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := b.st.SetNodeStats(ctx, b.nodeID, true); err != nil {
		t.Fatal(err)
	}
	if v := b.view(t); len(v.UnkeyedNodes) != 0 || len(v.SocketNodes) != 0 || !v.Telemetry {
		t.Errorf("keyed, measuring: unkeyed %q socket %q", v.UnkeyedNodes, v.SocketNodes)
	}
	// The operator's choice keeps the socket.
	mustSaveSettings(t, b.fixture, map[string]any{"telemetry.collector_docker_socket": true}, false)
	if v := b.view(t); !slices.Equal(v.SocketNodes, []string{"box"}) || !v.SocketByChoice {
		t.Errorf("by choice: socket %q, by choice %v", v.SocketNodes, v.SocketByChoice)
	}

	// The Cloudflare token reaches two zones that aren't managed.
	mustSaveSettings(t, b.fixture, map[string]any{
		"cloudflare.zones":     []config.ZoneConf{{ID: zoneShop, Name: "example.com"}},
		"cloudflare.api_token": "cf-t0ken-value",
	}, false)
	v = b.view(t)
	if !v.CloudflareToken || v.UnmanagedZones != 2 {
		t.Errorf("token %v, unmanaged zones %d, want 2", v.CloudflareToken, v.UnmanagedZones)
	}
	// Cloudflare can't be asked: not known, never 0.
	cf.mu.Lock()
	cf.check = &ingress.TokenCheck{Active: true, Missing: []string{"Zone:Read"}}
	cf.mu.Unlock()
	svc := b.srv.Service()
	svc.zoneCount.mu.Lock()
	svc.zoneCount.snap = nil // the count is kept a while: forget it
	svc.zoneCount.mu.Unlock()
	if v := b.view(t); v.UnmanagedZones != -1 {
		t.Errorf("unmanaged zones = %d when they can't be listed, want -1", v.UnmanagedZones)
	}

	// No key id and no path, in the view or its facts.
	setScrub(t, b.fixture, true, time.Time{})
	if _, err := b.st.StartRotation(ctx); err != nil {
		t.Fatal(err)
	}
	v = b.view(t)
	raw, _ := json.Marshal(struct {
		V EncryptionView
		F []EncryptionFact
	}{v, v.Facts(time.Now())})
	ids, err := store.Unscoped(b.st, "the test reads the key ids").QueryContext(ctx, `SELECT id FROM data_keys`)
	if err != nil {
		t.Fatal(err)
	}
	var keyIDs []string
	for ids.Next() {
		var id string
		if err := ids.Scan(&id); err != nil {
			t.Fatal(err)
		}
		keyIDs = append(keyIDs, id)
	}
	ids.Close()
	if len(keyIDs) == 0 {
		t.Fatal("no key id to look for")
	}
	for _, s := range append(keyIDs, b.dir, filepath.ToSlash(b.dir), "cf-t0ken-value", "/var/lib", "master.key.next") {
		if strings.Contains(string(raw), s) {
			t.Errorf("the view carries %q: %s", s, raw)
		}
	}
}

// Only an operator reads it: not an owner who isn't one, not an agent, and
// nobody on the public listener.
func TestEncryptionOperatorOnly(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := adminOf(org)
	owner.Access = testAccess(org, "alice", RoleOwner)
	if _, err := svc.Encryption(ctx, owner); kindOf(err) != KindForbidden {
		t.Errorf("an owner who isn't an operator: %v, want forbidden", err)
	}
	if _, err := svc.Encryption(ctx, agentActor()); kindOf(err) != KindForbidden {
		t.Errorf("an agent of an operator: %v, want forbidden", err)
	}
	if _, err := svc.Encryption(WithPublic(ctx), grantOp()); kindOf(err) != KindForbidden {
		t.Errorf("on the public listener: %v, want forbidden", err)
	}
	if _, err := svc.Encryption(ctx, grantOp()); err != nil {
		t.Errorf("an operator: %v", err)
	}
	// Over HTTP: the fixture's owner token holds the operator flag.
	if _, err := f.owner.Encryption(ctx); err != nil {
		t.Errorf("GET /v1/platform/encryption as the operator: %v", err)
	}
	i := slices.IndexFunc(routeTable, func(r route) bool { return r.pattern == "GET /v1/platform/encryption" })
	if i < 0 || routeTable[i].class != ClassPrivate || routeTable[i].access.kind != byOperator {
		t.Errorf("the route (%d) isn't the operators' alone, on the private listener", i)
	}
}

// warningsOf is a's Status warnings of kind.
func atRestWarnings(t *testing.T, ctx context.Context, f *fixture, a Actor, kind string) []Warning {
	t.Helper()
	st, err := f.srv.Service().Status(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	var out []Warning
	for _, w := range st.Warnings {
		if w.Kind == kind {
			out = append(out, w)
		}
	}
	return out
}

// A pending scrub, and a rotation unfinished for over a day, warn operators
// in Status (the Overview's warnings), with the command to run. Nobody else
// is warned; a rotation the server is still finishing isn't a warning.
func TestAtRestWarnings(t *testing.T) {
	ctx := context.Background()
	b := newAtRestBox(t, "", nil)
	owner := adminOf(org)
	owner.Access = testAccess(org, "alice", RoleOwner)
	for _, k := range []string{WarnScrubPending, WarnRotationUnfinished} {
		if w := atRestWarnings(t, ctx, b.fixture, grantOp(), k); len(w) != 0 {
			t.Errorf("a box with nothing left: %v", w)
		}
	}

	setScrub(t, b.fixture, true, time.Time{})
	w := atRestWarnings(t, ctx, b.fixture, grantOp(), WarnScrubPending)
	if len(w) != 1 || !strings.Contains(w[0].Message, "sheerglassd scrub") || !strings.Contains(w[0].Message, "v0.20.0") {
		t.Errorf("scrub pending: %+v", w)
	}
	// Tries that failed: the warning says when a start tries again.
	if _, err := store.Unscoped(b.st, "the test fails the scrub three times").ExecContext(ctx,
		`UPDATE at_rest SET scrub_attempts=3, scrub_tried_at=? WHERE id=1`, time.Now().UnixNano()); err != nil {
		t.Fatal(err)
	}
	if w := atRestWarnings(t, ctx, b.fixture, grantOp(), WarnScrubPending); len(w) != 1 || !strings.Contains(w[0].Message, "tries again by itself") ||
		!strings.Contains(w[0].Message, "3 tries") {
		t.Errorf("scrub put off: %+v", w)
	}
	if w := atRestWarnings(t, ctx, b.fixture, owner, WarnScrubPending); len(w) != 0 {
		t.Errorf("an owner who isn't an operator is warned: %v", w)
	}
	if w := atRestWarnings(t, WithPublic(ctx), b.fixture, grantOp(), WarnScrubPending); len(w) != 0 {
		t.Errorf("warned on the public listener: %v", w)
	}

	// A rotation the server is still finishing: no warning yet.
	if _, err := b.st.StartRotation(ctx); err != nil {
		t.Fatal(err)
	}
	if w := atRestWarnings(t, ctx, b.fixture, grantOp(), WarnRotationUnfinished); len(w) != 0 {
		t.Errorf("a rotation begun just now: %v", w)
	}
	// Over a day: the command that finishes it, or names what keeps it.
	if _, err := store.Unscoped(b.st, "the test dates the rotation back").ExecContext(ctx,
		`UPDATE data_keys SET created_at=? WHERE active=0`, time.Now().Add(-25*time.Hour).UnixNano()); err != nil {
		t.Fatal(err)
	}
	w = atRestWarnings(t, ctx, b.fixture, grantOp(), WarnRotationUnfinished)
	if len(w) != 1 || !strings.Contains(w[0].Message, "sudo -u sheerglass sheerglassd rotate-keys") {
		t.Errorf("rotation over a day: %+v", w)
	}
	if w := atRestWarnings(t, ctx, b.fixture, owner, WarnRotationUnfinished); len(w) != 0 {
		t.Errorf("an owner who isn't an operator is warned: %v", w)
	}

	// An unfinished rotation of the master key, over a day old.
	b2 := newAtRestBox(t, "", nil)
	next := filepath.Join(b2.dir, secrets.NextMasterKeyFile)
	if err := os.WriteFile(next, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := atRestWarnings(t, ctx, b2.fixture, grantOp(), WarnRotationUnfinished); len(w) != 0 {
		t.Errorf("a master rotation under way: %v", w)
	}
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(next, old, old); err != nil {
		t.Fatal(err)
	}
	w = atRestWarnings(t, ctx, b2.fixture, grantOp(), WarnRotationUnfinished)
	if len(w) != 1 || !strings.Contains(w[0].Message, "sudo sheerglassd rotate-keys --master") {
		t.Errorf("master rotation over a day: %+v", w)
	}

	// Nodes without a key: a later release sends them no new secrets.
	w = atRestWarnings(t, ctx, b.fixture, grantOp(), WarnPlaintextSecrets)
	if len(w) != 1 || !strings.Contains(w[0].Message, "box") || !strings.Contains(w[0].Message, "a later release will send them no new secrets") {
		t.Errorf("nodes without a key: %+v", w)
	}
}

// With a TPM and the key in a file, the facts carry a notice, not a warning:
// binding is a choice, and bind-key checks first whether this systemd can do
// it. Without a TPM, or with the key bound, there is none.
func TestTPMNotice(t *testing.T) {
	notice := func(v EncryptionView) *EncryptionFact {
		for _, f := range v.Facts(time.Now()) {
			if f.Topic == FactMasterKey {
				return &f
			}
		}
		return nil
	}
	v := EncryptionView{MasterKey: "file", TPM: true}
	f := notice(v)
	if f == nil || f.Kind != FactNotice || f.Do != "sudo sheerglassd bind-key" ||
		!strings.Contains(f.State, "checks first whether this systemd can") || !strings.Contains(f.State, "default") {
		t.Errorf("a TPM, the key in a file: %+v", f)
	}
	v.TPM = false
	if f := notice(v); f == nil || f.Kind != FactChoice || f.Do != "" {
		t.Errorf("no TPM: %+v", f)
	}
	// systemd 250 to 254: bind-key tries first, and 252 to 254 fail.
	v = EncryptionView{MasterKey: "file", TPM: true, TPMSystemd: 252}
	if f := notice(v); f == nil || f.Kind != FactNotice || !strings.Contains(f.State, "systemd 252") || !strings.Contains(f.State, "255 or newer") {
		t.Errorf("systemd 252: %+v", f)
	}
	v = EncryptionView{MasterKey: "tpm", TPM: true}
	if f := notice(v); f == nil || f.Kind != FactDone || !strings.Contains(f.State, "bind-key --undo") {
		t.Errorf("bound: %+v", f)
	}
	b := newAtRestBox(t, "", nil)
	b.tpm = 257
	if w := atRestWarnings(t, context.Background(), b.fixture, grantOp(), "tpm"); len(w) != 0 {
		t.Errorf("a TPM is a warning: %v", w)
	}
	st, err := b.srv.Service().Status(context.Background(), grantOp())
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range st.Warnings {
		if strings.Contains(w.Message, "bind-key") {
			t.Errorf("a warning names bind-key: %+v", w)
		}
	}
}

// Every fact that needs something done says what, and each topic is there
// once; a box with nothing left has nothing to do.
func TestEncryptionFactsSayWhatToDo(t *testing.T) {
	now := time.Now()
	day := now.Add(-25 * time.Hour)
	busy := EncryptionView{ScrubPending: true, RotationLeft: 4, RotationSince: &day, MasterRotation: true, MasterKey: "file",
		OldBackups: 2, UnkeyedNodes: []string{"n1"}, Telemetry: true, SocketNodes: []string{"n2"}, CloudflareToken: true, UnmanagedZones: 3}
	seen := map[string]int{}
	for _, f := range busy.Facts(now) {
		seen[f.Topic]++
		if f.Kind == FactTodo && f.Do == "" {
			t.Errorf("%s: to do, and no command: %+v", f.Topic, f)
		}
		if f.State == "" {
			t.Errorf("%s: no state", f.Topic)
		}
	}
	for topic, n := range seen {
		if n != 1 {
			t.Errorf("%s: %d facts", topic, n)
		}
	}
	quiet := EncryptionView{MasterKey: "file", Telemetry: true}
	for _, f := range quiet.Facts(now) {
		if f.Kind == FactTodo || f.Kind == FactWaiting {
			t.Errorf("nothing left, and %s says: %+v", f.Topic, f)
		}
	}
}

// factOf is v's fact of topic.
func factOf(v EncryptionView, topic string) *EncryptionFact {
	for _, f := range v.Facts(time.Now()) {
		if f.Topic == topic {
			return &f
		}
	}
	return nil
}

// With the key bound to the TPM only root opens it: every command the facts
// and the warnings give is root's.
func TestFactsWithABoundKey(t *testing.T) {
	day := time.Now().Add(-25 * time.Hour)
	v := EncryptionView{MasterKey: "tpm", ScrubPending: true, RotationSince: &day, RotationLeft: 3}
	if f := factOf(v, FactDatabase); f == nil || !strings.Contains(f.Do, "&& sudo sheerglassd scrub;") {
		t.Errorf("scrub, bound: %+v", f)
	}
	if f := factOf(v, FactDataKeys); f == nil || f.Do != "sudo sheerglassd rotate-keys" {
		t.Errorf("rotate-keys, bound: %+v", f)
	}
	b := newAtRestBox(t, "tpm", nil)
	setScrub(t, b.fixture, true, time.Time{})
	ctx := context.Background()
	if _, err := b.st.StartRotation(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(b.st, "the test dates the rotation back").ExecContext(ctx,
		`UPDATE data_keys SET created_at=? WHERE active=0`, time.Now().Add(-25*time.Hour).UnixNano()); err != nil {
		t.Fatal(err)
	}
	st, err := b.srv.Service().Status(ctx, grantOp())
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range st.Warnings {
		if strings.Contains(w.Message, "sudo -u sheerglass") {
			t.Errorf("a bound box is told to run as the server's user: %+v", w)
		}
	}
}

// A rotation stuck on values that don't open is to do at once, in the facts
// and the warnings, and said to be stuck.
func TestRotationStuckAtOnce(t *testing.T) {
	ctx := context.Background()
	b := newAtRestBox(t, "", nil)
	if _, err := b.st.StartRotation(ctx); err != nil {
		t.Fatal(err)
	}
	// One value under a rotated key that doesn't open.
	if _, err := store.Unscoped(b.st, "the test damages a value").ExecContext(ctx,
		`UPDATE secrets SET value_enc=CAST(substr(value_enc,1,11) || randomblob(40) AS BLOB) WHERE name='SESSION_SECRET'`); err != nil {
		t.Fatal(err)
	}
	for {
		left, err := b.st.RotateStep(ctx, 1000)
		if errors.Is(err, store.ErrRotationStuck) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if left == 0 {
			t.Fatal("the rotation finished over a value that doesn't open")
		}
	}
	v := b.view(t)
	if !v.RotationStuck {
		t.Fatal("not stuck")
	}
	if f := factOf(v, FactDataKeys); f == nil || f.Kind != FactTodo || !strings.Contains(f.State, "stuck") {
		t.Errorf("stuck: %+v", f)
	}
	if w := atRestWarnings(t, ctx, b.fixture, grantOp(), WarnRotationUnfinished); len(w) != 1 || !strings.Contains(w[0].Message, "stuck") {
		t.Errorf("stuck, warnings: %+v", w)
	}
}

// When only copies beside the database are left, the warning and the fact
// say so: the file itself is clean.
func TestScrubCopiesOnlyWording(t *testing.T) {
	ctx := context.Background()
	b := newAtRestBox(t, "", nil)
	setScrub(t, b.fixture, true, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	w := atRestWarnings(t, ctx, b.fixture, grantOp(), WarnScrubPending)
	if len(w) != 1 || strings.Contains(w[0].Message, "database still holds") || !strings.Contains(w[0].Message, "copies") {
		t.Errorf("copies only: %+v", w)
	}
	if f := factOf(b.view(t), FactDatabase); f == nil || !strings.Contains(f.State, "copies") || strings.Contains(f.State, "still in the file") {
		t.Errorf("copies only, fact: %+v", f)
	}
}

// A broad token may be chosen: it is an option with advice, never "to do".
// Cloudflare is asked once for a while, not on every look at the page.
func TestCloudflareTokenIsAChoice(t *testing.T) {
	cf := newFakeCloudflare()
	cf.zones = []ingress.Zone{{ID: zoneShop, Name: "example.com", Status: "active"}, {ID: zoneOther, Name: "other.org", Status: "active"}}
	b := newAtRestBox(t, "", func(o *fixtureConf) { o.Cloudflare = cf })
	mustSaveSettings(t, b.fixture, map[string]any{
		"cloudflare.zones":     []config.ZoneConf{{ID: zoneShop, Name: "example.com"}},
		"cloudflare.api_token": "cf-t0ken-value",
	}, false)
	v := b.view(t)
	if f := factOf(v, FactCloudflare); f == nil || f.Kind != FactNotice || !strings.Contains(f.State, "on purpose") {
		t.Errorf("a broad token: %+v", f)
	}
	cf.mu.Lock()
	reads := cf.reads
	cf.mu.Unlock()
	b.view(t)
	cf.mu.Lock()
	again := cf.reads
	cf.mu.Unlock()
	if again != reads {
		t.Errorf("Cloudflare asked again at once: %d reads, then %d", reads, again)
	}
}

// Secrets that travel unsealed are the operators' to act on: an owner who
// isn't one isn't warned.
func TestPlaintextWarningOnlyOperators(t *testing.T) {
	ctx := context.Background()
	b := newAtRestBox(t, "", nil)
	owner := adminOf(org)
	owner.Access = testAccess(org, "alice", RoleOwner)
	if w := atRestWarnings(t, ctx, b.fixture, owner, WarnPlaintextSecrets); len(w) != 0 {
		t.Errorf("an owner who isn't an operator: %+v", w)
	}
	if w := atRestWarnings(t, ctx, b.fixture, grantOp(), WarnPlaintextSecrets); len(w) != 1 {
		t.Errorf("an operator: %+v", w)
	}
}

// A node without a key points to how agents follow the server.
func TestUnkeyedNodePointsToTheDocs(t *testing.T) {
	f := factOf(EncryptionView{MasterKey: "file", UnkeyedNodes: []string{"west-1"}}, FactNodes)
	if f == nil || !strings.Contains(f.Do, `"Agents on other nodes" in docs/install.md`) {
		t.Errorf("unkeyed: %+v", f)
	}
}

// What is left to do for the encryption is in the platform overview's
// "Needs attention", one item for each, for the page that says how.
func TestEncryptionTodoNeedsAttention(t *testing.T) {
	ctx := context.Background()
	b := newAtRestBox(t, "", nil)
	items := func() []PlatformAttention {
		t.Helper()
		o, err := b.srv.Service().PlatformOverview(ctx, grantOp())
		if err != nil {
			t.Fatal(err)
		}
		var out []PlatformAttention
		for _, a := range o.Attention {
			if a.Kind == AttentionEncryption {
				out = append(out, a)
			}
		}
		return out
	}
	base := len(items()) // the fixture's node has no sealing key
	setScrub(t, b.fixture, true, time.Time{})
	got := items()
	if len(got) != base+1 {
		t.Fatalf("with a scrub pending: %+v", got)
	}
	found := false
	for _, a := range got {
		found = found || strings.Contains(a.Message, "plain text from before v0.20.0")
		if a.Severity != "warning" {
			t.Errorf("severity %q", a.Severity)
		}
	}
	if !found {
		t.Errorf("the pending scrub isn't named: %+v", got)
	}
}

// scrubPendingIn marks f's database as still holding old plain text, and
// gives the service a state folder whose disk the pause is measured on.
func scrubPendingIn(t *testing.T, f *fixture) {
	t.Helper()
	if _, err := store.Unscoped(f.st, "the test leaves the scrub to do").ExecContext(context.Background(),
		`UPDATE at_rest SET scrub='pending' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "state.db"), make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	f.srv.Service().atRest.StateDir = dir
}

// While the scrub is pending, the operators hear of it once a day: what a start
// does by itself, the command that does it now, and how long the control plane
// then pauses. Once it has run, nothing more is raised.
func TestScrubPendingToldOnceADay(t *testing.T) {
	r := newRouteFixture(t, nil)
	ctx := context.Background()
	scrubPendingIn(t, r.fixture)
	t0 := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	count := func() (n int, body string) {
		t.Helper()
		rows, err := store.Unscoped(r.st, "test: scrub events").QueryContext(ctx,
			`SELECT COUNT(*) FROM notify_events WHERE kind='encryption.scrub_pending' AND state='routed'`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			if err := rows.Scan(&n); err != nil {
				t.Fatal(err)
			}
		}
		return n, ""
	}
	for i, at := range []time.Time{t0, t0.Add(time.Hour), t0.Add(2 * time.Hour)} {
		delete(r.svc.watch.last, "scrub")
		watchAt(t, r.svc, at)
		routeAt(t, r.svc, at.Add(time.Minute))
		if n, _ := count(); n != 1 {
			t.Fatalf("round %d: %d messages, want 1", i, n)
		}
	}
	delete(r.svc.watch.last, "scrub")
	watchAt(t, r.svc, t0.Add(25*time.Hour))
	routeAt(t, r.svc, t0.Add(25*time.Hour+time.Minute))
	if n, _ := count(); n != 2 {
		t.Errorf("a day later: %d messages, want 2", n)
	}
	st, err := r.st.ScrubState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if m := r.svc.scrubMessage(st); !strings.Contains(m, "sheerglassd scrub") || !strings.Contains(m, "pauses for about") ||
		!strings.Contains(m, "apps keep running") || !strings.Contains(m, "tries again by itself") {
		t.Errorf("the message: %s", m)
	}
	if _, err := store.Unscoped(r.st, "the scrub ran").ExecContext(ctx, `UPDATE at_rest SET scrub='done' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	delete(r.svc.watch.last, "scrub")
	watchAt(t, r.svc, t0.Add(50*time.Hour))
	routeAt(t, r.svc, t0.Add(50*time.Hour+time.Minute))
	if n, _ := count(); n != 2 {
		t.Errorf("after the scrub ran: %d messages, want 2", n)
	}
}

// When the master key this start opened with is not the one whose recovery
// key root last saw shown (its note, which the server can't write), Status
// tells operators, on the private listener only: the recovery key they hold
// may not open the database.
func TestStatusSaysWhenTheKeyIsNotTheRecoveryKeys(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	note := filepath.Join(dir, upgrade.RecoveryKeyNoteName)
	b := newAtRestBox(t, "", func(o *fixtureConf) {
		o.AtRest.KeyIDs = []string{"key-in-use"}
		o.UpdatePaths.RecoveryKey = note
	})
	owner := adminOf(org)
	owner.Access = testAccess(org, "alice", RoleOwner)
	if w := atRestWarnings(t, ctx, b.fixture, grantOp(), WarnMasterKeyChanged); len(w) != 0 {
		t.Errorf("no note: %v", w)
	}
	write := func(id string) {
		if err := os.WriteFile(note, []byte(`{"key_id":"`+id+`"}`+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("key-in-use")
	if w := atRestWarnings(t, ctx, b.fixture, grantOp(), WarnMasterKeyChanged); len(w) != 0 {
		t.Errorf("the key the recovery key opens: %v", w)
	}
	write("another-key")
	w := atRestWarnings(t, ctx, b.fixture, grantOp(), WarnMasterKeyChanged)
	if len(w) != 1 || !strings.Contains(w[0].Message, "check-recovery-key") {
		t.Errorf("another key: %+v", w)
	}
	if w := atRestWarnings(t, ctx, b.fixture, owner, WarnMasterKeyChanged); len(w) != 0 {
		t.Errorf("an owner who isn't an operator is warned: %v", w)
	}
	if w := atRestWarnings(t, WithPublic(ctx), b.fixture, grantOp(), WarnMasterKeyChanged); len(w) != 0 {
		t.Errorf("warned on the public listener: %v", w)
	}
}
