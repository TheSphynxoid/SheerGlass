package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// registerNodeIn registers a node of org, and returns its client and id.
func registerNodeIn(t *testing.T, f *fixture, orgID, name string) (*Client, string) {
	t.Helper()
	ctx := context.Background()
	joinTok, err := CreateJoinToken(ctx, f.st, f.log, orgID, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, joinTok, NodeInfo{
		Name: name, Arch: "amd64", Location: "datacenter", Availability: "always-on", CPUs: 2, MemoryMB: 4096,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	return testClient(t, f.http.URL, reg.NodeToken), reg.NodeID
}

// witnessFixture is newAuditFixture with a node of each organisation, and
// entries in the default organisation's and the platform's logs.
type witnessFixture struct {
	auditFixture
	n1, n2     *Client
	n1ID, n2ID string
}

func newWitnessFixture(t *testing.T) witnessFixture {
	t.Helper()
	f := witnessFixture{auditFixture: newAuditFixture(t)}
	f.entry(t, org)
	f.entry(t, platformOrg)
	f.n1, f.n1ID = registerNodeIn(t, f.fixture, f.o1, "n-one")
	f.n2, f.n2ID = registerNodeIn(t, f.fixture, f.o2, "n-two")
	return f
}

func witnessOrgsOf(r *AuditWitnessResponse) []string {
	var out []string
	for _, l := range r.Logs {
		out = append(out, l.Org)
	}
	return out
}

// Each node is answered for the logs of the organisations it is granted, and the
// platform's only when one of them is the default organisation. A named
// organisation that the node isn't granted is left out, as one that doesn't
// exist; a revoked grant gives nothing more.
func TestNodeSeesOnlyGrantedLogs(t *testing.T) {
	f := newWitnessFixture(t)
	ctx := context.Background()
	ask := func(c *Client, id string, known ...AuditWitnessKnown) *AuditWitnessResponse {
		t.Helper()
		r, err := c.AuditWitness(ctx, id, AuditWitnessRequest{Known: known})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, c := range []struct {
		c    *Client
		id   string
		want string
	}{
		{f.n1, f.n1ID, f.o1},
		{f.n2, f.n2ID, f.o2},
		{f.node, f.nodeID, org + " " + platformOrg},
	} {
		r := ask(c.c, c.id)
		if got := strings.Join(witnessOrgsOf(r), " "); got != c.want {
			t.Errorf("node %s sees %q, want %q", c.id, got, c.want)
		}
		if r.LogID == "" {
			t.Errorf("no log id: %+v", r)
		}
		for _, l := range r.Logs {
			if l.Seq == 0 || l.Hash == "" || l.LogID != r.LogID {
				t.Errorf("%s: %+v", l.Org, l)
			}
		}
	}
	// What n1 knows is one before the newest entry of o1, so one link.
	newest := ask(f.n1, f.n1ID).Logs[0].Seq
	r := ask(f.n1, f.n1ID, AuditWitnessKnown{Org: f.o1, Seq: newest - 1})
	if len(r.Logs) != 1 || r.Logs[0].After != newest-1 || len(r.Logs[0].Links) != 1 || r.Logs[0].Links[0].Seq != newest {
		t.Fatalf("after 4: %+v", r.Logs)
	}
	if l := r.Logs[0].Links[0]; l.Salt != "" || l.Entry != "" {
		t.Error("a node is given entries' salts or texts")
	}
	// Another organisation's log, the platform's, or one that doesn't exist:
	// the same answer.
	plain, _ := json.Marshal(ask(f.n1, f.n1ID))
	for _, k := range []AuditWitnessKnown{{Org: f.o2, Seq: 1}, {Org: platformOrg, Seq: 1}, {Org: "nope", Seq: 1}} {
		if got, _ := json.Marshal(ask(f.n1, f.n1ID, k)); string(got) != string(plain) {
			t.Errorf("named %s: %s, want %s", k.Org, got, plain)
		}
	}
	// A node of o1 granted to o2 too sees both.
	if err := f.st.GrantNode(ctx, f.n1ID, f.o2, "op", time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(witnessOrgsOf(ask(f.n1, f.n1ID)), " "); got != strings.Join(sortedPair(f.o1, f.o2), " ") {
		t.Errorf("granted both: %q", got)
	}
	for _, o := range []string{f.o1, f.o2} {
		if err := f.st.RevokeNodeGrant(ctx, f.n1ID, o); err != nil {
			t.Fatal(err)
		}
	}
	if r := ask(f.n1, f.n1ID, AuditWitnessKnown{Org: f.o1, Seq: 4}); len(r.Logs) != 0 {
		t.Errorf("after the revoke: %+v", r.Logs)
	}
	// Another node's id is refused.
	if _, err := f.n1.AuditWitness(ctx, f.n2ID, AuditWitnessRequest{}); err == nil {
		t.Error("n1 asked as n2")
	}
}

func sortedPair(a, b string) []string {
	if a < b {
		return []string{a, b}
	}
	return []string{b, a}
}

// A node that claims a head which the server's log still has raises nothing; one
// that the log doesn't have raises audit.broken once, with the node's name,
// however often it is claimed. Claims about a log the node may not see, or
// malformed ones, are dropped.
func TestFalseConflictIsDropped(t *testing.T) {
	f := newWitnessFixture(t)
	ctx := context.Background()
	own, err := f.log.HashAt(ctx, allApps(f.st, f.o1), 2)
	if err != nil || own == "" {
		t.Fatalf("own hash %q, %v", own, err)
	}
	now := time.Now()
	f.svc.clock = func() time.Time { return now }
	claim := func(cs ...AuditWitnessConflict) {
		t.Helper()
		now = now.Add(time.Minute) // as often as a node may
		if _, err := f.n1.AuditWitness(ctx, f.n1ID, AuditWitnessRequest{Conflicts: cs}); err != nil {
			t.Fatal(err)
		}
		f.route(t, f.t0)
	}
	claim(AuditWitnessConflict{Org: f.o1, Seq: 2, Hash: own})
	other := strings.Repeat("ab", 32)
	claim(AuditWitnessConflict{Org: f.o2, Seq: 2, Hash: other}, AuditWitnessConflict{Org: f.o1, Seq: 2, Hash: "nothex"},
		AuditWitnessConflict{Org: f.o1, Seq: -1, Hash: other}, AuditWitnessConflict{Org: platformOrg, Seq: 1, Hash: other})
	f.want(t, "false or foreign claims", "", "", "")
	for range 3 {
		claim(AuditWitnessConflict{Org: f.o1, Seq: 2, Hash: other}, AuditWitnessConflict{Org: f.o1, Seq: 3, Hash: other})
	}
	// Claims at other numbers are no new alert: one for the node and the log.
	for seq := int64(4); seq < 40; seq++ {
		claim(AuditWitnessConflict{Org: f.o1, Seq: seq, Hash: other})
	}
	f.want(t, "real claims, many times", "broken:critical", "", "")
	if body := f.sent(t, f.o1, false)[0].Body; !strings.Contains(body, "n-one") || !strings.Contains(body, "entries 2, 3") ||
		!strings.Contains(body, "backup") || !strings.Contains(body, "the node itself is wrong") {
		t.Errorf("the alert doesn't name the node, the entries, a backup put back first and the node as a cause: %s", body)
	}
	if title := f.sent(t, f.o1, false)[0].Title; !strings.Contains(title, "node n-one says") {
		t.Errorf("the title doesn't say it is the node's word: %q", title)
	}
	// The daily check finding the log intact closes nothing of it.
	f.check(t, 24*time.Hour, 0, true)
	f.want(t, "after a check", "broken:critical", "", "")
	// The platform's log, from the default organisation's node: the operators.
	if _, err := f.node.AuditWitness(ctx, f.nodeID, AuditWitnessRequest{Conflicts: []AuditWitnessConflict{{Org: platformOrg, Seq: 1, Hash: other}}}); err != nil {
		t.Fatal(err)
	}
	f.route(t, f.t0)
	f.want(t, "the platform's log", "broken:critical", "", "box_broken:critical")
}

// Asking changes no assignment: no new generation, nothing for a node to apply.
func TestWitnessTouchesNoContainer(t *testing.T) {
	f := newWitnessFixture(t)
	ctx := context.Background()
	gens := func() string {
		t.Helper()
		rows, err := storetest.Read(t, f.st).QueryContext(ctx, `SELECT node_id, generation FROM assignments ORDER BY node_id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var n string
			var g int64
			if err := rows.Scan(&n, &g); err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprintf("%s=%d", n, g))
		}
		return strings.Join(out, ",")
	}
	before := gens()
	for _, c := range []struct {
		c  *Client
		id string
	}{{f.n1, f.n1ID}, {f.node, f.nodeID}} {
		if _, err := c.c.AuditWitness(ctx, c.id, AuditWitnessRequest{Known: []AuditWitnessKnown{{Org: f.o1, Seq: 1}},
			Conflicts: []AuditWitnessConflict{{Org: f.o1, Seq: 1, Hash: strings.Repeat("ab", 32)}}}); err != nil {
			t.Fatal(err)
		}
	}
	if after := gens(); after != before {
		t.Errorf("assignments %s, were %s", after, before)
	}
}

// A node whose agent never asks (an older one) is no witness, and nothing is
// raised for it; one that asks is listed on the platform's audit page with how
// far it holds each log.
func TestWitnessWithOldServerOrAgent(t *testing.T) {
	f := newWitnessFixture(t)
	ctx := context.Background()
	v, err := f.svc.PlatformAuditVerify(ctx, grantOp())
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Witnesses) != 0 {
		t.Errorf("witnesses before any asked: %+v", v.Witnesses)
	}
	f.want(t, "nobody asked", "", "", "")
	if _, err := f.n1.AuditWitness(ctx, f.n1ID, AuditWitnessRequest{Known: []AuditWitnessKnown{{Org: f.o1, Seq: 4}, {Org: f.o2, Seq: 3}}}); err != nil {
		t.Fatal(err)
	}
	if v, err = f.svc.PlatformAuditVerify(ctx, grantOp()); err != nil {
		t.Fatal(err)
	}
	if len(v.Witnesses) != 1 || v.Witnesses[0].Node != "n-one" || v.Witnesses[0].Org != "o1" || v.Witnesses[0].Seq != 4 {
		t.Errorf("witnesses %+v", v.Witnesses)
	}
	if _, err := f.svc.PlatformAuditVerify(ctx, nonOperatorOwner(f.o1)); err == nil {
		t.Error("a non-operator reads the platform audit")
	}
}

// What a node claims is logged before any notification state is read, once, and
// shown on the platform's audit page from memory: a row written into the
// database to say the alert went out silences neither.
func TestWitnessConflictLoggedAndShown(t *testing.T) {
	f := newWitnessFixture(t)
	ctx := context.Background()
	logs := captureLog(t)
	other := strings.Repeat("ab", 32)
	// The alert's state, forged as sent already.
	e := notify.Event{Kind: notify.AuditBroken, Org: f.o1, Node: f.n1ID, Subject: witnessSubject, Severity: notify.Critical}
	if err := allApps(f.st, f.o1).PutNotifyState(ctx, store.NotifyState{Key: throttleKey(e, e.Key()), Open: true, Severity: string(notify.Critical), LastSentAt: f.t0}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := f.n1.AuditWitness(ctx, f.n1ID, AuditWitnessRequest{Known: []AuditWitnessKnown{{Org: f.o1, Seq: 3}},
			Conflicts: []AuditWitnessConflict{{Org: f.o1, Seq: 2, Hash: other}}}); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(logs.String(), "node n-one saw entry 2"); n != 1 {
		t.Errorf("logged %d times: %s", n, logs.String())
	}
	v, err := f.svc.PlatformAuditVerify(ctx, grantOp())
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Witnesses) != 1 || !slices.Equal(v.Witnesses[0].Conflicts, []int64{2}) {
		t.Errorf("witnesses %+v", v.Witnesses)
	}
	// A node that hasn't asked for over an hour is marked.
	f.svc.clock = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if v, err = f.svc.PlatformAuditVerify(ctx, grantOp()); err != nil || len(v.Witnesses) != 1 || !v.Witnesses[0].Stale {
		t.Errorf("a node silent for two hours: %+v, %v", v.Witnesses, err)
	}
}

// A node asks at most a few times in ten minutes; more is refused.
func TestWitnessIsRateLimited(t *testing.T) {
	f := newWitnessFixture(t)
	ctx := context.Background()
	var refused error
	for range witnessAsks + 1 {
		if _, err := f.n1.AuditWitness(ctx, f.n1ID, AuditWitnessRequest{}); err != nil {
			refused = err
		}
	}
	var ae *Error
	if !errors.As(refused, &ae) || ae.Status != http.StatusTooManyRequests {
		t.Errorf("the last ask: %v", refused)
	}
	if _, err := f.n2.AuditWitness(ctx, f.n2ID, AuditWitnessRequest{}); err != nil {
		t.Errorf("another node is refused: %v", err)
	}
}

// A node's alert names what it claims; a claim of other entries of the same
// log a day or more later is a new alert, and the same claims after a restart
// of the server are none.
func TestWitnessTellsALaterConflictAgain(t *testing.T) {
	f := newWitnessFixture(t)
	ctx := context.Background()
	now := f.t0
	f.svc.clock = func() time.Time { return now }
	other := strings.Repeat("ab", 32)
	claim := func(seqs ...int64) {
		t.Helper()
		var cs []AuditWitnessConflict
		for _, n := range seqs {
			cs = append(cs, AuditWitnessConflict{Org: f.o1, Seq: n, Hash: other})
		}
		if _, err := f.n1.AuditWitness(ctx, f.n1ID, AuditWitnessRequest{Conflicts: cs}); err != nil {
			t.Fatal(err)
		}
		f.route(t, now)
	}
	restart := func() {
		f.svc.audits.witnesses.mu.Lock()
		f.svc.audits.witnesses.claims, f.svc.audits.witnesses.asks = nil, nil
		f.svc.audits.witnesses.mu.Unlock()
	}
	claim(2)
	f.want(t, "a first claim", "broken:critical", "", "")
	now = now.Add(time.Hour)
	claim(2, 3) // what comes together is one problem
	f.want(t, "more within the day", "broken:critical", "", "")
	restart()
	now = now.Add(48 * time.Hour)
	claim(2, 3)
	f.want(t, "the same claims after a restart", "broken:critical", "", "")
	now = now.Add(90 * 24 * time.Hour)
	restart()
	for range 3 {
		now = now.Add(time.Minute)
		claim(2, 3, 5)
	}
	f.want(t, "another entry months later", "broken:critical broken:critical", "", "")
	if body := f.sent(t, f.o1, false)[1].Body; !strings.Contains(body, "entries 2, 3, 5") {
		t.Errorf("the second alert doesn't name the entries: %s", body)
	}
}
