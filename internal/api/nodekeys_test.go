package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
)

func newKey(t *testing.T) (string, string) {
	t.Helper()
	k, err := seal.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return seal.EncodePublic(k.Public), k.KeyID()
}

func joinFor(t *testing.T, f *fixture) string {
	t.Helper()
	j, err := CreateJoinToken(context.Background(), f.st, f.log, org, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func TestRegisterStoresKeyAndAudits(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	pub, id := newKey(t)
	reg, err := NewClient(f.http.URL, "").Register(ctx, joinFor(t, f), NodeInfo{Name: "edge", Arch: "arm64"}, pub)
	if err != nil {
		t.Fatal(err)
	}
	gp, gid, err := f.st.NodeKey(ctx, org, reg.NodeID)
	if err != nil || gp != pub || gid != id {
		t.Fatalf("NodeKey = %q %q %v", gp, gid, err)
	}
	var e audit.Entry
	ok := false
	for _, en := range f.auditActions(t) {
		if en.Action == "node.register" && en.Target == reg.NodeID {
			e, ok = en, true
		}
	}
	if !ok || !strings.Contains(toJSON(t, e.Data), id) || strings.Contains(toJSON(t, e.Data), pub) {
		t.Errorf("node.register audit = %s (want keyid, never key bytes)", toJSON(t, e.Data))
	}
}

func TestRegisterWithoutKeyStillWorks(t *testing.T) {
	f := newFixture(t, time.Second)
	reg, err := NewClient(f.http.URL, "").Register(context.Background(), joinFor(t, f), NodeInfo{Name: "old", Arch: "arm64"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if p, k, _ := f.st.NodeKey(context.Background(), org, reg.NodeID); p != "" || k != "" {
		t.Errorf("key stored for an unkeyed node: %q %q", p, k)
	}
}

func TestRegisterRefusesBadKey(t *testing.T) {
	f := newFixture(t, time.Second)
	c := NewClient(f.http.URL, "")
	zero := seal.EncodePublic(seal.PublicKey{})
	for _, bad := range []string{zero, "not base64!", "AAAA"} {
		_, err := c.Register(context.Background(), joinFor(t, f), NodeInfo{Name: "x", Arch: "arm64"}, bad)
		wantStatus(t, err, http.StatusBadRequest)
	}
	// A refused registration leaves the join token usable.
	j := joinFor(t, f)
	_, err := c.Register(context.Background(), j, NodeInfo{Name: "x", Arch: "arm64"}, zero)
	wantStatus(t, err, http.StatusBadRequest)
	if _, err := c.Register(context.Background(), j, NodeInfo{Name: "x", Arch: "arm64"}, ""); err != nil {
		t.Errorf("token spent by a refused registration: %v", err)
	}
}

func TestReportSetsKeyOnce(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	pub, id := newKey(t)
	for i := 0; i < 2; i++ {
		if err := f.node.Report(ctx, f.nodeID, Report{PublicKey: pub}); err != nil {
			t.Fatal(err)
		}
	}
	if _, k, _ := f.st.NodeKey(ctx, org, f.nodeID); k != id {
		t.Fatalf("key id %q, want %q", k, id)
	}
	n := 0
	for _, e := range f.auditActions(t) {
		if strings.HasPrefix(e.Action, "node.key") {
			n++
			if strings.Contains(toJSON(t, e.Data), pub) {
				t.Error("audit carries key bytes")
			}
		}
	}
	if n != 1 {
		t.Errorf("%d node.key audit entries, want 1", n)
	}
}

func TestReportKeyChangeAuditsRotate(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	k1, _ := seal.GenerateKey()
	k2, _ := seal.GenerateKey()
	p1, id1 := seal.EncodePublic(k1.Public), k1.KeyID()
	p2, id2 := seal.EncodePublic(k2.Public), k2.KeyID()
	if err := f.node.Report(ctx, f.nodeID, Report{PublicKey: p1}); err != nil {
		t.Fatal(err)
	}
	f.rotateTo(t, k1, k2)
	e, ok := findEntry(f.auditActions(t), "node.key_rotate")
	if !ok {
		t.Fatal("no node.key_rotate entry")
	}
	d := toJSON(t, e.Data)
	if !strings.Contains(d, id1) || !strings.Contains(d, id2) || strings.Contains(d, p1) || strings.Contains(d, p2) {
		t.Errorf("rotate audit = %s", d)
	}
	// A bad key in a report is dropped, not stored and not fatal.
	if err := f.node.Report(ctx, f.nodeID, Report{PublicKey: seal.EncodePublic(seal.PublicKey{})}); err != nil {
		t.Fatal(err)
	}
	if _, k, _ := f.st.NodeKey(ctx, org, f.nodeID); k != id2 {
		t.Errorf("key id %q after a bad key, want %q", k, id2)
	}
}

func TestReplaceRegistrationReplacesKey(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	p1, _ := newKey(t)
	if err := f.node.Report(ctx, f.nodeID, Report{PublicKey: p1}); err != nil {
		t.Fatal(err)
	}
	p2, id2 := newKey(t)
	repl, err := CreateReplaceJoinToken(ctx, f.st, f.log, org, "box", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient(f.http.URL, "").Register(ctx, repl, NodeInfo{Name: "box", Arch: "amd64"}, p2); err != nil {
		t.Fatal(err)
	}
	if p, k, _ := f.st.NodeKey(ctx, org, f.nodeID); p != p2 || k != id2 {
		t.Errorf("key after replace = %q %q, want the new one", p, k)
	}
}

func TestNodeStatusSealingAndWarning(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	st, err := f.owner.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Nodes) != 1 || st.Nodes[0].Sealing {
		t.Fatalf("nodes = %+v, want one unkeyed", st.Nodes)
	}
	var w *Warning
	for i := range st.Warnings {
		if st.Warnings[i].Kind == WarnPlaintextSecrets {
			w = &st.Warnings[i]
		}
	}
	if w == nil || !strings.Contains(w.Message, "box") {
		t.Fatalf("no plaintext warning naming box: %+v", st.Warnings)
	}
	pub, _ := newKey(t)
	if err := f.node.Report(ctx, f.nodeID, Report{PublicKey: pub}); err != nil {
		t.Fatal(err)
	}
	st, err = f.owner.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Nodes[0].Sealing {
		t.Error("keyed node not Sealing")
	}
	for _, w := range st.Warnings {
		if w.Kind == WarnPlaintextSecrets {
			t.Errorf("warning with all nodes keyed: %+v", w)
		}
	}
}

// A registration with a non-canonical base64 spelling of a key stores the
// canonical one, so a report with the canonical spelling is no rotation.
func TestRegisterStoresCanonicalKey(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	pub, id := newKey(t)
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	last := strings.IndexByte(alpha, pub[42])
	alt := pub[:42] + string(alpha[last+1]) + pub[43:]
	if alt == pub {
		t.Fatal("no alternative spelling")
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, joinFor(t, f), NodeInfo{Name: "edge", Arch: "arm64"}, alt)
	if err != nil {
		t.Fatal(err)
	}
	if p, k, _ := f.st.NodeKey(ctx, org, reg.NodeID); p != pub || k != id {
		t.Fatalf("stored %q %q, want the canonical key", p, k)
	}
	edge := NewClient(f.http.URL, reg.NodeToken)
	if err := edge.Report(ctx, reg.NodeID, Report{PublicKey: pub}); err != nil {
		t.Fatal(err)
	}
	if _, ok := findEntry(f.auditActions(t), "node.key_rotate"); ok {
		t.Error("false rotation")
	}
}

func TestStatusWarnsOfARecentKeyRotation(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	has := func() *Warning {
		st, err := f.owner.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for i := range st.Warnings {
			if st.Warnings[i].Kind == WarnNodeKeyChanged {
				return &st.Warnings[i]
			}
		}
		return nil
	}
	k1, _ := seal.GenerateKey()
	k2, _ := seal.GenerateKey()
	p1, p2 := seal.EncodePublic(k1.Public), seal.EncodePublic(k2.Public)
	if err := f.node.Report(ctx, f.nodeID, Report{PublicKey: p1}); err != nil {
		t.Fatal(err)
	}
	if has() != nil {
		t.Fatal("a first key set raised the warning")
	}
	f.rotateTo(t, k1, k2)
	w := has()
	if w == nil || !strings.Contains(w.Message, "box") || strings.Contains(w.Message, p2) {
		t.Fatalf("warning = %+v", w)
	}
}
