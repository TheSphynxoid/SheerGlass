package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
)

// challengeSealed asks for a key challenge as an agent with a staged key
// does (rotate=1) and returns the sealed header value ("" when none).
func (f *fixture) challengeSealed(t *testing.T, withRotate bool) string {
	t.Helper()
	path := "/v1/nodes/" + f.nodeID + "/assignment?after=0&" + sealCapability + "=1"
	if withRotate {
		path += "&" + rotateQuery + "=1"
	}
	req, err := http.NewRequest(http.MethodGet, f.http.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+f.nodeTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.Header.Get(KeyChallengeHeader)
}

// proofFor answers a fresh challenge with k, as the agent does.
func (f *fixture) proofFor(t *testing.T, k *seal.KeyPair) string {
	t.Helper()
	h := f.challengeSealed(t, true)
	if h == "" {
		t.Fatal("no challenge in the poll answer")
	}
	v, err := (&seal.KeyRing{Current: k}).Open(seal.ChallengeBinding(f.nodeID), seal.ChallengeName, h)
	if err != nil {
		t.Fatalf("the challenge does not open with the node's key: %v", err)
	}
	return v
}

// rotateTo rotates the node from old to next with a valid proof.
func (f *fixture) rotateTo(t *testing.T, old, next *seal.KeyPair) {
	t.Helper()
	err := f.node.Report(context.Background(), f.nodeID, Report{
		PublicKey: seal.EncodePublic(next.Public), KeyProof: f.proofFor(t, old)})
	if err != nil {
		t.Fatalf("rotation with a proof: %v", err)
	}
}

func wantRefused(t *testing.T, err error, what string) {
	t.Helper()
	var ae *Error
	if !errors.As(err, &ae) || ae.Status != http.StatusBadRequest {
		t.Fatalf("%s: err = %v, want 400", what, err)
	}
	if !strings.Contains(ae.Message, "proof") {
		t.Errorf("%s: message %q does not say a proof is needed", what, ae.Message)
	}
}

func (f *fixture) storedKeyID(t *testing.T) string {
	t.Helper()
	_, id, err := f.st.NodeKey(context.Background(), f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (f *fixture) auditCount(t *testing.T, action string) int {
	n := 0
	for _, e := range f.auditActions(t) {
		if e.Action == action {
			n++
		}
	}
	return n
}

func TestRotationWithoutProofIsRefused(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	k1 := f.keyNode(t)
	k2, _ := seal.GenerateKey()
	_, g1 := f.storedBody(t)
	err := f.node.Report(ctx, f.nodeID, Report{PublicKey: seal.EncodePublic(k2.Public)})
	wantRefused(t, err, "no proof")
	if got := f.storedKeyID(t); got != k1.KeyID() {
		t.Errorf("stored key %s after a refused rotation, want %s", got, k1.KeyID())
	}
	if _, g2 := f.storedBody(t); g2 != g1 {
		t.Errorf("generation %d -> %d on a refused rotation", g1, g2)
	}
	e, ok := findEntry(f.platformActions(t), "node.key_rotate_refused")
	if !ok {
		t.Fatal("the refusal was not audited")
	}
	d := toJSON(t, e.Data)
	if !strings.Contains(d, k1.KeyID()) || !strings.Contains(d, k2.KeyID()) || strings.Contains(d, seal.EncodePublic(k2.Public)) {
		t.Errorf("refusal audit = %s", d)
	}
	if f.platformCount(t, "node.key_rotate") != 0 {
		t.Error("a rotation was audited as done")
	}
}

func TestRotationProofMustBeRightFreshAndOnce(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	k1 := f.keyNode(t)
	k2, _ := seal.GenerateKey()
	k3, _ := seal.GenerateKey()
	pub2 := seal.EncodePublic(k2.Public)

	// A guess, and a value that is not even a nonce.
	for _, bad := range []string{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "x", strings.Repeat("A", 4096)} {
		f.proofFor(t, k1) // a challenge is outstanding
		wantRefused(t, f.node.Report(ctx, f.nodeID, Report{PublicKey: pub2, KeyProof: bad}), "wrong answer")
	}

	// A proof for another node's challenge (here: a nonce this node was never given).
	// Expired: the clock moves past the challenge's life.
	proof := f.proofFor(t, k1)
	now := time.Now()
	f.srv.service.clock = func() time.Time { return now.Add(keyChallengeTTL + time.Second) }
	wantRefused(t, f.node.Report(ctx, f.nodeID, Report{PublicKey: pub2, KeyProof: proof}), "expired")
	f.srv.service.clock = nil
	if got := f.storedKeyID(t); got != k1.KeyID() {
		t.Fatalf("a refused rotation changed the key to %s", got)
	}

	// The right answer is accepted, once.
	proof = f.proofFor(t, k1)
	if err := f.node.Report(ctx, f.nodeID, Report{PublicKey: pub2, KeyProof: proof}); err != nil {
		t.Fatalf("right answer: %v", err)
	}
	if got := f.storedKeyID(t); got != k2.KeyID() {
		t.Fatalf("stored key %s, want %s", got, k2.KeyID())
	}
	// Replay: the same proof for the next rotation.
	wantRefused(t, f.node.Report(ctx, f.nodeID, Report{PublicKey: seal.EncodePublic(k3.Public), KeyProof: proof}), "replay")
	if got := f.storedKeyID(t); got != k2.KeyID() {
		t.Errorf("a replayed proof changed the key to %s", got)
	}
	if n := f.platformCount(t, "node.key_rotate_refused"); n != 5 {
		t.Errorf("%d refusals audited, want 5", n)
	}
	if f.platformCount(t, "node.key_rotate") != 1 {
		t.Error("the accepted rotation was not audited once")
	}
}

func TestRotationReSealsToTheNewKey(t *testing.T) {
	f := sealedGalerie(t)
	k1 := f.keyNode(t)
	_, g1 := f.storedBody(t)
	k2, _ := seal.GenerateKey()
	f.rotateTo(t, k1, k2)
	body, g2 := f.storedBody(t)
	if g2 <= g1 {
		t.Errorf("generation %d -> %d, want a raise", g1, g2)
	}
	noneIn(t, "stored assignment", body, secretValues(t, f))
	a, _ := f.servedAssignment(t)
	if a.SealedTo != k2.KeyID() {
		t.Fatalf("SealedTo %s, want the new key %s", a.SealedTo, k2.KeyID())
	}
	opened := openedCopy(t, a, k2)
	if c, _ := container(opened, objName(t, f.st, org, "galerie", "api")); c.Env["SESSION_SECRET"] != sessionSecret {
		t.Error("the new key does not open the secret")
	}
	// The old key no longer gets a challenge it can open.
	h := f.challengeSealed(t, true)
	if _, err := (&seal.KeyRing{Current: k1}).Open(seal.ChallengeBinding(f.nodeID), seal.ChallengeName, h); err == nil {
		t.Error("a challenge after the rotation opens with the retired key")
	}
}

func TestChallengeOnlyOnRequestForAKeyedNode(t *testing.T) {
	f := sealedGalerie(t)
	if h := f.challengeSealed(t, true); h != "" {
		t.Error("an unkeyed node was given a challenge")
	}
	f.keyNode(t)
	if h := f.challengeSealed(t, false); h != "" {
		t.Error("a poll that did not ask for a challenge got one")
	}
	if h := f.challengeSealed(t, true); h == "" || !strings.HasPrefix(h, seal.Prefix) {
		t.Errorf("challenge = %q", h)
	}
}

func TestChallengeDoesNotChangeTheAssignment(t *testing.T) {
	f := sealedGalerie(t)
	f.keyNode(t)
	body, g := f.storedBody(t)
	a1, _ := f.servedAssignment(t)
	for i := 0; i < 3; i++ {
		f.challengeSealed(t, true)
	}
	b2, g2 := f.storedBody(t)
	a2, _ := f.servedAssignment(t)
	if g != g2 || body != b2 || a1.Generation != a2.Generation {
		t.Error("asking for challenges changed the stored assignment or its generation")
	}
	var _ model.Assignment = *a2
}

func TestChallengeIsBoundToTheNodeAndKey(t *testing.T) {
	f := sealedGalerie(t)
	k := f.keyNode(t)
	h := f.challengeSealed(t, true)
	other, _ := seal.GenerateKey()
	if _, err := (&seal.KeyRing{Current: other}).Open(seal.ChallengeBinding(f.nodeID), seal.ChallengeName, h); err == nil {
		t.Error("another key opens the challenge")
	}
	if _, err := (&seal.KeyRing{Current: k}).Open(seal.ChallengeBinding("someone-else"), seal.ChallengeName, h); err == nil {
		t.Error("the challenge opens bound to another node")
	}
}

func TestSameKeyReportNeedsNoProof(t *testing.T) {
	f := sealedGalerie(t)
	k := f.keyNode(t)
	if err := f.node.Report(context.Background(), f.nodeID, Report{PublicKey: seal.EncodePublic(k.Public)}); err != nil {
		t.Fatalf("re-reporting the same key: %v", err)
	}
}

func TestRefusedRotationNeverLogsOrAuditsTheProof(t *testing.T) {
	f := sealedGalerie(t)
	k1 := f.keyNode(t)
	k2, _ := seal.GenerateKey()
	proof := f.proofFor(t, k1)
	bad := proof[:len(proof)-2] + "AA"
	_ = f.node.Report(context.Background(), f.nodeID, Report{PublicKey: seal.EncodePublic(k2.Public), KeyProof: bad})
	for _, e := range f.auditActions(t) {
		d := toJSON(t, e.Data)
		if strings.Contains(d, proof) || strings.Contains(d, bad) {
			t.Errorf("audit entry %s carries a proof", e.Action)
		}
	}
}

// A challenge is good only while the key it was sealed to is the node's key.
func TestChallengeDiesWithTheKeyItWasSealedTo(t *testing.T) {
	f := sealedGalerie(t)
	ctx := context.Background()
	k1 := f.keyNode(t)
	k2, _ := seal.GenerateKey()
	k3, _ := seal.GenerateKey()
	stale := f.proofFor(t, k1) // outstanding under k1
	// The key changes by a path that does not forget challenges (the store
	// directly): the k1 nonce must still be refused, by its key id.
	if _, _, err := f.st.SetNodeKey(ctx, f.nodeID, seal.EncodePublic(k2.Public), k2.KeyID(), time.Now()); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, f.node.Report(ctx, f.nodeID, Report{PublicKey: seal.EncodePublic(k3.Public), KeyProof: stale}), "k1 nonce after k2")
	if got := f.storedKeyID(t); got != k2.KeyID() {
		t.Errorf("stored key %s, want %s", got, k2.KeyID())
	}
	// And through the report path, a rotation forgets what was outstanding.
	other := f.proofFor(t, k2)
	f.rotateTo(t, k2, k3)
	k4, _ := seal.GenerateKey()
	wantRefused(t, f.node.Report(ctx, f.nodeID, Report{PublicKey: seal.EncodePublic(k4.Public), KeyProof: other}), "nonce of the key before")
}

func TestRefusalIsTheExportedMessage(t *testing.T) {
	f := sealedGalerie(t)
	f.keyNode(t)
	k2, _ := seal.GenerateKey()
	err := f.node.Report(context.Background(), f.nodeID, Report{PublicKey: seal.EncodePublic(k2.Public)})
	var ae *Error
	if !errors.As(err, &ae) || ae.Message != ErrKeyProofRequired || ae.Code != CodeKeyProofRequired {
		t.Errorf("err = %v (code %q), want message %q", err, ae.Code, ErrKeyProofRequired)
	}
}
