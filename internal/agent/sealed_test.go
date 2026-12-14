package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
)

const (
	secretValue = "s3cr3t-value-DO-NOT-LEAK"
	nodeToken   = "node-token"
)

// nodeKey makes the node's key in dir, as join does.
func nodeKey(t *testing.T, dir string) *seal.KeyPair {
	t.Helper()
	k, _, err := seal.LoadOrCreate(filepath.Join(dir, KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newKeyPair(t *testing.T) *seal.KeyPair {
	t.Helper()
	k, err := seal.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// sealedAsg is generation gen with one container whose env holds secretValue
// under SECRET (sealed to k), and a plain value.
func sealedAsg(t *testing.T, gen int64, k *seal.KeyPair, container string) *model.Assignment {
	t.Helper()
	sv, err := seal.Seal(k.Public, container, "SECRET", secretValue)
	if err != nil {
		t.Fatal(err)
	}
	return &model.Assignment{Generation: gen, NodeID: "n-1", SealedTo: k.KeyID(), Containers: []model.Container{{
		Name: container, Image: "img@sha256:1",
		Env: map[string]string{"SECRET": sv, "PLAIN": "visible"}, SecretEnv: []string{"SECRET"}, Sealed: []string{"SECRET"},
	}}}
}

// seenEnv records the env of the containers every Apply got.
type seenEnv struct {
	mu   sync.Mutex
	envs []map[string]string
}

func (s *seenEnv) hook(a *model.Assignment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range a.Containers {
		cp := map[string]string{}
		for k, v := range c.Env {
			cp[k] = v
		}
		if len(c.Sealed) > 0 {
			cp["\x00sealed"] = "left"
		}
		s.envs = append(s.envs, cp)
	}
}

func (s *seenEnv) last() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.envs) == 0 {
		return nil
	}
	return s.envs[len(s.envs)-1]
}

func TestApplyOpensSealedEnvBeforeRuntime(t *testing.T) {
	dir := t.TempDir()
	k := nodeKey(t, dir)
	fs := newFakeServer(t, sealedAsg(t, 1, k, "sg-a-web"))
	rt := &fakeRuntime{}
	var seen seenEnv
	rt.onApply = seen.hook
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	runFor(t, a, func() bool { return seen.last() != nil })

	env := seen.last()
	if env["SECRET"] != secretValue || env["PLAIN"] != "visible" {
		t.Errorf("the runtime saw env %v, want the opened secret", env)
	}
	if _, left := env["\x00sealed"]; left {
		t.Error("the runtime still sees sealed names")
	}
	raw, err := os.ReadFile(filepath.Join(dir, AssignmentFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secretValue) {
		t.Error("assignment.json holds the plaintext secret")
	}
	if !strings.Contains(string(raw), seal.Prefix) {
		t.Error("assignment.json does not hold the sealed form")
	}
	priv, _ := os.ReadFile(filepath.Join(dir, KeyFile))
	if strings.Contains(string(raw), string(priv)) {
		t.Error("assignment.json holds node.key bytes")
	}
	if a.current == nil || strings.Contains(a.current.Containers[0].Env["SECRET"], secretValue) {
		t.Error("the agent's kept assignment is not the sealed form")
	}
	for _, r := range fs.rawReports() {
		if strings.Contains(r, secretValue) {
			t.Error("a report carries the secret")
		}
	}
}

func TestUnopenableAssignmentIsRejectedNotApplied(t *testing.T) {
	dir := t.TempDir()
	nodeKey(t, dir)
	other := newKeyPair(t)
	bad := sealedAsg(t, 2, other, "sg-a-web")
	good := asg(3, "sg-a-new")
	fs := newFakeServer(t, bad, good)
	rt := &fakeRuntime{}
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	runFor(t, a, func() bool { return count(rt.appliedGens(), 3) >= 1 })

	if count(rt.appliedGens(), 2) != 0 {
		t.Fatal("an assignment sealed to another key was applied")
	}
	var ev *api.Event
	for _, e := range fs.events() {
		if e.Kind == EventRejected {
			e := e
			ev = &e
		}
	}
	if ev == nil {
		t.Fatal("no rejection event")
	}
	for _, want := range []string{"sg-a-web", "SECRET", other.KeyID()} {
		if !strings.Contains(ev.Message, want) {
			t.Errorf("rejection %q does not name %s", ev.Message, want)
		}
	}
	all := strings.Join(fs.rawReports(), "\n")
	if strings.Contains(all, secretValue) || strings.Contains(all, bad.Containers[0].Env["SECRET"]) {
		t.Error("a report carries the value or its ciphertext")
	}
	if kept, _ := loadPersisted(dir); kept == nil || kept.Generation != 3 {
		t.Errorf("persisted = %+v, want generation 3 (the unopenable one was never persisted)", kept)
	}
}

func TestLostKeyDoesNotTearDownContainers(t *testing.T) {
	dir := t.TempDir()
	lost := newKeyPair(t)
	if err := persist(dir, sealedAsg(t, 5, lost, "sg-a-web")); err != nil {
		t.Fatal(err)
	}
	// node.key is gone: the agent makes a fresh one and cannot open the
	// persisted assignment. It applies nothing, removes nothing, and asks
	// for what the server has (after=0).
	fs := newFakeServer(t)
	rt := &fakeRuntime{}
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	runFor(t, a, func() bool { return fs.polls() >= 2 })
	if len(rt.appliedGens()) != 0 {
		t.Errorf("applied %v with a key that cannot open the assignment", rt.appliedGens())
	}
	for _, af := range fs.afters {
		if af != 0 {
			t.Errorf("polled after=%d, want 0", af)
		}
	}
	var rejected bool
	for _, e := range fs.events() {
		rejected = rejected || e.Kind == EventRejected
	}
	if !rejected {
		t.Error("the unopenable persisted assignment was not reported")
	}
	if kept, _ := loadPersisted(dir); kept == nil || kept.Generation != 5 {
		t.Error("the persisted assignment was changed")
	}
	fresh, err := seal.Load(filepath.Join(dir, KeyFile))
	if err != nil {
		t.Fatalf("no fresh node key: %v", err)
	}

	// The re-sealed assignment (higher generation) is applied after that.
	fs2 := newFakeServer(t, sealedAsg(t, 6, fresh, "sg-a-web"))
	rt2 := &fakeRuntime{}
	a2 := newTestAgent(t, fs2.srv.URL, dir, rt2)
	runFor(t, a2, func() bool { return count(rt2.appliedGens(), 6) >= 1 })
}

func TestUpgradedAgentWithoutKeyGeneratesAndReports(t *testing.T) {
	dir := t.TempDir()
	if err := persist(dir, asg(1, "sg-a-web")); err != nil { // an old, unsealed node
		t.Fatal(err)
	}
	fs := newFakeServer(t)
	a := newTestAgent(t, fs.srv.URL, dir, &fakeRuntime{})
	runFor(t, a, func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		return len(fs.reports) > 0
	})
	k, err := seal.Load(filepath.Join(dir, KeyFile))
	if err != nil {
		t.Fatalf("no key made: %v", err)
	}
	if goruntime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(dir, KeyFile)); fi.Mode().Perm() != 0o600 {
			t.Errorf("node.key mode %v", fi.Mode().Perm())
		}
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if got := fs.reports[0].PublicKey; got != seal.EncodePublic(k.Public) {
		t.Errorf("first report public key %q, want %q", got, seal.EncodePublic(k.Public))
	}
	for _, r := range fs.raw {
		if strings.Contains(r, "key_proof") {
			t.Error("a report with no staged key carries a proof")
		}
	}
}

func TestRequestsCarrySealCapability(t *testing.T) {
	var mu sync.Mutex
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got[strings.TrimPrefix(r.URL.Path, "/v1/nodes/n-1/")] = r.URL.Query().Get("seal")
		mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/runs") {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"runs":[],"stops":[]}`))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	c := api.NewClient(srv.URL, nodeToken)
	ctx := context.Background()
	c.Assignment(ctx, "n-1", 0)
	c.Poll(ctx, "n-1", 0, "v1")
	c.PollKey(ctx, "n-1", 0, "v1", true)
	c.RegistryLogin(ctx, "n-1", "ghcr.io/x/y:1", "o-1")
	c.NodeRuns(ctx, "n-1", 2)
	for _, p := range []string{"assignment", "registry-login", "runs"} {
		if got[p] != "1" {
			t.Errorf("GET %s sent seal=%q, want 1", p, got[p])
		}
	}
}

func TestRotateKeyWhileStoppedStages(t *testing.T) {
	dir := t.TempDir()
	if _, err := RotateKey(dir); err == nil {
		t.Fatal("rotate-key with no node key succeeded")
	}
	cur := nodeKey(t, dir)
	id, err := RotateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	next, err := seal.Load(filepath.Join(dir, KeyNextFile))
	if err != nil || next.KeyID() != id || id == cur.KeyID() {
		t.Fatalf("staged key %v (%v), id %s", next, err, id)
	}
	if goruntime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(dir, KeyNextFile)); fi.Mode().Perm() != 0o600 {
			t.Errorf("node.key.next mode %v", fi.Mode().Perm())
		}
	}
	if got, _ := seal.Load(filepath.Join(dir, KeyFile)); got.KeyID() != cur.KeyID() {
		t.Error("staging changed node.key")
	}
	if _, err := RotateKey(dir); err == nil {
		t.Error("a second rotate-key replaced a staged key")
	}

	// The agent, started later, answers the server's challenge and sends
	// the new key with the proof; before that it sends no key.
	nonce := "bm9uY2Utbm9uY2Utbm9uY2Utbm9uY2Utbm9uY2U="
	ch, err := seal.Seal(cur.Public, seal.ChallengeBinding("n-1"), seal.ChallengeName, nonce)
	if err != nil {
		t.Fatal(err)
	}
	fs := newFakeServer(t, asg(1, "sg-a-web"))
	fs.challenge = ch
	a := newTestAgent(t, fs.srv.URL, dir, &fakeRuntime{})
	runFor(t, a, func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		for _, r := range fs.reports {
			if r.PublicKey != "" {
				return true
			}
		}
		return false
	})
	fs.mu.Lock()
	defer fs.mu.Unlock()
	// Every poll asks for sealing; until the new key is reported (the
	// rotation is done after that, and nothing is staged) it also asks for
	// a challenge.
	for i, q := range fs.queries {
		if !strings.Contains(q, "seal=1") {
			t.Errorf("poll query %q: want seal=1", q)
		}
		if !fs.keyedPoll[i] && !strings.Contains(q, "rotate=1") {
			t.Errorf("poll query %q: want rotate=1 with a staged key", q)
		}
	}
	// The first report with a key carries the staged key and the opened
	// nonce. Once the server has taken it the staged key is the node's
	// current key, so a later report may carry it again without a proof;
	// it is never the old key.
	first := true
	for _, r := range fs.reports {
		if r.PublicKey == "" {
			if r.KeyProof != "" {
				t.Error("a proof without a key")
			}
			continue
		}
		if r.PublicKey != seal.EncodePublic(next.Public) {
			t.Errorf("report key %q, want the staged key", r.PublicKey)
		}
		if first && r.KeyProof != nonce {
			t.Errorf("first keyed report proof %q, want the opened nonce", r.KeyProof)
		}
		first = false
	}
	for _, r := range fs.raw {
		if strings.Contains(r, seal.Prefix) {
			t.Error("a report carries the sealed challenge")
		}
	}
}

// Two phases: the old key opens everything until an assignment sealed to the
// new key is applied; then the new key is the node's and the files tidy up.
func TestRotationKeepsOldKeyUntilNewAssignmentApplied(t *testing.T) {
	dir := t.TempDir()
	old := nodeKey(t, dir)
	if _, err := RotateKey(dir); err != nil {
		t.Fatal(err)
	}
	next, _ := seal.Load(filepath.Join(dir, KeyNextFile))

	fs := newFakeServer(t, sealedAsg(t, 1, old, "sg-a-web"), sealedAsg(t, 2, next, "sg-a-web"))
	rt := &fakeRuntime{}
	var seen seenEnv
	rt.onApply = seen.hook
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	waitFor(t, func() bool { return count(rt.appliedGens(), 1) >= 1 })
	// Generation 1 (old key) was opened.
	seen.mu.Lock()
	first := seen.envs[0]["SECRET"]
	seen.mu.Unlock()
	if first != secretValue {
		t.Errorf("the old key did not open generation 1")
	}
	waitFor(t, func() bool { return count(rt.appliedGens(), 2) >= 1 })
	waitFor(t, func() bool {
		_, err := os.Stat(filepath.Join(dir, KeyNextFile))
		return errors.Is(err, os.ErrNotExist)
	})
	// Let the apply finish and the retired key go.
	waitFor(t, func() bool {
		_, err := os.Stat(filepath.Join(dir, KeyPrevFile))
		return errors.Is(err, os.ErrNotExist)
	})
	cancel()
	<-done
	if env := seen.last(); env["SECRET"] != secretValue {
		t.Errorf("the new key did not open generation 2: %v", env)
	}
	cur, err := seal.Load(filepath.Join(dir, KeyFile))
	if err != nil || cur.KeyID() != next.KeyID() {
		t.Fatalf("node.key is %v (%v), want the new key %s", cur, err, next.KeyID())
	}
	// Reports carry the new key from now on, with no proof.
	waitFor(t, func() bool { return true })
	fs.mu.Lock()
	defer fs.mu.Unlock()
	last := fs.reports[len(fs.reports)-1]
	if last.PublicKey != seal.EncodePublic(next.Public) || last.KeyProof != "" {
		t.Errorf("last report key %q proof %q", last.PublicKey, last.KeyProof)
	}
}

func TestStagedKeyIsNotPromotedByAnAssignmentSealedToTheOldKey(t *testing.T) {
	dir := t.TempDir()
	old := nodeKey(t, dir)
	if _, err := RotateKey(dir); err != nil {
		t.Fatal(err)
	}
	fs := newFakeServer(t, sealedAsg(t, 1, old, "sg-a-web"))
	rt := &fakeRuntime{}
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	runFor(t, a, func() bool { return count(rt.appliedGens(), 1) >= 1 && fs.polls() >= 3 })
	if _, err := os.Stat(filepath.Join(dir, KeyNextFile)); err != nil {
		t.Errorf("the staged key was dropped: %v", err)
	}
	if cur, _ := seal.Load(filepath.Join(dir, KeyFile)); cur.KeyID() != old.KeyID() {
		t.Error("node.key changed before an assignment sealed to the new key")
	}
}

func TestRefusedKeyIsDroppedFromReportsNotTheReport(t *testing.T) {
	dir := t.TempDir()
	nodeKey(t, dir)
	if err := persist(dir, asg(1, "sg-a-web")); err != nil {
		t.Fatal(err)
	}
	fs := newFakeServer(t)
	fs.refuseKey = true
	a := newTestAgent(t, fs.srv.URL, dir, &fakeRuntime{})
	// The key is offered once, refused, and not offered again over the
	// polls that follow.
	runPastPolls(t, a, fs, 3, func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		for _, r := range fs.reports {
			if r.PublicKey == "" && r.Generation == 1 {
				return true
			}
		}
		return false
	})
	fs.mu.Lock()
	defer fs.mu.Unlock()
	withKey := 0
	for _, r := range fs.reports {
		if r.PublicKey != "" {
			withKey++
		}
	}
	if withKey != 1 {
		t.Errorf("the refused key was sent %d times, want once", withKey)
	}
}

// A server from before node keys refuses a report that carries one for its
// unknown field: the key is dropped for the run, the report goes again
// without it, and polling goes on.
func TestAServerWithoutNodeKeysIsReportedToWithoutOne(t *testing.T) {
	dir := t.TempDir()
	nodeKey(t, dir)
	if err := persist(dir, asg(1, "sg-a-web")); err != nil {
		t.Fatal(err)
	}
	fs := newFakeServer(t)
	fs.noKeyField = true
	a := newTestAgent(t, fs.srv.URL, dir, &fakeRuntime{})
	runFor(t, a, func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		n := 0
		for _, r := range fs.reports {
			if r.PublicKey == "" && r.Generation == 1 {
				n++
			}
		}
		return n >= 1 && len(fs.afters) >= 3
	})
	fs.mu.Lock()
	defer fs.mu.Unlock()
	withKey := 0
	for _, r := range fs.reports {
		if r.PublicKey != "" {
			withKey++ // the refused one, recorded before it was refused
		}
	}
	if withKey != 1 {
		t.Errorf("the key was sent %d times, want once", withKey)
	}
}

func TestOpenAssignmentOpensOnlyListedNamesAndBackupPasswords(t *testing.T) {
	dir := t.TempDir()
	k := nodeKey(t, dir)
	a := newTestAgent(t, "http://unused.invalid", dir, &fakeRuntime{})
	a.keys = &seal.KeyRing{Current: k}

	// A value that merely looks sealed, under a name not in Sealed, is not opened.
	looks, _ := seal.Seal(k.Public, "sg-a-web", "DECOY", "decoy-value")
	bp, _ := seal.Seal(k.Public, seal.BackupBinding("offsite"), seal.BackupPasswordName, "restic-pass")
	sv, _ := seal.Seal(k.Public, "sg-a-web", "SECRET", secretValue)
	in := &model.Assignment{Generation: 1, SealedTo: k.KeyID(),
		Containers: []model.Container{{Name: "sg-a-web", Env: map[string]string{"SECRET": sv, "DECOY": looks}, Sealed: []string{"SECRET"}}},
		Backups:    []model.BackupJob{{Targets: []model.BackupTarget{{Name: "offsite", Password: bp, PasswordSealed: true}}}}}
	out, err := a.openAssignment(in)
	if err != nil {
		t.Fatal(err)
	}
	if out.Containers[0].Env["SECRET"] != secretValue || out.Containers[0].Env["DECOY"] != looks {
		t.Errorf("env = %v", out.Containers[0].Env)
	}
	if out.Backups[0].Targets[0].Password != "restic-pass" || out.Backups[0].Targets[0].PasswordSealed {
		t.Errorf("target = %+v", out.Backups[0].Targets[0])
	}
	if in.Containers[0].Env["SECRET"] != sv || in.Backups[0].Targets[0].Password != bp || !in.Backups[0].Targets[0].PasswordSealed {
		t.Error("the input was changed")
	}

	// A password sealed for another target does not open as this one's.
	moved, _ := seal.Seal(k.Public, seal.BackupBinding("other"), seal.BackupPasswordName, "restic-pass")
	in.Backups[0].Targets[0].Password = moved
	if _, err := a.openAssignment(in); err == nil {
		t.Error("a password bound to another target opened")
	}
	// A value moved to another container does not open.
	in.Backups[0].Targets[0].Password = bp
	in.Containers[0].Name = "sg-b-web"
	if _, err := a.openAssignment(in); err == nil {
		t.Error("a value bound to another container opened")
	}
}

func TestAgentErrorsNeverContainSecrets(t *testing.T) {
	dir := t.TempDir()
	k := nodeKey(t, dir)
	other := newKeyPair(t)
	a := newTestAgent(t, "http://unused.invalid", dir, &fakeRuntime{})
	a.keys = &seal.KeyRing{Current: k}

	badAsg := sealedAsg(t, 1, other, "sg-a-web")
	ct := badAsg.Containers[0].Env["SECRET"]
	var msgs []string
	if _, err := a.openAssignment(badAsg); err != nil {
		msgs = append(msgs, err.Error())
	} else {
		t.Fatal("opened")
	}
	c := badAsg.Containers[0]
	if err := a.openRunContainer(&c); err != nil {
		msgs = append(msgs, err.Error())
	} else {
		t.Fatal("run container opened")
	}
	// A value sealed for the right key and container but listed under a name it was not sealed for.
	sv, _ := seal.Seal(k.Public, "sg-a-web", "SECRET", secretValue)
	wrong := model.Container{Name: "sg-a-web", Env: map[string]string{"OTHER": sv}, Sealed: []string{"OTHER"}}
	if err := a.openRunContainer(&wrong); err != nil {
		msgs = append(msgs, err.Error())
	} else {
		t.Fatal("a value under another name opened")
	}
	if _, err := a.openRegistryAuth(&model.RegistryAuth{Host: "ghcr.io", Username: "u", Password: ct, Sealed: true}); err != nil {
		msgs = append(msgs, err.Error())
	} else {
		t.Fatal("registry login opened")
	}
	priv, _ := os.ReadFile(filepath.Join(dir, KeyFile))
	for _, m := range msgs {
		for _, bad := range []string{secretValue, ct, sv, string(priv), seal.EncodePublic(k.Public)} {
			if strings.Contains(m, bad) {
				t.Errorf("error %q holds a secret, a ciphertext or a key", m)
			}
		}
	}
	// An unusable key file is named by path only and never replaced.
	badDir := filepath.Join(dir, "bad")
	os.MkdirAll(badDir, 0o700)
	junk := "not-a-key-not-a-key-not-a-key-not-a-key"
	os.WriteFile(filepath.Join(badDir, KeyFile), []byte(junk), 0o600)
	_, _, err := loadKeys(badDir, t.Logf)
	if err == nil || strings.Contains(err.Error(), "not-a-key") {
		t.Errorf("loadKeys error %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(badDir, KeyFile)); string(got) != junk {
		t.Error("an unusable key file was replaced")
	}
}

func TestOpenRegistryAuth(t *testing.T) {
	dir := t.TempDir()
	k := nodeKey(t, dir)
	a := newTestAgent(t, "http://unused.invalid", dir, &fakeRuntime{})
	a.keys = &seal.KeyRing{Current: k}
	sv, _ := seal.Seal(k.Public, seal.RegistryContainer, seal.RegistryPasswordName, "pull-token")
	got, err := a.openRegistryAuth(&model.RegistryAuth{Host: "ghcr.io", Username: "u", Password: sv, Sealed: true})
	if err != nil || got.Password != "pull-token" || got.Sealed {
		t.Fatalf("got %+v, %v", got, err)
	}
	plain := &model.RegistryAuth{Host: "h", Password: "p"}
	if got, _ := a.openRegistryAuth(plain); got != plain {
		t.Error("a plain login was changed")
	}
	if got, err := a.openRegistryAuth(nil); got != nil || err != nil {
		t.Error("nil login")
	}
}

func sealedRun(t *testing.T, a *Agent, id string, k *seal.KeyPair) (api.NodeRun, string) {
	t.Helper()
	nr := nodeRun(id, "print", "x", "0")
	sv, err := seal.Seal(k.Public, nr.Container.Name, "DB_PASSWORD", secretValue)
	if err != nil {
		t.Fatal(err)
	}
	nr.Container.Env = map[string]string{"DB_PASSWORD": sv}
	nr.Container.Sealed = []string{"DB_PASSWORD"}
	return nr, sv
}

func TestRunEnvOpenedAndRedacted(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	rt.startErr = errors.New("run rn-40: create: bad value " + secretValue)
	a, lines := newRunAgent(t, s, rt)
	k := nodeKey(t, a.StateDir)
	nr, sv := sealedRun(t, a, "rn-40", k)
	s.add(nr)
	runFor(t, a, finished(s, "rn-40"))
	f := s.state("rn-40").finish
	if f.State != "failed" || strings.Contains(f.Error, secretValue) || !strings.Contains(f.Error, "could not start") {
		t.Errorf("finish = %+v", f)
	}
	for _, l := range lines() {
		if strings.Contains(l, secretValue) || strings.Contains(l, sv) {
			t.Errorf("log line carries a secret: %s", l)
		}
	}
}

func TestRunEnvIsOpenedForTheRuntime(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	a, _ := newRunAgent(t, s, rt)
	k := nodeKey(t, a.StateDir)
	nr, _ := sealedRun(t, a, "rn-41", k)
	s.add(nr)
	runFor(t, a, both(finished(s, "rn-41"), removed(rt, "rn-41")))
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if env := rt.startEnv["rn-41"]; env["DB_PASSWORD"] != secretValue {
		t.Errorf("the runtime got env %v, want the opened value", env)
	}
}

func TestUnopenableRunValueRefusesTheContainerNamingOnlyNames(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	a, lines := newRunAgent(t, s, rt)
	nodeKey(t, a.StateDir)
	nr, sv := sealedRun(t, a, "rn-42", newKeyPair(t))
	s.add(nr)
	runFor(t, a, finished(s, "rn-42"))
	rt.mu.Lock()
	started := len(rt.starts)
	rt.mu.Unlock()
	if started != 0 {
		t.Fatal("a container with an unopenable secret was started")
	}
	f := s.state("rn-42").finish
	if f.State != "failed" || !strings.Contains(f.Error, nr.Container.Name) || !strings.Contains(f.Error, "DB_PASSWORD") {
		t.Errorf("finish = %+v, want an error naming the container and the env name", f)
	}
	for _, m := range append(lines(), f.Error) {
		if strings.Contains(m, sv) || strings.Contains(m, secretValue) {
			t.Errorf("%q carries the value", m)
		}
	}
}

// A key staged while the agent runs is picked up at its next poll, answered
// with proof, and becomes the node's key once the control plane has taken it.
func TestRunningAgentPicksUpAStagedKey(t *testing.T) {
	dir := t.TempDir()
	cur := nodeKey(t, dir)
	nonce := "bm9uY2Utbm9uY2Utbm9uY2Utbm9uY2Utbm9uY2U="
	ch, err := seal.Seal(cur.Public, seal.ChallengeBinding("n-1"), seal.ChallengeName, nonce)
	if err != nil {
		t.Fatal(err)
	}
	fs := newFakeServer(t)
	fs.challenge = ch
	a := newTestAgent(t, fs.srv.URL, dir, &fakeRuntime{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() { cancel(); <-done }()
	waitFor(t, func() bool { return fs.polls() >= 2 })
	fs.mu.Lock()
	for _, q := range fs.queries {
		if strings.Contains(q, "rotate=1") {
			t.Error("rotate=1 sent with no staged key")
		}
	}
	fs.mu.Unlock()

	id, err := RotateKey(dir) // the operator, while the agent runs
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		for _, r := range fs.reports {
			if r.KeyProof == nonce && r.PublicKey != "" {
				return true
			}
		}
		return false
	})
	fs.mu.Lock()
	rot := false
	for _, q := range fs.queries {
		rot = rot || strings.Contains(q, "rotate=1")
	}
	fs.mu.Unlock()
	if !rot {
		t.Error("no poll asked for a challenge after the key was staged")
	}
	// The server accepted it: the key is the node's, with no assignment needed.
	waitFor(t, func() bool {
		k, err := seal.Load(filepath.Join(dir, KeyFile))
		_, serr := os.Stat(filepath.Join(dir, KeyNextFile))
		return err == nil && k.KeyID() == id && errors.Is(serr, os.ErrNotExist)
	})
	// The extra traffic ends: no more rotate=1 polls.
	n := func() int {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		c := 0
		for _, q := range fs.queries {
			if strings.Contains(q, "rotate=1") {
				c++
			}
		}
		return c
	}
	before := n()
	p := fs.polls()
	waitFor(t, func() bool { return fs.polls() >= p+3 })
	if after := n(); after > before+1 {
		t.Errorf("rotate=1 polls went on after the key was taken: %d -> %d", before, after)
	}
}

// A server that keeps serving the generation the agent cannot open does not
// keep the agent polling after it.
func TestLostKeyDoesNotHotLoop(t *testing.T) {
	dir := t.TempDir()
	if err := persist(dir, sealedAsg(t, 5, newKeyPair(t), "sg-a-web")); err != nil {
		t.Fatal(err)
	}
	fs := newFakeServer(t)
	fs.always = sealedAsg(t, 5, newKeyPair(t), "sg-a-web")
	fs.respectAfter = true
	a := newTestAgent(t, fs.srv.URL, dir, &fakeRuntime{})
	runFor(t, a, func() bool {
		fs.mu.Lock()
		defer fs.mu.Unlock()
		return len(fs.afters) >= 6
	})
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.afters[0] != 0 {
		t.Errorf("first poll after=%d, want 0", fs.afters[0])
	}
	for _, af := range fs.afters[2:] {
		if af != 5 {
			t.Errorf("polls %v: the agent kept asking for what it cannot open", fs.afters)
			break
		}
	}
	rejected := 0
	for _, r := range fs.reports {
		for _, e := range r.Events {
			if e.Kind == EventRejected {
				rejected++
			}
		}
	}
	if rejected > 2 {
		t.Errorf("%d rejection events, want at most 2 (start and the one served generation)", rejected)
	}
}

// An agent with no assignment yet makes its key known before its first poll,
// so the server never answers it unsealed once it has a key.
func TestUpgradedAgentReportsItsKeyBeforeItsFirstPoll(t *testing.T) {
	dir := t.TempDir() // no key, no persisted assignment
	fs := newFakeServer(t, asg(1, "sg-a-web"))
	rt := &fakeRuntime{}
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	runFor(t, a, func() bool { return count(rt.appliedGens(), 1) >= 1 })
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if len(fs.keyedPoll) == 0 || !fs.keyedPoll[0] {
		t.Errorf("the first poll came before a report carrying the key (keyed per poll: %v)", fs.keyedPoll)
	}
}

func TestRotateKeyWaitsForTheLastRotationToFinish(t *testing.T) {
	dir := t.TempDir()
	nodeKey(t, dir)
	prev := newKeyPair(t)
	if err := seal.Save(filepath.Join(dir, KeyPrevFile), prev); err != nil {
		t.Fatal(err)
	}
	_, err := RotateKey(dir)
	if err == nil || !strings.Contains(err.Error(), "still finishing") {
		t.Fatalf("err = %v, want a refusal naming the unfinished rotation", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, KeyNextFile)); !errors.Is(serr, os.ErrNotExist) {
		t.Error("a key was staged")
	}
	os.Remove(filepath.Join(dir, KeyPrevFile))
	if _, err := RotateKey(dir); err != nil {
		t.Errorf("after the retired key went: %v", err)
	}
}

// A key the server has not acknowledged is not left to chance: when its
// report fails, the agent does not poll (it could be served plaintext).
func TestNoPollWhileTheKeyIsUnacknowledged(t *testing.T) {
	dir := t.TempDir() // no key, no persisted assignment
	fs := newFakeServer(t, asg(1, "sg-a-web"))
	fs.failReports = 1
	rt := &fakeRuntime{}
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	runFor(t, a, func() bool { return count(rt.appliedGens(), 1) >= 1 })
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if len(fs.keyedPoll) == 0 {
		t.Fatal("no poll")
	}
	for i, k := range fs.keyedPoll {
		if !k {
			t.Errorf("poll %d was made before the server had acknowledged the key", i)
		}
	}
}

// A key staged before the server ever heard of the current one: the server
// answers rotate=1 with no challenge, so the current key goes first (on
// trust), then the rotation proceeds with proof.
func TestUnackedKeyThenRotateSendsTheCurrentKeyFirst(t *testing.T) {
	dir := t.TempDir()
	cur := nodeKey(t, dir)
	id, err := RotateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	next, _ := seal.Load(filepath.Join(dir, KeyNextFile))
	fs := newFakeServer(t)
	a := newTestAgent(t, fs.srv.URL, dir, &fakeRuntime{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() { cancel(); <-done }()
	hasKey := func(pub, proof string) func() bool {
		return func() bool {
			fs.mu.Lock()
			defer fs.mu.Unlock()
			for _, r := range fs.reports {
				if r.PublicKey == pub && r.KeyProof == proof {
					return true
				}
			}
			return false
		}
	}
	waitFor(t, hasKey(seal.EncodePublic(cur.Public), ""))
	// Now the server holds the key and challenges.
	nonce := "bm9uY2Utbm9uY2Utbm9uY2Utbm9uY2Utbm9uY2U="
	ch, _ := seal.Seal(cur.Public, seal.ChallengeBinding("n-1"), seal.ChallengeName, nonce)
	fs.mu.Lock()
	fs.challenge = ch
	fs.mu.Unlock()
	waitFor(t, hasKey(seal.EncodePublic(next.Public), nonce))
	waitFor(t, func() bool {
		k, err := seal.Load(filepath.Join(dir, KeyFile))
		return err == nil && k.KeyID() == id
	})
}

// A node that has never had an assignment has nothing sealed to its old key,
// so once the server holds the new key the retired one goes, and rotate-key
// is not blocked behind it.
func TestRotationOnANodeWithNoAssignmentDropsTheRetiredKey(t *testing.T) {
	dir := t.TempDir()
	cur := nodeKey(t, dir)
	id, err := RotateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	fs := newFakeServer(t)
	nonce := "bm9uY2Utbm9uY2Utbm9uY2Utbm9uY2Utbm9uY2U="
	ch, _ := seal.Seal(cur.Public, seal.ChallengeBinding("n-1"), seal.ChallengeName, nonce)
	fs.mu.Lock()
	fs.challenge = ch
	fs.mu.Unlock()
	a := newTestAgent(t, fs.srv.URL, dir, &fakeRuntime{})
	runFor(t, a, func() bool {
		k, err := seal.Load(filepath.Join(dir, KeyFile))
		_, perr := os.Stat(filepath.Join(dir, KeyPrevFile))
		return err == nil && k.KeyID() == id && errors.Is(perr, os.ErrNotExist)
	})
	if _, err := RotateKey(dir); err != nil {
		t.Errorf("rotate-key after the first rotation: %v", err)
	}
}

// While a key waits for the server's acknowledgement the agent does not poll,
// but it still re-applies what it holds on the reconcile tick.
func TestReconcileContinuesWhileTheKeyIsUnacknowledged(t *testing.T) {
	dir := t.TempDir()
	nodeKey(t, dir)
	if err := persist(dir, asg(1, "sg-a-web")); err != nil {
		t.Fatal(err)
	}
	fs := newFakeServer(t)
	fs.failReports = 1000
	rt := &fakeRuntime{}
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	a.Backoff, a.MaxBackoff = time.Hour, time.Hour
	a.ReconcileEvery = 10 * time.Millisecond
	runFor(t, a, func() bool { return count(rt.appliedGens(), 1) >= 3 })
}
