package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/agent"
	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

func TestJoinRegistersAndWritesToken(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"), store.Options{Master: storetest.Master})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := audit.New(st)
	srv := httptest.NewServer(api.New(api.Options{Store: st, Audit: log}).Handler())
	defer srv.Close()
	join, err := api.CreateJoinToken(ctx, st, log, "default", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	tokFile := filepath.Join(dir, "etc", "agent.token")
	cfg := filepath.Join(dir, "agent.yaml")
	body := "node_name: box1\ndata_root: /srv/sheerglass\nserver: http://unused.invalid\nlocation: home\n" +
		"state_dir: " + filepath.ToSlash(stateDir) + "\ntoken_file: " + filepath.ToSlash(tokFile) + "\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{"join", "--config", cfg, "--server", srv.URL, "--token", join}, &out); err != nil {
		t.Fatal(err)
	}
	tok, err := os.ReadFile(tokFile)
	if err != nil || strings.TrimSpace(string(tok)) == "" {
		t.Fatalf("token file: %q, %v", tok, err)
	}
	if strings.Contains(out.String(), strings.TrimSpace(string(tok))) {
		t.Error("join printed the node token")
	}
	id, err := os.ReadFile(filepath.Join(stateDir, agent.NodeIDFile))
	if err != nil || !strings.HasPrefix(string(id), "n-") {
		t.Fatalf("node-id: %q, %v", id, err)
	}
	if goruntime.GOOS != "windows" {
		if fi, _ := os.Stat(tokFile); fi.Mode().Perm() != 0o600 {
			t.Errorf("token file mode %v", fi.Mode().Perm())
		}
	}
	nodes, err := st.Nodes(ctx, "default")
	if err != nil || len(nodes) != 1 || nodes[0].Name != "box1" || nodes[0].Arch != goruntime.GOARCH || nodes[0].Location != "home" {
		t.Fatalf("nodes = %+v, %v", nodes, err)
	}

	// The node token authenticates as that node.
	c := api.NewClient(srv.URL, strings.TrimSpace(string(tok)))
	if err := c.Report(ctx, strings.TrimSpace(string(id)), api.Report{}); err != nil {
		t.Fatal(err)
	}
}

func TestRunNeedsJoin(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "agent.yaml")
	body := "node_name: box1\ndata_root: /srv/sheerglass\nserver: http://127.0.0.1:1\nstate_dir: " + filepath.ToSlash(dir) +
		"\ntoken_file: " + filepath.ToSlash(filepath.Join(dir, "none.token")) + "\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"run", "--config", cfg}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "join") {
		t.Fatalf("err = %v, want a hint to join", err)
	}
}

// controlPlane is a fresh sheerglassd API with one join token per call.
type controlPlane struct {
	st  *store.Store
	log *audit.Log
	srv *httptest.Server
}

func newControlPlane(t *testing.T) *controlPlane {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"), store.Options{Master: storetest.Master})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := audit.New(st)
	srv := httptest.NewServer(api.New(api.Options{Store: st, Audit: log}).Handler())
	t.Cleanup(srv.Close)
	return &controlPlane{st, log, srv}
}

func (cp *controlPlane) joinToken(t *testing.T) string {
	t.Helper()
	tok, err := api.CreateJoinToken(context.Background(), cp.st, cp.log, "default", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestJoinRefusesToDropStateForNewNodeID(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	cfg := filepath.Join(dir, "agent.yaml")
	body := "node_name: box1\ndata_root: /srv/sheerglass\nserver: http://unused.invalid\nstate_dir: " + filepath.ToSlash(stateDir) +
		"\ntoken_file: " + filepath.ToSlash(filepath.Join(dir, "agent.token")) + "\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	joinWith := func(cp *controlPlane, tok string, extra ...string) error {
		args := append([]string{"join", "--config", cfg, "--server", cp.srv.URL, "--token", tok}, extra...)
		return run(args, &bytes.Buffer{})
	}
	join := func(cp *controlPlane, extra ...string) error { return joinWith(cp, cp.joinToken(t), extra...) }
	asgPath := filepath.Join(stateDir, agent.AssignmentFile)

	cp1 := newControlPlane(t)
	if err := join(cp1); err != nil {
		t.Fatal(err)
	}
	if err := agent.WriteFileAtomic(asgPath, []byte(`{"generation":7}`)); err != nil {
		t.Fatal(err)
	}
	// Re-joining the same control plane needs a token minted to replace the
	// name, and keeps the id and the state.
	if err := join(cp1); err == nil || !strings.Contains(err.Error(), "--replace box1") {
		t.Fatalf("rejoin with a plain join token: err = %v, want refusal naming --replace box1", err)
	}
	repl, err := api.CreateReplaceJoinToken(context.Background(), cp1.st, cp1.log, "default", "box1", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := joinWith(cp1, repl); err != nil {
		t.Fatalf("rejoin same control plane: %v", err)
	}
	if _, err := os.Stat(asgPath); err != nil {
		t.Fatalf("assignment.json gone after same-id rejoin: %v", err)
	}
	oldTok, _ := os.ReadFile(filepath.Join(dir, "agent.token"))

	// A different (reset) control plane hands out a new id: refused.
	cp2 := newControlPlane(t)
	err = join(cp2)
	// The new control plane has registered the name by then, so the retry
	// needs a replace token: the refusal says so.
	if err == nil || !strings.Contains(err.Error(), "--reset-state") || !strings.Contains(err.Error(), "join-token --replace") {
		t.Fatalf("join to new control plane: err = %v, want refusal naming --reset-state and join-token --replace", err)
	}
	if tok, _ := os.ReadFile(filepath.Join(dir, "agent.token")); string(tok) != string(oldTok) {
		t.Error("refused join replaced the node token")
	}
	if _, err := os.Stat(asgPath); err != nil {
		t.Fatalf("refused join touched assignment.json: %v", err)
	}

	// --reset-state moves the old assignment aside.
	repl2, err := api.CreateReplaceJoinToken(context.Background(), cp2.st, cp2.log, "default", "box1", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := joinWith(cp2, repl2, "--reset-state"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(asgPath); !os.IsNotExist(err) {
		t.Fatalf("assignment.json still present: %v", err)
	}
	baks, _ := filepath.Glob(asgPath + ".bak-*")
	if len(baks) != 1 {
		t.Fatalf("backups = %v", baks)
	}
	if b, _ := os.ReadFile(baks[0]); string(b) != `{"generation":7}` {
		t.Errorf("backup = %q", b)
	}
	nodes, _ := cp2.st.Nodes(context.Background(), "default")
	id, _ := os.ReadFile(filepath.Join(stateDir, agent.NodeIDFile))
	if len(nodes) != 1 || strings.TrimSpace(string(id)) != nodes[0].ID {
		t.Fatalf("node-id %q, nodes %+v", id, nodes)
	}
}

func agentConfig(t *testing.T) (cfg, stateDir string) {
	t.Helper()
	dir := t.TempDir()
	stateDir = filepath.Join(dir, "state")
	cfg = filepath.Join(dir, "agent.yaml")
	body := "node_name: box1\ndata_root: /srv/sheerglass\nserver: http://unused.invalid\nlocation: home\n" +
		"state_dir: " + filepath.ToSlash(stateDir) + "\ntoken_file: " + filepath.ToSlash(filepath.Join(dir, "etc", "agent.token")) + "\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg, stateDir
}

func TestJoinGeneratesKeyAndSendsPublic(t *testing.T) {
	cp := newControlPlane(t)
	cfg, stateDir := agentConfig(t)
	if err := run([]string{"join", "--config", cfg, "--server", cp.srv.URL, "--token", cp.joinToken(t)}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(stateDir, agent.KeyFile)
	k, err := seal.Load(keyPath)
	if err != nil {
		t.Fatalf("node key: %v", err)
	}
	if goruntime.GOOS != "windows" {
		if fi, _ := os.Stat(keyPath); fi.Mode().Perm() != 0o600 {
			t.Errorf("node.key mode %v", fi.Mode().Perm())
		}
	}
	nodes, err := cp.st.Nodes(context.Background(), "default")
	if err != nil || len(nodes) != 1 {
		t.Fatalf("nodes = %+v, %v", nodes, err)
	}
	enc, id, err := cp.st.NodeKey(context.Background(), nodes[0].ID)
	if err != nil || enc != seal.EncodePublic(k.Public) || id != k.KeyID() {
		t.Errorf("the server saw key %q (%s), want the node's %q (%s): %v", enc, id, seal.EncodePublic(k.Public), k.KeyID(), err)
	}
}

func TestJoinWithAnUnusableKeyFileWritesNothing(t *testing.T) {
	cp := newControlPlane(t)
	cfg, stateDir := agentConfig(t)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	junk := "short"
	if err := os.WriteFile(filepath.Join(stateDir, agent.KeyFile), []byte(junk), 0o600); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"join", "--config", cfg, "--server", cp.srv.URL, "--token", cp.joinToken(t)}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("join succeeded with an unusable node key")
	}
	if _, serr := os.Stat(filepath.Join(stateDir, agent.NodeIDFile)); serr == nil {
		t.Error("node id written")
	}
	if b, _ := os.ReadFile(filepath.Join(stateDir, agent.KeyFile)); string(b) != junk {
		t.Error("the key file was replaced")
	}
	if nodes, _ := cp.st.Nodes(context.Background(), "default"); len(nodes) != 0 {
		t.Error("the node registered")
	}
}

func TestRotateKeySubcommandStages(t *testing.T) {
	cfg, stateDir := agentConfig(t)
	var out bytes.Buffer
	if err := run([]string{"rotate-key", "--config", cfg}, &out); err == nil {
		t.Fatal("rotate-key without a node key succeeded")
	}
	k, _, err := seal.LoadOrCreate(filepath.Join(stateDir, agent.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"rotate-key", "--config", cfg}, &out); err != nil {
		t.Fatal(err)
	}
	next, err := seal.Load(filepath.Join(stateDir, agent.KeyNextFile))
	if err != nil || next.KeyID() == k.KeyID() {
		t.Fatalf("staged %v, %v", next, err)
	}
	if !strings.Contains(out.String(), next.KeyID()) {
		t.Errorf("output %q does not name the new key id", out.String())
	}
	priv, _ := os.ReadFile(filepath.Join(stateDir, agent.KeyNextFile))
	if strings.Contains(out.String(), string(priv)) || strings.Contains(out.String(), seal.EncodePublic(next.Public)) {
		t.Error("rotate-key printed key material")
	}
}

// e2e: the real control plane, the real join and the real agent loop.

// idleRuntime is a runtime with nothing to run: the key protocol needs none.
type idleRuntime struct{ runtime.Runtime }

func (idleRuntime) Apply(context.Context, *model.Assignment) (runtime.Report, error) {
	return runtime.Report{}, nil
}
func (idleRuntime) Running(context.Context) ([]runtime.Observed, error)  { return nil, nil }
func (idleRuntime) Runs(context.Context) ([]runtime.RunContainer, error) { return nil, nil }

// Watch has no events: it waits for ctx to end. Disks measures nothing.
func (idleRuntime) Watch(ctx context.Context, _ func()) error {
	<-ctx.Done()
	return ctx.Err()
}
func (idleRuntime) Disks(context.Context) ([]runtime.Disk, error) { return nil, nil }

// Images has none, so there is nothing to untag.
func (idleRuntime) Images(context.Context) ([]runtime.Image, error) { return nil, nil }
func (idleRuntime) UntagImage(context.Context, string, string) (bool, error) {
	return false, runtime.ErrImageKept
}

// keyPlane is a control plane with a short long-poll that counts assignment
// polls, and a joined node.
type keyPlane struct {
	*controlPlane
	polls    atomic.Int64
	cfg      string
	stateDir string
	nodeID   string
	token    string
}

func newKeyPlane(t *testing.T) *keyPlane {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"), store.Options{Master: storetest.Master})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := audit.New(st)
	kp := &keyPlane{}
	// A poll says rolling=1, which recomposes the node: that reads the
	// vault (the local backup target's password).
	master := make([]byte, secrets.KeySize)
	if _, err := rand.Read(master); err != nil {
		t.Fatal(err)
	}
	vault := secrets.New(log, master)
	h := api.New(api.Options{Store: st, Audit: log, Vault: vault, PollTimeout: 100 * time.Millisecond}).Handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/assignment") {
			kp.polls.Add(1)
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	kp.controlPlane = &controlPlane{st, log, srv}
	kp.cfg, kp.stateDir = agentConfig(t)
	if err := run([]string{"join", "--config", kp.cfg, "--server", srv.URL, "--token", kp.joinToken(t)}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	id, err := os.ReadFile(filepath.Join(kp.stateDir, agent.NodeIDFile))
	if err != nil {
		t.Fatal(err)
	}
	kp.nodeID = strings.TrimSpace(string(id))
	cfg, err := config.LoadAgent(kp.cfg)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := os.ReadFile(cfg.TokenFile)
	if err != nil {
		t.Fatal(err)
	}
	kp.token = strings.TrimSpace(string(tok))
	return kp
}

func (kp *keyPlane) storedKeyID(t *testing.T) string {
	t.Helper()
	_, id, err := kp.st.NodeKey(context.Background(), kp.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// auditCount counts action in the platform log, where a node's key
// entries go (a node is the box's).
func (kp *keyPlane) auditCount(t *testing.T, action string) int {
	t.Helper()
	es, err := kp.log.List(context.Background(), kp.st.For(store.NewScope("_platform", store.AppSet{All: true})), audit.Filter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	return len(es)
}

func (kp *keyPlane) startAgent(t *testing.T) (stop func()) {
	t.Helper()
	c := api.NewClient(kp.srv.URL, kp.token)
	ag := agent.New(c, kp.nodeID, kp.stateDir, idleRuntime{})
	ag.Logf = t.Logf
	ag.Backoff, ag.MaxBackoff, ag.ReconcileEvery = 5*time.Millisecond, 20*time.Millisecond, 50*time.Millisecond
	ag.PollTimeout = 2 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { ag.Run(ctx); close(done) }()
	return func() { cancel(); <-done }
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	testwait.For(t, what, cond)
}

func TestRotationStagedWhileTheAgentRunsReachesTheServer(t *testing.T) {
	kp := newKeyPlane(t)
	k, err := seal.Load(filepath.Join(kp.stateDir, agent.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if kp.storedKeyID(t) != k.KeyID() {
		t.Fatal("the join did not register the key")
	}
	stop := kp.startAgent(t)
	defer stop()
	eventually(t, "polls", func() bool { return kp.polls.Load() >= 2 })
	var out bytes.Buffer
	if err := run([]string{"rotate-key", "--config", kp.cfg}, &out); err != nil {
		t.Fatal(err)
	}
	next, err := seal.Load(filepath.Join(kp.stateDir, agent.KeyNextFile))
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "the server to take the new key", func() bool { return kp.storedKeyID(t) == next.KeyID() })
	eventually(t, "the agent to switch", func() bool {
		cur, err := seal.Load(filepath.Join(kp.stateDir, agent.KeyFile))
		_, serr := os.Stat(filepath.Join(kp.stateDir, agent.KeyNextFile))
		return err == nil && cur.KeyID() == next.KeyID() && errors.Is(serr, os.ErrNotExist)
	})
	if kp.auditCount(t, "node.key_rotate") != 1 || kp.auditCount(t, "node.key_rotate_refused") != 0 {
		t.Errorf("rotate audits: %d done, %d refused", kp.auditCount(t, "node.key_rotate"), kp.auditCount(t, "node.key_rotate_refused"))
	}
}

func TestLostKeyAgainstTheRealServerIsRefusedOnceAndPollsStayBounded(t *testing.T) {
	kp := newKeyPlane(t)
	old := kp.storedKeyID(t)
	if err := os.Remove(filepath.Join(kp.stateDir, agent.KeyFile)); err != nil {
		t.Fatal(err)
	}
	stop := kp.startAgent(t)
	defer stop()
	eventually(t, "the refusal", func() bool { return kp.auditCount(t, "node.key_rotate_refused") >= 1 })
	// The server holds each poll for its 100 ms long-poll, so a slow
	// machine makes fewer, never more: the bound is twice the polls the
	// time that passed holds room for, measured, not assumed to be 1 s.
	before, t0 := kp.polls.Load(), time.Now()
	time.Sleep(time.Second)
	n, took := kp.polls.Load()-before, time.Since(t0)
	if limit := 2 * int64(took/(100*time.Millisecond)); n > limit {
		t.Errorf("%d polls in %s against a 100 ms long-poll (at most %d)", n, took, limit)
	}
	if got := kp.auditCount(t, "node.key_rotate_refused"); got != 1 {
		t.Errorf("%d refusals audited, want 1 (the agent stops offering the key)", got)
	}
	if kp.storedKeyID(t) != old {
		t.Error("the server's key changed for a node that could not prove the old one")
	}
}

func TestProofFromBeforeARotationIsRefusedAfterIt(t *testing.T) {
	kp := newKeyPlane(t)
	ctx := context.Background()
	k1, err := seal.Load(filepath.Join(kp.stateDir, agent.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	c := api.NewClient(kp.srv.URL, kp.token)
	proof := func(k *seal.KeyPair) string {
		t.Helper()
		ans, err := c.PollKey(ctx, kp.nodeID, 1<<40, "", true)
		if err != nil || ans.KeyChallenge == "" {
			t.Fatalf("no challenge: %v", err)
		}
		v, err := (&seal.KeyRing{Current: k}).Open(seal.ChallengeBinding(kp.nodeID), seal.ChallengeName, ans.KeyChallenge)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	early, used := proof(k1), proof(k1)
	k2, _ := seal.GenerateKey()
	k3, _ := seal.GenerateKey()
	if err := c.Report(ctx, kp.nodeID, api.Report{PublicKey: seal.EncodePublic(k2.Public), KeyProof: used}); err != nil {
		t.Fatalf("rotation with a proof: %v", err)
	}
	err = c.Report(ctx, kp.nodeID, api.Report{PublicKey: seal.EncodePublic(k3.Public), KeyProof: early})
	var ae *api.Error
	if !errors.As(err, &ae) || ae.Status != http.StatusBadRequest || ae.Message != api.ErrKeyProofRequired {
		t.Fatalf("a proof from before the rotation: %v", err)
	}
	if kp.storedKeyID(t) != k2.KeyID() {
		t.Error("the stale proof moved the key")
	}
}
