package main

import (
	"bytes"
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/agent"
	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

func TestJoinRegistersAndWritesToken(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := audit.New(st)
	srv := httptest.NewServer(api.New(api.Options{Store: st, Audit: log}).Handler())
	defer srv.Close()
	join, err := api.CreateJoinToken(ctx, st, log, "default", "sheerglass")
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
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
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
	tok, err := api.CreateJoinToken(context.Background(), cp.st, cp.log, "default", "sheerglass")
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
	repl, err := api.CreateReplaceJoinToken(context.Background(), cp1.st, cp1.log, "default", "box1", "sheerglass")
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
	repl2, err := api.CreateReplaceJoinToken(context.Background(), cp2.st, cp2.log, "default", "box1", "sheerglass")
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
	enc, id, err := cp.st.NodeKey(context.Background(), "default", nodes[0].ID)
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
