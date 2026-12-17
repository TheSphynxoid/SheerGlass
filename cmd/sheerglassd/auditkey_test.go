package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// initBox makes a state folder with init and returns its config and folder.
func initBox(t *testing.T) (cfgPath, dir string) {
	t.Helper()
	dir = t.TempDir()
	cfgPath = writeConfig(t, dir)
	if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	cfg, st, _, err := openState(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	return cfgPath, cfg.StateDir
}

// checkLogs is the check of all logs by a process of its own.
func checkLogs(t *testing.T, cfgPath string) audit.BoxResult {
	t.Helper()
	_, st, log, err := openState(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r, err := log.CheckAll(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Every command that writes an entry signs it, with the server's key.
func TestEveryCommandSignsItsEntries(t *testing.T) {
	cfgPath, dir := initBox(t)
	id := checkLogs(t, cfgPath).LogID
	ctx := context.Background()
	start := func() {
		t.Helper()
		var logged bytes.Buffer
		s, err := openServer(ctx, cfgPath, &logged)
		if err != nil {
			t.Fatal(err)
		}
		defer s.st.Close()
		if _, _, err := s.start(ctx, &logged); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(logged.String(), "can't be signed") {
			t.Errorf("the start logged %s", logged.String())
		}
	}
	root := isRoot
	defer func() { isRoot = root }()
	start()
	isRoot = func() bool { return true }
	for _, args := range [][]string{{"join-token", "-config", cfgPath}, {"box-token", "-config", cfgPath, "-box-token-file", filepath.Join(t.TempDir(), "box.token")}} {
		if err := run(args, &bytes.Buffer{}); err != nil {
			t.Fatalf("%s: %v", args[0], err)
		}
	}
	start()
	r := checkLogs(t, cfgPath)
	if len(r.Problems) != 0 || r.LogID != id || id == "" {
		t.Errorf("the check: %+v, the log id was %s", r, id)
	}
	if _, err := os.Stat(filepath.Join(dir, audit.NextKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s is left: %v", audit.NextKeyFile, err)
	}
	// A log without the key would leave entries unsigned.
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(f, "_test.go") && f != "auditkey.go" && bytes.Contains(b, []byte("audit.New(")) {
			t.Errorf("%s makes an audit log without newLog", f)
		}
	}
}

// The first key on a database of v0.18.0 seals every log.
func TestServeSealsAnUpgradedDatabase(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir)
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	master := make([]byte, 32) // the fixture's: bytes 1 to 32
	for i := range master {
		master[i] = byte(i + 1)
	}
	db, err := os.ReadFile(filepath.Join("..", "..", "internal", "api", "testdata", "v0_18_0", "sheerglass.db"))
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{stateDB: db, masterKeyFile: master} {
		if err := os.WriteFile(filepath.Join(state, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	for i := range 2 {
		s, err := openServer(ctx, cfgPath, &bytes.Buffer{})
		if err != nil {
			t.Fatal(err)
		}
		// Nothing changes for the first quarter of an hour: the upgrade may yet
		// be taken back.
		if p, _, err := s.st.AuditPeriod(ctx, 0); err != nil || p.Number != int64(i) {
			t.Errorf("start %d: period %d at once, %v", i+1, p.Number, err)
		}
		if _, err := os.Stat(filepath.Join(state, audit.KeyFile)); i == 0 && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a key at once: %v", err)
		}
		if err := s.opts.Audit.Start(ctx); err != nil { // what KeepMoving does then
			t.Fatal(err)
		}
		sc := s.st.For(store.NewScope("default", store.AppSet{All: true}))
		es, err := s.opts.Audit.List(ctx, sc, audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		// The seal covers every entry before it. A start of v0.20.0 may log
		// first (the password of a backup URL into the vault, Task 17): those
		// are of the new digest, and the seal counts them too.
		old := slices.IndexFunc(es, func(e audit.Entry) bool { return e.DigestVersion == audit.DigestV4 })
		first := slices.IndexFunc(es, func(e audit.Entry) bool { return e.Action == audit.SealAction })
		if old < 1 || first < old || es[first].Data["entries"] != float64(first) {
			t.Fatalf("start %d: the seal is number %d, the first new entry %d: %+v", i+1, first+1, old+1, es[max(first, 0)])
		}
		r, err := s.opts.Audit.Verify(ctx, sc)
		if err != nil || r.FirstBad != 0 || r.OldTo != int64(first) {
			t.Errorf("start %d: %+v, %v", i+1, r, err)
		}
		if p, _, err := s.st.AuditPeriod(ctx, 0); err != nil || p.Number != int64(i+1) {
			t.Errorf("start %d: period %d, %v", i+1, p.Number, err)
		}
		s.st.Close()
	}
	if r := checkLogs(t, cfgPath); len(r.Problems) != 0 {
		t.Errorf("the check: %+v", r)
	}
}

// With its signing key lost, the server starts and works, says so, and a person
// accepts it on the box.
func TestAuditAccept(t *testing.T) {
	cfgPath, dir := initBox(t)
	root := isRoot
	defer func() { isRoot = root }()
	isRoot = func() bool { return false }
	accept := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := run(append([]string{"audit-accept", "-config", cfgPath}, args...), &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if out := accept("-reason", "none"); !strings.Contains(out, "intact") {
		t.Errorf("an intact log: %s", out)
	}
	if err := os.Remove(filepath.Join(dir, audit.KeyFile)); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	var logged bytes.Buffer
	s, err := openServer(ctx, cfgPath, &logged)
	if err != nil {
		t.Fatal(err)
	}
	defer s.st.Close()
	if _, _, err := s.start(ctx, &logged); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logged.String(), "can't be signed") || !strings.Contains(logged.String(), "missing") {
		t.Errorf("the start logged %s", logged.String())
	}
	was := checkLogs(t, cfgPath)
	if out := accept(); !strings.Contains(out, audit.ReasonNoKey) || !strings.Contains(out, "Nothing was changed") {
		t.Errorf("without a reason: %s", out)
	}
	if now := checkLogs(t, cfgPath); now.LogID != was.LogID || len(now.Problems) == 0 {
		t.Errorf("without a reason it changed something: %+v", now)
	}
	isRoot = func() bool { return true }
	if err := run([]string{"audit-accept", "-config", cfgPath, "-reason", "x"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "sudo -u sheerglass") {
		t.Errorf("as root: %v", err)
	}
	isRoot = func() bool { return false }
	t.Setenv("SUDO_USER", "vera")
	out := accept("-reason", "the disk broke")
	now := checkLogs(t, cfgPath)
	if len(now.Problems) != 0 || now.LogID == was.LogID || !strings.Contains(out, now.LogID) || !strings.Contains(out, was.LogID) {
		t.Errorf("accepted: %+v\n%s", now, out)
	}
	if len(now.Breaks) != 1 || now.Breaks[0].By != "box (not proven: vera)" || now.Breaks[0].Reason != "the disk broke" {
		t.Errorf("breaks: %+v", now.Breaks)
	}
	// It is named from now on, also when nothing else is wrong.
	if out := accept(); !strings.Contains(out, "intact") || !strings.Contains(out, "the disk broke") {
		t.Errorf("the accepted break isn't named: %s", out)
	}
	// The server, which ran meanwhile, signs with the new key.
	if _, err := s.opts.Audit.Append(ctx, audit.Entry{OrgID: "default", Actor: "owner", Action: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := s.opts.Audit.MoveKey(ctx); err != nil {
		t.Errorf("the running server's next move: %v", err)
	}
	if r := checkLogs(t, cfgPath); len(r.Problems) != 0 {
		t.Errorf("after the server went on: %+v", r)
	}
}

// init leaves no signing key behind when it fails, and takes none over.
func TestInitAndTheSigningKey(t *testing.T) {
	dir := t.TempDir()
	cfgPath := writeConfig(t, dir)
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	args := []string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}
	key := filepath.Join(state, audit.KeyFile)
	if err := os.WriteFile(key, []byte("of an older box"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(args, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), audit.KeyFile) {
		t.Errorf("init over an old signing key: %v", err)
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	// An init that fails late: the box token's folder can't be made, because a
	// file has its name.
	blocked := filepath.Join(dir, "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	args[6] = filepath.Join(blocked, "x", "box.token")
	if err := run(args, &bytes.Buffer{}); err == nil {
		t.Fatal("init wrote the box token under a file")
	}
	for _, name := range []string{audit.KeyFile, audit.NextKeyFile, stateDB, masterKeyFile} {
		if _, err := os.Lstat(filepath.Join(state, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the failed init left %s: %v", name, err)
		}
	}
}

// What somebody put into the database is shown quoted, and kept when it is
// removed.
func TestAuditAcceptShowsWhatItRemoves(t *testing.T) {
	cfgPath, dir := initBox(t)
	root := isRoot
	defer func() { isRoot = root }()
	isRoot = func() bool { return false }
	accept := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := run(append([]string{"audit-accept", "-config", cfgPath}, args...), &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(dir, stateDB)))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"CREATE TRIGGER innocent AFTER INSERT ON runs BEGIN DELETE FROM audit WHERE actor='mallory'; END",
		"CREATE TABLE \"\x1b[2J\r\nThe audit logs are intact: there is nothing to accept.\" (x)",
		"INSERT INTO audit(org_id,seq,actor,action,target,at,prev_hash,hash,source,digest_version) VALUES('\x1b[2J\r\nintact',1,'x','y','z',1,'','','cli',4)",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	shown := accept()
	if strings.ContainsAny(shown, "\x1b\r") || strings.Contains(shown, "\nintact") || strings.Contains(shown, "\nThe audit logs are intact") {
		t.Errorf("a name is printed as it is: %q", shown)
	}
	if !strings.Contains(shown, "trigger innocent on runs: added") {
		t.Errorf("the trigger isn't named: %s", shown)
	}
	done := accept("-reason", "found a trigger")
	files, err := filepath.Glob(filepath.Join(dir, "audit.removed-*.json"))
	if err != nil || len(files) != 1 || !strings.Contains(done, files[0]) {
		t.Fatalf("files %q, %v:\n%s", files, err, done)
	}
	if raw, err := os.ReadFile(files[0]); err != nil || !strings.Contains(string(raw), "actor='mallory'") {
		t.Errorf("the trigger's text isn't kept: %s, %v", raw, err)
	}
	if out := accept(); !strings.Contains(out, "intact") {
		t.Errorf("after it: %s", out)
	}
}

// A server that stops writes the numbers of the newest entries beside the key.
func TestServeKeepsTheHeadsWhenItStops(t *testing.T) {
	b, addr, state := servedBox(t)
	_, st, log, err := openState(b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := log.Start(ctx); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := log.Append(ctx, audit.Entry{OrgID: "o9", Actor: "owner", Action: "a"}); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	heads := func() string {
		raw, err := os.ReadFile(filepath.Join(state, audit.HeadsFile))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if strings.Contains(heads(), "o9") {
		t.Fatal("the file knows the entries already, so the test proves nothing")
	}
	serving, stop := context.WithCancel(ctx)
	defer stop()
	var logw syncBuffer
	done := make(chan error, 1)
	go func() { done <- serve(serving, b.cfg, &logw) }()
	testwait.For(t, "the server", func() bool {
		resp, err := http.Get("http://" + addr + "/v1/info")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusUnauthorized
	})
	stop()
	if err := <-done; err != nil {
		t.Errorf("serve: %v\n%s", err, logw.String())
	}
	if h := heads(); !strings.Contains(h, `{"org":"o9","seq":3,`) {
		t.Errorf("after it stopped: %s", h)
	}
}
