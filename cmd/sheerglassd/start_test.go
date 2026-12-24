package main

import (
	"bytes"
	"context"
	"database/sql"

	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/startup"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// syncBuffer is a log that a running server writes and a test reads.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// A request that comes in while the server starts waits for it, and is told
// when that takes too long. One that nobody waits for any more is not carried
// out afterwards.
func TestStartGate(t *testing.T) {
	clk := clock.NewFake(time.Unix(0, 0))
	phase := startup.Progress{Phase: startup.Migrating, Done: 1, Total: 4}
	var served atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { served.Add(1); io.WriteString(w, "served") })
	ask := func(g *startGate, r *http.Request) (*httptest.ResponseRecorder, chan struct{}) {
		w, done := httptest.NewRecorder(), make(chan struct{})
		n := clk.Waiting()
		go func() { defer close(done); g.ServeHTTP(w, r) }()
		clk.BlockUntil(n + 1)
		return w, done
	}
	g := newStartGate(clk, func() startup.Progress { return phase })
	api, apiDone := ask(g, httptest.NewRequest("POST", "/v1/apps/x/deploy", strings.NewReader("{}")))
	page, pageDone := ask(g, httptest.NewRequest("GET", "/", nil))
	clk.Advance(requestHold)
	<-apiDone
	<-pageDone
	if b := api.Body.String(); api.Code != 503 || !strings.Contains(b, `"code":"starting"`) || !strings.Contains(b, "encrypting its database: 25%") || api.Header().Get("Retry-After") == "" {
		t.Errorf("the API: %d %s", api.Code, b)
	}
	if page.Code != 503 || !strings.Contains(page.Body.String(), "SheerGlass is starting") || page.Header().Get("Refresh") == "" {
		t.Errorf("a page: %d %s", page.Code, page.Body)
	}

	waits, waitsDone := ask(g, httptest.NewRequest("GET", "/v1/info", nil))
	ctx, cancel := context.WithCancel(context.Background())
	_, leftDone := ask(g, httptest.NewRequest("POST", "/v1/apps/x/deploy", nil).WithContext(ctx))
	cancel()
	<-leftDone
	g.open(h)
	<-waitsDone
	if waits.Code != 200 || waits.Body.String() != "served" || served.Load() != 1 {
		t.Errorf("after the start: %d %s, %d served", waits.Code, waits.Body, served.Load())
	}
	g.fail() // too late to matter
	w := httptest.NewRecorder()
	if g.ServeHTTP(w, httptest.NewRequest("GET", "/", nil)); w.Code != 200 || w.Header().Get("Connection") != "" {
		t.Errorf("once it runs: %d, Connection %q", w.Code, w.Header().Get("Connection"))
	}

	public := newStartGate(clk, nil)
	outside, outsideDone := ask(public, httptest.NewRequest("GET", "/", nil))
	clk.Advance(requestHold)
	<-outsideDone
	if b := outside.Body.String(); outside.Code != 503 || strings.TrimSpace(b) != "The server is starting; try again in a moment" {
		t.Errorf("the public listener: %d %s", outside.Code, b)
	}

	// Plain HTTP that is turned off: known only once the settings are read.
	off := newStartGate(clk, nil)
	off.plainOff = func() bool { return true }
	plain, plainDone := ask(off, httptest.NewRequest("GET", "/v1/info", nil))
	off.open(h)
	<-plainDone
	if plain.Code != http.StatusUpgradeRequired || served.Load() != 2 {
		t.Errorf("plain HTTP: %d, %d served", plain.Code, served.Load())
	}

	failed := newStartGate(clk, nil)
	told, toldDone := ask(failed, httptest.NewRequest("GET", "/v1/info", nil))
	failed.fail()
	<-toldDone
	// failed has no progress to tell, as the public listener's gate.
	if told.Code != 503 || !strings.Contains(told.Body.String(), "could not start") || strings.Contains(told.Body.String(), "SheerGlass") {
		t.Errorf("a failed start: %d %s", told.Code, told.Body)
	}
}

// Over real connections: a sender that goes away while its request waits is
// noticed also when the request has a body, and nothing of it is carried out. One
// that stays is served its whole body.
func TestStartGateDropsWhoHasGone(t *testing.T) {
	old := requestHold
	requestHold = time.Minute
	t.Cleanup(func() { requestHold = old })
	for _, tls := range []bool{false, true} {
		g := newStartGate(clock.Real, func() startup.Progress { return startup.Progress{} })
		back := make(chan struct{}, 10)
		hs := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() { back <- struct{}{} }()
			g.ServeHTTP(w, r)
		}))
		if tls {
			hs.StartTLS()
		} else {
			hs.Start()
		}
		defer hs.Close()
		waiting := func(n int) {
			t.Helper()
			testwait.For(t, "the waiting requests", func() bool {
				g.held.mu.Lock()
				defer g.held.mu.Unlock()
				return g.held.requests == 1000-n
			})
		}
		large := strings.Repeat("x", 200<<10)
		chunked := func(s string) io.Reader { return io.MultiReader(strings.NewReader(s)) } // its length isn't told
		gone := 0
		for _, body := range []io.Reader{nil, strings.NewReader(`{"run":"once"}`), strings.NewReader(large), chunked(large)} {
			ctx, cancel := context.WithCancel(context.Background())
			req, err := http.NewRequestWithContext(ctx, "POST", hs.URL+"/v1/apps/x/runs", body)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				if resp, err := hs.Client().Do(req); err == nil {
					resp.Body.Close()
				}
			}()
			waiting(1)
			cancel()
			<-done
			<-back // before the server is ready
			gone++
		}
		var served []int
		stays := make(chan int, 1)
		go func() {
			resp, err := hs.Client().Post(hs.URL+"/v1/x", "application/json", chunked(large))
			if err != nil {
				stays <- 0
				return
			}
			resp.Body.Close()
			stays <- resp.StatusCode
		}()
		waiting(1)
		g.open(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			served = append(served, len(b))
		}))
		if code := <-stays; code != 200 {
			t.Errorf("the one that stayed: %d", code)
		}
		<-back
		if len(served) != 1 || served[0] != len(large) {
			t.Errorf("tls %v: served bodies of %v bytes, want the last alone (%d had gone)", tls, served, gone)
		}
		if g.held.requests != 1000 || g.held.bytes != 32<<20 {
			t.Errorf("not all was given back: %d requests, %d bytes", g.held.requests, g.held.bytes)
		}
	}
}

// What the waiting requests take together has a limit, and whoever is over it
// is told at once.
func TestStartGateLimitsWhatWaits(t *testing.T) {
	clk := clock.NewFake(time.Unix(0, 0))
	g := newStartGate(clk, nil)
	post := func(body io.Reader) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest("POST", "/", body))
		return w
	}
	mb := strings.Repeat("x", 1<<20)
	var waits sync.WaitGroup
	for i := range 4 { // the public listener's four megabytes
		waits.Add(1)
		n := clk.Waiting()
		go func() { defer waits.Done(); post(strings.NewReader(mb)) }()
		clk.BlockUntil(n + 1)
		testwait.For(t, "the body", func() bool {
			g.held.mu.Lock()
			defer g.held.mu.Unlock()
			return g.held.bytes == int64(3-i)<<20
		})
	}
	for what, body := range map[string]io.Reader{"a byte more": strings.NewReader("x"), "one of unknown length": io.MultiReader(strings.NewReader("x")),
		"one larger than the API takes": strings.NewReader(strings.Repeat(mb, 4) + "x")} {
		if w := post(body); w.Code != 503 {
			t.Errorf("%s: %d", what, w.Code)
		}
	}
	// Without a body it may still wait.
	waits.Add(1)
	n := clk.Waiting()
	go func() { defer waits.Done(); post(nil) }()
	clk.BlockUntil(n + 1)
	g.held.mu.Lock()
	g.held.requests = 0
	g.held.mu.Unlock()
	if w := post(nil); w.Code != 503 {
		t.Errorf("one request too many: %d", w.Code)
	}
	g.held.give(195, 0)
	g.fail()
	waits.Wait()
	if g.held.requests != 200 || g.held.bytes != 4<<20 {
		t.Errorf("not all was given back: %d requests, %d bytes", g.held.requests, g.held.bytes)
	}
}

// servedBox is a box whose config listens on a free port, with its state
// closed.
func servedBox(t *testing.T) (b *box, addr, stateDir string) {
	t.Helper()
	b = newBox(t)
	b.st.Close()
	addr = freeAddr(t)
	c, err := os.ReadFile(b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadServer(b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.cfg, bytes.Replace(c, []byte(cfg.Listen), []byte(addr), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	return b, addr, cfg.StateDir
}

// holdDatabase keeps the state database from being written until release.
func holdDatabase(t *testing.T, stateDir string) (release func()) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(filepath.Join(stateDir, stateDB))+"?_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release = func() { once.Do(func() { tx.Rollback(); db.Close() }) }
	t.Cleanup(release)
	return release
}

func shortHold(t *testing.T) {
	t.Helper()
	old := requestHold
	requestHold = 50 * time.Millisecond
	t.Cleanup(func() { requestHold = old })
}

func TestServeAnswersWhileItStarts(t *testing.T) {
	shortHold(t)
	b, addr, state := servedBox(t)
	release := holdDatabase(t, state)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logw syncBuffer
	done := make(chan error, 1)
	go func() { done <- serve(ctx, b.cfg, &logw) }()
	get := func() (int, string) {
		resp, err := http.Get("http://" + addr + "/v1/info")
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	testwait.For(t, "an answer during the start", func() bool {
		code, body := get()
		return code == 503 && strings.Contains(body, "SheerGlass is starting")
	})
	release()
	testwait.For(t, "the server itself", func() bool { code, _ := get(); return code == 401 })
	cancel()
	if err := <-done; err != nil {
		t.Errorf("serve: %v\n%s", err, logw.String())
	}
	if p, err := startup.Read(state); err != nil || p.Phase != startup.Ready {
		t.Errorf("the progress file: %+v, %v", p, err)
	}
	st, err := openBoxState(t, state)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if s, err := st.ScrubState(context.Background()); err != nil || s.Pending {
		t.Errorf("after a start: %+v, %v", s, err)
	}
}

// A start that fails says so to whoever waits, and in the progress file.
func TestServeTellsOfAFailedStart(t *testing.T) {
	b, addr, state := servedBox(t)
	holdDatabase(t, state) // longer than SQLite waits
	var logw syncBuffer
	done := make(chan error, 1)
	go func() { done <- serve(context.Background(), b.cfg, &logw) }()
	var resp *http.Response
	testwait.For(t, "the listener", func() (up bool) {
		var err error
		resp, err = http.Get("http://" + addr + "/v1/info")
		return err == nil
	})
	defer resp.Body.Close()
	if body, _ := io.ReadAll(resp.Body); resp.StatusCode != 503 || !strings.Contains(string(body), "could not start") {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
	if err := <-done; err == nil {
		t.Error("serve ended without an error")
	}
	if p, err := startup.Read(state); err != nil || p.Phase != startup.Failed {
		t.Errorf("the progress file: %+v, %v", p, err)
	}
}

// Told to stop while it starts, serve ends without an error, and nothing calls
// it a failure.
func TestServeStoppedDuringItsStart(t *testing.T) {
	b, addr, state := servedBox(t)
	holdDatabase(t, state)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logw syncBuffer
	done := make(chan error, 1)
	go func() { done <- serve(ctx, b.cfg, &logw) }()
	testwait.For(t, "the listener", func() bool {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	cancel()
	if err := <-done; err != nil {
		t.Errorf("serve: %v", err)
	}
	if strings.Contains(logw.String(), "ERROR") {
		t.Errorf("the log: %s", logw.String())
	}
	if p, err := startup.Read(state); err == nil && p.Phase == startup.Failed {
		t.Errorf("the progress file says %+v", p)
	}
}

// An address that another program has stops serve before it touches anything.
func TestServeOnATakenAddressChangesNothing(t *testing.T) {
	b, addr, state := servedBox(t)
	taken := httptest.NewUnstartedServer(nil)
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	taken.Listener.Close()
	taken.Listener = l
	taken.Start()
	defer taken.Close()
	before, err := os.ReadFile(filepath.Join(state, stateDB))
	if err != nil {
		t.Fatal(err)
	}
	if err := serve(context.Background(), b.cfg, io.Discard); err == nil {
		t.Error("serve ran on a taken address")
	}
	if after, err := os.ReadFile(filepath.Join(state, stateDB)); err != nil || !bytes.Equal(before, after) {
		t.Errorf("the database changed, %v", err)
	}
}

// A scrub put off after failed tries keeps no server from serving, says when
// a start tries again, and the command does it at once.
func TestScrubPutOffAndTheCommand(t *testing.T) {
	b, _, state := servedBox(t)
	ctx := context.Background()
	st, err := openBoxState(t, state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(st, "failed three times, the last just now").ExecContext(ctx,
		`UPDATE at_rest SET scrub='pending', scrub_attempts=3, scrubbed_at=0, scrub_tried_at=?`, time.Now().UnixNano()); err != nil {
		t.Fatal(err)
	}
	st.Close()
	pending := func(want bool) {
		t.Helper()
		st, err := openBoxState(t, state)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		if s, err := st.ScrubState(ctx); err != nil || s.Pending != want {
			t.Errorf("%+v, %v, want pending %v", s, err, want)
		}
	}
	var logw bytes.Buffer
	s, err := openServer(ctx, b.cfg, &logw)
	if err != nil {
		t.Fatal(err)
	}
	s.st.Close()
	if !strings.Contains(logw.String(), "sudo -u sheerglass sheerglassd scrub") || !strings.Contains(logw.String(), "tries again") {
		t.Errorf("the log: %s", logw.String())
	}
	pending(true)
	var out bytes.Buffer
	if err := run([]string{"scrub", "-config", b.cfg}, &out); err != nil {
		t.Fatal(err)
	}
	if first, _, _ := strings.Cut(out.String(), "\n"); !strings.Contains(first, "a few seconds") {
		t.Errorf("it doesn't begin with how long it takes: %s", out.String())
	}
	pending(false)
}

// Every command that opens the state has SQLite's temporary files beside it.
func TestEveryCommandKeepsTemporaryFilesInTheStateFolder(t *testing.T) {
	if cmd := os.Getenv("SG_TMP_CMD"); cmd != "" {
		cfg := os.Getenv("SG_TMP_CFG")
		dir := filepath.Dir(cfg)
		switch cmd {
		case "serve":
			ctx, cancel := context.WithCancel(context.Background())
			var logw syncBuffer
			go func() {
				defer cancel()
				testwait.For(t, "the server", func() bool { return strings.Contains(logw.String(), "serving the API") })
			}()
			if err := serve(ctx, cfg, &logw); err != nil {
				t.Error(err)
			}
		case "init":
			if err := run([]string{"init", "-config", cfg, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}, io.Discard); err != nil {
				t.Error(err)
			}
		case "scrub":
			if err := run([]string{"scrub", "-config", cfg}, io.Discard); err != nil {
				t.Error(err)
			}
		case "restore":
			// What restore does once restic gave it the database.
			state := stateDirOf(t, cfg)
			master, err := loadMaster(state)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.CheckKey(context.Background(), filepath.Join(state, stateDB), dbOptions(master)); err != nil {
				t.Error(err)
			}
			if _, err := checkRestoredVault(context.Background(), filepath.Join(state, stateDB), master, "default"); err != nil {
				t.Error(err)
			}
		}
		if got, want := realPath(t, os.Getenv("SQLITE_TMPDIR")), realPath(t, stateDirOf(t, cfg)); got != want {
			t.Errorf("SQLite is told %q, want %q", got, want)
		}
		return
	}
	for _, cmd := range []string{"serve", "init", "restore", "scrub"} {
		t.Run(cmd, func(t *testing.T) {
			var cfg string
			if cmd == "init" {
				cfg = writeConfig(t, t.TempDir())
			} else {
				b, _, _ := servedBox(t)
				cfg = b.cfg
			}
			c := exec.Command(os.Args[0], "-test.run=^TestEveryCommandKeepsTemporaryFilesInTheStateFolder$", "-test.v")
			c.Env = append(os.Environ(), "SG_TMP_CMD="+cmd, "SG_TMP_CFG="+cfg, "SQLITE_TMPDIR=")
			if out, err := c.CombinedOutput(); err != nil || !bytes.Contains(out, []byte("--- PASS: TestEveryCommand")) {
				t.Errorf("%v\n%s", err, out)
			}
		})
	}
}

func realPath(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A v0.18.0 database through a whole first start, with a request every moment:
// each is answered, by the server or with how far it is. SG_START_ROWS adds
// that many audit entries, to measure one.
func TestFirstStartOverAnOldDatabase(t *testing.T) {
	dir := t.TempDir()
	cfg, addr := writeConfig(t, dir), freeAddr(t)
	c, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, bytes.Replace(c, []byte("127.0.0.1:7700"), []byte(addr), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	state := stateDirOf(t, cfg)
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(filepath.Join("..", "..", "internal", "api", "testdata", "v0_18_0", "sheerglass.db"))
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(state, stateDB)
	if err := os.WriteFile(dbPath, old, 0o600); err != nil {
		t.Fatal(err)
	}
	master := make([]byte, secrets.KeySize) // the fixture's: bytes 1 to 32
	for i := range master {
		master[i] = byte(i + 1)
	}
	if err := secrets.WriteMasterKey(filepath.Join(state, masterKeyFile), master); err != nil {
		t.Fatal(err)
	}
	if n, _ := strconv.Atoi(os.Getenv("SG_START_ROWS")); n > 0 {
		db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, app_id, data, at, prev_hash, hash)
			WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
			SELECT 'default', 1000000+i, 'owner', 'cli', 3, 'deploy.start', 'galerie', '', '{"k":"'||hex(randomblob(200+abs(random())%1500))||'"}', i,
				hex(randomblob(32)), hex(randomblob(32)) FROM n`, n); err != nil {
			t.Fatal(err)
		}
		db.Close()
	}
	before, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logw syncBuffer
	done := make(chan error, 1)
	began := time.Now()
	go func() { done <- serve(ctx, cfg, &logw) }()
	last, answers := "", 0
	client := &http.Client{Timeout: requestHold + 20*time.Second}
	for {
		resp, err := client.Get("http://" + addr + "/v1/info")
		if err != nil {
			select {
			case err := <-done:
				t.Fatalf("serve: %v\n%s", err, logw.String())
			case <-time.After(5 * time.Millisecond): // it doesn't listen yet
			}
			if answers > 0 {
				t.Fatalf("a request got no answer: %v", err)
			}
			continue
		}
		answers++
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if s := string(body); s != last {
			t.Logf("%v: %d %s", time.Since(began).Round(time.Millisecond), resp.StatusCode, strings.TrimSpace(s))
			last = s
		}
		if resp.StatusCode == http.StatusUnauthorized {
			break
		}
		if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(last, "SheerGlass is starting") {
			t.Fatalf("during the start: %d %s", resp.StatusCode, body)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("serve: %v\n%s", err, logw.String())
	}
	if after, err := os.Stat(dbPath); err == nil {
		t.Logf("the database: %d MB, then %d MB", before.Size()/1e6, after.Size()/1e6)
	}
	b, err := os.ReadFile(dbPath)
	if err != nil || bytes.Contains(b, []byte("marker-")) {
		t.Errorf("old plain text is in the file after the start (%v)", err)
	}
}

// A scrub put off is tried again by the first start once its wait is over
// that is not an update's (TestUpdateStartLeavesTheScrubRetry).
func TestScrubRetriedByTheNextStartAfterItsWait(t *testing.T) {
	b, _, state := servedBox(t)
	ctx := context.Background()
	st, err := openBoxState(t, state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(st, "failed three times, the last two hours ago").ExecContext(ctx,
		`UPDATE at_rest SET scrub='pending', scrub_attempts=3, scrubbed_at=0, scrub_tried_at=?`, time.Now().Add(-2*time.Hour).UnixNano()); err != nil {
		t.Fatal(err)
	}
	st.Close()
	var logw bytes.Buffer
	s, err := openServer(ctx, b.cfg, &logw)
	if err != nil {
		t.Fatal(err)
	}
	s.st.Close()
	st, err = openBoxState(t, state)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if sc, err := st.ScrubState(ctx); err != nil || sc.Pending {
		t.Errorf("the start after the wait didn't scrub: %+v, %v\n%s", sc, err, logw.String())
	}
}

// The start of an upgrade, a rollback or a patch update never retries a scrub:
// its pause and its health check don't allow for it. The scrub stays pending
// for the next ordinary start, and the log says so.
func TestUpdateStartLeavesTheScrubRetry(t *testing.T) {
	b, _, state := servedBox(t)
	ctx := context.Background()
	st, err := openBoxState(t, state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(st, "failed three times, the last two hours ago").ExecContext(ctx,
		`UPDATE at_rest SET scrub='pending', scrub_attempts=3, scrubbed_at=0, scrub_tried_at=?`, time.Now().Add(-2*time.Hour).UnixNano()); err != nil {
		t.Fatal(err)
	}
	st.Close()
	f, err := readState(b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.locked, f.updateStart = true, true
	var logw bytes.Buffer
	s, err := f.open(ctx, func(string, int64, int64) {}, &logw)
	if err != nil {
		t.Fatal(err)
	}
	s.st.Close()
	st, err = openBoxState(t, state)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if sc, err := st.ScrubState(ctx); err != nil || !sc.Pending || sc.Attempts != 3 {
		t.Errorf("an update's start scrubbed, or counted a try: %+v, %v", sc, err)
	}
	if !strings.Contains(logw.String(), "this start is an update's") {
		t.Errorf("the log doesn't say why:\n%s", logw.String())
	}
}

// A scrub that an earlier start put off for space, or was stopped in (neither
// counts as a try), is left by an update's start too: only the start that
// migrated to v0.20.0 scrubs at an update's start, as its pause allows for it
// (TestFirstStartOverAnOldDatabase). An ordinary start then does it.
func TestUpdateStartScrubsOnlyWhenItMigrated(t *testing.T) {
	b, _, state := servedBox(t)
	ctx := context.Background()
	st, err := openBoxState(t, state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(st, "put off for space: no try counted").ExecContext(ctx,
		`UPDATE at_rest SET scrub='pending', scrub_attempts=0, scrubbed_at=0, scrub_tried_at=0`); err != nil {
		t.Fatal(err)
	}
	st.Close()
	start := func(update bool) store.ScrubState {
		t.Helper()
		f, err := readState(b.cfg)
		if err != nil {
			t.Fatal(err)
		}
		f.locked, f.updateStart = true, update
		var logw bytes.Buffer
		s, err := f.open(ctx, func(string, int64, int64) {}, &logw)
		if err != nil {
			t.Fatal(err)
		}
		s.st.Close()
		if update && !strings.Contains(logw.String(), "this start is an update's") {
			t.Errorf("the log doesn't say why:\n%s", logw.String())
		}
		st, err := openBoxState(t, state)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		sc, err := st.ScrubState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return sc
	}
	if sc := start(true); !sc.Pending || sc.Attempts != 0 {
		t.Errorf("an update's start that migrated nothing scrubbed: %+v", sc)
	}
	if sc := start(false); sc.Pending {
		t.Errorf("the ordinary start after it didn't scrub: %+v", sc)
	}
}

// A start is an update's while the upgrade lock is held, and when the version
// that started last is another one, or can't be told.
func TestUpdateStartIsTold(t *testing.T) {
	dir := t.TempDir()
	never := func() bool { return false }
	if !updateStart(dir, "v0.20.1", never) {
		t.Error("no progress file: not an update's start")
	}
	if err := startup.Write(dir, startup.Progress{Version: "v0.20.0", Phase: startup.Ready}); err != nil {
		t.Fatal(err)
	}
	if !updateStart(dir, "v0.20.1", never) {
		t.Error("the first start of v0.20.1 after v0.20.0: not an update's start")
	}
	if updateStart(dir, "v0.20.0", never) {
		t.Error("a second start of v0.20.0 counts as an update's")
	}
	if !updateStart(dir, "v0.20.0", func() bool { return true }) {
		t.Error("a start while the upgrade lock is held: not an update's")
	}
}
