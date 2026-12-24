package backup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

const (
	localPassword  = "l0cal-restic-p4ssword"
	offboxPassword = "0ffb0x-restic-p4ssword"
	dumpBytes      = "PGDMP fake custom-format dump"
)

// call is one restic invocation: its argv after the binary, the names (never
// the values) of the env it was given, and what it read from stdin.
type call struct {
	args  []string
	env   []string
	repo  string
	stdin string
	eof   bool // stdin ended cleanly (not cancelled)
	// volume is the volume directory the command was to read where no
	// link is followed (Cmd.Volume); "" for none.
	volume string
}

// fakeRunner stands in for the restic binary.
type fakeRunner struct {
	mu    sync.Mutex
	calls []call
	// fail makes the subcommand (args[0]) exit non-zero with this stderr.
	fail map[string]string
	// out is written to stdout per subcommand.
	out map[string]string
	// restore, if set, runs for "restore" with the --target directory.
	restore func(target string, includes []string)
	inited  map[string]bool
	// versions counts `restic version` runs (not in calls); out["version"]
	// is what they print.
	versions int
	// keys, when set, models restic's keys: the passwords that open each
	// repository. init adds its password, key add the one in its
	// --new-password-file, and every other command needs one of them.
	keys map[string]map[string]bool
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{fail: map[string]string{}, out: map[string]string{}, inited: map[string]bool{}}
}

func (f *fakeRunner) Run(ctx context.Context, c Cmd) error {
	cl := call{args: append([]string(nil), c.Args...), repo: c.Env["RESTIC_REPOSITORY"], volume: c.Volume}
	if c.VolumeWrite {
		cl.volume = "write:" + c.Volume
	}
	for k := range c.Env {
		cl.env = append(cl.env, k)
	}
	sort.Strings(cl.env)
	if c.Stdin != nil {
		type res struct {
			b   []byte
			err error
		}
		ch := make(chan res, 1)
		go func() {
			b, err := io.ReadAll(c.Stdin)
			ch <- res{b, err}
		}()
		select {
		case r := <-ch:
			cl.stdin, cl.eof = string(r.b), r.err == nil
		case <-ctx.Done():
		}
	}
	f.mu.Lock()
	sub := c.Args[0]
	if sub == "version" { // read once per Restic, kept apart from the calls
		f.versions++
		out := f.out["version"]
		f.mu.Unlock()
		if c.Stdout != nil && out != "" {
			_, _ = io.WriteString(c.Stdout, out)
		}
		return nil
	}
	f.calls = append(f.calls, cl)
	msg, failing := f.fail[sub]
	if sub == "cat" && !f.inited[cl.repo] {
		msg, failing = "Fatal: repository does not exist", true
	}
	if sub == "init" {
		f.inited[cl.repo] = true
	}
	if f.keys != nil {
		pw := c.Env["RESTIC_PASSWORD"]
		switch {
		case sub == "init":
			if f.keys[cl.repo] == nil {
				f.keys[cl.repo] = map[string]bool{}
			}
			f.keys[cl.repo][pw] = true
		case !failing && !f.keys[cl.repo][pw]:
			msg, failing = "Fatal: wrong password or no key found", true
		case !failing && sub == "key" && len(c.Args) == 4 && c.Args[1] == "add" && c.Args[2] == "--new-password-file":
			b, err := os.ReadFile(c.Args[3])
			if err != nil {
				msg, failing = "Fatal: "+err.Error(), true
			} else {
				f.keys[cl.repo][string(b)] = true
			}
		}
	}
	out := f.out[sub]
	restore := f.restore
	f.mu.Unlock()
	if ctx.Err() != nil {
		return fmt.Errorf("restic %s: %w", sub, ctx.Err())
	}
	if failing {
		return fmt.Errorf("restic %s: exit status 1: %s", sub, msg)
	}
	if sub == "restore" && restore != nil {
		var target string
		var includes []string
		for i := 0; i < len(c.Args)-1; i++ {
			switch c.Args[i] {
			case "--target":
				target = c.Args[i+1]
			case "--include":
				includes = append(includes, c.Args[i+1])
			}
		}
		restore(target, includes)
	}
	if c.Stdout != nil && out != "" {
		if _, err := io.WriteString(c.Stdout, out); err != nil {
			return fmt.Errorf("restic %s: %w", sub, err)
		}
	}
	return nil
}

// sub returns the calls of one subcommand.
func (f *fakeRunner) sub(name string) []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []call
	for _, c := range f.calls {
		if c.args[0] == name {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeRunner) all() []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]call(nil), f.calls...)
}

// execCall is one command run in a container.
type execCall struct {
	container string
	cmd       []string
	stdin     string
}

// fakeExec stands in for the runtime's Exec and ExecInput.
type fakeExec struct {
	mu    sync.Mutex
	calls []execCall
	// out is written to stdout per command name (cmd[0]).
	out map[string]string
	// fail makes the command exit non-zero.
	fail map[string]bool
}

func newFakeExec() *fakeExec {
	return &fakeExec{out: map[string]string{"pg_dump": dumpBytes, "pg_restore": "; Archive created\n1; 2615 2200 SCHEMA - public\n"},
		fail: map[string]bool{}}
}

func (f *fakeExec) Exec(ctx context.Context, container string, cmd []string, stdout io.Writer) error {
	return f.ExecInput(ctx, container, cmd, nil, stdout)
}

func (f *fakeExec) ExecInput(ctx context.Context, container string, cmd []string, stdin io.Reader, stdout io.Writer) error {
	ec := execCall{container: container, cmd: append([]string(nil), cmd...)}
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		ec.stdin = string(b)
	}
	f.mu.Lock()
	f.calls = append(f.calls, ec)
	prog := cmd[0]
	if prog == "timeout" && len(cmd) > 2 { // the dump's bound: the command is what it runs
		prog = cmd[2]
	}
	out, fail := f.out[prog], f.fail[prog]
	f.mu.Unlock()
	if out != "" && stdout != nil {
		if _, err := io.WriteString(stdout, out); err != nil {
			return err
		}
	}
	if fail {
		return fmt.Errorf("exec in %s: %s exited with code 1", container, prog)
	}
	return ctx.Err()
}

func (f *fakeExec) all() []execCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]execCall(nil), f.calls...)
}

var localTarget = model.BackupTarget{Name: LocalTarget, Repo: LocalRepo, Password: localPassword}

var offboxTarget = model.BackupTarget{Name: "b2", Repo: "rest:https://backup.example.com/bucket", Password: offboxPassword, Offbox: true}

func pgJob(targets ...model.BackupTarget) model.BackupJob {
	if len(targets) == 0 {
		targets = []model.BackupTarget{localTarget}
	}
	return model.BackupJob{Org: "default", App: "galerie", Resource: "db", Kind: model.BackupPostgres,
		Container: "sg-galerie-db", User: "galerie", Database: "galerie", Schedule: "0 3 * * *", Targets: targets}
}

func volJob(targets ...model.BackupTarget) model.BackupJob {
	if len(targets) == 0 {
		targets = []model.BackupTarget{localTarget}
	}
	return model.BackupJob{Org: "default", App: "galerie", Resource: "media", Kind: model.BackupVolume,
		Path: "default/galerie/media", Schedule: "0 3 * * *", Targets: targets}
}

// harness is a Scheduler over fakes that collects reported results.
type harness struct {
	s       *Scheduler
	r       *fakeRunner
	ex      *fakeExec
	root    string
	mu      sync.Mutex
	results []Result
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{r: newFakeRunner(), ex: newFakeExec(), root: t.TempDir()}
	h.s = NewScheduler(&Restic{Runner: h.r, DataRoot: h.root}, h.ex, h.root, filepath.Join(h.root, "state"),
		func(_ context.Context, r Result) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.results = append(h.results, r)
			return nil
		})
	h.s.Logf = t.Logf
	h.s.BoundDirs = func(context.Context) ([]string, error) { return nil, nil }
	return h
}

func (h *harness) reported() []Result {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]Result(nil), h.results...)
}

// noSecrets fails if a password appears in any argv, error or result.
func noSecrets(t *testing.T, h *harness) {
	t.Helper()
	for _, c := range h.r.all() {
		for _, a := range c.args {
			if strings.Contains(a, localPassword) || strings.Contains(a, offboxPassword) {
				t.Errorf("password in restic argv %q", c.args)
			}
		}
	}
	for _, r := range h.reported() {
		b, _ := json.Marshal(r)
		if strings.Contains(string(b), localPassword) || strings.Contains(string(b), offboxPassword) {
			t.Errorf("password in result %s", b)
		}
	}
}

func TestPgDumpPipedToRestic(t *testing.T) {
	h := newHarness(t)
	rs := h.s.Backup(context.Background(), pgJob())
	if len(rs) != 1 || !rs[0].OK || rs[0].Error != "" {
		t.Fatalf("results = %+v", rs)
	}
	ex := h.ex.all()
	if len(ex) != 1 || ex[0].container != "sg-galerie-db" ||
		!slices.Equal(ex[0].cmd, []string{"timeout", "21600", "pg_dump", "-Fc", "-Z0", "--lock-wait-timeout=600000", "-U", "galerie", "galerie"}) {
		t.Fatalf("exec calls = %+v", ex)
	}
	bs := h.r.sub("backup")
	want := []string{"backup", "--json", "--quiet", "--stdin", "--stdin-filename", "galerie-db.dump", "--tag", "org=default,app=galerie,resource=db"}
	if len(bs) != 1 || !slices.Equal(bs[0].args, want) {
		t.Fatalf("restic backup calls = %+v, want args %q", bs, want)
	}
	if bs[0].stdin != dumpBytes || !bs[0].eof {
		t.Errorf("restic read %q (eof %v), want the dump", bs[0].stdin, bs[0].eof)
	}
	if !slices.Equal(bs[0].env, []string{"RESTIC_PASSWORD", "RESTIC_REPOSITORY"}) {
		t.Errorf("restic env names = %q", bs[0].env)
	}
	if want := filepath.Join(h.root, "backups", "restic"); bs[0].repo != want {
		t.Errorf("local repo = %q, want %q under the data root", bs[0].repo, want)
	}
	// The repository is created on first use.
	if len(h.r.sub("init")) != 1 {
		t.Errorf("init calls = %d, want 1", len(h.r.sub("init")))
	}
	noSecrets(t, h)
}

func TestVolumeBackupArgs(t *testing.T) {
	h := newHarness(t)
	rs := h.s.Backup(context.Background(), volJob(localTarget, offboxTarget))
	if len(rs) != 2 || !rs[0].OK || !rs[1].OK || rs[0].Target != LocalTarget || rs[1].Target != "b2" {
		t.Fatalf("results = %+v", rs)
	}
	dir := filepath.Join(h.root, "volumes", "default", "galerie", "media")
	bs := h.r.sub("backup")
	want := []string{"backup", "--json", "--quiet", dir, "--tag", "org=default,app=galerie,resource=media"}
	if len(bs) != 2 || !slices.Equal(bs[0].args, want) || !slices.Equal(bs[1].args, want) {
		t.Fatalf("restic backup calls = %+v, want args %q", bs, want)
	}
	if bs[1].repo != offboxTarget.Repo {
		t.Errorf("off-box repo = %q", bs[1].repo)
	}
	noSecrets(t, h)
}

func TestVolumeOutsideDataRootRefused(t *testing.T) {
	h := newHarness(t)
	j := volJob()
	j.Path = "../../etc"
	rs := h.s.Backup(context.Background(), j)
	if len(rs) != 1 || rs[0].OK || rs[0].Error == "" {
		t.Fatalf("results = %+v, want failed", rs)
	}
	if len(h.r.sub("backup")) != 0 {
		t.Errorf("restic backup ran for a path outside the data root")
	}
}

func TestRetentionFlags(t *testing.T) {
	h := newHarness(t)
	h.s.Backup(context.Background(), pgJob())
	fs := h.r.sub("forget")
	want := []string{"forget", "--tag", "org=default,app=galerie,resource=db",
		"--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "6"}
	if len(fs) != 1 || !slices.Equal(fs[0].args, want) {
		t.Fatalf("forget calls = %+v, want args %q", fs, want)
	}
	// A backup never prunes: a prune is repository-wide and weekly.
	if n := len(h.r.sub("prune")); n != 0 {
		t.Errorf("a backup ran prune %d times", n)
	}

	// No forget after a failed backup.
	h2 := newHarness(t)
	h2.r.fail["backup"] = "Fatal: unable to save snapshot"
	h2.s.Backup(context.Background(), pgJob())
	if n := len(h2.r.sub("forget")); n != 0 {
		t.Errorf("forget ran %d times after a failed backup", n)
	}
}

func TestBackupRecordsSize(t *testing.T) {
	h := newHarness(t)
	h.r.out["stats"] = `{"total_size":123456,"snapshots_count":3}`
	rs := h.s.Backup(context.Background(), pgJob())
	if len(rs) != 1 || rs[0].SizeBytes != 123456 {
		t.Fatalf("results = %+v", rs)
	}
	st := h.r.sub("stats")
	want := []string{"stats", "--mode", "raw-data", "--json", "--tag", "org=default,app=galerie,resource=db"}
	if len(st) != 1 || !slices.Equal(st[0].args, want) {
		t.Errorf("stats calls = %+v, want %q", st, want)
	}
}

func TestFailedBackupShowsFailed(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	job := pgJob()
	ok := h.s.Backup(ctx, job)
	chk := h.s.Check(ctx, job, false)
	if !ok[0].OK || !chk[0].OK {
		t.Fatalf("first backup %+v, check %+v", ok, chk)
	}
	h.r.fail["backup"] = "Fatal: unable to save snapshot: disk full"
	failed := h.s.Backup(ctx, job)
	if len(failed) != 1 || failed[0].OK || !strings.Contains(failed[0].Error, "disk full") {
		t.Fatalf("results = %+v, want failed with restic's text", failed)
	}
	rep := h.reported()
	if len(rep) != 3 || rep[2].OK {
		t.Fatalf("reported = %+v", rep)
	}
	st := Compute("galerie/db", false, []TargetInfo{{Name: LocalTarget}}, rep, time.Now())
	if st.State != StateFailed || st.LastError == "" {
		t.Errorf("status = %+v, want failed with an error", st)
	}
	if !st.LastOK.Equal(ok[0].At) {
		t.Errorf("LastOK = %v, want the earlier success %v", st.LastOK, ok[0].At)
	}
	noSecrets(t, h)
}

func TestFailedPgDumpNeverEndsTheStream(t *testing.T) {
	h := newHarness(t)
	h.ex.fail["pg_dump"] = true
	rs := h.s.Backup(context.Background(), pgJob())
	if len(rs) != 1 || rs[0].OK || !strings.Contains(rs[0].Error, "pg_dump") {
		t.Fatalf("results = %+v, want failed naming pg_dump", rs)
	}
	for _, c := range h.r.sub("backup") {
		if c.eof {
			t.Errorf("restic saw a clean end of a failed dump: it would store a partial snapshot")
		}
	}
	if len(h.r.sub("forget")) != 0 {
		t.Error("forget ran after a failed dump")
	}
}

func TestErrorsAreScrubbed(t *testing.T) {
	h := newHarness(t)
	h.r.fail["backup"] = "Fatal: wrong password " + localPassword
	rs := h.s.Backup(context.Background(), pgJob())
	if rs[0].OK || strings.Contains(rs[0].Error, localPassword) {
		t.Fatalf("result = %+v", rs[0])
	}
}

func TestStatusStates(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	local := TargetInfo{Name: LocalTarget}
	off := TargetInfo{Name: "b2", Offbox: true, PricePerGBMonth: 0.006}
	run := func(target, kind string, ok bool, ago time.Duration) Result {
		r := Result{Target: target, Kind: kind, OK: ok, At: now.Add(-ago), SizeBytes: 2e9}
		if !ok {
			r.Error = "boom"
		}
		return r
	}
	cases := []struct {
		name    string
		off     bool
		targets []TargetInfo
		runs    []Result
		want    string
	}{
		{"off", true, nil, nil, StateOff},
		{"never ran", false, []TargetInfo{local}, nil, StateUnverified},
		{"never checked", false, []TargetInfo{local}, []Result{run(LocalTarget, KindBackup, true, time.Hour)}, StateUnverified},
		{"stale check", false, []TargetInfo{local}, []Result{
			run(LocalTarget, KindBackup, true, time.Hour), run(LocalTarget, KindCheck, true, 9*24*time.Hour)}, StateUnverified},
		{"check failed after success", false, []TargetInfo{local}, []Result{
			run(LocalTarget, KindBackup, true, time.Hour), run(LocalTarget, KindCheck, true, 3*24*time.Hour),
			run(LocalTarget, KindCheck, false, 2*time.Hour)}, StateFailed},
		{"off-box failed, local later ok", false, []TargetInfo{local, off}, []Result{
			run("b2", KindBackup, false, 2*time.Hour), run(LocalTarget, KindBackup, true, time.Hour),
			run(LocalTarget, KindCheck, true, time.Hour), run("b2", KindCheck, true, time.Hour)}, StateFailed},
		{"protected", false, []TargetInfo{local, off}, []Result{
			run(LocalTarget, KindBackup, true, time.Hour), run("b2", KindBackup, true, time.Hour),
			run(LocalTarget, KindCheck, true, 2*time.Hour), run("b2", KindCheckFull, true, 2*time.Hour)}, StateProtectedOffbox},
		{"runs of a removed target ignored", false, []TargetInfo{local}, []Result{
			run("old", KindBackup, false, time.Hour), run(LocalTarget, KindBackup, true, time.Hour),
			run(LocalTarget, KindCheck, true, time.Hour)}, StateOnBoxOnly},
	}
	for _, c := range cases {
		st := Compute("galerie/db", c.off, c.targets, c.runs, now)
		if st.State != c.want {
			t.Errorf("%s: state %q, want %q (%+v)", c.name, st.State, c.want, st)
		}
	}
	st := Compute("galerie/db", false, []TargetInfo{local, off}, cases[6].runs, now)
	if st.SizeBytes != 2e9 || st.EstMonthlyCost != "0.01/month" || st.LastCheck.IsZero() || st.LastOK.IsZero() {
		t.Errorf("protected status = %+v", st)
	}
	if st := Compute("galerie/db", false, []TargetInfo{local}, cases[2].runs, now); st.EstMonthlyCost != "" {
		t.Errorf("cost without a price = %q", st.EstMonthlyCost)
	}
}

func TestNoOffboxTargetIsOnBoxOnly(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	job := pgJob()
	h.s.Backup(ctx, job)
	h.s.Check(ctx, job, false)
	st := Compute("galerie/db", false, []TargetInfo{{Name: LocalTarget}}, h.reported(), time.Now())
	if st.State != StateOnBoxOnly {
		t.Fatalf("status = %+v, want %s", st, StateOnBoxOnly)
	}
}

func TestPostgresCheckListsDump(t *testing.T) {
	h := newHarness(t)
	h.r.out["dump"] = dumpBytes
	rs := h.s.Check(context.Background(), pgJob(), false)
	if len(rs) != 1 || !rs[0].OK || rs[0].Kind != KindCheck {
		t.Fatalf("results = %+v", rs)
	}
	if cs := h.r.sub("check"); len(cs) != 1 || len(cs[0].args) != 3 || cs[0].args[1] != "--read-data-subset" ||
		!strings.HasSuffix(cs[0].args[2], "/12") {
		t.Errorf("check calls = %+v", cs)
	}
	ds := h.r.sub("dump")
	if len(ds) != 1 || !slices.Equal(ds[0].args, []string{"dump", "--tag", "org=default,app=galerie,resource=db", "--", "latest", "galerie-db.dump"}) {
		t.Errorf("dump calls = %+v", ds)
	}
	ex := h.ex.all()
	if len(ex) != 1 || !slices.Equal(ex[0].cmd, []string{"pg_restore", "--list"}) || ex[0].stdin != dumpBytes {
		t.Errorf("exec calls = %+v", ex)
	}

	// An empty list fails.
	h.ex.out["pg_restore"] = ""
	if rs := h.s.Check(context.Background(), pgJob(), false); rs[0].OK {
		t.Errorf("empty pg_restore --list passed: %+v", rs)
	}
}

func TestPostgresFullCheckDropsScratchDatabase(t *testing.T) {
	h := newHarness(t)
	h.r.out["dump"] = dumpBytes
	h.ex.fail["pg_restore"] = true
	rs := h.s.Check(context.Background(), pgJob(), true)
	if len(rs) != 1 || rs[0].OK || rs[0].Kind != KindCheckFull {
		t.Fatalf("results = %+v, want a failed full check", rs)
	}
	var names [][]string
	for _, c := range h.ex.all() {
		names = append(names, c.cmd)
	}
	if len(names) < 3 || names[0][0] != "createdb" || names[len(names)-1][0] != "dropdb" {
		t.Fatalf("exec calls = %q, want createdb ... dropdb", names)
	}
	db := names[0][len(names[0])-1]
	if !strings.HasPrefix(db, "sg_restore_check_") || !slices.Contains(names[len(names)-1], db) {
		t.Errorf("scratch database %q not dropped: %q", db, names)
	}

	h.ex.fail["pg_restore"] = false
	if rs := h.s.Check(context.Background(), pgJob(), true); !rs[0].OK {
		t.Errorf("full check = %+v", rs)
	}
}

// liveVolume makes the media volume with n files and returns its directory.
func liveVolume(t *testing.T, root string, n int) string {
	t.Helper()
	dir := filepath.Join(root, "volumes", "default", "galerie", "media")
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		b := make([]byte, 64)
		rand.Read(b)
		if err := os.WriteFile(filepath.Join(dir, "sub", fmt.Sprintf("f%02d.bin", i)), []byte(hex.EncodeToString(b)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// lsOutput is `restic ls latest --json` for the files under dir.
func lsOutput(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString(`{"struct_type":"snapshot","id":"abc"}` + "\n")
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		fi, _ := d.Info()
		typ := "file"
		if d.IsDir() {
			typ = "dir"
		}
		line, _ := json.Marshal(map[string]any{"struct_type": "node", "type": typ, "path": filepath.ToSlash(p),
			"size": fi.Size(), "mtime": fi.ModTime()})
		b.Write(append(line, '\n'))
		return nil
	})
	return b.String()
}

// copyRestore restores like restic: each included (or every) file under dir
// is copied to its snapshot path under the target, keeping its mtime.
func copyRestore(t *testing.T, dir string, corrupt string) func(string, []string) {
	return func(target string, includes []string) {
		filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if d.IsDir() {
				return nil
			}
			if includes != nil && !slices.Contains(includes, filepath.ToSlash(p)) {
				return nil
			}
			b, _ := os.ReadFile(p)
			if filepath.Base(p) == corrupt {
				b = append(b, 'x')
			}
			dst := restoredPath(target, filepath.ToSlash(p))
			os.MkdirAll(filepath.Dir(dst), 0o755)
			os.WriteFile(dst, b, 0o644)
			fi, _ := d.Info()
			os.Chtimes(dst, fi.ModTime(), fi.ModTime())
			return nil
		})
	}
}

func TestVolumeCheckRestoresAndCompares(t *testing.T) {
	h := newHarness(t)
	dir := liveVolume(t, h.root, 30)
	h.r.out["ls"] = lsOutput(t, dir)
	h.r.restore = copyRestore(t, dir, "")
	rs := h.s.Check(context.Background(), volJob(), false)
	if len(rs) != 1 || !rs[0].OK {
		t.Fatalf("results = %+v", rs)
	}
	ls := h.r.sub("ls")
	if len(ls) != 1 || !slices.Equal(ls[0].args, []string{"ls", "latest", "--json", "--tag", "org=default,app=galerie,resource=media"}) {
		t.Errorf("ls calls = %+v", ls)
	}
	rr := h.r.sub("restore")
	if len(rr) != 1 || strings.Count(strings.Join(rr[0].args, " "), "--include") != 20 {
		t.Errorf("restore calls = %+v, want one restoring 20 files", rr)
	}
	// The temp dir under the state dir is gone.
	if es, _ := os.ReadDir(filepath.Join(h.root, "state")); len(es) != 0 {
		var names []string
		for _, e := range es {
			names = append(names, e.Name())
		}
		if slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, "restore-check-") }) {
			t.Errorf("restore dir left behind: %q", names)
		}
	}
}

func TestVolumeCheckMismatchFails(t *testing.T) {
	h := newHarness(t)
	dir := liveVolume(t, h.root, 3) // all three are sampled
	h.r.out["ls"] = lsOutput(t, dir)
	h.r.restore = copyRestore(t, dir, "f01.bin")
	rs := h.s.Check(context.Background(), volJob(), false)
	if len(rs) != 1 || rs[0].OK || !strings.Contains(rs[0].Error, "f01.bin") {
		t.Fatalf("results = %+v, want failed naming f01.bin", rs)
	}
}

func TestVolumeCheckSkipsChangedLiveFiles(t *testing.T) {
	h := newHarness(t)
	dir := liveVolume(t, h.root, 3)
	h.r.out["ls"] = lsOutput(t, dir)
	restore := copyRestore(t, dir, "")
	h.r.restore = func(target string, includes []string) {
		restore(target, includes)
		// The live file changes after the snapshot (and the restore): its
		// content no longer matches, but it is skipped, not failed.
		later := time.Now().Add(time.Hour)
		os.WriteFile(filepath.Join(dir, "sub", "f01.bin"), []byte("changed since"), 0o644)
		os.Chtimes(filepath.Join(dir, "sub", "f01.bin"), later, later)
	}
	if rs := h.s.Check(context.Background(), volJob(), false); !rs[0].OK {
		t.Fatalf("results = %+v", rs)
	}
}

func TestVolumeCheckEmptySnapshotPasses(t *testing.T) {
	h := newHarness(t)
	h.r.out["ls"] = `{"struct_type":"snapshot","id":"abc"}` + "\n"
	if rs := h.s.Check(context.Background(), volJob(), false); !rs[0].OK {
		t.Fatalf("check of an empty snapshot failed: %+v", rs)
	}
	if rr := h.r.sub("restore"); len(rr) != 0 {
		t.Errorf("restored an empty snapshot: %+v", rr)
	}
}

func TestVolumeCheckNothingRestoredFails(t *testing.T) {
	h := newHarness(t)
	dir := liveVolume(t, h.root, 3)
	h.r.out["ls"] = lsOutput(t, dir)
	h.r.restore = func(string, []string) {} // restic exits 0 but restores nothing
	if rs := h.s.Check(context.Background(), volJob(), false); rs[0].OK {
		t.Fatalf("check that restored nothing passed: %+v", rs)
	}
}

func TestVolumeFullCheck(t *testing.T) {
	h := newHarness(t)
	dir := liveVolume(t, h.root, 25)
	h.r.out["ls"] = lsOutput(t, dir)
	h.r.restore = copyRestore(t, dir, "")
	rs := h.s.Check(context.Background(), volJob(), true)
	if len(rs) != 1 || !rs[0].OK || rs[0].Kind != KindCheckFull {
		t.Fatalf("results = %+v", rs)
	}
	if rr := h.r.sub("restore"); len(rr) != 1 || strings.Count(strings.Join(rr[0].args, " "), "--include") != 25 {
		t.Errorf("restore calls = %+v, want one batch of all 25 files", rr)
	}
	h.r.restore = copyRestore(t, dir, "f07.bin")
	if rs := h.s.Check(context.Background(), volJob(), true); rs[0].OK {
		t.Errorf("full check with a corrupt file passed")
	}
}

// clock is a settable time source.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

func kinds(rs []Result) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Kind)
	}
	return out
}

func TestSchedulerRunsOnScheduleAndWeeklyCheck(t *testing.T) {
	h := newHarness(t)
	h.r.out["dump"] = dumpBytes
	ctx := context.Background()
	// Saturday 2026-12-05 02:59 local.
	c := &clock{t: time.Date(2026, 12, 5, 2, 59, 0, 0, time.Local)}
	h.s.Now = c.now
	h.s.SetJobs([]model.BackupJob{pgJob()})
	h.s.Tick(ctx)
	if n := len(h.reported()); n != 0 {
		t.Fatalf("ran before the schedule: %+v", h.reported())
	}
	c.set(time.Date(2026, 12, 5, 3, 0, 30, 0, time.Local))
	h.s.Tick(ctx)
	h.s.Tick(ctx) // once per due time
	if got := kinds(h.reported()); !slices.Equal(got, []string{KindBackup}) {
		t.Fatalf("after 03:00 ran %q", got)
	}
	// Sunday 04:00: the weekly check.
	c.set(time.Date(2026, 12, 6, 4, 0, 10, 0, time.Local))
	h.s.Tick(ctx)
	if got := kinds(h.reported()); !slices.Equal(got, []string{KindBackup, KindBackup, KindCheck}) {
		t.Fatalf("by Sunday 04:00 ran %q", got)
	}
}

func TestWeeklyCheckNeedsASuccessfulBackup(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	c := &clock{t: time.Date(2026, 12, 6, 3, 59, 0, 0, time.Local)} // Sunday
	h.s.Now = c.now
	j := pgJob()
	j.Schedule = "0 5 * * *"
	h.s.SetJobs([]model.BackupJob{j})
	h.s.Tick(ctx)
	c.set(time.Date(2026, 12, 6, 4, 0, 10, 0, time.Local))
	h.s.Tick(ctx)
	if got := h.reported(); len(got) != 0 {
		t.Fatalf("checked a resource without a backup: %+v", got)
	}
}

func TestOffJobNeverRuns(t *testing.T) {
	h := newHarness(t)
	c := &clock{t: time.Date(2026, 12, 5, 2, 59, 0, 0, time.Local)}
	h.s.Now = c.now
	j := pgJob()
	j.Off, j.Targets = true, nil
	h.s.SetJobs([]model.BackupJob{j})
	h.s.Tick(context.Background())
	c.set(time.Date(2026, 12, 5, 3, 0, 30, 0, time.Local))
	h.s.Tick(context.Background())
	h.s.Request(Request{ID: "r1", App: "galerie", Resource: "db", Kind: KindBackup})
	h.s.Tick(context.Background())
	if len(h.r.all()) != 0 || len(h.ex.all()) != 0 {
		t.Fatalf("an off job ran: restic %+v exec %+v", h.r.all(), h.ex.all())
	}
}

func TestMissedJobRunsAtStartup(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	c := &clock{t: time.Date(2026, 12, 5, 2, 59, 0, 0, time.Local)}
	h.s.Now = c.now
	h.s.SetJobs([]model.BackupJob{pgJob()})
	h.s.Tick(ctx) // a job never attempted does not run at startup
	c.set(time.Date(2026, 12, 5, 3, 0, 30, 0, time.Local))
	h.s.Tick(ctx)
	h.s.Tick(ctx)
	if got := kinds(h.reported()); !slices.Equal(got, []string{KindBackup}) {
		t.Fatalf("ran %q", got)
	}
	if fi, err := os.Stat(filepath.Join(h.root, "state", StateFile)); err != nil {
		t.Fatal(err)
	} else if fi.Mode().Perm() != 0o600 && os.PathSeparator == '/' {
		t.Errorf("state file mode %v", fi.Mode().Perm())
	}

	// The agent is down for two days; a new scheduler finds the backup
	// missed and, the resource never having been checked, the check too.
	var got2 []string
	s2 := NewScheduler(h.s.Restic, h.ex, h.root, filepath.Join(h.root, "state"),
		func(_ context.Context, r Result) error { got2 = append(got2, r.Kind); return nil })
	s2.Now = func() time.Time { return time.Date(2026, 12, 7, 12, 0, 0, 0, time.Local) }
	s2.SetJobs([]model.BackupJob{pgJob()})
	s2.Tick(ctx)
	if !slices.Equal(got2, []string{KindBackup, KindCheck}) {
		t.Fatalf("at startup ran %q, want the missed backup then the missed check", got2)
	}
	s2.Tick(ctx)
	if len(got2) != 2 {
		t.Fatalf("ran again: %q", got2)
	}

	// Recent enough: nothing at startup.
	var m int
	s3 := NewScheduler(h.s.Restic, h.ex, h.root, filepath.Join(h.root, "state"), func(context.Context, Result) error { m++; return nil })
	s3.Now = func() time.Time { return time.Date(2026, 12, 7, 13, 0, 0, 0, time.Local) }
	s3.SetJobs([]model.BackupJob{pgJob()})
	s3.Tick(ctx)
	if m != 0 {
		t.Fatalf("ran %d times at startup after a recent success", m)
	}
}

func TestNeverAttemptedJobRunsAtStartupAfter25h(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	state := filepath.Join(h.root, "state")
	c := &clock{t: time.Date(2026, 12, 5, 4, 0, 0, 0, time.Local)}
	h.s.Now = c.now
	h.s.SetJobs([]model.BackupJob{pgJob()})
	h.s.Tick(ctx) // first seen; the agent then stops before 03:00

	start := func(at time.Time) []string {
		var got []string
		s := NewScheduler(h.s.Restic, h.ex, h.root, state, func(_ context.Context, r Result) error { got = append(got, r.Kind); return nil })
		s.Now = func() time.Time { return at }
		s.SetJobs([]model.BackupJob{pgJob()})
		s.Tick(ctx)
		return got
	}
	if got := start(time.Date(2026, 12, 6, 2, 0, 0, 0, time.Local)); len(got) != 0 {
		t.Fatalf("known 22 h: ran %q", got)
	}
	if got := start(time.Date(2026, 12, 6, 5, 30, 0, 0, time.Local)); !slices.Equal(got, []string{KindBackup, KindCheck}) {
		t.Fatalf("known 25.5 h, never attempted: ran %q", got)
	}
}

func TestStaleCheckRunsAtStartup(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	state := filepath.Join(h.root, "state")
	at := time.Date(2026, 12, 1, 3, 0, 0, 0, time.Local)
	h.s.Now = func() time.Time { return at }
	h.s.Backup(ctx, pgJob())
	h.s.Check(ctx, pgJob(), false)
	// Nine days later the backup is fresh but the last check is stale; the
	// agent restarts an hour after.
	h.s.Now = func() time.Time { return at.Add(9 * 24 * time.Hour) }
	h.s.Backup(ctx, pgJob())

	var got []string
	s := NewScheduler(h.s.Restic, h.ex, h.root, state, func(_ context.Context, r Result) error { got = append(got, r.Kind); return nil })
	s.Now = func() time.Time { return at.Add(9*24*time.Hour + time.Hour) }
	s.SetJobs([]model.BackupJob{pgJob()})
	s.Tick(ctx)
	s.Tick(ctx)
	if !slices.Equal(got, []string{KindCheck}) {
		t.Fatalf("at startup ran %q, want only the stale check", got)
	}
}

func TestRequestsRunOnceWithTheirID(t *testing.T) {
	h := newHarness(t)
	h.r.out["dump"] = dumpBytes
	ctx := context.Background()
	h.s.SetJobs([]model.BackupJob{pgJob(localTarget, offboxTarget)})
	h.s.Request(Request{ID: "br-1", App: "galerie", Resource: "db", Kind: KindCheckFull})
	h.s.Request(Request{ID: "br-1", App: "galerie", Resource: "db", Kind: KindCheckFull}) // fetched again
	h.s.Request(Request{ID: "br-2", App: "galerie", Resource: "nope", Kind: KindBackup})
	h.s.Tick(ctx)
	h.s.Tick(ctx)
	rep := h.reported()
	if len(rep) != 2 {
		t.Fatalf("reported %+v, want one full check per target", rep)
	}
	for _, r := range rep {
		if r.RequestID != "br-1" || r.Kind != KindCheckFull || r.App != "galerie" || r.Resource != "db" {
			t.Errorf("result %+v", r)
		}
	}
}

func TestUndeliveredResultsAreRetried(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	down := true
	var got []Result
	h.s.report = func(_ context.Context, r Result) error {
		if down {
			return errors.New("connection refused")
		}
		got = append(got, r)
		return nil
	}
	h.s.Request(Request{ID: "br-1", App: "galerie", Resource: "db", Kind: KindBackup})
	h.s.SetJobs([]model.BackupJob{pgJob()})
	h.s.Tick(ctx)
	down = false
	h.s.Tick(ctx)
	if len(got) != 1 || got[0].RequestID != "br-1" {
		t.Fatalf("delivered %+v", got)
	}
}

func TestSelfBackupMissingWarns(t *testing.T) {
	for _, c := range []config.BackupConf{
		{},
		{SelfTarget: "nas"},
		{SelfTarget: "nas", Targets: []config.TargetConf{{Name: "nas", Repo: "/mnt/nas", PasswordSecret: "NAS", Offbox: false}}},
	} {
		if _, ok := SelfTargetConf(c); ok {
			t.Errorf("%+v: self target accepted", c)
		}
		if got := SelfStatus("", nil, time.Now()); got != NoSelfBackup {
			t.Errorf("status = %q, want %q", got, NoSelfBackup)
		}
	}
	if NoSelfBackup != "SheerGlass state: not backed up off-box" {
		t.Errorf("warning text = %q", NoSelfBackup)
	}
	tc, ok := SelfTargetConf(config.BackupConf{SelfTarget: "b2", Targets: []config.TargetConf{
		{Name: "b2", Repo: "s3:x", PasswordSecret: "B2", Offbox: true}}})
	if !ok || tc.Name != "b2" {
		t.Errorf("off-box self target = %+v %v", tc, ok)
	}

	// Nothing configured: no backup runs.
	r := newFakeRunner()
	self := &Self{Restic: &Restic{Runner: r}, TempDir: t.TempDir(), Org: "default",
		Target: func(context.Context) (*model.BackupTarget, error) { return nil, nil },
		Record: func(context.Context, Result) error { t.Error("recorded without a target"); return nil }}
	if _, ran := self.Once(context.Background()); ran || len(r.all()) != 0 {
		t.Errorf("self backup ran without a target: %+v", r.all())
	}
}

func TestSelfBackupStreamsSnapshot(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state.db"), store.Options{Master: testMaster})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r := newFakeRunner()
	var rec []Result
	tmp := filepath.Join(dir, "tmp")
	os.MkdirAll(tmp, 0o700)
	self := &Self{Store: st, Restic: &Restic{Runner: r}, TempDir: tmp, Org: "default", Master: testMaster,
		Target: func(context.Context) (*model.BackupTarget, error) { t := offboxTarget; return &t, nil },
		Record: func(_ context.Context, res Result) error { rec = append(rec, res); return nil }}
	res, ran := self.Once(context.Background())
	if !ran || !res.OK || len(rec) != 1 || rec[0].App != SelfApp || rec[0].Resource != SelfResource {
		t.Fatalf("result %+v ran %v recorded %+v", res, ran, rec)
	}
	bs := r.sub("backup")
	want := []string{"backup", "--stdin", "--stdin-filename", "sheerglass-state.db", "--tag", "org=default,app=_platform,resource=state"}
	if len(bs) != 1 || !slices.Equal(bs[0].args, want) || !strings.HasPrefix(bs[0].stdin, "SQLite format 3") {
		t.Fatalf("backup calls = %+v, want %q streaming the database", bs, want)
	}
	if es, _ := os.ReadDir(tmp); len(es) != 0 {
		t.Errorf("temp files left: %v", es)
	}
	if got := SelfStatus("b2", &rec[0], rec[0].At.Add(time.Hour)); !strings.Contains(got, "backed up off-box to b2") {
		t.Errorf("self status = %q", got)
	}
	failed := Result{OK: false, Error: "boom", At: time.Now()}
	if got := SelfStatus("b2", &failed, time.Now()); !strings.Contains(got, "failed") {
		t.Errorf("self status after failure = %q", got)
	}
}

func TestRejectedResultIsDroppedNotBlocking(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	var got []Result
	calls := 0
	h.s.report = func(_ context.Context, r Result) error {
		calls++
		if calls == 1 {
			return fmt.Errorf("%w: sheerglassd: 400: no backup job", ErrRejected)
		}
		got = append(got, r)
		return nil
	}
	h.s.SetJobs([]model.BackupJob{pgJob()})
	h.s.Backup(ctx, pgJob()) // rejected (say the job left the assignment)
	h.r.fail["backup"] = "Fatal: disk full"
	h.s.Backup(ctx, pgJob())
	if len(got) != 1 || got[0].OK {
		t.Fatalf("delivered %+v, want the later failure", got)
	}
	h.s.Tick(ctx)
	for _, r := range got {
		if r.Kind == KindBackup && r.OK {
			t.Errorf("the rejected result was sent again: %+v", got)
		}
	}
}

func TestSelfBackupTargetFailureRecordedUnderTarget(t *testing.T) {
	var rec []Result
	self := &Self{Restic: &Restic{Runner: newFakeRunner()}, TempDir: t.TempDir(), Org: "default", TargetName: "b2",
		Target: func(context.Context) (*model.BackupTarget, error) {
			return nil, errors.New(`backup target "b2" has no password: set the secret _platform/B2`)
		},
		Record: func(_ context.Context, r Result) error { rec = append(rec, r); return nil }}
	r, ran := self.Once(context.Background())
	if !ran || r.OK || len(rec) != 1 || rec[0].Target != "b2" || !strings.Contains(rec[0].Error, "no password") {
		t.Fatalf("ran %v, recorded %+v", ran, rec)
	}
	if got := SelfStatus("b2", &rec[0], time.Now()); !strings.Contains(got, "failed") {
		t.Errorf("status = %q", got)
	}
}

func TestVolumeCheckRefusesPathsOutsideTheVolume(t *testing.T) {
	h := newHarness(t)
	dir := liveVolume(t, h.root, 2)
	outside := filepath.Join(h.root, "secret.txt")
	os.WriteFile(outside, []byte("not ours"), 0o600)
	fi, _ := os.Stat(outside)
	for _, p := range []string{filepath.ToSlash(outside), filepath.ToSlash(dir) + "/../../../../secret.txt"} {
		line, _ := json.Marshal(map[string]any{"struct_type": "node", "type": "file", "path": p, "size": fi.Size(), "mtime": fi.ModTime()})
		h.r.out["ls"] = lsOutput(t, dir) + string(line) + "\n"
		h.r.restore = copyRestore(t, dir, "")
		for _, full := range []bool{false, true} {
			rs := h.s.Check(context.Background(), volJob(), full)
			if rs[0].OK || !strings.Contains(rs[0].Error, "outside") {
				t.Errorf("path %s (full %v): %+v, want failed as outside the volume", p, full, rs[0])
			}
		}
	}
}

func TestSelfBackedUp(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	ok := func(at time.Time) *Result { return &Result{OK: true, At: at} }
	for _, tc := range []struct {
		name   string
		target string
		last   *Result
		want   bool
	}{
		{"no target", "", ok(now), false},
		{"never run", "b2", nil, false},
		{"failed", "b2", &Result{At: now}, false},
		{"stale", "b2", ok(now.Add(-26 * time.Hour)), false},
		{"fresh", "b2", ok(now.Add(-time.Hour)), true},
	} {
		if got := SelfBackedUp(tc.target, tc.last, now); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A state backup to a local folder that this process can't write (a systemd
// unit writes only the folders it names) fails at once with a plain reason,
// before restic runs: restic itself retries such a write for minutes. A
// repository that isn't a local folder isn't probed.
func TestSelfBackupToAnUnwritableFolderFailsFast(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state.db"), store.Options{Master: testMaster})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	repo := filepath.Join(dir, "offbox", "repo")
	if err := os.MkdirAll(filepath.Dir(repo), 0o700); err != nil {
		t.Fatal(err)
	}
	was := probeWrite
	t.Cleanup(func() { probeWrite = was })
	var probed []string
	probeWrite = func(d string) error { probed = append(probed, d); return errors.New("read-only file system") }
	for _, c := range []struct {
		repo  string
		fails bool
	}{{repo, true}, {"sftp:backup@example.com:/srv/restic", false}} {
		r := newFakeRunner()
		var rec []Result
		self := &Self{Store: st, Restic: &Restic{Runner: r}, TempDir: dir, Org: "default", Master: testMaster,
			Target: func(context.Context) (*model.BackupTarget, error) {
				t := offboxTarget
				t.Repo = c.repo
				return &t, nil
			},
			Record: func(_ context.Context, res Result) error { rec = append(rec, res); return nil }}
		res, _ := self.Once(context.Background())
		if !c.fails {
			if !res.OK {
				t.Errorf("%s: %+v", c.repo, res)
			}
			continue
		}
		if res.OK || !strings.Contains(res.Error, "read-only file system") || !strings.Contains(res.Error, "Backup targets") ||
			len(r.sub("backup")) != 0 || len(r.sub("init")) != 0 {
			t.Errorf("%s: %+v, restic ran %d times", c.repo, res, len(r.calls))
		}
		if len(probed) != 1 || probed[0] != filepath.Dir(repo) {
			t.Errorf("probed %v", probed)
		}
	}
}

// A repository whose backend reads access keys from the environment is never
// refused: restic runs, as it may find the keys another way (an instance role).
// When it fails and the environment lacks the variables, the failure says that
// first, naming the variables and the drop-in, never a value; restores and
// reads run too. With the keys there, or for a backend that needs none, a
// failure is restic's own. A resource whose target lacks them says so until a
// backup there succeeds, without being called failed.
func TestKeyedRepositoryWithoutKeys(t *testing.T) {
	ctx := context.Background()
	env := map[string]string{}
	getenv := func(k string) string { return env[k] }
	for _, c := range []struct {
		repo, unit string
		vars       []string
		have       map[string]string
	}{
		{"s3:https://s3.example.com/bucket", AgentUnit, []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}, map[string]string{"AWS_ACCESS_KEY_ID": "AKIAEXAMPLE", "AWS_SECRET_ACCESS_KEY": "s3cr3t-v4lue"}},
		{"s3:s3.amazonaws.com/b", ServerUnit, []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}, map[string]string{"AWS_PROFILE": "backup"}},
		{"b2:bucket:/path", AgentUnit, []string{"B2_ACCOUNT_ID", "B2_ACCOUNT_KEY"}, map[string]string{"B2_ACCOUNT_ID": "id", "B2_ACCOUNT_KEY": "s3cr3t-v4lue"}},
		{"azure:container:/", ServerUnit, []string{"AZURE_ACCOUNT_NAME", "AZURE_ACCOUNT_KEY"}, map[string]string{"AZURE_ACCOUNT_NAME": "n", "AZURE_ACCOUNT_SAS": "s3cr3t-v4lue"}},
		{"gs:bucket:/", Shell, []string{"GOOGLE_PROJECT_ID", "GOOGLE_APPLICATION_CREDENTIALS"}, map[string]string{"GOOGLE_PROJECT_ID": "p", "GOOGLE_APPLICATION_CREDENTIALS": "/root/s3cr3t-v4lue.json"}},
		{"swift:container:/", AgentUnit, []string{"OS_AUTH_URL"}, map[string]string{"ST_AUTH": "https://s3cr3t-v4lue.example"}},
	} {
		clear(env)
		r := newFakeRunner()
		r.fail["backup"], r.fail["snapshots"], r.fail["restore"] = "Fatal: unable to open config file", "Fatal: unable to open config file", "Fatal: no keys"
		r.inited[c.repo] = true
		rs := &Restic{Runner: r, Unit: c.unit, Getenv: getenv}
		tg := model.BackupTarget{Name: "offsite", Repo: c.repo, Password: "pw"}
		_, berr := rs.Backup(ctx, tg, []string{"/x"}, nil)
		rerr := rs.Run(ctx, tg, []string{"snapshots"}, nil, nil)
		serr := rs.run(ctx, tg, []string{"restore", "latest", "--target", "/tmp/x"}, nil, nil)
		for what, err := range map[string]error{"backup": berr, "snapshots": rerr, "restore": serr} {
			msg := fmt.Sprint(err)
			if err == nil || !strings.HasPrefix(msg, "target offsite: its ") || !strings.Contains(msg, strings.Join(c.vars, " and ")) || !strings.Contains(msg, "Keys for a cloud repository") {
				t.Errorf("%s %s: %v", c.repo, what, err)
			}
			if c.unit != Shell && !strings.Contains(msg, "/etc/systemd/system/"+c.unit+".d/backup-keys.conf") {
				t.Errorf("%s %s names no drop-in: %v", c.repo, what, err)
			}
			if c.unit == Shell && !strings.Contains(msg, "sudo -E") {
				t.Errorf("%s %s: %v", c.repo, what, err)
			}
		}
		var ran []string
		for _, cl := range r.all() {
			ran = append(ran, cl.args[0])
		}
		for _, want := range []string{"backup", "snapshots", "restore"} {
			if !slices.Contains(ran, want) {
				t.Errorf("%s: restic did not run %s: %v", c.repo, want, ran)
			}
		}
		// With the keys there, restic's own failure, and no word of keys.
		maps.Copy(env, c.have)
		if err := rs.Run(ctx, tg, []string{"snapshots"}, nil, nil); err == nil || strings.Contains(err.Error(), "access keys") {
			t.Errorf("%s with keys: %v", c.repo, err)
		}
		if strings.Contains(fmt.Sprint(berr, rerr, serr), "s3cr3t") {
			t.Errorf("%s: a value is in the error", c.repo)
		}
	}
	for _, repo := range []string{"sftp:backup@example.com:/r", "rest:https://h/r", "/mnt/x", "rclone:remote:path"} {
		if v := MissingKeys(repo, getenv); v != nil {
			t.Errorf("%s needs %v", repo, v)
		}
	}
	clear(env)
	nokeys := NoKeysReason("offsite", "s3", SchemeKeys("s3"), AgentUnit)
	now := time.Now()
	targets := []TargetInfo{{Name: "local"}, {Name: "offsite", Offbox: true, NoKeys: nokeys}}
	ok := Result{App: "galerie", Resource: "db", Target: "local", Kind: KindBackup, OK: true, At: now}
	st := Compute("galerie/db", false, targets, []Result{ok}, now)
	if st.NoKeys != nokeys || st.State == StateFailed || st.LastError != "" {
		t.Errorf("before any run: %+v", st)
	}
	st = Compute("galerie/db", false, targets, []Result{ok, {App: "galerie", Resource: "db", Target: "offsite", Kind: KindBackup, OK: true, At: now}}, now)
	if st.NoKeys != "" {
		t.Errorf("after a backup there succeeded (an instance role): %+v", st)
	}
}
