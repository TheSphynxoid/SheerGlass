// Package backup backs up managed resources with restic and checks that the
// backups restore. The control plane plans each node's jobs into its
// assignment; the node's agent runs them (Scheduler) and reports results,
// from which the control plane computes each resource's Status. The control
// plane backs up its own state (Self).
//
// Restic gets the repository and its password only through its environment
// (RESTIC_REPOSITORY, RESTIC_PASSWORD), never argv; errors carry restic's
// and the database tools' exit text with those values scrubbed out.
package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/nofollow"
	"github.com/TheSphynxoid/sheerglass/internal/redact"
	"github.com/TheSphynxoid/sheerglass/internal/safefile"
)

// UnlockFile, in Restic.StateDir, names the repositories (by their keyed
// names, never the repositories) where a command was cut short: the next
// command on one removes stale locks first, after a restart too. Mode 0600.
const UnlockFile = "restic-unlock.json"

// The implicit default target: a repository on each node, under its data
// root, whose password the control plane generates once.
const (
	LocalTarget         = "local"
	LocalRepo           = "backups/restic"
	LocalPasswordSecret = "RESTIC_LOCAL_PASSWORD"
	// PlatformApp is the vault app of platform secrets (as ingress.PlatformApp).
	PlatformApp = "_platform"
)

// DefaultResticPath is the host restic binary SheerGlass runs; it never
// installs it.
const DefaultResticPath = "restic"

// Retention is applied after each successful backup.
var Retention = []string{"--keep-daily", "7", "--keep-weekly", "4", "--keep-monthly", "6"}

// DefaultRetryLock is how long a restic command waits for a lock another
// process holds on its repository (restic --retry-lock) before it fails.
// Several nodes and the control plane may share one repository: a backup
// waits out another's forget, prune or check, and those wait out backups.
const DefaultRetryLock = time.Hour

// MinRetryLockVersion is the first restic that has --retry-lock. Older
// ones run without it, failing at once on a lock another holds.
var MinRetryLockVersion = [2]int{0, 16}

// Tags is the restic tag list naming one resource's snapshots.
func Tags(org, app, resource string) string {
	return "org=" + org + ",app=" + app + ",resource=" + resource
}

// Cmd is one restic invocation. Args follow the binary; Env is added to the
// process environment.
type Cmd struct {
	Args   []string
	Env    map[string]string
	Stdin  io.Reader
	Stdout io.Writer
	// Volume, when set, is the directory of a volume the command reads
	// (restic backup) or, with VolumeWrite, writes (rsync of an import or a
	// restore): the app's containers write there while it runs, so it runs
	// where no link inside that directory is followed (ExecRunner,
	// nofollow).
	Volume      string
	VolumeWrite bool
}

// Runner runs restic. A non-zero exit is an error carrying restic's
// message.
type Runner interface {
	Run(ctx context.Context, c Cmd) error
}

// ExecRunner runs the host restic binary at Path (DefaultResticPath when
// empty), or another host tool (rsync, for volume imports) when Path names
// it. Errors name the binary by its base name. A command on a volume
// (Cmd.Volume) runs where no link inside the volume is followed
// (nofollow.Command); where that can't be set up it is refused, unless
// AllowSymlinkFollow.
type ExecRunner struct {
	Path string
	// AllowSymlinkFollow (agent.yaml backup_allow_symlink_follow) runs a
	// command on a volume as any other where the node can't keep it from
	// following links (a kernel older than 5.10): a container of the app
	// can then lead root's read or write to any file of the host.
	AllowSymlinkFollow bool
}

// errNoGuard is a command on a volume refused because the node can't keep
// it from following links in the volume.
func errNoGuard(name, why, dir string) error {
	return fmt.Errorf("%s: %s, so root neither reads nor writes the volume %s: a link the app puts in it could lead "+
		"root to any file of the host. Upgrade the kernel, or allow it in the node's agent.yaml with "+
		"backup_allow_symlink_follow: true, at that risk (see \"Links in a volume\" in docs/install.md)", name, why, dir)
}

// warnNoGuard says once, in the log, that commands on volumes run unguarded.
var warnNoGuard sync.Once

// StopGrace is how long a restic whose job ended has to stop by itself
// before it is killed.
const StopGrace = 30 * time.Second

// stderrTail is how much of restic's stderr an error keeps.
const stderrTail = 2048

// Run starts restic and waits for it. Stdin is copied by Run itself, so a
// cancelled ctx kills restic and returns even while stdin has nothing to
// read.
func (r ExecRunner) Run(ctx context.Context, c Cmd) error {
	path := r.Path
	if path == "" {
		path = DefaultResticPath
	}
	name := filepath.Base(path)
	if len(c.Args) == 0 {
		return fmt.Errorf("%s: no arguments", name)
	}
	if c.Volume == "" {
		return r.run(ctx, name, exec.CommandContext(ctx, path, c.Args...), c)
	}
	if c.Stdin != nil {
		return fmt.Errorf("%s: a command on a volume takes no input", name)
	}
	cmd, err := confine(ctx, c.Volume, c.VolumeWrite, path, c.Args...)
	if err == nil {
		err = r.run(ctx, name, cmd, c)
	}
	var ng *noGuard
	if !errors.Is(err, nofollow.ErrUnsupported) && !errors.As(err, &ng) {
		return err
	}
	why := nofollow.ErrUnsupported.Error()
	if ng != nil {
		why += " (" + ng.msg + ")"
	}
	if !r.AllowSymlinkFollow {
		return errNoGuard(name, why, c.Volume)
	}
	warnNoGuard.Do(func() {
		log.Printf("sheerglass-agent: WARNING: %s; backup_allow_symlink_follow is set, so backups, imports and restores read and write volumes following links", why)
	})
	c.Volume, c.VolumeWrite = "", false
	return r.run(ctx, name, exec.CommandContext(ctx, path, c.Args...), c)
}

// confine is nofollow.Command; tests replace it.
var confine = nofollow.Command

// noGuard is a confined command that never ran: the guard could not be set
// up (nofollow.Unsupported, or the namespace could not be made).
type noGuard struct{ msg string }

func (e *noGuard) Error() string { return e.msg }

// run runs cmd, restic or the tool of c, and waits for it.
func (r ExecRunner) run(ctx context.Context, name string, cmd *exec.Cmd, c Cmd) error {
	// A job that ends asks restic to stop, as Ctrl-C does: it then removes
	// its lock and ends the ssh or rclone it started. One that has not ended
	// StopGrace later is killed, and its pipes closed.
	cmd.Cancel = func() error { return interrupt(cmd.Process) }
	cmd.WaitDelay = StopGrace
	cmd.Env = os.Environ()
	keys := make([]string, 0, len(c.Env))
	for k := range c.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		cmd.Env = append(cmd.Env, k+"="+c.Env[k])
	}
	cmd.Stdout = c.Stdout
	if cmd.Stdout == nil {
		cmd.Stdout = io.Discard
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	var in io.WriteCloser
	if c.Stdin != nil {
		var err error
		if in, err = cmd.StdinPipe(); err != nil {
			return fmt.Errorf("%s %s: %w", name, c.Args[0], err)
		}
	}
	if err := cmd.Start(); err != nil {
		if c.Volume != "" {
			// The namespace could not be made: nothing ran.
			return &noGuard{msg: err.Error()}
		}
		return fmt.Errorf("%s %s: %w", name, c.Args[0], err)
	}
	if in != nil {
		go func() {
			_, _ = io.Copy(in, c.Stdin)
			in.Close()
		}()
	}
	err := cmd.Wait()
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return fmt.Errorf("%s %s: %w", name, c.Args[0], ctx.Err())
	}
	if c.Volume != "" && nofollow.Unsupported(err, stderr.Bytes()) {
		return &noGuard{msg: strings.TrimSpace(stderr.String())}
	}
	msg := strings.TrimSpace(stderr.String())
	if len(msg) > stderrTail {
		msg = "..." + msg[len(msg)-stderrTail:]
	}
	// The exit status is wrapped, for its code (wrongPassword).
	if msg == "" {
		return fmt.Errorf("%s %s: %w", name, c.Args[0], err)
	}
	return fmt.Errorf("%s %s: %w: %s", name, c.Args[0], err, msg)
}

// Restic runs restic against targets: it creates a repository on first
// use and keeps target secrets out of argv and errors.
type Restic struct {
	Runner Runner
	// DataRoot is where relative repository paths lie.
	DataRoot string
	// RetryLock is how long a command waits for a lock another holds
	// (DefaultRetryLock when 0; negative never waits). It is passed only
	// to a restic that has the flag (see Version).
	RetryLock time.Duration
	// Names names repositories in the state file (RepoNamer); nil: a key of
	// this process only.
	Names *Namer
	// Unit is what runs restic, as a failure for want of access keys names
	// it: ServerUnit, AgentUnit, or Shell for a person's command.
	Unit string
	// Getenv reads restic's environment (os.Getenv when nil); tests replace
	// it.
	Getenv func(string) string
	// Allow, when set, is asked before every restic command whether it may
	// reach the repository repo: an error refuses the command, and nothing,
	// the password least of all, is sent (the agent's: no repository inside
	// a range an app's network pins).
	Allow func(ctx context.Context, repo string) error
	// StateDir, when set (the agent's state dir), keeps the repositories
	// where a command was cut short (cut) across restarts, in UnlockFile.
	StateDir string

	namesOnce sync.Once
	mu        sync.Mutex
	ready     map[string]bool // repositories known to exist
	// cut are repositories (by keyOf) where a command runs, or one did not
	// end well (cut short, killed, failed): its lock may stay there, and the
	// next command removes the stale locks first (restic unlock). Kept in
	// UnlockFile when StateDir is set, written before each command starts;
	// read from it at the first command.
	cut       map[string]bool
	cutLoaded bool
	// running counts the commands under way on each repository (by
	// keyOf), and failed is those where one did not end well since the
	// last unlock: a mark goes once none runs and none failed.
	running map[string]int
	failed  map[string]bool
	// ephemeral: the repositories' names are of this process only (no
	// Names given), so none is kept in UnlockFile.
	ephemeral bool

	versionOnce sync.Once
	version     [2]int // major, minor; zero when unknown
}

// Version is the restic binary's major and minor version, read once with
// `restic version`; ok is false when it cannot be run or read.
func (r *Restic) Version(ctx context.Context) (v [2]int, ok bool) {
	r.versionOnce.Do(func() {
		var out bytes.Buffer
		if err := r.Runner.Run(ctx, Cmd{Args: []string{"version"}, Stdout: &out}); err != nil {
			return
		}
		r.version, _ = parseVersion(out.String())
	})
	return r.version, r.version != [2]int{}
}

// VersionWarning is what to log when restic is too old for repositories
// several nodes share (or its version cannot be read); "" when it is not.
func (r *Restic) VersionWarning(ctx context.Context) string {
	v, ok := r.Version(ctx)
	switch {
	case !ok:
		return "restic's version could not be read, so its commands run without --retry-lock: " +
			"a backup to a repository another node is pruning or checking fails at once"
	case !versionAtLeast(v, MinRetryLockVersion):
		return fmt.Sprintf("restic %d.%d has no --retry-lock: a backup to a repository another node is "+
			"pruning or checking fails at once; install restic %d.%d or later",
			v[0], v[1], MinRetryLockVersion[0], MinRetryLockVersion[1])
	}
	return ""
}

// parseVersion reads "restic 0.16.4 compiled with ..." (or a bare
// "0.16.4").
func parseVersion(s string) ([2]int, bool) {
	f := strings.Fields(s)
	if len(f) > 0 && f[0] == "restic" {
		f = f[1:]
	}
	if len(f) == 0 {
		return [2]int{}, false
	}
	parts := strings.SplitN(strings.TrimPrefix(f[0], "v"), ".", 3)
	if len(parts) < 2 {
		return [2]int{}, false
	}
	var v [2]int
	for i := range v {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return [2]int{}, false
		}
		v[i] = n
	}
	if v == [2]int{} {
		return [2]int{}, false
	}
	return v, true
}

// versionAtLeast reports whether v is min or later.
func versionAtLeast(v, min [2]int) bool {
	return v[0] > min[0] || v[0] == min[0] && v[1] >= min[1]
}

// lockArgs are the flags every command but `version` gets: --retry-lock
// when restic has it.
func (r *Restic) lockArgs(ctx context.Context) []string {
	wait := r.RetryLock
	if wait == 0 {
		wait = DefaultRetryLock
	}
	if wait < 0 {
		return nil
	}
	if v, ok := r.Version(ctx); !ok || !versionAtLeast(v, MinRetryLockVersion) {
		return nil
	}
	return []string{"--retry-lock", wait.String()}
}

// Repo is t's repository: its URL, or its path (relative paths under
// DataRoot). A relative path that leaves DataRoot ("../x") is refused,
// here on the node whatever the control plane checked.
func (r *Restic) Repo(t model.BackupTarget) (string, error) {
	if isURL(t.Repo) || filepath.IsAbs(t.Repo) || strings.HasPrefix(t.Repo, "/") {
		return t.Repo, nil
	}
	if !filepath.IsLocal(filepath.FromSlash(t.Repo)) {
		return "", fmt.Errorf("target %s: a relative repository path must stay under the data root", t.Name)
	}
	return filepath.Join(r.DataRoot, filepath.FromSlash(t.Repo)), nil
}

// osGetenv is os.Getenv.
var osGetenv = os.Getenv

// isURL reports whether repo names a restic backend ("s3:...", "sftp:...",
// "rest:https://..."), as opposed to a local path.
func isURL(repo string) bool {
	scheme, _, ok := strings.Cut(repo, ":")
	if !ok || len(scheme) < 2 { // "C:\..." is a Windows path
		return false
	}
	for _, c := range scheme {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// probeWrite reports whether this process can write in dir: it makes a file
// there and removes it. Tests replace it.
var probeWrite = func(dir string) error {
	f, err := os.CreateTemp(dir, ".sheerglass-write-")
	if err != nil {
		return err
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

// CheckWritable refuses at once a repository in a local folder that this
// process can't write: restic retries each write that fails for minutes
// before it gives up, so a backup would seem to hang. A systemd unit writes
// only the folders it names (the server its state folder), which is the usual
// cause. It probes the folder restic writes first: the repository's locks, or
// the nearest folder that is there. A repository that isn't a local folder
// passes.
func (r *Restic) CheckWritable(t model.BackupTarget) error {
	repo, err := r.Repo(t)
	if err != nil || isURL(repo) {
		return err
	}
	dir := filepath.Join(repo, "locks")
	for {
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
	if err := probeWrite(dir); err != nil {
		why := err.Error()
		var pe *os.PathError
		if errors.As(err, &pe) {
			why = pe.Err.Error()
		}
		return fmt.Errorf("target %s: this process can't write the folder %s (%s), so restic could only retry. "+
			"A systemd unit writes only the folders it names: give it this one with a drop-in (see \"Backup targets\" in docs/install.md)", t.Name, dir, why)
	}
	return nil
}

// Run runs restic args against t, creating its repository first if needed.
func (r *Restic) Run(ctx context.Context, t model.BackupTarget, args []string, stdin io.Reader, stdout io.Writer) error {
	if err := r.Ensure(ctx, t); err != nil {
		return err
	}
	return r.run(ctx, t, args, stdin, stdout)
}

// run runs restic once. A failure where the environment lacks the keys of
// the repository's backend says that first (noKeys): it is the likeliest
// cause. Restic runs all the same: it may find the keys another way.
func (r *Restic) run(ctx context.Context, t model.BackupTarget, args []string, stdin io.Reader, stdout io.Writer) error {
	return r.runOn(ctx, t, "", args, stdin, stdout)
}

// runOn is run of a command that reads the volume directory vol ("" for
// none): it runs where no link inside vol is followed (Cmd.Volume).
func (r *Restic) runOn(ctx context.Context, t model.BackupTarget, vol string, args []string, stdin io.Reader, stdout io.Writer) error {
	repo, err := r.Repo(t)
	if err != nil {
		return err
	}
	if r.Allow != nil {
		if err := r.Allow(ctx, repo); err != nil {
			return fmt.Errorf("target %s: %w", t.Name, err)
		}
	}
	env := map[string]string{"RESTIC_REPOSITORY": repo, "RESTIC_PASSWORD": t.Password}
	name := r.keyOf(t)
	r.mu.Lock()
	r.loadCut()
	stale := r.failed[name] && r.running[name] == 0
	r.mu.Unlock()
	if stale {
		// Only stale locks: restic keeps one whose process still runs.
		if err := r.Runner.Run(ctx, Cmd{Args: []string{"unlock"}, Env: env}); err == nil {
			r.mu.Lock()
			delete(r.failed, name)
			r.mu.Unlock()
		}
	}
	// Marked before it starts, in UnlockFile, and the mark taken away only
	// once it ends well (it exited by itself, which removes its lock, or
	// never started): a restic cut short or killed while it holds its lock
	// (the OOM killer, the agent or the box gone) leaves the mark, and the
	// next command on the repository removes the stale lock first.
	r.mu.Lock()
	if r.running == nil {
		r.running = map[string]int{}
	}
	r.running[name]++
	r.cut[name] = true
	r.saveCut()
	r.mu.Unlock()
	ended := func(ok bool) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.running[name]--
		if !ok {
			r.failed[name] = true
		}
		if r.running[name] > 0 {
			return
		}
		delete(r.running, name)
		if !r.failed[name] {
			delete(r.cut, name)
		}
		r.saveCut()
	}
	if extra := r.lockArgs(ctx); len(extra) > 0 {
		// Options go before a "--": what follows it is positional.
		at := slices.Index(args, "--")
		if at < 0 {
			at = len(args)
		}
		args = slices.Concat(args[:at], extra, args[at:])
	}
	err = r.Runner.Run(ctx, Cmd{Args: args, Env: env, Stdin: stdin, Stdout: stdout, Volume: vol})
	ended(err == nil || (ctx.Err() == nil && !killed(err)))
	if err == nil {
		return nil
	}
	err = scrub(err, t.Password, repoSecret(repo))
	if why := r.noKeys(t.Name, repo); why != "" {
		return &scrubbed{msg: why + " (restic: " + err.Error() + ")", err: errors.Unwrap(err)}
	}
	return err
}

// killed reports whether err is that of a process a signal ended (an
// *exec.ExitError that did not exit by itself): restic then had no time to
// remove its lock.
func killed(err error) bool {
	var st interface{ Exited() bool }
	return errors.As(err, &st) && !st.Exited()
}

// maxUnlockFile bounds what is read of UnlockFile.
const maxUnlockFile = 64 << 10

// loadCut reads UnlockFile once, under r.mu. A file that can't be read
// marks nothing: a stale lock then stays until restic's own rules take it.
func (r *Restic) loadCut() {
	if r.cutLoaded {
		return
	}
	r.cutLoaded = true
	if r.cut == nil {
		r.cut = map[string]bool{}
	}
	if r.failed == nil {
		r.failed = map[string]bool{}
	}
	if r.StateDir == "" || r.ephemeral {
		return
	}
	d, err := safefile.OpenDir(r.StateDir)
	if err != nil {
		return
	}
	defer d.Close()
	b, err := d.ReadFile(UnlockFile, maxUnlockFile)
	if err != nil {
		return
	}
	var names []string
	if json.Unmarshal(b, &names) != nil {
		return
	}
	for _, n := range names {
		r.cut[n], r.failed[n] = true, true // a command of the last run did not end well
	}
}

// saveCut writes cut to UnlockFile, under r.mu: to a new file, flushed and
// renamed over it (safefile), never through a link. One that can't be
// written keeps the marks of this process.
func (r *Restic) saveCut() {
	if r.StateDir == "" || r.ephemeral {
		return
	}
	names := make([]string, 0, len(r.cut))
	for n := range r.cut {
		names = append(names, n)
	}
	sort.Strings(names)
	b, err := json.Marshal(names)
	if err != nil || len(b) > maxUnlockFile {
		return
	}
	d, err := safefile.OpenDir(r.StateDir)
	if err != nil {
		return
	}
	defer d.Close()
	_ = d.WriteFile(UnlockFile, b, 0o600, nil)
}

// Ensure creates t's repository unless `restic cat config` finds it.
func (r *Restic) Ensure(ctx context.Context, t model.BackupTarget) error {
	repo, err := r.Repo(t)
	if err != nil {
		return err
	}
	r.mu.Lock()
	ready := r.ready[repo]
	r.mu.Unlock()
	if ready {
		return nil
	}
	if err := r.run(ctx, t, []string{"cat", "config"}, nil, io.Discard); err != nil {
		if ierr := r.run(ctx, t, []string{"init"}, nil, nil); ierr != nil {
			if r.noKeys(t.Name, repo) != "" {
				return ierr // it says why first; the read failed for the same
			}
			return fmt.Errorf("target %s: repository not readable (%v) and not created (%v)", t.Name, err, ierr)
		}
	}
	r.mu.Lock()
	if r.ready == nil {
		r.ready = map[string]bool{}
	}
	r.ready[repo] = true
	r.mu.Unlock()
	return nil
}

// Retain forgets the resource's snapshots outside Retention. It does not
// prune: a prune works over the whole repository (every snapshot of every
// resource, on every node sharing it) under an exclusive lock, so it runs
// once a week per repository (Prune), not after every backup.
func (r *Restic) Retain(ctx context.Context, t model.BackupTarget, tags string) error {
	args := append([]string{"forget", "--tag", tags}, Retention...)
	return r.Run(ctx, t, args, nil, nil)
}

// Prune removes the data no snapshot of t's repository uses any more.
func (r *Restic) Prune(ctx context.Context, t model.BackupTarget) error {
	return r.Run(ctx, t, []string{"prune"}, nil, nil)
}

// Backup runs `restic backup` with args (the paths, or --stdin and its
// file name, and the tags) and returns the bytes it added to the
// repository, read from restic's JSON summary (0 when restic printed none).
func (r *Restic) Backup(ctx context.Context, t model.BackupTarget, args []string, stdin io.Reader) (int64, error) {
	return r.backup(ctx, t, "", args, stdin)
}

// BackupVolume backs up the volume directory dir, with tags, as Backup
// does: restic reads it where no link inside it is followed (Cmd.Volume),
// so a container of the app that puts one there never leads it out.
func (r *Restic) BackupVolume(ctx context.Context, t model.BackupTarget, dir, tags string) (int64, error) {
	return r.backup(ctx, t, dir, []string{dir, "--tag", tags}, nil)
}

func (r *Restic) backup(ctx context.Context, t model.BackupTarget, vol string, args []string, stdin io.Reader) (int64, error) {
	if err := r.CheckWritable(t); err != nil {
		return 0, err
	}
	if err := r.Ensure(ctx, t); err != nil {
		return 0, err
	}
	var sum summaryWriter
	full := append([]string{"backup", "--json", "--quiet"}, args...)
	if err := r.runOn(ctx, t, vol, full, stdin, &sum); err != nil {
		return 0, err
	}
	return sum.added(), nil
}

// maxJSONLine bounds the line summaryWriter holds while it waits for its
// end; a longer line is skipped.
const maxJSONLine = 64 << 10

// summaryWriter reads `restic backup --json` output line by line and keeps
// the summary's added bytes, holding at most one line.
type summaryWriter struct {
	line                  []byte
	skipping              bool
	dataAdded, dataPacked int64
}

func (w *summaryWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		chunk := p
		if i >= 0 {
			chunk = p[:i]
		}
		if !w.skipping {
			if len(w.line)+len(chunk) > maxJSONLine {
				w.skipping, w.line = true, w.line[:0]
			} else {
				w.line = append(w.line, chunk...)
			}
		}
		if i < 0 {
			break
		}
		if !w.skipping {
			w.parse(w.line)
		}
		w.line, w.skipping = w.line[:0], false
		p = p[i+1:]
	}
	return n, nil
}

func (w *summaryWriter) parse(line []byte) {
	var m struct {
		Type            string `json:"message_type"`
		DataAdded       int64  `json:"data_added"`
		DataAddedPacked int64  `json:"data_added_packed"`
	}
	if json.Unmarshal(bytes.TrimSpace(line), &m) != nil || m.Type != "summary" {
		return
	}
	w.dataAdded, w.dataPacked = m.DataAdded, m.DataAddedPacked
}

// added is what the summary says the backup added: the packed size where
// restic reports it (0.17 and later), else the uncompressed one.
func (w *summaryWriter) added() int64 {
	if len(w.line) > 0 && !w.skipping { // a last line without its newline
		w.parse(w.line)
		w.line = w.line[:0]
	}
	if w.dataPacked > 0 {
		return w.dataPacked
	}
	return w.dataAdded
}

// Size is the repository space the resource's snapshots take.
func (r *Restic) Size(ctx context.Context, t model.BackupTarget, tags string) (int64, error) {
	var out bytes.Buffer
	if err := r.Run(ctx, t, []string{"stats", "--mode", "raw-data", "--json", "--tag", tags}, nil, &out); err != nil {
		return 0, err
	}
	if len(bytes.TrimSpace(out.Bytes())) == 0 {
		return 0, nil
	}
	var st struct {
		TotalSize int64 `json:"total_size"`
	}
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		return 0, fmt.Errorf("restic stats: unreadable output")
	}
	return st.TotalSize, nil
}

// repoSecret is the part of a repository to scrub from errors: the whole
// repository when it carries credentials (user:password@host), else "".
func repoSecret(repo string) string {
	if strings.Contains(repo, "@") {
		return repo
	}
	return ""
}

// scrubbed replaces secret values in error text.
type scrubbed struct {
	msg string
	err error
}

func (e *scrubbed) Error() string { return e.msg }
func (e *scrubbed) Unwrap() error { return e.err }

// scrub is err without any of secrets, in every form a tool may write one in
// (redact.Secrets: a password URL-encoded in a repository URL among them).
func scrub(err error, secrets ...string) error {
	return &scrubbed{msg: redact.Secrets(err.Error(), secrets...), err: errors.Unwrap(err)}
}
