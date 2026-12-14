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
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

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
}

// Runner runs restic. A non-zero exit is an error carrying restic's
// message.
type Runner interface {
	Run(ctx context.Context, c Cmd) error
}

// ExecRunner runs the host restic binary at Path (DefaultResticPath when
// empty), or another host tool (rsync, for volume imports) when Path names
// it. Errors name the binary by its base name.
type ExecRunner struct {
	Path string
}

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
	cmd := exec.CommandContext(ctx, path, c.Args...)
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
	msg := strings.TrimSpace(stderr.String())
	if len(msg) > stderrTail {
		msg = "..." + msg[len(msg)-stderrTail:]
	}
	if msg == "" {
		return fmt.Errorf("%s %s: %v", name, c.Args[0], err)
	}
	return fmt.Errorf("%s %s: %v: %s", name, c.Args[0], err, msg)
}

// Restic runs restic against targets: it creates a repository on first
// use and keeps target secrets out of argv and errors.
type Restic struct {
	Runner Runner
	// DataRoot is where relative repository paths lie.
	DataRoot string

	mu    sync.Mutex
	ready map[string]bool // repositories known to exist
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

// Run runs restic args against t, creating its repository first if needed.
func (r *Restic) Run(ctx context.Context, t model.BackupTarget, args []string, stdin io.Reader, stdout io.Writer) error {
	if err := r.Ensure(ctx, t); err != nil {
		return err
	}
	return r.run(ctx, t, args, stdin, stdout)
}

func (r *Restic) run(ctx context.Context, t model.BackupTarget, args []string, stdin io.Reader, stdout io.Writer) error {
	repo, err := r.Repo(t)
	if err != nil {
		return err
	}
	err = r.Runner.Run(ctx, Cmd{Args: args, Env: map[string]string{"RESTIC_REPOSITORY": repo, "RESTIC_PASSWORD": t.Password},
		Stdin: stdin, Stdout: stdout})
	if err == nil {
		return nil
	}
	return scrub(err, t.Password, repoSecret(repo))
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

// Retain forgets the resource's snapshots outside Retention and prunes.
func (r *Restic) Retain(ctx context.Context, t model.BackupTarget, tags string) error {
	args := append([]string{"forget", "--tag", tags}, Retention...)
	return r.Run(ctx, t, append(args, "--prune"), nil, nil)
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

func scrub(err error, secrets ...string) error {
	msg := err.Error()
	for _, s := range secrets {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "[redacted]")
		}
	}
	return &scrubbed{msg: msg, err: errors.Unwrap(err)}
}
