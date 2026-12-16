package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/release"
)

// selfUpdater is what self-update works on; the zero value is this program
// and the releases its root keys vouch for. Tests set all of it.
type selfUpdater struct {
	releases   *release.Source
	executable func() (string, error)
	mainPath   string // the main package of a sheerglass build
	// idle, if set, ends a request to the release server on which nothing
	// has arrived for so long.
	idle time.Duration
}

// trialLimit is how long the new program may take to say its version: a
// virus scanner may look at it first.
const trialLimit = 2 * time.Minute

// askLimit is how long the program in place may take to say its version. It
// has run before.
const askLimit = 10 * time.Second

// firstSelfUpdate is the first release that knows self_update in cli.yaml.
const firstSelfUpdate = "v0.19.0"

func (c *CLI) releaseSource() release.Source {
	src := release.Source{APIURL: "https://api.github.com", Repo: release.DefaultRepo, Roots: release.DefaultRootKeys()}
	if c.self.releases != nil {
		src = *c.self.releases
	}
	if c.self.idle > 0 {
		src.HTTP = &http.Client{Transport: &idleTransport{c.clock(), c.self.idle}}
	}
	return src
}

// selfAsset is the file of a release for this computer.
func selfAsset() string {
	name := "sheerglass-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// What self-update does, or would do.
const (
	selfNone    = "none"    // the target runs already, or there is none
	selfUpdate  = "update"  // --check: it can go ahead
	selfUpdated = "updated" // it is done
	selfRefused = "refused" // it can't; Reason says why
)

// selfUpdateResult is what --json prints.
type selfUpdateResult struct {
	Running string `json:"running"`
	Target  string `json:"target,omitempty"`
	Action  string `json:"action"`
	// Older: the target is older than the running version.
	Older bool `json:"older"`
	// Reason is why it is refused: development_build, package_manager,
	// not_published, no_file, no_permission, in_the_way or still_running.
	Reason string `json:"reason,omitempty"`
	// Command updates it instead, where a package manager installed it.
	Command string `json:"command,omitempty"`
	Message string `json:"message"`

	prog string // the program's file
}

func (r selfUpdateResult) refuse(reason, format string, args ...any) selfUpdateResult {
	r.Action, r.Reason, r.Message = selfRefused, reason, fmt.Sprintf(format, args...)
	return r
}

// selfUpdateCmd replaces this program with a signed release of it.
func (c *CLI) selfUpdateCmd(ctx context.Context, args []string) error {
	f := c.newFlags("self-update", "self-update [--check] [--to vX.Y.Z] [--yes] [--json]   (update sheerglass on this computer to a signed release; default: the newest)")
	check := f.Bool("check", false, "say what would happen, and change nothing")
	to := f.String("to", "", "the release to install, vX.Y.Z; it may be older than this one")
	yes := f.Bool("yes", false, "do not ask for confirmation")
	asJSON := f.Bool("json", false, "print JSON")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *check && *yes || *to != "" && !release.ValidVersion(*to) {
		return f.usageError()
	}
	if *asJSON && !*check && !*yes {
		return usageErr{"with --json, pass --yes or --check: nothing can be asked"}
	}
	plan, err := c.planSelfUpdate(ctx, *to)
	if err != nil {
		return whyEnded(ctx, err)
	}
	if note := c.serverNote(f, plan.Target); note != "" && plan.Action == selfUpdate {
		plan.Message += "\n" + note
	}
	if plan.Action == selfRefused && !*check {
		return errors.New(plan.Message)
	}
	if *asJSON && (*check || plan.Action == selfNone) {
		return printJSON(c.Stdout, plan)
	}
	if !*asJSON {
		fmt.Fprintln(c.Stdout, plan.Message)
	}
	if plan.Action != selfUpdate {
		return nil
	}
	if *check {
		command := "sheerglass self-update"
		if *to != "" {
			command += " --to " + *to
		}
		fmt.Fprintf(c.Stdout, "Nothing was changed. To update: %s\n", command)
		return nil
	}
	if !*yes {
		question := "Update?"
		if plan.Older {
			question = fmt.Sprintf("%s is older than %s. Install the older one?", plan.Target, plan.Running)
		}
		if ok, err := c.askYes(question, "pass --yes to update without being asked"); err != nil {
			return err
		} else if !ok {
			return errors.New("not updated")
		}
	}
	if err := c.installSelf(ctx, plan); err != nil {
		return err
	}
	plan.Action, plan.Message = selfUpdated, "sheerglass is now "+plan.Target
	if *asJSON {
		return printJSON(c.Stdout, plan)
	}
	fmt.Fprintln(c.Stdout, plan.Message)
	return nil
}

// askYes asks a yes or no question on the terminal. Without one it fails
// with what to do instead.
func (c *CLI) askYes(question, instead string) (bool, error) {
	if !stdinIsTerminal(c.Stdin) {
		return false, errors.New(instead)
	}
	fmt.Fprintf(c.Stdout, "%s [y/N] ", question)
	// Byte by byte: what follows the line is the next question's.
	var line []byte
	for b := make([]byte, 1); len(line) < 64; {
		n, err := c.Stdin.Read(b)
		if n == 1 && b[0] != '\n' {
			line = append(line, b[0])
		}
		if n == 1 && b[0] == '\n' || err != nil {
			break
		}
	}
	a := strings.ToLower(strings.TrimSpace(string(line)))
	return a == "y" || a == "yes", nil
}

// planSelfUpdate finds out what an update to version to ("": the newest)
// would do. It changes nothing.
func (c *CLI) planSelfUpdate(ctx context.Context, to string) (selfUpdateResult, error) {
	running := c.version()
	r := selfUpdateResult{Running: running, Action: selfUpdate}
	prog, err := c.program()
	if err != nil {
		return r, err
	}
	r.prog = prog
	if name, command := c.manager(prog); command != "" {
		r.Command = command
		return r.refuse("package_manager", "this sheerglass was installed with %s, which updates it: %s. If you put it there yourself, move it to another folder first", name, command), nil
	}
	dev := !release.ValidVersion(running)
	if dev && to == "" {
		return r.refuse("development_build", "this is a development build (%s). To replace it with a release, name one: sheerglass self-update --to vX.Y.Z", running), nil
	}
	src := c.releaseSource()
	r.Target = to
	if to == "" {
		// The list isn't signed: at worst it hides a newer release. Which
		// release the files are from is checked with their signatures.
		if r.Target, err = src.Latest(ctx); err != nil {
			return r, fmt.Errorf("can't look up the newest release: %w", err)
		}
	}
	if !dev {
		switch cmp := semver.Compare(r.Target, running); {
		case cmp == 0 && to != "":
			r.Action, r.Message = selfNone, "sheerglass is already "+running
			return r, nil
		case cmp == 0:
			r.Action, r.Message = selfNone, "sheerglass "+running+" is the newest release"
			return r, nil
		case cmp < 0 && to == "":
			r.Action, r.Message = selfNone, fmt.Sprintf("sheerglass %s is newer than the newest release (%s)", running, r.Target)
			return r, nil
		case cmp < 0:
			r.Older = true
		}
	}
	has, err := src.HasAsset(ctx, r.Target, selfAsset())
	if errors.Is(err, release.ErrNoRelease) {
		return r.refuse("not_published", "%s is not a published release. The releases: https://github.com/%s/releases", r.Target, release.DefaultRepo), nil
	}
	if err != nil {
		return r, fmt.Errorf("can't look up release %s: %w", r.Target, err)
	}
	if !has {
		return r.refuse("no_file", "release %s has no file for this computer (%s-%s)", r.Target, runtime.GOOS, runtime.GOARCH), nil
	}
	if mayReplace(prog) != nil {
		return r.refuse("no_permission", "%s", noRightText(prog, r.Target)), nil
	}
	if runtime.GOOS == "windows" {
		if o := c.asideObstacle(asidePath(prog)); o != nil {
			return r.refuse(o.reason, "%s", o.text), nil
		}
	}
	var o *obstacle
	if err := lookStage(filepath.Join(filepath.Dir(prog), stageName)); errors.As(err, &o) {
		return r.refuse(o.reason, "%s", o.text), nil
	}
	r.Message = fmt.Sprintf("sheerglass %s -> %s", running, r.Target)
	if r.Older {
		r.Message += " (older)"
		if path, err := c.configPath(); err == nil && semver.Compare(r.Target, firstSelfUpdate) < 0 {
			if cfg, err := loadConfig(path); err == nil && cfg.SelfUpdate != "" {
				r.Message += fmt.Sprintf("\nRemove the line self_update from cli.yaml first: %s does not know it, and most of its commands would stop at it", r.Target)
			}
		}
	}
	return r, nil
}

// noRightText says how to go on where the person may not write.
func noRightText(prog, version string) string {
	return fmt.Sprintf("you have no right to change files in %s. Install sheerglass %s there the way you installed it before, "+
		"or download %s to a folder of your own from https://github.com/%s/releases/tag/%s",
		filepath.Dir(prog), version, selfAsset(), release.DefaultRepo, version)
}

// installSelf downloads the plan's release, checks it and puts it in place.
// Until the last step the running program is untouched.
func (c *CLI) installSelf(ctx context.Context, plan selfUpdateResult) error {
	err := c.swapSelf(ctx, plan)
	var lost *strandedError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &lost):
		return fmt.Errorf("sheerglass was not updated: %w. Its file could not get its name back and is now %s. "+
			"Start that file once: it puts itself back", err, lost.aside)
	case errors.Is(err, errUpdateRunning):
		return err
	}
	return fmt.Errorf("sheerglass was not updated: %w. Nothing was changed", whyEnded(ctx, err))
}

func (c *CLI) swapSelf(ctx context.Context, plan selfUpdateResult) error {
	prog := plan.prog
	st, err := openStage(ctx, c.clock(), filepath.Dir(prog))
	if err != nil {
		if noRight(err) {
			return errors.New(noRightText(prog, plan.Target))
		}
		return err
	}
	defer st.close()
	// The plan was made before the lock was held, for the version of this
	// process. Another update may have been faster.
	switch have, err := programVersion(ctx, c.clock(), prog, askLimit); {
	case err != nil:
		return fmt.Errorf("the program in place does not say its version: %w", err)
	case have == plan.Target:
		return nil
	case have != plan.Running:
		return fmt.Errorf("the program in place is %s now, no longer %s: it was updated meanwhile. "+
			"Run sheerglass self-update again if you want another version", have, plan.Running)
	}
	if runtime.GOOS == "windows" {
		if err := c.clearAside(asidePath(prog)); err != nil {
			return err
		}
	}
	fi, err := os.Stat(prog)
	if err != nil {
		return err
	}
	asset := selfAsset()
	if _, err := c.releaseSource().Fetch(ctx, plan.Target, []string{asset}, st.files); err != nil {
		return err
	}
	// Until it is put in place, the new file is in a folder that only this
	// user may use: what was checked is what is installed.
	next := filepath.Join(st.files, asset)
	if err := c.swapOps().try(func() error { return syncFile(next) }); err != nil {
		return fmt.Errorf("the new file could not be written to the disk: %w", err)
	}
	if err := os.Chmod(next, 0o700); err != nil {
		return err
	}
	if got, err := programVersion(ctx, c.clock(), next, trialLimit); err != nil {
		return fmt.Errorf("the new program does not run on this computer: %w", err)
	} else if got != plan.Target {
		return fmt.Errorf("the new program does not say that it is %s", plan.Target)
	}
	if err := dressLike(next, prog, fi.Mode().Perm()); err != nil {
		return fmt.Errorf("the new file could not get the old one's rights: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	err = c.replaceProgram(next, prog)
	if err != nil && runtime.GOOS != "windows" && noRight(err) { // there it may be a scanner's doing
		return errors.New(noRightText(prog, plan.Target))
	}
	return err
}

// swapOps are the real file operations, waiting on the CLI's clock.
func (c *CLI) swapOps() swapOps {
	o := realSwap
	o.wait = func() { _ = c.clock().Sleep(context.Background(), selfSwapWait) }
	return o
}

func syncFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// programVersion starts the program once and returns the version it says.
func programVersion(ctx context.Context, clk clock.Clock, path string, limit time.Duration) (string, error) {
	ctx, cancel := withLimit(ctx, clk, limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version")
	cmd.WaitDelay = 5 * time.Second
	cmd.SysProcAttr = ownGroup()
	out, err := cmd.Output()
	if err != nil {
		return "", whyEnded(ctx, err)
	}
	v := strings.TrimSpace(string(out))
	if len(v) > 64 || strings.ContainsFunc(v, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", errors.New("what it says is no version")
	}
	return v, nil
}

var (
	errStopped = errors.New("you stopped it")
	errTooLong = errors.New("it took too long")
)

// whyEnded is err, or the reason that ctx ended, which is what led to err.
func whyEnded(ctx context.Context, err error) error {
	switch {
	case ctx.Err() == nil:
		return err
	case context.Cause(ctx) == errTooLong:
		return errTooLong
	}
	return errStopped
}

// withLimit is context.WithTimeout on clk, with the cause errTooLong.
func withLimit(ctx context.Context, clk clock.Clock, d time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	t := clk.NewTimer(d)
	go func() {
		defer t.Stop()
		select {
		case <-t.C():
			cancel(errTooLong)
		case <-ctx.Done():
		}
	}()
	return ctx, func() { cancel(nil) }
}

// manager is the package manager that installed prog, and its command to
// update it; "" if there is none. The path as it was started counts too: a
// link may stand in a manager's folder.
func (c *CLI) manager(prog string) (name, command string) {
	if name, command = managedBy(prog, os.Getenv); command != "" {
		return name, command
	}
	if leftByScoop(filepath.Dir(prog)) {
		return "Scoop", "scoop update sheerglass"
	}
	get := c.self.executable
	if get == nil {
		get = os.Executable
	}
	if path, err := get(); err == nil {
		return managedBy(path, os.Getenv)
	}
	return "", ""
}

// leftByScoop reports whether Scoop installed what is in the folder: it
// leaves two files there, wherever the person put Scoop's own folder.
func leftByScoop(dir string) bool {
	for _, name := range []string{"manifest.json", "install.json"} {
		if fi, err := os.Lstat(filepath.Join(dir, name)); err != nil || !fi.Mode().IsRegular() {
			return false
		}
	}
	return true
}

var (
	wingetRe = regexp.MustCompile(`(?i)/winget/(?:packages/([^/]+)|links)/`)
	scoopRe  = regexp.MustCompile(`(?i)/scoop/(?:apps/([^/]+)|shims)/`)
	chocoRe  = regexp.MustCompile(`(?i)/chocolatey/(?:lib/([^/]+)|bin)/`)
	brewRe   = regexp.MustCompile(`/(Cellar|Caskroom)/([^/]+)/`)
	// A name from a folder is printed in a command: plain ones only.
	packageRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.@+-]*$`)
)

// managedBy tells by its folder which package manager a file belongs to.
func managedBy(path string, getenv func(string) string) (name, command string) {
	slash := func(p string) string { return strings.ReplaceAll(p, `\`, "/") }
	path = slash(path)
	pkg := func(folder string) string {
		if packageRe.MatchString(folder) {
			return folder
		}
		return "sheerglass"
	}
	// in finds the package in a manager's folder that a variable names.
	in := func(variable, sub string) string {
		root := strings.TrimRight(slash(getenv(variable)), "/")
		if root == "" {
			return ""
		}
		root += "/" + sub + "/"
		if len(path) <= len(root) || !strings.EqualFold(path[:len(root)], root) {
			return ""
		}
		folder, _, ok := strings.Cut(path[len(root):], "/")
		if !ok {
			return ""
		}
		return pkg(folder)
	}
	scoop := func(app string, global bool) (string, string) {
		if global {
			return "Scoop", "scoop update --global " + app
		}
		return "Scoop", "scoop update " + app
	}
	if m := wingetRe.FindStringSubmatch(path); m != nil {
		id, _, _ := strings.Cut(m[1], "_") // <id>_<source>
		if packageRe.MatchString(id) {
			return "winget", "winget upgrade --id " + id + " --exact"
		}
		return "winget", "winget upgrade sheerglass"
	}
	if m := scoopRe.FindStringSubmatch(path); m != nil {
		return scoop(pkg(m[1]), strings.Contains(strings.ToLower(path), "/programdata/scoop/"))
	}
	if app := in("SCOOP", "apps"); app != "" {
		return scoop(app, false)
	}
	if app := in("SCOOP_GLOBAL", "apps"); app != "" {
		return scoop(app, true)
	}
	if m := chocoRe.FindStringSubmatch(path); m != nil {
		return "Chocolatey", "choco upgrade " + pkg(m[1])
	}
	if app := in("ChocolateyInstall", "lib"); app != "" {
		return "Chocolatey", "choco upgrade " + app
	}
	if m := brewRe.FindStringSubmatch(path); m != nil {
		if m[1] == "Caskroom" {
			return "Homebrew", "brew upgrade --cask " + pkg(m[2])
		}
		return "Homebrew", "brew upgrade " + pkg(m[2])
	}
	return "", ""
}

var errIdle = errors.New("the release server does not answer")

// idleTransport ends a request on which nothing arrives for d.
type idleTransport struct {
	clk clock.Clock
	d   time.Duration
}

func (t *idleTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(r.Context())
	timer := t.clk.NewTimer(t.d)
	go func() {
		defer timer.Stop()
		select {
		case <-timer.C():
			cancel(errIdle)
		case <-ctx.Done():
		}
	}()
	resp, err := http.DefaultTransport.RoundTrip(r.WithContext(ctx))
	if err != nil {
		if context.Cause(ctx) == errIdle {
			err = errIdle
		}
		cancel(nil)
		return nil, err
	}
	timer.Reset(t.d)
	resp.Body = &idleBody{resp.Body, ctx, func() { timer.Reset(t.d) }, func() { cancel(nil) }}
	return resp, nil
}

type idleBody struct {
	io.ReadCloser
	ctx         context.Context
	alive, done func()
}

func (b *idleBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.alive()
	}
	if err != nil && err != io.EOF && context.Cause(b.ctx) == errIdle {
		err = errIdle
	}
	return n, err
}

func (b *idleBody) Close() error {
	b.done()
	return b.ReadCloser.Close()
}
