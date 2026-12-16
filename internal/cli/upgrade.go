package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// upgradeBins are the binaries staged on the box, from the release's
// bin/linux-<arch> directory.
var upgradeBins = []string{"sheerglassd", "sheerglass-agent"}

// stageRe is the only kind of directory the upgrade stages in, and so the
// only kind it removes afterwards.
var stageRe = regexp.MustCompile(`^/[A-Za-z0-9._/-]+/sg-stage/upgrade\.[A-Za-z0-9]+$`)

// sshTargetRe keeps the ssh destination a plain [user@]host: no leading
// "-" (an ssh option) and no ":" (scp's host:path separator).
var sshTargetRe = regexp.MustCompile(`^([A-Za-z0-9_][A-Za-z0-9._-]*@)?[A-Za-z0-9][A-Za-z0-9.-]*$`)

// upgradeUnit is the transient unit the upgrade runs in on the box, so a
// lost connection does not stop it halfway (and two cannot run at once).
const upgradeUnit = "sheerglass-upgrade"

// upgrade stages this release's Linux binaries on a box over SSH and runs
// `sudo sheerglassd upgrade` there: the server first, behind its socket,
// then the agent, each health-checked and rolled back on failure.
func (c *CLI) upgrade(ctx context.Context, args []string) error {
	f := c.newFlags("upgrade", "upgrade [--to vX.Y.Z] [--yes] [--no-wait]   (ask the box to install a signed release; default: the latest)\n"+
		"       sheerglass upgrade --check [--no-wait]   (ask the box to look for new releases now; installs nothing)\n"+
		"       sheerglass upgrade --ssh <user@host> [--server-only|--agent-only] [--allow-downgrade] [--max-pause 5m] [--from <dir>]   (recovery: copy this build over SSH, as before)")
	to := f.String("to", "", "the release to install, vX.Y.Z (default: the latest the box knows)")
	yes := f.Bool("yes", false, "do not ask for confirmation")
	noWait := f.Bool("no-wait", false, "return once the box has the request")
	check := f.Bool("check", false, "ask the box to look for new releases now, and install nothing")
	target := f.String("ssh", "", "the box, as for ssh: user@host")
	from := f.String("from", "", "directory holding the Linux sheerglassd and sheerglass-agent (default: bin/linux-<arch> next to this CLI's directory)")
	serverOnly := f.Bool("server-only", false, "upgrade only sheerglassd")
	agentOnly := f.Bool("agent-only", false, "upgrade only the agent")
	allowDowngrade := f.Bool("allow-downgrade", false, "install a release older than the one running")
	maxPause := f.Duration("max-pause", 0, "with --ssh: the longest pause of the control plane for its database that is accepted (default: 2m; apps keep running)")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || (*serverOnly && *agentOnly) {
		return f.usageError()
	}
	if *check {
		if *to != "" || *yes || *target != "" || *from != "" || *serverOnly || *agentOnly || *allowDowngrade || *maxPause != 0 {
			return f.usageError()
		}
		return c.upgradeCheck(ctx, f, *noWait)
	}
	if *target == "" {
		if *serverOnly || *agentOnly || *allowDowngrade || *maxPause != 0 || *from != "" {
			return f.usageError()
		}
		return c.upgradeRequest(ctx, f, *to, *yes, *noWait)
	}
	if *to != "" || *yes || *noWait || *maxPause < 0 {
		return f.usageError()
	}
	if !sshTargetRe.MatchString(*target) {
		return fmt.Errorf("--ssh %q: want user@host", *target)
	}
	arch, err := c.sshOutput(ctx, *target, "uname -m")
	if err != nil {
		return fmt.Errorf("reach %s: %w", *target, err)
	}
	goarch, ok := map[string]string{"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[arch]
	if !ok {
		return fmt.Errorf("%s runs on %q, which has no SheerGlass build", *target, arch)
	}
	askPass, err := c.sudoMode(ctx, *target, "upgrade")
	if err != nil {
		return err
	}
	dir := *from
	if dir == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		dir = filepath.Join(filepath.Dir(exe), "..", "linux-"+goarch)
	}
	for _, b := range upgradeBins {
		if _, err := os.Stat(filepath.Join(dir, b)); err != nil {
			return fmt.Errorf("the %s build of %s: %w (build it with sh build.sh, or pass --from)", goarch, b, err)
		}
	}
	stage, err := c.sshOutput(ctx, *target, `mkdir -p "$HOME/sg-stage" && mktemp -d "$HOME/sg-stage/upgrade.XXXXXXXX"`)
	if err != nil {
		return fmt.Errorf("make a staging directory: %w", err)
	}
	if !stageRe.MatchString(stage) {
		return fmt.Errorf("unexpected staging directory %q", stage)
	}
	started, finished := false, false
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if started && !finished && (ctx.Err() != nil || c.upgradeRunning(cctx, *target)) {
			// Ctrl-C or a dropped connection: the upgrade goes on without us
			// and still reads the stage.
			fmt.Fprintf(c.Stderr, "sheerglass: the upgrade goes on on the box without this connection; "+
				"its log is upgrade.log in the newest directory of /root/sheerglass-backups (%s is left in place)\n", stage)
			return
		}
		if err := c.ssh(cctx, *target, "rm -rf -- "+stage); err != nil {
			fmt.Fprintf(c.Stderr, "sheerglass: could not remove the staging directory %s: %v\n", stage, err)
		}
	}()
	fmt.Fprintf(c.Stdout, "Copying the %s release to %s:%s\n", goarch, *target, stage)
	scpArgs := append(append([]string{"-q", "--"}, upgradeBins...), *target+":"+stage+"/")
	if err := c.Runner.Run(ctx, Cmd{Name: "scp", Args: scpArgs, Dir: dir, Stdout: c.Stdout, Stderr: c.Stderr}); err != nil {
		return fmt.Errorf("copy the binaries: %w", err)
	}
	remote := fmt.Sprintf("chmod 0755 %[1]s/sheerglassd %[1]s/sheerglass-agent && "+
		"%[2]s %[1]s/sheerglassd upgrade --stage %[1]s", stage, inUnit(sudoPrefix(askPass, "upgrade")))
	if *serverOnly {
		remote += " --server-only"
	}
	if *agentOnly {
		remote += " --agent-only"
	}
	if *allowDowngrade {
		remote += " --allow-downgrade"
	}
	if *maxPause > 0 {
		remote += " --max-pause " + maxPause.String()
	}
	started = true
	err = c.runRemote(ctx, *target, askPass, remote)
	if err == nil {
		finished = true
		return nil
	}
	qctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if ctx.Err() == nil && !c.upgradeRunning(qctx, *target) {
		finished = true
	}
	return fmt.Errorf("the upgrade on %s did not complete (its output is above): %w", *target, err)
}

// upgradeRunning reports whether the upgrade unit still runs on target, or
// may: an unreachable box counts as running, so its stage is kept.
func (c *CLI) upgradeRunning(ctx context.Context, target string) bool {
	state, err := c.sshOutput(ctx, target, "systemctl is-active "+upgradeUnit+" || true")
	if err != nil {
		return true
	}
	return state == "active" || state == "activating" || state == "deactivating"
}

// ssh runs command on target, streaming its output.
func (c *CLI) ssh(ctx context.Context, target, command string) error {
	return c.Runner.Run(ctx, Cmd{Name: "ssh", Args: []string{"--", target, command}, Stdout: c.Stdout, Stderr: c.Stderr})
}

// sshOutput runs command on target and returns its trimmed output.
func (c *CLI) sshOutput(ctx context.Context, target, command string) (string, error) {
	var out bytes.Buffer
	if err := c.Runner.Run(ctx, Cmd{Name: "ssh", Args: []string{"--", target, command}, Stdout: &out, Stderr: c.Stderr}); err != nil {
		return "", err
	}
	s := strings.TrimSpace(out.String())
	if strings.Contains(s, "\n") {
		// Banners (Tailscale's SSH check) come before the answer.
		s = s[strings.LastIndex(s, "\n")+1:]
	}
	if s == "" {
		return "", errors.New("no output")
	}
	return s, nil
}

// stdinIsTerminal reports whether r is a terminal sudo can prompt on; tests
// replace it.
var stdinIsTerminal = func(r io.Reader) bool {
	_, ok := isTerminal(r)
	return ok
}

// sudoMode reports whether sudo on target asks for a password. Passwordless
// sudo runs without a terminal; otherwise sudo asks once, on a terminal ssh
// opens for it, so this refuses when there is none.
func (c *CLI) sudoMode(ctx context.Context, target, command string) (bool, error) {
	probe, err := c.sshOutput(ctx, target, "sudo -n true 2>/dev/null && echo nopasswd || echo password")
	if err != nil {
		return false, fmt.Errorf("reach %s: %w", target, err)
	}
	askPass := probe != "nopasswd"
	if askPass && !stdinIsTerminal(c.Stdin) {
		return false, fmt.Errorf("sudo on %s asks for a password: run sheerglass %s from a terminal", target, command)
	}
	return askPass, nil
}

// sudoPrefix is sudo, prompting for a password (naming what for) when
// askPass, never prompting otherwise.
func sudoPrefix(askPass bool, what string) string {
	if askPass {
		return `sudo -p "[sudo] password for %u on %H (sheerglass ` + what + `): "`
	}
	return "sudo -n"
}

// inUnit runs what follows sudo in the upgrade's transient unit, so a lost
// connection does not stop it halfway, and two cannot run at once.
func inUnit(sudo string) string {
	return sudo + " systemd-run --unit=" + upgradeUnit + " --collect --wait --pipe --quiet"
}

// runRemote runs command on target, on a terminal when sudo asks for a
// password. Ctrl-C and a hangup then reach the box as signals to
// systemd-run's client; the unit runs on.
func (c *CLI) runRemote(ctx context.Context, target string, askPass bool, command string) error {
	if askPass {
		return c.Runner.Run(ctx, Cmd{Name: "ssh", Args: []string{"-t", "--", target, command}, Stdin: c.Stdin, Stdout: c.Stdout, Stderr: c.Stderr})
	}
	return c.ssh(ctx, target, command)
}
