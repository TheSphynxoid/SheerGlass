package cli

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sshRunner answers ssh and scp like a reachable amd64 box.
type sshRunner struct {
	calls  []Cmd
	stage  string
	fail   string // a call whose joined args contain this fails
	onFail func() // called when it does
	// unitState is what systemctl is-active says of the upgrade unit
	// ("" = inactive).
	unitState string
	askPass   bool // sudo on the box asks for a password
}

// When sudo asks for a password, the upgrade runs on a terminal ssh opens
// for sudo's prompt.
func TestUpgradeWithPasswordSudoUsesATerminal(t *testing.T) {
	defer func(f func(io.Reader) bool) { stdinIsTerminal = f }(stdinIsTerminal)
	stdinIsTerminal = func(io.Reader) bool { return true }
	r := &sshRunner{stage: "/home/ubuntu/sg-stage/upgrade.Ab12Cd34", askPass: true}
	c, out, dir := upgradeCLI(t, r)
	if code := c.Run(context.Background(), []string{"upgrade", "--ssh", "ubuntu@box", "--from", dir}); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	run := r.calls[len(r.calls)-2]
	args := strings.Join(run.Args, " ")
	if run.Args[0] != "-t" || !strings.Contains(args, `sudo -p "[sudo] password for %u on %H (sheerglass upgrade): " systemd-run`) || strings.Contains(args, "sudo -n systemd-run") {
		t.Fatalf("upgrade call = %v", run.Args)
	}
	if run.Stdin != c.Stdin {
		t.Fatal("the terminal's input does not reach sudo")
	}
}

func TestUpgradeWithPasswordSudoNeedsATerminal(t *testing.T) {
	defer func(f func(io.Reader) bool) { stdinIsTerminal = f }(stdinIsTerminal)
	stdinIsTerminal = func(io.Reader) bool { return false }
	r := &sshRunner{stage: "/home/ubuntu/sg-stage/upgrade.Ab12Cd34", askPass: true}
	c, out, dir := upgradeCLI(t, r)
	if code := c.Run(context.Background(), []string{"upgrade", "--ssh", "ubuntu@box", "--from", dir}); code == 0 {
		t.Fatal("exit 0")
	}
	if !strings.Contains(out.String(), "from a terminal") {
		t.Fatalf("output: %s", out)
	}
	for _, cl := range r.calls {
		if cl.Name == "scp" || strings.Contains(strings.Join(cl.Args, " "), "mktemp") {
			t.Fatalf("staged before refusing: %v", cl.Args)
		}
	}
}

// A dropped connection (ssh fails) while the upgrade still runs on the box
// keeps its stage.
func TestUpgradeDroppedConnectionKeepsTheStageOfARunningUpgrade(t *testing.T) {
	r := &sshRunner{stage: "/home/ubuntu/sg-stage/upgrade.Ab12Cd34", fail: "sheerglassd upgrade", unitState: "active"}
	c, out, dir := upgradeCLI(t, r)
	if code := c.Run(context.Background(), []string{"upgrade", "--ssh", "ubuntu@box", "--from", dir}); code == 0 {
		t.Fatal("exit 0")
	}
	for _, cl := range r.calls {
		if strings.Contains(strings.Join(cl.Args, " "), "rm -rf") {
			t.Fatalf("removed the stage of a running upgrade: %v", cl.Args)
		}
	}
	if !strings.Contains(out.String(), "goes on on the box") {
		t.Fatalf("output: %s", out)
	}
}

func (r *sshRunner) Run(_ context.Context, c Cmd) error {
	r.calls = append(r.calls, c)
	joined := c.Name + " " + strings.Join(c.Args, " ")
	if r.fail != "" && strings.Contains(joined, r.fail) {
		if r.onFail != nil {
			r.onFail()
		}
		return io.ErrUnexpectedEOF
	}
	if c.Name == "ssh" && c.Stdout != nil {
		switch {
		case strings.HasSuffix(joined, "uname -m"):
			io.WriteString(c.Stdout, "# Tailscale SSH requires an additional check.\nx86_64\n")
		case strings.Contains(joined, "mktemp"):
			io.WriteString(c.Stdout, r.stage+"\n")
		case strings.Contains(joined, "sudo -n true"):
			if r.askPass {
				io.WriteString(c.Stdout, "password\n")
			} else {
				io.WriteString(c.Stdout, "nopasswd\n")
			}
		case strings.Contains(joined, "systemctl is-active"):
			state := r.unitState
			if state == "" {
				state = "inactive"
			}
			io.WriteString(c.Stdout, state+"\n")
		}
	}
	return nil
}

func upgradeCLI(t *testing.T, r *sshRunner) (*CLI, *bytes.Buffer, string) {
	t.Helper()
	dir := t.TempDir()
	for _, b := range upgradeBins {
		if err := os.WriteFile(filepath.Join(dir, b), []byte("\x7fELF"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := &bytes.Buffer{}
	return &CLI{Stdin: strings.NewReader(""), Stdout: out, Stderr: out, Runner: r}, out, dir
}

func TestUpgradeStagesRunsAndCleansUp(t *testing.T) {
	r := &sshRunner{stage: "/home/ubuntu/sg-stage/upgrade.Ab12Cd34"}
	c, out, dir := upgradeCLI(t, r)
	if code := c.Run(context.Background(), []string{"upgrade", "--ssh", "ubuntu@box", "--from", dir, "--agent-only", "--max-pause", "5m"}); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	var got []string
	for _, cl := range r.calls {
		got = append(got, cl.Name+" "+strings.Join(cl.Args, " "))
	}
	want := []string{
		"ssh -- ubuntu@box uname -m",
		"ssh -- ubuntu@box sudo -n true 2>/dev/null && echo nopasswd || echo password",
		`ssh -- ubuntu@box mkdir -p "$HOME/sg-stage" && mktemp -d "$HOME/sg-stage/upgrade.XXXXXXXX"`,
		"scp -q -- sheerglassd sheerglass-agent ubuntu@box:" + r.stage + "/",
		"ssh -- ubuntu@box chmod 0755 " + r.stage + "/sheerglassd " + r.stage + "/sheerglass-agent && sudo -n systemd-run --unit=sheerglass-upgrade --collect --wait --pipe --quiet " +
			r.stage + "/sheerglassd upgrade --stage " + r.stage + " --agent-only --max-pause 5m0s",
		"ssh -- ubuntu@box rm -rf -- " + r.stage,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if r.calls[3].Dir != dir {
		t.Fatalf("scp ran in %q, want %q", r.calls[3].Dir, dir)
	}
}

// A lost connection (Ctrl-C) once the upgrade runs leaves it running on
// the box, with its stage.
func TestUpgradeInterruptedKeepsTheStage(t *testing.T) {
	r := &sshRunner{stage: "/home/ubuntu/sg-stage/upgrade.Ab12Cd34", fail: "sheerglassd upgrade"}
	c, out, dir := upgradeCLI(t, r)
	ctx, cancel := context.WithCancel(context.Background())
	r.onFail = cancel
	if code := c.Run(ctx, []string{"upgrade", "--ssh", "ubuntu@box", "--from", dir}); code == 0 {
		t.Fatal("exit 0")
	}
	for _, cl := range r.calls {
		if strings.Contains(strings.Join(cl.Args, " "), "rm -rf") {
			t.Fatalf("removed the stage of a running upgrade: %v", cl.Args)
		}
	}
	if !strings.Contains(out.String(), "upgrade.log") {
		t.Fatalf("output: %s", out)
	}
}

func TestUpgradeFailureStillRemovesTheStage(t *testing.T) {
	r := &sshRunner{stage: "/home/ubuntu/sg-stage/upgrade.Ab12Cd34", fail: "sheerglassd upgrade"}
	c, out, dir := upgradeCLI(t, r)
	if code := c.Run(context.Background(), []string{"upgrade", "--ssh", "ubuntu@box", "--from", dir}); code == 0 {
		t.Fatal("a failed upgrade exited 0")
	}
	if !strings.Contains(out.String(), "did not complete") {
		t.Fatalf("output: %s", out)
	}
	last := r.calls[len(r.calls)-1]
	if strings.Join(last.Args, " ") != "-- ubuntu@box rm -rf -- "+r.stage {
		t.Fatalf("last call = %v", last.Args)
	}
}

func TestUpgradeRefusesAnUnexpectedStage(t *testing.T) {
	for _, stage := range []string{"/", "/home/ubuntu", "/tmp/x; rm -rf ~", "/home/ubuntu/sg-stage/upgrade.x y"} {
		r := &sshRunner{stage: stage}
		c, out, dir := upgradeCLI(t, r)
		if code := c.Run(context.Background(), []string{"upgrade", "--ssh", "ubuntu@box", "--from", dir}); code == 0 {
			t.Fatalf("stage %q accepted", stage)
		}
		for _, cl := range r.calls {
			if strings.Contains(strings.Join(cl.Args, " "), "rm -rf") {
				t.Fatalf("stage %q: removed something: %v (%s)", stage, cl.Args, out)
			}
		}
	}
}

func TestUpgradeChecksItsInputs(t *testing.T) {
	r := &sshRunner{stage: "/home/ubuntu/sg-stage/upgrade.Ab12Cd34"}
	c, _, dir := upgradeCLI(t, r)
	for _, args := range [][]string{
		{"upgrade"},
		{"upgrade", "--ssh", "ubuntu@box", "--server-only", "--agent-only"},
		{"upgrade", "--ssh", "-oProxyCommand=evil", "--from", dir},
		{"upgrade", "--ssh", "-Fevil", "--from", dir},
		{"upgrade", "--ssh", "-q@h", "--from", dir},
		{"upgrade", "--ssh", "-v", "--from", dir},
		{"upgrade", "--ssh", "ubuntu@-Fevil", "--from", dir},
		{"upgrade", "--ssh", "ubuntu@fd7a::1", "--from", dir},
		{"upgrade", "--ssh", "ubuntu@box;id", "--from", dir},
		{"upgrade", "--ssh", "ubuntu@box", "--from", t.TempDir()}, // no binaries there
	} {
		if code := c.Run(context.Background(), args); code == 0 {
			t.Errorf("%v accepted", args)
		}
	}
}
