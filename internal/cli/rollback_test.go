package cli

import (
	"context"
	"io"
	"strings"
	"testing"
)

func remoteCalls(r *sshRunner) []string {
	var out []string
	for _, cl := range r.calls {
		out = append(out, cl.Name+" "+strings.Join(cl.Args, " "))
	}
	return out
}

func TestRollbackWithYesRunsInTheUpgradeUnit(t *testing.T) {
	r := &sshRunner{}
	c, out, _ := upgradeCLI(t, r)
	if code := c.Run(context.Background(), []string{"rollback", "--ssh", "ubuntu@box", "--backup", "20261203T150241Z", "--yes"}); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	got := remoteCalls(r)
	want := "ssh -- ubuntu@box sudo -n systemd-run --unit=sheerglass-upgrade --collect --wait --pipe --quiet " +
		"/usr/local/bin/sheerglassd rollback --backup /root/sheerglass-backups/20261203T150241Z --yes"
	if len(got) != 2 || got[1] != want {
		t.Fatalf("calls:\n%s", strings.Join(got, "\n"))
	}
}

// Without --yes it shows the plan (nothing changes), asks, and rolls back
// only on yes.
func TestRollbackAsksFirst(t *testing.T) {
	defer func(f func(io.Reader) bool) { stdinIsTerminal = f }(stdinIsTerminal)
	stdinIsTerminal = func(io.Reader) bool { return true }
	for answer, rolled := range map[string]bool{"y\n": true, "\n": false, "no\n": false} {
		r := &sshRunner{}
		c, out, _ := upgradeCLI(t, r)
		c.Stdin = strings.NewReader(answer)
		code := c.Run(context.Background(), []string{"rollback", "--ssh", "ubuntu@box"})
		got := remoteCalls(r)
		if got[1] != "ssh -- ubuntu@box sudo -n /usr/local/bin/sheerglassd rollback" {
			t.Fatalf("plan call = %s", got[1])
		}
		did := len(got) == 3 && strings.HasSuffix(got[2], "sheerglassd rollback --yes")
		if did != rolled || (code == 0) != rolled {
			t.Fatalf("answer %q: exit %d, calls %v (%s)", answer, code, got, out)
		}
	}
}

func TestRollbackChecksItsInputs(t *testing.T) {
	r := &sshRunner{}
	c, _, _ := upgradeCLI(t, r)
	for _, args := range [][]string{
		{"rollback"},
		{"rollback", "--ssh", "-Fevil"},
		{"rollback", "--ssh", "ubuntu@box", "--backup", "../../etc"},
		{"rollback", "--ssh", "ubuntu@box", "--backup", "20261203T150241Z; rm -rf /"},
	} {
		if code := c.Run(context.Background(), args); code == 0 {
			t.Errorf("%v accepted", args)
		}
	}
	if len(r.calls) != 0 {
		t.Fatalf("ran %v", remoteCalls(r))
	}
}

// --accept-open goes on to the box, in the plan and in the rollback: the box
// refuses without it what would open a service a list closes now.
func TestRollbackPassesAcceptOpen(t *testing.T) {
	r := &sshRunner{}
	c, out, _ := upgradeCLI(t, r)
	if code := c.Run(context.Background(), []string{"rollback", "--ssh", "ubuntu@box", "--accept-open", "--yes"}); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	got := remoteCalls(r)
	if len(got) != 2 || !strings.HasSuffix(got[1], "/usr/local/bin/sheerglassd rollback --accept-open --yes") {
		t.Fatalf("calls:\n%s", strings.Join(got, "\n"))
	}
}
