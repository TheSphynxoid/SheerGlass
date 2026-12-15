package cli

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// readOnly takes the right to write in folder away until the test ends.
func readOnly(t *testing.T, folder string) {
	t.Helper()
	who, err := exec.Command("whoami").Output()
	if err != nil {
		t.Fatal(err)
	}
	user := strings.TrimSpace(string(who))
	icacls := func(args ...string) {
		if out, err := exec.Command("icacls", append([]string{folder}, args...)...).CombinedOutput(); err != nil {
			t.Errorf("icacls %v: %v %s", args, err, out)
		}
	}
	t.Cleanup(func() { icacls("/remove:d", user) })
	icacls("/deny", user+":(WD,AD,DC)")
}

// Somebody's file under the set-aside name stops the update.
func TestSelfUpdateLeavesAForeignSetAsideFile(t *testing.T) {
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	aside := asidePath(s.prog)
	if err := os.WriteFile(aside, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := s.run("self-update", "--yes"); code == 0 || !strings.Contains(s.stderr.String(), aside) || !strings.Contains(s.stderr.String(), "in the way") {
		t.Errorf("exit %d: %s", code, s.stderr)
	}
	if b, err := os.ReadFile(aside); err != nil || string(b) != "mine" {
		t.Errorf("the file is %q, %v", b, err)
	}
	if got := s.runs(t); got != "v1.2.0" {
		t.Errorf("the program is %s", got)
	}
}

// A scanner that keeps the program open all along: the update gives up and
// nothing changes.
func TestSelfUpdateWhileAFileIsHeld(t *testing.T) {
	defer func(n int) { selfSwapTries = n }(selfSwapTries)
	selfSwapTries = 2
	s := newSelf(t, "v1.2.0")
	s.rel.publish("v1.3.0", selfprog(t, "v1.3.0"))
	f, err := os.Open(s.prog) // nobody may delete or rename it meanwhile
	if err != nil {
		t.Fatal(err)
	}
	if code := s.run("self-update", "--yes"); code == 0 || !strings.Contains(s.stderr.String(), "Nothing was changed") {
		t.Errorf("exit %d: %s", code, s.stderr)
	}
	f.Close()
	if got := s.runs(t); got != "v1.2.0" {
		t.Errorf("the program is %s", got)
	}
	if code := s.run("self-update", "--yes"); code != 0 {
		t.Errorf("once it is free: exit %d: %s", code, s.stderr)
	}
}
