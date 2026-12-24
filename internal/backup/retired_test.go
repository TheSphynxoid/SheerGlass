package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// keyRunner is a restic whose repository has the keys of passwords, by id.
type keyRunner struct {
	mu    sync.Mutex
	keys  map[string]string // password -> restic key id
	calls []string
	// fail, when set, may fail a call before it runs.
	fail func(pw string, args []string) error
	// current, when set, is the id `key list` calls current, whatever the
	// password: a restic that answers wrongly.
	current string
}

func (k *keyRunner) Run(_ context.Context, c Cmd) error {
	if c.Args[0] == "version" {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	pw := c.Env["RESTIC_PASSWORD"]
	_, ok := k.keys[pw]
	k.calls = append(k.calls, strings.Join(c.Args, " "))
	if k.fail != nil {
		if err := k.fail(pw, c.Args); err != nil {
			return err
		}
	}
	if !ok {
		return errors.New("Fatal: wrong password or no key found")
	}
	switch strings.Join(c.Args[:2], " ") {
	case "key list":
		var b strings.Builder
		b.WriteString("[")
		first := true
		for p, other := range k.keys {
			if !first {
				b.WriteString(",")
			}
			first = false
			cur := p == pw
			if k.current != "" {
				cur = other == k.current
			}
			b.WriteString(`{"current":` + map[bool]string{true: "true", false: "false"}[cur] + `,"id":"` + other + `"}`)
		}
		b.WriteString("]")
		_, _ = io.WriteString(c.Stdout, b.String())
	case "key remove":
		for p, other := range k.keys {
			if other == c.Args[2] {
				if p == pw {
					return errors.New("Fatal: refusing to remove the key currently used")
				}
				delete(k.keys, p)
			}
		}
	}
	return nil
}

// A rotation of the master key retires the old recovery key, sealed with the
// new one in the state folder; the next state backup takes its restic key off
// the repository with the target's own password, and forgets it. One still in
// use (an unfinished rotation) is left; one that opens nothing more is
// forgotten. A later rotation seals what waits under its new key.
func TestRetiredRecoveryKeyTakenOff(t *testing.T) {
	ctx := context.Background()
	oldM, newM, newerM := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	oldPW, _ := SelfRecoveryPassword(oldM)
	newPW, _ := SelfRecoveryPassword(newM)
	dir := t.TempDir()
	write := func(p string, b []byte) error { return os.WriteFile(p, b, 0o600) }
	if err := RetireRecoveryKey(dir, oldM, newM, write); err != nil {
		t.Fatal(err)
	}
	if err := RetireRecoveryKey(dir, oldM, newM, write); err != nil { // again: the same file
		t.Fatal(err)
	}
	files, _ := RetiredFiles(dir)
	if len(files) != 1 {
		t.Fatalf("files %v", files)
	}
	b, _ := os.ReadFile(files[0])
	if bytes.Contains(b, []byte(oldPW)) || bytes.Contains(b, oldM) {
		t.Fatal("the retired key is in the clear")
	}
	t1 := model.BackupTarget{Name: "offsite", Repo: "sftp:b@example.com:/r", Password: "target-pw"}
	runner := &keyRunner{keys: map[string]string{"target-pw": "aaaaaaaa", oldPW: "bbbbbbbb", newPW: "cccccccc"}}
	var logged strings.Builder
	s := &Self{Restic: &Restic{Runner: runner}, Retired: dir, Logf: func(f string, a ...any) { logged.WriteString(f) }}

	// While a rotation is unfinished, the old key is still needed.
	s.Master, s.MasterNext = oldM, newM
	s.removeRetired(ctx, t1)
	if _, ok := runner.keys[oldPW]; !ok || len(runner.calls) != 0 {
		t.Fatalf("an old key still in use was taken off: %v", runner.calls)
	}
	s.Master, s.MasterNext = newM, nil
	s.removeRetired(ctx, t1)
	if _, ok := runner.keys[oldPW]; ok {
		t.Errorf("the old recovery key still opens the repository: %v", runner.calls)
	}
	if _, ok := runner.keys[newPW]; !ok || len(runner.keys) != 2 {
		t.Errorf("keys left: %v", runner.keys)
	}
	if want := []string{"key list --json", "key list --json", "key remove bbbbbbbb"}; strings.Join(runner.calls, "|") != strings.Join(want, "|") {
		t.Errorf("calls %q", runner.calls)
	}
	if files, _ := RetiredFiles(dir); len(files) != 0 {
		t.Errorf("not forgotten: %v", files)
	}
	if strings.Contains(logged.String(), oldPW) {
		t.Error("the password is in the log")
	}

	// While the repository can't be reached, nothing is forgotten.
	if err := RetireRecoveryKey(dir, oldM, newM, write); err != nil {
		t.Fatal(err)
	}
	keys := runner.keys
	runner.keys = map[string]string{}
	s.removeRetired(ctx, t1)
	if files, _ := RetiredFiles(dir); len(files) != 1 {
		t.Errorf("forgotten while the repository couldn't be reached: %v", files)
	}
	runner.keys = keys
	// One that opens nothing more is forgotten without a removal.
	runner.calls = nil
	if err := RetireRecoveryKey(dir, oldM, newM, write); err != nil {
		t.Fatal(err)
	}
	// A later rotation reseals it under its key, which alone the server has.
	if _, err := ResealRetired(dir, newM, newerM, write); err != nil {
		t.Fatal(err)
	}
	s.Master = newerM
	s.removeRetired(ctx, t1)
	if files, _ := RetiredFiles(dir); len(files) != 0 || strings.Contains(strings.Join(runner.calls, "|"), "remove") {
		t.Errorf("files %v, calls %q", files, runner.calls)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 0 {
		t.Errorf("left in the folder: %v", left)
	}
}

// exitErr is a failed run that exited with code, as *exec.ExitError does;
// ExecRunner wraps it with restic's text.
type exitErr struct {
	code int
	msg  string
}

func (e exitErr) Error() string { return e.msg }
func (e exitErr) ExitCode() int { return e.code }

// retiredFixture is a retired recovery key of oldM waiting under newM, and a
// repository with the keys of the target's password, the old and the new
// recovery key.
func retiredFixture(t *testing.T) (s *Self, runner *keyRunner, t1 model.BackupTarget, dir, oldPW string, logged *strings.Builder) {
	t.Helper()
	oldM, newM := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	oldPW, _ = SelfRecoveryPassword(oldM)
	newPW, _ := SelfRecoveryPassword(newM)
	dir = t.TempDir()
	if err := RetireRecoveryKey(dir, oldM, newM, func(p string, b []byte) error { return os.WriteFile(p, b, 0o600) }); err != nil {
		t.Fatal(err)
	}
	t1 = model.BackupTarget{Name: "offsite", Repo: "sftp:b@example.com:/r", Password: "target-pw"}
	runner = &keyRunner{keys: map[string]string{"target-pw": "aaaaaaaa", oldPW: "bbbbbbbb", newPW: "cccccccc"}}
	logged = &strings.Builder{}
	s = &Self{Restic: &Restic{Runner: runner}, Retired: dir, Master: newM,
		Logf: func(f string, a ...any) { fmt.Fprintf(logged, f+"\n", a...) }}
	return s, runner, t1, dir, oldPW, logged
}

// A retired recovery key is forgotten only when restic says that its password
// opens no key: exit code 12 (restic 0.17 and later) or restic's fixed text.
// Any other failure (the network, a lock, the backend) keeps it, and the next
// state backup tries again.
func TestRetiredKeptUnlessTheRepositorySaysWrongPassword(t *testing.T) {
	ctx := context.Background()
	s, runner, t1, dir, oldPW, logged := retiredFixture(t)
	failures := 1
	runner.fail = func(pw string, args []string) error {
		if pw == oldPW && args[0] == "key" && failures > 0 {
			failures--
			return errors.New("Fatal: unable to open config file: connection reset by peer")
		}
		return nil
	}
	s.removeRetired(ctx, t1)
	if files, _ := RetiredFiles(dir); len(files) != 1 {
		t.Fatalf("forgotten after a failure that isn't a wrong password: %v\n%s", files, logged)
	}
	if strings.Contains(logged.String(), "no longer opens") {
		t.Errorf("the log says the key is gone: %s", logged)
	}
	s.removeRetired(ctx, t1)
	if _, ok := runner.keys[oldPW]; ok {
		t.Fatalf("the next backup didn't take the key off: %v", runner.calls)
	}
	if files, _ := RetiredFiles(dir); len(files) != 0 {
		t.Errorf("not forgotten after the removal: %v", files)
	}

	// Exit code 12, whatever the text: forgotten without a removal.
	s, runner, t1, dir, oldPW, _ = retiredFixture(t)
	delete(runner.keys, oldPW)
	runner.fail = func(pw string, args []string) error {
		if pw == oldPW {
			return fmt.Errorf("restic key: %w: Fatal: something else", exitErr{12, "exit status 12"})
		}
		return nil
	}
	s.removeRetired(ctx, t1)
	if files, _ := RetiredFiles(dir); len(files) != 0 || strings.Contains(strings.Join(runner.calls, "|"), "remove") {
		t.Errorf("exit code 12: files %v, calls %q", files, runner.calls)
	}
	// Another exit code with no such text: kept.
	s, runner, t1, dir, oldPW, _ = retiredFixture(t)
	runner.fail = func(pw string, args []string) error {
		if pw == oldPW {
			return fmt.Errorf("restic key: %w: Fatal: repository is already locked", exitErr{1, "exit status 1"})
		}
		return nil
	}
	s.removeRetired(ctx, t1)
	if files, _ := RetiredFiles(dir); len(files) != 1 {
		t.Errorf("forgotten after a lock: %v", files)
	}
}

// Right before restic removes a key, the key is checked not to be the one the
// target's own password opens, whatever restic would refuse: no removal of a
// key a list called the retired one's when the target's password opens it,
// and none when the target's password is the retired recovery key's.
func TestRetiredNeverRemovesTheKeyInUse(t *testing.T) {
	ctx := context.Background()
	s, runner, t1, dir, _, logged := retiredFixture(t)
	runner.current = "aaaaaaaa" // every list says the target's key is the current one
	s.removeRetired(ctx, t1)
	if strings.Contains(strings.Join(runner.calls, "|"), "remove") {
		t.Errorf("the key in use was removed: %q", runner.calls)
	}
	if files, _ := RetiredFiles(dir); len(files) != 1 {
		t.Errorf("forgotten: %v", files)
	}
	if !strings.Contains(logged.String(), "in use") {
		t.Errorf("not said: %s", logged)
	}

	s, runner, t1, _, oldPW, _ := retiredFixture(t)
	t1.Password = oldPW
	s.removeRetired(ctx, t1)
	if strings.Contains(strings.Join(runner.calls, "|"), "remove") {
		t.Errorf("the target's own key was removed: %q", runner.calls)
	}
}

// A retired file that can't be read is said so, not called one that opens with
// neither master key.
func TestRetiredUnreadableSaidSo(t *testing.T) {
	s, _, t1, dir, _, logged := retiredFixture(t)
	files, _ := RetiredFiles(dir)
	if err := os.Remove(files[0]); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(files[0], 0o700); err != nil { // a folder: no read gives bytes
		t.Fatal(err)
	}
	s.removeRetired(context.Background(), t1)
	if strings.Contains(logged.String(), "neither master key") || !strings.Contains(logged.String(), "can't be read") {
		t.Errorf("logged: %s", logged)
	}
}

// One damaged retired file doesn't stop a rotation of the master key: it is
// set aside, said, and the others are resealed.
func TestResealSetsADamagedFileAside(t *testing.T) {
	oldM, newM, newerM := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	otherM := bytes.Repeat([]byte{4}, 32)
	dir := t.TempDir()
	write := func(p string, b []byte) error { return os.WriteFile(p, b, 0o600) }
	for _, m := range [][]byte{oldM, otherM} {
		if err := RetireRecoveryKey(dir, m, newM, write); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := RetiredFiles(dir)
	b, _ := os.ReadFile(files[0])
	b[len(b)-1] ^= 1
	if err := os.WriteFile(files[0], b, 0o600); err != nil {
		t.Fatal(err)
	}
	aside, err := ResealRetired(dir, newM, newerM, write)
	if err != nil {
		t.Fatalf("a damaged file stops the rotation: %v", err)
	}
	if len(aside) != 1 || aside[0] != filepath.Base(files[0]) {
		t.Errorf("set aside %v", aside)
	}
	left, _ := RetiredFiles(dir)
	if len(left) != 1 || left[0] != files[1] {
		t.Fatalf("left %v", left)
	}
	if _, err := os.Stat(files[0] + DamagedSuffix); err != nil {
		t.Errorf("not kept aside: %v", err)
	}
	b, _ = os.ReadFile(left[0])
	if under, err := atrest.KeyFileUnder(b); err != nil || under != mustKeyID(t, newerM) {
		t.Errorf("the other isn't under the newer key: %v", err)
	}
}

func mustKeyID(t *testing.T, m []byte) atrest.KeyID {
	t.Helper()
	k, err := atrest.MasterKey(m)
	if err != nil {
		t.Fatal(err)
	}
	return k.ID()
}
