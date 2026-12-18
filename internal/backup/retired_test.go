package backup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// keyRunner is a restic whose repository has the keys of passwords, by id.
type keyRunner struct {
	mu    sync.Mutex
	keys  map[string]string // password -> restic key id
	calls []string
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
			b.WriteString(`{"current":` + map[bool]string{true: "true", false: "false"}[p == pw] + `,"id":"` + other + `"}`)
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
	if want := []string{"key list --json", "key remove bbbbbbbb"}; strings.Join(runner.calls, "|") != strings.Join(want, "|") {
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
	if err := ResealRetired(dir, newM, newerM, write); err != nil {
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
