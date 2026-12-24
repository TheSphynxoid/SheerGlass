package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/masterkey"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/startup"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// tpmCreds is a made-up systemd-creds: its "TPM" masks the bytes.
type tpmCreds struct {
	version  int
	noTPM    bool // encrypting fails, and has-tpm2 says no
	noLibs   bool // a TPM, but systemd lacks the tpm2-tss libraries: encrypting fails
	breaks   bool // it encrypts, and then can't open (systemd 252)
	otherKey bool // it opens to other bytes
	replaced bool // the TPM was replaced: nothing opens
}

func (c *tpmCreds) Version(context.Context) (int, error) { return c.version, nil }
func (c *tpmCreds) Encrypt(_ context.Context, _ string, plain []byte, out string) error {
	if c.noTPM || c.noLibs {
		return errors.New("Failed to create TPM2 context: Operation not supported")
	}
	return os.WriteFile(out, append([]byte("tpm:"), xorKey(plain)...), 0o600)
}
func (c *tpmCreds) Decrypt(_ context.Context, _ string, path string) ([]byte, error) {
	if c.breaks || c.replaced {
		return nil, errors.New("failed to unseal")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k := xorKey(bytes.TrimPrefix(b, []byte("tpm:")))
	if c.otherKey {
		k[0] ^= 1
	}
	return k, nil
}
func (c *tpmCreds) HasTPM(context.Context) masterkey.TPMSupport {
	switch {
	case c.noTPM:
		return masterkey.TPMSupport{Lacks: []string{"firmware", "driver", "system", "subsystem"}}
	case c.noLibs:
		return masterkey.TPMSupport{Lacks: []string{"libraries"}}
	}
	return masterkey.TPMSupport{OK: true}
}

func xorKey(b []byte) []byte {
	out := bytes.Clone(b)
	for i := range out {
		out[i] ^= 0xa5
	}
	return out
}

// bindBox is a box whose server, when systemd starts it, gets the credential
// as systemd would give it, and says so as the real one does.
type bindBox struct {
	*box
	state  string
	master []byte
	creds  *tpmCreds
	sd     *startSystemd
}

// startSystemd is systemctl whose restart starts the server as systemd would.
type startSystemd struct {
	b       *bindBox
	ignores bool // systemd ignores the drop-in (older than 250)
	calls   []string
}

func (s *startSystemd) Systemctl(_ context.Context, args ...string) error {
	s.calls = append(s.calls, strings.Join(args, " "))
	if args[0] == "restart" || args[0] == "try-restart" {
		s.b.start(s.ignores)
	}
	return nil
}

// start is a start of the server: with the credential if the drop-in is
// there; it records where its key came from and that it is ready, or that it
// failed.
func (b *bindBox) start(ignores bool) error {
	env := masterkey.Env{Creds: b.creds}
	if _, err := os.Stat(masterkey.DropIn()); err == nil && !ignores {
		dir, err := os.MkdirTemp("", "creds-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		k, err := b.creds.Decrypt(context.Background(), masterkey.CredName, masterkey.CredPath)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, masterkey.CredName), k, 0o400); err != nil {
			return err
		}
		env.CredentialsDir = dir
	}
	k, err := env.Load(b.state)
	if err == nil {
		err = store.CheckKey(context.Background(), filepath.Join(b.state, stateDB), store.Options{Master: k.Current})
	}
	now := time.Now()
	if err != nil {
		return startup.Write(b.state, startup.Progress{Version: "dev", Phase: startup.Failed, UpdatedAt: now})
	}
	if err := masterkey.WriteSource(b.state, k.From, now); err != nil {
		return err
	}
	return startup.Write(b.state, startup.Progress{Version: "dev", Phase: startup.Ready, UpdatedAt: now})
}

func newBindBox(t *testing.T) *bindBox {
	t.Helper()
	b := &bindBox{box: newBox(t), creds: &tpmCreds{version: 257}}
	b.state = filepath.Join(b.dir, "state")
	var err error
	if b.master, err = secrets.ReadMasterKey(filepath.Join(b.state, masterKeyFile)); err != nil {
		t.Fatal(err)
	}
	b.sd = &startSystemd{b: b}
	b.replace(t, true)
	return b
}

// replace puts the made-up TPM, systemd and folders in bind-key's way.
func (b *bindBox) replace(t *testing.T, root bool) {
	etc := filepath.Join(b.dir, "etc")
	oldEnv, oldSD, oldIn, oldOut, oldCred, oldDrop, oldAt, oldWait := keyEnv, rotateSystemd, stdin, promptOut, masterkey.CredPath, masterkey.DropInDir, bindAt, bindWait
	t.Cleanup(func() {
		keyEnv, rotateSystemd, stdin, promptOut, masterkey.CredPath, masterkey.DropInDir, bindAt, bindWait = oldEnv, oldSD, oldIn, oldOut, oldCred, oldDrop, oldAt, oldWait
	})
	keyEnv = func() masterkey.Env { return masterkey.Env{Root: root, Creds: b.creds} }
	rotateSystemd, promptOut, bindWait = b.sd, io.Discard, 0
	masterkey.CredPath, masterkey.DropInDir = filepath.Join(etc, "master.cred"), filepath.Join(etc, "systemd", "sheerglassd.service.d")
}

func (b *bindBox) bind(args ...string) (string, error) {
	var out bytes.Buffer
	err := run(append([]string{"bind-key", "-config", b.cfg, "-backups", filepath.Join(b.dir, "backups")}, args...), &out)
	return out.String(), err
}

func (b *bindBox) typed(key []byte) { stdin = strings.NewReader(secrets.RecoveryKey(key) + "\n") }

// unchanged checks that a refused bind-key left the box as it was.
func (b *bindBox) unchanged(t *testing.T) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(b.state, masterKeyFile))
	if err != nil || !bytes.Equal(got, b.master) {
		t.Errorf("master.key changed: %v", err)
	}
	for _, p := range []string{masterkey.CredPath, masterkey.CredPath + ".new", masterkey.DropIn(), filepath.Join(b.state, masterkey.BoundFile)} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s is left", p)
		}
	}
}

// bound checks a box whose key is bound.
func (b *bindBox) bound(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(b.state, masterKeyFile)); !os.IsNotExist(err) {
		t.Errorf("master.key is still there: %v", err)
	}
	for _, p := range []string{masterkey.CredPath, masterkey.DropIn(), filepath.Join(b.state, masterkey.BoundFile)} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s is missing: %v", p, err)
		}
	}
	if s, err := masterkey.ReadSource(b.state); err != nil || s.From != masterkey.FromTPM {
		t.Errorf("the server's key came from %+v, %v", s, err)
	}
	if c, _ := os.ReadFile(masterkey.CredPath); bytes.Contains(c, b.master) {
		t.Error("the credential holds the key as it is")
	}
}

func TestBindAndUndo(t *testing.T) {
	b := newBindBox(t)
	b.typed(b.master)
	said, err := b.bind()
	if err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	if !strings.Contains(said, "only way back") || !strings.Contains(said, "bind-key --undo") {
		t.Errorf("it didn't say what the recovery key is for:\n%s", said)
	}
	b.bound(t)
	if n := countAudit(t, b.state, b.master, "keys.master_bound"); n != 1 {
		t.Errorf("keys.master_bound %d times", n)
	}
	if c, _ := os.ReadFile(masterkey.DropIn()); !strings.Contains(string(c), "LoadCredentialEncrypted=master.key:"+masterkey.CredPath) || strings.Contains(string(c), "pcr") {
		t.Errorf("drop-in:\n%s", c)
	}
	b.typed(b.master)
	if _, err := b.bind(); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("a second bind: %v", err)
	}
	// The TPM is replaced: only the recovery key opens anything.
	b.creds.replaced = true
	b.typed(bytes.Repeat([]byte{9}, 32))
	if _, err := b.bind("--undo"); err == nil || !strings.Contains(err.Error(), "Nothing was changed") {
		t.Errorf("undo with a wrong key: %v", err)
	}
	b.typed(b.master)
	if said, err := b.bind("--undo"); err != nil {
		t.Fatalf("undo: %v\n%s", err, said)
	}
	b.unchanged(t)
	if s, err := masterkey.ReadSource(b.state); err != nil || s.From != masterkey.FromFile {
		t.Errorf("after undo the server's key came from %+v, %v", s, err)
	}
	if n := countAudit(t, b.state, b.master, "keys.master_unbound"); n != 1 {
		t.Errorf("keys.master_unbound %d times", n)
	}
}

// Without the right recovery key typed in, nothing changes.
func TestBindNeedsTheRecoveryKey(t *testing.T) {
	b := newBindBox(t)
	for _, typed := range []string{secrets.RecoveryKey(bytes.Repeat([]byte{9}, 32)) + "\n", "not a key\n", ""} {
		stdin = strings.NewReader(typed)
		if _, err := b.bind(); err == nil || !strings.Contains(err.Error(), "Nothing was changed") {
			t.Errorf("%q: %v", typed, err)
		} else if strings.Contains(err.Error(), secrets.RecoveryKey(b.master)) {
			t.Error("the recovery key is in the error")
		}
		b.unchanged(t)
	}
}

// No TPM, a systemd older than 250, or not root: each its own sentence, and
// nothing changed.
func TestBindRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(*bindBox, *testing.T)
		want string
	}{
		"no TPM": {func(b *bindBox, _ *testing.T) { b.creds.noTPM = true }, "no TPM"},
		"no tpm2-tss libraries": {func(b *bindBox, _ *testing.T) { b.creds.noLibs = true },
			"apt install libtss2-rc0t64"},
		"systemd 249": {func(b *bindBox, _ *testing.T) { b.creds.version = 249 }, "systemd 249 ignores LoadCredentialEncrypted="},
		"not root":    {func(b *bindBox, t *testing.T) { b.replace(t, false) }, "run it as root"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBindBox(t)
			c.set(b, t)
			b.typed(b.master)
			if _, err := b.bind(); err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "Nothing was changed") {
				t.Errorf("err = %v", err)
			}
			b.unchanged(t)
		})
	}
}

// A systemd that encrypts and then can't open the result (252 without PCRs),
// or opens it to other bytes, is refused: the version and what to do are
// named, and nothing is left.
func TestBindOpensWhatItEncrypted(t *testing.T) {
	for name, set := range map[string]func(*tpmCreds){
		"can't open":  func(c *tpmCreds) { c.breaks, c.version = true, 252 },
		"other bytes": func(c *tpmCreds) { c.otherKey, c.version = true, 252 },
	} {
		t.Run(name, func(t *testing.T) {
			b := newBindBox(t)
			set(b.creds)
			b.typed(b.master)
			_, err := b.bind()
			if err == nil || !strings.Contains(err.Error(), "systemd 252") || !strings.Contains(err.Error(), "255") {
				t.Errorf("err = %v", err)
			}
			b.unchanged(t)
			if len(b.sd.calls) != 0 {
				t.Errorf("systemctl %q", b.sd.calls)
			}
		})
	}
}

// A systemd that ignores the drop-in starts the server with the file: bind-key
// sees it, takes everything away, and the box runs as before.
func TestBindTakesItBackWhenTheServerHasNoCredential(t *testing.T) {
	b := newBindBox(t)
	b.sd.ignores = true
	b.typed(b.master)
	if _, err := b.bind(); err == nil || !strings.Contains(err.Error(), "taken away") {
		t.Errorf("err = %v", err)
	}
	b.unchanged(t)
}

var bindSteps = []string{"encrypted", "installed", "restarted", "key file aside", "key file zeroed", "file removed"}

// Stopped at every step, master.key goes only after a start with the
// credential; the server starts each time, and the next run finishes.
func TestBindInterruptedAnywhere(t *testing.T) {
	if os.Getenv("SG_BIND_KILL_CFG") != "" {
		killedBind(t)
		return
	}
	for _, step := range bindSteps {
		t.Run(step, func(t *testing.T) {
			b := newBindBox(t)
			cmd := exec.Command(os.Args[0], "-test.run=^TestBindInterruptedAnywhere$")
			cmd.Env = append(os.Environ(), "SG_BIND_KILL_CFG="+b.cfg, "SG_BIND_KILL_AT="+step)
			out, err := cmd.CombinedOutput()
			if ee := new(exec.ExitError); !errors.As(err, &ee) || ee.ExitCode() != 77 {
				t.Fatalf("it wasn't stopped there: %v\n%s", err, out)
			}
			_, fileErr := os.Stat(filepath.Join(b.state, masterKeyFile))
			if (step == "encrypted" || step == "installed" || step == "restarted") && fileErr != nil {
				t.Errorf("master.key went before a start with the credential: %v", fileErr)
			}
			if err := b.start(false); err != nil {
				t.Fatal(err)
			}
			if p, err := startup.Read(b.state); err != nil || p.Phase != startup.Ready {
				t.Fatalf("the server wouldn't start: %+v, %v", p, err)
			}
			b.typed(b.master)
			said, err := b.bind()
			if fileErr != nil {
				// The file went: bound already, and the next run says so and
				// removes what the stopped one left beside it.
				if err == nil || !strings.Contains(err.Error(), "already") {
					t.Fatalf("the next run: %v\n%s", err, said)
				}
			} else if err != nil {
				t.Fatalf("the next run: %v\n%s", err, said)
			}
			b.bound(t)
			noAside(t, b.state)
		})
	}
}

func killedBind(t *testing.T) {
	b := &bindBox{box: &box{cfg: os.Getenv("SG_BIND_KILL_CFG")}, creds: &tpmCreds{version: 257}}
	b.dir = filepath.Dir(b.cfg)
	b.state = filepath.Join(b.dir, "state")
	b.sd = &startSystemd{b: b}
	b.replace(t, true)
	var err error
	if b.master, err = secrets.ReadMasterKey(filepath.Join(b.state, masterKeyFile)); err != nil {
		t.Fatal(err)
	}
	at := os.Getenv("SG_BIND_KILL_AT")
	bindAt = func(step string) {
		if step == at {
			os.Exit(77)
		}
	}
	b.typed(b.master)
	said, err := b.bind()
	t.Fatalf("not stopped: %v\n%s", err, said)
}

// With a bound key, the commands that open the database work as root and say
// to use root otherwise; the server refuses to start without its credential,
// names the cause and the way back, and makes nothing.
func TestCommandsWithABoundKey(t *testing.T) {
	// A CI runner may itself run under systemd, which sets INVOCATION_ID
	// for everything it starts: each case below sets it when it means to.
	t.Setenv("INVOCATION_ID", "")
	b := newBindBox(t)
	b.typed(b.master)
	if _, err := b.bind(); err != nil {
		t.Fatal(err)
	}
	b.st.Close()
	for _, args := range [][]string{{"join-token"}, {"rotate-keys"}} {
		if err := run(append(append([]string{}, args...), "-config", b.cfg), &bytes.Buffer{}); err != nil {
			t.Errorf("%s as root: %v", args[0], err)
		}
	}
	b.replace(t, false)
	for _, args := range [][]string{{"join-token"}, {"rotate-keys"}} {
		if err := run(append(append([]string{}, args...), "-config", b.cfg), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "as root") {
			t.Errorf("%s as another user: %v", args[0], err)
		}
	}
	t.Setenv("INVOCATION_ID", "made-up")
	before := dirFiles(t, b.state)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	err := serve(ctx, b.cfg, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "bind-key --undo") || !strings.Contains(err.Error(), masterkey.DropIn()) {
		t.Errorf("serve without its credential: %v", err)
	}
	if !mapsEqual(dirFiles(t, b.state), before) {
		t.Error("serve changed the state folder")
	}
}

// noAside fails when a key file set aside for removal is left.
func noAside(t *testing.T, dir string) {
	t.Helper()
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".removing") {
			t.Errorf("%s is left", e.Name())
		}
	}
}

// Stopped while it removes master.key, bind-key --undo of a box whose file
// is gone still works; a zeroed file is never taken for the key.
func TestUndoAfterAStoppedRemoval(t *testing.T) {
	b := newBindBox(t)
	b.typed(b.master)
	if _, err := b.bind(); err != nil {
		t.Fatal(err)
	}
	// What an overwrite stopped before its unlink would leave under the name.
	if err := os.WriteFile(filepath.Join(b.state, masterKeyFile), make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadMasters(b.state); err == nil {
		t.Error("a zeroed master.key was taken for the key")
	}
	b.typed(b.master)
	if said, err := b.bind("--undo"); err != nil {
		t.Fatalf("undo over a zeroed file: %v\n%s", err, said)
	}
	if got, _ := os.ReadFile(filepath.Join(b.state, masterKeyFile)); !bytes.Equal(got, b.master) {
		t.Error("master.key isn't the key")
	}
}

// A plain copy of the key elsewhere on the disk (an upgrade backup of before
// v0.20.0 that waits for check-recovery-key) refuses the bind, and names the
// command that removes it.
func TestBindRefusesWhileAPlainCopyExists(t *testing.T) {
	b := newBindBox(t)
	old := filepath.Join(b.dir, "backups", "20261101T000000Z")
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "master.key"), b.master, 0o600); err != nil {
		t.Fatal(err)
	}
	b.typed(b.master)
	if _, err := b.bind(); err == nil || !strings.Contains(err.Error(), "check-recovery-key") || !strings.Contains(err.Error(), old) ||
		!strings.Contains(err.Error(), "1 upgrade backup still holds") {
		t.Errorf("err = %v", err)
	}
	b.unchanged(t)
}

// A key file set aside by a stopped run is erased when the server starts,
// with a log line, and the start goes on.
func TestServeErasesAKeySetAside(t *testing.T) {
	b := newBindBox(t)
	aside := asideName(filepath.Join(b.state, secrets.NextMasterKeyFile))
	if err := os.WriteFile(aside, bytes.Repeat([]byte{7}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	b.st.Close()
	var logw bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, b.cfg, &logw) }()
	testwait.For(t, "the set-aside file to go", func() bool { _, err := os.Stat(aside); return os.IsNotExist(err) })
	cancel()
	<-done
	if !strings.Contains(logw.String(), "erased") {
		t.Errorf("no log line:\n%s", logw.String())
	}
}
