// Package masterkey finds the box's master key: in master.key in the state
// folder, or, once `sheerglassd bind-key` has bound it to the machine's TPM, in
// a systemd credential that only this machine's TPM opens. The server gets the
// credential from systemd (LoadCredentialEncrypted=); a command run as root
// opens it with systemd-creds. The recovery key always opens the database, and
// `bind-key --undo` puts master.key back from it: binding is a choice, never a
// trap.
package masterkey

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/secrets"
)

// Where the key comes from (Keys.From).
const (
	FromFile       = "file"       // master.key in the state folder
	FromCredential = "credential" // a credential systemd gave, not bound to a TPM
	FromTPM        = "tpm"        // the credential bound to this machine's TPM
)

// Files and names of a bound key.
const (
	// BoundFile, in the state folder, says that the key is bound to the TPM.
	// It holds no secret, only the fact, so that a server without its key can
	// say why.
	BoundFile = "master.key.bound"
	// SourceFile, in the state folder, is where the server says where its key
	// came from at its last start: bind-key waits for "tpm" there.
	SourceFile = "master.key.source"
	// CredName is the credential's name, in the drop-in and for systemd-creds.
	CredName = "master.key"
)

// Paths of the root side; tests replace them.
var (
	CredPath   = "/etc/sheerglass/master.cred"
	DropInDir  = "/etc/systemd/system/sheerglassd.service.d"
	DropInName = "10-master-key.conf"
)

// DropIn is the drop-in's path.
func DropIn() string { return filepath.Join(DropInDir, DropInName) }

// DropInContent is what bind-key writes to the drop-in. No PCRs: the key is
// bound to the TPM alone, so a firmware update locks nobody out.
func DropInContent(credPath string) string {
	return "# Written by `sheerglassd bind-key`: the master key comes from a credential\n" +
		"# that only this machine's TPM opens. `sudo sheerglassd bind-key --undo` takes it back.\n" +
		"[Service]\nLoadCredentialEncrypted=" + CredName + ":" + credPath + "\n"
}

// Keys is the box's master key, the next one while a rotation is unfinished
// (nil otherwise), and where the current one came from.
type Keys struct {
	Current, Next []byte
	From          string
}

// Creds is systemd-creds, as bind-key and root's commands use it.
type Creds interface {
	// Version is systemd's version number (systemctl --version).
	Version(ctx context.Context) (int, error)
	// Encrypt writes plain, named name, as a credential that this machine's
	// TPM alone opens (no PCRs), to out.
	Encrypt(ctx context.Context, name string, plain []byte, out string) error
	// Decrypt opens the credential at path, named name.
	Decrypt(ctx context.Context, name, path string) ([]byte, error)
	// HasTPM reports what systemd-creds has-tpm2 says. It words a refusal; it
	// decides nothing, because its answer also covers firmware and driver.
	HasTPM(ctx context.Context) TPMSupport
}

// TPMLibraries says how to install the tpm2-tss libraries that systemd needs
// to reach a TPM, which a minimal or cloud image may lack.
const TPMLibraries = "Install them first: `sudo apt install libtss2-rc0t64` on Ubuntu 24.04, `sudo apt install libtss2-rc0` on Debian " +
	"(or the package tpm2-tools, which brings them)"

// TPMSupport is what systemd-creds has-tpm2 says: OK when it says yes, and
// what it says is missing (its lines with a minus: firmware, driver, system,
// subsystem, libraries).
type TPMSupport struct {
	OK    bool
	Lacks []string
}

// LacksLibraries reports whether systemd lacks the tpm2-tss libraries that it
// loads to reach the TPM (libtss2-rc and the others), which a TPM in the
// machine doesn't bring.
func (t TPMSupport) LacksLibraries() bool { return slices.Contains(t.Lacks, "libraries") }

// ParseHasTPM reads the output of systemd-creds has-tpm2: a first word (yes,
// partial or no), then a line for each part, with + or - before it.
func ParseHasTPM(out []byte) TPMSupport {
	var t TPMSupport
	for i, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case i == 0:
			t.OK = line == "yes"
		case strings.HasPrefix(line, "-") && len(line) > 1 && len(line) <= 32:
			t.Lacks = append(t.Lacks, line[1:])
		}
	}
	return t
}

// Env is what Load looks at besides the state folder; tests replace it.
type Env struct {
	CredentialsDir string // $CREDENTIALS_DIRECTORY, set by systemd
	Root           bool   // the caller runs as root
	Creds          Creds
}

// System is this process's Env.
func System() Env {
	return Env{CredentialsDir: os.Getenv("CREDENTIALS_DIRECTORY"), Root: os.Geteuid() == 0, Creds: SystemCreds}
}

// ErrBound is a bound key that this process can't get.
var ErrBound = errors.New("the master key is bound to this machine's TPM")

// Load finds the master key of the state in stateDir with this process's Env.
func Load(stateDir string) (Keys, error) { return System().Load(stateDir) }

// Load finds the master key of the state in stateDir: the credential systemd
// gave, master.key, or, as root, the bound credential opened with
// systemd-creds. It never makes a key.
func (e Env) Load(stateDir string) (Keys, error) {
	var k Keys
	next, err := secrets.ReadMasterKey(filepath.Join(stateDir, secrets.NextMasterKeyFile))
	if err == nil {
		k.Next = next
	} else if !errors.Is(err, os.ErrNotExist) {
		return Keys{}, fmt.Errorf("%w; a rotation of the master key wrote it and isn't finished: run `sudo sheerglassd rotate-keys --master` to finish it", err)
	}
	bound := exists(filepath.Join(stateDir, BoundFile))
	if e.CredentialsDir != "" {
		b, err := readKey(filepath.Join(e.CredentialsDir, CredName))
		if err == nil {
			k.Current, k.From = b, FromCredential
			if bound {
				k.From = FromTPM
			}
			return k, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return Keys{}, fmt.Errorf("the credential %s that systemd gave can't be read: %w", CredName, err)
		}
	}
	keyPath := filepath.Join(stateDir, secrets.MasterKeyFile)
	b, err := secrets.ReadMasterKey(keyPath)
	if err == nil || !errors.Is(err, os.ErrNotExist) || !bound {
		// While bind-key waits for a start with the credential, the file
		// still works.
		k.Current, k.From = b, FromFile
		return k, err
	}
	way := "If this machine's TPM was reset or replaced, or the disk was moved to another machine, the recovery key is the way back: " +
		"`sudo sheerglassd bind-key --undo` asks for it and writes master.key again"
	if !e.Root {
		if os.Getenv("INVOCATION_ID") != "" || e.CredentialsDir != "" {
			return Keys{}, fmt.Errorf("%w (%s), but systemd gave the server no credential: the drop-in %s is missing, "+
				"or this systemd ignores LoadCredentialEncrypted= (it needs 250 or newer). Nothing was opened or made. %s",
				ErrBound, filepath.Join(stateDir, BoundFile), DropIn(), way)
		}
		return Keys{}, fmt.Errorf("%w (%s): run this command as root (sudo), which opens it with the TPM. Nothing was changed", ErrBound, filepath.Join(stateDir, BoundFile))
	}
	b, err = e.Creds.Decrypt(context.Background(), CredName, CredPath)
	if err != nil {
		return Keys{}, fmt.Errorf("%w (%s), and %s can't be opened: %v. Nothing was opened or made. %s",
			ErrBound, filepath.Join(stateDir, BoundFile), CredPath, err, way)
	}
	if len(b) != secrets.KeySize || secrets.IsZeroKey(b) {
		clear(b)
		return Keys{}, fmt.Errorf("%w, and %s holds no master key. %s", ErrBound, CredPath, way)
	}
	k.Current, k.From = b, FromTPM
	return k, nil
}

// readKey reads a key file, bounded; its mode and owner aren't checked: a
// credential is 0400 of the service's user or 0440 of root, as systemd makes it.
func readKey(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, secrets.KeySize+1))
	if err != nil {
		return nil, err
	}
	if len(b) != secrets.KeySize || secrets.IsZeroKey(b) {
		clear(b)
		return nil, fmt.Errorf("it holds no key (%d bytes)", len(b))
	}
	return b, nil
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// Source is what the server says of its key at a start (SourceFile).
type Source struct {
	From string    `json:"from"`
	At   time.Time `json:"at"`
}

// WriteSource records where the server's key came from. It holds no secret.
func WriteSource(stateDir, from string, at time.Time) error {
	b, err := json.Marshal(Source{From: from, At: at.UTC()})
	if err != nil {
		return err
	}
	p := filepath.Join(stateDir, SourceFile)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// ReadSource reads what WriteSource wrote. Root reads it (bind-key), from a
// folder the server's user owns: a link at its name is refused, and a FIFO or
// anything else than a regular file too, without waiting on it.
func ReadSource(stateDir string) (Source, error) {
	p := filepath.Join(stateDir, SourceFile)
	f, err := os.OpenFile(p, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return Source{}, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return Source{}, err
	} else if !fi.Mode().IsRegular() {
		return Source{}, fmt.Errorf("%s is not a regular file", p)
	}
	var s Source
	err = json.NewDecoder(io.LimitReader(f, 4096)).Decode(&s)
	return s, err
}

// TPMSystemd is this machine's systemd version when it has a TPM 2.0
// (/sys/class/tpm), else 0: the encryption page offers bind-key from 250 on,
// and says that 252 to 254 can't. It decides nothing: bind-key tries first
// whether this systemd opens what it encrypts.
func TPMSystemd(ctx context.Context) int {
	return tpmSystemd(ctx, "/sys/class/tpm", SystemCreds)
}

func tpmSystemd(ctx context.Context, class string, c Creds) int {
	ds, err := os.ReadDir(class)
	if err != nil {
		return 0
	}
	two := false
	for _, d := range ds {
		b, err := os.ReadFile(filepath.Join(class, d.Name(), "tpm_version_major"))
		two = two || err == nil && strings.TrimSpace(string(b)) == "2"
	}
	if !two {
		return 0
	}
	v, err := c.Version(ctx)
	if err != nil {
		return 0
	}
	return v
}
