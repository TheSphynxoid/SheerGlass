package backup

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// The recovery key opens the state backup. The control plane's state
// database holds every other password (the vault), so its off-box backup
// must open without it: besides the password the owner set for the self
// target (kept in the vault, inside the backup), the self target's
// repository carries a second restic key whose password is derived from
// the master key. The owner holds the master key as the recovery key, so
// the recovery key alone (with the repository's location and its storage
// credentials) opens the state backup; the restored vault then holds every
// other target's password. Restic keys open the whole repository, so a key
// added today opens snapshots taken before it too.

// recoveryInfo binds the derived password to its one use.
const recoveryInfo = "sheerglass/self-backup/restic-key/v1"

// recoveryPrefix marks a derived password, so it is never mistaken for
// one an owner chose.
const recoveryPrefix = "sgr1-"

// SelfRecoveryPassword is the restic password of the self target's
// recovery key, derived from the master key (HKDF-SHA256). It is never
// stored; it reaches restic only through its environment or a 0600 file
// in a private directory, removed after use.
func SelfRecoveryPassword(master []byte) (string, error) {
	k, err := recoveryBytes(master)
	if err != nil {
		return "", err
	}
	return recoveryPassword(k), nil
}

// recoveryBytes is what SelfRecoveryPassword is made of.
func recoveryBytes(master []byte) ([]byte, error) {
	if len(master) != 32 {
		return nil, fmt.Errorf("backup: master key has %d bytes, want 32", len(master))
	}
	k, err := hkdf.Key(sha256.New, master, nil, recoveryInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("backup: derive the recovery password: %w", err)
	}
	return k, nil
}

func recoveryPassword(k []byte) string {
	return recoveryPrefix + base64.RawURLEncoding.EncodeToString(k)
}

// A rotation of the master key retires the old recovery key: its restic key
// is taken off the state repository by the next state backup, so that the old
// recovery key alone no longer opens snapshots taken after the rotation. Until
// then its password waits in the state folder, in a file sealed with the
// present master key (never the old master key itself): it opens only what the
// target's own password, in the vault, opens too.

// RetiredPrefix and retiredSuffix name the files of retired recovery keys.
const (
	RetiredPrefix = "retired-recovery-"
	retiredSuffix = ".enc"
	retiredWhat   = "sheerglass/self-backup/retired-recovery-key/v1"
)

// RetiredFiles is the files of retired recovery keys in dir.
func RetiredFiles(dir string) ([]string, error) {
	return filepath.Glob(filepath.Join(dir, RetiredPrefix+"*"+retiredSuffix))
}

// RetireRecoveryKey keeps the restic password of old's recovery key in dir,
// sealed with under, for the next state backup to take its key off the state
// repository. Its name follows from the key, so writing it again changes
// nothing. write writes a file whole (atomically, with its owner).
func RetireRecoveryKey(dir string, old, under []byte, write func(path string, b []byte) error) error {
	k, err := recoveryBytes(old)
	if err != nil {
		return err
	}
	defer clear(k)
	b, err := atrest.SealKeyFile(k, under, retiredWhat)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(append([]byte("sheerglass retired recovery name\x00"), k...))
	return write(filepath.Join(dir, RetiredPrefix+hex.EncodeToString(sum[:8])+retiredSuffix), b)
}

// ResealRetired seals each retired recovery key in dir that is under from with
// to instead: a rotation of the master key keeps them for the server, which
// has only the new key afterwards. One that can't be read or opened is set
// aside (renamed with DamagedSuffix, which no state backup reads) rather than
// stop the rotation; aside names them, for the caller to say and audit. Its
// restic key then stays on the state repository.
func ResealRetired(dir string, from, to []byte, write func(path string, b []byte) error) (aside []string, err error) {
	files, err := RetiredFiles(dir)
	if err != nil {
		return nil, err
	}
	fromKey, err := atrest.MasterKey(from)
	if err != nil {
		return nil, err
	}
	setAside := func(f string) error {
		if err := os.Rename(f, f+DamagedSuffix); err != nil {
			return fmt.Errorf("set %s aside: %w", filepath.Base(f), err)
		}
		aside = append(aside, filepath.Base(f))
		return nil
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			if err := setAside(f); err != nil {
				return aside, err
			}
			continue
		}
		if under, err := atrest.KeyFileUnder(b); err != nil || under != fromKey.ID() {
			continue // under the new key already, or not ours to read
		}
		k, err := atrest.OpenKeyFile(b, from, retiredWhat)
		if err != nil {
			if err := setAside(f); err != nil {
				return aside, err
			}
			continue
		}
		b, err = atrest.SealKeyFile(k, to, retiredWhat)
		clear(k)
		if err == nil {
			err = write(f, b)
		}
		if err != nil {
			return aside, err
		}
	}
	return aside, nil
}

// DamagedSuffix is added to the name of a retired file set aside.
const DamagedSuffix = ".damaged"

// removeRetired takes the restic key of each retired recovery key in
// s.Retired off t's repository, authorised by t's own password, and then
// forgets it. One that opens the repository no more is forgotten; a recovery
// key still in use (either master key while a rotation is unfinished) is left.
// A failure is logged, and tried again at the next state backup.
func (s *Self) removeRetired(ctx context.Context, t model.BackupTarget) {
	if s.Retired == "" {
		return
	}
	files, err := RetiredFiles(s.Retired)
	if err != nil || len(files) == 0 {
		return
	}
	inUse := []string{t.Password}
	for _, m := range [][]byte{s.Master, s.MasterNext} {
		if pw, err := SelfRecoveryPassword(m); m != nil && err == nil {
			inUse = append(inUse, pw)
		}
	}
	for _, f := range files {
		name := filepath.Base(f)
		b, err := os.ReadFile(f)
		if err != nil {
			s.logf("sheerglassd: WARNING: %s, a recovery key retired by a rotation of the master key, can't be read (%v): it is left, and its restic key stays on %s", name, err, t.Name)
			continue
		}
		var k []byte
		for _, m := range [][]byte{s.Master, s.MasterNext} {
			if m != nil && k == nil {
				k, _ = atrest.OpenKeyFile(b, m, retiredWhat)
			}
		}
		if k == nil {
			s.logf("sheerglassd: WARNING: %s, a recovery key retired by a rotation of the master key, opens with neither master key: it is left, and its restic key stays on %s", name, t.Name)
			continue
		}
		pw := recoveryPassword(k)
		clear(k)
		if slices.Contains(inUse, pw) {
			continue
		}
		rt := t
		rt.Password = pw
		var out bytes.Buffer
		if err := s.Restic.run(ctx, rt, []string{"key", "list", "--json"}, nil, &out); err != nil {
			// It is forgotten only when restic says that it opens no key
			// (removed before, or never added), and the target's own
			// password still opens the repository. Any other failure (the
			// network, a lock, the backend) keeps it, and it is tried again.
			if !wrongPassword(err) {
				s.logf("sheerglassd: WARNING: whether the recovery key retired by a rotation of the master key still opens the state backup on %s can't be told now; it is tried again at the next state backup", t.Name)
				continue
			}
			if _, err := s.currentKey(ctx, t); err != nil {
				continue
			}
			if rerr := os.Remove(f); rerr == nil {
				s.logf("sheerglassd: the recovery key retired by a rotation of the master key no longer opens the state backup on %s", t.Name)
			}
			continue
		}
		id := currentKeyID(out.Bytes())
		if id == "" {
			s.logf("sheerglassd: WARNING: the restic key of the recovery key retired by a rotation of the master key can't be told on %s; it stays (tried again at the next state backup)", t.Name)
			continue
		}
		// Right before the removal: the key is not the one the target's own
		// password opens, whatever restic would refuse.
		own, err := s.currentKey(ctx, t)
		if err != nil || own == "" || own == id {
			s.logf("sheerglassd: WARNING: the restic key of the recovery key retired by a rotation of the master key on %s can't be told apart from the key in use; it stays (tried again at the next state backup)", t.Name)
			continue
		}
		if err := s.Restic.run(ctx, t, []string{"key", "remove", id}, nil, nil); err != nil {
			s.logf("sheerglassd: WARNING: taking the old recovery key's restic key off %s failed: %s (tried again at the next state backup)", t.Name, scrub(err, pw, t.Password))
			continue
		}
		if err := os.Remove(f); err != nil {
			s.logf("sheerglassd: remove %s: %v", name, err)
		}
		s.logf("sheerglassd: took the old recovery key off the state backup repository on %s: from now on it opens no snapshot there by itself", t.Name)
	}
}

// currentKey is the id of the restic key t's own password opens.
func (s *Self) currentKey(ctx context.Context, t model.BackupTarget) (string, error) {
	var out bytes.Buffer
	if err := s.Restic.run(ctx, t, []string{"key", "list", "--json"}, nil, &out); err != nil {
		return "", err
	}
	return currentKeyID(out.Bytes()), nil
}

// currentKeyID is the id of the key `key list --json` calls current, "" when
// none or more than one is.
func currentKeyID(b []byte) string {
	var keys []struct {
		Current bool   `json:"current"`
		ID      string `json:"id"`
	}
	if json.Unmarshal(bytes.TrimSpace(b), &keys) != nil {
		return ""
	}
	id := ""
	for _, k := range keys {
		if k.Current {
			if id != "" || !resticKeyID.MatchString(k.ID) {
				return ""
			}
			id = k.ID
		}
	}
	return id
}

// wrongPasswordText is restic's fixed text for a password that opens no key.
// It only classifies a failure; it is never carried.
const wrongPasswordText = "wrong password or no key found"

// resticWrongPassword is restic's exit code for a password that opens no key,
// from 0.17 on.
const resticWrongPassword = 12

// wrongPassword reports whether restic failed because the password opens no
// key of the repository.
func wrongPassword(err error) bool {
	var ex interface{ ExitCode() int }
	if errors.As(err, &ex) && ex.ExitCode() == resticWrongPassword {
		return true
	}
	return strings.Contains(err.Error(), wrongPasswordText)
}

// resticKeyID is a restic key's id as `key list` gives it.
var resticKeyID = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

// ErrNoRecoveryKey: the self target's repository has no key the recovery
// key opens, and none could be added.
var ErrNoRecoveryKey = errors.New("the recovery key cannot open the state backup")

// recoveryPasswordFile is the password file's name in a run's folder.
const recoveryPasswordFile = "recovery-password"

// ensureRecoveryKey makes sure t's repository has a key the recovery
// password of master opens: it tries the recovery password, and when that
// fails adds it as a new key (restic key add, authorised by t's own password),
// then checks it opens. dir is a private directory for the password file.
//
// After a rotation of the master key the old recovery key's restic key is
// taken off by removeRetired, unless the person kept it (rotate-keys --master
// --keep-old-recovery): see "Rotating the master key" in docs/install.md.
func (s *Self) ensureRecoveryKey(ctx context.Context, t model.BackupTarget, dir string, master []byte) error {
	pw, err := SelfRecoveryPassword(master)
	if err != nil {
		return err
	}
	rt := t
	rt.Password = pw
	if err := s.Restic.run(ctx, rt, []string{"cat", "config"}, nil, io.Discard); err == nil {
		return nil
	}
	f := filepath.Join(dir, recoveryPasswordFile)
	if err := os.WriteFile(f, []byte(pw), 0o600); err != nil {
		return fmt.Errorf("%w: write the password file: %v", ErrNoRecoveryKey, err)
	}
	defer os.Remove(f)
	if err := s.Restic.run(ctx, t, []string{"key", "add", "--new-password-file", f}, nil, nil); err != nil {
		return fmt.Errorf("%w: add the recovery key to the repository: %v", ErrNoRecoveryKey, scrub(err, pw))
	}
	if err := s.Restic.run(ctx, rt, []string{"cat", "config"}, nil, io.Discard); err != nil {
		return fmt.Errorf("%w: the key was added but does not open the repository: %v", ErrNoRecoveryKey, scrub(err, pw))
	}
	s.logf("sheerglassd: added the recovery key to the state backup repository on %s", t.Name)
	return nil
}

// Snapshot is one restic snapshot, as `restic snapshots --json` lists it.
type Snapshot struct {
	ID    string    `json:"id"`
	Short string    `json:"short_id"`
	Time  time.Time `json:"time"`
	Paths []string  `json:"paths"`
	Tags  []string  `json:"tags"`
}

// snapshotIDRe is a restic snapshot id, full or short.
var snapshotIDRe = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

// ValidSnapshotID reports whether id names a restic snapshot by its id
// (hex, 8 to 64 characters). "latest" and other restic selectors are not
// accepted: the latest is asked for with an empty id.
func ValidSnapshotID(id string) bool { return snapshotIDRe.MatchString(id) }

// findSnapshot returns the snapshot of tags on t: id's (it must carry the
// tags, so a snapshot of another resource is never picked), or the newest.
// It never creates t's repository.
func (r *Restic) findSnapshot(ctx context.Context, t model.BackupTarget, tags, id string) (Snapshot, error) {
	if id != "" && !ValidSnapshotID(id) {
		return Snapshot{}, fmt.Errorf("snapshot %q is not a snapshot id", id)
	}
	args := []string{"snapshots", "--json", "--tag", tags}
	if id != "" {
		args = append(args, id)
	}
	var out bytes.Buffer
	if err := r.run(ctx, t, args, nil, &out); err != nil {
		return Snapshot{}, err
	}
	var snaps []Snapshot
	if b := bytes.TrimSpace(out.Bytes()); len(b) > 0 && !bytes.Equal(b, []byte("null")) {
		if err := json.Unmarshal(b, &snaps); err != nil {
			return Snapshot{}, errors.New("restic snapshots: unreadable output")
		}
	}
	want := strings.Split(tags, ",")
	snaps = slices.DeleteFunc(snaps, func(s Snapshot) bool {
		if id != "" && !strings.HasPrefix(s.ID, id) {
			return true
		}
		for _, w := range want {
			if !slices.Contains(s.Tags, w) {
				return true
			}
		}
		return !ValidSnapshotID(s.ID)
	})
	switch {
	case len(snaps) == 0 && id != "":
		return Snapshot{}, fmt.Errorf("no snapshot %s of %s on %s", id, tags, t.Name)
	case len(snaps) == 0:
		return Snapshot{}, fmt.Errorf("no snapshot of %s on %s", tags, t.Name)
	case len(snaps) > 1 && id != "":
		return Snapshot{}, fmt.Errorf("snapshot id %s is ambiguous on %s: give more of it", id, t.Name)
	}
	newest := snaps[0]
	for _, s := range snaps[1:] {
		if s.Time.After(newest.Time) {
			newest = s
		}
	}
	return newest, nil
}

// sqliteHeader starts every SQLite database file.
const sqliteHeader = "SQLite format 3\x00"

// RestoreSelf writes the control plane's state database of org, from the
// self target's repository repo, to dst (a new file, mode 0600): the
// snapshot with id snapshot, or the newest. The repository is opened with
// password when it is set (the self target's own password, for a
// repository that predates the recovery key), else with the recovery
// password derived from master. It returns the snapshot restored. It never
// creates a repository, and its errors never carry either password.
//
// The database is written to a temporary file beside dst, flushed and then
// renamed, so dst is never half a database: until then it is an empty file,
// which the server refuses. The caller flushes the folder. On error both
// files are removed, if they are still this run's.
func RestoreSelf(ctx context.Context, r *Restic, repo string, master []byte, password, org, snapshot, dst string) (Snapshot, error) {
	pw := password
	if pw == "" {
		var err error
		if pw, err = SelfRecoveryPassword(master); err != nil {
			return Snapshot{}, err
		}
	}
	t := model.BackupTarget{Name: "the state backup repository", Repo: repo, Password: pw, Offbox: true}
	snap, err := r.findSnapshot(ctx, t, Tags(org, SelfApp, SelfResource), snapshot)
	if err != nil {
		if password == "" {
			return Snapshot{}, fmt.Errorf("%w (is the repository right, and did a state backup run since the recovery key was added to it?): %v", ErrNoRecoveryKey, err)
		}
		return Snapshot{}, err
	}
	claim, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return Snapshot{}, err
	}
	mine, err := claim.Stat()
	if cerr := claim.Close(); err == nil {
		err = cerr
	}
	// Whether dst is still the empty file made above: another restore may have
	// finished here meanwhile, or init made a database, and a file's number is
	// used again.
	claimed := func() bool {
		now, err := os.Lstat(dst)
		return err == nil && now.Size() == 0 && os.SameFile(mine, now)
	}
	if err == nil {
		err = r.dumpTo(ctx, t, snap, dst, claimed)
	}
	if err != nil {
		if claimed() {
			os.Remove(dst)
		}
		return Snapshot{}, fmt.Errorf("restore snapshot %s: %w", snap.Short, err)
	}
	return snap, nil
}

// RestoreTemp is the temporary file RestoreSelf writes beside dst.
func RestoreTemp(dst string) string { return dst + ".restore" }

// dumpTo writes the state database in snap over dst, through a temporary
// file (mode 0600) beside it. The caller made dst, so no other restore is
// writing here: a temporary file that is there is of one that was stopped. If
// both were taken away meanwhile, another restore may be: its file is left alone.
// claimed says whether dst is still the file that the caller made; if not,
// nothing is put over it.
func (r *Restic) dumpTo(ctx context.Context, t model.BackupTarget, snap Snapshot, dst string, claimed func() bool) (err error) {
	tmp := RestoreTemp(dst)
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	mine, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	stillMine := func() bool {
		now, err := os.Lstat(tmp)
		return err == nil && os.SameFile(mine, now)
	}
	defer func() {
		if err != nil && stillMine() {
			os.Remove(tmp)
		}
	}()
	err = r.run(ctx, t, []string{"dump", snap.ID, selfFile}, nil, f)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = checkSQLite(f.Name())
	}
	if err != nil {
		return err
	}
	if !stillMine() {
		return errors.New("its temporary file was taken away: is another restore running?")
	}
	if !claimed() {
		return fmt.Errorf("%s was taken away or replaced meanwhile; it is left as it is", filepath.Base(dst))
	}
	return os.Rename(tmp, dst)
}

// checkSQLite refuses a file that is not a SQLite database.
func checkSQLite(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	head := make([]byte, len(sqliteHeader))
	if _, err := io.ReadFull(f, head); err != nil || string(head) != sqliteHeader {
		return errors.New("the restored file is not a SQLite database")
	}
	return nil
}
