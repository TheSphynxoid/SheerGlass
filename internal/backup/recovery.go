package backup

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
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
	if len(master) != 32 {
		return "", fmt.Errorf("backup: master key has %d bytes, want 32", len(master))
	}
	k, err := hkdf.Key(sha256.New, master, nil, recoveryInfo, 32)
	if err != nil {
		return "", fmt.Errorf("backup: derive the recovery password: %w", err)
	}
	return recoveryPrefix + base64.RawURLEncoding.EncodeToString(k), nil
}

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
// After a rotation of the master key the old recovery key's restic key stays,
// so snapshots from before it still open with the old recovery key alone
// (their databases need it): see "Rotating the master key" in
// docs/install.md for how to remove it.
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
