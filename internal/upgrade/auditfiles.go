package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/safefile"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The audit log's files beside the database (internal/audit). The signed heads
// (audit.heads, and audit.heads.next at the beginning of a run of keys) say how
// far each log reached: put back an older database under newer heads, and the
// check rightly reports entries that are gone. So they travel with the database:
// an upgrade's backup has them as they were before its database was copied, and
// a rollback puts them back with it. The signing key never leaves the state
// folder, and is in no backup. A rollback to a database of a release that signs
// nothing puts the key and the heads aside instead: renamed, never deleted.

// WentBackFile is audit.WentBackFile: what the last rollback or restore
// replaced. It is an explanation for a person, never a proof.
const WentBackFile = audit.WentBackFile

// wentBack is its content.
type wentBack = audit.WentBack

// headsFiles are the files that travel with the database; auditFiles every
// file of the log's that a rollback to a release that signs nothing puts aside.
var (
	headsFiles = []string{audit.HeadsFile, audit.NextHeadsFile}
	auditFiles = []string{audit.KeyFile, audit.NextKeyFile, audit.HeadsFile, audit.NextHeadsFile}
)

// maxAuditFile is more than a heads file ever has (audit's maxHeadsFile).
const maxAuditFile = 32 << 20

// readStateFile reads a regular file of the state folder, never through a link,
// and at most maxAuditFile; ok is false when it isn't there. The folder is the
// server's user's, who could put anything there.
func readStateFile(p string) (b []byte, ok bool, err error) {
	f, err := openNoFollow(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s is not a regular file", p)
	}
	if b, err = io.ReadAll(io.LimitReader(f, maxAuditFile+1)); err != nil {
		return nil, false, err
	}
	if len(b) > maxAuditFile {
		return nil, false, fmt.Errorf("%s is larger than a heads file ever is", p)
	}
	return b, true, nil
}

func (u *Upgrader) stateDir() string { return filepath.Dir(u.Paths.StateDB) }

// inState runs fn on the state folder, opened for root to act in through its
// descriptor (safefile): the folder is its user's.
func (u *Upgrader) inState(fn func(*safefile.Dir) error) error {
	d, err := safefile.OpenDir(u.stateDir())
	if err != nil {
		return err
	}
	defer d.Close()
	return fn(d)
}

// takeHeads reads the heads files as they are now. It is called before the
// database is copied, so that what is kept is never newer than the copy.
func (u *Upgrader) takeHeads() (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, n := range headsFiles {
		b, ok, err := readStateFile(filepath.Join(u.stateDir(), n))
		if err != nil {
			return nil, err
		}
		if ok {
			out[n] = b
		}
	}
	return out, nil
}

// keepHeads writes heads into the backup folder dir; one that was absent is
// absent there too.
func keepHeads(dir string, heads map[string][]byte) error {
	for _, n := range headsFiles {
		p := filepath.Join(dir, n)
		if b, ok := heads[n]; ok {
			if err := writeAtomic(p, b, 0o600); err != nil {
				return err
			}
		} else if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return syncDir(dir)
}

// headsTaken is takeHeads for a backup: a file that can't be read is said, and
// the backup then keeps no heads (a rollback leaves the heads as they are).
func (u *Upgrader) headsTaken(m *manifest) map[string][]byte {
	heads, err := u.takeHeads()
	if err != nil {
		u.warn(m, fmt.Sprintf("the audit log's heads were not kept with the database: %v; a rollback leaves them as they are, and the audit check may then report entries that are gone", err))
		return nil
	}
	return heads
}

// headLines are the heads that the heads file in folder says, for a person.
func headLines(folder string) []string {
	b, ok, err := readStateFile(filepath.Join(folder, audit.HeadsFile))
	if err != nil || !ok {
		return nil
	}
	_, heads, err := audit.KeptHeads(b)
	if err != nil {
		return []string{"(the file can't be read)"}
	}
	var out []string
	for _, h := range heads {
		out = append(out, fmt.Sprintf("%s up to entry %d (%s)", store.Printed(h.Org), h.Seq, h.Hash))
	}
	return out
}

// writeStateFile puts b in the state folder as name, owned like the database:
// written beside it under a new name and renamed over it, so a link put there
// is replaced, never followed.
func (u *Upgrader) writeStateFile(name string, b []byte) error {
	dir := u.stateDir()
	owner, err := ownerOf(dir)
	if err != nil {
		return err
	}
	state, err := safefile.OpenDir(dir)
	if err != nil {
		return err
	}
	defer state.Close()
	return state.WriteFile(name, b, 0o600, owner.applyFile)
}

// writeWentBack writes WentBackFile, and root's copy of it (Paths.WentBackCopy),
// which the server's user can't change. Without root's copy the record is only
// that user's word, which the alerts then say.
func (u *Upgrader) writeWentBack(w wentBack) error {
	b, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := u.writeStateFile(WentBackFile, b); err != nil {
		return err
	}
	if p := u.Paths.WentBackCopy; p != "" {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err == nil {
			err = writeAtomic(p, b, 0o644)
		}
		if err != nil {
			u.logf("warning: root's copy of %s, %s, could not be written: %v; the alerts then call the record the server's own word", WentBackFile, p, err)
		}
	}
	return nil
}

// wentBackOf is the record in WentBackFile, if it tells of cause from backup.
func (u *Upgrader) wentBackOf(cause, backup string) (wentBack, bool) {
	w, ok, err := audit.ReadWentBack(u.stateDir())
	if err != nil || !ok || w.Cause != cause || w.Backup != backup || backup == "" {
		return wentBack{}, false
	}
	return w, true
}

// noteRollback decides, before the database is replaced by next (the backup's
// in dir), what becomes of the audit log, and notes it in WentBackFile: a run
// again after a stop keeps the first run's record, and goes its way.
//
//   - Both releases sign and their audit tables are alike: the log of the
//     database replaced is carried into next (store.CarryAuditOver). It never
//     goes back, the signing key still fits, and nobody has to accept anything.
//   - The release put back signs nothing: the key and the heads files are to be
//     put aside, under the names noted.
//   - Otherwise the backup's heads come back with its database.
//
// The record names the entries of each log that the database put back lacks,
// and the heads replaced (also in the upgrade's log).
func (u *Upgrader) noteRollback(ctx context.Context, dir, next string, m *manifest) (wentBack, error) {
	db := u.Paths.StateDB
	carry := func() (bool, string) {
		if err := regularFile(db); err != nil {
			return false, fmt.Sprintf("the database replaced can't be read: %v", err)
		}
		if v, err := store.SchemaVersion(ctx, db); err != nil {
			return false, fmt.Sprintf("the database replaced can't be read: %v", err)
		} else if !store.Encrypted(v) {
			return false, "the database replaced doesn't sign"
		}
		masters, err := BoxMasters(u.Paths.MasterKey)
		if err != nil {
			return false, fmt.Sprintf("the master key can't be read: %v", err)
		}
		c, err := store.CarryAuditOver(ctx, db, next, masters[0])
		if errors.Is(err, store.ErrNotCarried) {
			return false, "the audit log's tables differ between the two releases"
		} else if err != nil {
			return false, err.Error()
		}
		u.logf("audit: the audit log was carried over into the database put back: %d entries (it had %d), %d data keys added, %d values sealed again with its own keys", c.Entries, c.Was, c.Keys, c.Resealed)
		u.step("log carried over")
		return true, ""
	}
	if err := regularFile(db); err != nil {
		u.logf("warning: %v", err)
	} else if err := u.foldWAL(ctx, db); err != nil {
		u.logf("warning: %v", err)
	}
	if was, again := u.wentBackOf("rollback", filepath.Base(dir)); again {
		if !was.Carried || !store.Encrypted(m.Schema) {
			return was, nil
		}
		if ok, why := carry(); !ok {
			// The old way, then, with its heads: never the backup's database
			// beside the heads of a log it didn't get.
			u.logf("audit: the audit log was not carried over this time (%s); the backup's heads are put back with its database", why)
			was.Carried, was.HeadsAfter, was.Note = false, headLines(dir), "the audit log could not be carried over when the rollback was run again; the backup's heads were put back"
			return was, u.writeWentBack(was)
		}
		return was, nil
	}
	w := wentBack{Time: u.Now().UTC(), Cause: "rollback", Backup: filepath.Base(dir), Schema: m.Schema, HeadsBefore: headLines(u.stateDir())}
	before, err := store.AuditLogEnds(ctx, db, false)
	if err != nil {
		u.logf("warning: where the audit logs of the database replaced end can't be read: %v", err)
	}
	state := u.stateDir()
	switch {
	case !store.Encrypted(m.Schema):
		// The release before signs nothing, and the next upgrade begins a new
		// log, which can't while a key is there. Named after the backup; never
		// over a file that is there.
		for _, n := range auditFiles {
			if fileThere(filepath.Join(state, n)) {
				aside := n + ".aside-" + filepath.Base(dir)
				for i := 2; fileThere(filepath.Join(state, aside)); i++ {
					aside = fmt.Sprintf("%s.aside-%s-%d", n, filepath.Base(dir), i)
				}
				w.PutAside = append(w.PutAside, aside)
			}
		}
		if len(w.PutAside) > 0 {
			w.Note = "the database put back is of a release that signs nothing: the signing key and the heads of the log since were put aside, and the next upgrade begins a new log"
		}
	default:
		carried, why := carry()
		if carried {
			w.Carried, w.HeadsAfter = true, w.HeadsBefore
			w.Note = "the audit log of the database replaced was carried into the one put back, so it didn't go back; the signing key and the heads stay. " +
				"Its entries are sealed with the data keys of the database put back; a data-key rotation the newer release ran is not in it, so run rotate-keys again"
			break
		}
		w.HeadsAfter = headLines(dir)
		u.logf("audit: the audit log was not carried over (%s); the backup's heads are put back with its database, and the check may report the entries written since as gone", why)
	}
	if !w.Carried && before != nil {
		after, err := store.AuditLogEnds(ctx, next, true) // a file made from the backup, which only this run has
		if err != nil {
			u.logf("warning: where the audit logs of the backup's database end can't be read: %v", err)
		} else {
			w.Lost = audit.LostBetween(before, after)
		}
	}
	for _, h := range w.HeadsBefore[:min(len(w.HeadsBefore), 20)] {
		u.logf("audit: the rollback replaces the head %s", h)
	}
	for _, r := range w.Lost[:min(len(w.Lost), 20)] {
		u.logf("audit: the rollback takes entries %d to %d of the log of %s away", r.From, r.To, store.Printed(r.Org))
	}
	if err := u.writeWentBack(w); err != nil {
		return w, fmt.Errorf("note the rollback in %s: %w (nothing was replaced; run the rollback again)", WentBackFile, err)
	}
	u.step("went back noted")
	return w, nil
}

// auditFilesBack brings the audit log's files together with the database that a
// rollback put back from dir, as noteRollback noted in w. It runs while the
// rollback's marker (StoppedRollback) keeps every start out, so a stop anywhere
// in it is finished by the rollback run again, never seen by a server.
func (u *Upgrader) auditFilesBack(dir string, m *manifest, w wentBack) error {
	state := u.stateDir()
	switch {
	case w.Carried:
		// The log in the database is the one the heads tell of.
		u.logf("audit: the signing key and the heads of the audit log stay: the log was carried over")
	case !store.Encrypted(m.Schema):
		if len(w.PutAside) == 0 {
			return nil
		}
		for _, aside := range w.PutAside {
			n, _, _ := strings.Cut(aside, audit.AsideMark)
			if !fileThere(filepath.Join(state, n)) || fileThere(filepath.Join(state, aside)) {
				continue // put aside by a run that was stopped
			}
			if err := u.inState(func(d *safefile.Dir) error { return d.Rename(n, aside) }); err != nil {
				return err
			}
			u.logf("audit: %s was put aside as %s: the release put back signs nothing", n, aside)
			u.step("audit file put aside")
		}
		if err := syncDir(state); err != nil {
			return err
		}
	case m.Heads:
		heads := map[string][]byte{}
		for _, n := range headsFiles {
			b, ok, err := readStateFile(filepath.Join(dir, n))
			if err != nil {
				return err
			}
			if ok {
				heads[n] = b
			}
		}
		for _, n := range headsFiles {
			if b, ok := heads[n]; ok {
				if err := u.writeStateFile(n, b); err != nil {
					return err
				}
			} else if err := u.inState(func(d *safefile.Dir) error { return d.Remove(n) }); err != nil {
				return err
			}
		}
		if err := syncDir(state); err != nil {
			return err
		}
	default:
		// A backup from before the heads were kept: they stay as they are.
		u.logf("audit: this backup kept no heads of the audit log; the check may report the entries written since as gone")
		return nil
	}
	u.step("audit files back")
	return nil
}

// fileThere reports whether anything is at p, a link included.
func fileThere(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}
