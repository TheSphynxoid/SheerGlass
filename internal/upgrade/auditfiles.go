package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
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

// WentBackFile, in the state folder, says what the last rollback or restore
// replaced: when, why, the heads before and after, and what it put aside. It is
// an explanation for a person, never a proof: no check is skipped because of it.
const WentBackFile = "audit.went-back.json"

// wentBack is WentBackFile.
type wentBack struct {
	Time        time.Time `json:"time"`
	Cause       string    `json:"cause"`            // "rollback" or "restore"
	Backup      string    `json:"backup,omitempty"` // the upgrade backup's folder
	Schema      int       `json:"schema,omitempty"` // of the database put back
	HeadsBefore []string  `json:"heads_before,omitempty"`
	HeadsAfter  []string  `json:"heads_after,omitempty"`
	PutAside    []string  `json:"put_aside,omitempty"`
	// Carried: the audit log of the database replaced was carried into the one
	// put back (carryLogOver), so it never went back, and the heads stay.
	Carried bool   `json:"carried,omitempty"`
	Note    string `json:"note,omitempty"`
}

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
	tmp, err := os.CreateTemp(dir, "."+name+".tmp-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(b)
	if err == nil {
		err = owner.applyFile(tmp)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), filepath.Join(dir, name))
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return syncDir(dir)
}

// noteWentBack writes WentBackFile, unless the one there tells of this very
// backup already: a rollback run again after a stop keeps what the first run
// saw before it changed anything.
func (u *Upgrader) noteWentBack(w wentBack) error {
	if was, ok := u.wentBackOf(w.Cause, w.Backup); ok && w.Backup != "" && was.Carried == w.Carried {
		return nil
	}
	b, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return err
	}
	return u.writeStateFile(WentBackFile, append(b, '\n'))
}

// wentBackOf is the record in WentBackFile, if it tells of cause from backup.
func (u *Upgrader) wentBackOf(cause, backup string) (wentBack, bool) {
	var was wentBack
	b, ok, err := readStateFile(filepath.Join(u.stateDir(), WentBackFile))
	if err != nil || !ok || json.Unmarshal(b, &was) != nil || was.Cause != cause || was.Backup != backup {
		return wentBack{}, false
	}
	return was, true
}

// carryLogOver carries the audit log of the database that the rollback
// replaces into next, the backup's, when both sign and their audit tables are
// alike (store.CarryAuditOver): the log then never goes back, the signing key
// still fits, and nobody has to accept anything. Anything else, and the
// rollback goes on the old way, putting the backup's heads back, and says so.
//
// The choice is noted (WentBackFile) before the database is replaced: a run
// again after a stop goes the same way, so the backup's database never stays
// beside heads of the log it didn't get.
func (u *Upgrader) carryLogOver(ctx context.Context, dir, next string, m *manifest) bool {
	if !store.Encrypted(m.Schema) {
		return false // the release put back signs nothing: auditFilesBack puts the key aside
	}
	w := wentBack{Time: u.Now().UTC(), Cause: "rollback", Backup: filepath.Base(dir), Schema: m.Schema, HeadsBefore: headLines(u.stateDir())}
	was, again := u.wentBackOf(w.Cause, w.Backup)
	carried, why := false, ""
	db := u.Paths.StateDB
	switch {
	case again && !was.Carried:
		why = "the first run of this rollback went without it"
	default:
		if v, err := store.SchemaVersion(ctx, db); err != nil || !store.Encrypted(v) {
			why = "the database replaced doesn't sign"
			if err != nil {
				why = fmt.Sprintf("the database replaced can't be read: %v", err)
			}
			break
		}
		if err := u.foldWAL(ctx, db); err != nil {
			why = fmt.Sprintf("the WAL of the database replaced can't be folded: %v", err)
			break
		}
		c, err := store.CarryAuditOver(ctx, db, next)
		if err != nil {
			why = err.Error()
			if errors.Is(err, store.ErrNotCarried) {
				why = "the audit log's tables differ between the two releases"
			}
			break
		}
		carried = true
		u.logf("audit: the audit log was carried over into the database put back: %d entries (it had %d), %d data keys added", c.Entries, c.Was, c.Keys)
		u.step("log carried over")
	}
	if carried {
		w.Carried, w.HeadsAfter = true, w.HeadsBefore
		w.Note = "the audit log of the database replaced was carried into the one put back, so it didn't go back; the signing key and the heads stay"
	} else {
		w.HeadsAfter = headLines(dir)
		u.logf("audit: the audit log was not carried over (%s); the backup's heads are put back with its database, and the check may report the entries written since as gone", why)
	}
	if err := u.noteWentBack(w); err != nil {
		// Without the note a run again might go the other way: the old way it is.
		u.logf("warning: noting the rollback in %s: %v", WentBackFile, err)
		return false
	}
	return carried
}

// auditFilesBack brings the audit log's files together with the database that a
// rollback put back from dir. It runs while the rollback's marker
// (StoppedRollback) keeps every start out, so a stop anywhere in it is finished
// by the rollback run again, never seen by a server.
func (u *Upgrader) auditFilesBack(dir string, m *manifest, carried bool) error {
	state := u.stateDir()
	w := wentBack{Time: u.Now().UTC(), Cause: "rollback", Backup: filepath.Base(dir), Schema: m.Schema, HeadsBefore: headLines(state)}
	switch {
	case carried:
		// The log in the database is the one the heads tell of.
		u.logf("audit: the signing key and the heads of the audit log stay: the log was carried over")
	case !store.Encrypted(m.Schema):
		// The release before signs nothing, and the next upgrade begins a new
		// log, which can't while a key is there.
		// Named after the backup, so a run again after a stop names them
		// alike; never over a file that is there.
		var there []string
		for _, n := range auditFiles {
			if _, err := os.Lstat(filepath.Join(state, n)); err == nil {
				there = append(there, n)
				aside := n + ".aside-" + filepath.Base(dir)
				for i := 2; fileThere(filepath.Join(state, aside)); i++ {
					aside = fmt.Sprintf("%s.aside-%s-%d", n, filepath.Base(dir), i)
				}
				w.PutAside = append(w.PutAside, aside)
			}
		}
		if len(there) == 0 {
			return nil // none, or put aside by a run that was stopped
		}
		w.Note = "the database put back is of a release that signs nothing: the signing key and the heads of the log since were put aside, and the next upgrade begins a new log"
		if err := u.noteWentBack(w); err != nil {
			return err
		}
		u.step("went back noted")
		for i, n := range there {
			if err := os.Rename(filepath.Join(state, n), filepath.Join(state, w.PutAside[i])); err != nil {
				return err
			}
			u.logf("audit: %s was put aside as %s: the release put back signs nothing", n, w.PutAside[i])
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
		w.HeadsAfter = headLines(dir)
		if err := u.noteWentBack(w); err != nil {
			return err
		}
		for _, h := range w.HeadsBefore[:min(len(w.HeadsBefore), 20)] {
			u.logf("audit: the rollback replaces the head %s", h)
		}
		for _, n := range headsFiles {
			if b, ok := heads[n]; ok {
				if err := u.writeStateFile(n, b); err != nil {
					return err
				}
			} else if err := os.Remove(filepath.Join(state, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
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
