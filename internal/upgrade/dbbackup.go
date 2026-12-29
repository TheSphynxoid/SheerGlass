package upgrade

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/safefile"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A backup of a server upgrade holds the database encrypted with the master
// key (encryptedDB) and not the key, and its manifest is manifestV2. A release
// before v0.20.0 knows only manifestV1, so it leaves such a backup alone
// instead of restoring half of it. The backup of an upgrade of the agent alone
// has no database and keeps manifestV1. Older backups have manifestV1,
// plainDB and the key.
const (
	manifestV1  = "manifest.json"
	manifestV2  = "manifest.v2.json"
	formatV2    = 2
	plainDB     = "state.db"
	encryptedDB = "state.db.enc"
	keyCopy     = "master.key"
)

// labelRe is the form of a backup's label: it says which backup a file belongs
// to, whatever its folder is called, and is no secret.
var labelRe = regexp.MustCompile(`^upgrade-backup/[0-9a-f]{16}$`)

func newLabel() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // never fails
	return "upgrade-backup/" + hex.EncodeToString(b)
}

func keyID(master []byte) (string, error) {
	k, err := atrest.MasterKey(master)
	if err != nil {
		return "", err
	}
	return k.ID().String(), nil
}

func writeManifest(dir string, m *manifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	name := manifestV1
	if m.Format == formatV2 {
		name = manifestV2
	}
	return writeAtomic(filepath.Join(dir, name), b, 0o600)
}

// readManifest reads dir's manifest, the newer one if both are there: an older
// backup that is being encrypted has both for a moment.
func readManifest(dir string) (*manifest, error) {
	p := filepath.Join(dir, manifestV2)
	b, err := os.ReadFile(p)
	v2 := err == nil
	if errors.Is(err, os.ErrNotExist) {
		p = filepath.Join(dir, manifestV1)
		b, err = os.ReadFile(p)
	}
	if err != nil {
		return nil, err
	}
	m := &manifest{}
	if err := json.Unmarshal(b, m); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	switch {
	case v2 && m.Format != formatV2:
		return nil, fmt.Errorf("%s has format %d, which this release doesn't know; use the sheerglassd that made it", p, m.Format)
	case v2 && !labelRe.MatchString(m.Label):
		return nil, fmt.Errorf("%s has no valid label", p)
	case !v2:
		m.Format = 0
	}
	return m, nil
}

// backupDB writes an encrypted copy of the live database into dir, and makes
// sure that it opens again as what was copied.
func (u *Upgrader) backupDB(ctx context.Context, dir string, m *manifest) error {
	if err := u.schemaGuard(ctx); err != nil {
		return err
	}
	id, err := keyID(u.master)
	if err != nil {
		return err
	}
	plain := filepath.Join(u.work, plainDB)
	defer safefile.Erase(plain) // overwritten first: it may be on the disk
	heads := u.headsTaken(m)    // first: never newer than the copy
	if err := u.copyDB(ctx, plain); err != nil {
		return err
	}
	u.step("database copied")
	m.DBTime = u.Now().UTC()
	if err := store.CheckKey(ctx, plain, u.DBOptions(u.master)); err != nil {
		return fmt.Errorf("check the copy of the database: %w", err)
	}
	if m.Schema, err = store.SchemaVersion(ctx, plain); err != nil {
		return fmt.Errorf("check the copy of the database: %w", err)
	}
	m.Format, m.KeyID, m.Label = formatV2, id, newLabel()
	if err := encryptDB(plain, filepath.Join(dir, encryptedDB), u.master, m.Label); err != nil {
		return fmt.Errorf("encrypt the copy of the database: %w", err)
	}
	u.step("database encrypted")
	m.DB = true
	if heads != nil {
		if err := keepHeads(dir, heads); err != nil {
			return fmt.Errorf("keep the audit log's heads: %w", err)
		}
		m.Heads = true
	}
	return nil
}

// copyDB copies the live database to plain, and notes how it was just before.
// The note is SQLite's own count of the commits of others, on a connection that
// stays open until the switch (closeWatch).
func (u *Upgrader) copyDB(ctx context.Context, plain string) error {
	if u.watch == nil {
		if err := regularFile(u.Paths.StateDB); err != nil {
			return fmt.Errorf("copy the database: %w", err)
		}
		w, err := store.Watch(ctx, u.Paths.StateDB)
		if err != nil {
			return fmt.Errorf("copy the database: %w", err)
		}
		u.watch = w
	}
	v, err := u.watch.Version(ctx)
	if err != nil {
		return fmt.Errorf("copy the database: %w", err)
	}
	at := u.Now()
	mctx, done := u.watchMemory(ctx)
	if err := done(u.snapshot(mctx, plain)); err != nil {
		return err
	}
	u.dbVersion, u.checkedAt = v, at
	return nil
}

// closeWatch closes the connection of copyDB; it may be called again.
func (u *Upgrader) closeWatch() {
	if u.watch != nil {
		if err := u.watch.Close(); err != nil {
			u.logf("warning: closing the database: %v", err)
		}
		u.watch = nil
	}
}

// freshenDB takes the copy of the database in the backup dir again when the
// server has written to it since the copy was taken, so that a rollback loses
// none of that. It reports whether it did. dir is a whole backup at every
// moment: the new copy takes the old one's place once it reads back.
func (u *Upgrader) freshenDB(ctx context.Context, dir string, m *manifest) (bool, error) {
	if !m.DB {
		return false, nil
	}
	if u.watch == nil {
		return false, errors.New("the database's copy is not watched")
	}
	v, err := u.watch.Version(ctx)
	if err != nil {
		return false, err
	}
	if v == u.dbVersion {
		u.checkedAt = u.Now()
		return false, nil
	}
	plain := filepath.Join(u.work, plainDB)
	defer safefile.Erase(plain) // overwritten first: it may be on the disk
	heads := u.headsTaken(m)
	if err := u.copyDB(ctx, plain); err != nil {
		return false, err
	}
	if err := store.CheckKey(ctx, plain, u.DBOptions(u.master)); err != nil {
		return false, fmt.Errorf("check the copy of the database: %w", err)
	}
	next := filepath.Join(dir, "."+encryptedDB+".next")
	if err := encryptDB(plain, next, u.master, m.Label); err != nil {
		return false, fmt.Errorf("encrypt the copy of the database: %w", err)
	}
	if err := os.Rename(next, filepath.Join(dir, encryptedDB)); err != nil {
		return false, errors.Join(err, os.Remove(next))
	}
	if err := syncDir(dir); err != nil {
		return false, err
	}
	u.step("database copied again")
	// After the database: until then the older heads stand beside it, which
	// the check takes as a log that grew.
	m.Heads = false
	if heads != nil {
		if err := keepHeads(dir, heads); err != nil {
			return true, fmt.Errorf("keep the audit log's heads: %w", err)
		}
		m.Heads = true
	}
	m.DBTime = u.checkedAt.UTC()
	return true, writeManifest(dir, m)
}

// encryptWritten is called once encryptDB has written its file; for tests.
var encryptWritten = func(path string) {}

// encryptDB writes plain to dst, encrypted as the encryptedDB of the backup
// with label, flushed, reads it back, and compares. After an error there is
// none.
func encryptDB(plain, dst string, master []byte, label string) error {
	in, err := os.Open(plain)
	if err != nil {
		return err
	}
	defer in.Close()
	r, w := io.Pipe()
	go func() { w.CloseWithError(atrest.EncryptFile(w, in, master, label+"/"+encryptedDB)) }()
	err = writeFrom(dst, r, 0o600)
	if err == nil {
		encryptWritten(dst)
	}
	r.CloseWithError(errors.New("stopped")) // else the other side waits for ever
	if err != nil {
		return err
	}
	if err := compareDB(plain, dst, master, label); err != nil {
		return errors.Join(err, os.Remove(dst))
	}
	return nil
}

// compareDB reports whether enc opens as exactly what is in plain.
func compareDB(plain, enc string, master []byte, label string) error {
	want, err := os.Open(plain)
	if err != nil {
		return err
	}
	defer want.Close()
	in, err := os.Open(enc)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := atrest.DecryptFile(&comparer{want: want}, in, master, label+"/"+encryptedDB); err != nil {
		return fmt.Errorf("read it back: %w", err)
	}
	if n, err := want.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		return errors.New("read it back: it is shorter than what was written")
	}
	return nil
}

// comparer fails a write that isn't what want has next.
type comparer struct {
	want io.Reader
	buf  []byte
}

func (c *comparer) Write(p []byte) (int, error) {
	if cap(c.buf) < len(p) {
		c.buf = make([]byte, len(p))
	}
	b := c.buf[:len(p)]
	if _, err := io.ReadFull(c.want, b); err != nil || !bytes.Equal(b, p) {
		return 0, errors.New("it is not what was written")
	}
	return len(p), nil
}

// errNotOpened is the refusal of a rollback whose database can't be opened.
var errNotOpened = errors.New("the backup's database can't be opened")

// openBackupDB writes the database of the backup in dir beside the present one,
// ready to take its place, and returns that file. A database from before a
// rotation of the master key is made to open with the present one.
func (u *Upgrader) openBackupDB(dir string, m *manifest) (string, error) {
	return u.openBackupDBTo(dir, m, func(write func(io.Writer) error) (string, error) {
		return writeBesideDB(u.Paths.StateDB, write)
	})
}

// openBackupDBTo is openBackupDB with the file made by to, which writes it
// with write and returns its path.
func (u *Upgrader) openBackupDBTo(dir string, m *manifest, to func(write func(io.Writer) error) (string, error)) (string, error) {
	ctx := context.Background()
	if m.Format != formatV2 {
		in, err := os.Open(filepath.Join(dir, plainDB))
		if err != nil {
			return "", err
		}
		defer in.Close()
		p, err := to(func(w io.Writer) error { _, err := io.Copy(w, in); return err })
		if err != nil {
			return "", err
		}
		// Its own copy of the key is put back only where the box has none:
		// after a rotation of the master key, the database is made to open
		// with the box's instead.
		kc, err := os.ReadFile(filepath.Join(dir, keyCopy))
		if err == nil {
			var current []byte
			if current, err = LoadMasterKey(u.Paths.MasterKey); err == nil {
				err = rewrapRestored(ctx, p, kc, current)
			} else if errors.Is(err, os.ErrNotExist) {
				err = nil
			} else {
				err = fmt.Errorf("%w. If that file is damaged, remove it: the rollback then puts back this backup's own copy of the key", err)
			}
		} else if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		if err != nil {
			os.Remove(p)
			return "", fmt.Errorf("%w: %w", errNotOpened, err)
		}
		return p, nil
	}
	fail := func(err error) (string, error) {
		hint := ""
		if m.Release != "" {
			hint = fmt.Sprintf("; with the right key, `%s decrypt-backup %s --out <file>` opens it", filepath.Join(m.Release, ServerBin), dir)
		}
		return "", fmt.Errorf("%w: %w%s", errNotOpened, err, hint)
	}
	masters, err := BoxMasters(u.Paths.MasterKey)
	if err != nil {
		return fail(err)
	}
	file, db, err := backupKeys(dir, m, masters)
	if err != nil {
		if strings.Contains(err.Error(), "another master key") {
			err = fmt.Errorf("it was encrypted with another master key than %s", u.Paths.MasterKey)
		}
		return fail(err)
	}
	in, err := os.Open(filepath.Join(dir, encryptedDB))
	if err != nil {
		return fail(err)
	}
	defer in.Close()
	p, err := to(func(w io.Writer) error {
		return atrest.DecryptFile(w, in, file, m.Label+"/"+encryptedDB)
	})
	if err != nil {
		return fail(err)
	}
	if err := rewrapRestored(ctx, p, db, masters[0]); err != nil {
		os.Remove(p)
		return fail(err)
	}
	return p, nil
}

// writeBesideDB writes a file beside db that can take its place: db's owner's
// alone, and flushed. The folder belongs to the server's user, who could put a
// link where the file is, so only the open file is touched.
func writeBesideDB(db string, write func(io.Writer) error) (string, error) {
	ref := db
	if !fileExists(ref) {
		ref = filepath.Dir(db)
	}
	owner, err := ownerOf(ref)
	if err != nil {
		return "", err
	}
	name, err := restoreCopyName(db)
	if err != nil {
		return "", err
	}
	// Made new through the folder: a name that is there already (a link put
	// there among them) is never opened.
	state, err := safefile.OpenDir(filepath.Dir(name))
	if err != nil {
		return "", err
	}
	defer state.Close()
	tmp, err := state.Create(filepath.Base(name), 0o600)
	if err != nil {
		return "", err
	}
	if err = write(tmp); err == nil {
		err = owner.applyFile(tmp)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		state.Remove(filepath.Base(name))
		return "", err
	}
	return name, nil
}

// replaceDB renames next over the database, which nothing uses any more. The
// old one's WAL must not stay beside the new one, because SQLite would apply it
// to it. What is in it goes into the file first; if that fails, the WAL is set
// aside as .state.db-wal.aside, and goes only once the database has been
// replaced and the previous binary is back. So a run killed in between leaves
// the old database's WAL whole.
func (u *Upgrader) replaceDB(ctx context.Context, next string) error {
	db := u.Paths.StateDB
	aside := walAside(db)
	err := regularFile(db)
	if err == nil {
		if err = regularFile(db + "-wal"); errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	}
	if err == nil {
		err = u.foldWAL(ctx, db)
	}
	if err != nil {
		u.logf("warning: %v; the database is replaced all the same", err)
	}
	u.step("WAL folded")
	// Every name is the state folder's, which its user owns: each is acted on
	// through the folder (safefile), never through a link put there.
	if filepath.Dir(next) != filepath.Dir(db) {
		return fmt.Errorf("the database to put back, %s, is not beside %s", next, db)
	}
	state, err := safefile.OpenDir(filepath.Dir(db))
	if err != nil {
		return err
	}
	defer state.Close()
	name := filepath.Base(db)
	// Without a WAL an empty file stands in: until the rollback ends, a start
	// refuses all the same (StoppedRollback), as the database may be the
	// backup's under the new release's binary. Whatever was at its name is
	// replaced, never written through.
	if err := state.Rename(name+"-wal", filepath.Base(aside)); errors.Is(err, os.ErrNotExist) {
		if err := state.WriteFile(filepath.Base(aside), nil, 0o600, nil); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := state.Remove(name + "-shm"); err != nil {
		return err
	}
	if err := state.Sync(); err != nil {
		return err
	}
	u.step("WAL set aside")
	if err := state.Rename(filepath.Base(next), name); err != nil {
		return err
	}
	if err := state.Sync(); err != nil {
		return err
	}
	u.step("database replaced")
	// The marker stays until the previous binary is back (dropWALAside): a
	// start in between would run the new release over the backup's database.
	return nil
}

// dropWALAside removes the marker replaceDB left, once the previous binary is
// back. While it is there, a start refuses (StoppedRollback): so it must go,
// or the rollback fails and is run again.
func (u *Upgrader) dropWALAside() error {
	db := u.Paths.StateDB
	aside := walAside(db)
	state, err := safefile.OpenDir(filepath.Dir(db))
	if err != nil {
		return err
	}
	defer state.Close()
	if err := state.Remove(filepath.Base(aside)); err != nil {
		return fmt.Errorf("remove %s: %w", aside, err)
	}
	if err := state.Sync(); err != nil {
		return err
	}
	u.step("WAL marker removed")
	return nil
}

// walAside is where replaceDB sets the WAL of the database at db aside.
func walAside(db string) string {
	return filepath.Join(filepath.Dir(db), "."+filepath.Base(db)+"-wal.aside")
}

// StoppedRollback refuses a start of the server on the database at db while
// a rollback that was stopped has set its WAL aside: the database may lack
// what is in it, or already be the backup's. The file is there only between
// the moment the WAL is set aside and the end of a rollback that replaced the
// database, which removes it or fails; so it never stops a healthy server.
func StoppedRollback(db string) error {
	p := walAside(db)
	if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return fmt.Errorf("a rollback of an upgrade was stopped halfway (%s is there), so the database may not be whole; nothing was started. "+
		"Run `sudo sheerglassd rollback` to finish it", p)
}
