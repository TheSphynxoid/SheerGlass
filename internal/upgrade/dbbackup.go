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
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A backup of a server upgrade holds the database encrypted with the master
// key (encryptedDB) and not the key, and its manifest is manifestV2. A release
// before v0.19.0 knows only manifestV1, so it leaves such a backup alone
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
	defer os.Remove(plain)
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
	return nil
}

// copyDB copies the live database to plain, and notes how it was just before.
func (u *Upgrader) copyDB(ctx context.Context, plain string) error {
	mark, err := dbMark(u.Paths.StateDB)
	if err != nil {
		return err
	}
	at := u.Now()
	mctx, done := u.watchMemory(ctx)
	if err := done(u.snapshot(mctx, plain)); err != nil {
		return err
	}
	u.dbMark, u.checkedAt = mark, at
	return nil
}

// dbMark changes whenever the database at path is written to: the change
// counter in its header, the size and time of its file, and, while its WAL holds
// anything, the WAL's size and time and the change counter, frame count and salt
// in the WAL index. A reader changes none of them.
func dbMark(path string) (string, error) {
	part := func(p string, head int, fields ...[2]int) (string, int64, error) {
		fi, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			return "-", 0, nil
		} else if err != nil {
			return "", 0, err
		}
		if !fi.Mode().IsRegular() {
			return "", 0, fmt.Errorf("%s is not a regular file", p)
		}
		out := fmt.Sprintf("%d/%d", fi.Size(), fi.ModTime().UnixNano())
		if head > 0 {
			b, err := readHead(p, head)
			if err != nil {
				return "", 0, err
			}
			for _, f := range fields {
				if f[1] <= len(b) {
					out += fmt.Sprintf("/%x", b[f[0]:f[1]])
				}
			}
		}
		return out, fi.Size(), nil
	}
	db, _, err := part(path, 28, [2]int{24, 28})
	if err != nil {
		return "", err
	}
	wal, size, err := part(path+"-wal", 0)
	if err != nil || size == 0 {
		return db, err // without a WAL, every write is in the file
	}
	shm, _, err := part(path+"-shm", 40, [2]int{8, 12}, [2]int{16, 20}, [2]int{32, 40})
	return strings.Join([]string{db, wal, shm}, " "), err
}

// freshenDB takes the copy of the database in the backup dir again when the
// server has written to it since the copy was taken, so that a rollback loses
// none of that. It reports whether it did. dir is a whole backup at every
// moment: the new copy takes the old one's place once it reads back.
func (u *Upgrader) freshenDB(ctx context.Context, dir string, m *manifest) (bool, error) {
	if !m.DB {
		return false, nil
	}
	mark, err := dbMark(u.Paths.StateDB)
	if err != nil {
		return false, err
	}
	if mark == u.dbMark {
		u.checkedAt = u.Now()
		return false, nil
	}
	plain := filepath.Join(u.work, plainDB)
	defer os.Remove(plain)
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
// ready to take its place, and returns that file.
func (u *Upgrader) openBackupDB(dir string, m *manifest) (string, error) {
	if m.Format != formatV2 {
		in, err := os.Open(filepath.Join(dir, plainDB))
		if err != nil {
			return "", err
		}
		defer in.Close()
		return writeBesideDB(u.Paths.StateDB, func(w io.Writer) error { _, err := io.Copy(w, in); return err })
	}
	fail := func(err error) (string, error) {
		hint := ""
		if m.Release != "" {
			hint = fmt.Sprintf("; with the right key, `%s decrypt-backup %s --out <file>` opens it", filepath.Join(m.Release, ServerBin), dir)
		}
		return "", fmt.Errorf("%w: %w%s", errNotOpened, err, hint)
	}
	master, err := secrets.LoadMasterKey(u.Paths.MasterKey)
	if err != nil {
		return fail(err)
	}
	id, err := keyID(master)
	if err != nil {
		return fail(err)
	}
	if id != m.KeyID {
		return fail(fmt.Errorf("it was encrypted with another master key than %s", u.Paths.MasterKey))
	}
	in, err := os.Open(filepath.Join(dir, encryptedDB))
	if err != nil {
		return fail(err)
	}
	defer in.Close()
	p, err := writeBesideDB(u.Paths.StateDB, func(w io.Writer) error {
		return atrest.DecryptFile(w, in, master, m.Label+"/"+encryptedDB)
	})
	if err != nil {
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
	tmp, err := os.CreateTemp(filepath.Dir(db), "."+filepath.Base(db)+restoreCopyMark+"*") // 0600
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
		os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

// replaceDB renames next over the database, which nothing uses any more. The
// old one's WAL must not stay beside the new one, because SQLite would apply it
// to it. What is in it goes into the file first; if that fails, the WAL is set
// aside as .state.db-wal.aside, and goes only once the database has been
// replaced. So a run killed in between leaves the old database's WAL whole.
func (u *Upgrader) replaceDB(ctx context.Context, next string) error {
	db := u.Paths.StateDB
	aside := filepath.Join(filepath.Dir(db), "."+filepath.Base(db)+"-wal.aside")
	if err := u.foldWAL(ctx, db); err != nil {
		u.logf("warning: %v; the database is replaced all the same", err)
	}
	u.step("WAL folded")
	if err := os.Rename(db+"-wal", aside); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(db + "-shm"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := syncDir(filepath.Dir(db)); err != nil {
		return err
	}
	u.step("WAL set aside")
	if err := os.Rename(next, db); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(db)); err != nil {
		return err
	}
	u.step("database replaced")
	if err := os.Remove(aside); err != nil && !errors.Is(err, os.ErrNotExist) {
		u.logf("warning: removing %s: %v", aside, err)
	}
	return nil
}

// readHead reads the first n bytes of path, or fewer if it is shorter, as
// readSmallFile does: no link is followed, and only a regular file is read.
func readHead(path string, n int) ([]byte, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	b := make([]byte, n)
	k, err := io.ReadFull(f, b)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return b[:k], nil
}
