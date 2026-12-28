package upgrade

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/startup"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/units"
)

// fixtureMaster is the master key of the databases in internal/api/testdata,
// which older releases made: bytes 1 to 32.
var fixtureMaster = func() []byte {
	m := make([]byte, atrest.KeySize)
	for i := range m {
		m[i] = byte(i + 1)
	}
	return m
}()

// oldBox is a box that runs an older release, behind its socket, with a
// database of v0.18.0. Its server does what a real one does with the database
// when it starts.
func oldBox(t *testing.T) *box {
	t.Helper()
	return oldBoxOf(t, "v0_18_0")
}

// oldBoxOf is oldBox with the database that release made (internal/api/testdata).
func oldBoxOf(t *testing.T, release string) *box {
	t.Helper()
	b := newBox(t)
	db := b.read(filepath.Join("..", "api", "testdata", release, "sheerglass.db"))
	for _, p := range []string{"", "-wal", "-shm"} {
		if err := os.Remove(b.paths.StateDB + p); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	must(t, os.WriteFile(b.paths.StateDB, db, 0o600))
	must(t, os.WriteFile(b.paths.MasterKey, fixtureMaster, 0o600))
	onDB(t, b.paths.StateDB, func(db *sql.DB) {
		if _, err := db.Exec(`PRAGMA journal_mode=WAL`); err != nil {
			t.Fatal(err)
		}
	})
	socket, err := units.All(listen, "")
	must(t, err)
	for _, un := range socket {
		if un.Name == units.Socket {
			write(t, filepath.Join(b.paths.UnitDir, un.Name), un.Content)
		}
	}
	b.sd.active[units.Socket] = true
	b.sd.onStart = b.serve
	return b
}

// runsNew reports which release the box would start.
func (b *box) runsNew() bool {
	return bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer)
}

// serve is a start of the server that is installed: the new one brings the
// database up to date, and the old one refuses one that isn't its own.
func (b *box) serve() {
	b.t.Helper()
	if StoppedRollback(b.paths.StateDB) != nil {
		return // as the real one, it refuses and changes nothing
	}
	if !b.runsNew() {
		v, err := store.SchemaVersion(context.Background(), b.paths.StateDB)
		must(b.t, err)
		if store.Encrypted(v) {
			b.t.Errorf("the old server was started on a database of schema %d", v)
		}
		return
	}
	st, err := store.Open(b.paths.StateDB, store.Options{Master: fixtureMaster})
	must(b.t, err)
	must(b.t, st.Scrub(context.Background(), false, nil))
	if b.signs {
		// As a release that signs: a first key, or the next one.
		l := audit.New(st, audit.WithSigner(audit.FileSigner(filepath.Dir(b.paths.StateDB), fixtureMaster)))
		if err := l.Start(context.Background()); err != nil {
			b.t.Errorf("the new release can't sign: %v", err)
		}
		must(b.t, l.Keep(context.Background()))
	}
	must(b.t, st.Close())
	b.progress(startup.Ready, 0, 0)
}

func (b *box) progress(phase string, done, total int64) {
	b.t.Helper()
	must(b.t, startup.Write(filepath.Dir(b.paths.StateDB), startup.Progress{Version: "v0.20.0", Phase: phase, Done: done, Total: total, UpdatedAt: time.Now()}))
}

func onDB(t *testing.T, path string, fn func(*sql.DB)) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	must(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)
	fn(db)
}

// rows is everything in the database at path, as one line for each row.
func rows(t *testing.T, path string) string {
	t.Helper()
	var out []string
	onDB(t, path, func(db *sql.DB) {
		list := func(q string) (all [][]any) {
			r, err := db.Query(q)
			must(t, err)
			defer r.Close()
			cols, err := r.Columns()
			must(t, err)
			for r.Next() {
				vals := make([]any, len(cols))
				ptrs := make([]any, len(cols))
				for i := range vals {
					ptrs[i] = &vals[i]
				}
				must(t, r.Scan(ptrs...))
				all = append(all, vals)
			}
			must(t, r.Err())
			return all
		}
		for _, tab := range list(`SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`) {
			out = append(out, fmt.Sprintf("%s", tab))
			for _, row := range list(fmt.Sprintf(`SELECT * FROM "%s"`, tab[0])) {
				out = append(out, fmt.Sprintf("%s %q", tab[0], row))
			}
		}
	})
	slices.Sort(out)
	return strings.Join(out, "\n")
}

// state is every file of the box that an upgrade may change, by its content.
func (b *box) state() string {
	b.t.Helper()
	var out []string
	for _, dir := range []string{b.paths.Bin, b.paths.UnitDir, filepath.Dir(b.paths.StateDB)} {
		must(b.t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(p, "-shm") {
				return err
			}
			if fi, err := d.Info(); err == nil && strings.HasSuffix(p, "-wal") && fi.Size() == 0 {
				return nil // a reader makes an empty one
			}
			out = append(out, fmt.Sprintf("%s %x", p, sha256.Sum256(b.read(p))))
			return nil
		}))
	}
	return strings.Join(out, "\n")
}

func (b *box) noLeftovers(t *testing.T) {
	t.Helper()
	for _, dir := range []string{b.paths.Backups, filepath.Dir(b.paths.StateDB)} {
		ents, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Error(err)
		}
		for _, e := range ents {
			if n := e.Name(); strings.HasPrefix(n, ".") {
				t.Errorf("%s is left in %s", n, dir)
			}
		}
	}
}

// Each of these is found out before anything is stopped or changed, and the
// message says what to do.
func TestUpgradeRefusedBeforeAnythingStops(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(b *box, u *Upgrader)
		want  []string
	}{
		{"another master key", func(b *box, u *Upgrader) {
			must(b.t, os.WriteFile(b.paths.MasterKey, bytes.Repeat([]byte{9}, 32), 0o600))
		}, []string{"is not the key of the database", "put the right master key there"}},
		{"no master key", func(b *box, u *Upgrader) { must(b.t, os.Remove(b.paths.MasterKey)) }, []string{"master key"}},
		{"too little space", func(b *box, u *Upgrader) {
			u.diskFree = func(string) (int64, bool) { return 1000, true }
		}, []string{"not enough free space", "Free some space", "1 MB is free"}},
		{"the migration fails on the copy", func(b *box, u *Upgrader) {
			onDB(b.t, b.paths.StateDB, func(db *sql.DB) {
				_, err := db.Exec(`CREATE TABLE at_rest(x)`)
				must(b.t, err)
			})
		}, []string{"can't bring a copy of the database up to date", "the running release goes on"}},
		{"the pause would be too long", func(b *box, u *Upgrader) {
			u.writeSpeed = func(string, int64) (float64, error) { return 1 << 10, nil }
		}, []string{"would pause for about", "--max-pause", "--ssh", "Apps keep running"}},
		{"the rehearsal alone takes too long", func(b *box, u *Upgrader) { u.Opts.MaxPause = 2 }, []string{"would pause for more than", "--max-pause 3m"}},
		{"the disk doesn't take writes", func(b *box, u *Upgrader) {
			u.writeSpeed = func(string, int64) (float64, error) { return 0, errors.New("read-only file system") }
		}, []string{"read-only file system"}},
		{"the database can't be copied", func(b *box, u *Upgrader) {
			u.at = func(step string) {
				if step == "binaries copied" {
					must(b.t, os.RemoveAll(u.work))
				}
			}
		}, []string{"copy aside", "copy the database"}},
		{"the encrypted copy can't be written", func(b *box, u *Upgrader) {
			u.at = func(step string) {
				if step == "database copied" {
					ds, _ := filepath.Glob(filepath.Join(b.paths.Backups, ".new-*"))
					must(b.t, os.MkdirAll(filepath.Join(ds[0], encryptedDB, "x"), 0o700))
				}
			}
		}, []string{"copy aside", "encrypt the copy"}},
		{"told to stop", func(b *box, u *Upgrader) {}, []string{"copy aside", "canceled"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := oldBox(t)
			u := b.upgrader(true, true)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.setup(b, u)
			if c.name == "told to stop" {
				u.at = func(step string) {
					if step == "manifest written" {
						cancel()
					}
				}
			}
			before := b.state()
			err := u.Run(ctx)
			if err == nil {
				t.Fatal("not refused")
			}
			for _, w := range append(c.want, "othing was changed") {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("the message lacks %q: %v", w, err)
				}
			}
			if len(b.sd.calls) != 0 {
				t.Errorf("systemctl was called: %v", b.sd.calls)
			}
			if b.state() != before {
				t.Errorf("a file changed:\n%s\nwas\n%s", b.state(), before)
			}
			if len(b.backups()) != 0 {
				t.Errorf("left in the backups: %v", b.backups())
			}
			if o := u.Outcome(); o.Backup != "" {
				t.Errorf("outcome %+v: the release would be skipped from now on", o)
			}
			b.noLeftovers(t)
		})
	}
}

// What can go wrong once the new server starts.
func TestUpgradeFailsAfterTheSwitch(t *testing.T) {
	notAnswering := func(b *box) {
		b.chk.server = func() error {
			if b.runsNew() {
				return errors.New("not answering")
			}
			return nil
		}
	}
	for _, c := range []struct {
		name  string
		setup func(b *box, u *Upgrader)
		back  bool
		want  string
	}{
		{"the migration fails", func(b *box, u *Upgrader) {
			notAnswering(b)
			u.Opts.HealthTimeout = time.Hour // it doesn't wait for that
			b.sd.onStart = func() {
				if b.runsNew() {
					b.progress(startup.Failed, 0, 0)
				}
			}
		}, true, "could not start"},
		{"it is never healthy", func(b *box, u *Upgrader) { notAnswering(b) }, true, "not answering"},
		{"the migration stands still", func(b *box, u *Upgrader) {
			notAnswering(b)
			b.sd.onStart = func() {
				if b.runsNew() {
					b.progress(startup.Migrating, 5, 10)
				}
			}
		}, true, "has not gone on for"},
		{"killed once, it finishes after its restart", func(b *box, u *Upgrader) {
			b.sd.onStart = func() {
				if b.runsNew() {
					b.progress(startup.Migrating, 5, 10)
				}
			}
			n := 0
			b.chk.server = func() error {
				if !b.runsNew() {
					return nil
				}
				switch n++; n {
				case 1:
					return errors.New("starting")
				case 2:
					b.progress(startup.Migrating, 1, 10)
					return errors.New("starting")
				case 3:
					b.serve()
				}
				return nil
			}
		}, false, ""},
		{"the scrub fails", func(b *box, u *Upgrader) {
			b.sd.onStart = func() {
				if b.runsNew() {
					st, err := store.Open(b.paths.StateDB, store.Options{Master: fixtureMaster})
					must(b.t, err)
					must(b.t, st.Close())
					b.progress(startup.Ready, 0, 0)
				}
			}
		}, false, "old plain text of before v0.20.0 is still"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := oldBox(t)
			before := rows(t, b.paths.StateDB)
			var log bytes.Buffer
			u := b.upgrader(true, false)
			u.Log = &log
			c.setup(b, u)
			err := u.Run(context.Background())
			m := b.lastManifest(t)
			b.noLeftovers(t)
			if !c.back {
				if err != nil || m.Server != PartUpgraded || !b.runsNew() {
					t.Fatalf("%v, %+v", err, m)
				}
				if c.want != "" && !strings.Contains(strings.Join(m.Warnings, "\n"), c.want) {
					t.Errorf("warnings %q", m.Warnings)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) || m.Server != PartRolledBack || b.runsNew() {
				t.Fatalf("%v, %+v", err, m)
			}
			if rows(t, b.paths.StateDB) != before {
				t.Error("the database is not what it was")
			}
			if !strings.Contains(log.String(), "plain text again") {
				t.Errorf("the log doesn't say what the database holds now:\n%s", log.String())
			}
		})
	}
}

// A rollback that can't open its database stops nothing and changes nothing,
// and says with what it can be opened.
func TestRollbackThatCantOpenItsDatabase(t *testing.T) {
	for name, damage := range map[string]func(b *box, dir string){
		"another key": func(b *box, dir string) {
			must(b.t, os.WriteFile(b.paths.MasterKey, bytes.Repeat([]byte{9}, 32), 0o600))
		},
		"a damaged backup": func(b *box, dir string) { must(b.t, os.Truncate(filepath.Join(dir, encryptedDB), 100_000)) },
		"no database":      func(b *box, dir string) { must(b.t, os.Remove(filepath.Join(dir, encryptedDB))) },
	} {
		t.Run(name, func(t *testing.T) {
			b := oldBox(t)
			must(t, b.upgrader(true, false).Run(context.Background()))
			dir := b.dirs()[0]
			damage(b, dir)
			b.sd.calls = nil
			before := b.state()
			u := b.upgrader(true, false)
			rp, err := u.PlanRollback("", true, false)
			must(t, err)
			err = u.Rollback(context.Background(), rp)
			if err == nil || !strings.Contains(err.Error(), "nothing was stopped, and no file was restored") ||
				!strings.Contains(err.Error(), filepath.Join(b.paths.Releases, "dev", ServerBin)+" decrypt-backup "+dir) {
				t.Errorf("err = %v", err)
			}
			if len(b.sd.calls) != 0 || b.state() != before {
				t.Errorf("something changed: %v\n%s\nwas\n%s", b.sd.calls, b.state(), before)
			}
			b.noLeftovers(t)
		})
	}
}

// markers are texts and values that the fixture has as plain text.
func markers(t *testing.T, path string) [][]byte {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	found := regexp.MustCompile(`marker-[a-z-]+`).FindAll(b, -1)
	if len(found) < 5 {
		t.Fatalf("the fixture has only %d markers", len(found))
	}
	return found
}

func TestUpgradeBackupHasNoPlaintext(t *testing.T) {
	b := oldBox(t)
	plain := markers(t, b.paths.StateDB)
	write(t, filepath.Join(filepath.Dir(b.paths.StateDB), "audit.key"), "the audit log's key")
	must(t, b.upgrader(true, true).Run(context.Background()))
	n := 0
	must(t, filepath.WalkDir(b.paths.Backups, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		got := b.read(p)
		for _, bad := range append(plain, fixtureMaster, []byte("SQLite format 3"), []byte("the audit log's key")) {
			if bytes.Contains(got, bad) {
				t.Errorf("%s holds %q", p, bad)
			}
		}
		return nil
	}))
	if n < 5 {
		t.Errorf("only %d files in the backup", n)
	}
	b.noLeftovers(t)
}

// The label is in the manifest, so the folder's name doesn't matter; and a
// file of one backup is no other's.
func TestRenamedBackupFolderOpens(t *testing.T) {
	b := oldBox(t)
	before := rows(t, b.paths.StateDB)
	must(t, b.upgrader(true, false).Run(context.Background()))
	moved := filepath.Join(filepath.Dir(b.paths.Backups), "kept elsewhere")
	must(t, os.Rename(b.dirs()[0], moved))
	m, err := readManifest(moved)
	must(t, err)

	other := &manifest{Format: formatV2, KeyID: m.KeyID, Label: newLabel(), DB: true}
	if _, err := b.upgrader(true, false).openBackupDB(moved, other); !errors.Is(err, errNotOpened) {
		t.Errorf("opened under another backup's label: %v", err)
	}
	next := bytes.Repeat([]byte{9}, 32)
	enc := filepath.Join(moved, encryptedDB)
	must(t, atrest.RewrapFile(enc, fixtureMaster, next, m.Label+"/"+encryptedDB))
	must(t, atrest.RewrapFile(enc, next, fixtureMaster, m.Label+"/"+encryptedDB))

	u := b.upgrader(true, false)
	rp, err := u.PlanRollback(moved, false, false)
	must(t, err)
	must(t, u.Rollback(context.Background(), rp))
	if rows(t, b.paths.StateDB) != before {
		t.Error("the database is not what it was")
	}
}

// v0.18 looks for manifest.json alone.
func TestV018RollbackSeesNoEncryptedBackup(t *testing.T) {
	b := oldBox(t)
	must(t, b.upgrader(true, true).Run(context.Background()))
	if p := filepath.Join(b.dirs()[0], "manifest.json"); fileExists(p) {
		t.Errorf("%s is there, and the database that it speaks of is not", p)
	}
}

func TestRollbackRestoresExactly(t *testing.T) {
	b := oldBox(t)
	before := rows(t, b.paths.StateDB)
	must(t, b.upgrader(true, false).Run(context.Background()))
	if rows(t, b.paths.StateDB) == before {
		t.Fatal("the upgrade changed nothing")
	}
	// The new server left a WAL: it must not be applied to the old database.
	must(t, os.WriteFile(b.paths.StateDB+"-shm", nil, 0o600))
	var log bytes.Buffer
	u := b.upgrader(true, false)
	u.Log = &log
	rp, err := u.PlanRollback("", false, false)
	must(t, err)
	must(t, u.Rollback(context.Background(), rp))
	if rows(t, b.paths.StateDB) != before {
		t.Error("the database is not what it was")
	}
	fi, err := os.Stat(b.paths.StateDB)
	must(t, err)
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if !strings.Contains(log.String(), "plain text again") {
		t.Errorf("log:\n%s", log.String())
	}
}

// A backup of a release before v0.20.0 has the plain database and the key.
func TestRollbackToAnOlderBackup(t *testing.T) {
	b := oldBox(t)
	before := rows(t, b.paths.StateDB)
	old := b.read(b.paths.StateDB)
	must(t, b.upgrader(true, false).Run(context.Background()))
	dir := b.dirs()[0]
	m, err := readManifest(dir)
	must(t, err)
	must(t, os.Remove(filepath.Join(dir, manifestV2)))
	must(t, os.Remove(filepath.Join(dir, encryptedDB)))
	m.Format, m.KeyID, m.Label, m.Schema = 0, "", "", 0
	must(t, writeManifest(dir, m))
	must(t, os.WriteFile(filepath.Join(dir, plainDB), old, 0o600))
	must(t, os.WriteFile(filepath.Join(dir, keyCopy), fixtureMaster, 0o600))
	u := b.upgrader(true, false)
	rp, err := u.PlanRollback("", false, false)
	must(t, err)
	must(t, u.Rollback(context.Background(), rp))
	if rows(t, b.paths.StateDB) != before || !bytes.Equal(b.read(b.paths.MasterKey), fixtureMaster) {
		t.Error("the database or its key is not what it was")
	}
}

// After a rotation of the master key, the box keeps its key: an older backup's
// database, whose copy of the key is the old one, is made to open with it.
func TestRollbackToAnOlderBackupKeepsTheBoxKey(t *testing.T) {
	b := oldBox(t)
	old := b.read(b.paths.StateDB)
	must(t, b.upgrader(true, false).Run(context.Background()))
	dir := b.dirs()[0]
	m, err := readManifest(dir)
	must(t, err)
	must(t, os.Remove(filepath.Join(dir, manifestV2)))
	must(t, os.Remove(filepath.Join(dir, encryptedDB)))
	m.Format, m.KeyID, m.Label, m.Schema = 0, "", "", 0
	must(t, writeManifest(dir, m))
	must(t, os.WriteFile(filepath.Join(dir, plainDB), old, 0o600))
	must(t, os.WriteFile(filepath.Join(dir, keyCopy), fixtureMaster, 0o600))
	rotated := bytes.Repeat([]byte{9}, 32)
	must(t, os.WriteFile(b.paths.MasterKey, rotated, 0o600))
	u := b.upgrader(true, false)
	rp, err := u.PlanRollback("", false, false)
	must(t, err)
	must(t, u.Rollback(context.Background(), rp))
	if !bytes.Equal(b.read(b.paths.MasterKey), rotated) {
		t.Error("the box's key was replaced")
	}
	if err := store.CheckKey(context.Background(), b.paths.StateDB, store.Options{Master: rotated}); err != nil {
		t.Errorf("the database doesn't open with the box's key: %v", err)
	}
	if !bytes.Equal(b.read(filepath.Join(dir, keyCopy)), fixtureMaster) {
		t.Error("the backup's own copy changed")
	}
}

// Release folders that a backup of either kind needs stay.
func TestPruneKnowsBothManifests(t *testing.T) {
	b := newBox(t)
	for i, format := range []int{0, formatV2} {
		rel := filepath.Join(b.paths.Releases, fmt.Sprintf("v0.%d.0", i+1))
		must(t, os.MkdirAll(rel, 0o755))
		dir := filepath.Join(b.paths.Backups, fmt.Sprintf("2026010%dT000000Z", i+1))
		must(t, os.MkdirAll(dir, 0o700))
		must(t, writeManifest(dir, &manifest{Server: PartUpgraded, Format: format, Label: newLabel(), Links: map[string]string{ServerBin: filepath.Join(rel, ServerBin)}}))
	}
	must(t, os.MkdirAll(filepath.Join(b.paths.Releases, "v0.9.0"), 0o755))
	must(t, b.upgrader(true, false).Run(context.Background()))
	for rel, stays := range map[string]bool{"v0.1.0": true, "v0.2.0": true, "v0.9.0": false} {
		if fileExists(filepath.Join(b.paths.Releases, rel)) != stays {
			t.Errorf("%s: there %v, want %v", rel, !stays, stays)
		}
	}
}

// The agent alone has nothing to do with the database or its key.
func TestAgentOnlyUpgradeUnchanged(t *testing.T) {
	b := newBox(t)
	must(t, os.RemoveAll(filepath.Dir(b.paths.StateDB)))
	b.paths.StateDB, b.paths.MasterKey = "", ""
	u := b.upgrader(false, true)
	u.SetTempDir = func(string) error { t.Error("a working folder was made"); return nil }
	must(t, u.Run(context.Background()))
	dir := b.dirs()[0]
	if !fileExists(filepath.Join(dir, manifestV1)) || fileExists(filepath.Join(dir, manifestV2)) || fileExists(filepath.Join(dir, encryptedDB)) {
		t.Errorf("the backup is another than before")
	}
	b.noLeftovers(t)
}

// Just under what is needed nothing is stopped, and the message names the
// folder, what is free and what is needed.
func TestNotEnoughSpace(t *testing.T) {
	for _, c := range []struct {
		name string
		one  bool // one disk for both folders
	}{{"one disk", true}, {"two disks", false}} {
		t.Run(c.name, func(t *testing.T) {
			b := oldBox(t)
			state := filepath.Dir(b.paths.StateDB)
			size, err := store.DatabaseSize(b.paths.StateDB)
			must(t, err)
			step, reserve := store.SpaceFor(store.SpaceToEncrypt, size)
			backup := 2*size + 2*int64(len(oldServer)+len(oldAgent))
			work := size + step + reserve
			try := func(forState, forBackups int64) error {
				u := b.upgrader(true, false)
				u.sameDisk = func(string, string) bool { return c.one }
				u.diskFree = func(dir string) (int64, bool) {
					if dir == state {
						return forState, true
					}
					return forBackups, true
				}
				return u.Run(context.Background())
			}
			needState, needBackups := step+reserve, max(backup, work)
			if c.one {
				needState += backup
			}
			for _, x := range []struct {
				state, backups int64
				dir            string
			}{{needState - 1, needBackups, state}, {needState, needBackups - 1, b.paths.Backups}, {needState, 2*size - 1, b.paths.Backups}} {
				err := try(x.state, x.backups)
				full := new(store.NoSpaceError)
				if !errors.As(err, &full) || full.Dir != x.dir || !strings.Contains(err.Error(), x.dir) || len(b.sd.calls) != 0 {
					t.Errorf("with %+v: %v; calls %v", x, err, b.sd.calls)
				}
			}
			if err := try(needState, needBackups); err != nil {
				t.Errorf("with just enough: %v", err)
			}
		})
	}
}

// clockBox is a box whose waits take no time: each sleep moves its clock, and
// tick runs with the time since the new server was started.
func clockBox(t *testing.T, tick func(b *box, since time.Duration) error) (*box, *Upgrader, *time.Duration) {
	b := oldBox(t)
	u := b.upgrader(true, false)
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	started, waited := time.Time{}, time.Duration(0)
	u.Now = func() time.Time { return now }
	u.sleep = func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil }
	u.Opts.HealthTimeout, u.Opts.Poll, u.Opts.Settle = time.Minute, time.Second, time.Second
	b.sd.onStart = func() {
		if b.runsNew() {
			started = now
		}
	}
	b.chk.server = func() error {
		if !b.runsNew() {
			return nil
		}
		waited = now.Sub(started)
		return tick(b, waited)
	}
	return b, u, &waited
}

// The wait for the new server lasts as long as its work goes on, and the
// person sees how far it is.
func TestHealthWaitsForProgress(t *testing.T) {
	starting := errors.New("503 starting")
	t.Run("a scrub of 5 minutes", func(t *testing.T) {
		b, u, _ := clockBox(t, func(b *box, since time.Duration) error {
			if since >= 5*time.Minute {
				return nil
			}
			b.progress(startup.Scrubbing, 0, 0)
			return starting
		})
		var said []string
		u.Progress = func(msg string) { said = append(said, msg) }
		must(t, u.Run(context.Background()))
		if !b.runsNew() || len(said) < 3 || !strings.Contains(strings.Join(said, "\n"), "removing old plain text") || !strings.Contains(said[0], "will pause for about") ||
			!strings.Contains(said[0], "control plane") || !strings.Contains(said[0], "its restart included") {
			t.Errorf("said %q", said)
		}
	})
	for _, c := range []struct {
		name     string
		from, to time.Duration
		want     string
		tick     func(b *box, since time.Duration)
	}{
		{"a heartbeat that stops", 2 * time.Minute, 3 * time.Minute, "has not gone on for 1m0s", func(b *box, since time.Duration) {
			if since < 2*time.Minute {
				b.progress(startup.Migrating, int64(since/time.Second), 1000)
			}
		}},
		{"ready, and never healthy", 2 * time.Minute, 3 * time.Minute, "starting", func(b *box, since time.Duration) {
			if since < time.Minute {
				b.progress(startup.Migrating, int64(since/time.Second), 1000)
			} else {
				b.progress(startup.Ready, 0, 0)
			}
		}},
		{"work without an end", 30 * time.Minute, 31 * time.Minute, "not ready after 30m0s", func(b *box, since time.Duration) {
			b.progress(startup.Migrating, int64(since/time.Second), 100_000)
		}},
		{"a server that dies each time", 0, 5 * time.Minute, "began its work on the database 4 times", func(b *box, since time.Duration) {
			b.progress(startup.Migrating, int64(since/time.Second)%20, 1000)
		}},
		{"no word at all", time.Minute, 2 * time.Minute, "starting", func(*box, time.Duration) {}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, u, waited := clockBox(t, func(b *box, since time.Duration) error { c.tick(b, since); return starting })
			// Of an earlier start: it says nothing about this one.
			b.progress(startup.Failed, 0, 0)
			err := u.Run(context.Background())
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "rolled back to the previous release") || b.runsNew() {
				t.Errorf("err = %v", err)
			}
			if *waited < c.from || *waited > c.to {
				t.Errorf("gave up after %s, want %s to %s", *waited, c.from, c.to)
			}
		})
	}
}

// upgradeStops are the steps of an upgrade that the kill tests stop at, every
// one, from each release.
var upgradeStops = []string{"rehearsal copied", "rehearsed", "release installed", "binaries copied", "database copied", "database encrypted", "manifest written",
	"backed up", "units written", "linked", "daemon-reload", "restart " + units.Server, "started", "enable " + units.Socket + " " + units.Server}

// Both kinds of a run, stopped at any step as by a power cut, leave the old
// release with its whole database, or the new one with a database it can open;
// and the next upgrade or rollback gets there, and clears up.
func TestStoppedAtEachStep(t *testing.T) {
	if os.Getenv("SG_KILL_ROOT") != "" {
		killedRun(t)
		return
	}
	steps := map[string][]string{
		"upgrade": upgradeStops,
		// The server wrote after its database was copied: it is copied again.
		"written":  {"database copied again", "linked", "restart " + units.Server},
		"rollback": {"backup opened", "stop " + units.Socket + " " + units.Server, "new server stopped", "WAL folded", "WAL set aside", "database replaced", "binary back", "WAL marker removed", "started"},
	}
	for kind, list := range steps {
		for _, step := range list {
			t.Run(kind+"/"+step, func(t *testing.T) {
				t.Parallel()
				b := oldBox(t)
				before := rows(t, b.paths.StateDB)
				if kind == "written" {
					before = rowsWritten(t, b.paths.StateDB)
				}
				cmd := exec.Command(os.Args[0], "-test.run=^TestStoppedAtEachStep$")
				cmd.Env = append(os.Environ(), "SG_KILL_ROOT="+filepath.Dir(b.paths.Bin), "SG_KILL_AT="+step, "SG_KILL_KIND="+kind)
				out, err := cmd.CombinedOutput()
				if ee := new(exec.ExitError); !errors.As(err, &ee) || ee.ExitCode() != 77 {
					t.Fatalf("it wasn't stopped at that step: %v\n%s", err, out)
				}
				// What would start now, starts: a reboot. Once the WAL is set
				// aside, a release that knows the marker refuses until the
				// previous binary is back, and the rollback is run again.
				refusing := kind == "rollback" && (step == "WAL set aside" || step == "database replaced" || step == "binary back")
				if err := StoppedRollback(b.paths.StateDB); (err != nil) != refusing || err != nil && !strings.Contains(err.Error(), "sudo sheerglassd rollback") {
					t.Errorf("a start: %v", err)
				}
				// The new release never starts on the backup's database.
				if kind == "rollback" && b.runsNew() && !refusing && (step == "database replaced" || step == "binary back" || step == "WAL marker removed") {
					t.Error("the new release would start on the backup's database")
				}
				if b.runsNew() {
					b.serve()
				} else if rows(t, b.paths.StateDB) != before {
					t.Fatal("the old release would start with another database")
				}
				u := b.unhurried()
				if kind != "rollback" {
					must(t, u.Run(context.Background()))
					if !b.runsNew() {
						t.Error("the next upgrade did not get there")
					}
				} else {
					rp, err := u.PlanRollback("", true, false)
					must(t, err)
					must(t, u.Rollback(context.Background(), rp))
					if b.runsNew() || rows(t, b.paths.StateDB) != before {
						t.Error("the next rollback did not get there")
					}
				}
				b.noLeftovers(t)
			})
		}
	}
}

// The kill at every step from each release that a box may run before v0.20.0,
// with the database that release made, and a new release that signs as soon as
// it starts: whatever runs afterwards has its whole database, the old release
// never has a signing key or heads beside it (they are put aside, and named),
// and the new one's log checks out on a clean machine (a copy, checked by a
// process of its own).
func TestStoppedAtEachStepFromEachRelease(t *testing.T) {
	if os.Getenv("SG_KILL_ROOT") != "" {
		killedRun(t)
		return
	}
	steps := map[string][]string{
		"upgrade": upgradeStops,
		"rollback": {"backup opened", "new server stopped", "went back noted", "WAL folded", "WAL set aside", "database replaced",
			"audit file put aside", "audit files back", "binary back", "WAL marker removed", "started"},
	}
	for _, rel := range []string{"v0_19_1", "v0_18_1", "v0_17_4"} {
		for kind, list := range steps {
			for _, step := range list {
				t.Run(rel+"/"+kind+"/"+step, func(t *testing.T) {
					t.Parallel()
					b := oldBoxOf(t, rel)
					b.signs = true
					before := rows(t, b.paths.StateDB)
					cmd := exec.Command(os.Args[0], "-test.run=^TestStoppedAtEachStepFromEachRelease$")
					cmd.Env = append(os.Environ(), "SG_KILL_ROOT="+filepath.Dir(b.paths.Bin), "SG_KILL_AT="+step, "SG_KILL_KIND="+kind, "SG_KILL_SIGNS=1")
					out, err := cmd.CombinedOutput()
					if ee := new(exec.ExitError); !errors.As(err, &ee) || ee.ExitCode() != 77 {
						t.Fatalf("it wasn't stopped at that step: %v\n%s", err, out)
					}
					if StoppedRollback(b.paths.StateDB) == nil {
						if b.runsNew() {
							b.serve()
						} else {
							b.oldHasNoKey(t)
							if kind == "upgrade" && rows(t, b.paths.StateDB) != before {
								t.Fatal("the old release would start with another database")
							}
						}
					}
					u := b.unhurried()
					if kind == "upgrade" {
						must(t, u.Run(context.Background()))
						if !b.runsNew() {
							t.Fatal("the next upgrade did not get there")
						}
						b.checkedOnACleanMachine(t)
					} else {
						rp, err := u.PlanRollback("", true, false)
						must(t, err)
						must(t, u.Rollback(context.Background(), rp))
						if b.runsNew() || rows(t, b.paths.StateDB) != before {
							t.Error("the next rollback did not get there")
						}
						b.oldHasNoKey(t)
						// And forward again: a new log, whose first seal names
						// what was put aside.
						must(t, b.unhurried().Run(context.Background()))
						b.checkedOnACleanMachine(t)
					}
					b.noLeftovers(t)
				})
			}
		}
	}
}

// unhurried is upgrader(true, false) for the tests of a stop at each step,
// whose rehearsal may take as long as the machine makes it. The pause it
// estimates is right for the build that rehearses (pauseOf), and refusing
// one over Options.MaxPause is right on a box; but under the race detector,
// beside the other parallel subtests, a rehearsal of these databases took 30
// to 45 s, and the estimate passed the box's 2 minutes. These tests are about
// the stops: their limit is one no machine's speed reaches, so that what
// they check never depends on time passing (the limit itself is tested with
// a write speed and a MaxPause of its own).
func (b *box) unhurried() *Upgrader {
	u := b.upgrader(true, false)
	u.Opts.MaxPause = time.Hour
	return u
}

// oldHasNoKey: beside a database of a release that signs nothing there is no
// signing key and no heads file; what was there is put aside, under the names
// audit.went-back.json gives.
func (b *box) oldHasNoKey(t *testing.T) {
	t.Helper()
	for _, n := range []string{audit.KeyFile, audit.NextKeyFile, audit.HeadsFile, audit.NextHeadsFile} {
		if b.fileOf(n) != "" {
			t.Errorf("%s is beside the old release's database", n)
		}
	}
	if w, ok, err := audit.ReadWentBack(filepath.Dir(b.paths.StateDB)); err != nil {
		t.Error(err)
	} else if ok {
		for _, n := range w.PutAside {
			if b.fileOf(n) == "" {
				t.Errorf("%s, put aside, is gone", n)
			}
		}
	}
}

// checkedOnACleanMachine copies the state folder and checks its audit logs
// there, as sheerglassd audit-check does: intact, signed.
func (b *box) checkedOnACleanMachine(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	state := filepath.Dir(b.paths.StateDB)
	ents, err := os.ReadDir(state)
	must(t, err)
	for _, e := range ents {
		if e.Type().IsRegular() && (strings.HasPrefix(e.Name(), "state.db") || strings.HasPrefix(e.Name(), "audit.")) && !strings.HasSuffix(e.Name(), "-shm") {
			must(t, os.WriteFile(filepath.Join(dir, e.Name()), b.read(filepath.Join(state, e.Name())), 0o600))
		}
	}
	st, err := store.OpenCurrent(context.Background(), filepath.Join(dir, "state.db"), store.Options{Master: fixtureMaster})
	must(t, err)
	defer st.Close()
	r, err := audit.New(st, audit.WithSigner(audit.FileSigner(dir, fixtureMaster))).CheckAll(context.Background(), 0)
	must(t, err)
	if r.State() != audit.Intact || r.LogID == "" {
		t.Errorf("on a clean machine the log is %s (log id %q): %+v", r.State(), r.LogID, r.Problems)
	}
}

// killedRun is the process that TestStoppedAtEachStep stops, on its box.
func killedRun(t *testing.T) {
	root, at, kind := os.Getenv("SG_KILL_ROOT"), os.Getenv("SG_KILL_AT"), os.Getenv("SG_KILL_KIND")
	b := &box{t: t, signs: os.Getenv("SG_KILL_SIGNS") != "", paths: Paths{Bin: filepath.Join(root, "bin"), Releases: filepath.Join(root, "releases"), UnitDir: filepath.Join(root, "units"),
		StateDB: filepath.Join(root, "state", "state.db"), MasterKey: filepath.Join(root, "state", "master.key"), Backups: filepath.Join(root, "backups")},
		stage: filepath.Join(root, "stage"), chk: &fakeCheck{server: func() error { return nil }}}
	rolling := false
	stop := func(step string) {
		rolling = rolling || step == "backup opened"
		if kind == "written" && step == "backed up" {
			writeMeanwhile(t, b.paths.StateDB)
		}
		if step == at && (kind != "rollback" || rolling) {
			os.Exit(77)
		}
	}
	b.sd = &fakeSystemd{active: map[string]bool{units.Server: true, units.Agent: true, units.Socket: true}, fail: map[string]error{}}
	b.sd.onStart = func() {
		b.serve()
		stop("started")
	}
	if kind == "rollback" {
		b.chk.server = func() error {
			if b.runsNew() {
				return errors.New("not answering")
			}
			return nil
		}
	}
	u := b.unhurried()
	u.Systemd, u.at = stopAfter{b.sd, stop}, stop
	t.Fatal("not stopped: ", u.Run(context.Background()))
}

// stopAfter calls stop after each systemctl call.
type stopAfter struct {
	*fakeSystemd
	stop func(string)
}

func (s stopAfter) Systemctl(ctx context.Context, args ...string) error {
	err := s.fakeSystemd.Systemctl(ctx, args...)
	s.stop(strings.Join(args, " "))
	return err
}

// The refusal of a box that a killed upgrade left unhealthy says how to go on.
func TestUnfinishedUpgradeIsNamed(t *testing.T) {
	b := oldBox(t)
	must(t, b.upgrader(true, false).Run(context.Background()))
	dir := b.dirs()[0]
	m, err := readManifest(dir)
	must(t, err)
	m.Server = PartUpgrading
	must(t, writeManifest(dir, m))
	write(t, filepath.Join(b.stage, ServerBin), "\x7fELF another")
	b.chk.server = func() error { return errors.New("not answering") }
	err = b.upgrader(true, false).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "sudo sheerglassd rollback") || !strings.Contains(err.Error(), dir) {
		t.Errorf("err = %v", err)
	}
}

// Where the old WAL can't be folded into the old database, it still goes before
// the backup takes its place: SQLite would apply it to the backup's file.
func TestRollbackRemovesAWALThatWontFold(t *testing.T) {
	b := oldBox(t)
	before := rows(t, b.paths.StateDB)
	must(t, b.upgrader(true, false).Run(context.Background()))
	var wal []byte
	onDB(t, b.paths.StateDB, func(db *sql.DB) {
		for _, q := range []string{`PRAGMA wal_autocheckpoint=0`, `CREATE TABLE written_since(x)`, `INSERT INTO written_since VALUES ('new')`} {
			_, err := db.Exec(q)
			must(t, err)
		}
		wal = b.read(b.paths.StateDB + "-wal")
	})
	if len(wal) == 0 {
		t.Fatal("no WAL to try it with")
	}
	must(t, os.WriteFile(b.paths.StateDB+"-wal", wal, 0o600))
	// Stopped once the WAL is aside: the new release's database is whole again
	// with it, and the next rollback gets there.
	u := b.upgrader(true, false)
	u.foldWAL = func(context.Context, string) error { return errors.New("it can't be folded") }
	u.at = func(step string) {
		if step == "WAL set aside" {
			panic(step)
		}
	}
	rp, err := u.PlanRollback("", false, false)
	must(t, err)
	func() {
		defer func() { recover() }()
		u.Rollback(context.Background(), rp)
	}()
	if got := b.read(filepath.Join(filepath.Dir(b.paths.StateDB), ".state.db-wal.aside")); !bytes.Equal(got, wal) {
		t.Fatal("the WAL wasn't set aside whole")
	}
	u = b.upgrader(true, false)
	u.foldWAL = func(context.Context, string) error { return errors.New("it can't be folded") }
	rp, err = u.PlanRollback("", false, false)
	must(t, err)
	must(t, u.Rollback(context.Background(), rp))
	b.noLeftovers(t)
	if fi, err := os.Stat(b.paths.StateDB + "-wal"); err == nil && fi.Size() > 0 {
		t.Error("the old WAL is still there")
	}
	if rows(t, b.paths.StateDB) != before {
		t.Error("the database is not what it was")
	}
}

// A backup that doesn't read back as what was copied stops the upgrade before
// anything changed.
func TestBackupThatDoesntReadBackStops(t *testing.T) {
	b := oldBox(t)
	before := b.state()
	old := encryptWritten
	t.Cleanup(func() { encryptWritten = old })
	encryptWritten = func(p string) {
		body := b.read(p)
		body[len(body)/2] ^= 1
		must(t, os.WriteFile(p, body, 0o600))
	}
	err := b.upgrader(true, false).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "read it back") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("err = %v", err)
	}
	for _, c := range b.sd.calls {
		if strings.HasPrefix(c, "stop") || strings.HasPrefix(c, "restart") {
			t.Errorf("%s was called", c)
		}
	}
	if b.state() != before || len(b.dirs()) != 0 {
		t.Errorf("something changed: %v", b.dirs())
	}
	b.noLeftovers(t)
}

// writeMeanwhile is a write of the old server's after its database was copied.
func writeMeanwhile(t *testing.T, path string) {
	t.Helper()
	onDB(t, path, func(db *sql.DB) {
		for _, q := range []string{`CREATE TABLE IF NOT EXISTS written_meanwhile(x)`, `INSERT INTO written_meanwhile VALUES ('a deploy')`} {
			_, err := db.Exec(q)
			must(t, err)
		}
	})
}

// rowsWritten is rows of the database at path once writeMeanwhile has written.
func rowsWritten(t *testing.T, path string) string {
	t.Helper()
	cp := filepath.Join(t.TempDir(), "copy.db")
	must(t, os.WriteFile(cp, readFile(t, path), 0o600))
	writeMeanwhile(t, cp)
	return rows(t, cp)
}

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	must(t, err)
	return b
}

// What the old server writes after its database was copied is in the backup:
// with the socket it is copied again right before the restart; without, after
// the server stopped.
func TestWritesDuringTheUpgradeAreKept(t *testing.T) {
	for name, socket := range map[string]bool{"with the socket": true, "stopped first": false} {
		t.Run(name, func(t *testing.T) {
			b := oldBox(t)
			b.sd.active[units.Socket] = socket
			want := rowsWritten(t, b.paths.StateDB)
			var log bytes.Buffer
			u := b.upgrader(true, false)
			u.Log = &log
			copies := 0
			u.at = func(step string) {
				switch step {
				case "backed up":
					writeMeanwhile(t, b.paths.StateDB)
				case "database copied", "database copied again":
					copies++
				}
			}
			must(t, u.Run(context.Background()))
			if copies != 2 {
				t.Errorf("copied %d times", copies)
			}
			if socket && !strings.Contains(log.String(), "a rollback loses at most what the old server wrote in the") {
				t.Errorf("log:\n%s", log.String())
			}
			u = b.upgrader(true, false)
			rp, err := u.PlanRollback("", true, false)
			must(t, err)
			must(t, u.Rollback(context.Background(), rp))
			if rows(t, b.paths.StateDB) != want {
				t.Error("the rollback lost what was written after the first copy")
			}
		})
	}
}

// Without a write, the copy isn't taken again.
func TestNoWriteNoSecondCopy(t *testing.T) {
	b := oldBox(t)
	u := b.upgrader(true, false)
	again := false
	u.at = func(step string) { again = again || step == "database copied again" }
	must(t, u.Run(context.Background()))
	if again {
		t.Error("copied again")
	}
}

// A write that overwrites WAL frames in place, after a checkpoint, leaves the
// WAL's size as it was; here its times are set back too. It is still seen, and
// the copy is taken again.
func TestOverwrittenWALFramesAreSeen(t *testing.T) {
	b := oldBox(t)
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(b.paths.StateDB))
	must(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)
	exec := func(qs ...string) {
		for _, q := range qs {
			_, err := db.Exec(q)
			must(t, err)
		}
	}
	// The running server: its WAL has frames, all in the file already.
	exec(`PRAGMA wal_autocheckpoint=0`, `CREATE TABLE written_meanwhile(x)`)
	for range 20 {
		exec(`INSERT INTO written_meanwhile VALUES (randomblob(3000))`)
	}
	exec(`PRAGMA wal_checkpoint(PASSIVE)`)
	want := ""
	u := b.upgrader(true, false)
	again := false
	u.at = func(step string) {
		switch step {
		case "backed up":
			stats := map[string]os.FileInfo{}
			for _, p := range []string{"", "-wal"} {
				fi, err := os.Stat(b.paths.StateDB + p)
				must(t, err)
				stats[p] = fi
			}
			exec(`DELETE FROM written_meanwhile WHERE rowid=1`)
			for p, fi := range stats {
				now, err := os.Stat(b.paths.StateDB + p)
				must(t, err)
				if now.Size() != fi.Size() {
					t.Fatalf("%s grew: the frames weren't overwritten", p)
				}
				must(t, os.Chtimes(b.paths.StateDB+p, fi.ModTime(), fi.ModTime()))
			}
			var n int
			must(t, db.QueryRow(`SELECT count(*) FROM written_meanwhile`).Scan(&n))
			want = fmt.Sprint(n)
		case "database copied again":
			again = true
		}
	}
	var closed sync.Once
	b.sd.onStart = func() {
		closed.Do(func() { must(t, db.Close()) })
		b.serve()
	}
	must(t, u.Run(context.Background()))
	if !again {
		t.Fatal("the write wasn't seen")
	}
	u = b.upgrader(true, false)
	rp, err := u.PlanRollback("", true, false)
	must(t, err)
	must(t, u.Rollback(context.Background(), rp))
	got := ""
	onDB(t, b.paths.StateDB, func(db *sql.DB) {
		var n int
		must(t, db.QueryRow(`SELECT count(*) FROM written_meanwhile`).Scan(&n))
		got = fmt.Sprint(n)
	})
	if got != want {
		t.Errorf("%s rows after the rollback, want %s", got, want)
	}
}

// What a killed second copy left in a backup goes at the next run.
func TestLeftoverNextCopyRemoved(t *testing.T) {
	b := oldBox(t)
	must(t, b.upgrader(true, false).Run(context.Background()))
	dir := b.dirs()[0]
	for _, n := range []string{"." + encryptedDB + ".next", ".." + encryptedDB + ".next.new-123", "." + encryptedDB + ".new-456"} {
		write(t, filepath.Join(dir, n), "x")
	}
	keep := filepath.Join(dir, "notes")
	write(t, keep, "mine")
	u := b.upgrader(true, false)
	u.defaults()
	must(t, u.clean())
	ents, err := os.ReadDir(dir)
	must(t, err)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") {
			t.Errorf("%s is left", e.Name())
		}
	}
	if !fileExists(keep) {
		t.Error("something else went")
	}
}

// The told pause is the control plane's whole time away: the restart around the
// migration as well as the migration, never less than what the trial with real
// binaries measured for what its rehearsal took (Task 23: a rehearsal of about
// 2 s was 6.7 s away, one of about 15 s was 31.5 s).
func TestToldPauseIncludesTheRestart(t *testing.T) {
	for _, c := range []struct{ work, measured time.Duration }{
		{2 * time.Second, 6700 * time.Millisecond},
		{time.Second, 6600 * time.Millisecond},
		{15 * time.Second, 31500 * time.Millisecond},
	} {
		if got := pauseOf(c.work); got < c.measured {
			t.Errorf("work %s: told %s, measured %s", c.work, got, c.measured)
		}
	}
	// What is said is TestHealthWaitsForProgress's.
}
