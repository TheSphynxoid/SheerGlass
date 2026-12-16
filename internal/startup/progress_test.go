package startup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

func TestProgressRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if _, err := Read(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no file: %v", err)
	}
	want := Progress{"v0.19.0", Checking, 3, 9, time.Unix(1, 2).UTC()}
	for _, p := range []Progress{{Phase: Migrating}, want} {
		if err := Write(dir, p); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := Read(dir); err != nil || got != want {
		t.Errorf("%+v, %v", got, err)
	}
	es, err := os.ReadDir(dir)
	if err != nil || len(es) != 1 {
		t.Errorf("the folder has %v, %v", es, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, File)); err != nil || os.PathSeparator == '/' && fi.Mode().Perm() != 0o600 {
		t.Errorf("%v, %v", fi.Mode(), err)
	}
}

func TestProgressReadRefusesALink(t *testing.T) {
	dir, other := t.TempDir(), t.TempDir()
	if err := Write(other, Progress{Phase: Ready}); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(other, File), filepath.Join(dir, File)); err != nil {
		t.Skip("no links here:", err)
	}
	if p, err := Read(dir); err == nil {
		t.Errorf("read %+v through a link", p)
	}
	// Writing replaces the link, not what it leads to.
	if err := Write(dir, Progress{Phase: Failed}); err != nil {
		t.Fatal(err)
	}
	if p, err := Read(other); err != nil || p.Phase != Ready {
		t.Errorf("behind the link: %+v, %v", p, err)
	}
}

// The file is the server's, its reader root: nothing but the five words, a
// version and numbers gets in or out, and no error quotes what is there.
func TestProgressHoldsNoText(t *testing.T) {
	const marker = "hunter2"
	dir := t.TempDir()
	for _, p := range []Progress{{Phase: marker}, {}, {Phase: Ready, Version: marker + " and more"}, {Phase: Ready, Done: -1}} {
		if err := Write(dir, p); err == nil || strings.Contains(err.Error(), marker) {
			t.Errorf("Write(%+v): %v", p, err)
		}
	}
	for _, body := range []string{marker, `{"phase":"` + marker + `"}`, `{"phase":"ready","version":"\n` + marker + `"}`, `{"phase":"ready","done":"` + marker + `"}`,
		`{"phase":"ready"}` + strings.Repeat(" ", maxFile)} {
		if err := os.WriteFile(filepath.Join(dir, File), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if p, err := Read(dir); err == nil || strings.Contains(err.Error(), marker) || p != (Progress{}) {
			t.Errorf("%.40q is read as %+v, %v", body, p, err)
		}
	}
	if err := os.Remove(filepath.Join(dir, File)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, File), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir); err == nil {
		t.Error("a folder is read")
	}
}

func TestReporterRefreshesALongPhase(t *testing.T) {
	dir := t.TempDir()
	clk := clock.NewFake(time.Unix(1000, 0))
	r := NewReporter(dir, "v0.19.0", clk, t.Logf)
	at := func(want Progress) {
		t.Helper()
		want.Version = "v0.19.0"
		testwait.For(t, "the progress file", func() bool {
			p, err := Read(dir)
			return err == nil && p == want
		})
	}
	r.Phase(Migrating, 0, 10)
	at(Progress{Phase: Migrating, Total: 10, UpdatedAt: time.Unix(1000, 0).UTC()})
	r.Phase(Scrubbing, 0, 0)
	r.Phase(Scrubbing, 4, 5)
	at(Progress{Phase: Scrubbing, UpdatedAt: time.Unix(1000, 0).UTC()})
	for i := int64(1); i <= 3; i++ { // nothing new is reported meanwhile
		clk.BlockUntil(1)
		clk.Advance(refreshEvery)
		at(Progress{Phase: Scrubbing, Done: 4, Total: 5, UpdatedAt: time.Unix(1000+2*i, 0).UTC()})
	}
	r.End(Ready)
	r.End(Failed)
	r.Phase(Migrating, 1, 2)
	at(Progress{Phase: Ready, UpdatedAt: time.Unix(1006, 0).UTC()})
}
