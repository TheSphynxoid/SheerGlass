package upgrade

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/units"
)

const publicListen = "172.30.0.1:7701"

func (b *box) upgraderPublic(server bool) *Upgrader {
	u := b.upgrader(server, false)
	u.Opts.PublicListen = publicListen
	return u
}

// Any connection to the edge gateway would socket-activate the service, so
// every stop of the server stops the public socket with it.
func TestFirstUpgradeWithAPublicSocketStopsAndStartsItWithTheServer(t *testing.T) {
	b := newBox(t)
	must(t, b.upgraderPublic(true).Run(context.Background()))
	want := "daemon-reload|stop sheerglassd.socket sheerglassd-public.socket sheerglassd.service|start sheerglassd.socket|start sheerglassd-public.socket|start sheerglassd.service|" +
		"enable sheerglassd.socket sheerglassd-public.socket sheerglassd.service"
	if got := strings.Join(b.sd.calls, "|"); !strings.HasPrefix(got, want) {
		t.Fatalf("calls:\n got %s\nwant prefix %s", got, want)
	}
	// The unit was written, and the backup did not have one.
	if !fileExists(filepath.Join(b.paths.UnitDir, units.PublicSocket)) {
		t.Error("public socket not installed")
	}
}

// With the public socket's unit on the box, the stop-both path names it.
func TestStopBothIncludesAnExistingPublicSocket(t *testing.T) {
	b := newBox(t)
	write(t, filepath.Join(b.paths.UnitDir, units.PublicSocket), "old public socket")
	b.sd.active[units.PublicSocket] = true
	must(t, b.upgraderPublic(true).Run(context.Background()))
	if got := strings.Join(b.sd.calls, "|"); !strings.Contains(got, "|stop sheerglassd.socket sheerglassd-public.socket sheerglassd.service|") {
		t.Fatalf("calls = %s", got)
	}
}

func TestLaterUpgradeWithAnUnchangedPublicSocketRestartsBehindBoth(t *testing.T) {
	b := newBox(t)
	must(t, b.upgraderPublic(true).Run(context.Background()))
	write(t, filepath.Join(b.stage, ServerBin), "\x7fELF newer server")
	b.sd.calls = nil
	time.Sleep(1100 * time.Millisecond)
	must(t, b.upgraderPublic(true).Run(context.Background()))
	if got := strings.Join(b.sd.calls, "|"); got != "daemon-reload|restart sheerglassd.service|enable sheerglassd.socket sheerglassd-public.socket sheerglassd.service" {
		t.Fatalf("calls = %s", got)
	}
	m := b.lastManifest(t)
	if !m.PublicSocket {
		t.Error("the manifest did not record the public socket as active")
	}
}

func TestAChangedPublicSocketTakesTheStopBothPath(t *testing.T) {
	b := newBox(t)
	must(t, b.upgraderPublic(true).Run(context.Background()))
	write(t, filepath.Join(b.stage, ServerBin), "\x7fELF newer server")
	b.sd.calls = nil
	time.Sleep(1100 * time.Millisecond)
	u := b.upgraderPublic(true)
	u.Opts.PublicListen = "172.30.0.1:7702"
	must(t, u.Run(context.Background()))
	if got := strings.Join(b.sd.calls, "|"); !strings.Contains(got, "|stop sheerglassd.socket sheerglassd-public.socket sheerglassd.service|start sheerglassd.socket|start sheerglassd-public.socket|start sheerglassd.service|") {
		t.Fatalf("calls = %s", got)
	}
}

func (b *box) lastManifest(t *testing.T) *manifest {
	t.Helper()
	bk := b.backups()
	m, err := readManifest(filepath.Join(b.paths.Backups, bk[len(bk)-1]))
	must(t, err)
	return m
}

func (b *box) failNewServerAt(bin []byte) {
	b.chk.server = func() error {
		if bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), bin) {
			return errors.New("not answering")
		}
		return nil
	}
}

// A rollback to a release from before the public socket stops it with the
// server, disables it while its file exists and removes the file.
func TestRollbackToBeforeThePublicSocketRemovesIt(t *testing.T) {
	b := newBox(t)
	b.failNewServerAt(newServer)
	err := b.upgraderPublic(true).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err = %v", err)
	}
	calls := strings.Join(b.sd.calls, "|")
	// The rollback's stop is the second one.
	if strings.Count(calls, "stop sheerglassd.socket sheerglassd-public.socket sheerglassd.service") != 2 {
		t.Fatalf("calls = %s", calls)
	}
	if !strings.Contains(calls, "disable sheerglassd-public.socket") {
		t.Fatalf("the public socket was not disabled: %s", calls)
	}
	if fileExists(filepath.Join(b.paths.UnitDir, units.PublicSocket)) {
		t.Error("the public socket's unit was left behind")
	}
	if strings.LastIndex(calls, "start sheerglassd-public.socket") > strings.LastIndex(calls, "disable sheerglassd-public.socket") {
		t.Errorf("the public socket was started again after the rollback: %s", calls)
	}
}

// A rollback on a box that had the public socket running starts it before
// the service, and keeps its unit.
func TestRollbackRestartsAPublicSocketThatWasRunning(t *testing.T) {
	b := newBox(t)
	must(t, b.upgraderPublic(true).Run(context.Background()))
	time.Sleep(1100 * time.Millisecond)
	bad := []byte("\x7fELF broken release")
	write(t, filepath.Join(b.stage, ServerBin), string(bad))
	b.failNewServerAt(bad)
	b.sd.calls = nil
	u := b.upgraderPublic(true)
	u.Opts.PublicListen = "172.30.0.1:7702" // force the stop-both path
	err := u.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err = %v", err)
	}
	calls := strings.Join(b.sd.calls, "|")
	i := strings.LastIndex(calls, "start sheerglassd-public.socket")
	j := strings.LastIndex(calls, "start sheerglassd.service")
	if i < 0 || j < 0 || i > j {
		t.Fatalf("the public socket must start before the service: %s", calls)
	}
	if !fileExists(filepath.Join(b.paths.UnitDir, units.PublicSocket)) {
		t.Error("the public socket's unit was removed though the box had it")
	}
	if strings.Contains(calls, "disable sheerglassd-public.socket") {
		t.Errorf("a pre-existing public socket was disabled: %s", calls)
	}
}

// A rollback that cannot stop the public socket restores nothing.
func TestRollbackTouchesNothingWhenThePublicSocketWillNotStop(t *testing.T) {
	b := newBox(t)
	b.chk.server = func() error {
		if bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
			b.sd.fail["stop sheerglassd.socket sheerglassd-public.socket sheerglassd.service"] = errors.New("job timed out")
			return errors.New("not answering")
		}
		return nil
	}
	err := b.upgraderPublic(true).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no file was restored") {
		t.Fatalf("err = %v", err)
	}
	if !bytes.Equal(b.read(filepath.Join(b.paths.Bin, ServerBin)), newServer) {
		t.Fatal("files were restored under a running server")
	}
}

// A public socket that is active is stopped with the server even when its
// unit file is gone: it would start the service under the snapshot.
func TestStopSetIncludesAnActivePublicSocketWithoutItsFile(t *testing.T) {
	b := newBox(t)
	b.sd.active[units.PublicSocket] = true
	must(t, b.upgrader(true, false).Run(context.Background()))
	if got := strings.Join(b.sd.calls, "|"); !strings.Contains(got, "|stop sheerglassd.socket sheerglassd-public.socket sheerglassd.service|") {
		t.Fatalf("calls = %s", got)
	}
}
