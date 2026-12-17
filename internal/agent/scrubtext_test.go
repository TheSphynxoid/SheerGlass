package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// Text from Docker that quotes a secret value the agent gave a container, in
// any form, carries none of it into the log, the events or the report; a
// plain env value is left, and the error stays what it was for errors.Is.
func TestDockerTextLosesSecretValues(t *testing.T) {
	const secret, plain = "s3cr3t-api-key-value", "plain-setting"
	opened := &model.Assignment{Containers: []model.Container{{Name: "web",
		Env: map[string]string{"API_KEY": secret, "MODE": plain}, SecretEnv: []string{"API_KEY"}}}}
	s := newScrubber(opened)
	err := s.err(errors.Join(runtime.ErrRunHoldsNetwork, errors.New("invalid env API_KEY="+secret+" ("+base64.StdEncoding.EncodeToString([]byte(secret))+") MODE="+plain)))
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), base64.StdEncoding.EncodeToString([]byte(secret))[:8]) {
		t.Errorf("the error keeps the secret: %v", err)
	}
	if !strings.Contains(err.Error(), plain) {
		t.Errorf("a plain value is taken out too: %v", err)
	}
	if !errors.Is(err, runtime.ErrRunHoldsNetwork) {
		t.Error("errors.Is no longer sees through it")
	}
	if got := s.text("event: " + secret); strings.Contains(got, secret) {
		t.Errorf("an event keeps it: %q", got)
	}
	states := toStates([]runtime.Observed{{Name: "web", Error: "exited: " + secret}}, func() scrubber { return s })
	if strings.Contains(states[0].Error, secret) {
		t.Errorf("a state keeps it: %q", states[0].Error)
	}
}

// A run's error loses its secret values whatever their length, and its plain
// env values from 4 bytes: "1" stays ordinary text.
func TestRunErrorsKeepShortPlainValues(t *testing.T) {
	s := newRunServer(t)
	rt := newRunRuntime()
	rt.startErr = errors.New("run rn-50: create: port 8080 exited with code 1 (pin 7)")
	a, lines := newRunAgent(t, s, rt)
	nr := nodeRun("rn-50", "print", "x")
	nr.Container.Env = map[string]string{"PORT": "8080", "N": "1", "PIN": "7"}
	nr.Container.SecretEnv = []string{"PIN"}
	s.add(nr)
	runFor(t, a, finished(s, "rn-50"))
	f := s.state("rn-50").finish
	if !strings.Contains(f.Error, "code 1 ") || strings.Contains(f.Error, "8080") || strings.Contains(f.Error, "pin 7") {
		t.Errorf("finish error = %q, want the plain 8080 and the secret 7 out, the plain 1 in", f.Error)
	}
	for _, l := range lines() {
		if strings.Contains(l, "8080") || strings.Contains(l, "pin 7") {
			t.Errorf("log line keeps a value: %s", l)
		}
	}
}

// A container's error from Docker, in a report between applies (the
// periodic one, the watcher's), loses the held assignment's secret values,
// as an apply's report does (root review R2).
func TestReportsBetweenAppliesLoseSecretValues(t *testing.T) {
	const secret = "s3cr3t-api-key-value"
	held := &model.Assignment{Generation: 1, Containers: []model.Container{{Name: "web",
		Env: map[string]string{"API_KEY": secret, "MODE": "plain-setting"}, SecretEnv: []string{"API_KEY"}}}}
	observed := []runtime.Observed{{Name: "web", State: "exited",
		Error: "invalid env API_KEY=" + secret + " (" + base64.StdEncoding.EncodeToString([]byte(secret)) + ") MODE=plain-setting"}}
	check := func(t *testing.T, fs *fakeServer) {
		t.Helper()
		fs.mu.Lock()
		defer fs.mu.Unlock()
		if len(fs.reports) == 0 {
			t.Fatal("no report")
		}
		for i, raw := range fs.raw {
			if strings.Contains(raw, secret) || strings.Contains(raw, base64.StdEncoding.EncodeToString([]byte(secret))[:12]) {
				t.Errorf("report %d keeps the secret: %s", i, raw)
			}
		}
		if got := fs.reports[0].Containers[0].Error; !strings.Contains(got, "plain-setting") || !strings.Contains(got, "[redacted]") {
			t.Errorf("error = %q, want the secret taken out and the plain value kept", got)
		}
	}
	t.Run("periodic", func(t *testing.T) {
		fs := newFakeServer(t)
		a := newTestAgent(t, fs.srv.URL, t.TempDir(), &fakeRuntime{running: observed})
		a.hold(held)
		a.report(context.Background(), nil)
		check(t, fs)
	})
	t.Run("watcher", func(t *testing.T) {
		fs := newFakeServer(t)
		rt, changes := watchedRuntime()
		rt.running = observed
		a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
		a.hold(held)
		startWatch(t, a)
		takeChanged(t, changes)()
		testwait.For(t, "the change's report", func() bool { return fs.reportCount() == 1 })
		check(t, fs)
	})
	t.Run("an assignment that does not open keeps no error text", func(t *testing.T) {
		fs := newFakeServer(t)
		a := newTestAgent(t, fs.srv.URL, t.TempDir(), &fakeRuntime{running: observed})
		sealed := *held
		sealed.Containers = []model.Container{held.Containers[0]}
		sealed.Containers[0].Env = map[string]string{"API_KEY": "sgs1.not-openable", "MODE": "plain-setting"}
		sealed.Containers[0].Sealed = []string{"API_KEY"}
		a.hold(&sealed)
		a.report(context.Background(), nil)
		fs.mu.Lock()
		defer fs.mu.Unlock()
		if got := fs.reports[0].Containers[0].Error; got != "[redacted]" {
			t.Errorf("error = %q, want it withheld", got)
		}
	})
}

// The scrubber also takes out the backup target passwords of the assignment
// and the registry passwords the agent opened for its pulls (root re-review
// S2).
func TestScrubberTakesBackupAndPullPasswords(t *testing.T) {
	const backupPW, pullPW = "backup-target-pw-1", "registry-pull-pw-2"
	opened := &model.Assignment{Backups: []model.BackupJob{{Targets: []model.BackupTarget{{Name: "offsite", Password: backupPW}}}}}
	s := newScrubber(opened, pullPW)
	if got := s.text("restic: " + backupPW + " pull: " + pullPW); strings.Contains(got, backupPW) || strings.Contains(got, pullPW) {
		t.Errorf("a password stays: %q", got)
	}
	a := newTestAgent(t, "http://unused.invalid", t.TempDir(), &fakeRuntime{})
	a.notePullPassword(pullPW)
	if got := a.takePullPasswords(); len(got) != 1 || got[0] != pullPW {
		t.Errorf("pull passwords = %q", got)
	}
	if got := a.takePullPasswords(); len(got) != 0 {
		t.Errorf("taken twice: %q", got)
	}
}

// The held generation's scrubber is made once: a container that keeps
// failing does not open the assignment at every report (root re-review S1).
func TestHeldScrubberMadeOncePerGeneration(t *testing.T) {
	a := newTestAgent(t, "http://unused.invalid", t.TempDir(), &fakeRuntime{})
	held := &model.Assignment{Generation: 1, Containers: []model.Container{{Name: "web",
		Env: map[string]string{"API_KEY": "s3cr3t-api-key-value"}, SecretEnv: []string{"API_KEY"}}}}
	a.hold(held)
	first := a.heldScrubber()
	if again := a.heldScrubber(); again.set != first.set {
		t.Error("the held generation's scrubber was made again")
	}
	next := *held
	next.Generation = 2
	a.hold(&next)
	if again := a.heldScrubber(); again.set == first.set {
		t.Error("a new generation kept the old scrubber")
	}
}

// The held assignment's secret values stay in the agent's memory only while
// some container has an error, and for at most scrubKeep: the sealed design
// (root review F1). A report that finds no error drops them; a later error
// opens the assignment again.
func TestHeldScrubberLivesOnlyWhileAnErrorDoes(t *testing.T) {
	const secret = "s3cr3t-api-key-value"
	held := &model.Assignment{Generation: 1, Containers: []model.Container{{Name: "web",
		Env: map[string]string{"API_KEY": secret}, SecretEnv: []string{"API_KEY"}}}}
	failing := []runtime.Observed{{Name: "web", State: "exited", Error: "exited: " + secret}}
	healthy := []runtime.Observed{{Name: "web", State: "running"}}
	rt := &fakeRuntime{running: failing}
	fs := newFakeServer(t)
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	clk := clock.NewFake(time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC))
	a.scrubClock = clk
	a.hold(held)
	a.report(context.Background(), nil)
	if a.scrubHeld.as == nil {
		t.Fatal("a report with an error kept no scrubber")
	}
	rt.running = healthy
	a.report(context.Background(), nil)
	if a.scrubHeld.as != nil || a.scrubHeld.s.set != nil {
		t.Error("a report without an error kept the secret values")
	}
	rt.running = failing
	a.report(context.Background(), nil)
	first := a.scrubHeld.s.set
	if first == nil {
		t.Fatal("the error came back and nothing was opened")
	}
	clk.Advance(scrubKeep + time.Second)
	a.report(context.Background(), nil)
	if a.scrubHeld.s.set == first {
		t.Error("the values outlived scrubKeep while the error lasted")
	}
	clk.Advance(scrubKeep + time.Second)
	rt.running = nil
	a.report(context.Background(), nil)
	if a.scrubHeld.as != nil {
		t.Error("kept after the error went")
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for i, raw := range fs.raw {
		if strings.Contains(raw, secret) {
			t.Errorf("report %d keeps the secret: %s", i, raw)
		}
	}
}

// A scrubber past scrubKeep is dropped at the next report even when nothing
// is listed (the engine did not answer).
func TestHeldScrubberExpiresWithoutAListing(t *testing.T) {
	held := &model.Assignment{Generation: 1, Containers: []model.Container{{Name: "web",
		Env: map[string]string{"API_KEY": "s3cr3t-api-key-value"}, SecretEnv: []string{"API_KEY"}}}}
	fs := newFakeServer(t)
	rt := &fakeRuntime{runningErr: errors.New("engine down")}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	clk := clock.NewFake(time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC))
	a.scrubClock = clk
	a.hold(held)
	a.mu.Lock()
	a.heldScrubber()
	a.mu.Unlock()
	clk.Advance(scrubKeep + time.Second)
	a.report(context.Background(), nil)
	if a.scrubHeld.as != nil {
		t.Error("the values outlived scrubKeep")
	}
}

// A change of the held assignment drops the old one's scrubber at once
// (root review F2): a rotated secret's old value does not stay.
func TestHeldScrubberDroppedWhenTheHoldChanges(t *testing.T) {
	a := newTestAgent(t, "http://unused.invalid", t.TempDir(), &fakeRuntime{})
	held := &model.Assignment{Generation: 1, Containers: []model.Container{{Name: "web",
		Env: map[string]string{"API_KEY": "s3cr3t-api-key-value"}, SecretEnv: []string{"API_KEY"}}}}
	a.hold(held)
	a.heldScrubber()
	next := *held
	next.Generation = 2
	a.hold(&next)
	if a.scrubHeld.as != nil || a.scrubHeld.s.set != nil {
		t.Error("the old generation's values stay after the hold changed")
	}
}

// An apply whose containers have no error keeps no scrubber.
func TestApplyWithoutAnErrorKeepsNoScrubber(t *testing.T) {
	fs := newFakeServer(t)
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), &fakeRuntime{})
	as := &model.Assignment{Generation: 1, Containers: []model.Container{{Name: "web",
		Env: map[string]string{"API_KEY": "s3cr3t-api-key-value"}, SecretEnv: []string{"API_KEY"}}}}
	a.hold(as)
	a.mu.Lock()
	a.apply(context.Background(), as)
	a.mu.Unlock()
	if a.scrubHeld.as != nil {
		t.Error("an apply without an error kept the secret values")
	}
}

// Registry passwords opened for a pull outside an apply do not wait for the
// next apply longer than scrubKeep.
func TestPullPasswordsExpire(t *testing.T) {
	a := newTestAgent(t, "http://unused.invalid", t.TempDir(), &fakeRuntime{})
	clk := clock.NewFake(time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC))
	a.scrubClock = clk
	a.notePullPassword("registry-pull-pw-2")
	clk.Advance(scrubKeep + time.Second)
	a.expireScrub()
	if got := a.takePullPasswords(); len(got) != 0 {
		t.Errorf("pull passwords outlived scrubKeep: %d", len(got))
	}
}
