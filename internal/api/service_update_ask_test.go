package api

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// withCheck gives the server the files of a check on request, as on a box
// whose units are this release's.
func (u *updFixture) withCheck(t *testing.T) *updFixture {
	t.Helper()
	root := filepath.Dir(u.paths.Status)
	u.paths.CheckRequest = filepath.Join(filepath.Dir(u.paths.Request), "check-request.json")
	u.paths.Check = filepath.Join(root, "check.json")
	u.paths.CheckLock = filepath.Join(root, "check.lock")
	u.paths.CheckUnit = filepath.Join(root, "sheerglass-update-check.path")
	u.unit(t, "[Path]\nPathChanged="+u.paths.CheckRequest+"\nUnit=sheerglass-update-check.service\n[Install]\nWantedBy=multi-user.target\n")
	wants := filepath.Join(root, "multi-user.target.wants")
	if err := os.MkdirAll(wants, 0o755); err != nil {
		t.Fatal(err)
	}
	u.wants = filepath.Join(wants, filepath.Base(u.paths.CheckUnit))
	if err := os.WriteFile(u.wants, nil, 0o644); err != nil { // a link, on a box
		t.Fatal(err)
	}
	u.srv.Service().updatePaths = u.paths
	return u
}

func (u *updFixture) unit(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(u.paths.CheckUnit, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (u *updFixture) run(t *testing.T, r upgrade.CheckRun) {
	t.Helper()
	if err := upgrade.WriteCheckRun(u.paths.Check, r); err != nil {
		t.Fatal(err)
	}
}

func (u *updFixture) asked(t *testing.T, ago time.Duration) {
	t.Helper()
	if err := upgrade.WriteCheckRequest(u.paths.CheckRequest, upgrade.CheckRequest{AskedAt: time.Now().Add(-ago)}); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateCheckStates(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	ask := func(d time.Duration) *upgrade.CheckRequest { return &upgrade.CheckRequest{AskedAt: ago(d)} }
	ran := func(from, to time.Duration, failed bool) *upgrade.CheckRun {
		return &upgrade.CheckRun{StartedAt: ago(from), EndedAt: ago(to), Failed: failed}
	}
	runs := func(from time.Duration) *upgrade.CheckRun { return &upgrade.CheckRun{StartedAt: ago(from)} }
	sec := func(at time.Duration, problem string) *upgrade.SecurityFile {
		return &upgrade.SecurityFile{CheckedAt: ago(at), Problem: problem}
	}
	for name, tc := range map[string]struct {
		req   *upgrade.CheckRequest
		run   *upgrade.CheckRun
		sec   *upgrade.SecurityFile
		lock  upgrade.LockState
		state string
		says  string
	}{
		"nothing yet":             {},
		"asked":                   {req: ask(5 * time.Second), state: UpdateCheckAsked},
		"asked after an old one":  {req: ask(5 * time.Second), run: ran(time.Hour, 59*time.Minute, false), state: UpdateCheckAsked},
		"asked after a killed":    {req: ask(5 * time.Second), run: runs(time.Hour), state: UpdateCheckAsked},
		"running":                 {req: ask(5 * time.Second), run: runs(4 * time.Second), state: UpdateCheckRunning},
		"running by the timer":    {run: runs(4 * time.Second), state: UpdateCheckRunning},
		"running long":            {req: ask(15 * time.Minute), run: runs(15 * time.Minute), state: UpdateCheckRunning},
		"done":                    {req: ask(9 * time.Second), run: ran(8*time.Second, 2*time.Second, false), state: UpdateCheckDone},
		"asked as one was ending": {req: ask(5 * time.Second), run: ran(6*time.Second, 2*time.Second, false), state: UpdateCheckDone},
		"failed, and why": {req: ask(9 * time.Second), run: ran(8*time.Second, 2*time.Second, true), sec: sec(3*time.Second, upgrade.SecurityUnreachable),
			state: UpdateCheckFailed, says: "GitHub gave no usable answer"},
		"failed, signature": {run: ran(8*time.Second, 2*time.Second, true), sec: sec(3*time.Second, upgrade.SecuritySignature),
			state: UpdateCheckFailed, says: "not what SheerGlass signed"},
		// The reason there is an earlier check's.
		"failed, unnamed": {run: ran(8*time.Second, 2*time.Second, true), sec: sec(time.Hour, upgrade.SecuritySignature),
			state: UpdateCheckFailed, says: "journalctl -u sheerglass-update-check"},
		"killed": {run: runs(time.Hour), state: UpdateCheckFailed, says: "did not finish"},
		// The lock tells at once, however long ago it began.
		"killed just now":   {req: ask(50 * time.Second), run: runs(49 * time.Second), lock: upgrade.LockFree, state: UpdateCheckFailed, says: "did not finish"},
		"asked after it":    {req: ask(5 * time.Second), run: runs(2 * time.Minute), lock: upgrade.LockFree, state: UpdateCheckAsked},
		"running, and held": {run: runs(14 * time.Minute), lock: upgrade.LockIsHeld, state: UpdateCheckRunning},
		// check.json can't be written.
		"unrecorded, runs":      {req: ask(2 * time.Minute), run: ran(time.Hour, time.Hour, false), lock: upgrade.LockIsHeld, state: UpdateCheckRunning},
		"unrecorded, done":      {req: ask(2 * time.Minute), run: ran(time.Hour, time.Hour, false), sec: sec(time.Minute, ""), lock: upgrade.LockFree, state: UpdateCheckDone},
		"unrecorded, failed":    {req: ask(2 * time.Minute), sec: sec(time.Minute, upgrade.SecurityOlder), lock: upgrade.LockFree, state: UpdateCheckFailed, says: "older than"},
		"its end is unrecorded": {run: runs(2 * time.Minute), sec: sec(time.Minute, ""), lock: upgrade.LockFree, state: UpdateCheckDone},
		"nothing recorded":      {req: ask(2 * time.Minute), run: ran(time.Hour, time.Hour, false), sec: sec(time.Hour, ""), lock: upgrade.LockFree, state: UpdateCheckNotStarted, says: "the disk is full"},
		"not started":           {req: ask(2 * time.Minute), state: UpdateCheckNotStarted, says: "sudo systemctl start sheerglass-update-check.service"},
		"the timer's after":     {req: ask(time.Hour), run: ran(20*time.Minute, 19*time.Minute, false), state: UpdateCheckDone},
		"before check.json":     {sec: sec(time.Hour, ""), state: UpdateCheckDone},
		"a failure before it":   {sec: sec(time.Hour, upgrade.SecurityOlder), state: UpdateCheckFailed, says: "older than what this server knows"},
		// No lock file says that a check goes on without its lock, or none ran.
		"no lock file": {run: runs(4 * time.Second), lock: upgrade.LockNoFile, state: UpdateCheckRunning},
		// On btrfs the lock can't be told for sure: the time limit decides.
		"unsure, and recent": {run: runs(4 * time.Minute), lock: upgrade.LockUnsure, state: UpdateCheckRunning},
		"killed, and unsure": {run: runs(18 * time.Minute), lock: upgrade.LockUnsure, state: UpdateCheckFailed, says: "did not finish"},
		"unreadable":         {run: runs(4 * time.Minute), lock: upgrade.LockUnreadable, state: UpdateCheckRunning},
		// A little ahead is now, as for an upgrade: the clock was set back.
		"asked ahead":                        {req: ask(-time.Minute), state: UpdateCheckAsked},
		"running ahead":                      {run: runs(-time.Minute), state: UpdateCheckRunning},
		"done ahead":                         {run: ran(-30*time.Second, -time.Minute, false), state: UpdateCheckDone},
		"held, though its time says nothing": {run: runs(-time.Hour), lock: upgrade.LockIsHeld, state: UpdateCheckRunning},
		"done in the future":                 {run: ran(-time.Hour, -2*time.Hour, false), sec: sec(-time.Hour, ""), lock: upgrade.LockFree, says: "clock is wrong"},
		// The clock went back: such a time says nothing.
		"from the future": {req: ask(-time.Hour), run: runs(-time.Hour), says: "dated in the future"},
	} {
		got := updateCheckAt(now, tc.req, tc.run, tc.sec, tc.lock)
		if got.State != tc.state || !strings.Contains(got.Message, tc.says) || (tc.says == "") != (got.Message == "") {
			t.Errorf("%s: %+v, want %q %q", name, got, tc.state, tc.says)
		}
		if ended := got.State == UpdateCheckDone || got.State == UpdateCheckFailed && !strings.HasPrefix(name, "killed"); ended != !got.EndedAt.IsZero() {
			t.Errorf("%s: ended at %v", name, got.EndedAt)
		}
	}
}

func TestRequestUpdateCheck(t *testing.T) {
	ctx := context.Background()
	u := newUpdateFixture(t, "v0.4.0", nil).withCheck(t)
	count := func(want int) {
		t.Helper()
		if n := len(auditActions(t, u.fixture, "upgrade.check_requested")); n != want {
			t.Fatalf("%d audit entries, want %d", n, want)
		}
	}
	c, err := u.owner.RequestUpdateCheck(ctx)
	if err != nil || c.State != UpdateCheckAsked || time.Since(c.AskedAt) > time.Minute {
		t.Fatalf("%+v, %v", c, err)
	}
	first, err := os.ReadFile(u.paths.CheckRequest)
	if err != nil || strings.Contains(string(first), "owner") {
		t.Fatalf("request %s, %v", first, err)
	}
	same := func() {
		t.Helper()
		if b, _ := os.ReadFile(u.paths.CheckRequest); string(b) != string(first) {
			t.Fatal("asked the box again")
		}
		count(1)
	}
	count(1)
	// Asked, and then running: the same one is answered.
	if c, err = u.owner.RequestUpdateCheck(ctx); err != nil || c.State != UpdateCheckAsked {
		t.Fatalf("%+v, %v", c, err)
	}
	same()
	u.run(t, upgrade.CheckRun{StartedAt: time.Now()})
	if c, err = u.owner.RequestUpdateCheck(ctx); err != nil || c.State != UpdateCheckRunning {
		t.Fatalf("%+v, %v", c, err)
	}
	same()
	info, err := u.owner.Update(ctx)
	if err != nil || info.Check == nil || info.Check.State != UpdateCheckRunning || info.Check.ByHand != "" {
		t.Fatalf("%+v, %v", info.Check, err)
	}
	// Done, but within the minute.
	u.run(t, upgrade.CheckRun{StartedAt: time.Now(), EndedAt: time.Now()})
	_, err = u.owner.RequestUpdateCheck(ctx)
	wantStatus(t, err, http.StatusTooManyRequests)
	same()
	// A minute later it asks again.
	u.asked(t, 2*time.Minute)
	u.run(t, upgrade.CheckRun{StartedAt: time.Now().Add(-61 * time.Second), EndedAt: time.Now()})
	if c, err = u.owner.RequestUpdateCheck(ctx); err != nil || c.State != UpdateCheckAsked {
		t.Fatalf("%+v, %v", c, err)
	}
	count(2)
	// Not picked up: said so, and it may be asked again.
	u.asked(t, 2*time.Minute)
	u.run(t, upgrade.CheckRun{StartedAt: time.Now().Add(-time.Hour), EndedAt: time.Now().Add(-time.Hour)})
	if info, _ = u.owner.Update(ctx); info.Check.State != UpdateCheckNotStarted {
		t.Fatalf("%+v", info.Check)
	}
	if c, err = u.owner.RequestUpdateCheck(ctx); err != nil || c.State != UpdateCheckAsked {
		t.Fatalf("%+v, %v", c, err)
	}
	count(3)
}

// A box that can't be asked says what to run instead, and writes nothing.
func TestRequestUpdateCheckWithOtherUnits(t *testing.T) {
	ctx := context.Background()
	u := newUpdateFixture(t, "v0.4.0", nil).withCheck(t)
	refused := func(what, says string, status int) {
		t.Helper()
		info, err := u.owner.Update(ctx)
		if err != nil || info.Check == nil || !strings.Contains(info.Check.ByHand, says) {
			t.Errorf("%s: %+v, %v", what, info.Check, err)
		}
		_, err = u.owner.RequestUpdateCheck(ctx)
		wantStatus(t, err, status)
		if !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v", what, err)
		}
		if _, err := os.Stat(u.paths.CheckRequest); err == nil {
			t.Errorf("%s: a request was written", what)
		}
	}
	const run = "sudo systemctl start sheerglass-update-check.service"
	for what, content := range map[string]string{
		"masked":         "",
		"another file":   "[Path]\nPathChanged=/tmp/x\nUnit=sheerglass-update-check.service\n[Install]\nWantedBy=multi-user.target\n",
		"commented out":  "[Path]\n#PathChanged=" + u.paths.CheckRequest + "\nUnit=sheerglass-update-check.service\n[Install]\nWantedBy=multi-user.target\n",
		"another unit":   "[Path]\nPathChanged=" + u.paths.CheckRequest + "\nUnit=other.service\n",
		"another choice": "[Path]\nPathExists=" + u.paths.CheckRequest + "\nUnit=sheerglass-update-check.service\n[Install]\nWantedBy=multi-user.target\n",
	} {
		u.unit(t, content)
		refused(what, run, http.StatusConflict)
	}
	u.unit(t, "[Path]\nPathChanged="+u.paths.CheckRequest+"\nUnit=sheerglass-update-check.service\n[Install]\nWantedBy=multi-user.target\n")
	if err := os.Remove(u.wants); err != nil {
		t.Fatal(err)
	}
	refused("turned off", "is off", http.StatusConflict)
	refused("turned off", run, http.StatusConflict)
	refused("turned off", "sudo systemctl enable --now sheerglass-update-check.path", http.StatusConflict)
	if err := os.Remove(u.paths.CheckUnit); err != nil {
		t.Fatal(err)
	}
	refused("an older release's units", run, http.StatusConflict)
	u.paths.CheckRequest = ""
	u.srv.Service().updatePaths = u.paths
	refused("no box", "state_dir", http.StatusBadGateway)
}

func TestRequestUpdateCheckNeedsTheOperator(t *testing.T) {
	ctx := context.Background()
	u := newUpdateFixture(t, "v0.4.0", nil).withCheck(t)
	acc := putMember(t, u.st, org, "ada", RoleOwner, false)
	tok := putToken(t, u.st, org, acc.ID, kindPersonal, "t", []string{"admin"}, time.Time{})
	if code, _ := postAs(t, u.fixture, http.MethodPost, "/v1/update/check", tok, ""); code != http.StatusForbidden {
		t.Fatalf("an owner who is no operator: %d", code)
	}
	if _, err := u.srv.Service().RequestUpdateCheck(ctx, Actor{Org: "other", Name: "x", Operator: true}); errCode(err) != http.StatusForbidden {
		t.Fatalf("another organisation: %v", err)
	}
	if _, err := os.Stat(u.paths.CheckRequest); err == nil {
		t.Fatal("a request was written")
	}
}

// A check that begins or ends between two looks is not called killed.
func TestUpdateCheckLooksTwice(t *testing.T) {
	ctx := context.Background()
	u := newUpdateFixture(t, "v0.4.0", nil).withCheck(t)
	svc := u.srv.Service()
	start := time.Now().UTC()
	for name, tc := range map[string]struct {
		look func(n int) upgrade.LockState // the n-th question
		want string
	}{
		"begins": {func(n int) upgrade.LockState {
			if n == 1 {
				u.run(t, upgrade.CheckRun{StartedAt: start})
				return upgrade.LockFree
			}
			return upgrade.LockIsHeld
		}, UpdateCheckRunning},
		"begins and ends": {func(n int) upgrade.LockState {
			if n == 1 {
				u.run(t, upgrade.CheckRun{StartedAt: start})
			} else {
				u.run(t, upgrade.CheckRun{StartedAt: start, EndedAt: start})
			}
			return upgrade.LockFree
		}, UpdateCheckDone},
		"killed": {func(n int) upgrade.LockState {
			u.run(t, upgrade.CheckRun{StartedAt: start})
			return upgrade.LockFree
		}, UpdateCheckFailed},
	} {
		n := 0
		svc.readLock = func(path string) upgrade.LockState {
			if path != u.paths.CheckLock || path == "" {
				return upgrade.LockNoFile
			}
			n++
			return tc.look(n)
		}
		info, err := svc.UpdateInfo(ctx, Actor{Org: org, Name: "owner", Operator: true})
		if err != nil || info.Check.State != tc.want {
			t.Errorf("%s: %+v, %v", name, info.Check, err)
		}
	}
}
