package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// noticeJSON is a list with one flaw, fixed in the version named.
func noticeJSON(serial int, fixed string) string {
	return fmt.Sprintf(`{"format": 1, "serial": %d, "issued": "2026-12-15", "fixes": [
 {"id": "SG-2026-001", "severity": "high", "title": "A <flaw>", "allows": "Something.", "do": "Upgrade.",
  "affected": [{"from": "v0.4.0", "to": "v0.4.0"}], "fixed": [%q], "fixed_from": ""}]}
`, serial, fixed)
}

func (h *harness) security(t *testing.T) *upgrade.SecurityFile {
	t.Helper()
	f, err := upgrade.ReadSecurity(filepath.Join(h.u.paths.StateDir, "security.json"))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// serial is the kept list's serial; 0 for none.
func (h *harness) serial(t *testing.T) int64 {
	t.Helper()
	f := h.security(t)
	if len(f.Notice) == 0 {
		return 0
	}
	n, err := release.ParseNotice(f.Notice)
	if err != nil {
		t.Fatal(err)
	}
	return n.Serial
}

// checkAt runs a check at the given hour of the test's day; problem is the
// word it must leave, with an error exactly when there is one.
func (h *harness) checkAt(t *testing.T, hour int, problem string) {
	t.Helper()
	at := time.Date(2026, 12, 15, hour, 0, 0, 0, time.UTC)
	h.u.now = func() time.Time { return at }
	err := h.u.check(context.Background())
	if (err != nil) != (problem != "") {
		t.Fatalf("check: %v, want problem %q", err, problem)
	}
	f := h.security(t)
	if f.Problem != problem || !f.CheckedAt.Equal(at) {
		t.Fatalf("problem %q at %v, want %q at %v\n%s", f.Problem, f.CheckedAt, problem, at, h.out)
	}
}

func (h *harness) okHour(t *testing.T) int {
	t.Helper()
	ok := h.security(t).OKAt
	if ok.IsZero() {
		return -1
	}
	return ok.Hour()
}

func TestNoticeReleases(t *testing.T) {
	for _, c := range []struct{ running, published, want string }{
		{"v0.18.4", "v0.19.1 v0.19.0 v0.18.5 v0.18.4", "v0.19.1 v0.18.5"},
		{"v0.17.2", "v0.20.0 v0.19.3 v0.18.9 v0.17.4 v0.17.3", "v0.20.0 v0.19.3 v0.17.4"},
		{"v0.17.2+3.gabc1234", "v0.20.0 v0.19.3 v0.18.9 v0.17.4", "v0.20.0 v0.19.3 v0.17.4"},
		{"v0.20.0", "v0.20.0 v0.18.9 v0.17.4", "v0.20.0 v0.18.9"},
		{"v1.0.0", "v1.0.0 v0.20.1 v0.20.0", "v1.0.0 v0.20.1"},
		{"v0.16.0", "v0.19.1 v0.18.5", "v0.19.1 v0.18.5"},
		{"dev", "v0.19.1 v0.18.5 v0.17.4", "v0.19.1 v0.18.5"},
		{"v0.19.0", "v0.19.0", "v0.19.0"},
	} {
		if got := strings.Join(noticeReleases(c.running, strings.Fields(c.published)), " "); got != c.want {
			t.Errorf("%s of %s: got %s, want %s", c.running, c.published, got, c.want)
		}
	}
}

func TestCheckTakesTheHighestSerial(t *testing.T) {
	h := newHarness(t)
	h.u.running = "v0.17.2"
	h.src.versions = strings.Fields("v0.19.1 v0.19.0 v0.18.5 v0.18.4 v0.17.4 v0.17.3 v0.17.2 v0.16.0")
	h.src.notices = map[string]string{"v0.19.1": noticeJSON(4, "v0.4.1"), "v0.18.5": noticeJSON(5, "v0.4.1")}
	h.checkAt(t, 1, "")
	if got := strings.Join(h.src.read, " "); got != "v0.19.1 v0.18.5 v0.17.4" {
		t.Fatalf("read %s", got)
	}
	f := h.security(t)
	if string(f.Notice) != strings.TrimSpace(noticeJSON(5, "v0.4.1")) {
		t.Fatalf("kept %s", f.Notice)
	}
	if h.okHour(t) != 1 || strings.Join(f.Versions, " ") != strings.Join(h.src.versions, " ") {
		t.Fatalf("got %+v", f)
	}
	// The same list again is a success.
	h.checkAt(t, 7, "")
	if h.okHour(t) != 7 || h.serial(t) != 5 {
		t.Fatalf("got %+v", h.security(t))
	}
}

func TestCheckKeepsTheLastGood(t *testing.T) {
	notVerified := fmt.Errorf("%w: changed", release.ErrNotVerified)
	for name, c := range map[string]struct {
		problem string
		spoil   func(h *harness)
	}{
		"no list of releases": {upgrade.SecurityUnreachable, func(h *harness) { h.src.err = errors.New("GitHub returned 500") }},
		"no release.yaml":     {upgrade.SecurityUnreachable, func(h *harness) { h.u.source = nil }},
		"no notice":           {upgrade.SecurityUnreachable, func(h *harness) { h.src.noticeErr["v0.5.1"] = errors.New("timeout") }},
		"a broken chain":      {upgrade.SecuritySignature, func(h *harness) { h.src.noticeErr["v0.5.1"] = notVerified }},
		"a list with a fault": {upgrade.SecurityMalformed, func(h *harness) { h.src.notices["v0.5.1"] = noticeJSON(9, "v0.4") }},
		"not JSON":            {upgrade.SecurityMalformed, func(h *harness) { h.src.notices["v0.5.1"] = "" }},
		"a newer format": {upgrade.SecurityFormat, func(h *harness) {
			h.src.notices["v0.5.1"] = strings.Replace(noticeJSON(9, "v0.4.1"), `"format": 1`, `"format": 2`, 1)
		}},
		"an older list": {upgrade.SecurityOlder, func(h *harness) { h.src.notices["v0.5.1"] = noticeJSON(2, "v0.4.1") }},
		"another list under the same serial": {upgrade.SecurityMalformed, func(h *harness) {
			h.src.notices["v0.5.1"] = strings.Replace(noticeJSON(3, "v0.4.1"), "high", "low", 1)
		}},
		// Releases had a list, and the ones published now say they never did.
		"no release has one any more": {upgrade.SecurityOlder, func(h *harness) { h.src.notices = nil }},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.src.noticeErr = map[string]error{}
			h.src.notices = map[string]string{"v0.5.1": noticeJSON(3, "v0.4.1")}
			h.checkAt(t, 1, "")
			before := h.security(t)
			c.spoil(h)
			h.checkAt(t, 7, c.problem)
			after := h.security(t)
			if !bytes.Equal(before.Notice, after.Notice) || h.okHour(t) != 1 || strings.Join(after.Versions, " ") != "v0.5.1 v0.5.0" {
				t.Fatalf("before %+v\nafter %+v", before, after)
			}
		})
	}
}

// One release that can't be checked may hold the newest list: what the others
// say is kept, and the check is no success.
func TestCheckPartlyFailed(t *testing.T) {
	notVerified := fmt.Errorf("%w: changed", release.ErrNotVerified)
	for _, c := range []struct {
		name    string
		err     error
		other   string
		problem string
		serial  int64
	}{
		{"newer list elsewhere", errors.New("timeout"), noticeJSON(4, "v0.4.1"), upgrade.SecurityUnreachable, 4},
		{"newer list elsewhere, broken chain", notVerified, noticeJSON(4, "v0.4.1"), upgrade.SecuritySignature, 4},
		{"same list elsewhere", errors.New("timeout"), noticeJSON(3, "v0.4.1"), upgrade.SecurityUnreachable, 3},
		// The usual state of an older minor, so one timeout must not look like
		// hidden releases.
		{"older list elsewhere", errors.New("timeout"), noticeJSON(2, "v0.4.1"), upgrade.SecurityUnreachable, 3},
		{"older list elsewhere, broken chain", notVerified, noticeJSON(2, "v0.4.1"), upgrade.SecuritySignature, 3},
		{"two problems", errors.New("timeout"), "{}", upgrade.SecurityMalformed, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.src.versions = []string{"v0.6.0", "v0.5.1", "v0.5.0"}
			h.src.notices = map[string]string{"v0.6.0": noticeJSON(3, "v0.4.1")}
			h.checkAt(t, 1, "")
			h.src.noticeErr = map[string]error{"v0.6.0": c.err}
			h.src.notices["v0.5.1"] = c.other
			h.checkAt(t, 7, c.problem)
			if h.okHour(t) != 1 || h.serial(t) != c.serial {
				t.Fatalf("got %+v", h.security(t))
			}
		})
	}
}

func TestCheckRefusesAReplay(t *testing.T) {
	h := newHarness(t)
	h.u.builtin = []byte(noticeJSON(5, "v0.4.1"))
	h.src.notices = map[string]string{"v0.5.1": noticeJSON(4, "v0.4.1")}
	h.checkAt(t, 1, upgrade.SecurityOlder) // than the built-in list
	if h.okHour(t) != -1 || h.serial(t) != 0 {
		t.Fatalf("got %+v", h.security(t))
	}
	h.src.notices["v0.5.1"] = noticeJSON(7, "v0.4.1")
	h.checkAt(t, 2, "")
	h.src.notices["v0.5.1"] = noticeJSON(6, "v0.4.1")
	h.checkAt(t, 3, upgrade.SecurityOlder) // than the kept one
	if h.okHour(t) != 2 || h.serial(t) != 7 {
		t.Fatalf("got %+v", h.security(t))
	}
	if !strings.Contains(h.out.String(), "serial 6") {
		t.Fatalf("not logged: %s", h.out)
	}
	// The same list as the built-in one is in order.
	h = newHarness(t)
	h.src.notices = map[string]string{"v0.5.1": string(h.u.builtin)}
	h.checkAt(t, 1, "")
	if h.okHour(t) != 1 || h.serial(t) != 1 {
		t.Fatalf("got %+v", h.security(t))
	}
}

// Every release with this code was published with a list. If none is offered
// to one, they were taken away, also when it never saw one itself. Only a
// development build can be older than the first list.
func TestCheckWithoutAnyNotice(t *testing.T) {
	for running, problem := range map[string]string{
		"v0.5.0":            upgrade.SecurityOlder,
		"v0.5.0+3.gabc1234": "",
		"dev":               "",
	} {
		h := newHarness(t)
		h.u.running = running
		h.src.notices = nil
		h.checkAt(t, 1, problem)
		if h.okHour(t) != -1 || h.serial(t) != 0 {
			t.Fatalf("%s: got %+v", running, h.security(t))
		}
	}
}

// A release that runs was published. Where it isn't offered, newer ones may
// be hidden too.
func TestCheckMissesTheRunningRelease(t *testing.T) {
	full := make([]string, release.MaxVersions)
	for i := range full {
		full[i] = fmt.Sprintf("v0.6.%d", len(full)-i)
	}
	for _, c := range []struct {
		name, running string
		versions      []string
		page          bool  // the page was full
		err           error // for every notice
		problem       string
	}{
		{"the list ends below it", "v0.5.2", []string{"v0.5.1", "v0.5.0"}, false, nil, upgrade.SecurityOlder},
		{"it is missing in the middle", "v0.5.0", []string{"v0.5.1", "v0.4.0"}, false, nil, upgrade.SecurityOlder},
		{"it is missing, and nothing answers", "v0.5.2", []string{"v0.5.1", "v0.5.0"}, false, errors.New("timeout"), upgrade.SecurityOlder},
		{"it is there", "v0.5.0", []string{"v0.5.1", "v0.5.0"}, false, nil, ""},
		{"a development build", "v0.5.2+3.gabc1234", []string{"v0.5.1"}, false, nil, ""},
		// One page holds no more: it may be too old to be on it.
		{"a full page", "v0.5.0", full, true, nil, ""},
		{"a full page with a pre-release", "v0.5.0", full[:len(full)-1], true, nil, ""},
		{"a full page that ends below it", "v0.7.0", full, true, nil, upgrade.SecurityOlder},
	} {
		h := newHarness(t)
		h.u.running, h.src.versions, h.src.page = c.running, c.versions, c.page
		h.src.noticeErr = map[string]error{c.versions[0]: c.err, c.versions[1%len(c.versions)]: c.err}
		h.src.notices = map[string]string{"v0.5.1": noticeJSON(4, "v0.4.1"), full[0]: noticeJSON(4, "v0.4.1")}
		h.checkAt(t, 1, c.problem)
		ok := 1
		if c.problem != "" {
			ok = -1
		}
		// The list found is newer than the one built in, so it is kept.
		serial := int64(4)
		if c.err != nil {
			serial = 0
		}
		if h.okHour(t) != ok || h.serial(t) != serial {
			t.Errorf("%s: got %+v", c.name, h.security(t))
		}
	}
}

// slowSource runs a second check while the first one waits for its answer.
type slowSource struct {
	*fakeSource
	during func()
}

func (s slowSource) FetchNotice(ctx context.Context, v string) ([]byte, error) {
	s.during()
	return s.fakeSource.FetchNotice(ctx, v)
}

func TestTwoChecksAtOnce(t *testing.T) {
	h := newHarness(t)
	second := 0
	h.u.source = func() (releaseClient, string, error) {
		return slowSource{h.src, func() {
			second++
			h.u.source = func() (releaseClient, string, error) {
				t.Error("the second check went on")
				return h.src, testToken, nil
			}
			if err := h.u.check(context.Background()); err != nil {
				t.Errorf("the second check: %v", err)
			}
			if _, err := os.Stat(h.u.paths.security()); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the second check wrote: %v", err)
			}
		}}, testToken, nil
	}
	h.checkAt(t, 1, "")
	if second != 1 || h.checking {
		t.Fatalf("second %d, still locked %v", second, h.checking)
	}
	// A lock that can't be taken at all doesn't end the checks.
	h = newHarness(t)
	h.u.tryLock = func(string) (func(), error) { return nil, errors.New("no space left") }
	h.checkAt(t, 1, "")
}

// check.json says when the last check began, and how it ended: that is how
// the server tells one that runs from one that is done.
func TestCheckSaysWhenItRuns(t *testing.T) {
	h := newHarness(t)
	now := h.u.now()
	h.u.now = func() time.Time { now = now.Add(time.Second); return now }
	p := filepath.Join(h.u.paths.StateDir, "check.json")
	read := func() upgrade.CheckRun {
		t.Helper()
		r, err := upgrade.ReadCheckRun(p)
		if err != nil {
			t.Fatal(err)
		}
		return *r
	}
	var during upgrade.CheckRun
	h.u.source = func() (releaseClient, string, error) {
		return slowSource{h.src, func() { during = read() }}, testToken, nil
	}
	if err := h.u.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if during.StartedAt.IsZero() || !during.EndedAt.IsZero() {
		t.Fatalf("while it runs: %+v", during)
	}
	if r := read(); !r.StartedAt.Equal(during.StartedAt) || !r.EndedAt.After(r.StartedAt) || r.Failed {
		t.Fatalf("after it: %+v", r)
	}
	h.src.err = errors.New("GitHub returned 500 " + testToken)
	if err := h.u.check(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if r := read(); !r.StartedAt.After(during.StartedAt) || !r.EndedAt.After(r.StartedAt) || !r.Failed {
		t.Fatalf("after a failure: %+v", r)
	}
	// The second of two leaves the first one's record.
	before := read()
	h.checking = true
	if err := h.u.check(context.Background()); err != nil || read() != before {
		t.Fatalf("%v, %+v", err, read())
	}
}

// A check takes nothing from who asked: what is in the request, or in its
// place, neither changes nor stops it, and stays as it is.
func TestCheckDoesNotReadItsRequest(t *testing.T) {
	h := newHarness(t)
	p := filepath.Join(filepath.Dir(h.u.paths.Request), "check-request.json")
	body := `{"version":"v9.9.9","repo":"evil/fork","api_url":"https://example.net"}`
	if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := h.u.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	l, err := upgrade.ReadLatest(h.u.paths.latest())
	if err != nil || l.Version != "v0.5.1" {
		t.Fatalf("%+v, %v", l, err)
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != body {
		t.Fatalf("the request: %s, %v", b, err)
	}
}

// The word of a later version: its list stays the floor.
func TestCheckAfterALaterVersion(t *testing.T) {
	h := newHarness(t)
	body := `{"checked_at":"2026-12-15T00:00:00Z","ok_at":"2026-12-15T00:00:00Z","problem":"expired","versions":["v0.5.1"],"notice":` + noticeJSON(9, "v0.4.1") + `}`
	if err := os.WriteFile(h.u.paths.security(), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	h.checkAt(t, 1, upgrade.SecurityOlder)
	if h.serial(t) != 9 || h.okHour(t) != 0 {
		t.Fatalf("got %+v", h.security(t))
	}
}

// Without the list that a check succeeded with, the success says nothing.
func TestCheckWithALostFile(t *testing.T) {
	h := newHarness(t)
	h.src.notices = map[string]string{"v0.5.1": noticeJSON(3, "v0.4.1")}
	p := filepath.Join(h.u.paths.StateDir, "security.json")
	for name, body := range map[string]string{
		"not JSON": "{",
		"a list of a later format": `{"checked_at":"2026-12-15T00:00:00Z","ok_at":"2026-12-15T00:00:00Z","versions":["v0.5.1"],"notice":` +
			strings.Replace(noticeJSON(9, "v0.4.1"), `"format": 1`, `"format": 2`, 1) + `}`,
	} {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		h.src.err = errors.New("timeout")
		h.checkAt(t, 1, upgrade.SecurityUnreachable)
		if h.okHour(t) != -1 || h.serial(t) != 0 {
			t.Fatalf("%s: got %+v", name, h.security(t))
		}
		h.src.err = nil
		h.checkAt(t, 2, "")
		if h.okHour(t) != 2 || h.serial(t) != 3 {
			t.Fatalf("%s: got %+v", name, h.security(t))
		}
	}
}

// A success dated by a clock that was wrong would look recent for years.
func TestCheckAfterTheClockWentBack(t *testing.T) {
	h := newHarness(t)
	h.src.notices = map[string]string{"v0.5.1": noticeJSON(3, "v0.4.1")}
	h.checkAt(t, 20, "")
	h.src.err = errors.New("timeout")
	h.checkAt(t, 3, upgrade.SecurityUnreachable)
	if h.okHour(t) != -1 || h.serial(t) != 3 {
		t.Fatalf("got %+v", h.security(t))
	}
}

func TestCheckFailureKeepsLatest(t *testing.T) {
	h := newHarness(t)
	h.src.noticeErr = map[string]error{"v0.5.1": release.ErrNotVerified}
	h.checkAt(t, 1, upgrade.SecuritySignature)
	l, err := upgrade.ReadLatest(h.u.paths.latest())
	if err != nil || l.Version != "v0.5.1" || l.CheckedAt.Hour() != 1 {
		t.Fatalf("latest = %+v %v", l, err)
	}
	// Nor does a security.json that can't be written.
	if err := os.Remove(h.u.paths.security()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(h.u.paths.security(), "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.src.latest, h.src.noticeErr = "v0.5.2", nil
	if err := h.u.check(context.Background()); err == nil {
		t.Fatal("no error for security.json")
	}
	if l, err := upgrade.ReadLatest(h.u.paths.latest()); err != nil || l.Version != "v0.5.2" {
		t.Fatalf("latest = %+v %v", l, err)
	}
}

// The real source against a loopback API that repeats the token wherever it
// can, with the files on another host, as GitHub has them.
func TestCheckNeverPrintsTheToken(t *testing.T) {
	rootPub, rootPriv, _ := ed25519.GenerateKey(nil)
	sigPub, sigPriv, _ := ed25519.GenerateKey(nil)
	files := map[string][]byte{
		"security-notice.json": []byte(noticeJSON(3, "v0.4.1")),
		"release.json":         []byte(`{"version":"v0.5.1","commit":"` + strings.Repeat("a", 40) + `","schema":3}`),
		"signing-keys.pub":     []byte(release.EncodePublicKey(sigPub) + "\n"),
	}
	files["signing-keys.pub.sig"] = release.Sign(rootPriv, files["signing-keys.pub"])
	sums := release.Sums{}
	for n, b := range files {
		h := sha256.Sum256(b)
		sums[n] = hex.EncodeToString(h[:])
	}
	files["SHA256SUMS"] = sums.Bytes()
	files["SHA256SUMS.sig"] = release.Sign(sigPriv, files["SHA256SUMS"])
	names := slices.Sorted(maps.Keys(files))

	var mu sync.Mutex
	var elsewhere []string // Authorization as the other host saw it
	fail := ""             // the part of the path that fails
	blob := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		elsewhere = append(elsewhere, fmt.Sprint(r.Header))
		if fail == "blob" {
			http.Error(w, "no "+testToken, http.StatusForbidden)
			return
		}
		w.Write(files[strings.TrimPrefix(r.URL.Path, "/")])
	}))
	defer blob.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Errorf("the API got %q", r.Header.Get("Authorization"))
		}
		rest := strings.TrimPrefix(r.URL.Path, "/repos/o/r/releases")
		if rest == "" {
			rest = "/list"
		}
		if fail != "" && strings.HasPrefix(rest, fail) {
			http.Error(w, "bad token "+testToken, http.StatusUnauthorized)
			return
		}
		switch {
		case rest == "/list":
			fmt.Fprint(w, `[{"tag_name":"v0.5.1"},{"tag_name":"v0.5.0"}]`)
		case rest == "/tags/v0.5.1":
			var as []string
			for i, n := range names {
				as = append(as, fmt.Sprintf(`{"id":%d,"name":%q}`, i, n))
			}
			fmt.Fprintf(w, `{"tag_name":"v0.5.1","assets":[%s]}`, strings.Join(as, ","))
		default:
			i, _ := strconv.Atoi(strings.TrimPrefix(rest, "/assets/"))
			http.Redirect(w, r, blob.URL+"/"+names[i]+"?sig="+testToken, http.StatusFound)
		}
	}))
	defer api.Close()

	h := newHarness(t)
	h.u.source = func() (releaseClient, string, error) {
		return release.Source{APIURL: api.URL, Repo: "o/r", Token: testToken, Roots: []ed25519.PublicKey{rootPub}}, testToken, nil
	}
	clean := func(err error) {
		t.Helper()
		seen := h.out.String() + fmt.Sprint(err)
		es, _ := os.ReadDir(h.u.paths.StateDir)
		for _, e := range es {
			b, _ := os.ReadFile(filepath.Join(h.u.paths.StateDir, e.Name()))
			seen += string(b)
		}
		if strings.Contains(seen, testToken) {
			t.Fatalf("the token is in %s", seen)
		}
	}
	if err := h.u.check(context.Background()); err != nil {
		t.Fatal(err)
	}
	clean(nil)
	if h.serial(t) != 3 || h.okHour(t) != 12 {
		t.Fatalf("got %+v", h.security(t))
	}
	for part, problem := range map[string]string{"/list": upgrade.SecurityUnreachable, "/tags": upgrade.SecurityUnreachable,
		"/assets": upgrade.SecurityUnreachable, "blob": upgrade.SecurityUnreachable} {
		mu.Lock()
		fail = part
		mu.Unlock()
		err := h.u.check(context.Background())
		if err == nil || h.security(t).Problem != problem || h.serial(t) != 3 {
			t.Fatalf("%s: %v, %+v", part, err, h.security(t))
		}
		clean(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(elsewhere) < 6 {
		t.Fatalf("only %d downloads", len(elsewhere))
	}
	for _, a := range elsewhere {
		if strings.Contains(a, "Authorization") {
			t.Fatalf("the other host saw %s", a)
		}
	}
}

func TestBuiltInNoticeParses(t *testing.T) {
	if _, err := release.ParseNotice(newBoxUpdater(nil).builtin); err != nil {
		t.Fatal(err)
	}
}
