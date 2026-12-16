package upgrade

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestStatusRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "status.json")
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	in := Status{State: StateRolledBack, From: "v0.4.0", To: "v0.5.0", Message: "server upgrade failed", Backup: "/root/sheerglass-backups/20261204T100000Z", Auto: true, At: at}
	if err := WriteStatus(p, in); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("mode: %v %v", fi.Mode(), err)
		}
	}
	raw, _ := os.ReadFile(p)
	for _, k := range []string{`"state"`, `"from"`, `"to"`, `"message"`, `"backup"`, `"auto"`, `"at"`} {
		if !strings.Contains(string(raw), k) {
			t.Errorf("status.json has no %s: %s", k, raw)
		}
	}
	out, err := ReadStatus(p)
	if err != nil {
		t.Fatal(err)
	}
	if *out != in {
		t.Fatalf("got %+v, want %+v", out, in)
	}
}

func TestStatusRefusesUnknownState(t *testing.T) {
	p := filepath.Join(t.TempDir(), "status.json")
	if err := WriteStatus(p, Status{State: "dancing"}); err == nil {
		t.Fatal("wrote an unknown state")
	}
	os.WriteFile(p, []byte(`{"state":"dancing"}`), 0o644)
	if _, err := ReadStatus(p); err == nil {
		t.Fatal("read an unknown state")
	}
}

func TestLatestRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "latest.json")
	in := Latest{Version: "v0.5.1", CheckedAt: time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)}
	if err := WriteLatest(p, in); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if !strings.Contains(string(raw), `"version"`) || !strings.Contains(string(raw), `"checked_at"`) {
		t.Fatalf("latest.json: %s", raw)
	}
	out, err := ReadLatest(p)
	if err != nil || *out != in {
		t.Fatalf("got %+v %v", out, err)
	}
	if err := WriteLatest(p, Latest{Version: "../x"}); err == nil {
		t.Fatal("wrote an invalid version")
	}
}

func writeReq(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "upgrade-request.json")
	if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRequestRoundTrip(t *testing.T) {
	p := writeReq(t, `{"version":"v0.5.0","auto":true,"by":"owner"}`)
	r, err := ReadRequest(p)
	if err != nil {
		t.Fatal(err)
	}
	if *r != (Request{Version: "v0.5.0", Auto: true, By: "owner"}) {
		t.Fatalf("got %+v", r)
	}
	// WriteRequest output reads back.
	q := filepath.Join(t.TempDir(), "r.json")
	if err := WriteRequest(q, *r); err != nil {
		t.Fatal(err)
	}
	if r2, err := ReadRequest(q); err != nil || *r2 != *r {
		t.Fatalf("round trip: %+v %v", r2, err)
	}
}

func TestReadRequestRefuses(t *testing.T) {
	for name, body := range map[string]string{
		"garbage":       `not json`,
		"array":         `["v0.5.0"]`,
		"unknown key":   `{"version":"v0.5.0","x":1}`,
		"case key":      `{"Version":"v0.5.0"}`,
		"duplicate":     `{"version":"v0.5.0","version":"v0.6.0"}`,
		"trailing":      `{"version":"v0.5.0"} {}`,
		"traversal":     `{"version":"../x"}`,
		"prerelease":    `{"version":"v0.5.0-rc1"}`,
		"build":         `{"version":"v0.5.0+abc"}`,
		"no version":    `{"auto":true}`,
		"wrong type":    `{"version":5}`,
		"by too long":   `{"version":"v0.5.0","by":"` + strings.Repeat("a", 65) + `"}`,
		"by control":    `{"version":"v0.5.0","by":"a\nb"}`,
		"by escape":     `{"version":"v0.5.0","by":"\u001b[31m"}`,
		"empty":         ``,
		"auto not bool": `{"version":"v0.5.0","auto":"yes"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if r, err := ReadRequest(writeReq(t, body)); err == nil {
				t.Fatalf("accepted %+v", r)
			}
		})
	}
}

func TestReadRequestByLimit(t *testing.T) {
	ok := `{"version":"v0.5.0","by":"` + strings.Repeat("é", 64) + `"}`
	if _, err := ReadRequest(writeReq(t, ok)); err != nil {
		t.Fatalf("64 printable characters refused: %v", err)
	}
}

// countingReader records how much was read from it.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	return len(p), nil
}

func TestRequestReadIsBounded(t *testing.T) {
	c := &countingReader{r: endless{}}
	if _, err := parseRequest(c); err == nil {
		t.Fatal("accepted an endless request")
	}
	if c.n > MaxRequestSize+1 {
		t.Fatalf("read %d bytes, limit %d", c.n, MaxRequestSize+1)
	}
}

func TestReadRequestTooLarge(t *testing.T) {
	p := writeReq(t, `{"version":"v0.5.0","by":"`+strings.Repeat("a", 2000)+`"}`)
	if _, err := ReadRequest(p); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("err = %v", err)
	}
}

func TestReadRequestNotRegular(t *testing.T) {
	if _, err := ReadRequest(t.TempDir()); err == nil || !strings.Contains(err.Error(), "regular") {
		t.Fatalf("err = %v", err)
	}
}

func TestReadRequestSymlinkNotFollowed(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "shadow")
	if err := os.WriteFile(target, []byte(`{"version":"v9.9.9"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "upgrade-request.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	if r, err := ReadRequest(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("got %+v %v", r, err)
	}
}

func TestTakeRequestRemoves(t *testing.T) {
	good := writeReq(t, `{"version":"v0.5.0"}`)
	if _, err := TakeRequest(good); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(good); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("good request left: %v", err)
	}
	bad := writeReq(t, `garbage`)
	if _, err := TakeRequest(bad); err == nil {
		t.Fatal("garbage accepted")
	}
	if _, err := os.Lstat(bad); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("bad request left: %v", err)
	}
	if _, err := TakeRequest(bad); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing request: %v", err)
	}
}

func TestTakeRequestRemovesTheLinkNotTheTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "shadow")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "upgrade-request.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	if _, err := TakeRequest(link); err == nil {
		t.Fatal("symlink accepted")
	}
	if _, err := os.Lstat(link); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("link left: %v", err)
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "secret" {
		t.Fatalf("target touched: %q %v", b, err)
	}
}

func TestFinalStatus(t *testing.T) {
	base := Status{State: StateVerified, From: "v0.4.0", To: "v0.5.0", Auto: true}
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name  string
		o     Outcome
		err   error
		state string
	}{
		{"ok", Outcome{Backup: "/b", Server: PartUpgraded, Agent: PartUpgraded}, nil, StateCompleted},
		{"up to date", Outcome{}, nil, StateCompleted},
		{"refused", Outcome{}, errors.New("refused: older"), StateFailed},
		{"server rolled back", Outcome{Backup: "/b", Server: PartRolledBack, Agent: PartNotAttempted}, errors.New("server upgrade failed"), StateRolledBack},
		{"agent rolled back", Outcome{Backup: "/b", Server: PartUpgraded, Agent: PartRolledBack}, errors.New("agent upgrade failed"), StateRolledBack},
		{"rollback failed", Outcome{Backup: "/b", Server: PartRollbackFailed}, errors.New("rollback failed"), StateFailed},
	}
	for _, c := range cases {
		s := FinalStatus(base, c.o, c.err, now)
		if s.State != c.state || s.Backup != c.o.Backup || s.From != "v0.4.0" || s.To != "v0.5.0" || !s.Auto || !s.At.Equal(now) {
			t.Errorf("%s: %+v", c.name, s)
		}
		if c.err != nil && c.name != "agent rolled back" && s.Message != c.err.Error() {
			t.Errorf("%s: message %q", c.name, s.Message)
		}
	}
	s := FinalStatus(base, Outcome{Backup: "/b", Server: PartUpgraded, Agent: PartRolledBack}, errors.New("agent upgrade failed"), now)
	if want := "the server runs v0.5.0; the agent was rolled back to v0.4.0: agent upgrade failed"; s.Message != want {
		t.Errorf("agent rolled back: message %q, want %q", s.Message, want)
	}
	// A rolled-back server says nothing of the kind.
	s = FinalStatus(base, Outcome{Backup: "/b", Server: PartRolledBack, Agent: PartNotAttempted}, errors.New("server upgrade failed"), now)
	if s.Message != "server upgrade failed" {
		t.Errorf("server rolled back: message %q", s.Message)
	}
}

func TestRunningAndStaleAfter(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		s    *Status
		want bool
	}{
		{nil, false},
		{&Status{State: StateFetching, At: now.Add(-74 * time.Minute)}, true},
		{&Status{State: StateUpgrading, At: now.Add(-76 * time.Minute)}, false},
		{&Status{State: StateVerified, At: now}, true},
		// Ahead by a little, the clock was corrected; by more, it was wrong.
		{&Status{State: StateFetching, At: now.Add(5 * time.Minute)}, true},
		{&Status{State: StateFetching, At: now.Add(5*time.Minute + time.Second)}, false},
		{&Status{State: StateVerified, At: now.Add(time.Hour)}, false},
		{&Status{State: StateUpgrading, At: now.Add(30 * 24 * time.Hour)}, false},
		{&Status{State: StateFailed, At: now}, false},
	} {
		if got := Running(c.s, now); got != c.want {
			t.Errorf("Running(%+v) = %v", c.s, got)
		}
	}
}
