package cli

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The two secret commands read the value from stdin, never from arguments;
// the old route's notice is printed to stderr.
func TestSecretCommandsAndNotice(t *testing.T) {
	h, _ := operatorServer(t)
	const pw = "s3cret-value-for-test"
	h.cli.Stdin = strings.NewReader(pw + "\n")
	if code := h.run("platform", "secret", "set", "TUNNEL_TOKEN"); code != 0 {
		t.Fatalf("platform secret set: exit %d: %s", code, h.stderr)
	}
	h.cli.Stdin = strings.NewReader(pw + "\n")
	if code := h.run("backup", "secret", "set", "OFFSITE_PW"); code != 0 {
		t.Fatalf("backup secret set: exit %d: %s", code, h.stderr)
	}
	// Never an argument.
	for _, args := range [][]string{
		{"platform", "secret", "set", "TUNNEL_TOKEN", pw},
		{"backup", "secret", "set", "OFFSITE_PW", pw},
		{"backup", "secret", "set", "OFFSITE_PW=" + pw},
	} {
		h.stderr.Reset()
		h.cli.Stdin = strings.NewReader(pw)
		if code := h.run(args...); code != 1 {
			t.Errorf("%v: exit %d, want 1", args[:3], code)
		}
		if strings.Contains(h.stderr.String(), pw) {
			t.Errorf("%v: the refusal shows the value", args[:3])
		}
	}
	// The old route still works and prints the notice.
	h.stdout.Reset()
	h.stderr.Reset()
	h.cli.Stdin = strings.NewReader(pw + "\n")
	if code := h.run("secret", "set", "_platform", "OFFSITE_PW"); code != 0 {
		t.Fatalf("secret set _platform: exit %d: %s", code, h.stderr)
	}
	if e := h.stderr.String(); !strings.Contains(e, "notice: ") || !strings.Contains(e, "sheerglass backup secret set") {
		t.Errorf("stderr = %q", e)
	}
	if strings.Contains(h.stdout.String()+h.stderr.String(), pw) {
		t.Error("output shows the value")
	}
}

// --new-app makes an app and never replaces the secret of one that is there.
func TestSecretSetNewApp(t *testing.T) {
	h, _ := operatorServer(t)
	for i, want := range []int{0, exitConflict} {
		h.stderr.Reset()
		h.cli.Stdin = strings.NewReader("v4lue-of-the-test\n")
		if code := h.run("secret", "set", "shop", "API_KEY", "--new-app"); code != want {
			t.Errorf("time %d: exit %d, want %d: %s", i+1, code, want, h.stderr)
		}
	}
	if e := h.stderr.String(); !strings.Contains(e, "an app called shop already") || strings.Contains(e, "v4lue") {
		t.Errorf("the refusal: %q", e)
	}
	if code := h.run("secret", "set", "shop", "API_KEY", "--new-app", "--from", "blog/API_KEY"); code != exitUsage {
		t.Errorf("with --from: exit %d, want %d", code, exitUsage)
	}
}

// secret delete shows what still uses the secret. An unused one goes with
// --yes; a used one needs --force, or its name typed on a terminal.
func TestSecretDelete(t *testing.T) {
	h, st := operatorServer(t)
	for _, name := range []string{"IDLE", "USED", "TYPED"} {
		h.cli.Stdin = strings.NewReader("v4lue-of-" + name)
		if code := h.run("secret", "set", "shop", name); code != 0 {
			t.Fatalf("set %s: %s", name, h.stderr)
		}
	}
	// An agent's requests that wait for approval name two of them.
	for _, name := range []string{"USED", "TYPED"} {
		if err := allApps(st, api.DefaultOrg).PutHold(context.Background(), store.ApprovalHold{ID: "hold-" + name, OrgID: api.DefaultOrg,
			GrantID: "g", AccountID: "a", Method: "RevealSecret", RequestHash: "h", State: "pending", ExpiresAt: time.Now().Add(time.Hour),
			MaskedRequest: json.RawMessage(`{"path":{"app":"shop","name":"` + name + `"}}`)}); err != nil {
			t.Fatal(err)
		}
	}
	list := func() string {
		h.stdout.Reset()
		h.run("secret", "list", "shop")
		return h.stdout.String()
	}
	run := func(stdin string, args ...string) (int, string) {
		h.stdout.Reset()
		h.stderr.Reset()
		h.cli.Stdin = strings.NewReader(stdin)
		code := h.run(append([]string{"secret", "delete", "shop"}, args...)...)
		return code, h.stdout.String() + h.stderr.String()
	}
	if code, out := run("", "IDLE"); code != 1 || !strings.Contains(out, "--yes") || !strings.Contains(out, "nothing that SheerGlass knows of uses it") {
		t.Errorf("without --yes: %d %s", code, out)
	}
	if code, out := run("", "IDLE", "--yes"); code != 0 || !strings.Contains(out, "secret IDLE of shop deleted") {
		t.Errorf("--yes: %d %s", code, out)
	}
	if code, out := run("", "USED", "--yes"); code != 1 || !strings.Contains(out, "still used by:") || !strings.Contains(out, "--force") {
		t.Errorf("a used one with --yes: %d %s", code, out)
	}
	if l := list(); strings.Contains(l, "IDLE") || !strings.Contains(l, "USED") {
		t.Errorf("secrets: %s", l)
	}
	if code, out := run("", "USED", "--force"); code != 0 || strings.Contains(out, "v4lue") {
		t.Errorf("--force: %d %s", code, out)
	}
	was := stdinIsTerminal
	stdinIsTerminal = func(io.Reader) bool { return true }
	defer func() { stdinIsTerminal = was }()
	if code, out := run("y\n", "TYPED"); code != 1 || !strings.Contains(out, "Type TYPED to delete it") {
		t.Errorf("y for a used one: %d %s", code, out)
	}
	if code, out := run("TYPED\n", "TYPED"); code != 0 {
		t.Errorf("its name typed: %d %s", code, out)
	}
	if l := list(); strings.Contains(l, "USED") || strings.Contains(l, "TYPED") {
		t.Errorf("secrets: %s", l)
	}
	if code, _ := run("", "NOSUCH", "--yes"); code != exitNotFound {
		t.Errorf("one that isn't there: exit %d, want %d", code, exitNotFound)
	}

	h.cli.Stdin = strings.NewReader("v4lue")
	h.run("backup", "secret", "set", "OLD_PW")
	h.cli.Stdin = strings.NewReader("v4lue")
	h.run("platform", "secret", "set", "TUNNEL_TOKEN")
	for _, args := range [][]string{{"backup", "secret", "delete", "OLD_PW", "--force"}, {"platform", "secret", "delete", "TUNNEL_TOKEN", "--force"}} {
		h.stderr.Reset()
		if code := h.run(args...); code != 0 {
			t.Errorf("%v: %d %s", args, code, h.stderr)
		}
	}
}

// apps remove shows what goes with an app that was never deployed, and asks.
func TestAppsRemove(t *testing.T) {
	h, _ := operatorServer(t)
	h.cli.Stdin = strings.NewReader("v4lue-of-the-test")
	if code := h.run("secret", "set", "shpo", "API_KEY"); code != 0 {
		t.Fatal(h.stderr)
	}
	h.cli.Stdin = strings.NewReader("")
	h.stdout.Reset()
	if code := h.run("apps", "remove", "shpo"); code != 1 || !strings.Contains(h.stdout.String(), "1 secret deleted, whose value can't be brought back: `API_KEY`.\n") || !strings.Contains(h.stderr.String(), "--yes") {
		t.Errorf("without --yes: %d %s %s", code, h.stdout, h.stderr)
	}
	h.stdout.Reset()
	if code := h.run("apps", "remove", "shpo", "--yes"); code != 0 || !strings.Contains(h.stdout.String(), "removed shpo (1 secrets went with it)") {
		t.Errorf("--yes: %d %s %s", code, h.stdout, h.stderr)
	}
	h.stdout.Reset()
	if h.run("apps"); strings.Contains(h.stdout.String(), "shpo") {
		t.Errorf("still listed: %s", h.stdout)
	}
	if code := h.run("apps", "remove", "shpo", "--yes"); code != exitNotFound {
		t.Errorf("again: exit %d, want %d", code, exitNotFound)
	}
}
