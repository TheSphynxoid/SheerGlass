package cli

import (
	"strings"
	"testing"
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
