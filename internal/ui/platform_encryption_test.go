package ui

import (
	"context"
	"html"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/cli"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// encryptionPage is /platform/encryption as the operator gets it, its
// entities read back.
func encryptionPage(t *testing.T, f *uiFixture) string {
	t.Helper()
	return html.UnescapeString(body(t, f.get(t, f.client, "/platform/encryption", nil)))
}

// The page says what is encrypted and what is left, each with the command
// that finishes it; what is to do is in its own list, before the rest.
func TestPlatformEncryptionPage(t *testing.T) {
	f := newUIFixtureWith(t, nil)
	f.signIn(t)
	page := encryptionPage(t, f)
	if strings.Contains(page, "Left to do") {
		t.Errorf("a box with nothing left has a list of what is: %.3000s", page)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE at_rest SET scrub='pending'`); err != nil {
		t.Fatal(err)
	}
	page = encryptionPage(t, f)
	v, err := f.svc.Encryption(context.Background(), api.Actor{Org: fixtureOrg, Name: "op", Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range v.Facts(time.Now()) {
		for _, want := range []string{fact.Topic, fact.State, fact.Do} {
			if !strings.Contains(page, want) {
				t.Errorf("the page lacks %q: %.4000s", want, page)
			}
		}
	}
	todo, rest, ok := strings.Cut(page, "Left to do")
	if !ok || !strings.Contains(rest, "sudo -u sheerglass sheerglassd scrub") || strings.Contains(todo, "sheerglassd scrub") {
		t.Errorf("the scrub isn't in the list of what is left to do: %.4000s", page)
	}
	if !strings.Contains(page, `data-copy="sudo systemctl stop sheerglassd.socket sheerglassd && sudo -u sheerglass sheerglassd scrub; sudo systemctl start`) {
		t.Errorf("the command can't be copied: %.4000s", page)
	}
	join, err := api.CreateJoinToken(context.Background(), f.st, f.log, fixtureOrg, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.NewClient(f.hs.URL, "").Register(context.Background(), join, api.NodeInfo{Name: "west-1", Arch: "amd64"}, ""); err != nil {
		t.Fatal(err)
	}
	if page := encryptionPage(t, f); !strings.Contains(page, `<a class="link" href="/docs/install.md">See "Agents on other nodes" in docs/install.md</a>`) {
		t.Errorf("the docs aren't linked: %.4000s", page)
	}
	if !strings.Contains(page, `href="/platform/encryption"`) {
		t.Error("the sidebar doesn't name the page")
	}
}

// With a TPM and the key in a file, the page offers the binding as a
// notice: not among what is left to do, and with bind-key's own check.
func TestTPMNoticeOnThePage(t *testing.T) {
	f := newUIFixtureWith(t, func(o *api.Options) {
		o.AtRest = api.AtRestHost{TPM: func(context.Context) int { return 257 }}
	})
	f.signIn(t)
	page := encryptionPage(t, f)
	if !strings.Contains(page, "bind-key checks first whether this systemd can do it") || !strings.Contains(page, "sudo sheerglassd bind-key") {
		t.Errorf("no notice of the TPM: %.4000s", page)
	}
	if todo, _, ok := strings.Cut(page, "bind-key"); ok && strings.Contains(todo, "Left to do") {
		t.Errorf("binding is listed as something to do: %.4000s", page)
	}
	ov := html.UnescapeString(body(t, f.get(t, f.client, "/", nil)))
	if strings.Contains(ov, "bind-key") {
		t.Error("the Overview warns of the TPM")
	}
}

// The page and `sheerglass platform encryption` show the same facts.
func TestEncryptionParity(t *testing.T) {
	f := newUIFixtureWith(t, nil)
	f.signIn(t)
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE at_rest SET scrub='pending'`); err != nil {
		t.Fatal(err)
	}
	page := encryptionPage(t, f)
	var out, errOut strings.Builder
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte(f.owner+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &cli.CLI{Stdout: &out, Stderr: &errOut, ConfigPath: filepath.Join(dir, "none.yaml")}
	if code := c.Run(context.Background(), []string{"platform", "encryption", "--server", f.hs.URL, "--token-file", tok}); code != 0 {
		t.Fatalf("platform encryption: exit %d: %s", code, errOut.String())
	}
	v, err := f.svc.Encryption(context.Background(), api.Actor{Org: fixtureOrg, Name: "op", Operator: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range v.Facts(time.Now()) {
		for _, s := range []string{fact.Topic, fact.State, fact.Do} {
			if !strings.Contains(page, s) || !strings.Contains(out.String(), s) {
				t.Errorf("%q: on the page %v, in the CLI %v", s, strings.Contains(page, s), strings.Contains(out.String(), s))
			}
		}
	}
}

// The Overview words the operators' warnings of encryption as such.
func TestOverviewNamesEncryptionWarnings(t *testing.T) {
	for _, k := range []string{api.WarnScrubPending, api.WarnRotationUnfinished} {
		if w := warnLine(api.Warning{Kind: k, Message: "run `x`"}); w.Word != "Encryption" || strings.Contains(w.Message, "`") {
			t.Errorf("%s: %+v", k, w)
		}
	}
}
