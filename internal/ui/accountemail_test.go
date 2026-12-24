package ui

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

const emailPromptText = "Add an email so SheerGlass can reach you when something breaks."

// The Overview shows the card while no address is verified and it was not
// put off; "Not now" puts it off for good, and a verified address never
// shows it.
func TestEmailPromptShowsUntilDismissed(t *testing.T) {
	f := newUIFixture(t)
	c := f.signIn(t)
	dana := f.defaultAccount(t)
	page := body(t, f.get(t, c, "/", nil))
	if !strings.Contains(page, emailPromptText) || !strings.Contains(page, `href="/account#email"`) {
		t.Fatalf("the Overview has no prompt: %.400s", page)
	}
	// Other pages never show it.
	if strings.Contains(body(t, f.get(t, c, "/tokens", nil)), emailPromptText) {
		t.Error("the prompt on /tokens")
	}
	res := f.post(t, "/account/email/prompt/dismiss", url.Values{})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("Not now = %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if strings.Contains(body(t, f.get(t, c, "/", nil)), emailPromptText) {
		t.Error("the prompt is still shown after Not now")
	}
	if a, err := f.st.Account(context.Background(), dana.ID); err != nil || !a.EmailPromptDismissed {
		t.Errorf("not recorded: %+v, %v", a.EmailPromptDismissed, err)
	}

	// A verified address: no card, without dismissing.
	g := newUIFixture(t)
	gc := g.signIn(t)
	ga := g.defaultAccount(t)
	ctx := context.Background()
	if err := g.st.SetAccountEmail(ctx, ga.ID, "dana@example.net"); err != nil {
		t.Fatal(err)
	}
	if err := g.st.MarkEmailVerified(ctx, ga.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(body(t, g.get(t, gc, "/", nil)), emailPromptText) {
		t.Error("the prompt for a verified address")
	}
	// The Account page's Email panel shows the address, verified.
	acc := body(t, g.get(t, gc, "/account", nil))
	if !strings.Contains(acc, `id="email"`) || !strings.Contains(acc, "dana@example.net") || !strings.Contains(acc, ">Verified<") {
		t.Errorf("the Email panel: %.600s", acc)
	}
}

// The link's page shows one button that posts the token, masked address
// and all, and writes nothing: the check is as it was after any number of
// GETs. The button's post reaches the service (a wrong token counts).
func TestEmailVerifyPageWritesNothing(t *testing.T) {
	f := newUIFixture(t)
	c := f.signIn(t)
	dana := f.defaultAccount(t)
	ctx := context.Background()
	if err := f.st.SetAccountEmail(ctx, dana.ID, "dana@example.net"); err != nil {
		t.Fatal(err)
	}
	chk := store.EmailVerification{AccountID: dana.ID, Email: "dana@example.net", TokenHash: "h1", CodeHash: "h2",
		ExpiresAt: time.Now().Add(time.Hour).UTC().Round(0)}
	chk, err := f.st.PutEmailVerification(ctx, chk)
	if err != nil {
		t.Fatal(err)
	}
	const token = "a-link-token-0123456789"
	for range 3 {
		res := f.get(t, c, "/account/email/verify?token="+token, nil)
		page := body(t, res)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET = %d: %.400s", res.StatusCode, page)
		}
		if !strings.Contains(page, "Verify d***@example.net") || !strings.Contains(page, `value="`+token+`"`) ||
			!strings.Contains(page, `action="/account/email/verify"`) {
			t.Fatalf("the page: %.800s", page)
		}
		if strings.Contains(page, "dana@example.net") {
			t.Error("the page shows the whole address")
		}
	}
	got, err := f.st.EmailVerificationOf(ctx, dana.ID)
	if err != nil || got != chk {
		t.Errorf("after GETs the check = %+v, %v; want %+v", got, err, chk)
	}
	if a, _ := f.st.Account(ctx, dana.ID); !a.EmailVerifiedAt.IsZero() {
		t.Error("a GET verified the address")
	}
	res := f.post(t, "/account/email/verify", url.Values{"token": {token}})
	page := body(t, res)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(html.UnescapeString(page), "wrong code") {
		t.Errorf("a wrong token's post = %d: %.400s", res.StatusCode, page)
	}
	if got, _ := f.st.EmailVerificationOf(ctx, dana.ID); got.Attempts != 1 {
		t.Errorf("attempts = %d, want 1", got.Attempts)
	}
}
