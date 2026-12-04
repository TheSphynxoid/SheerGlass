package ui

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
)

func TestNodesPage(t *testing.T) {
	f := newSecretsFixture(t)
	page := getPage(t, f, "/nodes")
	for _, want := range []string{"box", "amd64", "datacenter", "always-on", "Registry login", "Unknown",
		`action="/nodes/join-token"`, "Last seen", "Data volume"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(page, "copy-box") {
		t.Error("the page shows a token box before one is minted")
	}
	res := f.get(t, newClient(t), "/nodes", nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Errorf("signed out: %d", res.StatusCode)
	}
}

var tokenRE = regexp.MustCompile(`data-copy="([^"]+)"`)

// A minted token is shown once: in the answer to the POST, never cached, and
// not in a later GET.
func TestMintTokenShownOnce(t *testing.T) {
	f := newSecretsFixture(t)
	for _, hx := range []bool{false, true} {
		var res *http.Response
		var b string
		if hx {
			res, b = f.hxPost(t, "/nodes/join-token", url.Values{})
		} else {
			res = f.post(t, "/nodes/join-token", url.Values{})
			b = body(t, res)
		}
		if res.StatusCode != http.StatusOK {
			t.Fatalf("htmx %v: status %d: %s", hx, res.StatusCode, b)
		}
		if res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("htmx %v: Cache-Control %q", hx, res.Header.Get("Cache-Control"))
		}
		m := tokenRE.FindStringSubmatch(b)
		if m == nil {
			t.Fatalf("htmx %v: no copy box in %s", hx, b)
		}
		tok := m[1]
		if !strings.Contains(b, "expires 24 hours after it is minted") {
			t.Errorf("htmx %v: the copy box does not say when the token expires: %s", hx, b)
		}
		if strings.Count(b, tok) < 2 { // the code and the copy button
			t.Errorf("htmx %v: token appears %d times", hx, strings.Count(b, tok))
		}
		if page := getPage(t, f, "/nodes"); strings.Contains(page, tok) {
			t.Errorf("htmx %v: a later GET carries the token", hx)
		}
		f.secretValues["minted join token"] = tok
	}
	es := f.auditOf(t, "token.join.create")
	last := es[len(es)-1]
	if last.Actor != "owner" || last.Source != audit.SourceUI {
		t.Errorf("audit = %+v", last)
	}
}

func TestMintTokenReplaceUnknown(t *testing.T) {
	f := newSecretsFixture(t)
	res, b := f.hxPost(t, "/nodes/join-token", url.Values{"replace": {"nosuch"}})
	if res.StatusCode != http.StatusNotFound || res.Header.Get("HX-Retarget") == "" || !strings.Contains(b, "banner-err") {
		t.Errorf("hx: %d %q %s", res.StatusCode, res.Header.Get("HX-Retarget"), b)
	}
	if !strings.Contains(b, `id="mint-result" hx-swap-oob`) {
		t.Error("a refusal leaves the token slot standing")
	}
	res = f.post(t, "/nodes/join-token", url.Values{"replace": {"nosuch"}})
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("plain: %d", res.StatusCode)
	}
	res, b = f.hxPost(t, "/nodes/join-token", url.Values{"replace": {"box"}})
	if res.StatusCode != http.StatusOK || !tokenRE.MatchString(b) {
		t.Errorf("replace box: %d %s", res.StatusCode, b)
	}
	if !strings.Contains(b, `id="mint-notice" hx-swap-oob`) {
		t.Error("a token leaves the notice slot standing")
	}
}
