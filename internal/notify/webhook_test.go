package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

func TestSignWebhook(t *testing.T) {
	body := []byte(`{"a":1}`)
	mac := hmac.New(sha256.New, []byte("s3cr3t"))
	mac.Write([]byte(`1700000000.{"a":1}`))
	want := "t=1700000000,v1=" + hex.EncodeToString(mac.Sum(nil))
	if got := SignWebhook("s3cr3t", time.Unix(1700000000, 0), body); got != want {
		t.Errorf("SignWebhook = %q, want %q", got, want)
	}
}

// verifySignature checks header against body as a receiver would.
func verifySignature(t *testing.T, secret, header string, body []byte) time.Time {
	t.Helper()
	var ts, v1 string
	for _, p := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(p, "=")
		switch k {
		case "t":
			ts = v
		case "v1":
			v1 = v
		}
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "."))
	mac.Write(body)
	got, err := hex.DecodeString(v1)
	if err != nil || !hmac.Equal(got, mac.Sum(nil)) {
		t.Fatalf("signature %q does not verify against the body", header)
	}
	n, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		t.Fatalf("signature timestamp %q", ts)
	}
	return time.Unix(n, 0)
}

type received struct {
	method, ctype, sig string
	body               []byte
}

// webhookServer answers status to every request and hands each to got.
func webhookServer(t *testing.T, status int, answer string) (*httptest.Server, <-chan received) {
	t.Helper()
	got := make(chan received, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- received{r.Method, r.Header.Get("Content-Type"), r.Header.Get(SignatureHeader), b}
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

// loopback is an egress that lets the test servers on 127.0.0.1 through.
func loopback() Egress {
	return Egress{Allowed: []string{"127.0.0.1"}, Resolver: &fakeResolver{}}
}

func TestWebhookDelivery(t *testing.T) {
	srv, got := webhookServer(t, http.StatusNoContent, "")
	at := time.Date(2026, 12, 15, 9, 30, 0, 0, time.UTC)
	s := &Senders{Egress: loopback(), Clock: clock.NewFake(at)}
	e := Event{ID: "ev1", Kind: DeployFailed, Org: "org-id", AppID: "app-id", App: "shop", Body: "exit 1",
		Link: "https://sg.example.net/apps/shop", At: at}
	e.Title = Title(e)
	o := s.Send(context.Background(), Target{Kind: KindWebhook, URL: srv.URL + "/hook", Secret: "wh-s3cret", Org: "acme"}, e, Render(e, "Acme"))
	if !o.OK || o.Status != http.StatusNoContent || o.Class != FailNone {
		t.Fatalf("outcome = %+v", o)
	}
	r := <-got
	if r.method != http.MethodPost || r.ctype != "application/json" {
		t.Errorf("method %s, content type %q", r.method, r.ctype)
	}
	if ts := verifySignature(t, "wh-s3cret", r.sig, r.body); !ts.Equal(at) {
		t.Errorf("signed at %v, want %v", ts, at)
	}
	var b map[string]any
	if err := json.Unmarshal(r.body, &b); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"id": "ev1", "kind": "deploy.failed", "severity": "critical", "clears": "",
		"org": "acme", "app": "shop", "title": "shop: deploy failed", "body": "exit 1",
		"link": "https://sg.example.net/apps/shop", "at": "2026-12-15T09:30:00Z", "node": "", "subject": ""} {
		if v, ok := b[k]; !ok || v != want {
			t.Errorf("body[%q] = %v (present %v), want %q", k, v, ok, want)
		}
	}
	if len(b) != 12 {
		t.Errorf("body has %d fields: %s", len(b), r.body)
	}
}

func TestWebhookURLRules(t *testing.T) {
	r := &fakeResolver{answers: map[string][][]netip.Addr{
		"hooks.example.net": {addrs("203.0.113.10")},
		"meta.example.net":  {addrs("169.254.169.254")},
		"relay.lan":         {addrs("10.0.0.9")},
	}}
	e := Egress{Allowed: []string{"relay.lan"}, Resolver: r}
	ctx := context.Background()
	for _, c := range []struct{ url, display, refusal string }{
		{"https://hooks.example.net/x-t0ken?k=q-s3cret", "webhook · hooks.example.net", ""},
		{"http://relay.lan/x-t0ken", "webhook · relay.lan", ""},
		{"http://hooks.example.net/x-t0ken", "", "must be https://"},
		{"ftp://hooks.example.net/x-t0ken", "", "must be https://"},
		{"https:///x-t0ken", "", "must be https://"},
		{"https://meta.example.net/x-t0ken", "", "host meta.example.net resolves to a private address; an operator may allow it with the server setting notify.allowed_private_hosts"},
	} {
		svc, display, err := ValidateTarget(ctx, e, Target{Kind: KindWebhook, URL: c.url, Secret: "wh-s3cret"})
		if c.refusal == "" {
			if err != nil || svc != "webhook" || display != c.display {
				t.Errorf("%s: %q, %q, %v; want webhook, %q", c.url, svc, display, err, c.display)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.refusal) {
			t.Errorf("%s: err %v, want %q", c.url, err, c.refusal)
		}
		if err != nil && (strings.Contains(err.Error(), "x-t0ken") || strings.Contains(err.Error(), "s3cret")) {
			t.Errorf("%s: the refusal carries the URL: %v", c.url, err)
		}
	}
	// At delivery too: a plain http webhook to a host not allowed is
	// refused before any request.
	srv, got := webhookServer(t, http.StatusOK, "")
	u, _ := url.Parse(srv.URL)
	s := &Senders{Egress: Egress{Resolver: &fakeResolver{}}}
	o := s.Send(ctx, Target{Kind: KindWebhook, URL: "http://" + u.Host + "/x-t0ken"}, Event{Kind: JobFailed}, Message{})
	if o.OK || o.Class != FailConfig || strings.Contains(o.Detail, "x-t0ken") {
		t.Errorf("outcome = %+v", o)
	}
	select {
	case <-got:
		t.Error("the refused webhook reached the server")
	default:
	}
}
