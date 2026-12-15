package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestClassify(t *testing.T) {
	want := map[int]FailClass{
		401: FailConfig, 403: FailConfig, 404: FailConfig,
		429: FailTransient, 500: FailTransient, 503: FailTransient,
	}
	for code, class := range want {
		srv, _ := webhookServer(t, code, "nope")
		host := strings.TrimPrefix(srv.URL, "http://")
		s := &Senders{Egress: loopback()}
		for _, tg := range []Target{
			{Kind: KindWebhook, URL: srv.URL + "/hook", Secret: "x"},
			{Kind: KindShoutrrr, URL: "generic://" + host + "/hook?disabletls=yes"},
		} {
			o := s.Send(context.Background(), tg, Event{Kind: JobFailed}, Message{Subject: "s", Text: "t\n"})
			if o.OK || o.Class != class || o.Status != code {
				t.Errorf("%s answering %d: outcome %+v, want class %s", tg.Kind, code, o, class)
			}
			if !strings.HasPrefix(o.Detail, fmt.Sprintf("HTTP %d %s", code, http.StatusText(code))) || !strings.Contains(o.Detail, "nope") {
				t.Errorf("%s answering %d: detail %q", tg.Kind, code, o.Detail)
			}
		}
	}
	// An unparsable URL, and an unknown service, are the channel's
	// configuration; so is a private address.
	s := &Senders{Egress: Egress{Resolver: &fakeResolver{}}}
	for _, u := range []string{"::not a url", "mqtt://broker.example.net/topic", "smtp://mail.example.net", "ntfy://10.0.0.5/topic"} {
		if o := s.Send(context.Background(), Target{Kind: KindShoutrrr, URL: u}, Event{Kind: JobFailed}, Message{}); o.Class != FailConfig {
			t.Errorf("%s: outcome %+v, want config", u, o)
		}
	}
	// A connection that fails is retried.
	srv, _ := webhookServer(t, 200, "")
	srv.Close()
	if o := (&Senders{Egress: loopback()}).Send(context.Background(), Target{Kind: KindWebhook, URL: srv.URL}, Event{Kind: JobFailed}, Message{}); o.Class != FailTransient {
		t.Errorf("closed server: outcome %+v, want transient", o)
	}
}

// logLines captures the standard logger for the test.
func logLines(t *testing.T) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	var mu sync.Mutex
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(writerFunc(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return b.Write(p) }))
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(flags) })
	return &b
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestSenderErrorsCarryNoURL(t *testing.T) {
	logs := logLines(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		// The answer echoes the request: path, query and all.
		io.WriteString(w, "forbidden: "+r.Host+r.URL.RequestURI())
	}))
	t.Cleanup(srv.Close)
	port := srv.URL[strings.LastIndexByte(srv.URL, ':')+1:]
	r := &fakeResolver{answers: map[string][][]netip.Addr{"hooks.example.net": {addrs("127.0.0.1")}}}
	s := &Senders{Egress: Egress{Allowed: []string{"hooks.example.net"}, Resolver: r}}
	for _, tg := range []Target{
		{Kind: KindShoutrrr, URL: "generic://hooks.example.net:" + port + "/p4th-t0ken?secret=q-val&disabletls=yes"},
		{Kind: KindWebhook, URL: "http://hooks.example.net:" + port + "/p4th-t0ken?secret=q-val", Secret: "wh-s3cret"},
	} {
		o := s.Send(context.Background(), tg, Event{Kind: JobFailed}, Message{Subject: "s", Text: "t\n"})
		if o.OK || o.Class != FailConfig || o.Status != http.StatusForbidden {
			t.Errorf("%s: outcome %+v", tg.Kind, o)
		}
		if !strings.Contains(o.Detail, "forbidden") {
			t.Errorf("%s: detail %q lacks the answer", tg.Kind, o.Detail)
		}
		for _, leak := range []string{"p4th-t0ken", "q-val", "hooks.example.net/p4th", "wh-s3cret"} {
			if strings.Contains(o.Detail, leak) || strings.Contains(logs.String(), leak) {
				t.Errorf("%s: %q in the detail %q or the log %q", tg.Kind, leak, o.Detail, logs.String())
			}
		}
	}
	// A refusal at dial names the host only.
	o := s.Send(context.Background(), Target{Kind: KindShoutrrr, URL: "ntfy://us3r:pw-s3cret@10.0.0.5/t0pic-name"}, Event{Kind: JobFailed}, Message{})
	for _, leak := range []string{"pw-s3cret", "us3r", "t0pic-name"} {
		if strings.Contains(o.Detail, leak) {
			t.Errorf("blocked: %q in the detail %q", leak, o.Detail)
		}
	}
}

func TestDetailIsCut(t *testing.T) {
	long := strings.Repeat("é", 400)
	if d := scrub("HTTP 500: " + long); len(d) > detailMax || !strings.HasPrefix(d, "HTTP 500: é") {
		t.Errorf("detail is %d bytes: %q", len(d), d)
	}
	// A secret cut at the end of what was read never shows.
	head := []byte(strings.Repeat("a", readMax-4) + "s3cr")
	if got := trimPartial(head, []string{"s3cr3t"}); bytes.Contains(got, []byte("s3cr")) || len(got) != readMax-6 {
		t.Errorf("a cut secret is kept: %d bytes", len(got))
	}
	if got := trimPartial([]byte("short s3cr"), []string{"s3cr3t"}); string(got) != "short s3cr" {
		t.Errorf("a whole body is cut: %q", got)
	}
	if d := scrub("line\r\nInjected: x"); strings.ContainsAny(d, "\r\n") {
		t.Errorf("detail keeps a line break: %q", d)
	}
}

func TestValidateTargetRefusesPrivate(t *testing.T) {
	ctx := context.Background()
	e := Egress{Resolver: &fakeResolver{}}
	_, _, err := ValidateTarget(ctx, e, Target{Kind: KindShoutrrr, URL: "ntfy://user:pw@10.0.0.5/topic"})
	if err == nil || err.Error() != "host 10.0.0.5 resolves to a private address; an operator may allow it with the server setting notify.allowed_private_hosts" {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "pw") {
		t.Errorf("the refusal carries the password: %v", err)
	}
	if !errors.Is(err, ErrBlocked) {
		t.Error("the refusal is not ErrBlocked")
	}
	// Allowed, it saves, and shows its host.
	e.Allowed = []string{"10.0.0.5"}
	svc, display, err := ValidateTarget(ctx, e, Target{Kind: KindShoutrrr, URL: "ntfy://user:pw@10.0.0.5/topic"})
	if err != nil || svc != "ntfy" || display != "ntfy · 10.0.0.5" {
		t.Errorf("allowed: %q, %q, %v", svc, display, err)
	}
}

func TestValidateTargetShoutrrr(t *testing.T) {
	ctx := context.Background()
	r := &fakeResolver{answers: map[string][][]netip.Addr{
		"ntfy.example.net":   {addrs("3ffe::5")},
		"matrix.example.net": {addrs("3ffe::6")},
	}}
	e := Egress{Resolver: r}
	for _, c := range []struct{ url, service, display string }{
		{"ntfy://ntfy.example.net/alerts", "ntfy", "ntfy · ntfy.example.net"},
		{"matrix://bot:t0ken-s3cret@matrix.example.net?rooms=!r00m:matrix.example.net", "matrix", "matrix · matrix.example.net"},
		// The host of a token URL is the token: never shown nor looked up.
		{"discord://t0ken-s3cret@123456789012345678", "discord", "discord"},
		{"slack://hook:WNA3PBYV6-F20DUQND3RQ-Webc4MAvoacrpPakR8phF0zi@webhook", "slack", "slack"},
		{"telegram://110201543:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw@telegram?chats=@sheerglass", "telegram", "telegram"},
	} {
		svc, display, err := ValidateTarget(ctx, e, Target{Kind: KindShoutrrr, URL: c.url})
		if err != nil || svc != c.service || display != c.display {
			t.Errorf("%s: %q, %q, %v; want %q, %q", c.url, svc, display, err, c.service, c.display)
		}
	}
	for _, u := range []string{
		"::nope",
		"mqtt://broker.example.net/t0pic",
		"logger://",
		"smtp://user:pw-s3cret@mail.example.net/?to=a@example.net",
		"discord://",
		"matrix://matrix.example.net",
		"ntfy://unknown.example.net/t0pic",
	} {
		_, _, err := ValidateTarget(ctx, e, Target{Kind: KindShoutrrr, URL: u})
		if err == nil {
			t.Errorf("%s: accepted", u)
			continue
		}
		for _, leak := range []string{"pw-s3cret", "t0pic", "broker.example.net"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("%s: the refusal %q carries %q", u, err, leak)
			}
		}
	}
}

func TestChannelServices(t *testing.T) {
	for _, s := range []string{"mqtt", "mqtts", "smtp", "logger", "hangouts"} {
		if slices.Contains(ChannelServices, s) {
			t.Errorf("%s is offered", s)
		}
	}
	if ChannelServices[len(ChannelServices)-1] != "webhook" {
		t.Errorf("ChannelServices = %v, want webhook last", ChannelServices)
	}
	if len(ChannelServices) != len(shoutrrrServices)+1 {
		t.Errorf("ChannelServices = %v", ChannelServices)
	}
	for s := range hostServices {
		if _, ok := shoutrrrServices[s]; !ok {
			t.Errorf("host service %s is not offered", s)
		}
	}
}

// anyPrivate answers 10.0.0.1 for every name, and notes the names.
type anyPrivate struct {
	mu    sync.Mutex
	names []string
}

func (a *anyPrivate) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.names = append(a.names, host)
	return addrs("10.0.0.1"), nil
}

// serviceURLs is a URL of each Shoutrrr service offered: a new one fails
// the tests over every service until it has one here.
var serviceURLs = map[string]string{
	"bark":       "bark://:d3vice-key@bark.example.net/",
	"discord":    "discord://t0ken@123456789012345678",
	"generic":    "generic://hooks.example.net/p4th",
	"googlechat": "googlechat://chat.googleapis.com/v1/spaces/FOO/messages?key=bar&token=baz",
	"gotify":     "gotify://gotify.example.net/AzyoeNS.D4iJLVa",
	"ifttt":      "ifttt://k3y/?events=sheerglass",
	"join":       "join://shoutrrr:api-k3y@join/?devices=d3vice",
	"lark":       "lark://open.larksuite.com/abc123",
	"matrix":     "matrix://bot:t0ken@matrix.example.net?rooms=!r00m:matrix.example.net",
	"mattermost": "mattermost://mm.example.net/bywsw8zt5jgpte3nm65qjiru6h",
	"notifiarr":  "notifiarr://api-k3y?channel=123456789012345678",
	"ntfy":       "ntfy://ntfy.example.net/alerts",
	"opsgenie":   "opsgenie://api.opsgenie.com/eb243592-faa2-4ba2-a551q-1afdf565c889",
	"pagerduty":  "pagerduty://events.pagerduty.com/eb243592faa24ba2a5511afdf565c889",
	"pushbullet": "pushbullet://o.abcdefghijklmnopqrstuvwxyz123456",
	"pushover":   "pushover://shoutrrr:apit0ken@us3rkey/",
	"rocketchat": "rocketchat://rc.example.net/8eGdRzc9r4YYNyvge/2XYQcX9NBwJBKfQnphpebPcnXZcPEi32Nt4NKJfrnbhsbRfX",
	"signal":     "signal://signal.example.net:8080/+1234567890/+0987654321",
	"signalgrid": "signalgrid://CLIENTKEY@CHANNEL",
	"slack":      "slack://hook:WNA3PBYV6-F20DUQND3RQ-Webc4MAvoacrpPakR8phF0zi@webhook",
	"teams":      "teams://?host=https%3A%2F%2Fprod-00.westus.logic.azure.com%2Fworkflows%2Fabc123%2Ftriggers%2Fmanual%2Fpaths%2Finvoke%3Fsig%3DXXXX",
	"telegram":   "telegram://110201543:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw@telegram?chats=@sheerglass",
	"twilio":     "twilio://ACabcdef:authT0ken@+15550001111/+15550002222",
	"wecom":      "wecom://k3y-value",
	"zulip":      "zulip://bot%40example.net:b0tkey@zulip.example.net/?stream=alerts&topic=sg",
}

// Every service offered sends through the client it is given: with every
// name resolving private, each delivery is refused at the egress's dial
// (so the egress's resolver was asked), and is FailConfig.
func TestEveryServiceDialsThroughEgress(t *testing.T) {
	for _, svc := range ChannelServices {
		if svc == KindWebhook {
			continue
		}
		u, ok := serviceURLs[svc]
		if !ok {
			t.Errorf("%s: no URL in this test", svc)
			continue
		}
		res := &anyPrivate{}
		s := &Senders{Egress: Egress{Resolver: res}}
		o := s.Send(context.Background(), Target{Kind: KindShoutrrr, URL: u}, Event{Kind: JobFailed}, Message{Subject: "[Acme] x", Text: "x\n\nbody\n"})
		res.mu.Lock()
		asked := len(res.names)
		res.mu.Unlock()
		if asked == 0 || o.OK || o.Class != FailConfig || !strings.Contains(o.Detail, "private address") {
			t.Errorf("%s: outcome %+v after %d lookups; want a refusal at the egress", svc, o, asked)
		}
	}
}

func TestShoutrrrMessage(t *testing.T) {
	m := Render(Event{Kind: DeployFailed, App: "shop", Body: "exit 1", Link: "https://sg.example.net/x"}, "Acme")
	if got := shoutrrrMessage("ntfy", m); got != "[Acme] shop: deploy failed\n\nexit 1\n\nhttps://sg.example.net/x" {
		t.Errorf("message = %q", got)
	}
	if got := shoutrrrMessage("ntfy", Message{Subject: "[Acme] t", Text: "t\n"}); got != "[Acme] t" {
		t.Errorf("message = %q", got)
	}
}

// The services whose URL names an API host (or, for teams, its host=
// query) have that host checked at save, and shown.
func TestValidateTargetChecksAPIHosts(t *testing.T) {
	cases := []struct{ url, host string }{
		{"googlechat://chat.googleapis.com/v1/spaces/FOO/messages?key=bar&token=baz", "chat.googleapis.com"},
		{"lark://open.larksuite.com/abc123", "open.larksuite.com"},
		{"opsgenie://api.opsgenie.com/eb243592-faa2-4ba2-a551q-1afdf565c889", "api.opsgenie.com"},
		{"pagerduty://events.pagerduty.com/eb243592faa24ba2a5511afdf565c889", "events.pagerduty.com"},
		{"teams://?host=https%3A%2F%2Fprod-00.westus.logic.azure.com%2Fworkflows%2Fabc123%2Ftriggers%2Fmanual%2Fpaths%2Finvoke%3Fsig%3DXXXX",
			"prod-00.westus.logic.azure.com"},
	}
	ctx := context.Background()
	for _, c := range cases {
		service := c.url[:strings.Index(c.url, ":")]
		public := Egress{Resolver: &fakeResolver{answers: map[string][][]netip.Addr{c.host: {addrs("3ffe::9")}}}}
		svc, display, err := ValidateTarget(ctx, public, Target{Kind: KindShoutrrr, URL: c.url})
		if err != nil || svc != service || display != service+" · "+c.host {
			t.Errorf("%s public: %q, %q, %v", service, svc, display, err)
		}
		private := Egress{Resolver: &fakeResolver{answers: map[string][][]netip.Addr{c.host: {addrs("10.0.0.3")}}}}
		_, _, err = ValidateTarget(ctx, private, Target{Kind: KindShoutrrr, URL: c.url})
		if err == nil || err.Error() != "host "+c.host+" resolves to a private address; an operator may allow it with the server setting notify.allowed_private_hosts" {
			t.Errorf("%s private: err %v", service, err)
		}
	}
}

// Userinfo is redacted however short it is.
func TestShortUserinfoRedacted(t *testing.T) {
	secrets := urlSecrets("ntfy://ab:x9@ntfy.example.net/alerts", false)
	for _, want := range []string{"ab", "x9"} {
		if !slices.Contains(secrets, want) {
			t.Errorf("%q is not redacted: %v", want, secrets)
		}
	}
	if d := scrub("refused for ab with x9", secrets...); strings.Contains(d, "ab ") || strings.Contains(d, "x9") {
		t.Errorf("detail %q", d)
	}
}
