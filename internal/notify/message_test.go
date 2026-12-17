package notify

import (
	"strings"
	"testing"
	"time"
)

func TestRenderEscapesHTML(t *testing.T) {
	e := Event{Kind: ServiceDown, AppID: "id-a1", App: "<b>", Subject: `<i>"x"&`, Body: "exited with code 1 <script>", Link: "https://sg.example.net/apps/x?a=1&b=2"}
	m := Render(e, "Acme & Co")
	if !strings.Contains(m.Text, `<b>: <i>"x"& is down`) {
		t.Errorf("text does not carry the names verbatim:\n%s", m.Text)
	}
	if strings.Contains(m.HTML, "<b>") || strings.Contains(m.HTML, "<i>") || strings.Contains(m.HTML, "<script>") {
		t.Errorf("HTML carries a raw tag:\n%s", m.HTML)
	}
	for _, want := range []string{"&lt;b&gt;: &lt;i&gt;&#34;x&#34;&amp; is down", "&lt;script&gt;", `<a href="https://sg.example.net/apps/x?a=1&amp;b=2">`} {
		if !strings.Contains(m.HTML, want) {
			t.Errorf("HTML lacks %q:\n%s", want, m.HTML)
		}
	}
	if m.Subject != `[Acme & Co] <b>: <i>"x"& is down` {
		t.Errorf("subject = %q", m.Subject)
	}
	if !strings.Contains(m.Text, "exited with code 1 <script>") || !strings.Contains(m.Text, e.Link) {
		t.Errorf("text lacks the body or the link:\n%s", m.Text)
	}
}

func TestRenderSubjectIsOneLine(t *testing.T) {
	m := Render(Event{Kind: JobFailed, App: "a\r\nBcc: x@example.net", Subject: "j\n"}, "org\r\nX-Evil: 1")
	if strings.ContainsAny(m.Subject, "\r\n") {
		t.Fatalf("subject carries a line break: %q", m.Subject)
	}
	m = Render(Event{Kind: JobFailed, Title: "stored\r\ntitle"}, "")
	if m.Subject != "[SheerGlass] stored  title" {
		t.Fatalf("subject = %q", m.Subject)
	}
}

func TestRenderNonHTTPLinkIsText(t *testing.T) {
	m := Render(Event{Kind: DeployFailed, App: "web", Link: "javascript:alert(1)"}, "o")
	if strings.Contains(m.HTML, "<a ") {
		t.Fatalf("a non-http link became an anchor:\n%s", m.HTML)
	}
}

func TestTitles(t *testing.T) {
	exp := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		e    Event
		want string
	}{
		{Event{Kind: DeployFailed, App: "web"}, "web: deploy failed"},
		{Event{Kind: ServiceDown, App: "web", Subject: "api"}, "web: api is down"},
		{Event{Kind: ServiceRestarting, App: "web", Subject: "api"}, "web: api keeps restarting"},
		{Event{Kind: ServiceUnhealthy, App: "web", Subject: "api"}, "web: api is unhealthy"},
		{Event{Kind: ServiceRecovered, App: "web", Subject: "api"}, "web: api recovered"},
		{Event{Kind: BackupFailed, App: "web", Subject: "db"}, "web: backup of db failed"},
		{Event{Kind: BackupMissed, App: "web", Subject: "db@offsite"}, "web: no backup of db@offsite for over a day"},
		{Event{Kind: JobFailed, App: "web", Subject: "nightly"}, "web: job nightly failed"},
		{Event{Kind: BackupFailed, Box: true, Subject: "control plane@offsite"}, "backup of control plane@offsite failed"},
		{Event{Kind: NodeDown, Node: "id-n1", NodeName: "edge"}, "node edge is not responding"},
		{Event{Kind: NodeRecovered, Node: "id-n1", NodeName: "edge"}, "node edge is back"},
		{Event{Kind: DiskLow, NodeName: "edge", Subject: "docker", Percent: 91}, "node edge: docker is 91% full"},
		{Event{Kind: CleanupFailed, NodeName: "edge"}, "node edge: image cleanup failed"},
		{Event{Kind: CertExpiring, Subject: "sg.example.net", Expires: exp}, "certificate for sg.example.net expires 2026-12-20"},
		{Event{Kind: TokenExpiring, Subject: "ci", Expires: exp}, "token ci expires 2026-12-20"},
		{Event{Kind: ChannelDisabled, Subject: "ops"}, "channel ops was turned off"},
		{Event{Kind: UpgradeAvailable, Subject: "v0.18.1"}, "SheerGlass v0.18.1 is available"},
		{Event{Kind: SecurityAffected, Subject: "SG-2026-002"}, "this server has a known security problem, SG-2026-002"},
		{Event{Kind: SecurityFixed, Subject: "SG-2026-002"}, "security problem SG-2026-002 is fixed"},
	}
	for _, c := range cases {
		if got := Title(c.e); got != c.want {
			t.Errorf("%s: %q; want %q", c.e.Kind, got, c.want)
		}
	}
	for _, k := range Kinds() {
		if Title(Event{Kind: k}) == "" {
			t.Errorf("%s has no title", k)
		}
	}
}
