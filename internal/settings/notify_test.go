package settings

import (
	"slices"
	"strings"
	"testing"
)

func TestNotifySettings(t *testing.T) {
	s := mustBuild(t, nil, nil)
	if s.SMTP != (SMTP{Port: 587, TLS: "starttls"}) || len(s.NotifyAllowedPrivateHosts) != 0 {
		t.Errorf("defaults: SMTP %+v, allowed %v", s.SMTP, s.NotifyAllowedPrivateHosts)
	}
	s = mustBuild(t, vals(t, "smtp.host", "smtp.example.net", "smtp.port", 465, "smtp.username", "mailer",
		"smtp.from", "SheerGlass <notify@example.net>", "smtp.tls", "tls",
		"notify.allowed_private_hosts", []string{"relay.lan", "10.0.0.25"}), map[string]bool{"smtp.password": true})
	want := SMTP{Host: "smtp.example.net", Port: 465, Username: "mailer", From: "SheerGlass <notify@example.net>", TLS: "tls", PasswordSet: true}
	if s.SMTP != want || !slices.Equal(s.NotifyAllowedPrivateHosts, []string{"relay.lan", "10.0.0.25"}) {
		t.Errorf("SMTP %+v, allowed %v", s.SMTP, s.NotifyAllowedPrivateHosts)
	}

	for _, c := range []struct {
		key string
		v   any
	}{
		{"smtp.host", "smtp://smtp.example.net"},
		{"smtp.host", "smtp.example.net:587"},
		{"smtp.host", "SMTP.example.net"},
		{"smtp.port", 0},
		{"smtp.tls", "ssl"},
		{"smtp.from", "not an address"},
		{"smtp.from", "a@example.net\r\nBcc: b@example.net"},
		{"smtp.username", "a\nb"},
		{"notify.allowed_private_hosts", []string{"https://x.example.net"}},
		{"notify.allowed_private_hosts", []string{"x.example.net", "x.example.net"}},
	} {
		if err := buildErr(t, vals(t, c.key, c.v), nil); !strings.Contains(err.Error(), c.key) {
			t.Errorf("%s = %v: error %v does not name the key", c.key, c.v, err)
		}
	}
	// A mail server needs a sender.
	if err := buildErr(t, vals(t, "smtp.host", "smtp.example.net"), nil); !strings.Contains(err.Error(), "smtp.from") {
		t.Errorf("no sender: %v", err)
	}

	// The allowed hosts are the box's: every organisation sees the default
	// organisation's; the mail server stays each organisation's own.
	def := mustBuild(t, vals(t, "notify.allowed_private_hosts", []string{"relay.lan"},
		"smtp.host", "smtp.example.net", "smtp.from", "a@example.net"), nil)
	other := withServerScope(mustBuild(t, nil, nil), def)
	if !slices.Equal(other.NotifyAllowedPrivateHosts, []string{"relay.lan"}) || other.SMTP.Host != "" {
		t.Errorf("other org: allowed %v, SMTP %+v", other.NotifyAllowedPrivateHosts, other.SMTP)
	}
	if e, _ := Lookup("smtp.password"); e.VaultName != "SMTP_PASSWORD" || !e.Secret || !e.System {
		t.Errorf("smtp.password = %+v", e)
	}
}
