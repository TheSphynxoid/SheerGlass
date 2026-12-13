package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// An organisation other than the default whose stored settings have
// cloudflare.enabled on (a box upgraded with one) is named once in the
// start-up log as ignored, by its slug alone: never its token or account.
// The default organisation's Cloudflare is not named.
func TestServeLogsIgnoredCloudflare(t *testing.T) {
	dir := t.TempDir()
	cfgPath := legacyConfig(t, dir, "")
	if err := run([]string{"init", "-config", cfgPath, "-invite-file", filepath.Join(dir, "invite"), "-box-token-file", filepath.Join(dir, "box.token")}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s, err := openServer(ctx, cfgPath, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	const token, account = "acme-cf-t0ken-canary", "0123456789abcdef0123456789abcdee"
	for _, slug := range []string{"acme", "beta"} {
		o, err := s.st.CreateOrg(ctx, slug, slug)
		if err != nil {
			t.Fatal(err)
		}
		if slug == "beta" {
			continue // Cloudflare off: not named
		}
		vals := map[string]json.RawMessage{
			"cloudflare.enabled":    json.RawMessage(`true`),
			"cloudflare.account_id": json.RawMessage(`"` + account + `"`),
			"cloudflare.zones":      json.RawMessage(`[{"id":"55555555555555555555555555555555","name":"acme.test"}]`),
			"cloudflare.api_token":  json.RawMessage(`"` + token + `"`),
		}
		if _, _, err := s.opts.SettingsStore.Commit(ctx, "owner", systemSettings(s.st, o.ID), vals); err != nil {
			t.Fatal(err)
		}
	}
	s.st.Close()

	var logw bytes.Buffer
	s, err = openServer(ctx, cfgPath, &logw)
	if err != nil {
		t.Fatal(err)
	}
	defer s.st.Close()
	const line = "sheerglassd: organisation acme has cloudflare.enabled on; it is ignored until per-organisation tunnels exist\n"
	got := logw.String()
	if strings.Count(got, line) != 1 {
		t.Errorf("start-up log = %q, want once %q", got, line)
	}
	if n := strings.Count(got, "has cloudflare.enabled on"); n != 1 {
		t.Errorf("start-up log names %d organisations with Cloudflare on, want acme alone: %q", n, got)
	}
	for _, secret := range []string{token, account, "serve-test-cf-t0ken"} {
		if strings.Contains(got, secret) {
			t.Errorf("start-up log carries %q", secret)
		}
	}
}
