package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// fakeResolver answers the test's hosts: never real DNS.
type fakeResolver map[string]string

func (r fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	a, ok := r[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return []netip.Addr{netip.MustParseAddr(a)}, nil
}

// Against a temporary server: a channel's URL is read from stdin and
// shown nowhere; a rule sending to it is listed.
func TestNotifyCLI(t *testing.T) {
	h, st := realServerWith(t, func(o *api.Options) {
		o.NotifyResolver = fakeResolver{"hooks.example.net": "203.0.113.10"}
	})
	const url = "generic://hooks.example.net/p4th-s3cret-t0ken"
	h.cli.Stdin = strings.NewReader(url + "\n")
	if code := h.run("notify", "channels", "add", "ops", "--service", "generic"); code != 0 {
		t.Fatalf("channels add: exit %d: %s", code, h.stderr)
	}
	if code := h.run("notify", "rules", "set", "crit", "--severity", "critical", "--role", "owner", "--channel", "ops"); code != 0 {
		t.Fatalf("rules set: exit %d: %s", code, h.stderr)
	}
	h.stdout.Reset()
	if code := h.run("notify", "rules", "--json"); code != 0 {
		t.Fatalf("rules --json: exit %d: %s", code, h.stderr)
	}
	var rs []api.RuleView
	if err := json.Unmarshal(h.stdout.Bytes(), &rs); err != nil {
		t.Fatalf("rules --json = %s: %v", h.stdout, err)
	}
	var found bool
	for _, r := range rs {
		if r.Name == "crit" {
			found = strings.Join(r.Severities, ",") == "critical" && strings.Join(r.Roles, ",") == "owner" &&
				strings.Join(r.Channels, ",") == "ops" && r.Enabled
		}
	}
	if !found {
		t.Errorf("rules = %s", h.stdout)
	}
	for _, args := range [][]string{{"notify", "channels"}, {"notify", "channels", "--json"}, {"notify", "rules"}} {
		h.stdout.Reset()
		if code := h.run(args...); code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, h.stderr)
		}
		if !strings.Contains(h.stdout.String(), "ops") {
			t.Errorf("%v = %s", args, h.stdout)
		}
	}
	h.stdout.Reset()
	h.run("notify", "channels")
	if !strings.Contains(h.stdout.String(), "generic · hooks.example.net") {
		t.Errorf("channels = %s", h.stdout)
	}
	es, err := audit.New(st).List(context.Background(), allApps(st, api.DefaultOrg), audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(es)
	for what, s := range map[string]string{"output": h.stdout.String() + h.stderr.String(), "audit": string(raw)} {
		if strings.Contains(s, "p4th-s3cret-t0ken") {
			t.Errorf("%s carries the URL: %s", what, s)
		}
	}
	// Removing a used channel is refused; without --yes and a terminal,
	// nothing is sent.
	if code := h.run("notify", "channels", "remove", "ops"); code == 0 {
		t.Error("remove without --yes succeeded")
	}
	if code := h.run("notify", "channels", "remove", "ops", "--yes"); code == 0 || !strings.Contains(h.stderr.String(), "crit") {
		t.Errorf("removing a used channel: exit %d: %s", code, h.stderr)
	}
	if code := h.run("notify", "rules", "remove", "crit", "--yes"); code != 0 {
		t.Fatalf("rules remove: exit %d: %s", code, h.stderr)
	}
	if code := h.run("notify", "channels", "remove", "ops", "--yes"); code != 0 {
		t.Errorf("channels remove: exit %d: %s", code, h.stderr)
	}
	// The URL is never taken from the arguments.
	if code := h.run("notify", "channels", "add", "x", "--service", "generic", url); code == 0 {
		t.Error("a URL in the arguments was accepted")
	}
}

// Against a temporary server: an operator's box channels, apart from the
// organisation's; the URL is read from stdin and shown nowhere, and a
// webhook's secret is printed once.
func TestPlatformNotifyCLI(t *testing.T) {
	h, st := realServerWith(t, func(o *api.Options) {
		o.NotifyResolver = fakeResolver{"hooks.example.net": "203.0.113.10"}
	})
	// olive is a default-organisation owner: refused until an operator.
	h.cli.Stdin = strings.NewReader("generic://hooks.example.net/x\n")
	if code := h.run("platform", "notify", "channels", "add", "x", "--service", "generic"); code == 0 {
		t.Fatal("a non-operator added a box channel")
	}
	if _, err := store.Unscoped(st, "test").ExecContext(context.Background(), `UPDATE accounts SET operator=1, totp=2 WHERE name='olive'`); err != nil {
		t.Fatal(err)
	}
	const url = "generic://hooks.example.net/b0x-s3cret-t0ken"
	h.cli.Stdin = strings.NewReader(url + "\n")
	if code := h.run("platform", "notify", "channels", "add", "ops", "--service", "generic"); code != 0 {
		t.Fatalf("channels add: exit %d: %s", code, h.stderr)
	}
	h.cli.Stdin = strings.NewReader("https://hooks.example.net/hook\n")
	h.stdout.Reset()
	if code := h.run("platform", "notify", "channels", "add", "hook", "--service", "webhook"); code != 0 {
		t.Fatalf("webhook add: exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "It will not be shown again.") {
		t.Errorf("webhook add = %s", h.stdout)
	}
	if code := h.run("platform", "notify", "channels", "set", "ops", "--disable"); code != 0 {
		t.Fatalf("channels set: exit %d: %s", code, h.stderr)
	}
	h.stdout.Reset()
	if code := h.run("platform", "notify", "channels", "--json"); code != 0 {
		t.Fatalf("channels --json: exit %d: %s", code, h.stderr)
	}
	var cs []api.ChannelView
	if err := json.Unmarshal(h.stdout.Bytes(), &cs); err != nil || len(cs) != 2 || cs[1].Name != "ops" || cs[1].Enabled {
		t.Fatalf("channels --json = %s: %v", h.stdout, err)
	}
	// The organisation's channels are not the box's.
	h.stdout.Reset()
	if code := h.run("notify", "channels", "--json"); code != 0 || strings.Contains(h.stdout.String(), "ops") {
		t.Errorf("notify channels: exit %d: %s", code, h.stdout)
	}
	if code := h.run("notify", "channels", "remove", "ops", "--yes"); code == 0 {
		t.Error("the organisation's remove found the box's channel")
	}
	h.stdout.Reset()
	if code := h.run("platform", "notify", "channels", "rotate-secret", "hook"); code != 0 ||
		!strings.Contains(h.stdout.String(), "It will not be shown again.") {
		t.Errorf("rotate-secret: exit %d: %s %s", code, h.stdout, h.stderr)
	}
	if code := h.run("platform", "notify", "channels", "remove", "ops", "--yes"); code != 0 {
		t.Errorf("channels remove: exit %d: %s", code, h.stderr)
	}
	var platform []audit.Entry
	for _, o := range []string{"_platform", api.DefaultOrg} {
		es, err := audit.New(st).List(context.Background(), allApps(st, o), audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		platform = append(platform, es...)
	}
	raw, _ := json.Marshal(platform)
	for what, s := range map[string]string{"output": h.stdout.String() + h.stderr.String(), "audit": string(raw)} {
		if strings.Contains(s, "b0x-s3cret-t0ken") {
			t.Errorf("%s carries the URL: %s", what, s)
		}
	}
	if !strings.Contains(string(raw), "platform.notify_channel_remove") {
		t.Errorf("no platform.notify_channel_remove entry: %s", raw)
	}
}
