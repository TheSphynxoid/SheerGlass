package ui

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// The platform's Notifications page lists the box's channels, not the
// organisation's, by service and host; a new box webhook's secret is
// shown once, its forms post to the box's routes, and its changes act on
// the box's channel, never the organisation's of the same name.
func TestPlatformNotifyPage(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	page := body(t, f.get(t, f.client, "/platform/notify", nil))
	if !strings.Contains(page, `action="/platform/notify/channels"`) || !strings.Contains(page, `action="/platform/notify/channels/ops/test"`) ||
		strings.Contains(page, `action="/notify/channels`) {
		t.Fatalf("the page's forms: %.3000s", page)
	}
	if !strings.Contains(page, "Every box event goes to every channel") || strings.Contains(page, "New rule") {
		t.Errorf("the page is not the box's: %.3000s", page)
	}
	const tok = "b0x-p4ge-t0ken"
	res := f.post(t, "/platform/notify/channels", url.Values{"service": {"webhook"}, "name": {"hook"},
		"url": {"https://hooks.example.net/in/" + tok}})
	b := body(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("add = %d (Cache-Control %q): %.300s", res.StatusCode, res.Header.Get("Cache-Control"), b)
	}
	m := tokenRE.FindStringSubmatch(b)
	if m == nil || len(m[1]) != 43 || strings.Contains(b, tok) {
		t.Fatalf("the answer: %.500s", b)
	}
	page = body(t, f.get(t, f.client, "/platform/notify", nil))
	if strings.Contains(page, m[1]) || strings.Contains(page, tok) || !strings.Contains(page, "webhook · hooks.example.net") {
		t.Errorf("the page after the add: %.3000s", page)
	}
	// The organisation's page does not list it.
	if org := body(t, f.get(t, f.client, "/notify", nil)); strings.Contains(org, ">hook<") {
		t.Error("the organisation's page lists the box's channel")
	}
	// Turning the box's ops off leaves the organisation's ops as it was.
	if res := f.post(t, "/platform/notify/channels/ops", url.Values{"enabled": {"off"}}); res.StatusCode != http.StatusSeeOther {
		t.Errorf("turn off = %d", res.StatusCode)
	}
	op := api.OwnerActor(fixtureOrg, api.SourceUI)
	op.Operator = true
	box, err := f.svc.BoxChannels(ctx, op)
	if err != nil {
		t.Fatal(err)
	}
	own, err := f.svc.NotifyChannels(ctx, op)
	if err != nil {
		t.Fatal(err)
	}
	if len(box) != 2 || box[1].Name != "ops" || box[1].Enabled || len(own) != 1 || !own[0].Enabled {
		t.Errorf("box %+v, organisation %+v", box, own)
	}
	// Removing needs the box ticked; then it is gone.
	if res := f.post(t, "/platform/notify/channels/hook/delete", url.Values{}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("remove unticked = %d", res.StatusCode)
	}
	if res := f.post(t, "/platform/notify/channels/hook/delete", url.Values{"confirm": {"yes"}}); res.StatusCode != http.StatusSeeOther {
		t.Errorf("remove = %d", res.StatusCode)
	}
	if box, _ = f.svc.BoxChannels(ctx, op); len(box) != 1 {
		t.Errorf("box channels after the remove = %+v", box)
	}
}
