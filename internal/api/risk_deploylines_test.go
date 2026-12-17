package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// deployLines is what an approval of a's deploy of next over the stored spec
// was says, line by line.
func deployLines(t *testing.T, f *fixture, was, next string, images map[string]string) []string {
	t.Helper()
	if _, err := allApps(f.st, org).PutSpec(t.Context(), "shop", []byte(was), "x"); err != nil {
		t.Fatal(err)
	}
	r := assess(t, f, agentOf("acct"), "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", map[string]string{"app": "shop"}, nil,
		DeployRequest{Spec: next, Images: images}))
	if !r.Risky {
		t.Fatalf("not held: %+v", r)
	}
	return strings.Split(holdSummary(r), "\n")
}

// What a deploy takes away comes first, each thing on a line of its own, and
// nothing an agent adds or renames can push it down or out: not forty
// services with long images whose names sort before everything.
func TestDeployApprovalSaysLossesFirst(t *testing.T) {
	f := newFixture(t, 0)
	const was = `name: shop
services:
  web:
    image: nginx:1.27
    expose: {port: 80, domain: shop.example.net}
  worker:
    image: nginx:1.27
resources:
  files: {volume: {owner: "1000:1000"}}
  cache: {volume: {}}
  main: {postgres: "17"}
  zdb: {postgres: "17"}
  keep: {postgres: "17"}
  kept: {volume: {owner: "1000:1000"}, backup: {offbox: nas}}
`
	deployAs(t, f, org, "shop", "name: shop\nservices:\n  web:\n    image: nginx:1.27\n  worker:\n    image: nginx:1.27\n", nil)
	markDone(t, f, "shop")
	digest := "@sha256:" + strings.Repeat("a", 64)
	next := "name: shop\nservices:\n"
	for i := range 40 {
		next += fmt.Sprintf("  a%02d:\n    image: registry.example.net/%s/app%d:2%s\n    env: {A: \"1\"}\n    secrets: [KEY]\n", i, strings.Repeat("long", 20), i, digest)
	}
	next += "  web:\n    image: acme/web:2" + digest + "\n    env: {B: \"1\"}\n    expose: {port: 80, domain: www.example.net}\n" +
		"resources:\n  keep: {postgres: \"18\", backup: {off: true}}\n  kept: {volume: {owner: \"0:0\"}}\n"
	got := deployLines(t, f, was, next, nil)
	image := func(i int) string {
		return fmt.Sprintf("service `a%02d` is added with the image `registry.example.net/%s/app%d:2`", i, strings.Repeat("long", 20), i)
	}
	want := []string{
		"deploy `shop`, which takes away 2 databases, 2 volumes and 1 service",
		"database `main` is removed",
		"database `zdb` is removed",
		"volume `cache` is removed",
		"volume `files` is removed",
		"service `worker` is removed",
		"the postgres version of `keep` changes",
		"the volume of `kept` changes",
		"the backups of `keep` are turned off",
		"the backup policy of `kept` changes",
		"`web` domain changes from `shop.example.net` to `www.example.net`",
		// What was there before what is added.
		"`web` image changes to `acme/web:2`",
		image(0), image(1), image(2),
		"and 37 more added services",
		"the secret names of `a00`, `a01`, `a02` and 37 more change",
	}
	// Each service that gets a secret has its whole env named: a variable
	// among many must not hide behind a count.
	for i := range 40 {
		want = append(want, fmt.Sprintf("`a%02d` gets a secret, and with it this env: `a%02d.A` = `1` (new)", i, i))
	}
	want = append(want, "the env of `web` changes: `web.B` = `1`")
	if !slices.Equal(got, want) {
		t.Errorf("the approval says\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// An image is shown by its tag; its digest only when no tag says which it
// is, and one tag with another digest is said to be another image.
func TestDeployApprovalShowsTheTag(t *testing.T) {
	f := newFixture(t, 0)
	a, b := "@sha256:"+strings.Repeat("a", 64), "@sha256:"+strings.Repeat("b", 64)
	const was = "name: shop\nservices:\n  web:\n    image: nginx:1.27\n"
	deployAs(t, f, org, "shop", was, map[string]string{"web": "registry.example.net:5000/acme/web:2" + a})
	markDone(t, f, "shop")
	for image, want := range map[string]string{
		"registry.example.net:5000/acme/web:3" + a: "`web` image changes to `registry.example.net:5000/acme/web:3`",
		"registry.example.net:5000/acme/web:2" + b: "`web` image changes to another one with the same tag, `registry.example.net:5000/acme/web:2`",
		"registry.example.net:5000/acme/web" + b:   "`web` image changes to `registry.example.net:5000/acme/web" + b + "`",
	} {
		if got := deployLines(t, f, was, was, map[string]string{"web": image}); len(got) != 2 || got[0] != "deploy `shop`" || got[1] != want {
			t.Errorf("%s: %q, want %q", image, got, want)
		}
	}
}

// A setting an agent saves is found however many it saves with it: each has a
// line once a sentence would be long.
func TestSettingsApprovalNamesEachOnItsLine(t *testing.T) {
	f := newFixture(t, 0)
	save := func(values map[string]any) []string {
		t.Helper()
		r := assess(t, f, agentOf("acct"), "SaveSettings", held(t, "PUT", "PUT /v1/settings", nil, nil, map[string]any{"values": values}))
		return strings.Split(holdSummary(r), "\n")
	}
	if got := save(map[string]any{"smtp.host": "mail.example.net", "smtp.port": 25}); !slices.Equal(got, []string{"change the settings `smtp.host` and `smtp.port`"}) {
		t.Errorf("%q", got)
	}
	got := save(map[string]any{"smtp.host": "mail.example.net", "smtp.port": 25, "smtp.from": "a@example.net", "smtp.username": nil})
	want := []string{"change 4 settings", "`smtp.username` goes back to its default", "`smtp.from` changes", "`smtp.host` changes", "`smtp.port` changes"}
	if !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}
