package api

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// TestDeployThatTakesAwayIsHeld: an agent's deploy that removes a service, a
// volume or a database, turns off or changes a resource's backups, or
// changes a volume's owner or a database's version waits for the person,
// and the approval names what goes. A job removed and a volume's size do not
// wait, and a person's own deploy never does.
func TestDeployThatTakesAwayIsHeld(t *testing.T) {
	const (
		web    = "name: shop\nservices:\n  web:\n    image: nginx:1.27\n"
		worker = "  worker:\n    image: nginx:1.27\n"
		public = "  site:\n    image: nginx:1.27\n    expose: {port: 80, domain: shop.example.com}\n"
		files  = "  files:\n    volume: {size: 1GB, owner: \"1000:1000\"}\n"
		db     = "  db:\n    postgres: \"17\"\n"
		res    = "resources:\n"
		job    = "jobs:\n  tidy:\n    service: web\n    schedule: \"0 3 * * *\"\n    command: [\"true\"]\n"
	)
	full := web + worker + res + files + db
	for _, c := range []struct {
		name, was, next string
		want            []string // nil: not held
	}{
		{"nothing", full, full, nil},
		{"a service", full, web + res + files + db, []string{"service `worker` is removed"}},
		{"a service with a domain", web + public, web, []string{"service `site` is removed and its domain `shop.example.com` goes"}},
		{"everybody but a list", web + public, "version: 2\n" + strings.Replace(web+public, "shop.example.com}", "shop.example.com, allow: [{ips: [203.0.113.0/24]}]}", 1),
			[]string{"`site`: everybody not in this list is cut off, live users included: it admits only requests from `203.0.113.0/24`"}},
		{"a range", "version: 2\n" + strings.Replace(web+public, "shop.example.com}", "shop.example.com, allow: [{ips: [203.0.113.0/24, 198.51.100.0/24]}]}", 1),
			"version: 2\n" + strings.Replace(web+public, "shop.example.com}", "shop.example.com, allow: [{ips: [203.0.113.0/24]}]}", 1),
			[]string{"`site`: no longer admits requests from `198.51.100.0/24`"}},
		{"a volume", full, web + worker + res + db, []string{"volume `files` is removed"}},
		{"a database", full, web + worker + res + files, []string{"database `db` is removed"}},
		{"everything but web", full, web, []string{"database `db` is removed", "volume `files` is removed", "service `worker` is removed"}},
		{"a database's backups off", full, full + "    backup: {off: true}\n", []string{"the backups of `db` are turned off"}},
		{"a volume's backups off", web + res + files, web + res + files + "    backup: {off: true}\n", []string{"the backups of `files` are turned off"}},
		{"backups off, the target too", full + "    backup: {offbox: nas}\n", full + "    backup: {off: true}\n", []string{"the backups of `db` are turned off"}},
		{"a backup schedule", full + "    backup: {schedule: \"0 2 * * *\"}\n", full + "    backup: {schedule: \"0 2 1 1 *\"}\n", []string{"the backup policy of `db` changes"}},
		{"a backup's off-box target", full + "    backup: {offbox: nas}\n", full + "    backup: {offbox: other}\n", []string{"the backup policy of `db` changes"}},
		{"a backup policy dropped", full + "    backup: {offbox: nas}\n", full, []string{"the backup policy of `db` changes"}},
		{"a volume's owner", full, strings.Replace(full, "1000:1000", "0:0", 1), []string{"the volume of `files` changes"}},
		{"a database's version", full, strings.Replace(full, `"17"`, `"18"`, 1), []string{"the postgres version of `db` changes"}},
		{"a volume made a database", web + res + files, web + res + "  files:\n    postgres: \"17\"\n", []string{"volume `files` is removed: a database takes its name"}},
		{"a volume's size", full, strings.Replace(full, "1GB", "2GB", 1), nil},
		{"a job", full + job, full, nil},
		{"a new volume and a new database", web, web + res + files + db, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, 0)
			deployAs(t, f, org, "shop", web+worker+"  site:\n    image: nginx:1.27\n", nil) // the images that run
			markDone(t, f, "shop")
			if _, err := allApps(f.st, org).PutSpec(context.Background(), "shop", []byte(c.was)); err != nil {
				t.Fatal(err)
			}
			r := assess(t, f, agentOf("acct"), "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", map[string]string{"app": "shop"}, nil,
				DeployRequest{Spec: c.next}))
			if r.Risky != (c.want != nil) {
				t.Fatalf("%+v, want risky %v", r, c.want != nil)
			}
			if r.Risky && (!strings.HasPrefix(r.Summary, "deploy `shop`") || !slices.Equal(r.Lines, c.want)) {
				t.Errorf("held for %q, want %q", r.Lines, c.want)
			}
		})
	}
	// A person's: the same removal, deployed at once.
	f := newFixture(t, 0)
	deployAs(t, f, org, "shop", full, nil)
	markDone(t, f, "shop")
	if _, err := f.owner.Deploy(context.Background(), "shop", web, nil); err != nil {
		t.Errorf("a person's own deploy: %v", err)
	}
}

// TestRemovedVolumeMountedAgainIsHeld: a volume that was removed keeps its
// data, so a new service of an agent's that mounts its name waits for the
// person, as any mount of a new service does.
func TestRemovedVolumeMountedAgainIsHeld(t *testing.T) {
	f := newFixture(t, 0)
	const web, vol = "name: shop\nservices:\n  web:\n    image: nginx:1.27\n", "resources:\n  files:\n    volume: {}\n"
	for _, sp := range []string{web + vol, web} {
		deployAs(t, f, org, "shop", sp, nil)
		markDone(t, f, "shop")
	}
	r := assess(t, f, agentOf("acct"), "Deploy", held(t, "POST", "POST /v1/apps/{app}/deploy", map[string]string{"app": "shop"}, nil,
		DeployRequest{Spec: web + "  other:\n    image: nginx:1.27\n    mounts: {/in: files}\n" + vol}))
	if !r.Risky || !strings.Contains(holdSummary(r), "the mounts of `other` change") {
		t.Errorf("%+v, want held for the mount", r)
	}
}
