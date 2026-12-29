package api

import (
	"context"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// No predictable downtime (v0.21.0's goal 6): turning a list on, changing
// it, turning it off, a token set or deleted, the verifier key replaced, an
// access override set or cleared, a route to the ingress host added,
// gated or removed, an app with a list renamed, and in direct mode an app
// domain served, gated and dropped: each is a reload of the Caddys' Reload
// files and the verifier's table, never a container made again. Each runs
// on a box upgraded from v0.20.5 whose nodes decide by the labels as the
// Docker driver does (simNode), and every container keeps the config hash
// it had right after the upgrade, sg-caddy's and sg-caddypublic's v0.20.5's.
func TestListOnOffChangedRecreatesNothing(t *testing.T) {
	t.Run("tunnel mode", func(t *testing.T) { listOnOff(t, "v0_20_5") })
	t.Run("direct mode", func(t *testing.T) { listOnOff(t, "v0_20_5_direct") })
}

// noDowntimeRig is a v0.20.5 fixture after the upgrade, its agents
// announcing the verifier.
type noDowntimeRig struct {
	t      *testing.T
	b      *releaseBox
	box    *simNode
	hashes map[string]map[string]string // by node, by container: the config hash after the upgrade
	dns    *fakeDNS
}

func (r *noDowntimeRig) owner() Actor { return OwnerActor(org, SourceCLI) }

// step makes change, applies every node, and wants nothing made again and
// every container of the upgrade with its hash; then want checks the box's
// stored assignment.
func (r *noDowntimeRig) step(what string, change func() error, want func(a *model.Assignment, conf, public string)) {
	t := r.t
	t.Helper()
	if err := change(); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	r.b.applyAll(t, what)
	for name, s := range r.b.sims {
		a := s.stored()
		got := configHashes(a)
		for c, h := range r.hashes[name] {
			if got[c] != h {
				t.Errorf("%s: %s on %s has the hash %q, had %q", what, c, name, got[c], h)
			}
		}
		extra := slices.DeleteFunc(slices.Sorted(maps.Keys(got)), func(c string) bool { _, ok := r.hashes[name][c]; return ok })
		if len(extra) > 0 {
			t.Errorf("%s: %s runs %v besides what it ran", what, name, extra)
		}
	}
	a := r.box.stored()
	_, conf := caddyOf(t, a)
	public := ""
	if c, ok := container(a, ingress.CaddyPublicName); ok {
		public = string(c.Files[0].Content)
	}
	want(a, conf, public)
}

func listOnOff(t *testing.T, version string) {
	ctx := context.Background()
	direct := version == "v0_20_5_direct"
	b := newReleaseBox(t, version)
	r := &noDowntimeRig{t: t, b: b, box: b.sims["box"], hashes: map[string]map[string]string{}}
	if direct {
		r.dns = newFakeDNS()
		b.svc.directLookup, b.svc.directCert = r.dns.lookup, (&fakeCerts{}).check
	}
	b.start(t)
	for _, s := range b.sims {
		b.svc.noteEdgeGateway(ctx, s.id, gateEdge)
	}
	b.applyAll(t, "upgrade")
	for name, s := range b.sims {
		r.hashes[name] = configHashes(s.stored())
	}
	owner := r.owner()
	const shop = "shop.example.test"
	deploy := func(app, spec string) func() error {
		return func() error {
			_, err := b.svc.Deploy(ctx, owner, app, DeployRequest{Spec: spec})
			return err
		}
	}
	routed := func(on bool) func(*model.Assignment, string, string) {
		return func(_ *model.Assignment, conf, _ string) {
			if strings.Contains(conf, "203.0.113.0/24") != on {
				t.Errorf("sg-caddy holds the office's range: %v, want %v", !on, on)
			}
		}
	}
	noTable := func(a *model.Assignment) {
		if a.Verify != nil {
			t.Errorf("a verifier table with no token list: %+v", a.Verify.Routes)
		}
	}
	tableFor := func(a *model.Assignment, routes ...string) *model.VerifyTable {
		t.Helper()
		if a.Verify == nil {
			t.Fatalf("no verifier table, want routes %v", routes)
		}
		var got []string
		for id := range a.Verify.Routes {
			d, _ := ingress.RouteDomain(id)
			got = append(got, d)
		}
		if slices.Sort(got); !slices.Equal(got, routes) {
			t.Errorf("the verifier decides %v, want %v", got, routes)
		}
		return a.Verify
	}

	r.step("the agent announces the verifier", func() error {
		return b.srv.noteVerify(ctx, r.box.id, "node:box", true)
	}, func(a *model.Assignment, _, _ string) { noTable(a) })
	if direct {
		r.step("the direct watch serves the app domains", func() error {
			for _, h := range []string{"galerie.example.net", shop} {
				r.dns.set(h, boxAddr)
			}
			return b.svc.watchDirect(ctx, time.Now())
		}, func(a *model.Assignment, _, public string) {
			if !strings.Contains(public, `"`+shop+`"`) {
				t.Errorf("sg-caddypublic does not serve %s:\n%s", shop, public)
			}
		})
	}
	r.step("an ips list on", deploy("shop", ipsSpec("shop", shop)), func(a *model.Assignment, conf, _ string) {
		routed(true)(a, conf, "")
		noTable(a)
	})
	r.step("the list changed", deploy("shop", strings.Replace(ipsSpec("shop", shop), "203.0.113.0/24", "192.0.2.0/24", 1)),
		func(a *model.Assignment, conf, _ string) {
			routed(false)(a, conf, "")
			if !strings.Contains(conf, "192.0.2.0/24") {
				t.Errorf("sg-caddy lacks the new range:\n%s", conf)
			}
		})
	var mac string
	r.step("token entries added", func() error {
		for n, v := range map[string]string{"GATE": gateValue, "OPS": opsValue} {
			if _, err := b.svc.SetSecret(ctx, owner, "shop", n, v); err != nil {
				return err
			}
		}
		return deploy("shop", gatedSpec("shop", shop))()
	}, func(a *model.Assignment, conf, _ string) {
		vt := tableFor(a, shop)
		if !strings.Contains(conf, `"`+gateEdge+`:702"`) {
			t.Errorf("sg-caddy does not ask the verifier:\n%s", conf)
		}
		if direct {
			_, pub, _ := ingress.ProxyAddresses("10.254.254.0/24")
			if !slices.Contains(vt.Proxies, pub.String()) {
				t.Errorf("the verifier does not take sg-caddypublic for an entry proxy: %v", vt.Proxies)
			}
		}
		mac = macsOf(vt, shop)
	})
	r.step("a token's value set", func() error {
		_, err := b.svc.SetSecret(ctx, owner, "shop", "GATE", "n3w-gate-t0ken-0123456789abcdef0123456789")
		return err
	}, func(a *model.Assignment, _, _ string) {
		if now := macsOf(tableFor(a, shop), shop); now == mac {
			t.Error("the verifier's table kept the old value's MAC")
		}
	})
	r.step("a token deleted", func() error {
		p, err := b.svc.PlanDeleteSecret(ctx, owner, "shop", "OPS")
		if err != nil {
			return err
		}
		_, err = b.svc.DeleteSecret(ctx, owner, "shop", "OPS", p.Digest)
		return err
	}, func(a *model.Assignment, _, _ string) {
		for _, e := range onNode(tableFor(a, shop), shop) {
			if e.Header == "X-Ops-Token" && e.MAC != "" {
				t.Errorf("the deleted token is still admitted: %+v", e)
			}
		}
	})
	r.step("the token set again", func() error {
		_, err := b.svc.SetSecret(ctx, owner, "shop", "OPS", opsValue)
		return err
	}, func(a *model.Assignment, _, _ string) {
		if !strings.Contains(macsOf(tableFor(a, shop), shop), "X-Ops-Token=") {
			t.Error("the token set again is not admitted")
		}
	})
	r.step("the verifier key replaced", func() error {
		if _, err := store.Unscoped(b.st, "lose the key").ExecContext(ctx, `DELETE FROM secrets WHERE app=? AND name=?`,
			backup.PlatformApp, verifierKeyName(r.box.id)); err != nil {
			return err
		}
		_, err := b.svc.ReplaceVerifierKey(ctx, owner, "box")
		return err
	}, func(a *model.Assignment, _, _ string) {
		tableFor(a, shop)
	})
	r.step("an access override set", func() error {
		_, err := b.svc.SetAccess(ctx, owner, "shop", "web", listOf(AccessEntry{IPs: []string{"203.0.113.0/24"}}))
		return err
	}, func(a *model.Assignment, conf, _ string) {
		routed(true)(a, conf, "")
		noTable(a)
	})
	r.step("the override cleared", func() error {
		_, err := b.svc.ClearAccess(ctx, owner, "shop", "web", "")
		return err
	}, func(a *model.Assignment, _, _ string) { tableFor(a, shop) })
	{
		// The route is blog's, an app that runs already: a new app would
		// start containers of its own (and sg-otel joins its network). In
		// direct mode its domain points at the box, so sg-caddypublic
		// serves it too: another reload of its file.
		const back = "back.example.test"
		if direct {
			r.dns.set(back, boxAddr)
		}
		servedDirect := func(public string, on bool) {
			if direct && strings.Contains(public, `"`+back+`"`) != on {
				t.Errorf("sg-caddypublic serves %s: %v, want %v:\n%s", back, !on, on, public)
			}
		}
		i := slices.IndexFunc(b.apps, func(a orgApp) bool { return a.app == "blog" })
		if i < 0 {
			t.Fatal("fixture: no blog")
		}
		blog := b.apps[i].spec
		if strings.Contains(blog, "version:") || strings.Contains(blog, "routes:") {
			t.Fatalf("fixture: blog's spec %q", blog)
		}
		routedBlog := "version: 2\n" + blog + "routes:\n  back:\n    domain: " + back + "\n    port: 9100\n"
		r.step("a route to the ingress host added", deploy("blog", routedBlog), func(_ *model.Assignment, conf, public string) {
			if !strings.Contains(conf, gateEdge+":9100") {
				t.Errorf("sg-caddy does not dial the host's port:\n%s", conf)
			}
			servedDirect(public, true)
		})
		r.step("the route gated", func() error {
			if _, err := b.svc.SetSecret(ctx, owner, "blog", "GATE", gateValue); err != nil {
				return err
			}
			return deploy("blog", routedBlog+"    allow:\n      - token: GATE\n")()
		}, func(a *model.Assignment, _, public string) {
			tableFor(a, back, shop)
			servedDirect(public, true)
		})
		r.step("the route removed", deploy("blog", blog), func(a *model.Assignment, conf, public string) {
			if strings.Contains(conf, back) {
				t.Errorf("sg-caddy still routes %s", back)
			}
			tableFor(a, shop)
			servedDirect(public, false)
		})
	}
	if direct {
		now := time.Now()
		r.step("an app domain dropped", func() error {
			r.dns.set(shop)
			if err := b.svc.watchDirect(ctx, now.Add(directEvery)); err != nil {
				return err
			}
			return b.svc.watchDirect(ctx, now.Add(directEvery+directGrace))
		}, func(_ *model.Assignment, _, public string) {
			if strings.Contains(public, `"`+shop+`"`) {
				t.Errorf("sg-caddypublic still serves %s", shop)
			}
		})
		r.step("the app domain back", func() error {
			r.dns.set(shop, boxAddr)
			return b.svc.watchDirect(ctx, now.Add(directGrace+2*directEvery))
		}, func(_ *model.Assignment, _, public string) {
			if !strings.Contains(public, `"`+shop+`"`) {
				t.Errorf("sg-caddypublic does not serve %s again", shop)
			}
		})
	}
	r.step("the list off", deploy("shop", exposedSpec("shop", shop)), func(a *model.Assignment, conf, _ string) {
		noTable(a)
		if strings.Contains(conf, `"`+gateEdge+`:702"`) {
			t.Errorf("sg-caddy still asks the verifier:\n%s", conf)
		}
	})
	r.step("the list on again", deploy("shop", gatedSpec("shop", shop)), func(a *model.Assignment, _, _ string) { tableFor(a, shop) })
	// A rename changes records alone; the next deploy of a renamed app is
	// another matter (its containers' app label), so it comes last.
	r.step("the gated app renamed", func() error {
		deployDone(t, b.st, org, "shop")
		_, err := b.svc.RenameApp(ctx, owner, "shop", RenameRequest{Name: "boutique"})
		return err
	}, func(a *model.Assignment, _, _ string) { tableFor(a, shop) })
	// The renamed app deployed again under its new name, its list as it
	// was: no container is made again but the ones whose telemetry env
	// names the app (ruling T7-2: OTEL_SERVICE_NAME and
	// OTEL_RESOURCE_ATTRIBUTES), and those change in nothing but their env;
	// the verifier keeps deciding its domain.
	beforeDeploy := map[string]model.Container{}
	var otel []string // the containers whose telemetry env names the app
	for _, c := range r.box.stored().Containers {
		beforeDeploy[c.Name] = c
		if _, ok := c.Env["OTEL_SERVICE_NAME"]; ok && c.Labels["sheerglass.app"] == "boutique" {
			otel = append(otel, c.Name)
		}
	}
	deployDone(t, b.st, org, "boutique")
	if err := deploy("boutique", strings.Replace(gatedSpec("shop", shop), "name: shop", "name: boutique", 1))(); err != nil {
		t.Fatalf("the renamed gated app deployed: %v", err)
	}
	b.applyAll(t, "the renamed gated app deployed", otel...)
	after := r.box.stored()
	tableFor(after, shop)
	for name, h := range r.hashes["box"] {
		now, ok := container(after, name)
		if !ok {
			t.Errorf("the renamed gated app deployed: %s is gone", name)
			continue
		}
		if now.ConfigHash == h {
			continue
		}
		was := beforeDeploy[name]
		if _, otel := was.Env["OTEL_SERVICE_NAME"]; !otel || withoutEnvAndHashes(withoutPriorHash(was)) != withoutEnvAndHashes(withoutPriorHash(now)) {
			t.Errorf("the renamed gated app deployed: %s is made again beyond its telemetry env (ruling T7-2)", name)
		}
	}
	for node, s := range b.sims {
		for name, h := range configHashes(s.stored()) {
			if s != r.box && r.hashes[node][name] != "" && r.hashes[node][name] != h {
				t.Errorf("the renamed gated app deployed: %s on %s is made again", name, node)
			}
		}
	}
}

// macsOf is the MACs of route's entries in vt, joined.
func macsOf(vt *model.VerifyTable, route string) string {
	var out []string
	for _, e := range onNode(vt, route) {
		out = append(out, e.Header+"="+e.MAC)
	}
	return strings.Join(out, " ")
}
