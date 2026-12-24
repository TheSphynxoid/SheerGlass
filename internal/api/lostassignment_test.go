package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A node's stored assignment that can't be opened is made again from the
// fragments and the applied record (repairAssignment).

// lose damages the stored assignments of every node, and wants each back as it
// was but for its generation.
func (b *releaseBox) lose(t *testing.T, what string) {
	t.Helper()
	ctx := context.Background()
	was := map[string]*model.Assignment{}
	for _, s := range b.sims {
		was[s.id] = s.stored()
		damageCell(t, &fixture{st: b.st}, "assignments", "body_enc", "node_id=?", s.id)
	}
	for name, s := range b.sims {
		if _, _, err := b.st.Assignment(ctx, s.id); !store.IsUnreadable(err) {
			t.Fatalf("%s: fixture: %s's assignment can be read: %v", what, name, err)
		}
		b.svc.repairAssignment(ctx, s.id)
		if _, _, err := b.st.Assignment(ctx, s.id); err != nil {
			t.Fatalf("%s: %s's assignment is not repaired: %v", what, name, err)
		}
		now, old := s.stored(), was[s.id]
		if now.Generation != old.Generation+1 {
			t.Errorf("%s: %s's generation went from %d to %d", what, name, old.Generation, now.Generation)
		}
		if now.ConfirmRemoveAll {
			t.Errorf("%s: the removal of every container of %s is confirmed", what, name)
		}
		// The platform's deployment label is the one last applied, and its
		// networks' is gone: it is in no hash, and the agent makes nothing of
		// the platform again for it.
		for _, a := range []*model.Assignment{now, old} {
			a.ConfirmRemoveAll = false
			for _, c := range a.Containers {
				if c.Labels[resolve.LabelApp] == resolve.PlatformApp {
					delete(c.Labels, resolve.LabelDeployment)
				}
			}
			for _, n := range a.Networks {
				if n.Labels[resolve.LabelApp] == resolve.PlatformApp {
					delete(n.Labels, resolve.LabelDeployment)
				}
			}
		}
		if same, err := sameAssignment(old, now); err != nil || !same {
			for _, c := range old.Containers {
				if n, ok := container(now, c.Name); !ok {
					t.Errorf("%s: %s is gone from %s", what, c.Name, name)
				} else if d := firstDiff(unsealedPart(n, false), unsealedPart(c, false)); n.ConfigHash != c.ConfigHash || n.PriorHash != c.PriorHash || n.BuildVersion != c.BuildVersion {
					t.Errorf("%s: %s: hash %q prior %q build %d, was %q %q %d (%s)", what, c.Name, n.ConfigHash, n.PriorHash, n.BuildVersion, c.ConfigHash, c.PriorHash, c.BuildVersion, d)
				}
			}
			t.Errorf("%s: the repaired assignment of %s differs (%v):\n%s\nwas\n%s", what, name, err, toJSON(t, plainView(now)), toJSON(t, plainView(old)))
		}
	}
}

// Damaged at every stage of an upgrade, of the agents' upgrades, of a change
// and of an app's rename: the assignment comes back, nothing is made again by
// it, and a change that waited is still made.
func TestLostAssignmentRecreatesNothing(t *testing.T) {
	for _, version := range releases {
		t.Run(version, func(t *testing.T) {
			b := newReleaseBox(t, version)
			ctx := context.Background()
			b.start(t)
			b.applyAll(t, "upgrade", "sg-otel")
			b.lose(t, "after the upgrade")
			b.applyAll(t, "repaired after the upgrade")

			// Containers from before the node rolled, kept by their prior hash.
			for n, s := range b.sims {
				if err := b.srv.noteRolling(ctx, s.id, "node:"+n, true); err != nil {
					t.Fatal(err)
				}
				if err := b.srv.noteRenames(ctx, s.id, "node:"+n, true); err != nil {
					t.Fatal(err)
				}
			}
			b.lose(t, "agents upgraded, not applied")
			b.applyAll(t, "agents upgraded", "sg-cloudflared")
			b.lose(t, "agents upgraded")
			b.applyAll(t, "repaired after the agents' upgrade")

			shop, box := b.shop(t)
			deployWith(t, b.svc, shop.org, shop.app, shop.spec, "nginx:1.28")
			b.lose(t, "a change waits")
			web := one(t, box.apply("the change"))
			b.lose(t, "a change applied")
			b.applyAll(t, "repaired after the change")

			deployWith(t, b.svc, shop.org, shop.app, shop.spec, "nginx:1.29")
			box.fail()
			b.lose(t, "a change failed")
			if again := one(t, box.apply("the failed change again")); again != web {
				t.Errorf("made again: %s, want %s", again, web)
			}
			deployWith(t, b.svc, shop.org, shop.app, shop.spec, "nginx:1.30")
			b.lose(t, "another change")
			deployWith(t, b.svc, shop.org, shop.app, shop.spec, "nginx:1.29")
			b.applyAll(t, "the other change taken back")

			deployDone(t, b.st, shop.org, shop.app)
			if _, err := b.svc.RenameApp(ctx, OwnerActor(shop.org, SourceCLI), shop.app, RenameRequest{Name: "boutique"}); err != nil {
				t.Fatal(err)
			}
			b.lose(t, "an app renamed")
			b.applyAll(t, "repaired after the app's rename")
		})
	}
}

// The prefix rename under way and finished, then the app moved to another
// organisation: of containers from before the node rolled, whose old hash
// covers the names and the organisation, so it can't be computed any more.
func TestLostAssignmentAfterARenameAndAMove(t *testing.T) {
	throughARenameAndAMove(t, func(b *releaseBox, stage string) { b.lose(t, stage) })
}

// The same stages with the upgrade to this release at each: nothing is
// recorded yet, and the stored assignment is all there is.
func TestUpgradeDuringARenameAndAMove(t *testing.T) {
	throughARenameAndAMove(t, func(b *releaseBox, stage string) {
		if _, err := store.Unscoped(b.st, "as after the upgrade").ExecContext(context.Background(), `UPDATE assignments SET applied_enc=NULL`); err != nil {
			t.Fatal(err)
		}
		b.start(t)
	})
}

// throughARenameAndAMove calls at with each stage, before the node applies it
// and after, and wants no container made again all the way.
func throughARenameAndAMove(t *testing.T, at func(b *releaseBox, stage string)) {
	t.Helper()
	b := newReleaseBox(t, "v0_15_3")
	ctx, box := context.Background(), b.sims["box"]
	o, err := b.st.Org(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	r := &renameRig{t: t, ctx: ctx, st: b.st, srv: b.srv, svc: b.svc, box: box.id, far: b.sims["far"].id, prefix: o.Prefix}
	b.start(t)
	b.applyAll(t, "upgrade", "sg-otel")
	if _, err := b.svc.Redeploy(ctx, OwnerActor(org, SourceCLI), "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	b.applyAll(t, "galerie's first deploy", "sg-galerie-api")
	deployDone(t, b.st, org, "galerie")
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	r.pass(time.Now())
	at(b, "the routes name both")
	b.applyAll(t, "the routes name both")
	r.pass(later(0))
	if len(r.priorNames(r.box)) == 0 {
		t.Fatal("fixture: no rename is under way")
	}
	at(b, "a rename under way")
	// The engine refused the renames: the node has the generation, and runs
	// the containers on under their old names.
	box.gen = box.stored().Generation
	box.report(nil)
	at(b, "a rename that failed")
	b.applyAll(t, "renamed")
	if p := r.priorNames(r.box); len(p) != 0 {
		t.Fatalf("fixture: still being renamed: %v", p)
	}
	at(b, "a rename finished, not applied")
	b.applyAll(t, "the rename finished")
	at(b, "a rename finished")
	b.applyAll(t, "repaired after the rename")
	if c := box.runs[r.newName("galerie", "web")]; c.rolled || atrest.IsKeyed(c.label) {
		t.Fatalf("fixture: galerie's web runs as %+v, want one from before the node rolled", c)
	}

	acme, err := b.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, values := range []map[string]any{{"domain": "acme.test", "registry": "ghcr.io/acme"}, {"registry.pull_token": acmePullToken}} {
		if _, err := b.svc.SaveSettings(ctx, operatorOf(acme.ID), settingsRequest(t, values), false); err != nil {
			t.Fatal(err)
		}
	}
	olga := putMember(t, b.st, org, "olga", RoleOwner, true)
	if err := allApps(b.st, acme.ID).SetMember(ctx, olga.ID, string(RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	p, err := b.svc.loadAccess(ctx, org, olga.ID)
	if err != nil {
		t.Fatal(err)
	}
	actor := Actor{Org: org, Name: "olga", Account: olga.ID, Source: SourceCLI, Access: p, Operator: true}
	plan, err := b.svc.PlanMove(ctx, actor, "galerie", MoveRequest{To: "acme", Name: "perline"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.svc.MoveApp(ctx, actor, "galerie", MoveRequest{To: "acme", Name: "perline", Plan: plan.Digest}); err != nil {
		t.Fatal(err)
	}
	at(b, "an app moved, not applied")
	b.applyAll(t, "moved")
	at(b, "an app moved")
	b.applyAll(t, "repaired after the move")
}

// Whatever needs the assignment first has it made again: the node's poll or
// report, a deploy of any app, or the server's start. It is told in the
// platform's log.
func TestLostAssignmentIsRepairedByItsFirstUse(t *testing.T) {
	src, _, _ := damagedBox(t)
	ctx := context.Background()
	node := principal{kind: kindNode, nodeID: src.nodeID, nodeName: "box"}
	for name, use := range map[string]func(f *fixture) error{
		"poll": func(f *fixture) error { _, err := f.node.PollKey(ctx, f.nodeID, 0, "v0.18.0", false); return err },
		"report": func(f *fixture) error {
			rec := httptest.NewRecorder()
			f.srv.handleReport(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"generation":1,"containers":[]}`)), node)
			return nil
		},
		"deploy": func(f *fixture) error {
			_, err := tryDeploy(f, org, "shop", exposedSpec("shop", "shop.example.test"), map[string]string{"web": "nginx:1.28"})
			return err
		},
		"start": func(f *fixture) error { _, err := f.srv.Service().RecomposeStale(ctx, org); return err },
	} {
		t.Run(name, func(t *testing.T) {
			b := hurtAndStarted(t, &columnBox{fixture: src}, "assignments", "body_enc", "node_id=?", src.nodeID)
			before, _ := nodeAssignment(t, src, src.nodeID)
			if err := use(b.fixture); err != nil {
				t.Fatal(err)
			}
			sameNode(t, b.fixture, before, "", "")
			es, err := b.log.List(ctx, allApps(b.st, platformOrg), audit.Filter{Action: "node.assignment_repaired"})
			if err != nil || len(es) != 1 || es[0].Target != b.nodeID {
				t.Errorf("the audit entries: %+v, %v", es, err)
			}
		})
	}
}

// Whether the public entry was routed is in the assignment alone when
// sg-edge's gateway isn't known after a start. The assignment is then left
// until the node reports the gateway, and the report has it made again: the
// public Caddy is never dropped from the node in between.
func TestLostAssignmentWaitsForTheEdgeGateway(t *testing.T) {
	src := newColumnBox(t)
	ctx := context.Background()
	before, _ := nodeAssignment(t, src.fixture, src.nodeID)
	if _, ok := container(before, ingress.CaddyPublicName); !ok {
		t.Fatal("fixture: no public Caddy")
	}
	src.opts.EdgeGatewaysFile = ""
	b := hurtAndStarted(t, src, "assignments", "body_enc", "node_id=?", src.nodeID)
	b.srv.service.repairAssignment(ctx, b.nodeID)
	if _, _, err := b.st.Assignment(ctx, b.nodeID); !store.IsUnreadable(err) {
		t.Fatalf("the assignment: %v, want it as it was", err)
	}
	if err := b.node.Report(ctx, b.nodeID, Report{EdgeGateway: listenAddr(publicListen).String()}); err != nil {
		t.Fatal(err)
	}
	after := sameNode(t, b.fixture, before, "", "")
	for _, c := range before.Containers {
		if now, _ := container(after, c.Name); now.ConfigHash != c.ConfigHash {
			t.Errorf("%s would be made again", c.Name)
		}
	}
}

// Without knowing what the node runs, or with anything else on it damaged, the
// assignment is left as it is.
func TestLostAssignmentIsLeftWhenUnsure(t *testing.T) {
	src, acme, _ := damagedBox(t)
	ctx := context.Background()
	for name, also := range map[string]func(t *testing.T, f *fixture){
		"no record": func(t *testing.T, f *fixture) {
			if _, err := store.Unscoped(f.st, "lose the record").ExecContext(ctx, `UPDATE assignments SET applied_enc=NULL`); err != nil {
				t.Fatal(err)
			}
		},
		"a damaged record": func(t *testing.T, f *fixture) {
			damageCell(t, f, "assignments", "applied_enc", "node_id=?", f.nodeID)
		},
		"a container without a record": func(t *testing.T, f *fixture) {
			h, err := f.st.AppliedHashes(ctx, f.nodeID)
			if err != nil {
				t.Fatal(err)
			}
			for n := range h.Containers {
				if strings.Contains(n, "shop") {
					delete(h.Containers, n)
					break
				}
			}
			if err := f.st.PutAppliedHashes(ctx, f.nodeID, h); err != nil {
				t.Fatal(err)
			}
		},
		"a damaged fragment": func(t *testing.T, f *fixture) { damageFragmentOf(t, f, acme.ID, "shop") },
		"a damaged spec":     func(t *testing.T, f *fixture) { damageSpecOf(t, f, org, "galerie") },
	} {
		t.Run(name, func(t *testing.T) {
			logged := captureLog(t)
			b := hurtAndStarted(t, &columnBox{fixture: src}, "assignments", "body_enc", "node_id=?", src.nodeID)
			also(t, b.fixture)
			for range 2 {
				b.srv.service.repairAssignment(ctx, b.nodeID)
			}
			if _, _, err := b.st.Assignment(ctx, b.nodeID); !store.IsUnreadable(err) {
				t.Errorf("the assignment: %v, want it as it was", err)
			}
			if _, err := tryDeploy(b.fixture, org, "shop", exposedSpec("shop", "shop.example.test"), nil); err == nil {
				t.Error("an app was deployed")
			}
			if n := strings.Count(logged.String(), "can't be made again"); n != 1 {
				t.Errorf("logged %d times, want once:\n%s", n, logged)
			}
		})
	}
}

// A node on which some app always fails never applies a generation cleanly.
// Every container it runs is recorded all the same.
func TestLostAssignmentOfAFailedGenerationHasEveryContainer(t *testing.T) {
	b := newReleaseBox(t, "v0_18_0")
	ctx := context.Background()
	shop, box := b.shop(t)
	// The node never applied a generation cleanly: an app of it always fails.
	deployWith(t, b.svc, shop.org, shop.app, shop.spec, "nginx:1.28")
	box.fail()
	h, err := b.st.AppliedHashes(ctx, box.id)
	if err != nil || h == nil || h.Generation != 0 || len(h.Containers) != len(box.runs) {
		t.Fatalf("the record is %+v, %v, want every container and no generation", h, err)
	}
	b.sims = map[string]*simNode{"box": box}
	b.lose(t, "never clean")
	if made := box.apply("the node recovers"); len(made) != 1 || !slices.ContainsFunc(made, func(n string) bool { return strings.Contains(n, "shop") }) {
		t.Errorf("made again: %v, want shop's alone", made)
	}
}

// An assignment that can't be made again is logged with no secret in it: the
// composition that failed read a backup target whose repository URL has its
// password put back, that target's password and an app's secret, and none of
// them is in what was logged. A reason that ever quoted one is logged without
// it.
func TestUnrepairedAssignmentLogsNoSecret(t *testing.T) {
	src, acme, _ := damagedBox(t)
	ctx := context.Background()
	const repoPassword, targetPassword, appSecret = "r3po-passw0rd-value", "nas-passw0rd-value", "shop-s3cret-value"
	nas := config.TargetConf{Name: "nas", Repo: "rest:https://backup:" + repoPassword + "@nas.acme.test/restic",
		PasswordSecret: "NAS_RESTIC_PASSWORD", Offbox: true}
	acmeAll := allApps(src.st, acme.ID)
	if err := src.vault.Set(ctx, acmeAll, backup.PlatformApp, nas.PasswordSecret, targetPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	if err := src.vault.Set(ctx, acmeAll, "shop", "SHOP_KEY", appSecret, "owner"); err != nil {
		t.Fatal(err)
	}
	was, err := src.holder.For(ctx, acme.ID)
	if err != nil {
		t.Fatal(err)
	}
	targets := append(slices.Clone(was.Backup.Targets), nas)
	snap, _, err := src.settings.Commit(ctx, "owner", acmeAll, settingsRequest(t, map[string]any{"backup.targets": targets}).Values)
	if err != nil {
		t.Fatal(err)
	}
	src.holder.Set(acme.ID, snap)
	if got := snap.Backup.Targets; len(got) != len(targets) || got[len(got)-1].Repo != nas.Repo {
		t.Fatalf("fixture: the targets read %+v, want the repository with its password", got)
	}

	b := hurtAndStarted(t, &columnBox{fixture: src}, "assignments", "body_enc", "node_id=?", src.nodeID)
	damageCell(t, b.fixture, "assignments", "applied_enc", "node_id=?", b.nodeID)
	logged := captureLog(t)
	b.srv.service.repairAssignment(ctx, b.nodeID)
	if !strings.Contains(logged.String(), "can't be made again") {
		t.Fatalf("nothing logged:\n%s", logged)
	}
	b.srv.service.logUnrepaired(ctx, b.nodeID, fmt.Errorf("a reason quoting %s, %s and %s", nas.Repo, targetPassword, appSecret))
	if !strings.Contains(logged.String(), "a reason quoting") {
		t.Fatalf("the quoting reason is not logged:\n%s", logged)
	}
	for _, v := range []string{repoPassword, targetPassword, appSecret} {
		if strings.Contains(logged.String(), v) {
			t.Errorf("the log holds %q:\n%s", v, logged)
		}
	}
}
