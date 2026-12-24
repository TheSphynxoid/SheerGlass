package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
)

// One damaged record on a node that two organisations share stops only its
// own app, whose next deploy repairs it, and the node is never composed
// without the app's part.

// damagedBox is twoOrgsDeployed with the node's key set and an agent that can
// roll and rename, and every deployment done.
func damagedBox(t *testing.T) (*fixture, store.Org, *seal.KeyPair) {
	t.Helper()
	f, acme := twoOrgs(t, true)
	ctx := context.Background()
	k := f.keyNode(t)
	if _, err := f.st.SetNodeRolling(ctx, f.nodeID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.SetNodeRenames(ctx, f.nodeID, true); err != nil {
		t.Fatal(err)
	}
	deployAs(t, f, org, "galerie", galerieSpec(t), galerieImages)
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	deployAs(t, f, acme.ID, "shop", acmeShopSpec, nil)
	reportAllUp(t, f)
	return f, acme, k
}

// reportAllUp reports every container of the node's assignment running and
// healthy, over HTTP, as its agent does.
func reportAllUp(t *testing.T, f *fixture) {
	t.Helper()
	a, g := nodeAssignment(t, f, f.nodeID)
	rep := Report{Generation: g}
	for _, c := range a.Containers {
		rep.Containers = append(rep.Containers, ContainerState{Name: c.Name, State: StateRunning, Health: HealthOK})
	}
	if err := f.node.Report(context.Background(), f.nodeID, rep); err != nil {
		t.Fatalf("report: %v", err)
	}
}

// damageCell makes one encrypted value one that can't be opened.
func damageCell(t *testing.T, f *fixture, table, column, where string, args ...any) {
	t.Helper()
	ctx := context.Background()
	q := store.Unscoped(f.st, "damage a value")
	var id int64
	var b []byte
	if err := q.QueryRowContext(ctx, `SELECT rowid, `+column+` FROM `+table+` WHERE `+where, args...).Scan(&id, &b); err != nil {
		t.Fatalf("%s.%s where %s: %v", table, column, where, err)
	}
	b[len(b)-1] ^= 1
	if _, err := q.ExecContext(ctx, `UPDATE `+table+` SET `+column+`=? WHERE rowid=?`, b, id); err != nil {
		t.Fatal(err)
	}
}

func damageFragmentOf(t *testing.T, f *fixture, orgID, app string) {
	t.Helper()
	damageCell(t, f, "app_fragments", "fragment_enc", "org_id=? AND app=? AND node_id=?", orgID, app, f.nodeID)
}

func damageSpecOf(t *testing.T, f *fixture, orgID, app string) {
	t.Helper()
	damageCell(t, f, "specs", "raw_enc", "org_id=? AND app=? ORDER BY version DESC LIMIT 1", orgID, app)
}

// readable reports whether app's fragment and latest spec can be read.
func readable(t *testing.T, f *fixture, orgID, app string) bool {
	t.Helper()
	ctx := context.Background()
	if _, err := appFragments(ctx, allApps(f.st, orgID), app); err != nil {
		return false
	}
	_, _, err := allApps(f.st, orgID).LatestSpec(ctx, app)
	return err == nil
}

// of reports whether labels are of org's app ("": of any app of org's).
func of(labels map[string]string, orgID, app string) bool {
	if orgID == "" || labels[resolve.LabelOrg] != orgID {
		return false
	}
	if app == "" {
		return labels[resolve.LabelApp] != resolve.PlatformApp
	}
	return labels[resolve.LabelApp] == app
}

// sameNode wants every container, network, volume, backup job and route of
// before in the node's stored assignment, and those of org's app (app "":
// every app of org's; both "": none) unchanged to the last byte, the sealed
// values of an app that can't be read included.
func sameNode(t *testing.T, f *fixture, before *model.Assignment, orgID, app string) *model.Assignment {
	t.Helper()
	after, _ := nodeAssignment(t, f, f.nodeID)
	// A fragment that can be read is sealed again at each compose.
	whole := false
	if app != "" {
		_, err := appFragments(context.Background(), allApps(f.st, orgID), app)
		whole = err != nil
	}
	for _, c := range before.Containers {
		now, ok := container(after, c.Name)
		switch {
		case !ok:
			t.Errorf("container %s is gone", c.Name)
		case of(c.Labels, orgID, app) && !reflect.DeepEqual(unsealedPart(now, whole), unsealedPart(c, whole)):
			t.Errorf("container %s changed: %s", c.Name, firstDiff(unsealedPart(now, whole), unsealedPart(c, whole)))
		case c.Labels[resolve.LabelApp] == resolve.PlatformApp && now.ConfigHash != c.ConfigHash && c.Name != ingress.CaddyName && c.Name != telemetry.OtelName: // sg-otel joins a new app's network
			t.Errorf("platform container %s would be recreated", c.Name)
		}
	}
	for _, n := range before.Networks {
		i := slices.IndexFunc(after.Networks, func(o model.NetworkSpec) bool { return o.Name == n.Name })
		if i < 0 {
			t.Errorf("network %s is gone", n.Name)
		} else if of(n.Labels, orgID, app) && !reflect.DeepEqual(after.Networks[i], n) {
			t.Errorf("network %s changed", n.Name)
		}
	}
	for _, v := range before.Volumes {
		if !slices.Contains(after.Volumes, v) {
			t.Errorf("volume %s is gone or changed", v.Name)
		}
	}
	for _, j := range before.Backups {
		i := slices.IndexFunc(after.Backups, func(o model.BackupJob) bool { return o.Org == j.Org && o.App == j.App && o.Resource == j.Resource })
		if i < 0 {
			t.Errorf("the backup job of %s/%s is gone", j.App, j.Resource)
			continue
		}
		now := after.Backups[i]
		if now.Path != j.Path || now.Container != j.Container || len(now.Targets) != len(j.Targets) {
			t.Errorf("the backup job of %s/%s changed", j.App, j.Resource)
		}
		for _, tg := range now.Targets {
			if !tg.PasswordSealed || tg.Password == "" {
				t.Errorf("the backup job of %s/%s: target %s is not sealed", j.App, j.Resource, tg.Name)
			}
		}
	}
	was, now := caddyDials(t, before), caddyDials(t, after)
	for h, dials := range was {
		if !slices.Equal(now[h], dials) {
			t.Errorf("host %s is routed to %v, was %v", h, now[h], dials)
		}
	}
	return after
}

// unsealedPart is c, or with whole false c without its sealed values, which
// differ each time one is sealed.
func unsealedPart(c model.Container, whole bool) model.Container {
	if whole {
		return c
	}
	p := plainView(&model.Assignment{Containers: []model.Container{c}}).Containers[0]
	// A start seals all of the env when the spec that tells which are secret
	// can't be read. The hash is of the plain values.
	p.Env, p.SecretEnv = nil, nil
	return p
}

// caddyDials is where sg-caddy sends each host.
func caddyDials(t *testing.T, a *model.Assignment) map[string][]string {
	t.Helper()
	c, ok := container(a, ingress.CaddyName)
	if !ok {
		t.Fatal("no sg-caddy")
	}
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []struct {
						Match  []struct{ Host []string }
						Handle []struct{ Upstreams []struct{ Dial string } }
					}
				}
			}
		}
	}
	if err := json.Unmarshal(c.Files[0].Content, &cfg); err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, s := range cfg.Apps.HTTP.Servers {
		for _, r := range s.Routes {
			for _, m := range r.Match {
				for _, h := range m.Host {
					for _, u := range r.Handle[0].Upstreams {
						out[h] = append(out[h], u.Dial)
					}
				}
			}
		}
	}
	return out
}

func tryDeploy(f *fixture, orgID, app, spec string, images map[string]string) (DeployResponse, error) {
	return f.srv.Service().Deploy(context.Background(), OwnerActor(orgID, SourceCLI), app, DeployRequest{Spec: spec, Images: images})
}

type deployedApp struct {
	org, app, spec string
	images         map[string]string
}

func TestDamagedRecordStopsOnlyItsApp(t *testing.T) {
	both := func(t *testing.T, f *fixture, o, app string) {
		damageFragmentOf(t, f, o, app)
		damageSpecOf(t, f, o, app)
	}
	for name, damage := range map[string]func(*testing.T, *fixture, string, string){
		"fragment": damageFragmentOf, "spec": damageSpecOf, "both": both,
	} {
		for _, which := range []string{"galerie", "acme"} {
			t.Run(name+" of "+which, func(t *testing.T) {
				f, acme, k := damagedBox(t)
				ctx := context.Background()
				hurt := deployedApp{org, "galerie", galerieSpec(t), galerieImages}
				if which == "acme" {
					hurt = deployedApp{acme.ID, "shop", acmeShopSpec, nil}
				}
				before, gen := nodeAssignment(t, f, f.nodeID)
				damage(t, f, hurt.org, hurt.app)

				// A recompose has nothing to change.
				if _, err := f.srv.Service().recompose(ctx, []string{f.nodeID}, nil, false); err != nil {
					t.Fatalf("recompose: %v", err)
				}
				sameNode(t, f, before, hurt.org, hurt.app)
				if _, g := nodeAssignment(t, f, f.nodeID); g != gen {
					t.Errorf("the recompose raised the generation from %d to %d", gen, g)
				}
				otel, _ := container(before, telemetry.OtelName)
				if now, _ := container(sameNode(t, f, before, hurt.org, hurt.app), telemetry.OtelName); now.ConfigHash != otel.ConfigHash {
					t.Error("sg-otel would be recreated")
				}
				// The other apps' deploys, and new apps, in both organisations.
				for _, d := range []deployedApp{
					{org, "shop", exposedSpec("shop", "shop.example.test"), map[string]string{"web": "nginx:1.28"}},
					{org, "fresh", exposedSpec("fresh", "fresh.example.test"), nil},
					{acme.ID, "fresh", exposedSpec("fresh", "fresh.acme.test"), nil},
				} {
					if _, err := tryDeploy(f, d.org, d.app, d.spec, d.images); err != nil {
						t.Fatalf("deploy %s of %s: %v", d.app, d.org, err)
					}
					sameNode(t, f, before, hurt.org, hurt.app)
				}
				if readable(t, f, hurt.org, hurt.app) {
					t.Fatal("fixture: the record is not damaged")
				}
				// Its own deploy repairs it, and recreates nothing.
				if _, err := tryDeploy(f, hurt.org, hurt.app, hurt.spec, hurt.images); err != nil {
					t.Fatalf("deploy of the damaged app: %v", err)
				}
				if !readable(t, f, hurt.org, hurt.app) {
					t.Error("its deploy repaired nothing")
				}
				after := sameNode(t, f, before, "", "")
				for _, c := range before.Containers {
					if now, ok := container(after, c.Name); ok && of(c.Labels, hurt.org, hurt.app) && now.ConfigHash != c.ConfigHash {
						t.Errorf("container %s would be recreated by the repair", c.Name)
					}
				}
				openedCopy(t, after, k) // the node can open every value
			})
		}
	}
}

// Two damaged apps, one in each organisation and both with a host, are
// repaired by their own deploys, whichever comes first.
func TestTwoDamagedRecordsAreEachRepaired(t *testing.T) {
	for name, damage := range map[string]func(*testing.T, *fixture, string, string){"fragments": damageFragmentOf, "specs": damageSpecOf} {
		for _, acmeFirst := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				f, acme, _ := damagedBox(t)
				before, _ := nodeAssignment(t, f, f.nodeID)
				hurt := []deployedApp{{org, "shop", exposedSpec("shop", "shop.example.test"), nil}, {acme.ID, "shop", acmeShopSpec, nil}}
				for _, d := range hurt {
					damage(t, f, d.org, d.app)
				}
				if acmeFirst {
					slices.Reverse(hurt)
				}
				for i, d := range hurt {
					if _, err := tryDeploy(f, d.org, d.app, d.spec, nil); err != nil {
						t.Fatalf("repair %d: %v", i+1, err)
					}
					if !readable(t, f, d.org, d.app) {
						t.Errorf("repair %d repaired nothing", i+1)
					}
					if i == 0 {
						sameNode(t, f, before, hurt[1].org, hurt[1].app)
					} else {
						sameNode(t, f, before, "", "")
					}
				}
			})
		}
	}
}

// What a damaged app holds stays taken, and nothing else does.
func TestDamagedAppsHostAndSubnetStayTaken(t *testing.T) {
	const pinned = `name: pinned
services:
  web:
    image: nginx:1.27
networks:
  default:
    ipv4_subnet: 10.77.0.0/24
`
	for name, damage := range map[string]func(*testing.T, *fixture, string, string){"fragment": damageFragmentOf, "spec": damageSpecOf} {
		t.Run(name, func(t *testing.T) {
			f, acme, _ := damagedBox(t)
			deployAs(t, f, acme.ID, "pinned", pinned, nil)
			for _, app := range []string{"shop", "pinned"} {
				damage(t, f, acme.ID, app)
			}
			damage(t, f, org, "shop")
			// With the assignment gone only the app's own route holds its host.
			if err := f.st.DeleteHostAssignment(context.Background(), "acme.test"); err != nil {
				t.Fatal(err)
			}
			for _, c := range []struct {
				app, spec, want string
			}{
				{"one", exposedSpec("one", "shop.acme.test"), "served by another organisation"},
				{"two", exposedSpec("two", "shop.example.test"), "already exposed by app shop"},
				{"three", strings.NewReplacer("name: pinned", "name: three", "10.77.0.0/24", "10.77.0.128/25").Replace(pinned), "overlaps a network of another organisation"},
				{"four", exposedSpec("four", "other.acme.test"), ""},
				{"five", strings.NewReplacer("name: pinned", "name: five", "10.77.0.0/24", "10.78.0.0/24").Replace(pinned), ""},
			} {
				_, err := tryDeploy(f, org, c.app, c.spec, nil)
				if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
					t.Errorf("%s: %v, want %q", c.app, err, c.want)
				}
			}
		})
	}
}

// A part that the stored assignment can't stand in for is never left out:
// nothing is composed.
func TestDamagedPartThatCannotBeCarriedIsRefused(t *testing.T) {
	for name, spoil := range map[string]func(*testing.T, *fixture, string){
		"another node key": func(t *testing.T, f *fixture, _ string) {
			k2, err := seal.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := f.st.SetNodeKey(context.Background(), f.nodeID, seal.EncodePublic(k2.Public), k2.KeyID(), time.Now()); err != nil {
				t.Fatal(err)
			}
		},
		"a damaged assignment": func(t *testing.T, f *fixture, _ string) {
			damageCell(t, f, "assignments", "body_enc", "node_id=?", f.nodeID)
		},
		"not in the assignment": func(t *testing.T, f *fixture, app string) {
			a, _ := nodeAssignment(t, f, f.nodeID)
			a.Containers = slices.DeleteFunc(a.Containers, func(c model.Container) bool { return of(c.Labels, org, app) })
			b, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.st.PutAssignment(context.Background(), f.nodeID, b); err != nil {
				t.Fatal(err)
			}
		},
		"an older assignment": func(t *testing.T, f *fixture, _ string) {
			if _, err := store.Unscoped(f.st, "age it").ExecContext(context.Background(), `UPDATE assignments SET generation=generation-1 WHERE node_id=?`, f.nodeID); err != nil {
				t.Fatal(err)
			}
		},
		"an agent that can't finish its rename": func(t *testing.T, f *fixture, app string) {
			a, _ := nodeAssignment(t, f, f.nodeID)
			for i := range a.Containers {
				if of(a.Containers[i].Labels, org, app) {
					a.Containers[i].PriorName = "sg-before"
				}
			}
			b, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.st.PutAssignment(context.Background(), f.nodeID, b); err != nil {
				t.Fatal(err)
			}
			if _, err := f.st.SetNodeRenames(context.Background(), f.nodeID, false); err != nil {
				t.Fatal(err)
			}
		},
	} {
		// Without a host name only the containers tell that it is left out.
		for _, hurt := range []deployedApp{{org, "galerie", galerieSpec(t), galerieImages}, {org, "quiet", quietSpec, nil}} {
			t.Run(name+", "+hurt.app, func(t *testing.T) {
				f, acme, _ := damagedBox(t)
				ctx := context.Background()
				if err := f.vault.Set(ctx, allApps(f.st, org), "quiet", "QUIET_KEY", "quiet-value", "owner"); err != nil {
					t.Fatal(err)
				}
				// The last of them, so that its fragment is of the newest generation.
				deployAs(t, f, hurt.org, "quiet", quietSpec, nil)
				deployAs(t, f, hurt.org, hurt.app, hurt.spec, map[string]string{"worker": "nginx:1.29", "api": "ghcr.io/x/galerie-api@sha256:abc",
					"web": galerieImages["web"], "caddy": galerieImages["caddy"]})
				damageFragmentOf(t, f, hurt.org, hurt.app)
				spoil(t, f, hurt.app)
				q := store.Unscoped(f.st, "the stored assignment")
				read := func() (b []byte) {
					if err := q.QueryRowContext(ctx, `SELECT body_enc FROM assignments WHERE node_id=?`, f.nodeID).Scan(&b); err != nil {
						t.Fatal(err)
					}
					return b
				}
				was := read()
				if _, err := tryDeploy(f, acme.ID, "shop", acmeShopSpec, map[string]string{"web": "nginx:1.28"}); err == nil {
					t.Error("the node was composed without the damaged app's part")
				}
				// Its host is still its own, though its containers can't be told.
				if _, err := tryDeploy(f, org, "thief", exposedSpec("thief", "galerie.example.net"), nil); err == nil || !strings.Contains(err.Error(), "already exposed by app galerie") {
					t.Errorf("another app takes galerie's host: %v", err)
				}
				if !slices.Equal(read(), was) {
					t.Error("the stored assignment changed")
				}
				// Its own deploy needs no part of it, but it compares with the
				// assignment.
				if name != "a damaged assignment" {
					if _, err := tryDeploy(f, hurt.org, hurt.app, hurt.spec, hurt.images); err != nil {
						t.Errorf("deploy of the damaged app: %v", err)
					}
				}
			})
		}
	}
}

// A backup password that can't be opened stops its organisation's deploys
// until it is set again, and no other's.
func TestDamagedBackupPasswordStopsOnlyItsOrg(t *testing.T) {
	for _, secret := range []string{acmeNAS.PasswordSecret, backup.LocalPasswordSecret} {
		t.Run(secret, func(t *testing.T) {
			f, acme, k := damagedBox(t)
			ctx := context.Background()
			svc := f.srv.Service()
			value, err := f.vault.Resolve(ctx, allApps(f.st, acme.ID), backup.PlatformApp, secret)
			if err != nil {
				t.Fatal(err)
			}
			before, _ := nodeAssignment(t, f, f.nodeID)
			damageCell(t, f, "secrets", "value_enc", "org_id=? AND app=? AND name=?", acme.ID, backup.PlatformApp, secret)
			if _, err := tryDeploy(f, org, "shop", exposedSpec("shop", "shop.example.test"), map[string]string{"web": "nginx:1.28"}); err != nil {
				t.Fatalf("another organisation's deploy: %v", err)
			}
			after := sameNode(t, f, before, acme.ID, "shop")
			if got, want := orgJobs(openedCopy(t, after, k), acme.ID), orgJobs(openedCopy(t, before, k), acme.ID); !reflect.DeepEqual(got, want) {
				t.Error("acme's backup jobs changed")
			}
			_, err = tryDeploy(f, acme.ID, "shop", acmeShopSpec, nil)
			if err == nil || !strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), value) {
				t.Errorf("acme's own deploy: %v, want one that names %s", err, secret)
			}
			notice, err := svc.SetBackupSecret(ctx, OwnerActor(acme.ID, SourceCLI), secret, value)
			if err != nil {
				t.Fatalf("set it again: %v", err)
			}
			if local := secret == backup.LocalPasswordSecret; strings.Contains(notice, "still need the old password") != local || strings.Contains(notice, value) {
				t.Errorf("the notice of %s is %q", secret, strings.ReplaceAll(notice, value, "<the value>"))
			}
			if _, err := tryDeploy(f, acme.ID, "shop", acmeShopSpec, nil); err != nil {
				t.Errorf("acme's deploy once it is set again: %v", err)
			}
			after = sameNode(t, f, before, "", "")
			if got, want := orgJobs(openedCopy(t, after, k), acme.ID), orgJobs(openedCopy(t, before, k), acme.ID); !reflect.DeepEqual(got, want) {
				t.Error("acme's backup jobs changed by the repair")
			}
		})
	}
}

func orgJobs(a *model.Assignment, orgID string) (out []model.BackupJob) {
	for _, j := range a.Backups {
		if j.Org == orgID {
			out = append(out, j)
		}
	}
	return out
}

// The node's own calls answer as ever, and the log has names alone.
func TestDamagedRecordKeepsTheNodesCalls(t *testing.T) {
	f, acme, _ := damagedBox(t)
	ctx := context.Background()
	deployAs(t, f, acme.ID, "shop", acmeShopSpec, map[string]string{"web": "nginx:1.28"}) // unsettled
	dep := deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), map[string]string{"web": "nginx:1.28"})
	logs := captureLog(t)
	damageFragmentOf(t, f, acme.ID, "shop")
	damageSpecOf(t, f, org, "galerie")

	f.srv.service.sealChecked.reset() // as after a start
	if code, body := f.nodeCall(t, http.MethodGet, "/v1/nodes/"+f.nodeID+"/assignment?after=0", true); code != http.StatusOK {
		t.Errorf("the assignment after a start: %d %s", code, body)
	}
	if _, err := store.Unscoped(f.st, "age the node").ExecContext(ctx, `UPDATE nodes SET last_seen=1 WHERE id=?`, f.nodeID); err != nil {
		t.Fatal(err)
	}
	reportAllUp(t, f)
	nodes, err := f.st.AllNodes(ctx)
	if err != nil || len(nodes) != 1 || time.Since(nodes[0].LastSeen) > time.Hour {
		t.Errorf("last seen: %+v, %v", nodes, err)
	}
	if d, err := allApps(f.st, org).Deployment(ctx, dep.DeploymentID); err != nil || d.State != DeployDone {
		t.Errorf("the other organisation's deployment is %s, %v", d.State, err)
	}
	if code, body := f.nodeCall(t, http.MethodGet, "/v1/nodes/"+f.nodeID+"/registry-login?image=nginx:1.28&org="+acme.ID, true); code >= 400 {
		t.Errorf("a registry login: %d %s", code, body)
	}
	if !strings.Contains(logs.String(), "fragment of app shop") {
		t.Error("the log does not name the damaged fragment")
	}
	noneIn(t, "the log", logs.String(), []string{sessionSecret, dbPassword, "nginx:1.28", "shop.acme.test"})
}

// The organisation's lists still show every app.
func TestDamagedRecordKeepsTheLists(t *testing.T) {
	f, acme, _ := damagedBox(t)
	ctx := context.Background()
	deployAs(t, f, acme.ID, "fresh", exposedSpec("fresh", "fresh.acme.test"), nil)
	damageFragmentOf(t, f, acme.ID, "shop")
	damageSpecOf(t, f, acme.ID, "shop")
	svc, a := f.srv.Service(), OwnerActor(acme.ID, SourceCLI)
	apps, err := svc.Apps(ctx, a)
	if err != nil || len(apps) != 2 {
		t.Errorf("Apps: %d apps, %v", len(apps), err)
	}
	st, err := svc.Status(ctx, a)
	if err != nil || len(st.Apps) != 2 {
		t.Errorf("Status: %d apps, %v", len(st.Apps), err)
	}
	if _, err := svc.PS(ctx, a, PSFilter{}); err != nil {
		t.Errorf("PS: %v", err)
	}
	if _, err := svc.App(ctx, a, "fresh"); err != nil {
		t.Errorf("another app's page: %v", err)
	}
}

// An agent's deploy over a stored spec that can't be read is held, even one
// that changes nothing, and a redeploy is refused: what it takes away can't
// be told. A person who may not read secrets hands it none.
func TestDeployOverADamagedSpecNeverPassesUncompared(t *testing.T) {
	h := newHoldFixture(t)
	ctx := context.Background()
	if _, err := h.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Fatal(err)
	}
	markDone(t, h.fixture, "blog")
	body := toJSON(t, DeployRequest{Spec: blogSpec})
	if code, _, b := h.call(t, h.agent.Token, "POST", "/v1/apps/blog/deploy", body, nil); code != http.StatusOK && code != http.StatusAccepted {
		t.Fatalf("fixture: the same spec again: %d %s", code, b)
	}
	markDone(t, h.fixture, "blog")
	damageSpecOf(t, h.fixture, org, "blog")
	code, _, b := h.call(t, h.agent.Token, "POST", "/v1/apps/blog/deploy", body, nil)
	var hb heldBody
	if err := json.Unmarshal([]byte(b), &hb); err != nil || code != http.StatusForbidden || hb.ApprovalID == "" {
		t.Fatalf("an agent's deploy: %d %s, want it held", code, b)
	}
	hold, err := h.st.Hold(ctx, hb.ApprovalID)
	if err != nil || !strings.Contains(hold.Summary, "can't be read") {
		t.Errorf("the hold says %q, %v", hold.Summary, err)
	}
	if code, _, b := h.call(t, h.agent.Token, "POST", "/v1/apps/blog/redeploy", `{}`, nil); code != http.StatusConflict || !strings.Contains(b, "deploy it again") {
		t.Errorf("a redeploy: %d %s", code, b)
	}
	h.approve(t, hb.ApprovalID)
	if code, _, b := h.call(t, h.agent.Token, "POST", "/v1/apps/blog/deploy", body, map[string]string{"Approval": hb.ApprovalID}); code >= 300 || !strings.Contains(b, "can't be read") {
		t.Errorf("the approved deploy: %d %s, want it done, with a warning", code, b)
	}
	if !readable(t, h.fixture, org, "blog") {
		t.Error("the deploy repaired nothing")
	}
}

// An app of before v0.16.0 whose names are known from its fragment, but for
// one, keeps them when a deploy repairs that fragment. Without the part that
// is carried over they would be new ones, and every container made again.
func TestRepairKeepsUnrecordedNames(t *testing.T) {
	r := newRenameRig(t)
	all := allApps(r.st, org)
	raw, _, err := all.LatestSpec(r.ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	deps, err := all.Deployments(r.ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	q := store.Unscoped(r.st, "damage a value")
	if _, err := q.ExecContext(r.ctx, `DELETE FROM objects WHERE org_id=?1 AND app_id=(SELECT id FROM apps WHERE org_id=?1 AND name='galerie')
		AND rowid<>(SELECT MIN(rowid) FROM objects WHERE org_id=?1 AND app_id=(SELECT id FROM apps WHERE org_id=?1 AND name='galerie'))`, org); err != nil {
		t.Fatal(err)
	}
	mine := func() (names []string) {
		a, _ := r.stored(r.box)
		objectNames(a, func(kind, name string) { names = append(names, kind+" "+name) })
		slices.Sort(names)
		return names
	}
	before := mine()
	damageCell(t, &fixture{st: r.st}, "app_fragments", "fragment_enc", "org_id=? AND app='galerie' AND node_id=?", org, r.box)
	if _, err := r.svc.Deploy(r.ctx, OwnerActor(org, SourceCLI), "galerie", DeployRequest{Spec: string(raw), Images: deps[0].Images}); err != nil {
		t.Fatal(err)
	}
	if after := mine(); !slices.Equal(after, before) {
		t.Errorf("names after the repair:\n%v\nbefore it:\n%v", after, before)
	}
}

// A node whose agent goes back to one that can't roll keeps the damaged
// app's containers: they are sent in the form that agent knows, under the
// hash they run with.
func TestDamagedAppOnANodeThatStopsRolling(t *testing.T) {
	f, acme, _ := damagedBox(t)
	ctx := context.Background()
	// Containers made before the node rolled, which have a prior hash.
	for _, on := range []bool{false, true} {
		if err := f.srv.noteRolling(ctx, f.nodeID, "box", on); err != nil {
			t.Fatal(err)
		}
	}
	damageFragmentOf(t, f, acme.ID, "shop")
	before, _ := nodeAssignment(t, f, f.nodeID)
	if c, _ := container(before, objName(t, f.st, acme.ID, "shop", "web")); c.PriorHash == "" || c.PriorHash == c.ConfigHash {
		t.Fatal("fixture: no prior hash")
	}
	for _, on := range []bool{false, true} {
		if err := f.srv.noteRolling(ctx, f.nodeID, "box", on); err != nil {
			t.Fatalf("rolling %v: %v", on, err)
		}
		after, _ := nodeAssignment(t, f, f.nodeID)
		for _, c := range before.Containers {
			if !of(c.Labels, acme.ID, "shop") {
				continue
			}
			now, ok := container(after, c.Name)
			if !ok || now.BuildVersion != 0 || now.PriorHash != "" || now.ConfigHash != runningHash(c) || !reflect.DeepEqual(now.Env, c.Env) {
				t.Errorf("rolling %v: container %s: present %v, build %d, hash kept %v", on, c.Name, ok, now.BuildVersion, now.ConfigHash == runningHash(c))
			}
		}
	}
}

// Composition logs what it carries over, once, by name.
func TestCarriedRecordIsLogged(t *testing.T) {
	f, acme, _ := damagedBox(t)
	damageFragmentOf(t, f, org, "galerie")
	damageSpecOf(t, f, acme.ID, "shop")
	logs := captureLog(t)
	for range 2 {
		if _, err := tryDeploy(f, org, "shop", exposedSpec("shop", "shop.example.test"), nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"the stored fragment of app galerie (organisation default)", "the stored spec of app shop (organisation " + acme.ID + ")"} {
		if n := strings.Count(logs.String(), want); n != 1 {
			t.Errorf("%q logged %d times, want once", want, n)
		}
	}
	noneIn(t, "the log", logs.String(), []string{sessionSecret, dbPassword, "shop.acme.test"})
}

// firstDiff names the fields two containers differ in, never a value.
func firstDiff(a, b model.Container) string {
	var out []string
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	for i := range va.NumField() {
		if !reflect.DeepEqual(va.Field(i).Interface(), vb.Field(i).Interface()) {
			out = append(out, va.Type().Field(i).Name)
		}
	}
	return strings.Join(out, ", ")
}

// An app whose fragment is damaged after a move is stored and before it is
// settled can be deployed, which lets the move settle.
func TestDeployRepairsAnAppThatIsBeingMoved(t *testing.T) {
	r := newMoveRig(t, func(c *moveRigConf) {
		c.rolling = true
		c.fixture = func(o *fixtureConf) { o.Options.Data = postgres.New(fixedPassword{}, postgres.Options{}) }
	})
	ctx := context.Background()
	before, _ := storedAssignment(t, r.fixture)
	r.svc.moveFault = func(step string) error {
		if step == "settle" {
			return errors.New("the server died")
		}
		return nil
	}
	if res := r.move(t, "perline"); res.State != store.AppMoving {
		t.Fatalf("the move's state %q, want moving", res.State)
	}
	r.svc.moveFault = nil
	damageFragmentOf(t, r.fixture, r.acme.ID, "perline")
	if err := r.svc.SettleApps(ctx, time.Now()); err == nil {
		t.Fatal("fixture: it settles as it is")
	}
	perline := strings.Replace(galerieOffboxSpec(t), "name: galerie", "name: perline", 1)
	if _, err := r.svc.Deploy(ctx, OwnerActor(r.acme.ID, SourceCLI), "perline", DeployRequest{Spec: perline, Images: moveImages}); err != nil {
		t.Fatalf("its deploy: %v", err)
	}
	if err := r.svc.SettleApps(ctx, time.Now()); err != nil {
		t.Errorf("settle: %v", err)
	}
	if st, _, err := allApps(r.st, r.acme.ID).AppState(ctx, "perline"); err != nil || st != store.AppStateNone {
		t.Errorf("state %q, %v", st, err)
	}
	after, _ := storedAssignment(t, r.fixture)
	sameContainers(t, "repaired while moving", before, after, nil)
}

// A damaged fragment lets a deploy through while its app changes, and nothing
// else: one prepared for an app that is gone, or whose name another app has
// now, is refused as ever.
func TestDeployOverADamagedFragmentIsOfTheSameApp(t *testing.T) {
	f, _, _ := damagedBox(t)
	ctx := context.Background()
	id := shopID(t, f)
	damageFragmentOf(t, f, org, "shop")
	for _, state := range []string{store.AppStateNone, store.AppMoving} {
		setState(t, f.st, "shop", state)
		for _, c := range []struct {
			name, app, id, want string // want "": let through
		}{
			{"the same app", "shop", id, ""},
			{"another app has the name", "shop", id + "x", "changed while"},
			{"there was no app", "shop", "", "not found"},
			{"the app is gone", "gone", id, "not found"},
		} {
			err := f.st.Tx(ctx, func(tx *store.Store) error {
				return f.srv.Service().refuseDeploying(ctx, allApps(f.st, org).In(tx), c.app, c.id)
			})
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("%s, state %q: %v, want %q", c.name, state, err, c.want)
			}
		}
	}
}

// A report records the renames of the apps after a damaged one.
func TestReportConfirmsRenamesPastADamagedApp(t *testing.T) {
	r := newRenameRig(t)
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	r.throughCaddy()
	r.pass(later(0))
	var present []ContainerState
	for name := range r.priorNames(r.box) {
		present = append(present, ContainerState{Name: name, State: StateRunning})
	}
	var apps []string
	legacy, err := allApps(r.st, org).LegacyApps(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, app := range legacy {
		if rows, err := appFragmentRows(r.ctx, allApps(r.st, org), app); err == nil && len(r.nextNames(app)) > 0 &&
			slices.ContainsFunc(rows, func(f fragmentRow) bool { return f.node == r.box }) {
			apps = append(apps, app)
		}
	}
	if len(apps) < 2 {
		t.Fatalf("fixture: %v wait for their renames on box, want two", apps)
	}
	damageCell(t, &fixture{st: r.st}, "app_fragments", "fragment_enc", "org_id=? AND app=? AND node_id=?", org, apps[0], r.box)
	r.report(r.box, Report{Generation: r.gen(r.box), Containers: present})
	for _, app := range apps[1:] {
		if n := r.nextNames(app); len(n) != 0 {
			t.Errorf("%s still waits for %v", app, n)
		}
	}
}
