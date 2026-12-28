package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// hashesOf is what is known of nodeID's containers now.
func hashesOf(t *testing.T, st *store.Store, nodeID string) *nodeHashes {
	t.Helper()
	h, err := readNodeHashes(context.Background(), st, nodeID, false)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// keyedOf is the text that a config hash the server has computed is sent as, to
// a node that never had that config.
func keyedOf(t *testing.T, st *store.Store, computed string) string {
	t.Helper()
	k, err := st.HashKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return k.Hash(hashConfig, computed)
}

// A simNode is a node as its agent runs it: it keeps a container, renames it
// or makes it again by the labels alone, as the Docker driver decides
// (hashMatches and rebuildDue in internal/runtime/docker/plan.go). Beside the
// labels it knows what each container really runs, the deploy hash of its
// plain config, which nothing under test sees. So it can tell the two mistakes:
// a container made again though its config is the same, and one kept though it
// changed.
type simNode struct {
	t    *testing.T
	srv  *Server
	id   string
	runs map[string]simContainer
	gen  int64 // the generation applied, or tried
	mute bool  // its reports don't get through
}

type simContainer struct {
	label, runs, deployment string
	rolled                  bool // it has a build-version label
	build                   int
}

// newSim is node id running what its stored assignment has. rolled is each
// container's label when it isn't the config hash: what it was made with
// before the node rolled.
func newSim(t *testing.T, srv *Server, id string) *simNode {
	t.Helper()
	s := &simNode{t: t, srv: srv, id: id, runs: map[string]simContainer{}}
	plain := s.plain()
	a := s.stored()
	s.gen = a.Generation
	for _, c := range a.Containers {
		r := simContainer{label: c.ConfigHash, runs: plain[c.Name].hash, deployment: c.Labels[resolve.LabelDeployment], rolled: c.BuildVersion > 0, build: max(c.BuildVersion, 1)}
		if c.PriorHash != "" {
			r.label, r.rolled = c.PriorHash, false
		}
		if plain[c.Name].text != c.ConfigHash {
			r.runs = "not what this release composes" // sg-otel, from before v0.16.1
		}
		s.runs[c.Name] = r
	}
	return s
}

func (s *simNode) stored() *model.Assignment {
	s.t.Helper()
	b, g, err := s.srv.st.Assignment(context.Background(), s.id)
	if err != nil {
		s.t.Fatal(err)
	}
	var a model.Assignment
	if err := json.Unmarshal(b, &a); err != nil {
		s.t.Fatal(err)
	}
	a.Generation = g
	return &a
}

type plainConfig struct{ hash, text string }

// plain is the deploy hash of each container's config as it is composed now,
// with its secret values open, and the hash text it is sent with.
func (s *simNode) plain() map[string]plainConfig {
	s.t.Helper()
	ctx, svc, out := context.Background(), s.srv.Service(), map[string]plainConfig{}
	in, err := svc.nodeInputs(ctx, []string{s.id}, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	err = svc.st.Tx(ctx, func(tx *store.Store) error {
		a, _, err := svc.compose(ctx, tx, s.id, in)
		if err != nil {
			return err
		}
		for _, c := range a.Containers {
			normaliseEmpty(&c) // a node that doesn't roll gets {} for nothing
			h, err := resolve.DeployHash(c)
			if err != nil {
				return err
			}
			out[c.Name] = plainConfig{h, c.ConfigHash}
		}
		return errDryRun
	})
	if !errors.Is(err, errDryRun) {
		s.t.Fatal(err)
	}
	return out
}

// apply applies the stored assignment, reports it, and returns the containers
// made again, sorted. Each must have a reason.
func (s *simNode) apply(what string) []string {
	s.t.Helper()
	a, plain := s.stored(), s.plain()
	s.gen = a.Generation
	now, made := map[string]simContainer{}, []string{}
	for _, c := range a.Containers {
		p := plain[c.Name]
		if p.text != c.ConfigHash {
			s.t.Errorf("%s: %s is stored with the hash %q and composed again with %q", what, c.Name, c.ConfigHash, p.text)
		}
		if c.Labels[resolve.LabelConfigHash] != c.ConfigHash {
			s.t.Errorf("%s: %s: label %q, hash %q", what, c.Name, c.Labels[resolve.LabelConfigHash], c.ConfigHash)
		}
		r, ok := s.runs[c.Name]
		if !ok && c.PriorName != "" {
			r, ok = s.runs[c.PriorName] // renamed live
		}
		fresh := simContainer{label: c.ConfigHash, runs: p.hash, deployment: c.Labels[resolve.LabelDeployment], rolled: c.BuildVersion > 0, build: max(c.BuildVersion, 1)}
		platform := c.Labels[resolve.LabelApp] == resolve.PlatformApp
		rebuild := r.build < c.BuildVersion && !platform && r.deployment != fresh.deployment
		switch {
		case !ok:
			now[c.Name] = fresh
		case (r.label == c.ConfigHash || !r.rolled && c.PriorHash != "" && r.label == c.PriorHash) && !rebuild:
			if r.runs != p.hash {
				s.t.Errorf("%s: %s is kept, and its config changed", what, c.Name)
			}
			now[c.Name] = r
		default:
			if r.runs == p.hash {
				s.t.Errorf("%s: %s is made again, and its config is the same: label %q, sent %q (prior %q)", what, c.Name, r.label, c.ConfigHash, c.PriorHash)
			}
			now[c.Name], made = fresh, append(made, c.Name)
		}
	}
	s.runs = now
	s.report(nil)
	slices.Sort(made)
	return made
}

// fail tries the stored assignment, which fails before anything changes, and
// reports as an agent does: once with the failure, then without.
func (s *simNode) fail() {
	s.t.Helper()
	s.gen = s.stored().Generation
	s.report([]Event{{Kind: "apply.failed", Message: fmt.Sprintf("generation %d: pull image nginx:9: not found", s.gen)}})
	s.report(nil)
	// One that names a container the server hasn't heard of.
	s.runs["sg-stray"] = simContainer{}
	s.report(nil)
	delete(s.runs, "sg-stray")
}

// failUnknown is fail where the report of the failure got through late, while
// Docker didn't answer: it names no container.
func (s *simNode) failUnknown() {
	s.t.Helper()
	s.gen = s.stored().Generation
	s.send(Report{Generation: s.gen, ContainersUnknown: true, RegistryHosts: []string{},
		Events: []Event{{Kind: "apply.failed", Message: fmt.Sprintf("generation %d: pull image nginx:9: not found", s.gen)}}})
	s.report(nil)
}

// report sends what runs, as of the generation last applied or tried.
func (s *simNode) report(events []Event) {
	s.t.Helper()
	if s.mute {
		return
	}
	rep := Report{Generation: s.gen, Events: events, RegistryHosts: []string{}}
	for _, name := range slices.Sorted(maps.Keys(s.runs)) {
		rep.Containers = append(rep.Containers, ContainerState{Name: name, State: StateRunning, Health: HealthOK, BuildVersion: 1})
	}
	s.send(rep)
}

func (s *simNode) send(rep Report) {
	s.t.Helper()
	b, err := json.Marshal(rep)
	if err != nil {
		s.t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.srv.handleReport(rec, httptest.NewRequest(http.MethodPost, "/v1/nodes/"+s.id+"/report", bytes.NewReader(b)), principal{kind: kindNode, nodeID: s.id, nodeName: s.id})
	if rec.Code/100 != 2 {
		s.t.Fatalf("report: %d %s", rec.Code, rec.Body)
	}
}

// deployWith deploys app of orgID from its latest spec with image for nginx:1.27.
func deployWith(t *testing.T, svc *Service, orgID, app, spec, image string) {
	t.Helper()
	if _, err := svc.Deploy(context.Background(), OwnerActor(orgID, SourceCLI), app, DeployRequest{Spec: strings.ReplaceAll(spec, "nginx:1.27", image)}); err != nil {
		t.Fatalf("deploy %s with %s: %v", app, image, err)
	}
}

// orgApp is an app of an organisation, with its latest spec.
type orgApp struct{ org, app, spec string }

func orgApps(t *testing.T, st *store.Store) []orgApp {
	t.Helper()
	ctx := context.Background()
	orgs, err := st.Orgs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out []orgApp
	for _, o := range orgs {
		apps, err := allApps(st, o.ID).Apps(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range apps {
			raw, _, err := allApps(st, o.ID).LatestSpec(ctx, a.Name)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, orgApp{o.ID, a.Name, string(raw)})
		}
	}
	return out
}

// releaseBox is a release's fixture after the upgrade to this one, with its
// nodes as they ran before it.
type releaseBox struct {
	st   *store.Store
	srv  *Server
	svc  *Service
	apps []orgApp
	sims map[string]*simNode // by name
}

func newReleaseBox(t *testing.T, version string) *releaseBox {
	t.Helper()
	st, srv, _ := openRelease(t, version, func(o *Options) { o.Version = renameVersion })
	b := &releaseBox{st: st, srv: srv, svc: srv.Service(), apps: orgApps(t, st), sims: map[string]*simNode{}}
	nodes, err := st.AllNodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		b.sims[n.Name] = newSim(t, srv, n.ID)
	}
	return b
}

func (b *releaseBox) start(t *testing.T) {
	t.Helper()
	if _, err := b.svc.RecomposeStale(context.Background(), org); err != nil {
		t.Fatal(err)
	}
	if err := b.svc.ResealAll(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func (b *releaseBox) shop(t *testing.T) (orgApp, *simNode) {
	t.Helper()
	i := slices.IndexFunc(b.apps, func(a orgApp) bool { return a.app == "shop" })
	if i < 0 || !strings.Contains(b.apps[i].spec, "nginx:1.27") {
		t.Fatal("fixture: no shop with nginx:1.27")
	}
	return b.apps[i], b.sims["box"]
}

// applyAll applies on every node and wants only what may be made again made.
func (b *releaseBox) applyAll(t *testing.T, what string, may ...string) {
	t.Helper()
	for name, s := range b.sims {
		for _, c := range s.apply(what + ", on " + name) {
			if !slices.Contains(may, c) {
				t.Errorf("%s: %s is made again", what, c)
			}
		}
	}
}

var releases = []string{"v0_15_3", "v0_17_4", "v0_18_0"}

// The upgrade, unchanged redeploys, agents that learn to roll and to rename
// after it, and an app renamed: no container is made again, and every one keeps
// the label it had. From v0.20.5 too, in tunnel mode and in direct mode.
func TestKeyedHashRecreatesNothing(t *testing.T) {
	for _, version := range append(slices.Clone(releases), "v0_20_5", "v0_20_5_direct") {
		t.Run(version, func(t *testing.T) {
			b := newReleaseBox(t, version)
			ctx := context.Background()
			labels := map[string]string{}
			for _, s := range b.sims {
				for n, c := range s.runs {
					labels[n] = c.label
				}
			}
			redeploy := func(what string) {
				t.Helper()
				for _, a := range b.apps {
					if _, err := b.svc.Redeploy(ctx, OwnerActor(a.org, SourceCLI), a.app, RedeployRequest{}); err != nil {
						t.Fatalf("%s: redeploy %s: %v", what, a.app, err)
					}
					// Since v0.16.0 galerie's api is given its database's alias.
					b.applyAll(t, what+": redeploy of "+a.app, "sg-galerie-api")
				}
			}
			before := map[string]int64{}
			stored := map[string]*model.Assignment{}
			for n, s := range b.sims {
				before[n], stored[n] = s.gen, s.stored()
			}
			b.start(t)
			for n, s := range b.sims {
				a := s.stored()
				if a.Generation == before[n] || version == "v0_15_3" && n == "box" { // its sg-otel
					continue
				}
				if version == "v0_20_5_direct" {
					// In direct mode, sg-caddy trusts sg-caddypublic as an
					// entry: the Reload files of the two Caddys alone move.
					was, is, moved := reloadOnly(t, stored[n], a)
					if was != is || slices.ContainsFunc(moved, func(c string) bool { return c != ingress.CaddyName && c != ingress.CaddyPublicName }) {
						t.Errorf("the start raised %s's generation from %d to %d, changing %v", n, before[n], a.Generation, moved)
					}
					continue
				}
				// v0.20.2's fixes of caddy.json, a Reload file, raise the
				// ingress node's once; nothing else may.
				o := plainView(stored[n])
				na := plainView(a)
				caddyFixed(t, "the start on "+n, &o, &na)
				na.Generation = o.Generation
				if same, err := sameAssignment(&o, &na); err != nil || !same {
					t.Errorf("the start raised %s's generation from %d to %d", n, before[n], a.Generation)
				}
			}
			b.applyAll(t, "upgrade", "sg-otel")
			redeploy("old agents")
			for n, s := range b.sims {
				if err := b.srv.noteRolling(ctx, s.id, "node:"+n, true); err != nil {
					t.Fatal(err)
				}
				if err := b.srv.noteRenames(ctx, s.id, "node:"+n, true); err != nil {
					t.Fatal(err)
				}
			}
			// With an agent that rolls, the tunnel's connector gets a health
			// check, which every release since v0.14.0 made it again for.
			b.applyAll(t, "agents upgraded", "sg-cloudflared")
			redeploy("new agents")
			// A rotation of the master key replaces the hash key: the hashes
			// made with the old one still match, so nothing is made again.
			if err := b.st.RenewKeys(ctx, bytes.Repeat([]byte{9}, 32)); err != nil {
				t.Fatal(err)
			}
			for left := int64(1); left > 0; {
				var err error
				if left, err = b.st.RotateStep(ctx, 50); err != nil {
					t.Fatal(err)
				}
			}
			redeploy("hash key renewed")
			if _, err := store.Unscoped(b.st, "end the fixture's work").ExecContext(ctx, `UPDATE runs SET state='failed'`); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Unscoped(b.st, "end the fixture's work").ExecContext(ctx, `UPDATE imports SET done_at=1`); err != nil {
				t.Fatal(err)
			}
			for i, a := range b.apps {
				deployDone(t, b.st, a.org, a.app)
				if _, err := b.svc.RenameApp(ctx, OwnerActor(a.org, SourceCLI), a.app, RenameRequest{Name: a.app + "-two"}); err != nil {
					t.Fatalf("rename %s: %v", a.app, err)
				}
				b.apps[i].app += "-two"
			}
			b.applyAll(t, "apps renamed")
			for _, s := range b.sims {
				for n, c := range s.runs {
					if c.label != labels[n] && !slices.Contains([]string{"sg-otel", "sg-galerie-api", "sg-cloudflared"}, n) {
						t.Errorf("%s has the label %q, had %q", n, c.label, labels[n])
					}
				}
			}
		})
	}
}

// Once the node has applied a generation of this release, a container that
// changes gets the keyed hash, and the unkeyed one is nowhere in the
// assignment.
func TestChangedContainerGetsKeyedHash(t *testing.T) {
	for _, version := range releases {
		t.Run(version, func(t *testing.T) {
			b := newReleaseBox(t, version)
			b.start(t)
			shop, box := b.shop(t)
			box.apply("upgrade")
			deployWith(t, b.svc, shop.org, shop.app, shop.spec, "nginx:1.28")
			web := one(t, box.apply("the first change"))
			deployWith(t, b.svc, shop.org, shop.app, shop.spec, "nginx:1.29")
			if again := one(t, box.apply("the second change")); again != web {
				t.Errorf("%s was made again, want %s", again, web)
			}
			c, _ := container(box.stored(), web)
			if !atrest.IsKeyed(c.ConfigHash) || c.Labels[resolve.LabelConfigHash] != c.ConfigHash || c.PriorHash != "" {
				t.Errorf("after the change: hash %q, label %q, prior %q", c.ConfigHash, c.Labels[resolve.LabelConfigHash], c.PriorHash)
			}
			body, _, err := b.st.Assignment(context.Background(), box.id)
			if err != nil {
				t.Fatal(err)
			}
			if plain := box.plain()[web].hash; bytes.Contains(body, []byte(plain)) {
				t.Error("the unkeyed hash is in the assignment")
			}
		})
	}
}

func one(t *testing.T, names []string) string {
	t.Helper()
	if len(names) != 1 {
		t.Fatalf("made again: %v, want one", names)
	}
	return names[0]
}

// A, then B, then A again. Where the node never applied B, the container of A
// still runs, and is kept; where it did, A's is made again, with a keyed hash.
// It must hold with no report at all in between, as for a node that is away
// for weeks, and for a B that the node tried and failed, whose later reports
// look like any other.
func TestChangedBackBeforeApplied(t *testing.T) {
	// settled has the node apply a generation of this release, so that what it
	// runs is known for sure. rolled does so once its agent rolls: what it made
	// before has the hash of before for a label.
	settled := func(s *simNode) {
		if err := s.srv.Service().resendAssignments(context.Background(), []string{s.id}); err != nil {
			s.t.Fatal(err)
		}
		s.apply("settled")
		if err := s.srv.Service().resendAssignments(context.Background(), []string{s.id}); err != nil {
			s.t.Fatal(err)
		}
		s.apply("settled again")
	}
	rolled := func(s *simNode) {
		if err := s.srv.noteRolling(context.Background(), s.id, "node:box", true); err != nil {
			s.t.Fatal(err)
		}
		settled(s)
	}
	for _, version := range releases {
		for _, c := range []struct {
			name          string
			before        func(s *simNode) // after the upgrade, before B
			between       func(s *simNode) // after B, before A
			want          int
			keyedAtTheEnd bool
		}{
			{"a generation applied, then away", settled, func(*simNode) {}, 0, false},
			{"a generation applied, B failed while Docker didn't answer", settled, func(s *simNode) { s.failUnknown() }, 0, false},
			{"a generation applied, B failed", settled, func(s *simNode) { s.fail() }, 0, false},
			{"from before the node rolled, then away", rolled, func(*simNode) {}, 0, false},
			{"from before the node rolled, B failed", rolled, func(s *simNode) { s.fail() }, 0, false},
			{"away since the upgrade", func(*simNode) {}, func(*simNode) {}, 0, false},
			{"reported, then away", func(s *simNode) { s.report(nil) }, func(*simNode) {}, 0, false},
			{"B failed", func(s *simNode) { s.report(nil) }, func(s *simNode) { s.fail() }, 0, false},
			{"B failed, no report before", func(*simNode) {}, func(s *simNode) { s.fail() }, 0, false},
			{"B applied", func(s *simNode) { s.report(nil) }, func(s *simNode) { s.apply("B") }, 1, true},
		} {
			t.Run(version+"/"+c.name, func(t *testing.T) {
				b := newReleaseBox(t, version)
				shop, box := b.shop(t)
				c.before(box)
				deployWith(t, b.svc, shop.org, shop.app, shop.spec, "nginx:1.28")
				c.between(box)
				deployWith(t, b.svc, shop.org, shop.app, shop.spec, "nginx:1.29")
				deployWith(t, b.svc, shop.org, shop.app, shop.spec, "nginx:1.27")
				made := slices.DeleteFunc(box.apply("A again"), func(n string) bool { return n == "sg-otel" && version == "v0_15_3" })
				if len(made) != c.want {
					t.Fatalf("made again: %v, want %d", made, c.want)
				}
				if c.keyedAtTheEnd {
					if w, _ := container(box.stored(), made[0]); !atrest.IsKeyed(w.ConfigHash) {
						t.Errorf("%s has the hash %q", made[0], w.ConfigHash)
					}
				}
			})
		}
	}
}

// A change is stored while the node makes the prefix rename, and its report of
// the rename is of the generation before. The change then fails and is taken
// back: the renamed container, from before the node rolled, is kept.
func TestRenameReportedAfterAChangeWasStored(t *testing.T) {
	b := newReleaseBox(t, "v0_15_3")
	ctx, box := context.Background(), b.sims["box"]
	o, err := b.st.Org(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	r := &renameRig{t: t, ctx: ctx, st: b.st, srv: b.srv, svc: b.svc, box: box.id, far: b.sims["far"].id, prefix: o.Prefix}
	b.start(t)
	owner := OwnerActor(org, SourceCLI)
	if _, err := b.svc.Redeploy(ctx, owner, "galerie", RedeployRequest{}); err != nil {
		t.Fatal(err)
	}
	b.applyAll(t, "upgrade", "sg-otel", "sg-galerie-api")
	deployDone(t, b.st, org, "galerie")
	r.complete(renameVersion)
	r.renamesOn(r.box, r.far)
	r.pass(time.Now())
	b.applyAll(t, "the routes name both")
	r.pass(later(0))
	web := r.newName("galerie", "web")
	if r.priorNames(r.box)[web] == "" {
		t.Fatal("fixture: no rename is under way")
	}
	box.mute = true
	box.apply("renamed")
	box.mute = false

	deps, err := allApps(b.st, org).Deployments(ctx, "galerie")
	if err != nil || len(deps) == 0 {
		t.Fatal(err)
	}
	raw, _, err := allApps(b.st, org).LatestSpec(ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	deploy := func(image string) {
		t.Helper()
		images := maps.Clone(deps[0].Images)
		if image != "" {
			images["web"] = image
		}
		if _, err := b.svc.Deploy(ctx, owner, "galerie", DeployRequest{Spec: string(raw), Images: images}); err != nil {
			t.Fatal(err)
		}
	}
	deploy("ghcr.io/x/galerie-web@sha256:eee")
	box.report(nil) // of the generation before
	if p := r.priorNames(r.box); len(p) != 0 {
		t.Fatalf("fixture: still being renamed: %v", p)
	}
	box.fail()
	deploy("")
	if made := box.apply("taken back"); len(made) != 0 {
		t.Errorf("made again: %v", made)
	}
}

// A change that was stored when the upgrade came, and that the node had failed
// to apply or not had yet: the container before it runs, and only the old
// server was told why. Taken back, the container is kept; left, it is made
// again.
func TestChangeWaitingAtTheUpgrade(t *testing.T) {
	for _, version := range releases {
		for _, reported := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reported=%v", version, reported), func(t *testing.T) {
				// What nginx:1.26 is as this fixture composes it: the config that
				// ran before the stored one.
				scratch := newReleaseBox(t, version)
				shop, sbox := scratch.shop(t)
				deployWith(t, scratch.svc, shop.org, shop.app, shop.spec, "nginx:1.26")
				web := one(t, slices.DeleteFunc(sbox.apply("scratch"), func(n string) bool { return n == "sg-otel" }))
				was := sbox.runs[web]
				if atrest.IsKeyed(was.label) {
					t.Fatal("fixture: the config before has no unkeyed hash")
				}

				for _, back := range []bool{true, false} {
					b := newReleaseBox(t, version)
					_, box := b.shop(t)
					box.runs[web] = was
					b.start(t)
					if reported {
						box.gen = box.stored().Generation
						box.report(nil) // nothing in it says that the generation failed
					}
					if back {
						deployWith(t, b.svc, shop.org, shop.app, shop.spec, "nginx:1.26")
					}
					made := box.apply("the node is back")
					if slices.Contains(made, web) == back {
						t.Errorf("taken back %v: made again %v", back, made)
					}
				}
			})
		}
	}
}

// Back to v0.18.0 with the database of before the upgrade, and the upgrade
// again: v0.18.0 sends a container that didn't change the very hash it has, so
// it is kept all along. One that changed since has a hash v0.18.0 can't know,
// and is made again once.
func TestRollbackKeepsWhatDidNotChange(t *testing.T) {
	b := newReleaseBox(t, "v0_18_0")
	old := b.sims["box"].stored() // as it is in v0.18.0's database: the start changes nothing
	b.start(t)
	shop, box := b.shop(t)
	box.apply("upgrade")
	deployWith(t, b.svc, shop.org, shop.app, shop.spec, "nginx:1.28")
	box.apply("a change")
	deployWith(t, b.svc, shop.org, shop.app, shop.spec, "nginx:1.29")
	web := one(t, box.apply("another"))
	for _, c := range old.Containers {
		if r := box.runs[c.Name]; c.Name != web && r.label != c.ConfigHash && r.label != c.PriorHash {
			t.Errorf("%s runs with %q, and v0.18.0 sends %q (prior %q)", c.Name, r.label, c.ConfigHash, c.PriorHash)
		}
	}

	// The upgrade again: another hash key, and a node that is ahead.
	again := newReleaseBox(t, "v0_18_0")
	again.start(t)
	_, next := again.shop(t)
	next.runs, next.gen = box.runs, box.gen
	next.report(nil)
	next.report(nil)
	for _, a := range again.apps {
		if a.app == "shop" {
			continue
		}
		if _, err := again.svc.Redeploy(context.Background(), OwnerActor(a.org, SourceCLI), a.app, RedeployRequest{}); err != nil {
			t.Fatal(err)
		}
	}
	if made := next.apply("upgraded again"); len(made) != 1 || made[0] != web {
		t.Errorf("made again: %v, want %s alone", made, web)
	}
}

// A control plane restored from a backup meets a node that has applied what
// the backup doesn't know: deployed again, that container is kept, whether it
// changed right after the upgrade or later.
func TestRestoredServerKeepsTheNodesContainers(t *testing.T) {
	b := newReleaseBox(t, "v0_18_0")
	ctx := context.Background()
	b.start(t)
	shop, box := b.shop(t)
	box.report(nil)
	for _, image := range []string{"nginx:1.28", "nginx:1.29"} {
		body, gen, err := b.st.Assignment(ctx, box.id)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := b.st.AppliedHashes(ctx, box.id)
		if err != nil {
			t.Fatal(err)
		}
		deployWith(t, b.svc, shop.org, shop.app, shop.spec, image)
		box.apply(image)
		// The assignment and its record as the backup has them.
		if _, err := b.st.PutAssignment(ctx, box.id, body); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Unscoped(b.st, "restore a backup").ExecContext(ctx, `UPDATE assignments SET generation=? WHERE node_id=?`, gen, box.id); err != nil {
			t.Fatal(err)
		}
		if err := b.st.PutAppliedHashes(ctx, box.id, rec); err != nil {
			t.Fatal(err)
		}
		box.report(nil)
		box.report(nil)
		deployWith(t, b.svc, shop.org, shop.app, shop.spec, image)
		if made := box.apply("deployed again after the restore"); len(made) != 0 {
			t.Errorf("%s: made again: %v", image, made)
		}
	}
}

// Only sameConfig takes an unkeyed stored hash for an answer, and no other
// code compares hash texts for itself.
func TestOldHashHasOneCaller(t *testing.T) {
	calls := map[string]bool{}
	fset := token.NewFileSet()
	for _, dir := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				return err
			}
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok {
					continue
				}
				ast.Inspect(fn, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.SelectorExpr:
						if n.Sel.Name == "MatchesOldOrKeyed" {
							calls["calls MatchesOldOrKeyed: "+filepath.Base(p)+" "+fn.Name.Name] = true
						}
					case *ast.BinaryExpr:
						for _, x := range []ast.Expr{n.X, n.Y} {
							s, ok := x.(*ast.SelectorExpr)
							lit, empty := n.Y.(*ast.BasicLit)
							if ok && (s.Sel.Name == "ConfigHash" || s.Sel.Name == "PriorHash") && (n.Op == token.EQL || n.Op == token.NEQ) && !(empty && lit.Value == `""`) {
								calls["compares hashes: "+filepath.Base(p)+" "+fn.Name.Name] = true
							}
						}
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	want := []string{
		"calls MatchesOldOrKeyed: confighash.go sameConfig",
		"calls MatchesOldOrKeyed: hash.go MatchesOldOrKeyed", // HashKeys picks the key the stored hash names
		"compares hashes: agent.go applied",                  // the agent: what it observed with what it was sent, after a failed apply
		"compares hashes: plan.go hashMatches",               // the agent: its label with the text it was sent
		"compares hashes: recompose.go diffAssignments",      // two finished assignments
	}
	if got := slices.Sorted(maps.Keys(calls)); !slices.Equal(got, want) {
		t.Errorf("found %q, want %q", got, want)
	}
}

// A report of another generation, one with a failed container, and one that
// doesn't know its containers leave what is recorded as it is.
func TestAppliedNeedsACleanReport(t *testing.T) {
	b := newReleaseBox(t, "v0_18_0")
	ctx := context.Background()
	shop, box := b.shop(t)
	box.report(nil)
	read := func() *store.AppliedHashes {
		t.Helper()
		h, err := b.st.AppliedHashes(ctx, box.id)
		if err != nil || h == nil {
			t.Fatalf("the applied record: %+v, %v", h, err)
		}
		return h
	}
	was := read()
	if len(was.Containers) != len(box.runs) || was.Generation != box.gen {
		t.Fatalf("recorded %+v, want %d containers at generation %d", was, len(box.runs), box.gen)
	}
	deployWith(t, b.svc, shop.org, shop.app, shop.spec, "nginx:1.28")
	gen := box.stored().Generation
	send := func(what string, rep Report) {
		t.Helper()
		b2, _ := json.Marshal(rep)
		rec := httptest.NewRecorder()
		b.srv.handleReport(rec, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(b2)), principal{kind: kindNode, nodeID: box.id, nodeName: "box"})
		if rec.Code/100 != 2 {
			t.Fatalf("%s: %d %s", what, rec.Code, rec.Body)
		}
		if now := read(); !maps.Equal(now.Containers, was.Containers) || now.Generation != was.Generation {
			t.Errorf("%s changed the record:\n%+v\nwas\n%+v", what, now, was)
		}
	}
	states := func(failed string) (out []ContainerState) {
		for n := range box.runs {
			c := ContainerState{Name: n, State: StateRunning}
			if failed != "" && strings.Contains(n, failed) {
				c.Error = "start: no"
			}
			out = append(out, c)
		}
		return out
	}
	send("a report of the generation before", Report{Generation: gen - 1, Containers: states("")})
	send("a report without containers", Report{Generation: gen, ContainersUnknown: true})
	send("a failed container", Report{Generation: gen, Containers: states("shop")})
	send("the next report of the failed generation", Report{Generation: gen, Containers: states("")})

	deployWith(t, b.svc, shop.org, shop.app, shop.spec, "nginx:1.29")
	box.apply("a clean one")
	if now := read(); now.Generation != box.gen || maps.Equal(now.Containers, was.Containers) {
		t.Errorf("a clean report changed nothing: %+v", now)
	}
}
