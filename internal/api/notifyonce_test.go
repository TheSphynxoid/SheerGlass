package api

import (
	"context"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// Every kind, made to happen twice within its window by what raises it in
// SheerGlass (two deployments, two runs, two checks), gives one message: a
// key that holds an id of the happening itself would give two. A new kind
// needs its producer here.
func TestEveryKindOncePerWindow(t *testing.T) {
	ctx := context.Background()
	// A producer sets its world up and returns the database and what makes
	// the kind happen for the nth time (from 1) at now.
	type raise func(n int, now time.Time)
	type world struct {
		f  *fixture
		do raise
	}
	route := func(t *testing.T) (*routeFixture, *store.Scoped) {
		r := newRouteFixture(t, nil)
		return r, allApps(r.st, r.o1)
	}
	deploy := func(state string) func(t *testing.T) world {
		return func(t *testing.T) world {
			r, sc := route(t)
			return world{r.fixture, func(n int, _ time.Time) {
				r.svc.raiseDeploy(ctx, nil, sc, store.Deployment{ID: "dep-" + strconv.Itoa(n), App: "a1", State: state,
					Error: "try " + strconv.Itoa(n)})
			}}
		}
	}
	// service reports galerie's api as bad, and passes the recheck.
	service := func(bad func(c *ContainerState, n int)) func(t *testing.T) world {
		return func(t *testing.T) world {
			f := newSvcFixture(t, true)
			return world{f.fixture, func(n int, now time.Time) {
				for i := range 3 {
					rep := f.with(func(c *ContainerState) { bad(c, (n-1)*3+i) })
					rep.Disks = []DiskUsage{{Name: "docker", UsedBytes: 1, TotalBytes: 100}}
					at := now.Add(time.Duration(i) * time.Minute)
					f.report(t, rep, at)
					watchAt(t, f.svc, at)
				}
			}}
		}
	}
	backups := func(first bool, then bool) func(t *testing.T) world {
		return func(t *testing.T) world {
			f, _ := backupWatchFixture(t, galerieSpec(t))
			post := func(ok bool, at time.Time) {
				if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: "db", Target: "local",
					Kind: backup.KindBackup, OK: ok, Error: "exit 1", At: at}); err != nil {
					t.Fatal(err)
				}
			}
			return world{f, func(n int, now time.Time) {
				if n == 1 && first != then {
					post(first, now.Add(-time.Minute))
					routeAt(t, f.srv.Service(), now.Add(-time.Minute))
				}
				post(then, now)
			}}
		}
	}
	nodes := func(back bool) func(t *testing.T) world {
		return func(t *testing.T) world {
			r, _ := route(t)
			return world{r.fixture, func(n int, now time.Time) {
				if n == 1 {
					// Watched while it was up, then silent.
					if err := r.st.TouchNode(ctx, r.nodeID, now.Add(-time.Hour)); err != nil {
						t.Fatal(err)
					}
					watchAt(t, r.svc, now.Add(-time.Hour))
				}
				watchAt(t, r.svc, now)
				if back {
					routeAt(t, r.svc, now)
					if err := r.st.TouchNode(ctx, r.nodeID, now.Add(time.Second)); err != nil {
						t.Fatal(err)
					}
					watchAt(t, r.svc, now.Add(time.Second))
				}
			}}
		}
	}

	producers := map[notify.Kind]func(t *testing.T) world{
		notify.DeployFailed:      deploy(DeployFailed),
		notify.DeploySucceeded:   deploy(DeployDone),
		notify.ServiceDown:       service(func(c *ContainerState, _ int) { c.State, c.Health = "exited", "" }),
		notify.ServiceUnhealthy:  service(func(c *ContainerState, _ int) { c.Health = "unhealthy" }),
		notify.ServiceRestarting: service(func(c *ContainerState, n int) { c.RestartCount = 5 * (n + 1) }),
		notify.ServiceRecovered: func(t *testing.T) world {
			f := newSvcFixture(t, true)
			return world{f.fixture, func(n int, now time.Time) {
				if n == 1 {
					f.report(t, f.with(func(c *ContainerState) { c.State = "exited" }), now.Add(-3*time.Minute))
					f.tick(t, now.Add(-3*time.Minute), notify.ServiceDown)
					if es := f.tick(t, now.Add(-time.Minute), notify.ServiceDown); len(es) != 1 {
						t.Fatalf("service.down = %+v", es)
					}
				}
				f.report(t, f.healthy(), now)
				watchAt(t, f.svc, now)
			}}
		},
		notify.BackupFailed:    backups(false, false),
		notify.BackupRecovered: backups(false, true),
		notify.BackupMissed: func(t *testing.T) world {
			f, _ := backupWatchFixture(t, galerieSpec(t))
			return world{f, func(n int, now time.Time) {
				if n == 1 {
					if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: "db", Target: "local",
						Kind: backup.KindBackup, OK: true, At: now.Add(-60 * time.Hour)}); err != nil {
						t.Fatal(err)
					}
				}
				watchAt(t, f.srv.Service(), now)
			}}
		},
		notify.JobFailed: func(t *testing.T) world {
			r, sc := route(t)
			return world{r.fixture, func(n int, _ time.Time) {
				r.svc.raiseJobFailed(ctx, nil, sc, "a1", "nightly", "run-"+strconv.Itoa(n), "exit "+strconv.Itoa(n))
			}}
		},
		notify.NodeDown:      nodes(false),
		notify.NodeRecovered: nodes(true),
		notify.DiskLow: func(t *testing.T) world {
			f := newSvcFixture(t, true)
			return world{f.fixture, func(n int, now time.Time) {
				rep := f.healthy()
				rep.Disks = []DiskUsage{{Name: "docker", UsedBytes: int64(85 + n), TotalBytes: 100}}
				f.report(t, rep, now)
				watchAt(t, f.svc, now)
			}}
		},
		notify.NodePullGivenUp: func(t *testing.T) world {
			f := newSvcFixture(t, true)
			return world{f.fixture, func(n int, now time.Time) {
				rep := f.with(func(c *ContainerState) {
					c.Error = "container " + c.Name + ": pull image registry.example.net/galerie-api:9: the pull made no progress for 5m0s"
				})
				f.report(t, rep, now)
				watchAt(t, f.svc, now)
			}}
		},
		notify.NodeNetworkConflict: func(t *testing.T) world {
			f := newSvcFixture(t, true)
			return world{f.fixture, func(n int, now time.Time) {
				rep := f.healthy()
				rep.NetworkConflicts = []NetworkConflict{{Network: f.prefix + "default", Range: "10.20.0.0/24"}}
				f.report(t, rep, now)
				watchAt(t, f.svc, now)
			}}
		},
		notify.CleanupFailed: func(t *testing.T) world {
			r, _ := route(t)
			return world{r.fixture, func(n int, _ time.Time) {
				if err := r.node.ReportCleanup(ctx, r.nodeID, model.CleanupResult{RunID: "run-" + strconv.Itoa(n), Error: "engine unreachable"}); err != nil {
					t.Fatal(err)
				}
			}}
		},
		notify.CertExpiring: func(t *testing.T) world {
			r := directFixture(t)
			return world{r.fixture, func(n int, now time.Time) {
				r.svc.watch.certAddr = entryServer(t, selfSigned(t, entryHost, now.Add(10*24*time.Hour)))
				delete(r.svc.watch.last, "cert")
				watchAt(t, r.svc, now)
			}}
		},
		notify.TokenExpiring: func(t *testing.T) world {
			r, sc := route(t)
			return world{r.fixture, func(n int, now time.Time) {
				if n == 1 {
					if _, err := sc.PutAPIToken(ctx, store.APIToken{Hash: "h", ID: "tokci", Kind: kindIntegration, Name: "ci",
						CreatedAt: now.Add(-30 * 24 * time.Hour), ExpiresAt: now.Add(6 * 24 * time.Hour)}); err != nil {
						t.Fatal(err)
					}
				}
				delete(r.svc.watch.last, "tokens")
				watchAt(t, r.svc, now)
			}}
		},
		notify.ChannelDisabled: func(t *testing.T) world {
			r, _ := route(t)
			r.hook(t, r.o1, "bad", false, http.StatusUnauthorized)
			r.rule(t, r.o1, "jobs", RuleRequest{Kinds: []string{"job.failed"}, Channels: []string{"bad"}})
			return world{r.fixture, func(n int, now time.Time) {
				if err := r.svc.UpdateChannel(ctx, adminOf(r.o1), "bad", ChannelUpdate{Enabled: ptr(true)}); err != nil {
					t.Fatal(err)
				}
				r.svc.raise(ctx, nil, r.event(notify.JobFailed, "o1/a1", "job-"+strconv.Itoa(n)))
				for _, d := range []time.Duration{0, 30 * time.Second, 90 * time.Second} {
					r.deliver(t, now.Add(d))
				}
				if c := r.channelNamed(t, r.o1, "bad", false); c.Enabled {
					t.Fatalf("round %d: the channel is still on", n)
				}
			}}
		},
		notify.UpgradeAvailable: func(t *testing.T) world {
			r, _ := route(t)
			r.svc.version = "v0.17.3"
			return world{r.fixture, func(_ int, now time.Time) {
				r.svc.latestCache.mu.Lock()
				r.svc.latestCache.versions, r.svc.latestCache.okAt = []string{"v0.18.0"}, time.Now()
				r.svc.latestCache.mu.Unlock()
				delete(r.svc.watch.last, "releases")
				watchAt(t, r.svc, now)
			}}
		},
		notify.AuditBroken:      func(t *testing.T) world { f := newAuditFixture(t); return world{f.fixture, breakLog(t, f, false)} },
		notify.AuditBoxBroken:   func(t *testing.T) world { f := newAuditFixture(t); return world{f.fixture, breakLog(t, f, false)} },
		notify.AuditAccepted:    func(t *testing.T) world { f := newAuditFixture(t); return world{f.fixture, breakLog(t, f, true)} },
		notify.AuditBoxAccepted: func(t *testing.T) world { f := newAuditFixture(t); return world{f.fixture, breakLog(t, f, true)} },
		// One change of a node's key, noted twice (a retried transaction):
		// keyed on the node and the new key.
		notify.NodeKeyChanged: func(t *testing.T) world {
			r, _ := route(t)
			return world{r.fixture, func(n int, _ time.Time) {
				if err := r.st.Tx(ctx, func(tx *store.Store) error {
					return r.svc.noteKeyChange(ctx, tx, keyChange{nodeID: r.nodeID, nodeName: "box", actor: "node:box",
						action: "node.key_rotate", oldKeyID: "k-old", newKeyID: "k-new"})
				}); err != nil {
					t.Fatal(err)
				}
			}}
		},
	}
	// A server with a flaw, updated with its agent before the recovery is made.
	security := func(fixed bool) func(t *testing.T) world {
		return func(t *testing.T) world {
			s := newSecFixture(t, "v0.4.0", nil)
			return world{s.fixture, func(n int, now time.Time) {
				s.now = now
				s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.4.5")
				if fixed && n == 1 {
					s.now = now.Add(-time.Hour)
					s.write(t, noticeJSON(t, 2, flaw(nil)), nil, "v0.4.5")
					s.pass(t)
					s.svc.version = "v0.4.5"
					s.follows(t, "v0.4.5")
					s.now = now
				}
				restartWatch(s.svc)
				watchAt(t, s.svc, now)
			}}
		}
	}
	// Older upgrade backups in plain text: one message however often the
	// watcher looks.
	producers[notify.PlainBackups] = func(t *testing.T) world {
		s := newSecFixture(t, "v0.4.0", nil)
		if err := upgrade.WriteOldBackupsNote(s.paths.OldBackups, 2); err != nil {
			t.Fatal(err)
		}
		return world{s.fixture, func(n int, now time.Time) {
			delete(s.svc.watch.last, "plain-backups")
			watchAt(t, s.svc, now)
		}}
	}
	producers[notify.ScrubPending] = func(t *testing.T) world {
		r, _ := route(t)
		scrubPendingIn(t, r.fixture)
		return world{r.fixture, func(n int, now time.Time) {
			delete(r.svc.watch.last, "scrub")
			watchAt(t, r.svc, now)
		}}
	}
	// Ten wrong codes after the right password, twice (from two addresses):
	// one message per account and window.
	producers[notify.CodesGuessed] = func(t *testing.T) world {
		r, _ := route(t)
		acc, err := r.st.CreateAccount(ctx, "dana", "hash", false)
		if err != nil {
			t.Fatal(err)
		}
		return world{r.fixture, func(n int, now time.Time) {
			r.svc.codesGuessed(ctx, acc, "192.0.2."+strconv.Itoa(n))
		}}
	}
	// A node over plain HTTP, its mark cleared by a poll over TLS between
	// the two: one message per node while it holds.
	producers[notify.NodeInsecure] = func(t *testing.T) world {
		r, _ := route(t)
		return world{r.fixture, func(n int, now time.Time) {
			if n > 1 {
				pollFrom(t, r.fixture, "100.64.0.2:4000", "100.64.0.1:7700", true)
			}
			pollFrom(t, r.fixture, "100.64.0.2:4000", "100.64.0.1:7700", false)
		}}
	}
	// A node that polls while it applies, at work for over applyStuckAfter
	// at both passes: one message per node while it holds.
	producers[notify.NodeApplyStuck] = func(t *testing.T) world {
		r, _ := route(t)
		return world{r.fixture, func(n int, now time.Time) {
			if n == 1 {
				if err := r.node.PollApplying(ctx, r.nodeID, "v0.20.0"); err != nil {
					t.Fatal(err)
				}
				if err := r.st.TouchNode(ctx, r.nodeID, now.Add(-applyStuckAfter)); err != nil {
					t.Fatal(err)
				}
				watchAt(t, r.svc, now.Add(-applyStuckAfter))
			}
			if err := r.st.TouchNode(ctx, r.nodeID, now); err != nil {
				t.Fatal(err)
			}
			watchAt(t, r.svc, now)
		}}
	}
	producers[notify.SecurityAffected] = security(false)
	producers[notify.SecurityFixed] = security(true)
	for _, k := range notify.Kinds() {
		t.Run(string(k), func(t *testing.T) {
			make := producers[k]
			if make == nil {
				t.Fatalf("%s has no producer here: how often is it sent?", k)
			}
			w := make(t)
			t0 := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
			for n := 1; n <= 2; n++ {
				now := t0.Add(time.Duration(n-1) * 8 * time.Minute)
				w.do(n, now)
				routeAt(t, w.f.srv.Service(), now.Add(3*time.Minute))
			}
			var sent int
			if err := store.Unscoped(w.f.st, "test: count a kind's messages").QueryRowContext(ctx,
				`SELECT COUNT(*) FROM notify_events WHERE kind=? AND state='routed'`, string(k)).Scan(&sent); err != nil {
				t.Fatal(err)
			}
			if sent != 1 {
				t.Errorf("%s made twice in 8 minutes sent %d messages, want 1", k, sent)
			}
		})
	}
}

// breakLog changes o1's log and has it checked; with mend, that was told of
// before, and the entry is as it was again.
func breakLog(t *testing.T, f auditFixture, mend bool) func(int, time.Time) {
	return func(n int, now time.Time) {
		if n == 1 {
			f.sql(t, `UPDATE audit SET target='x' WHERE org_id=? AND seq=2`, f.o1)
			if mend {
				f.check(t, now.Add(-time.Hour).Sub(f.t0), 0, true)
				f.sql(t, `UPDATE audit SET target='s3cret-target' WHERE org_id=? AND seq=2`, f.o1)
			}
		}
		if err := f.svc.CheckAudit(context.Background(), now, 0, true); err != nil {
			t.Error(err)
		}
	}
}
