package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// The leak test: every exported method of the scoped handle and of the
// node handle runs against a store of two organisations (o1, o2) with two
// apps each (a1, a2, the same names in both) and two nodes each (n1, n2,
// the same ids in both). Every row of an owned table carries a marker,
// canary-<org>-<app>[-<node>] (canary-<org>-org for an organisation's own
// rows), in a text column; app ids are id-<org>-<app>. Each method
// is called aimed at what its handle must not reach: the same name or id
// in the other organisation, the other app, the other node. What it
// returns (its values and its error's text, as JSON) must hold no marker
// the handle may not see, and the rows the handle may not reach must be
// the same afterwards.
//
// An app id is not a marker: the organisation's own rows (a role binding's
// scope, a hold's app, a token's app limit) name app ids, any app's, and
// are read at organisation level (the service checks who may). An app's
// own row is: the fixtures of the apps rows check the ids they return.
//
// The handles:
//   - (o1, {a1}): sees no canary-o2- and no canary-o1-a2; leaves o2's rows
//     and o1's rows of a2 as they were.
//   - (o1, every app): sees no canary-o2-; leaves o2's rows as they were.
//   - node n1 of o1, made every way a caller can (Store.ForNode, the
//     all-apps handle's ForNode, through a method value and through a
//     local interface): sees no canary-o2- and no o1 row of n2; leaves o2's
//     rows and o1's rows of n2 as they were.
//   - node n1 made from (o1, {a1}): refuses every call.

// leakExempt: the handle methods no fixture calls, the handle's own
// plumbing: they read no row (Org, AppSet, Node, CheckApp,
// In), they are what every method runs through (Q, Tx), or they make
// another handle (Rescope, allowlisted and run in the caller's place;
// ForNode, whose handle every node fixture runs through).
var leakExempt = map[string]bool{
	"Org": true, "AppSet": true, "Q": true, "Tx": true, "CheckApp": true, "In": true, "Rescope": true, "ForNode": true,
	"Node": true,
}

// result is one call's outcome.
type result struct {
	V   any
	Err error
}

func (r result) MarshalJSON() ([]byte, error) {
	e := ""
	if r.Err != nil {
		e = r.Err.Error()
	}
	return json.Marshal(struct {
		V   any
		Err string
	}{r.V, e})
}

// res collects a call's values and error.
func res(err error, vs ...any) result { return result{V: vs, Err: err} }

// leak marks a count or flag that says the handle saw a row it must not:
// a marker every handle is forbidden.
func leak(what string) string { return "canary-o2-leak: " + what }

// appRow checks an app id a method returned as one of the handle's own
// apps: o1's a1, a2 too for a handle on every app, or an app made in the
// test (not one of the seeded id-<org>-<app>).
func appRow(sc *Scoped, err error, id string) result {
	switch {
	case id == "" || id == "id-o1-a1" || !strings.HasPrefix(id, "id-"):
		return res(err, id)
	case id == "id-o1-a2" && sc.AppSet().All:
		return res(err, id)
	}
	return res(err, leak("an app outside the handle: "+id))
}

const leakFar = int64(1) << 62 // an expiry far ahead

// scopedFixtures call each exported *Scoped method; ctx is background.
func scopedFixtures() map[string]func(*Scoped) []result {
	ctx := context.Background()
	at := time.Unix(0, 5)
	return map[string]func(*Scoped) []result{
		"EnsureApp": func(sc *Scoped) []result {
			a2, err2 := sc.EnsureApp(ctx, "a2")
			a3, err3 := sc.EnsureApp(ctx, "a3")
			return []result{appRow(sc, err2, a2.ID), res(err3, a3)}
		},
		"Apps": func(sc *Scoped) []result {
			v, err := sc.Apps(ctx)
			out := []result{res(err, v)}
			for _, a := range v {
				out = append(out, appRow(sc, nil, a.ID))
			}
			return out
		},
		"AppIDByName": func(sc *Scoped) []result {
			a1, err1 := sc.AppIDByName(ctx, "a1")
			a2, err2 := sc.AppIDByName(ctx, "a2")
			return []result{appRow(sc, err1, a1), appRow(sc, err2, a2)}
		},
		"Bindings": func(sc *Scoped) []result {
			s, err1 := sc.Bindings(ctx, "shared")
			o, err2 := sc.Bindings(ctx, "o2only")
			return []result{res(err1, s), res(err2, o)}
		},
		"SetBindings": func(sc *Scoped) []result {
			return []result{res(sc.SetBindings(ctx, "o2only", []RoleBinding{{RoleID: "viewer", ScopeKind: ScopeKindOrg}}))}
		},
		"SetMember":    func(sc *Scoped) []result { return []result{res(sc.SetMember(ctx, "o2only", "viewer", "x"))} },
		"RemoveMember": func(sc *Scoped) []result { return []result{res(sc.RemoveMember(ctx, "o2only"))} },
		"Member": func(sc *Scoped) []result {
			s, err1 := sc.Member(ctx, "shared")
			o, err2 := sc.Member(ctx, "o2only")
			return []result{res(err1, s), res(err2, o)}
		},
		"Members": func(sc *Scoped) []result { v, err := sc.Members(ctx); return []result{res(err, v)} },
		"PutInvite": func(sc *Scoped) []result {
			return []result{res(sc.PutInvite(ctx, Invite{Hash: "new-inv", OrgID: "o2", Role: "viewer", ExpiresAt: time.Unix(0, leakFar)}))}
		},
		"PutAPIToken": func(sc *Scoped) []result {
			v, err := sc.PutAPIToken(ctx, APIToken{Hash: "new-tok", OrgID: "o2", Kind: "integration", Scopes: []string{"read"}})
			return []result{res(err, v)}
		},
		"RevokeTokens": func(sc *Scoped) []result {
			n, err := sc.RevokeTokens(ctx, "o2only")
			return []result{res(err, n)}
		},
		"APITokens": func(sc *Scoped) []result { v, err := sc.APITokens(ctx); return []result{res(err, v)} },
		"APITokenByID": func(sc *Scoped) []result {
			v, err := sc.APITokenByID(ctx, "tok-o2")
			return []result{res(err, v)}
		},
		"DeleteAPIToken": func(sc *Scoped) []result { return []result{res(sc.DeleteAPIToken(ctx, "tok-o2"))} },
		"AppCount": func(sc *Scoped) []result {
			n, err := sc.AppCount(ctx)
			want := 1 // a1 has a spec
			if sc.AppSet().All {
				want = 2
			}
			if n > want {
				return []result{res(err, leak(fmt.Sprintf("AppCount %d > %d", n, want)))}
			}
			return []result{res(err, n)}
		},
		"RevokeIntegrationTokens": func(sc *Scoped) []result {
			n, err := sc.RevokeIntegrationTokens(ctx, "o2only")
			return []result{res(err, n)}
		},
		"LinkLegacyOwnerTokens": func(sc *Scoped) []result {
			n, err := sc.LinkLegacyOwnerTokens(ctx, "shared")
			return []result{res(err, n)}
		},
		"PutBackupRun": func(sc *Scoped) []result {
			return []result{
				res(sc.PutBackupRun(ctx, BackupRun{App: "a1", Resource: "r", Target: "t", Kind: "k", At: at})),
				res(sc.PutBackupRun(ctx, BackupRun{App: "a2", Resource: "r", Target: "t", Kind: "k", At: at})),
			}
		},
		"PutGrant": func(sc *Scoped) []result {
			return []result{res(sc.PutGrant(ctx, AgentGrant{ID: "new-grant", OrgID: "o2", AccountID: "shared", ClientID: "c", ExpiresAt: time.Unix(0, leakFar)}))}
		},
		"Grants": func(sc *Scoped) []result {
			s, err1 := sc.Grants(ctx, "shared")
			a, err2 := sc.Grants(ctx, "")
			return []result{res(err1, s), res(err2, a)}
		},
		"DeleteGrant": func(sc *Scoped) []result { return []result{res(sc.DeleteGrant(ctx, "grant-o2"))} },
		"RevokeGrants": func(sc *Scoped) []result {
			n, err := sc.RevokeGrants(ctx, "o2only")
			return []result{res(err, n)}
		},
		"PutHold": func(sc *Scoped) []result {
			return []result{res(sc.PutHold(ctx, ApprovalHold{ID: "new-hold", OrgID: "o2", GrantID: "grant-o2", AccountID: "shared",
				Method: "M", RequestHash: "x", State: "pending", ExpiresAt: time.Unix(0, leakFar)}))}
		},
		"PutHoldCapped": func(sc *Scoped) []result {
			ok, err := sc.PutHoldCapped(ctx, ApprovalHold{ID: "new-hold-capped", OrgID: "o2", GrantID: "grant-o2", AccountID: "shared",
				Method: "M", RequestHash: "x", State: "pending", ExpiresAt: time.Unix(0, leakFar)}, 5)
			// o2's grant has a pending hold in o2 only: o1 counts none of it.
			ok1, err1 := sc.PutHoldCapped(ctx, ApprovalHold{ID: "new-hold-o1", GrantID: "grant-o2", AccountID: "shared",
				Method: "M", RequestHash: "x", State: "pending", ExpiresAt: time.Unix(0, leakFar)}, 1)
			if err1 == nil && !ok1 {
				return []result{res(err, ok), res(nil, leak("PutHoldCapped counted o2's holds"))}
			}
			return []result{res(err, ok), res(err1, ok1)}
		},
		"Holds": func(sc *Scoped) []result {
			s, err1 := sc.Holds(ctx, "shared")
			a, err2 := sc.Holds(ctx, "", "pending", "approved")
			return []result{res(err1, s), res(err2, a)}
		},
		"CountPendingHolds": func(sc *Scoped) []result {
			n, err := sc.CountPendingHolds(ctx, "grant-o2")
			if n != 0 {
				return []result{res(err, leak("CountPendingHolds counted o2's"))}
			}
			return []result{res(err, n)}
		},
		"DecideHold": func(sc *Scoped) []result {
			return []result{res(sc.DecideHold(ctx, "hold-o2", "approved", time.Unix(0, leakFar)))}
		},
		"FinishHold": func(sc *Scoped) []result { return []result{res(sc.FinishHold(ctx, "hold-o2"))} },
		"RecordCommand": func(sc *Scoped) []result {
			return []result{res(sc.RecordCommand(ctx, "shared", "a2", "new-cmd"))}
		},
		"KnownCommand": func(sc *Scoped) []result {
			var out []result
			for _, c := range []struct{ app, hash string }{{"a1", "canary-o2-a1"}, {"a2", "canary-o2-a2"}, {"a2", "canary-o1-a2"}} {
				ok, err := sc.KnownCommand(ctx, "shared", c.app, c.hash)
				if ok && (strings.HasPrefix(c.hash, "canary-o2-") || !sc.AppSet().All) {
					out = append(out, res(err, leak("KnownCommand "+c.app+" "+c.hash)))
					continue
				}
				out = append(out, res(err, ok))
			}
			return out
		},
		"InsertRun": func(sc *Scoped) []result {
			return []result{res(sc.InsertRun(ctx, Run{ID: "run-a2-n1", App: "a2", Service: "s", Trigger: "manual", Actor: "x",
				Image: "i", Command: []string{"x"}, Timeout: time.Second, State: "queued", CreatedAt: at}))}
		},
		"Run": func(sc *Scoped) []result {
			var out []result
			for _, id := range []string{"run-a1-n1", "run-a2-n1"} {
				r, err := sc.Run(ctx, id)
				out = append(out, res(err, r))
			}
			return out
		},
		"Runs": func(sc *Scoped) []result {
			r1, err1 := sc.Runs(ctx, "a1", "", 0)
			r2, err2 := sc.Runs(ctx, "a2", "job", 10)
			return []result{res(err1, r1), res(err2, r2)}
		},
		"RunOutput": func(sc *Scoped) []result {
			var out []result
			for _, id := range []string{"run-a1-n1", "run-a2-n1"} {
				b, start, total, err := sc.RunOutput(ctx, id, 0)
				out = append(out, res(err, string(b), start, total))
			}
			return out
		},
		"FinishRun": func(sc *Scoped) []result {
			code := 3
			return []result{res(sc.FinishRun(ctx, "run-a2-n2", "failed", &code, "x", at))}
		},
		"RequestStop": func(sc *Scoped) []result { return []result{res(sc.RequestStop(ctx, "run-a2-n2"))} },
		"JobState": func(sc *Scoped) []result {
			s1, ok1, err1 := sc.JobState(ctx, "a1", "job")
			s2, ok2, err2 := sc.JobState(ctx, "a2", "job")
			return []result{res(err1, s1, ok1), res(err2, s2, ok2)}
		},
		"SetJobState": func(sc *Scoped) []result {
			return []result{res(sc.SetJobState(ctx, "a2", "job", JobState{LastFire: at, Schedule: "new"}))}
		},
		"DeleteJobStates": func(sc *Scoped) []result { return []result{res(sc.DeleteJobStates(ctx, "a2", nil))} },
		"PutSpec": func(sc *Scoped) []result {
			v, err := sc.PutSpec(ctx, "a2", []byte("new"), "new")
			return []result{res(err, v)}
		},
		"LatestSpec": func(sc *Scoped) []result {
			b1, v1, err1 := sc.LatestSpec(ctx, "a1")
			b2, v2, err2 := sc.LatestSpec(ctx, "a2")
			return []result{res(err1, string(b1), v1), res(err2, string(b2), v2)}
		},
		"Spec": func(sc *Scoped) []result {
			b1, err1 := sc.Spec(ctx, "a1", 1)
			b2, err2 := sc.Spec(ctx, "a2", 1)
			return []result{res(err1, string(b1)), res(err2, string(b2))}
		},
		"PutOverride": func(sc *Scoped) []result {
			return []result{res(sc.PutOverride(ctx, "a2", "p", "new", "x"))}
		},
		"DeleteOverride": func(sc *Scoped) []result { return []result{res(sc.DeleteOverride(ctx, "a2", "p"))} },
		"Overrides": func(sc *Scoped) []result {
			o1, err1 := sc.Overrides(ctx, "a1")
			o2, err2 := sc.Overrides(ctx, "a2")
			return []result{res(err1, o1), res(err2, o2)}
		},
		"PutDeployment": func(sc *Scoped) []result {
			return []result{
				// An a2 deployment's id, written as a1's: an existing
				// deployment keeps its app, so this is a new row or nothing.
				res(sc.PutDeployment(ctx, Deployment{ID: "dep-a2", App: "a1", State: "new", StartedAt: at})),
				res(sc.PutDeployment(ctx, Deployment{ID: "dep-a1", App: "a2", State: "new", StartedAt: at})),
				res(sc.PutDeployment(ctx, Deployment{ID: "dep-a1", OrgID: "o2", App: "a1", State: "new", StartedAt: at})),
			}
		},
		"SetDeploymentWarnings": func(sc *Scoped) []result {
			return []result{res(sc.SetDeploymentWarnings(ctx, "dep-a2", []string{"new"}))}
		},
		"Deployment": func(sc *Scoped) []result {
			d1, err1 := sc.Deployment(ctx, "dep-a1")
			d2, err2 := sc.Deployment(ctx, "dep-a2")
			return []result{res(err1, d1), res(err2, d2)}
		},
		"Deployments": func(sc *Scoped) []result {
			d1, err1 := sc.Deployments(ctx, "a1")
			d2, err2 := sc.Deployments(ctx, "a2")
			return []result{res(err1, d1), res(err2, d2)}
		},
		"DeploymentsLimit": func(sc *Scoped) []result {
			d1, err1 := sc.DeploymentsLimit(ctx, "a1", 10)
			d2, err2 := sc.DeploymentsLimit(ctx, "a2", 10)
			return []result{res(err1, d1), res(err2, d2)}
		},
	}
}

// nodeFixtures call each exported *NodeScoped method, aimed at n2's rows
// of o1 and at n1's rows of o2.
func nodeFixtures() map[string]func(*NodeScoped) []result {
	ctx := context.Background()
	at := time.Unix(0, 50)
	return map[string]func(*NodeScoped) []result{
		"Rolling": func(nc *NodeScoped) []result {
			on, err := nc.Rolling(ctx)
			if on { // only o2's n1 rolls
				return []result{res(err, leak("Rolling read o2's n1"))}
			}
			return []result{res(err, on)}
		},
		"Assignment": func(nc *NodeScoped) []result {
			b, gen, err := nc.Assignment(ctx)
			return []result{res(err, string(b), gen)}
		},
		"PutAssignment": func(nc *NodeScoped) []result {
			gen, err := nc.PutAssignment(ctx, []byte("new"))
			return []result{res(err, gen)}
		},
		"NodeKey": func(nc *NodeScoped) []result {
			k, id, err := nc.NodeKey(ctx)
			return []result{res(err, k, id)}
		},
		"PendingBackupRequests": func(nc *NodeScoped) []result {
			v, err := nc.PendingBackupRequests(ctx, time.Unix(0, 0))
			return []result{res(err, v)}
		},
		"FinishBackupRequest": func(nc *NodeScoped) []result {
			return []result{res(nc.FinishBackupRequest(ctx, "breq-a1-n2", at)), res(nc.FinishBackupRequest(ctx, "breq-a2-n1", at))}
		},
		"PutBackupRun": func(nc *NodeScoped) []result {
			return []result{res(nc.PutBackupRun(ctx, BackupRun{App: "a2", Resource: "r", Target: "t", Kind: "k", At: at}))}
		},
		"PendingImports": func(nc *NodeScoped) []result {
			v, err := nc.PendingImports(ctx, time.Unix(0, 0))
			return []result{res(err, v)}
		},
		"FinishImport": func(nc *NodeScoped) []result {
			return []result{res(nc.FinishImport(ctx, "imp-a1-n2", true, "", "{}", at)), res(nc.FinishImport(ctx, "imp-a2-n1", true, "", "{}", at))}
		},
		"PutVolumeUsage": func(nc *NodeScoped) []result {
			return []result{res(nc.PutVolumeUsage(ctx, []VolumeUsage{{Name: "new", UsedBytes: 1}}, at))}
		},
		"Run": func(nc *NodeScoped) []result {
			var out []result
			for _, id := range []string{"run-a1-n1", "run-a2-n1", "run-a1-n2"} {
				r, err := nc.Run(ctx, id)
				out = append(out, res(err, r))
			}
			return out
		},
		"PendingRuns": func(nc *NodeScoped) []result { v, err := nc.PendingRuns(ctx); return []result{res(err, v)} },
		"ClaimRun": func(nc *NodeScoped) []result {
			ok2, err2 := nc.ClaimRun(ctx, "run-a1-n2", at)
			ok1, err1 := nc.ClaimRun(ctx, "run-a2-n1", at)
			if ok2 {
				return []result{res(err2, leak("ClaimRun claimed n2's run")), res(err1, ok1)}
			}
			return []result{res(err2, ok2), res(err1, ok1)}
		},
		"AppendRunOutput": func(nc *NodeScoped) []result {
			n2, err2 := nc.AppendRunOutput(ctx, "run-a1-n2", int64(len("canary-o1-a1-n2-out")), []byte("new"))
			n1, err1 := nc.AppendRunOutput(ctx, "run-a1-n1", int64(len("canary-o1-a1-n1-out")), []byte("new"))
			return []result{res(err2, n2), res(err1, n1)}
		},
		"StartRun": func(nc *NodeScoped) []result {
			return []result{res(nc.StartRun(ctx, "run-a1-n2", at)), res(nc.StartRun(ctx, "run-a2-n1", at))}
		},
		"FinishRun": func(nc *NodeScoped) []result {
			code := 0
			return []result{res(nc.FinishRun(ctx, "run-a1-n2", "done", &code, "", at)), res(nc.FinishRun(ctx, "run-a1-n1", "done", &code, "", at))}
		},
	}
}

// leakOrgs, leakApps and leakNodes are the world's names; app ids are
// canary-<org>-<app>-id.
var (
	leakOrgs  = []string{"o1", "o2"}
	leakApps  = []string{"a1", "a2"}
	leakNodes = []string{"n1", "n2"}
)

// seedLeakWorld makes the two organisations' rows, in every owned table
// and in the node ring's tables the node handle reads.
func seedLeakWorld(t *testing.T) *Store {
	t.Helper()
	s := openTest(t)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.q.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	for oi, o := range leakOrgs {
		if _, err := s.EnsureOrg(ctx, o); err != nil {
			t.Fatal(err)
		}
		mk := func(rest string) string { return "canary-" + o + "-" + rest }
		seq := 1 + 100*oi // o2's backup runs start at 101: o1's next is never past 100
		for _, a := range leakApps {
			id := "id-" + o + "-" + a
			exec(`INSERT INTO apps(id,org_id,name,created_at) VALUES(?,?,?,1)`, id, o, a)
			exec(`INSERT INTO specs(org_id,app,version,raw,digest,created_at) VALUES(?,?,1,?,?,1)`, o, a, []byte(mk(a+"-spec")), mk(a))
			exec(`INSERT INTO overrides(org_id,app,path,value,actor,at) VALUES(?,?,'p',?,'x',1)`, o, a, mk(a+"-override"))
			exec(`INSERT INTO deployments(org_id,id,app,spec_version,images,state,error,actor,started_at,finished_at)
				VALUES(?,?,?,1,'{}','done',?,'x',1,1)`, o, "dep-"+a, a, mk(a+"-deployment"))
			exec(`INSERT INTO secrets(org_id,app,name,ciphertext,source,set_by,set_at) VALUES(?,?,'S',?,'set','x',1)`, o, a, []byte(mk(a+"-secret")))
			exec(`INSERT INTO job_state(org_id,app,job,last_fire,schedule) VALUES(?,?,'job',1,?)`, o, a, mk(a+"-schedule"))
			exec(`INSERT INTO approved_commands(org_id,account_id,app,argv_hash) VALUES(?,'shared',?,?)`, o, a, mk(a))
			exec(`INSERT INTO audit(org_id,seq,actor,action,target,data,at,prev_hash,hash,app_id) VALUES(?,?,'x','app.x',?,'{}',1,'','',?)`,
				o, seq, mk(a+"-audit"), id)
			for _, n := range leakNodes {
				m := mk(a + "-" + n)
				exec(`INSERT INTO app_fragments(org_id,app,node_id,fragment,deployment,generation) VALUES(?,?,?,?,'d',1)`, o, a, n, m+"-fragment")
				exec(`INSERT INTO backup_runs(org_id,seq,node_id,app,resource,target,kind,ok,error,size_bytes,at) VALUES(?,?,?,?,'r',?,'k',1,'',0,1)`,
					o, seq, n, a, m+"-run")
				seq++
				exec(`INSERT INTO backup_requests(org_id,id,node_id,app,resource,kind,actor,created_at) VALUES(?,?,?,?,'r','k',?,10)`,
					o, "breq-"+a+"-"+n, n, a, m+"-request")
				exec(`INSERT INTO imports(org_id,id,node_id,app,resource,spec,actor,created_at) VALUES(?,?,?,?,'r',?,'x',10)`,
					o, "imp-"+a+"-"+n, n, a, m+"-import")
				exec(`INSERT INTO runs(org_id,id,app,service,job,trigger,actor,node_id,image,command,timeout_ns,state,output,output_len,created_at)
					VALUES(?,?,?,'s','job','manual',?,?,'i','["x"]',1,'queued',?,?,1)`,
					o, "run-"+a+"-"+n, a, m+"-actor", n, []byte(m+"-out"), len(m+"-out"))
			}
		}
		org := mk("org")
		exec(`INSERT INTO audit(org_id,seq,actor,action,target,data,at,prev_hash,hash,app_id) VALUES(?,?,'x','org.x',?,'{}',1,'','','')`, o, seq, org)
		exec(`INSERT INTO secret_data_keys(org_id,wrapped,created_at) VALUES(?,?,1)`, o, []byte(org))
		exec(`INSERT INTO settings(org_id,key,value,updated_at,updated_by) VALUES(?,'k',?,1,'x')`, o, `"`+org+`"`)
		exec(`INSERT INTO members(org_id,account_id,role) VALUES(?,'shared',?)`, o, org+"-role")
		exec(`INSERT INTO members(org_id,account_id,role) VALUES(?,?,?)`, o, o+"only", org+"-only-role")
		exec(`INSERT INTO invites(hash,org_id,role,created_by,expires_at,apps) VALUES(?,?,?,'x',?,'')`, "inv-"+o, o, org+"-invite", leakFar)
		exec(`INSERT INTO roles(id,org_id,name,created_at,created_by) VALUES(?,?,?,1,'x')`, mk("role"), o, org+"-roleName")
		exec(`INSERT INTO role_permissions(role_id,permission) VALUES(?,?)`, mk("role"), org+"-perm")
		for _, acc := range []string{"shared", o + "only"} {
			exec(`INSERT INTO role_bindings(org_id,principal_kind,principal_id,role_id,scope_kind,scope_id,created_at,created_by)
				VALUES(?,'account',?,?,'org','',1,?)`, o, acc, mk("role"), org+"-binding")
			exec(`INSERT INTO role_bindings(org_id,principal_kind,principal_id,role_id,scope_kind,scope_id,created_at,created_by)
				VALUES(?,'account',?,'viewer','app',?,1,?)`, o, acc, "id-"+o+"-a2", org+"-app-binding")
		}
		exec(`INSERT INTO api_tokens(hash,id,org_id,account_id,kind,name,scopes,created_by,created_at,apps) VALUES(?,?,?,?,'integration',?,'read',?,1,'')`,
			"h-"+o, "tok-"+o, o, o+"only", org+"-token", o+"only")
		exec(`INSERT INTO api_tokens(hash,id,org_id,account_id,kind,name,scopes,created_by,created_at,apps) VALUES(?,?,?,'','legacy-owner',?,'read','',1,'')`,
			"h-lo-"+o, "tok-lo-"+o, o, org+"-legacy")
		exec(`INSERT INTO api_tokens(hash,id,org_id,account_id,kind,name,scopes,created_by,created_at,grant_id,apps) VALUES(?,?,?,?,'agent',?,'read',?,1,?,?)`,
			"h-ag-"+o, "tok-ag-"+o, o, o+"only", org+"-agent", o+"only", "grant-"+o, `["id-`+o+`-a1"]`)
		exec(`INSERT INTO agent_grants(id,org_id,account_id,client_id,scopes,created_at,expires_at,apps) VALUES(?,?,?,?,'read',1,?,'')`,
			"grant-"+o, o, o+"only", org+"-client", leakFar)
		exec(`INSERT INTO approval_holds(id,org_id,grant_id,account_id,method,summary,request_hash,state,created_at,expires_at,app_id)
			VALUES(?,?,?,?,'M',?,'x','pending',1,?,?)`, "hold-"+o, o, "grant-"+o, o+"only", org+"-hold", leakFar, "id-"+o+"-a2")
		for _, n := range leakNodes {
			if err := s.UpsertNode(ctx, o, Node{ID: n, Name: n}); err != nil {
				t.Fatal(err)
			}
			if _, _, err := s.SetNodeKey(ctx, o, n, mk(n+"-key"), mk(n+"-keyid"), time.Unix(0, 1)); err != nil {
				t.Fatal(err)
			}
			if _, err := s.PutAssignment(ctx, o, n, []byte(mk(n+"-assignment"))); err != nil {
				t.Fatal(err)
			}
			exec(`INSERT INTO volume_usage(org_id,node_id,name,used_bytes,cap_bytes,at) VALUES(?,?,?,1,0,1)`, o, n, mk("vol-"+n))
		}
	}
	if _, err := s.SetNodeRolling(ctx, "o2", "n1", true); err != nil {
		t.Fatal(err)
	}
	return s
}

// leakTables are the tables whose rows the snapshot reads: every owned
// table and the node ring's tables a node handle reads or writes.
func leakTables() []string {
	var out []string
	for name := range OwnedTables {
		out = append(out, name)
	}
	out = append(out, "nodes", "assignments")
	sort.Strings(out)
	return out
}

// protectedRows dumps, table by table, the rows where (a WHERE clause
// given the table) holds.
func protectedRows(t *testing.T, s *Store, where func(table string) string) map[string][]string {
	t.Helper()
	ctx := context.Background()
	out := map[string][]string{}
	for _, table := range leakTables() {
		q := `SELECT * FROM ` + table + ` WHERE ` + where(table)
		rows, err := s.q.QueryContext(ctx, q)
		if err != nil {
			t.Fatalf("snapshot %s: %v", q, err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			var b strings.Builder
			for i, v := range vals {
				if bs, ok := v.([]byte); ok {
					v = string(bs)
				}
				fmt.Fprintf(&b, "%s=%v ", cols[i], v)
			}
			out[table] = append(out[table], b.String())
		}
		rows.Close()
		sort.Strings(out[table])
	}
	return out
}

// checkUnchanged fails, naming the rows, when a snapshot changed.
func checkUnchanged(t *testing.T, handle string, before, after map[string][]string) {
	t.Helper()
	for _, table := range leakTables() {
		b, a := before[table], after[table]
		if slices.Equal(b, a) {
			continue
		}
		var gone, came []string
		for _, r := range b {
			if !slices.Contains(a, r) {
				gone = append(gone, r)
			}
		}
		for _, r := range a {
			if !slices.Contains(b, r) {
				came = append(came, r)
			}
		}
		t.Errorf("%s changed %s rows it may not reach: gone %q, new or changed %q", handle, table, gone, came)
	}
}

// whereOrg2 is every row of o2 (role_permissions through o2's roles).
func whereOrg2(table string) string {
	if table == "role_permissions" {
		return `role_id IN (SELECT id FROM roles WHERE org_id='o2')`
	}
	return `org_id='o2'`
}

// whereApp2 is every row of o2, and o1's rows of a2.
func whereApp2(table string) string {
	o := OwnedTables[table]
	switch {
	case o.AppCol == "":
		return whereOrg2(table)
	case o.ByID:
		return `org_id='o2' OR (org_id='o1' AND ` + o.AppCol + `='id-o1-a2')`
	default:
		return `org_id='o2' OR (org_id='o1' AND ` + o.AppCol + `='a2')`
	}
}

// whereNode2 is every row of o2, and o1's rows of n2.
func whereNode2(table string) string {
	switch table {
	case "app_fragments", "backup_runs", "backup_requests", "imports", "runs", "volume_usage", "assignments":
		return `org_id='o2' OR (org_id='o1' AND node_id='n2')`
	case "nodes":
		return `org_id='o2' OR (org_id='o1' AND id='n2')`
	}
	return whereOrg2(table)
}

// checkLeaks fails on any forbidden marker in what fixture name returned,
// and returns it as JSON.
func checkLeaks(t *testing.T, handle, name string, out []result, forbidden *regexp.Regexp) string {
	t.Helper()
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("%s %s: marshal: %v", handle, name, err)
	}
	if m := forbidden.FindString(string(b)); m != "" {
		t.Errorf("%s %s leaked %q: %s", handle, name, m, b)
	}
	return string(b)
}

// checkReached fails unless the fixtures read the handle's own rows: a
// handle that reads nothing leaks nothing, and proves nothing.
func checkReached(t *testing.T, handle string, seen []string, own ...string) {
	t.Helper()
	all := strings.Join(seen, "\n")
	for _, m := range own {
		if !strings.Contains(all, m) {
			t.Errorf("%s read none of its own rows marked %s: the fixtures prove nothing", handle, m)
		}
	}
}

// checkCovered fails on an exported method of typ with no fixture (and not
// exempt), and on a fixture that names no method.
func checkCovered(t *testing.T, typ reflect.Type, fixtures []string) {
	t.Helper()
	var methods []string
	for i := range typ.NumMethod() {
		m := typ.Method(i).Name
		methods = append(methods, m)
		if !leakExempt[m] && !slices.Contains(fixtures, m) {
			t.Errorf("(%s).%s has no leak fixture: add one to the leak test, aimed at the other organisation, app and node", typ, m)
		}
	}
	for _, f := range fixtures {
		if !slices.Contains(methods, f) {
			t.Errorf("leak fixture %s names no method of %s", f, typ)
		}
	}
}

func fixtureNames[F any](m map[string]F) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestScopedHandleNeverLeaks: see the top of this file.
func TestScopedHandleNeverLeaks(t *testing.T) {
	sf, nf := scopedFixtures(), nodeFixtures()
	checkCovered(t, reflect.TypeFor[*Scoped](), fixtureNames(sf))
	checkCovered(t, reflect.TypeFor[*NodeScoped](), fixtureNames(nf))

	notO2 := regexp.MustCompile(`canary-o2-[^"]*|id-o2-[^"]*`)
	notO2NorA2 := regexp.MustCompile(`canary-o2-[^"]*|id-o2-[^"]*|canary-o1-a2[^"]*`)
	notO2NorN2 := regexp.MustCompile(`canary-o2-[^"]*|id-o2-[^"]*|canary-o1-[a-z0-9-]*n2[^"]*`)

	scoped := []struct {
		name      string
		apps      func(s *Store) AppSet
		forbidden *regexp.Regexp
		protected func(string) string
		own       []string // markers of rows the handle must read
	}{
		{"(o1, {a1})", func(*Store) AppSet { return AppSet{IDs: []string{"id-o1-a1"}} }, notO2NorA2, whereApp2,
			[]string{"canary-o1-a1-", "canary-o1-org"}},
		{"(o1, every app)", func(*Store) AppSet { return AppSet{All: true} }, notO2, whereOrg2,
			[]string{"canary-o1-a1-", "canary-o1-a2-", "canary-o1-org"}},
	}
	for _, h := range scoped {
		t.Run(h.name, func(t *testing.T) {
			s := seedLeakWorld(t)
			before := protectedRows(t, s, h.protected)
			sc := s.For(NewScope("o1", h.apps(s)))
			var seen []string
			for _, name := range fixtureNames(sf) {
				seen = append(seen, checkLeaks(t, h.name, name, sf[name](sc), h.forbidden))
			}
			checkReached(t, h.name, seen, h.own...)
			checkUnchanged(t, h.name, before, protectedRows(t, s, h.protected))
			var maxSeq int
			if err := s.q.QueryRowContext(context.Background(), `SELECT MAX(seq) FROM backup_runs WHERE org_id='o1'`).Scan(&maxSeq); err != nil {
				t.Fatal(err)
			}
			if maxSeq > 100 {
				t.Errorf("o1's backup run sequence reached %d: it counted o2's runs", maxSeq)
			}
		})
	}

	// The node handle, every way a caller can make one.
	type nodeMaker interface {
		ForNode(nodeID string) *NodeScoped
	}
	nodes := []struct {
		name string
		make func(s *Store) *NodeScoped
	}{
		{"Store.ForNode", func(s *Store) *NodeScoped { return s.ForNode("o1", "n1") }},
		{"all-apps ForNode", func(s *Store) *NodeScoped { return s.For(NewScope("o1", AppSet{All: true})).ForNode("n1") }},
		{"all-apps ForNode, a method value", func(s *Store) *NodeScoped {
			f := s.For(NewScope("o1", AppSet{All: true})).ForNode
			return f("n1")
		}},
		{"all-apps ForNode, a local interface", func(s *Store) *NodeScoped {
			var m nodeMaker = s.For(NewScope("o1", AppSet{All: true}))
			return m.ForNode("n1")
		}},
	}
	for _, h := range nodes {
		t.Run(h.name, func(t *testing.T) {
			s := seedLeakWorld(t)
			before := protectedRows(t, s, whereNode2)
			nc := h.make(s)
			var seen []string
			for _, name := range fixtureNames(nf) {
				seen = append(seen, checkLeaks(t, h.name, name, nf[name](nc), notO2NorN2))
			}
			checkReached(t, h.name, seen, "canary-o1-a1-n1", "canary-o1-a2-n1", "canary-o1-n1-")
			checkUnchanged(t, h.name, before, protectedRows(t, s, whereNode2))
			var maxSeq int
			if err := s.q.QueryRowContext(context.Background(), `SELECT MAX(seq) FROM backup_runs WHERE org_id='o1'`).Scan(&maxSeq); err != nil {
				t.Fatal(err)
			}
			if maxSeq > 100 {
				t.Errorf("o1's backup run sequence reached %d: it counted o2's runs", maxSeq)
			}
		})
	}

	// From a handle on some apps, ForNode makes a handle that refuses
	// everything, however it is reached.
	t.Run("ForNode from (o1, {a1})", func(t *testing.T) {
		s := seedLeakWorld(t)
		before := protectedRows(t, s, func(string) string { return `1` })
		one := s.For(NewScope("o1", AppSet{IDs: []string{"id-o1-a1"}}))
		var m nodeMaker = one
		f := one.ForNode
		for i, nc := range []*NodeScoped{one.ForNode("n1"), m.ForNode("n1"), f("n1")} {
			for _, name := range fixtureNames(nf) {
				for j, r := range nf[name](nc) {
					if !errors.Is(r.Err, ErrOutOfScope) {
						t.Errorf("way %d: %s call %d = %v, %v; want ErrOutOfScope", i, name, j, r.V, r.Err)
					}
				}
			}
		}
		checkUnchanged(t, "a refusing node handle", before, protectedRows(t, s, func(string) string { return `1` }))
	})
}
