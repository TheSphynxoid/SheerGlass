package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Every form of the driver's account has SheerGlass's own words, which name
// only what the assignment names.
func TestEveryRuntimeEvent(t *testing.T) {
	const secret = "s3cret-in-the-message"
	k := nodeKnows{containers: map[string]subject{"sg-a": {name: "sg-a"}, "sg-b": {name: "sg-b"}},
		networks: map[string]bool{"sg-n": true}, volumes: map[string]bool{"sg-v": true}}
	used := map[int]bool{}
	for text, want := range map[string]string{
		"recreated network sg-n (subnet changed)":                                                                  "Made network sg-n again: its subnet changed.",
		"created network sg-n":                                                                                     "Made network sg-n.",
		"created network " + secret:                                                                                "Made a network.",
		"removed network sg-old (not in the assignment)":                                                           "Removed a network: it is no longer needed.",
		"network sg-old is not in the assignment but was not removed: " + secret:                                   "Did not remove a network, which is no longer needed. " + reasonUnlogged,
		"created volume directory /srv/x for sg-v":                                                                 "Made the directory of volume sg-v.",
		"volume sg-old is no longer assigned; its data is kept at /srv/x":                                          "A volume is no longer used here. Its data is kept.",
		"dropped volume sg-tailnetstate-0123456789abcdef (the tailnet's state of a control server the box left)":   "Removed the tailnet's state of a control server the box left.",
		"volume sg-tailnetstate-0123456789abcdef was not dropped: " + secret:                                       "Did not remove the tailnet's state of a control server the box left; the next apply tries again.",
		"volumes to drop were kept: the containers' binds could not be listed: " + secret:                          "Did not remove the tailnet's state of a control server the box left; the next apply tries again.",
		"wrote file /etc/" + secret + " of container sg-a":                                                         "Wrote a file of container sg-a.",
		"created container sg-a":                                                                                   "Created container sg-a.",
		"started container sg-a (was exited)":                                                                      "Started container sg-a, which was stopped.",
		"recreated container sg-a stop-first (config changed; recreate)":                                           "Replaced container sg-a: stopped the old one, then started the new one.",
		"rolled container sg-a start-first (config changed)":                                                       "Replaced container sg-a without a stop.",
		"removed container sg-old (not in the assignment)":                                                         "Removed a container: it is no longer assigned.",
		"removed container sg-a to recreate network sg-n":                                                          "Removed container sg-a to make network sg-n again.",
		"container sg-o is kept under its old name beside sg-a while the assignment names it as sg-a's old name":   "Kept a container under its old name, beside the new one.",
		"container sg-a was not created: rename to it was not possible: " + secret:                                 "Did not create container sg-a: the old container could not take its name. " + reasonUnlogged,
		"container sg-o kept its name: rename to sg-a failed: permission denied " + secret:                         "Could not rename a container, which keeps its old name and runs on. The node was not allowed to do it: permission denied.",
		"renamed container sg-o back to sg-a (an unfinished update)":                                               "Gave container sg-a its name back after an unfinished update.",
		"renamed container sg-a to sg-b":                                                                           "Renamed container sg-a.",
		"adopted container sg-o as sg-a":                                                                           "Finished an interrupted update of container sg-a.",
		"removed leftover container sg-o (an unfinished update of sg-a)":                                           "Removed what an unfinished update of container sg-a left.",
		"connected container sg-a to network sg-n":                                                                 "Connected container sg-a to network sg-n.",
		"container sg-a could not leave network sg-n: " + secret:                                                   "Could not disconnect container sg-a from network sg-n. " + reasonUnlogged,
		"disconnected container sg-a from network sg-n":                                                            "Disconnected container sg-a from network sg-n.",
		"files directories were not swept: container sg-a mounts /srv/x":                                           "Did not remove old files directories: container sg-a mounts the directory they are in.",
		"files directories were not swept: " + secret:                                                              "Did not remove old files directories. " + reasonUnlogged,
		"files directory /srv/x of container sg-a was not removed: " + secret:                                      "Did not remove an old files directory of container sg-a. " + reasonUnlogged,
		"removed files directory /srv/x of container sg-a (no container mounts it)":                                "Removed an old files directory of container sg-a.",
		"something new: " + secret:                                                                                 eventUnknown,
		"files directory /srv/y of container sg-a was not removed: unlinkat /srv/y: directory not empty " + secret: "Did not remove an old files directory of container sg-a. " + reasonUnlogged,
		"cannot list running containers: list containers: " + secret:                                               "Docker could not say what is on the node." + journalSays,
	} {
		if i := slices.IndexFunc(eventForms, func(f eventForm) bool { return f.match.MatchString(text) }); i >= 0 {
			used[i] = true
		}
		if got := k.takeEvent(eventIn{Event: Event{Kind: eventKindRuntime}, Message: fromOutside(text)}); got != want {
			t.Errorf("%q:\n got %q\nwant %q", text, got, want)
		}
	}
	for i, f := range eventForms {
		if !used[i] {
			t.Errorf("no sample matches %s", f.match)
		}
	}
}

// reportRaw posts body as the node's report, as an agent that knows
// nothing of this server's types does.
func reportRaw(t *testing.T, f *fixture, body string) {
	t.Helper()
	var rep Report // what such an agent marshals
	if err := json.Unmarshal([]byte(body), &rep); err != nil {
		t.Fatal(err)
	}
	if err := f.node.Report(context.Background(), f.nodeID, rep); err != nil {
		t.Fatal(err)
	}
}

// An agent older than the server sends Docker's words: the deployment, the
// event, the notification and every answer carry SheerGlass's.
func TestOldAgentReportClassified(t *testing.T) {
	f := newFixture(t, time.Second)
	dep := deployBlog(t, f)
	a, err := f.node.Assignment(context.Background(), f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	name := objName(t, f.st, org, "blog", "site")
	raw := `start: Error response from daemon: exec: \"` + deploySecret + `\": executable file not found in $PATH: unknown`
	reportRaw(t, f, fmt.Sprintf(`{"generation":%d,"containers":[{"name":%q,"state":"created","error":"%s"}],
		"events":[{"at":"2026-12-01T00:00:00Z","kind":"apply.failed","message":"generation %d: container %s: %s"}]}`,
		a.Generation, name, raw, a.Generation, name, raw))

	want := "The image " + a.Containers[0].Image + " does not have the command, or what the command needs to run."
	if d := latest(t, f, "blog"); d.State != DeployFailed || d.Error != name+": "+want {
		t.Errorf("deployment = %+v", d)
	}
	if e, ok := findEntry(f.platformActions(t), "node.event"); !ok || e.Data["message"] != name+": "+want {
		t.Errorf("node.event = %+v (found %v)", e, ok)
	}
	if es := ofKind(outbox(t, f, org, false), "deploy.failed"); len(es) != 1 || !strings.Contains(es[0].Body, want) {
		t.Errorf("deploy.failed events = %+v", es)
	}
	for what, text := range map[string]string{"the database": wholeDB(t, f), "an API answer": blogAnswers(t, f, dep)} {
		for _, s := range []string{deploySecret, "executable file"} {
			if strings.Contains(text, s) {
				t.Errorf("%s carries %q", what, s)
			}
		}
	}
}

// On a node two organisations share, nothing an organisation puts in its
// container's error, right or wrong about the other's secret, changes what
// anyone is shown.
func TestSharedNodeGuessTellsNothing(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	const theirs = "acm3-shop-s3cret"
	if err := f.vault.Set(ctx, allApps(f.st, acme.ID), "shop", "TOKEN", theirs, "owner"); err != nil {
		t.Fatal(err)
	}
	ours, acmes := objName(t, f.st, org, "shop", "web"), objName(t, f.st, acme.ID, "shop", "web")
	shown := func(guess string) string {
		t.Helper()
		text := "frobnication failed: " + guess
		if err := f.node.Report(ctx, f.nodeID, Report{
			Containers: []ContainerState{{Name: ours, State: "exited", Error: text}, {Name: acmes, State: "exited", Error: text},
				{Name: ingress.CaddyName, State: "exited", Error: text}, {Name: "sg-of-nobody", State: "exited", Error: text}},
			Events: []Event{{At: time.Unix(1, 0), Kind: "runtime", Message: text}, {At: time.Unix(1, 0), Kind: "apply.failed", Message: text}}}); err != nil {
			t.Fatal(err)
		}
		reps, err := f.st.NodeReports(ctx, org)
		if err != nil || len(reps) != 1 {
			t.Fatalf("reports = %+v, %v", reps, err)
		}
		out := reps[0].Body
		for _, o := range []string{org, acme.ID} {
			cs, err := f.srv.Service().ReportedContainers(ctx, OwnerActor(o, SourceCLI))
			if err != nil {
				t.Fatal(err)
			}
			for i := range cs {
				cs[i].ReportedAt = time.Time{}
			}
			out += toJSON(t, cs)
		}
		if strings.Contains(out, guess) || strings.Contains(out, "frobnication") || strings.Contains(out, "redacted") {
			t.Errorf("shown for the guess %q: %s", guess, out)
		}
		return out
	}
	if right, wrong := shown(theirs), shown("not-"+theirs[:4]); right != wrong {
		t.Errorf("a right guess shows\n%s\na wrong one\n%s", right, wrong)
	}
	if db := wholeDB(t, f); strings.Contains(db, theirs) || strings.Contains(db, "frobnication") {
		t.Error("the database carries the message")
	}
}

// A backup or an import that could not run its tool quotes Docker: the
// text is replaced as a whole. One whose tool ran keeps the tool's, redacted.
func TestToolTextQuotingDocker(t *testing.T) {
	f := newFixture(t, time.Second)
	deployBlog(t, f)
	svc, ctx := f.srv.Service(), context.Background()
	take := func(text string) string {
		return svc.takeToolText(ctx, svc.eventScope(org, nil), "blog", fromOutside(text))
	}
	const pre = "A database tool could not do its work in the container. "
	for text, want := range map[string]string{
		"pg_dump: exec in sg-db: Error response from daemon: No such container: abc": pre + "The container no longer exists on the node.",
		"restic: x; export from old-db: frobnication " + deploySecret:                pre + reasonUnknown,
		"exec in sg-db: pg_dump exited with code 1: role " + deploySecret:            "exec in sg-db: pg_dump exited with code 1: role [redacted]",
		"pg_dump: exec in sg-db: context deadline exceeded":                          "A database tool did not finish in time.",
		"exec in sg-db: container is not running":                                    "exec in sg-db: container is not running",
		"restic backup: exit status 1: Fatal: " + deploySecret:                       "restic backup: exit status 1: Fatal: [redacted]",
		"": "",
	} {
		if got := take(text); got != want {
			t.Errorf("%q:\n got %q\nwant %q", text, got, want)
		}
	}
}

// A line of a multi-line secret is removed on its own from minSecretLine
// bytes on; a shorter one is ordinary text.
func TestSecretLinesRedacted(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	line := strings.Repeat("k", minSecretLine)
	if err := f.vault.Set(ctx, allApps(f.st, org), "blog", "KEY", "-----BEGIN-----\r\n  "+line+"\r\n}\nshort: value\n", "owner"); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	got := svc.takeToolText(ctx, svc.eventScope(org, nil), "blog", fromOutside("bad key "+line+" in { short: value }"))
	if want := "bad key [redacted] in { short: value }"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A short secret stored with the newline that ends its file is removed
// where a tool quotes it without.
func TestSecretWithANewlineRedacted(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	svc := f.srv.Service()
	for _, v := range []string{"hunter2-pass\n", "hunter2-pass\r\n", " hunter2-pass \n\n"} {
		if err := f.vault.Set(ctx, allApps(f.st, org), "blog", "PASS", v, "owner"); err != nil {
			t.Fatal(err)
		}
		if got := svc.takeToolText(ctx, svc.eventScope(org, nil), "blog", fromOutside("bad password hunter2-pass, twice")); got != "bad password [redacted], twice" {
			t.Errorf("%q: %q", v, got)
		}
	}
}

// A node's refusal of a copy or a log read is redacted before it is shown.
func TestRefusalRedacted(t *testing.T) {
	f := newFixture(t, time.Second)
	deployBlog(t, f)
	r, err := http.NewRequest(http.MethodPost, "/", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set(HeaderCopyError, "open /data/"+deploySecret+": denied\x01")
	if got := f.srv.Service().takeRefusal(context.Background(), org, "blog", refusalHeader(r)); got != "open /data/[redacted]: denied" {
		t.Errorf("refusal = %q", got)
	}
}

// Printing or encoding a text from outside never gives the text.
func TestOutsideTextNeverPrints(t *testing.T) {
	in := containerStateIn{Error: fromOutside("s3cret")}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, got := range []string{string(b), fmt.Sprintf("%v %+v %#v %s %q %x", in, in, in, in.Error, in.Error, in.Error), fmt.Sprint(in.Error)} {
		if strings.Contains(got, "s3cret") || strings.Contains(got, fmt.Sprintf("%x", "s3cret")) {
			t.Errorf("printed as %s", got)
		}
	}
	// Nor from inside a struct whose field fmt cannot call a method on.
	if got := fmt.Sprintf("%v %+v %#v", copyAnswer{refusal: in.Error}, &copyAnswer{refusal: in.Error}, copyAnswer{refusal: in.Error}); strings.Contains(got, "s3cret") {
		t.Errorf("printed as %s", got)
	}
}

// A database refuses a text from outside, and the refusal does not hold it.
func TestOutsideTextNotStored(t *testing.T) {
	f := newFixture(t, time.Second)
	text := fromOutside("s3cret")
	for name, v := range map[string]any{"a value": text, "a pointer": &text, "a named argument": sql.Named("e", text)} {
		var got any
		err := store.Unscoped(f.st, "test: what a statement does with a text from outside").QueryRowContext(context.Background(), `SELECT @e`, v).Scan(&got)
		if err == nil || strings.Contains(err.Error(), "s3cret") || !strings.Contains(err.Error(), "text from outside is not stored") {
			t.Errorf("%s: stored as %v, error %v", name, got, err)
		}
	}
}

// A body whose text field is no string is refused, and "null" is no text.
func TestOutsideTextDecoded(t *testing.T) {
	for body, want := range map[string]string{`{"state":"failed","error":"a\"b"}`: `a"b`, `{"error":null}`: "", `{}`: ""} {
		var f runFinishIn
		if err := json.Unmarshal([]byte(body), &f); err != nil || f.Error.raw() != want || f.RunFinish.Error != "" {
			t.Errorf("%s: %q, %v, want %q", body, f.Error.raw(), err, want)
		}
	}
	var f runFinishIn
	if err := json.Unmarshal([]byte(`{"error":["s3cret"]}`), &f); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("a list as the text: %v", err)
	}
}

// A run and a cleanup that failed on the node carry the reason, and
// nothing of the node's text, whatever it holds.
func TestRunAndCleanupErrorsClassified(t *testing.T) {
	ctx := context.Background()
	const runID = "rn-00000000000000f2"
	f := newBackupFixture(t, b2Conf)
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	scheduledRun(t, f, runID)
	if err := f.node.FinishRun(ctx, f.nodeID, runID, RunFinish{State: store.RunFailed,
		Error: "could not start the container: run " + runID + ": frobnication " + straddle}); err != nil {
		t.Fatal(err)
	}
	if err := f.node.ReportCleanup(ctx, f.nodeID, model.CleanupResult{RunID: "run-1", Error: "untag a:1: conflict " + straddle}); err != nil {
		t.Fatal(err)
	}
	if err := f.node.BackupResult(ctx, f.nodeID, BackupResult{App: "galerie", Resource: "db", Target: "local",
		Kind: backup.KindBackup, Error: "exec in sg-galerie-db: frobnication " + straddle, At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	db := wholeDB(t, f)
	for _, want := range []string{reasonUnknown, "Docker did not remove an image."} {
		if !strings.Contains(db, want) {
			t.Errorf("the database does not hold %q", want)
		}
	}
	for _, gone := range []string{straddle, "frobnication", "conflict"} {
		if strings.Contains(db, gone) {
			t.Errorf("the database holds %q", gone)
		}
	}
}

// On a node two organisations share, a failure of the node's assignment
// reads the same to both, whoever's network or port it was; the port's
// number shows only to the container that records it. An error about one
// organisation's container tells the other nothing of it.
func TestSharedNodeAssignmentErrors(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	a, _ := nodeAssignment(t, f, f.nodeID)
	ours, acmes := objName(t, f.st, org, "shop", "web"), objName(t, f.st, acme.ID, "shop", "web")
	shown := func(text string) (mine, theirs string) {
		t.Helper()
		if err := f.node.Report(ctx, f.nodeID, Report{Generation: a.Generation, Containers: []ContainerState{
			{Name: ours, State: "created", Error: text}, {Name: acmes, State: "created", Error: text}}}); err != nil {
			t.Fatal(err)
		}
		for o, name := range map[string]string{org: ours, acme.ID: acmes} {
			cs, err := f.srv.Service().ReportedContainers(ctx, OwnerActor(o, SourceCLI))
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range cs {
				if c.Name != name {
					continue
				}
				if o == org {
					mine = c.Error
				} else {
					theirs = c.Error
				}
			}
		}
		return mine, theirs
	}
	nets := map[string]string{}
	for _, n := range a.Networks {
		nets[n.Name] = n.Name
	}
	var first string
	for _, n := range slices.Sorted(maps.Keys(nets)) { // ours, acme's and the box's
		mine, theirs := shown("network " + n + " must be recreated (subnet changed) but run rn-00000000000000a1 uses it; x: a run container uses the network")
		if first == "" {
			first = mine
		}
		if mine != first || theirs != first || !strings.HasPrefix(first, assignmentFailed) {
			t.Errorf("network %s: the default organisation reads %q, acme %q, want %q", n, mine, theirs, first)
		}
	}
	for _, port := range []string{":7001", "10.0.0.1:7002"} {
		for _, holder := range []string{"container " + ours, "container " + acmes, "a host process"} {
			mine, theirs := shown("port " + port + " is held by " + holder)
			if want := assignmentFailed + "a host port in it is already in use."; mine != want || theirs != want {
				t.Errorf("port %s held by %s: %q and %q, want %q", port, holder, mine, theirs, want)
			}
		}
	}
	mine, theirs := shown("container " + acmes + ": start: no space left on device")
	if mine != reasonOther || theirs != "The node's disk is full." {
		t.Errorf("acme's container's error: the default organisation reads %q, acme %q", mine, theirs)
	}
}

// An event, or a container's error, of an earlier generation than the
// stored assignment names no image and no port: they may have been others.
func TestEarlierGenerationNamesNoImage(t *testing.T) {
	k := nodeKnows{generation: 7, containers: map[string]subject{"sg-a": {name: "sg-a", image: "example.net/a:7", ports: []model.PortBinding{{HostPort: 8080}}}}, names: []string{"sg-a"}}
	for text, want := range map[string]string{
		"generation 7: container sg-a: pull image example.net/a:7: manifest unknown":                   "sg-a: The image example.net/a:7 does not exist in its registry.",
		"generation 6: container sg-a: pull image example.net/a:6: manifest unknown":                   "sg-a: The image does not exist in its registry.",
		"generation 6: container sg-a: start: Bind for 0.0.0.0:8080 failed: port is already allocated": "sg-a: A host port it needs is already in use on the node.",
		"container sg-a: pull image example.net/a:6: manifest unknown":                                 "sg-a: The image does not exist in its registry.",
	} {
		if got := k.takeEvent(eventIn{Event: Event{Kind: "apply.failed"}, Message: fromOutside(text)}); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
	f := newFixture(t, time.Second)
	deployBlog(t, f)
	a, err := f.node.Assignment(context.Background(), f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	name := objName(t, f.st, org, "blog", "site")
	for gen, want := range map[int64]string{a.Generation: capital("the image " + a.Containers[0].Image + " does not exist in its registry."), a.Generation - 1: "The image does not exist in its registry."} {
		in := reportIn{Report: Report{Generation: gen}, Containers: []containerStateIn{{ContainerState: ContainerState{Name: name}, Error: fromOutside("pull image x: manifest unknown")}}}
		if got := f.srv.Service().takeReport(context.Background(), f.st, f.nodeID, in).Containers[0].Error; got != want {
			t.Errorf("generation %d: %q, want %q", gen, got, want)
		}
	}
}
