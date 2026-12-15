package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/build"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"net/http"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Messages as Docker and the agent word them, by the reason each has.
var reasonSamples = map[string][]string{
	"network held by a run":               {"network sg-shop must be recreated (subnet changed) but run rn-1 uses it"},
	"network held by a foreign container": {"network sg-shop must be recreated (subnet changed) but container other uses it, which SheerGlass does not manage"},
	"name held by a foreign object": {"container sg-shop-web exists and is not managed by SheerGlass; rename or remove it by hand",
		"container sg-shop-web exists and is a run container; rename or remove it by hand"},
	"dependency not ready": {"dependency sg-shop-db not ready after 2m0s (starting)", "dependency sg-shop-db: inspect: boom"},
	"no health check":      {"new container sg-x-next-1: no health check: running is not healthy; removed it, the running one is kept"},
	"unhealthy":            {"not healthy after 1m0s (unhealthy)", "health check in sg-shop-web failed (exit code 7)"},
	"image not open to the organisation": {"image example.net/app:1 is on this node, but this organisation's registry login gives no access to it",
		"image example.net/app:1: cannot check this organisation's access: boom"},
	"registry login file": {"registry auth file /root/.docker/config.json: unexpected end of JSON input"},
	"dependency cycle":    {"dependency cycle: sg-a, sg-b"},
	"environment refused": {"env has an empty name", "env variable A contains NUL"},
	"port wanted twice":   {"host port 8080 is also wanted by container sg-b"},
	"port not valid":      {"invalid port binding 0:0", `host ip "x" is not an IP address`},
	"fixed address refused": {"address 10.0.0.9 on sg-edge: not in 10.1.0.0/16",
		"alternate address 10.0.0.9 on sg-edge: not an IPv4 address"},
	"network settings refused":     {`network sg-shop: subnet "x": no '/'`},
	"mount refused":                {`mount at "x": the container path must be absolute`, "mounts volume sg-v, which is not in the assignment"},
	"network not given":            {"joins network sg-n, which is not in the assignment"},
	"sealed values":                {"cannot open sealed container sg-shop-web env TOKEN (sealed to key abc)"},
	"would remove every container": {"generation 3 would remove all 4 running containers; redeploy with confirm_remove_all to allow it"},
	"assignment not saved":         {"generation 3 not applied: cannot persist it: no space left on device"},
	"run past its deadline":        {"the run's deadline passed before it could start"},
	"run's container gone":         {"the run's container disappeared", "the run's container was not found on the node"},
	"run never started":            {"the container never started"},
	"run not complete":             {"could not start the container: run rn-1: no command"},
	"image record unreadable":      {"images.json cannot be read: nothing is removed without the image record"},
	"agent fault":                  {"recovered from a panic: runtime error: index out of range"},
	"container name in use":        {`create: Error response from daemon: Conflict. The container name "/sg-x" is already in use by container "abc"`},
	"no space":                     {"pull image example.net/app:1: write /var/lib/docker/x: no space left on device"},
	"out of memory":                {"start: OCI runtime create failed: cannot allocate memory: unknown"},
	"rate limit":                   {"pull image nginx:1: toomanyrequests: You have reached your pull rate limit"},
	"login refused": {"pull image example.net/app:1: Error response from daemon: pull access denied for app, repository does not exist or may require 'docker login'",
		"pull image example.net/app:1: unauthorized: authentication required"},
	"wrong processor":         {"pull image example.net/app:1: no matching manifest for linux/arm64 in the manifest list entries", "start: exec /app: exec format error"},
	"image missing":           {"pull image example.net/app:1: manifest unknown", "create: Error response from daemon: No such image: example.net/app:1", "pull image example.net/app:1: failed to resolve reference: example.net/app:1: not found"},
	"image name not valid":    {"pull image A B: invalid reference format"},
	"registry unreachable":    {`pull image example.net/app:1: Get "https://example.net/v2/": dial tcp: lookup example.net: no such host`, "pull image example.net/app:1: context deadline exceeded"},
	"port in use":             {"port 8080/tcp is held by container other", "start: driver failed programming external connectivity: Bind for 0.0.0.0:8080 failed: port is already allocated"},
	"address ranges":          {"create network sg-shop: Error response from daemon: Pool overlaps with other one on this address space"},
	"command missing":         {`start: exec: "serve": executable file not found in $PATH: unknown`, "start: OCI runtime create failed: exec: \"/app\": stat /app: no such file or directory: unknown"},
	"device missing":          {"start: could not select device driver \"nvidia\" with capabilities: [[gpu]]"},
	"permission denied":       {`start: exec: "/app": permission denied: unknown`},
	"network missing":         {"start: network sg-shop not found", "could not start the container: run rn-1: network sg-shop does not exist"},
	"volume missing":          {"could not start the container: run rn-1: volume sg-v has no directory at /srv/x"},
	"container missing":       {"inspect: Error response from daemon: No such container: abc"},
	"engine not answering":    {"cannot list running containers: Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?", "list containers: boom"},
	"start timed out":         {"start: context deadline exceeded"},
	"cancelled":               {"stop: context canceled"},
	"files":                   {"files directory /srv/x: boom"},
	"volume":                  {"volume sg-v: chown /srv/x: boom"},
	"network":                 {"join network sg-shop: boom"},
	"image removal":           {"untag example.net/app:1: conflict: boom"},
	"replaced container left": {"rolled start-first, but the old container sg-x-old-1 was not removed: boom"},
	"rename":                  {"adopt leftover container sg-x-next-1: rename: boom"},
}

// Every reason is found by the messages that have it, and what it says
// holds nothing of the message.
func TestEveryDockerReason(t *testing.T) {
	const secret = "s3cret-in-the-message"
	subj := subject{name: "sg-shop-web", image: "registry.example.net/shop:2", ports: []int{8443}}
	seen := map[string]bool{}
	for _, r := range dockerReasons {
		if seen[r.name] {
			t.Errorf("two reasons are called %q", r.name)
		}
		seen[r.name] = true
		if len(reasonSamples[r.name]) == 0 {
			t.Errorf("reason %q has no sample", r.name)
		}
		for _, text := range reasonSamples[r.name] {
			for _, text := range []string{text, text + " " + secret, secret + ": " + text} {
				i := slices.IndexFunc(dockerReasons, func(r dockerReason) bool { return r.match.MatchString(text) })
				if i < 0 || dockerReasons[i].name != r.name {
					got := "none"
					if i >= 0 {
						got = dockerReasons[i].name
					}
					t.Errorf("%q: reason %q, want %q", text, got, r.name)
					continue
				}
				got := classify(text, subj, true)
				if want := r.say(subj); got != want && got != want+runningKept {
					t.Errorf("%q: %q, want %q", text, got, want)
				}
				for _, bad := range []string{secret, "boom", "example.net/app:1", "8080", "rn-1", "not found", "no snapshot"} {
					if strings.Contains(got, bad) {
						t.Errorf("%q: the sentence holds %q: %q", text, bad, got)
					}
				}
			}
		}
	}
	for name := range reasonSamples {
		if !seen[name] {
			t.Errorf("a sample for %q, which is no reason", name)
		}
	}
	if got := classify("frobnication: "+secret, subj, true); got != reasonUnknown {
		t.Errorf("an unknown message: %q", got)
	}
	if got := takeContainerError(outsideText("container sg-acme-web: port is already allocated "+secret), subj); got != reasonOther {
		t.Errorf("another container's error: %q", got)
	}
	if got := takeContainerError("container sg-shop-web: port is already allocated", subj); got != "A host port it needs is already in use on the node (8443)." {
		t.Errorf("its own error, with its name: %q", got)
	}
}

// Every form of the driver's account has SheerGlass's own words, which name
// only what the assignment names.
func TestEveryRuntimeEvent(t *testing.T) {
	const secret = "s3cret-in-the-message"
	k := nodeKnows{containers: map[string]subject{"sg-a": {name: "sg-a"}, "sg-b": {name: "sg-b"}},
		networks: map[string]bool{"sg-n": true}, volumes: map[string]bool{"sg-v": true}}
	used := map[int]bool{}
	for text, want := range map[string]string{
		"recreated network sg-n (subnet changed)":                                                                "Made network sg-n again: its subnet changed.",
		"created network sg-n":                                                                                   "Made network sg-n.",
		"created network " + secret:                                                                              "Made a network.",
		"removed network sg-old (not in the assignment)":                                                         "Removed a network: it is no longer needed.",
		"network sg-old is not in the assignment but was not removed: " + secret:                                 "Did not remove a network, which is no longer needed. " + reasonUnlogged,
		"created volume directory /srv/x for sg-v":                                                               "Made the directory of volume sg-v.",
		"volume sg-old is no longer assigned; its data is kept at /srv/x":                                        "A volume is no longer used here. Its data is kept.",
		"wrote file /etc/" + secret + " of container sg-a":                                                       "Wrote a file of container sg-a.",
		"created container sg-a":                                                                                 "Created container sg-a.",
		"started container sg-a (was exited)":                                                                    "Started container sg-a, which was stopped.",
		"recreated container sg-a stop-first (config changed; recreate)":                                         "Replaced container sg-a: stopped the old one, then started the new one.",
		"rolled container sg-a start-first (config changed)":                                                     "Replaced container sg-a without a stop.",
		"removed container sg-old (not in the assignment)":                                                       "Removed a container: it is no longer assigned.",
		"removed container sg-a to recreate network sg-n":                                                        "Removed container sg-a to make network sg-n again.",
		"container sg-o is kept under its old name beside sg-a while the assignment names it as sg-a's old name": "Kept a container under its old name, beside the new one.",
		"container sg-a was not created: rename to it was not possible: " + secret:                               "Did not create container sg-a: the old container could not take its name. " + reasonUnlogged,
		"container sg-o kept its name: rename to sg-a failed: permission denied " + secret:                       "Could not rename a container, which keeps its old name and runs on. The node was not allowed to do it: permission denied.",
		"renamed container sg-o back to sg-a (an unfinished update)":                                             "Gave container sg-a its name back after an unfinished update.",
		"renamed container sg-a to sg-b":                                                                         "Renamed container sg-a.",
		"adopted container sg-o as sg-a":                                                                         "Finished an interrupted update of container sg-a.",
		"removed leftover container sg-o (an unfinished update of sg-a)":                                         "Removed what an unfinished update of container sg-a left.",
		"connected container sg-a to network sg-n":                                                               "Connected container sg-a to network sg-n.",
		"container sg-a could not leave network sg-n: " + secret:                                                 "Could not disconnect container sg-a from network sg-n. " + reasonUnlogged,
		"disconnected container sg-a from network sg-n":                                                          "Disconnected container sg-a from network sg-n.",
		"files directories were not swept: container sg-a mounts /srv/x":                                         "Did not remove old files directories: container sg-a mounts the directory they are in.",
		"files directories were not swept: " + secret:                                                            "Did not remove old files directories. " + reasonUnlogged,
		"files directory /srv/x of container sg-a was not removed: " + secret:                                    "Did not remove an old files directory of container sg-a. " + reasonUnlogged,
		"removed files directory /srv/x of container sg-a (no container mounts it)":                              "Removed an old files directory of container sg-a.",
		"something new: " + secret:                                                                               eventUnknown,
		"files directory /srv/y of container sg-a was not removed: rename x: " + secret:                          "Did not remove an old files directory of container sg-a. Docker could not rename a container during the update.",
		"cannot list running containers: " + secret:                                                              "Docker on the node does not answer.",
	} {
		if i := slices.IndexFunc(eventForms, func(f eventForm) bool { return f.match.MatchString(text) }); i >= 0 {
			used[i] = true
		}
		if got := k.takeEvent(eventIn{Event: Event{Kind: eventKindRuntime}, Message: outsideText(text)}); got != want {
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

	want := "There is no such command in the image " + a.Containers[0].Image + "."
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
		return svc.takeToolText(ctx, svc.eventScope(org, nil), "blog", outsideText(text))
	}
	const pre = "A database tool could not be run in the container. "
	for text, want := range map[string]string{
		"pg_dump: exec in sg-db: Error response from daemon: No such container: abc": pre + "The container no longer exists on the node.",
		"restic: x; export from old-db: frobnication " + deploySecret:                pre + reasonUnknown,
		"exec in sg-db: pg_dump exited with code 1: role " + deploySecret:            "exec in sg-db: pg_dump exited with code 1: role [redacted]",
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
	got := svc.takeToolText(ctx, svc.eventScope(org, nil), "blog", outsideText("bad key "+line+" in { short: value }"))
	if want := "bad key [redacted] in { short: value }"; got != want {
		t.Errorf("got %q, want %q", got, want)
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
	in := containerStateIn{Error: "s3cret"}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, got := range []string{string(b), fmt.Sprintf("%v %+v %#v %s %q %x", in, in, in, in.Error, in.Error, in.Error), fmt.Sprint(in.Error)} {
		if strings.Contains(got, "s3cret") || strings.Contains(got, fmt.Sprintf("%x", "s3cret")) {
			t.Errorf("printed as %s", got)
		}
	}
}

// intakeFile is the one file that may read an outsideText.
const intakeFile = "nodetext.go"

// outsideReads type-checks this package with the extra sources and lists
// the places out of intakeFile that turn an outsideText into something
// else, index or range over one, or read the refusal header.
func outsideReads(t *testing.T, extra map[string]string) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}", ".")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list -export: %v: %s", err, errb.String())
	}
	exports := map[string]string{}
	for sc := bufio.NewScanner(&out); sc.Scan(); {
		if path, file, ok := strings.Cut(sc.Text(), "\t"); ok && file != "" {
			exports[path] = file
		}
	}
	fset := token.NewFileSet()
	dir, err := build.ImportDir(".", 0) // the files of this system
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	add := func(name string, src any) {
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	for _, p := range dir.GoFiles {
		add(p, nil)
	}
	for name, src := range extra {
		add(name, src)
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}}
	conf := types.Config{Importer: importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		file, ok := exports[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(file)
	})}
	pkg, err := conf.Check("github.com/TheSphynxoid/sheerglass/internal/api", fset, files, info)
	if err != nil {
		t.Fatal(err)
	}
	outside := pkg.Scope().Lookup("outsideText").Type()
	is := func(e ast.Expr) bool { return types.Identical(types.Unalias(info.TypeOf(e)), outside) }
	var found []string
	for _, f := range files {
		if fset.Position(f.Pos()).Filename == intakeFile {
			continue
		}
		hit := func(n ast.Node, what string) {
			found = append(found, fset.Position(n.Pos()).String()+": "+what)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				if info.Types[n.Fun].IsType() && len(n.Args) == 1 && is(n.Args[0]) && !is(n.Fun) {
					hit(n, "converts an outsideText")
				}
				if sel, ok := n.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Get" && len(n.Args) == 1 {
					if id, ok := n.Args[0].(*ast.Ident); ok && id.Name == "HeaderCopyError" {
						hit(n, "reads the refusal header (use refusalHeader)")
					}
				}
			case *ast.IndexExpr:
				if tv := info.Types[n.X]; tv.IsValue() && is(n.X) {
					hit(n, "indexes an outsideText")
				}
			case *ast.RangeStmt:
				if is(n.X) {
					hit(n, "ranges over an outsideText")
				}
			}
			return true
		})
	}
	return found
}

// Text from outside becomes a plain string in the intake file alone, where
// Docker's is replaced and the other tools' is redacted.
func TestOutsideTextReadOnlyAtIntake(t *testing.T) {
	for _, f := range outsideReads(t, nil) {
		t.Errorf("%s: only %s may read text from outside (take it through a take function there)", f, intakeFile)
	}
	planted := outsideReads(t, map[string]string{"planted.go": `package api
import "net/http"
type otherText string
func plantedA(c containerStateIn) string { return string(c.Error) }
func plantedB(t outsideText) otherText { return otherText(t) }
func plantedC(t outsideText) []byte { return []byte(t) }
func plantedD(t outsideText) byte { return t[0] }
func plantedE(t outsideText) (n int) { for range t { n++ }; return n }
func plantedF(r *http.Request) string { return r.Header.Get(HeaderCopyError) }
func plantedOK(t outsideText) bool { return t != "" && outsideText(t) != "x" }
`})
	if len(planted) != 6 {
		t.Errorf("the guard finds %d of 6 planted reads: %v", len(planted), planted)
	}
}

// nodeBodies is what the handlers a node calls decode.
var nodeBodies = []any{reportIn{}, backupResultIn{}, importResultIn{}, runFinishIn{}, cleanupResultIn{}, RegisterRequest{}}

// plainNodeStrings lists every string a node sends that is no outsideText,
// with the reason it is no free text.
var plainNodeStrings = map[string]string{
	"RegisterRequest.node.name":         "the node's name, checked at registration",
	"RegisterRequest.node.arch":         "a constant of the agent's build",
	"RegisterRequest.node.location":     "the operator's setting for the node",
	"RegisterRequest.node.availability": "the operator's setting for the node",
	"RegisterRequest.node.disks.mount":  "hardware as the system lists it, no message",
	"RegisterRequest.node.gpus.model":   "hardware as the system lists it, no message",
	"RegisterRequest.public_key":        "a key, decoded or refused",
	"reportIn.public_key":               "a key, decoded or dropped, never stored with the report",
	"reportIn.key_proof":                "a challenge's answer, never stored",
	"reportIn.containers.name":          "a Docker object's name",
	"reportIn.containers.state":         "one of Docker's container states",
	"reportIn.containers.health":        "one of Docker's health states",
	"reportIn.events.kind":              "a constant of the agent's",
	"reportIn.volumes.name":             "a volume's name",
	"reportIn.registry_hosts":           "host names of the node's registry logins",
	"reportIn.upgrade.event":            "one of upgradeEvents, else the record is dropped",
	"reportIn.upgrade.node":             "replaced by the node's own id",
	"reportIn.upgrade.from":             "a version",
	"reportIn.upgrade.to":               "a version",
	"reportIn.upgrade.server":           "replaced by nothing",
	"reportIn.upgrade.agent":            "one of upgradeParts, else the record is dropped",
	"reportIn.upgrade.backup":           "a directory on the box",
	"reportIn.edge_gateway":             "an address, parsed",
	"reportIn.disks.name":               "docker or data",
	"backupResultIn.request_id":         "an id this server gave",
	"backupResultIn.org":                "matched against the node's jobs",
	"backupResultIn.app":                "matched against the node's jobs",
	"backupResultIn.resource":           "matched against the node's jobs",
	"backupResultIn.target":             "matched against the node's jobs",
	"backupResultIn.kind":               "one of the kinds of run",
	"importResultIn.request_id":         "an id this server gave",
	"importResultIn.app":                "matched against the import",
	"importResultIn.resource":           "matched against the import",
	"importResultIn.kind":               "matched against the import",
	"importResultIn.mismatched":         "names of the app's own tables",
	"importResultIn.snapshot":           "a restic snapshot's id",
	"runFinishIn.state":                 "one of the end states, else refused",
	"cleanupResultIn.run_id":            "checked against cleanupIDRe",
	"cleanupResultIn.request_id":        "checked against cleanupIDRe",
	"cleanupResultIn.removed.ref":       "an image's reference",
	"cleanupResultIn.removed.id":        "an image's id",
	"cleanupResultIn.kept":              "checked against cleanupReasonRe",
}

// nodeStrings lists the JSON paths under t that hold a string which is no
// outsideText, as encoding/json sees them: of two fields of one name, the
// less nested.
func nodeStrings(t reflect.Type, path string, add func(path string)) {
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array:
		nodeStrings(t.Elem(), path, add)
	case reflect.Map:
		nodeStrings(t.Key(), path, add)
		nodeStrings(t.Elem(), path, add)
	case reflect.Interface:
		add(path)
	case reflect.String:
		if t != reflect.TypeFor[outsideText]() {
			add(path)
		}
	case reflect.Struct:
		if t == reflect.TypeFor[time.Time]() {
			return
		}
		byName := map[string]reflect.StructField{}
		for _, f := range reflect.VisibleFields(t) {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "-" || !f.IsExported() || (f.Anonymous && name == "") {
				continue
			}
			if name == "" {
				name = f.Name
			}
			if old, ok := byName[name]; !ok || len(f.Index) < len(old.Index) {
				byName[name] = f
			}
		}
		for name, f := range byName {
			nodeStrings(f.Type, path+"."+name, add)
		}
	}
}

// A string a node sends is an outsideText, or listed with the reason it is
// no free text.
func TestNodeBodiesHoldNoFreeText(t *testing.T) {
	var known []string // the wire types nodeBodies decodes
	found := map[string]bool{}
	for _, b := range nodeBodies {
		rt := reflect.TypeOf(b)
		known = append(known, goTypeName(rt))
		if rt.Field(0).Anonymous {
			known = append(known, goTypeName(rt.Field(0).Type))
		}
		nodeStrings(rt, rt.Name(), func(p string) { found[p] = true })
	}
	for p := range found {
		if plainNodeStrings[p] == "" {
			t.Errorf("%s is text a node sends: make it an outsideText (%s), or list it here with the reason it is no free text", p, intakeFile)
		}
	}
	for p := range plainNodeStrings {
		if !found[p] {
			t.Errorf("%s is listed, and no node sends it", p)
		}
	}
	for _, rt := range routeTable {
		if rt.class != ClassNode || rt.doc.In == nil {
			continue
		}
		if n := goTypeName(reflect.TypeOf(rt.doc.In)); !slices.Contains(known, n) {
			t.Errorf("%s decodes %s from a node: add what it decodes to nodeBodies", rt.pattern, n)
		}
	}
	// The walk sees a new field, and one that a shadow hides.
	type wire struct {
		Error string `json:"error"`
		Note  string `json:"note"`
	}
	type wireIn struct {
		wire
		Error outsideText `json:"error"`
	}
	var got []string
	nodeStrings(reflect.TypeFor[wireIn](), "w", func(p string) { got = append(got, p) })
	if !slices.Equal(got, []string{"w.note"}) {
		t.Errorf("the walk finds %v, want w.note alone", got)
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
