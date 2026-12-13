package agent

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// fixedSecrets hands the postgres driver a fixed value for every secret.
type fixedSecrets struct{}

func (fixedSecrets) Resolve(context.Context, string, string, string) (string, error) {
	return "test-value", nil
}

func (fixedSecrets) Generate(context.Context, string, string, string, int) (string, error) {
	return "test-value", nil
}

// The two sides agree on a resource's container: the list the server
// builds (api.AppLogContainers) from a real resolved fragment with a
// postgres resource is read by the agent whole, the resource included,
// against the labels the resolver puts on the containers (which Docker
// reports back). A resource's lines carry its container name, as the
// store's formatting does when a line has no service.
func TestAgentLogsReadsWhatTheServerNamesResourceIncluded(t *testing.T) {
	b, err := os.ReadFile("../spec/testdata/galerie.yaml")
	if err != nil {
		t.Fatal(err)
	}
	app, err := spec.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	node := store.Node{ID: "n1", Name: "box", Arch: "amd64", Location: "datacenter", CPUs: 4, MemoryMB: 8192}
	as, _, err := resolve.Resolve(context.Background(), resolve.Input{
		Org: "default", App: app, Deployment: "dep-1", Names: names.NewLegacyTable(app.Name, nil),
		Images: map[string]string{
			"api":   "ghcr.io/x/galerie-api@sha256:aaa",
			"web":   "ghcr.io/x/galerie-web@sha256:bbb",
			"caddy": "ghcr.io/x/galerie-caddy@sha256:ccc",
		},
		Nodes:      []store.Node{node},
		Sizes:      map[string]config.Size{"small": {CPUs: 0.5, MemoryMB: 512}, "medium": {CPUs: 1, MemoryMB: 1024}, "large": {CPUs: 2, MemoryMB: 4096}},
		Vault:      fixedSecrets{},
		DataDriver: postgres.New(fixedSecrets{}, postgres.Options{}),
		Data:       store.DataIdentity{Org: "default", Name: app.Name},
	})
	if err != nil {
		t.Fatal(err)
	}
	frag := as["n1"]
	if frag == nil {
		t.Fatalf("no fragment for n1: %v", as)
	}
	cs := api.AppLogContainers(*frag, "default", app.Name, "")
	rt := &fakeRuntime{logs: map[string][]string{}}
	var db string
	for i, c := range frag.Containers {
		rt.running = append(rt.running, runtime.Observed{Name: c.Name, State: runtime.StateRunning, Labels: c.Labels})
		rt.logs[c.Name] = []string{ts(i) + " line of " + c.Name + "\n"}
		if c.Labels[resolve.LabelResource] == "db" {
			db = c.Name
		}
	}
	var named bool
	for _, c := range cs {
		named = named || c.Name == db
	}
	if db == "" || !named {
		t.Fatalf("the server's list %+v does not name the db container %q", cs, db)
	}
	s := newLogServer(t)
	a := logsAgent(t, s, rt)
	runLogs(t, a, api.NodeLogs{ID: "r1", Org: "default", App: app.Name, Max: 1 << 20, Containers: cs})
	got, ok := s.answer("r1")
	if !ok || got.refusal != "" {
		t.Fatalf("answer = %+v, %v", got, ok)
	}
	if !strings.Contains(got.body, " "+db+" line of "+db+"\n") {
		t.Fatalf("no resource line labelled %s in %q", db, got.body)
	}
	for _, l := range strings.Split(strings.TrimSuffix(got.body, "\n"), "\n") {
		if f := strings.Fields(l); len(f) < 2 || f[1] == "line" {
			t.Fatalf("line without a label: %q", l)
		}
	}
}
