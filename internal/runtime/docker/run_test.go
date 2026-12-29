package docker

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
	"github.com/moby/moby/client/pkg/versions"

	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

var runLabels = map[string]string{resolve.LabelManaged: "true", resolve.LabelRun: "rn-0a1b", resolve.LabelApp: "shop"}

func TestStaleSkipsRunContainers(t *testing.T) {
	cs := []container.Summary{
		summary("sg-shop-web", managedLabels, container.StateRunning),
		summary("sg-shop-old", managedLabels, container.StateExited),
		summary("sg-shop_run_0a1b", runLabels, container.StateRunning),
		summary("sg-shop_run_0a1c", map[string]string{resolve.LabelManaged: "true", resolve.LabelRun: "rn-0a1c", resolve.LabelApp: "shop"}, container.StateExited),
	}
	got := stale(cs, []model.Container{{Name: "sg-shop-web"}}, nil, nil)
	if len(got) != 1 || containerName(got[0]) != "sg-shop-old" {
		t.Fatalf("stale = %v, want only sg-shop-old", got)
	}
	// An assignment with no containers at all still leaves runs alone.
	for _, s := range stale(cs, nil, nil, nil) {
		if isRunContainer(s) {
			t.Fatalf("stale lists run container %s", containerName(s))
		}
	}
}

func TestNameConflictsIgnoresRunContainers(t *testing.T) {
	a := &model.Assignment{Containers: []model.Container{{Name: "sg-shop-web"}}}
	cs := []container.Summary{
		summary("sg-shop-web", managedLabels, container.StateRunning),
		summary("sg-shop_run_0a1b", runLabels, container.StateRunning),
	}
	if err := nameConflicts(a, cs, nil, nil); err != nil {
		t.Fatalf("a run container beside the service is not a conflict: %v", err)
	}
	// A container under the service's name is never a run, whatever labels
	// its image gave it: it is the service's own container, no conflict.
	cs = []container.Summary{summary("sg-shop-web", runLabels, container.StateRunning)}
	if err := nameConflicts(a, cs, nil, nil); err != nil {
		t.Fatalf("the service's container with an image's run label: %v", err)
	}
}

// fakeEngine answers the Engine API calls StartRun and dropNetwork make,
// recording every call that changes something.
type fakeEngine struct {
	mu         sync.Mutex
	containers []container.Summary
	networks   []network.Inspect
	images     bool
	changes    []string // "METHOD path" of create, start, stop, kill, delete
	created    []client.ContainerCreateOptions
	// startStatus, if set, answers container starts; netRemoveStatus
	// network removals.
	startStatus, netRemoveStatus int
	// startFails, live, refuses the start of the containers it names that
	// it created itself, as
	// Docker refuses an entrypoint that isn't there; neverHealthy names
	// containers whose health check never passes.
	startFails, neverHealthy map[string]bool
	// netIP, when valid, is the address a created container has on each
	// network it is created on (for the agent's HTTP probe).
	netIP netip.Addr
	// listEntered, if set, is closed by the first container list, which
	// then waits for release to be closed.
	listEntered, release chan struct{}
	// live makes the fake keep state: a create adds a container, a start
	// runs it, a stop and a delete stop and remove it, and a rename that
	// takes a name another container holds is refused with Docker's 409.
	// renameFail answers a rename to a name with its status. startedAt
	// is each container's start time (by id), for inspect. calls records
	// every call, reads included.
	live       bool
	renameFail map[string]int
	startedAt  map[string]string
	stopT      map[string]string // container id -> the stop timeout asked for ("t")
	calls      []string
	nextID     int
	// api is the API version the engine speaks ("" is 1.52). One below
	// 1.52 (Docker before 29) leaves health out of the container list, and
	// one below 1.44 (before 25) refuses a container on two networks.
	// gone are the containers (by id) listed but removed by the time they
	// are inspected.
	api  string
	gone map[string]bool
	// info is the body of GET /info ("" answers none); pull, if set,
	// answers an image pull.
	info string
	pull func(w http.ResponseWriter, r *http.Request)
	// imagesExcept are the images that are not on the node though images
	// says they all are.
	imagesExcept map[string]bool
	// distribution, if set, answers a registry's access check.
	distribution func(w http.ResponseWriter, r *http.Request)
	// mounts are the mounts each container (by id) was created with.
	mounts map[string][]mount.Mount
	// refuseStart and refuseDelete, live, refuse the start and the removal
	// of the containers they name by id, with a 500.
	refuseStart, refuseDelete map[string]bool
	// execHang, live, keeps an exec's output open until its caller goes
	// (or execStop is closed), the exec running meanwhile as process
	// execPID; execStarted is closed once one is.
	execHang    bool
	execPID     int
	execStarted chan struct{}
	execStop    chan struct{}
	// gateways, live, is each network's IPv4 gateway, given to the
	// endpoints of a created container. execOut, live, answers an exec
	// (the container as named in the request, and the command) with its
	// output and exit code; execRuns holds them by exec id.
	gateways map[string]netip.Addr
	execOut  func(container string, cmd []string) (string, int)
	execRuns map[string]execRun
	// pid, live, is the process id inspect gives a running container.
	// inspectHold keeps an inspect of the container it names (as asked
	// for) waiting until its channel is closed.
	pid         int
	inspectHold map[string]chan struct{}
	// sandboxKey is the SandboxKey inspect gives every container.
	sandboxKey string
}

type execRun struct {
	out  string
	code int
}

// stdFrame is out as one frame of Docker's multiplexed stdout stream.
func stdFrame(out string) []byte {
	b := []byte{1, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[4:], uint32(len(out)))
	return append(b, out...)
}

var versioned = regexp.MustCompile(`^/v[0-9.]+`)

func (f *fakeEngine) client(t *testing.T) *client.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := versioned.ReplaceAllString(r.URL.Path, "")
		if r.Method == http.MethodGet && p == "/containers/json" {
			f.mu.Lock()
			entered := f.listEntered
			f.listEntered = nil
			f.mu.Unlock()
			if entered != nil {
				close(entered)
				<-f.release
			}
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, r.Method+" "+p)
		api := cmp.Or(f.api, "1.52")
		w.Header().Set("Api-Version", api)
		w.Header().Set("Content-Type", "application/json")
		write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		notFound := func() {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"message":"no such object"}`))
		}
		find := func(ref string) int {
			return slices.IndexFunc(f.containers, func(c container.Summary) bool { return c.ID == ref || containerName(c) == ref })
		}
		id := strings.Split(strings.TrimPrefix(p, "/containers/"), "/")[0]
		switch {
		case p == "/_ping":
			w.Write([]byte("OK"))
		case r.Method == http.MethodGet && p == "/info" && f.info != "":
			w.Write([]byte(f.info))
		case r.Method == http.MethodPost && p == "/images/create" && f.pull != nil:
			pull := f.pull
			f.mu.Unlock()
			defer f.mu.Lock()
			pull(w, r)
		case strings.HasPrefix(p, "/distribution/") && f.distribution != nil:
			check := f.distribution
			f.mu.Unlock()
			defer f.mu.Lock()
			check(w, r)
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/rename"):
			f.changes = append(f.changes, r.Method+" "+p)
			to := r.URL.Query().Get("name")
			if st := f.renameFail[to]; st != 0 {
				w.WriteHeader(st)
				w.Write([]byte(`{"message":"rename refused by the engine"}`))
				return
			}
			i := find(id)
			if f.live && i < 0 {
				notFound()
				return
			}
			if f.live && find(to) >= 0 {
				w.WriteHeader(http.StatusConflict)
				w.Write([]byte(`{"message":"Conflict. The container name \"/` + to + `\" is already in use"}`))
				return
			}
			if i >= 0 {
				f.containers[i].Names = []string{"/" + to}
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && p != "/containers/json" && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/json"):
			if ch := f.inspectHold[id]; ch != nil {
				f.mu.Unlock()
				<-ch
				f.mu.Lock()
			}
			i := find(id)
			if i < 0 || f.gone[f.containers[i].ID] {
				notFound()
				return
			}
			c := f.containers[i]
			st := &container.State{Status: c.State, Running: c.State == container.StateRunning, StartedAt: f.startedAt[c.ID]}
			if st.Running {
				st.Pid = f.pid
			}
			if c.Health != nil {
				st.Health = &container.Health{Status: c.Health.Status}
			}
			ir := container.InspectResponse{ID: c.ID, Name: "/" + containerName(c), State: st,
				Config: &container.Config{Labels: c.Labels}, HostConfig: &container.HostConfig{Mounts: f.mounts[c.ID],
					NetworkMode: container.NetworkMode(c.HostConfig.NetworkMode)}}
			if c.NetworkSettings != nil {
				ir.NetworkSettings = &container.NetworkSettings{Networks: c.NetworkSettings.Networks, SandboxKey: f.sandboxKey}
			}
			write(ir)
		case f.live && r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec") && f.execOut != nil:
			var body struct{ Cmd []string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			out, code := f.execOut(strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/exec"), body.Cmd)
			if f.execRuns == nil {
				f.execRuns = map[string]execRun{}
			}
			eid := "exec-o" + strconv.Itoa(len(f.execRuns)+1)
			f.execRuns[eid] = execRun{out, code}
			w.WriteHeader(http.StatusCreated)
			write(map[string]string{"Id": eid})
		case f.live && r.Method == http.MethodPost && strings.HasPrefix(p, "/exec/exec-o") && r.Header.Get("Upgrade") == "tcp":
			_, _ = io.Copy(io.Discard, r.Body)
			run := f.execRuns[strings.Split(strings.TrimPrefix(p, "/exec/"), "/")[0]]
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			buf.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
			buf.Write(stdFrame(run.out))
			buf.Flush()
			conn.Close()
		case f.live && r.Method == http.MethodGet && strings.HasPrefix(p, "/exec/exec-o"):
			eid := strings.Split(strings.TrimPrefix(p, "/exec/"), "/")[0]
			write(map[string]any{"ID": eid, "Running": false, "ExitCode": f.execRuns[eid].code})
		case f.live && r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
			w.WriteHeader(http.StatusCreated)
			write(map[string]string{"Id": "exec-1"})
		case f.live && r.Method == http.MethodPost && strings.HasPrefix(p, "/exec/") && r.Header.Get("Upgrade") == "tcp":
			// An attached exec: its stream, as the engine upgrades to it,
			// with no output. One that hangs keeps it open until its caller
			// goes (or execStop).
			_, _ = io.Copy(io.Discard, r.Body)
			hang, started, stop := f.execHang, f.execStarted, f.execStop
			f.mu.Unlock()
			defer f.mu.Lock()
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			buf.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
			buf.Flush()
			if !hang {
				return
			}
			gone := make(chan struct{})
			go func() {
				_, _ = io.Copy(io.Discard, conn)
				close(gone)
			}()
			if started != nil {
				close(started)
			}
			select {
			case <-gone:
			case <-stop:
			}
		case f.live && r.Method == http.MethodPost && strings.HasPrefix(p, "/exec/"):
			w.WriteHeader(http.StatusOK)
		case f.live && r.Method == http.MethodGet && strings.HasPrefix(p, "/exec/"):
			write(map[string]any{"ID": "exec-1", "Running": f.execHang, "ExitCode": 0, "Pid": f.execPID})
		case f.live && ((r.Method == http.MethodPost && strings.HasSuffix(p, "/start") && f.refuseStart[id]) ||
			(r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/") && f.refuseDelete[id])):
			f.changes = append(f.changes, r.Method+" "+p)
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte(`{"message":"refused by the engine"}`))
		case f.live && r.Method == http.MethodPost && strings.HasSuffix(p, "/start") && strings.HasPrefix(id, "new-") && find(id) >= 0 && f.startFails[containerName(f.containers[find(id)])]:
			f.changes = append(f.changes, r.Method+" "+p)
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"message":"failed to create task for container: exec: \"/app/strat.sh\": stat /app/strat.sh: no such file or directory"}`))
		case f.live && r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") &&
			(strings.HasSuffix(p, "/start") || strings.HasSuffix(p, "/stop")) && f.startStatus == 0:
			f.changes = append(f.changes, r.Method+" "+p)
			if strings.HasSuffix(p, "/stop") {
				if f.stopT == nil {
					f.stopT = map[string]string{}
				}
				f.stopT[id] = r.URL.Query().Get("t")
			}
			if i := find(id); i >= 0 {
				if strings.HasSuffix(p, "/start") {
					f.containers[i].State = container.StateRunning
				} else {
					f.containers[i].State = container.StateExited
				}
			}
			w.WriteHeader(http.StatusNoContent)
		case f.live && r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
			f.changes = append(f.changes, r.Method+" "+p)
			if i := find(id); i >= 0 {
				f.containers = slices.Delete(f.containers, i, i+1)
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && p == "/containers/json":
			list := slices.Clone(f.containers)
			if versions.LessThan(api, "1.52") {
				for i := range list {
					list[i].Health = nil
				}
			}
			write(list)
		case r.Method == http.MethodGet && p == "/networks":
			var out []network.Summary
			for _, n := range f.networks {
				out = append(out, network.Summary{Network: n.Network})
			}
			write(out)
		case r.Method == http.MethodPost && p == "/networks/create" && f.live:
			// Live: the network is made, as Docker makes it.
			var body network.CreateRequest
			json.NewDecoder(r.Body).Decode(&body)
			f.changes = append(f.changes, r.Method+" "+p)
			id := fmt.Sprintf("net-made-%d", len(f.networks))
			f.networks = append(f.networks, network.Inspect{Network: network.Network{Name: body.Name, ID: id, Labels: body.Labels}})
			w.WriteHeader(http.StatusCreated)
			write(map[string]any{"Id": id, "Warning": ""})
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
			id := strings.TrimPrefix(p, "/networks/")
			for _, n := range f.networks {
				if n.ID == id || n.Name == id {
					write(n)
					return
				}
			}
			notFound()
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/images/") && strings.HasSuffix(p, "/json"):
			if !f.images || f.imagesExcept[strings.TrimSuffix(strings.TrimPrefix(p, "/images/"), "/json")] {
				notFound()
				return
			}
			write(map[string]string{"Id": "sha256:abc"})
		case r.Method == http.MethodPost && p == "/containers/create":
			var body struct {
				container.Config
				HostConfig       *container.HostConfig
				NetworkingConfig *network.NetworkingConfig
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if nc := body.NetworkingConfig; nc != nil && len(nc.EndpointsConfig) > 1 && versions.LessThan(api, "1.44") {
				w.WriteHeader(http.StatusBadRequest)
				w.Write([]byte(`{"message":"Container cannot be connected to network endpoints: n1, n2"}`))
				return
			}
			cfg := body.Config
			f.created = append(f.created, client.ContainerCreateOptions{Name: r.URL.Query().Get("name"),
				Config: &cfg, HostConfig: body.HostConfig, NetworkingConfig: body.NetworkingConfig})
			f.changes = append(f.changes, r.Method+" "+p)
			cid := "cid"
			if f.live {
				f.nextID++
				cid = "new-" + strconv.Itoa(f.nextID)
				s := container.Summary{ID: cid, Names: []string{"/" + r.URL.Query().Get("name")}, Labels: cfg.Labels,
					State: container.StateCreated, ImageID: "sha256:abc"}
				// Docker keeps a shared namespace by its holder's id.
				if hc := body.HostConfig; hc != nil && strings.HasPrefix(string(hc.NetworkMode), "container:") {
					if j := find(strings.TrimPrefix(string(hc.NetworkMode), "container:")); j >= 0 {
						s.HostConfig.NetworkMode = "container:" + f.containers[j].ID
					}
				}
				if nc := body.NetworkingConfig; (f.netIP.IsValid() || f.gateways != nil) && nc != nil {
					s.NetworkSettings = &container.NetworkSettingsSummary{Networks: map[string]*network.EndpointSettings{}}
					for n := range nc.EndpointsConfig {
						s.NetworkSettings.Networks[n] = &network.EndpointSettings{IPAddress: f.netIP, Gateway: f.gateways[n]}
					}
				}
				if hc := cfg.Healthcheck; hc != nil && len(hc.Test) > 0 && hc.Test[0] != "NONE" {
					s.Health = &container.HealthSummary{Status: container.Healthy}
					if f.neverHealthy[r.URL.Query().Get("name")] {
						s.Health.Status = container.Unhealthy
					}
				}
				f.containers = append(f.containers, s)
			}
			w.WriteHeader(http.StatusCreated)
			write(map[string]any{"Id": cid, "Warnings": []string{}})
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/start") && f.startStatus != 0:
			f.changes = append(f.changes, r.Method+" "+p)
			w.WriteHeader(f.startStatus)
			w.Write([]byte(`{"message":"start failed"}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/networks/") && f.netRemoveStatus != 0:
			f.changes = append(f.changes, r.Method+" "+p)
			w.WriteHeader(f.netRemoveStatus)
			w.Write([]byte(`{"message":"error while removing network: network has active endpoints"}`))
		default:
			f.changes = append(f.changes, r.Method+" "+p)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	cli, err := client.New(client.WithHost("tcp://"+strings.TrimPrefix(srv.URL, "http://")), client.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return cli
}

func (f *fakeEngine) changed() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.changes)
}

func TestSubnetChangeRefusedWhileARunUsesTheNetwork(t *testing.T) {
	netLabels := map[string]string{resolve.LabelManaged: "true"}
	n := network.Inspect{Network: network.Network{Name: "sg-shop-default", ID: "net1", Labels: netLabels},
		Containers: map[string]network.EndpointResource{
			"id-sg-shop-web":      {Name: "sg-shop-web"},
			"id-sg-shop_run_0a1b": {Name: "sg-shop_run_0a1b"},
		}}
	f := &fakeEngine{
		containers: []container.Summary{
			summary("sg-shop-web", managedLabels, container.StateRunning),
			summary("sg-shop_run_0a1b", runLabels, container.StateRunning),
		},
		networks: []network.Inspect{n},
	}
	d := newDriver(f.client(t), t.TempDir())
	ctx := context.Background()

	// Planning a subnet change refuses before anything changes.
	_, err := d.planNetworks(ctx, []model.NetworkSpec{{Name: "sg-shop-default", IPv4Subnet: "10.9.0.0/24"}},
		[]network.Summary{{Network: n.Network}})
	if err == nil || !errors.Is(err, runtime.ErrRunHoldsNetwork) ||
		!strings.Contains(err.Error(), "run rn-0a1b uses it") || !strings.Contains(err.Error(), "sheerglass runs stop rn-0a1b") {
		t.Fatalf("planNetworks err = %v, want one naming run rn-0a1b and how to stop it", err)
	}
	// So does dropNetwork, which looks again: a run may start in between.
	managed := map[string]container.Summary{"sg-shop-web": f.containers[0]}
	err = d.dropNetwork(ctx, &network.Summary{Network: n.Network}, managed, nil, func(string, ...any) {})
	if err == nil || !errors.Is(err, runtime.ErrRunHoldsNetwork) || !strings.Contains(err.Error(), "rn-0a1b") {
		t.Fatalf("dropNetwork err = %v, want one naming run rn-0a1b", err)
	}
	if c := f.changed(); len(c) != 0 {
		t.Fatalf("dropNetwork changed %v; want nothing stopped or removed", c)
	}
}

func runSpec(root string) runtime.RunSpec {
	return runtime.RunSpec{
		ID: "rn-0a1b2c",
		Container: model.Container{
			Name: "sg-shop-web", Image: "example.net/shop@sha256:" + strings.Repeat("a", 64),
			Env:      map[string]string{"GREETING": "hello"},
			Labels:   map[string]string{resolve.LabelManaged: "true", resolve.LabelApp: "shop", resolve.LabelService: "web", resolve.LabelConfigHash: "h1"},
			Networks: []string{"sg-shop-default"},
			Aliases:  []string{"web"},
			Mounts:   []model.Mount{{Volume: "sg-shop-media", ContainerPath: "/data"}, {Volume: "sg-shop-cache", ContainerPath: "/cache", ReadOnly: true}},
			CPUs:     0.5, MemoryMB: 128,
			Ports:  []model.PortBinding{{HostPort: 8080, ContainerPort: 80}},
			Health: &model.Health{Cmd: []string{"true"}},
			IPv4:   map[string]string{"sg-shop-default": "10.9.0.5"},
			Cmd:    []string{"rake", "db:migrate"},
		},
		Networks: []model.NetworkSpec{{Name: "sg-shop-default"}},
		Volumes:  []model.VolumeSpec{{Name: "sg-shop-media"}, {Name: "sg-shop-cache", Path: "cache"}},
		Deadline: time.Unix(1_900_000_000, 0),
	}
}

func TestRunContainerConfig(t *testing.T) {
	root := t.TempDir()
	spec := runSpec(root)
	opts, dirs, err := runCreateOptions(spec, root, map[string]string{"sheerglass.test": "t1"})
	if err != nil {
		t.Fatal(err)
	}
	if opts.Name != "sg-shop_run_0a1b2c" {
		t.Errorf("name = %q", opts.Name)
	}
	cfg, hc := opts.Config, opts.HostConfig
	if hc.LogConfig.Type != "json-file" || hc.LogConfig.Config["max-size"] != "20m" || hc.LogConfig.Config["max-file"] != "2" {
		t.Errorf("log config = %+v, want json-file capped at 2 x 20m", hc.LogConfig)
	}
	if hc.RestartPolicy.Name != container.RestartPolicyDisabled {
		t.Errorf("restart policy = %q, want no", hc.RestartPolicy.Name)
	}
	if len(cfg.ExposedPorts) != 0 || len(hc.PortBindings) != 0 || hc.PublishAllPorts {
		t.Errorf("ports: exposed %v, bound %v", cfg.ExposedPorts, hc.PortBindings)
	}
	if cfg.Healthcheck == nil || len(cfg.Healthcheck.Test) != 1 || cfg.Healthcheck.Test[0] != "NONE" {
		t.Errorf("health check = %+v, want the image's disabled", cfg.Healthcheck)
	}
	if opts.NetworkingConfig == nil || len(opts.NetworkingConfig.EndpointsConfig) != 1 {
		t.Fatalf("networking = %+v", opts.NetworkingConfig)
	}
	for n, es := range opts.NetworkingConfig.EndpointsConfig {
		if n != "sg-shop-default" || len(es.Aliases) != 0 || es.IPAMConfig != nil {
			t.Errorf("endpoint %s = %+v, want no aliases and no pinned address", n, es)
		}
	}
	if hc.NetworkMode != "sg-shop-default" {
		t.Errorf("network mode = %q", hc.NetworkMode)
	}
	want := map[string]string{
		resolve.LabelManaged: "true", resolve.LabelApp: "shop", resolve.LabelService: "web",
		resolve.LabelRun: "rn-0a1b2c", resolve.LabelRunDeadline: "1900000000", "sheerglass.test": "t1",
	}
	for k, v := range want {
		if cfg.Labels[k] != v {
			t.Errorf("label %s = %q, want %q", k, cfg.Labels[k], v)
		}
	}
	if cfg.Labels[resolve.LabelConfigHash] != "" {
		t.Error("run container carries the service's config hash")
	}
	if hc.Memory != 128<<20 || hc.NanoCPUs != 5e8 {
		t.Errorf("memory %d, nanocpus %d", hc.Memory, hc.NanoCPUs)
	}
	if !slices.Equal(cfg.Cmd, []string{"rake", "db:migrate"}) {
		t.Errorf("cmd = %v", cfg.Cmd)
	}
	if !slices.Equal(cfg.Env, []string{"GREETING=hello"}) {
		t.Errorf("env = %v", cfg.Env)
	}
	if cfg.Tty || cfg.OpenStdin {
		t.Error("run container has a TTY or stdin")
	}
	if len(hc.Mounts) != 2 {
		t.Fatalf("mounts = %+v", hc.Mounts)
	}
	for i, v := range spec.Volumes {
		dir, _ := volume.Dir(root, v)
		if dirs[v.Name] != dir {
			t.Errorf("dirs[%s] = %q, want %q", v.Name, dirs[v.Name], dir)
		}
		m := hc.Mounts[i]
		if m.Type != "bind" || m.Source != dir || m.Target != spec.Container.Mounts[i].ContainerPath || m.ReadOnly != spec.Container.Mounts[i].ReadOnly {
			t.Errorf("mount %d = %+v, want bind of %s", i, m, dir)
		}
	}

	// What it cannot build a run from.
	bad := map[string]func(*runtime.RunSpec){
		"no command":       func(s *runtime.RunSpec) { s.Container.Cmd = nil },
		"id not rn-hex":    func(s *runtime.RunSpec) { s.ID = "rn-../x" },
		"no app label":     func(s *runtime.RunSpec) { delete(s.Container.Labels, resolve.LabelApp) },
		"app not a name":   func(s *runtime.RunSpec) { s.Container.Labels[resolve.LabelApp] = "a/b" },
		"app upper case":   func(s *runtime.RunSpec) { s.Container.Labels[resolve.LabelApp] = "Shop" },
		"app too long":     func(s *runtime.RunSpec) { s.Container.Labels[resolve.LabelApp] = "a" + strings.Repeat("b", 31) },
		"no deadline":      func(s *runtime.RunSpec) { s.Deadline = time.Time{} },
		"volume not given": func(s *runtime.RunSpec) { s.Volumes = s.Volumes[:1] },
		"network not given": func(s *runtime.RunSpec) {
			s.Networks = nil
		},
		"host path for an app": func(s *runtime.RunSpec) {
			s.Container.Mounts = []model.Mount{{HostPath: "/var/run/docker.sock", ContainerPath: "/s", ReadOnly: true}}
		},
	}
	for why, mutate := range bad {
		s := runSpec(root)
		mutate(&s)
		if _, _, err := runCreateOptions(s, root, nil); err == nil {
			t.Errorf("%s: accepted", why)
		}
	}
}

func TestStartRunRefusesMissingNetworkOrVolume(t *testing.T) {
	setup := func(t *testing.T, withNet bool, vols ...string) (*Driver, *fakeEngine, runtime.RunSpec) {
		root := t.TempDir()
		f := &fakeEngine{images: true}
		if withNet {
			f.networks = []network.Inspect{{Network: network.Network{Name: "sg-shop-default", ID: "net1",
				Labels: map[string]string{resolve.LabelManaged: "true"}}}}
		}
		spec := runSpec(root)
		for _, v := range spec.Volumes {
			if slices.Contains(vols, v.Name) {
				dir, _ := volume.Dir(root, v)
				if err := os.MkdirAll(dir, 0o750); err != nil {
					t.Fatal(err)
				}
			}
		}
		return newDriver(f.client(t), root), f, spec
	}
	ctx := context.Background()

	d, f, spec := setup(t, true, "sg-shop-media", "sg-shop-cache")
	if err := d.StartRun(ctx, spec); err != nil {
		t.Fatalf("all present: %v", err)
	}
	if c := f.changed(); len(c) != 2 || c[0] != "POST /containers/create" || !strings.HasSuffix(c[1], "/start") {
		t.Fatalf("changes = %v, want create then start", c)
	}

	d, f, spec = setup(t, false, "sg-shop-media", "sg-shop-cache")
	if err := d.StartRun(ctx, spec); err == nil || !strings.Contains(err.Error(), "sg-shop-default") {
		t.Errorf("missing network: err = %v", err)
	}
	if c := f.changed(); len(c) != 0 {
		t.Errorf("missing network: changes %v, want none (no network created)", c)
	}

	// An unmanaged network of that name does not count.
	d, f, spec = setup(t, false, "sg-shop-media", "sg-shop-cache")
	f.networks = []network.Inspect{{Network: network.Network{Name: "sg-shop-default", ID: "net1"}}}
	if err := d.StartRun(ctx, spec); err == nil {
		t.Error("unmanaged network accepted")
	}

	d, f, spec = setup(t, true, "sg-shop-media")
	err := d.StartRun(ctx, spec)
	if err == nil || !strings.Contains(err.Error(), "sg-shop-cache") {
		t.Errorf("missing volume: err = %v", err)
	}
	if c := f.changed(); len(c) != 0 {
		t.Errorf("missing volume: changes %v, want none", c)
	}
	dir, _ := volume.Dir(d.DataRoot, spec.Volumes[1])
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("missing volume directory was created (stat err %v)", err)
	}
}

func TestStartRunRefusesBadEnv(t *testing.T) {
	const secret = "S3NTINEL-value"
	for why, env := range map[string]map[string]string{
		"= in name":     {"A=" + secret: "x"},
		"NUL in value":  {"TOKEN": secret + "\x00"},
		"empty name":    {"": secret},
		"NUL in a name": {"A\x00" + secret: "x"},
	} {
		root := t.TempDir()
		f := &fakeEngine{images: true, networks: []network.Inspect{{Network: network.Network{Name: "sg-shop-default", ID: "net1",
			Labels: map[string]string{resolve.LabelManaged: "true"}}}}}
		d := newDriver(f.client(t), root)
		spec := runSpec(root)
		spec.Container.Mounts, spec.Volumes = nil, nil
		spec.Container.Env = env
		err := d.StartRun(context.Background(), spec)
		if err == nil {
			t.Errorf("%s: accepted", why)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: error leaks the value: %v", why, err)
		}
		if c := f.changed(); len(c) != 0 {
			t.Errorf("%s: changes %v, want none", why, c)
		}
	}
}

func managedNet() []network.Inspect {
	return []network.Inspect{{Network: network.Network{Name: "sg-shop-default", ID: "net1",
		Labels: map[string]string{resolve.LabelManaged: "true"}}}}
}

func TestStartRunRemovesAContainerThatFailsToStart(t *testing.T) {
	root := t.TempDir()
	f := &fakeEngine{images: true, networks: managedNet(), startStatus: http.StatusInternalServerError}
	d := newDriver(f.client(t), root)
	spec := runSpec(root)
	spec.Container.Mounts, spec.Volumes = nil, nil
	if err := d.StartRun(context.Background(), spec); err == nil {
		t.Fatal("a failed start reported success")
	}
	want := []string{"POST /containers/create", "POST /containers/cid/start", "DELETE /containers/cid"}
	if c := f.changed(); !slices.Equal(c, want) {
		t.Fatalf("changes = %v, want %v", c, want)
	}
}

// StartRun waits for an Apply in progress: between dropNetwork's check of
// a network's users and its removal, no run may join it.
func TestStartRunWaitsForApply(t *testing.T) {
	root := t.TempDir()
	f := &fakeEngine{images: true, networks: managedNet(), listEntered: make(chan struct{}), release: make(chan struct{})}
	d := newDriver(f.client(t), root)
	ctx := context.Background()
	entered := f.listEntered
	var once sync.Once
	unblock := func() { once.Do(func() { close(f.release) }) }
	t.Cleanup(unblock) // a failing test must not leave the fake hanging
	applied := make(chan error, 1)
	go func() {
		_, err := d.Apply(ctx, &model.Assignment{Networks: []model.NetworkSpec{{Name: "sg-shop-default"}}})
		applied <- err
	}()
	<-entered // Apply holds the lock, blocked in its container list
	started := make(chan error, 1)
	spec := runSpec(root)
	spec.Container.Mounts, spec.Volumes = nil, nil
	go func() { started <- d.StartRun(ctx, spec) }()
	select {
	case err := <-started:
		t.Fatalf("StartRun returned (%v) during Apply", err)
	case <-time.After(300 * time.Millisecond):
	}
	if slices.Contains(f.changed(), "POST /containers/create") {
		t.Fatal("run container created during Apply")
	}
	unblock()
	if err := <-applied; err != nil {
		t.Fatal(err)
	}
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(f.changed(), "POST /containers/create") {
		t.Fatal("run container not created after Apply")
	}
}

// An Apply that no longer wants a network a run is attached to leaves the
// run alone; the network stays, with an event, as for any busy network.
func TestApplyLeavesARunOnAnUnassignedNetwork(t *testing.T) {
	f := &fakeEngine{
		containers:      []container.Summary{summary("sg-shop_run_0a1b", runLabels, container.StateRunning)},
		networks:        managedNet(),
		netRemoveStatus: http.StatusForbidden,
	}
	d := newDriver(f.client(t), t.TempDir())
	rep, err := d.Apply(context.Background(), &model.Assignment{})
	if err != nil {
		t.Fatal(err)
	}
	if c := f.changed(); !slices.Equal(c, []string{"DELETE /networks/net1"}) {
		t.Fatalf("changes = %v, want only the refused network removal", c)
	}
	if !slices.ContainsFunc(rep.Events, func(e string) bool {
		return strings.Contains(e, "sg-shop-default") && strings.Contains(e, "not removed")
	}) {
		t.Errorf("events = %v, want the network reported as not removed", rep.Events)
	}
	if len(rep.Containers) != 0 {
		t.Errorf("report containers = %+v, want no run container", rep.Containers)
	}
}

func TestRunningLeavesOutRunContainers(t *testing.T) {
	f := &fakeEngine{containers: []container.Summary{
		summary("sg-shop-web", managedLabels, container.StateRunning),
		summary("sg-shop_run_0a1b", runLabels, container.StateRunning),
	}}
	obs, err := newDriver(f.client(t), t.TempDir()).Running(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 || obs[0].Name != "sg-shop-web" {
		t.Fatalf("Running = %+v, want only sg-shop-web", obs)
	}
}

func TestRunDeadlineIsNeverZero(t *testing.T) {
	started := time.Unix(1_800_000_000, 0)
	created := started.Add(-time.Minute)
	for _, tc := range []struct {
		label   string
		started time.Time
		want    time.Time
	}{
		{"1900000000", started, time.Unix(1_900_000_000, 0)},
		{"", started, started.Add(24 * time.Hour)},
		{"soon", started, started.Add(24 * time.Hour)},
		{"0", started, started.Add(24 * time.Hour)},
		{"-5", time.Time{}, created.Add(24 * time.Hour)},
		{"", time.Time{}, created.Add(24 * time.Hour)},
	} {
		if got := runDeadline(tc.label, tc.started, created); !got.Equal(tc.want) {
			t.Errorf("runDeadline(%q, %v) = %v, want %v", tc.label, tc.started, got, tc.want)
		}
	}
}
