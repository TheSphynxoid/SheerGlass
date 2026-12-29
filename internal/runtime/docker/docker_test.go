//go:build docker

// Integration tests against a real Docker daemon. Every object a test makes
// carries sheerglass.test=<id>, and the driver under test only sees objects
// with that label, so nothing else on the machine is listed or touched.
// Run (ruling 9): GOOS=linux go test -c -tags docker ./internal/runtime/docker
// then: wsl -e ./docker.test -test.v
package docker

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

const (
	testLabel   = "sheerglass.test"
	nginxImage  = "nginx:alpine"
	plainImage  = "busybox:latest"
	testTimeout = 4 * time.Minute
)

type env struct {
	t    *testing.T
	d    *Driver
	id   string // per-test label value
	ctx  context.Context
	root string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	b := make([]byte, 4)
	rand.Read(b)
	id := hex.EncodeToString(b)
	root := t.TempDir()
	d, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	d.imageLabels = nil // the engine's images, not the unit tests' fake
	d.RecordFile = filepath.Join(root, "containers.json")
	d.Selector = map[string]string{testLabel: id}
	d.HealthWait = 90 * time.Second
	d.AuthFile = filepath.Join(root, "no-such-config.json") // missing: anonymous pulls
	// What the node reaches resolves here, never through the network: a
	// lookup that times out under load would refuse a test's pinned range,
	// and hold its app back (reached.go), as it should on a node.
	d.LookupHost = testLookup
	sweepOnce.Do(func() { sweep(d) })
	// The tests' images are on the node before their applies, which never
	// wait for a pull (imagejobs.go): an apply here applies at once.
	pullOnce.Do(func() {
		for _, img := range []string{nginxImage, plainImage} {
			if _, err := d.ensureImage(context.Background(), img, ""); err != nil {
				t.Logf("pull %s: %v", img, err)
			}
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	e := &env{t: t, d: d, id: id, ctx: ctx, root: root}
	t.Cleanup(func() {
		defer cancel()
		e.cleanup()
	})
	return e
}

// cleanup removes every container (with its anonymous volumes) and network
// carrying this test's label (managed or not): only objects this test made.
func (e *env) cleanup() {
	removeTestObjects(e.d, testLabel+"="+e.id, nil)
	e.d.cli.Close()
}

var sweepOnce, pullOnce sync.Once

// sweepAge is how old a test object must be for sweep to remove it: far
// longer than any test run (testTimeout, go test's 10 minute default), so
// a run in progress elsewhere on the machine is never touched.
const sweepAge = time.Hour

// sweepName matches the names test objects get, capturing the test id:
// e.name ("sg-t<id>-…", runs "sg-t<id>_run_…"), export_test's
// "sgtest-<kind>-<id>", and the ingress stream test's "sg-caddy-test-<id>"
// and "sg-edge-test-<id>".
var sweepName = regexp.MustCompile(`^(?:sg-t([0-9a-f]{8})[-_]|sgtest-(?:src|lbl|stopped)-([0-9a-f]{8})$|sg-(?:caddy|edge)-test-([0-9a-f]{8})$)`)

// sweepable reports whether an object is a test object for sweep: its name
// is a test name whose id is its sheerglass.test label's value. A label
// alone is never enough.
func sweepable(name string, labels map[string]string) bool {
	m := sweepName.FindStringSubmatch(name)
	if m == nil {
		return false
	}
	id := m[1] + m[2] + m[3]
	return labels[testLabel] == id
}

// sweep removes test objects (sweepable) older than sweepAge: those of an
// earlier run killed before its cleanup ran (a go test timeout, an
// interrupt).
func sweep(d *Driver) {
	removeTestObjects(d, testLabel, func(name string, labels map[string]string, created time.Time) bool {
		return sweepable(name, labels) && created.Before(time.Now().Add(-sweepAge))
	})
}

// removeTestObjects removes the containers, with their anonymous volumes,
// and the networks that carry label (a key, or key=value) and that match
// accepts (nil: all of them).
func removeTestObjects(d *Driver, label string, match func(name string, labels map[string]string, created time.Time) bool) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	f := make(client.Filters).Add("label", label)
	cs, err := d.cli.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: f})
	if err == nil {
		for _, c := range cs.Items {
			if match == nil || match(containerName(c), c.Labels, time.Unix(c.Created, 0)) {
				d.cli.ContainerRemove(ctx, c.ID, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true})
			}
		}
	}
	ns, err := d.cli.NetworkList(ctx, client.NetworkListOptions{Filters: f})
	if err == nil {
		for _, n := range ns.Items {
			if match == nil || match(n.Name, n.Labels, n.Created) {
				d.cli.NetworkRemove(ctx, n.ID, client.NetworkRemoveOptions{})
			}
		}
	}
}

func (e *env) name(s string) string { return "sg-t" + e.id + "-" + s }

func (e *env) labels(kindKey, kindVal string) map[string]string {
	return map[string]string{
		resolve.LabelManaged: "true", resolve.LabelOrg: "default", resolve.LabelApp: "t" + e.id,
		resolve.LabelDeployment: "dep1", kindKey: kindVal, testLabel: e.id,
	}
}

// subnet picks a 172.28.x.0/24 for this test.
func subnet() (string, string) {
	n, _ := rand.Int(rand.Reader, big.NewInt(250))
	x := n.Int64() + 1
	return fmt.Sprintf("172.28.%d.0/24", x), fmt.Sprintf("fd00:5ee:%x::/64", x)
}

func (e *env) web(hash string, ports ...model.PortBinding) model.Container {
	return model.Container{
		Name: e.name("web"), Image: nginxImage,
		Env:    map[string]string{"GREETING": "hello"},
		Labels: e.labels(resolve.LabelService, "web"),
		CPUs:   0.5, MemoryMB: 64,
		Ports: ports, ConfigHash: hash,
	}
}

// unlabeled starts a plain busybox container with only the test label (so
// cleanup finds it); it is not managed.
func (e *env) unlabeled(name string, ports ...string) string {
	e.t.Helper()
	if _, err := e.d.ensureImage(e.ctx, plainImage, ""); err != nil {
		e.t.Fatal(err)
	}
	hc := &container.HostConfig{PortBindings: network.PortMap{}}
	cfg := &container.Config{Image: plainImage, Cmd: []string{"sleep", "3600"},
		Labels: map[string]string{testLabel: e.id}, ExposedPorts: network.PortSet{}}
	for _, p := range ports {
		host, cport, _ := strings.Cut(p, "->")
		ip, hp, _ := strings.Cut(host, ":")
		cp := network.MustParsePort(cport + "/tcp")
		cfg.ExposedPorts[cp] = struct{}{}
		hc.PortBindings[cp] = []network.PortBinding{{HostIP: netip.MustParseAddr(ip), HostPort: hp}}
	}
	r, err := e.d.cli.ContainerCreate(e.ctx, client.ContainerCreateOptions{Name: name, Config: cfg, HostConfig: hc})
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.d.cli.ContainerStart(e.ctx, r.ID, client.ContainerStartOptions{}); err != nil {
		e.t.Fatal(err)
	}
	return r.ID
}

func (e *env) inspect(name string) container.InspectResponse {
	e.t.Helper()
	r, err := e.d.cli.ContainerInspect(e.ctx, name, client.ContainerInspectOptions{})
	if err != nil {
		e.t.Fatalf("inspect %s: %v", name, err)
	}
	return r.Container
}

func (e *env) exists(name string) bool {
	_, err := e.d.cli.ContainerInspect(e.ctx, name, client.ContainerInspectOptions{})
	return err == nil
}

func (e *env) managedCount() int {
	e.t.Helper()
	obs, err := e.d.Running(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	return len(obs)
}

func TestApplyCreatesAndIsIdempotent(t *testing.T) {
	e := newEnv(t)
	v4, _ := subnet()
	net := e.name("default")
	db := model.Container{
		Name: e.name("db"), Image: nginxImage, Networks: []string{net}, Aliases: []string{"db"},
		Labels: e.labels(resolve.LabelResource, "db"), CPUs: 0.25, MemoryMB: 32, ConfigHash: "db1",
		Health: &model.Health{Cmd: []string{"wget", "-q", "-O", "/dev/null", "http://127.0.0.1/"},
			Interval: time.Second, Timeout: 2 * time.Second, Retries: 3},
		Mounts: []model.Mount{{Volume: e.name("data"), ContainerPath: "/data"}},
	}
	web := e.web("w1")
	web.Networks, web.Aliases, web.DependsOn = []string{net}, []string{"web"}, []string{db.Name}
	a := &model.Assignment{
		Containers: []model.Container{web, db}, // out of order on purpose
		Networks:   []model.NetworkSpec{{Name: net, IPv4Subnet: v4, Labels: e.labels(resolve.LabelNetwork, "default")}},
		Volumes:    []model.VolumeSpec{{Name: e.name("data"), Path: "default/t" + e.id + "/data"}},
	}
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("apply: %v (report %+v)", err, rep)
	}
	t.Logf("first apply events: %q", rep.Events)

	dbi, webi := e.inspect(db.Name), e.inspect(web.Name)
	for _, ci := range []container.InspectResponse{dbi, webi} {
		hc := ci.HostConfig
		if hc.RestartPolicy.Name != container.RestartPolicyUnlessStopped {
			t.Errorf("%s restart policy %q", ci.Name, hc.RestartPolicy.Name)
		}
		if ci.Config.Labels[resolve.LabelManaged] != "true" {
			t.Errorf("%s not labelled managed", ci.Name)
		}
		if !ci.State.Running {
			t.Errorf("%s not running: %s", ci.Name, ci.State.Status)
		}
	}
	if dbi.HostConfig.Memory != 32<<20 || dbi.HostConfig.NanoCPUs != 250_000_000 {
		t.Errorf("db limits: memory %d nanocpus %d", dbi.HostConfig.Memory, dbi.HostConfig.NanoCPUs)
	}
	if dbi.Config.Labels[resolve.LabelConfigHash] != "db1" {
		t.Errorf("db config-hash label %q", dbi.Config.Labels[resolve.LabelConfigHash])
	}
	if ep := webi.NetworkSettings.Networks[net]; ep == nil || !containsStr(ep.Aliases, "web") {
		t.Errorf("web endpoint on %s: %+v", net, ep)
	}
	// The dependent started only after the dependency's first healthy check.
	var healthyAt time.Time
	for _, l := range dbi.State.Health.Log {
		if l.ExitCode == 0 {
			healthyAt = l.End
			break
		}
	}
	webStart, _ := time.Parse(time.RFC3339Nano, webi.State.StartedAt)
	if healthyAt.IsZero() || webStart.Before(healthyAt) {
		t.Errorf("web started %v, db first healthy %v", webStart, healthyAt)
	}
	if _, err := os.Stat(filepath.Join(e.root, "volumes", "default", "t"+e.id, "data")); err != nil {
		t.Errorf("volume dir: %v", err)
	}

	rep2, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("second apply: %v", err)
	}
	if len(rep2.Events) != 0 {
		t.Errorf("second apply events: %q", rep2.Events)
	}
	if e.inspect(db.Name).ID != dbi.ID || e.inspect(web.Name).ID != webi.ID {
		t.Error("second apply recreated a container")
	}
	for _, o := range rep2.Containers {
		if o.State != "running" {
			t.Errorf("%s state %q", o.Name, o.State)
		}
		if o.Name == db.Name && o.Health != "healthy" {
			t.Errorf("db health %q", o.Health)
		}
	}

	// A stopped container with an unchanged config is started, not recreated.
	if _, err := e.d.cli.ContainerStop(e.ctx, web.Name, client.ContainerStopOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	if wi := e.inspect(web.Name); wi.ID != webi.ID || !wi.State.Running {
		t.Errorf("stopped web: id changed=%v running=%v", wi.ID != webi.ID, wi.State.Running)
	}
}

func TestChangedHashRecreates(t *testing.T) {
	e := newEnv(t)
	a := &model.Assignment{Containers: []model.Container{e.web("h1")}}
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	before := e.inspect(e.name("web")).ID
	a.Containers[0] = e.web("h2")
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	after := e.inspect(e.name("web"))
	if after.ID == before {
		t.Fatal("container not recreated after config-hash change")
	}
	if after.Config.Labels[resolve.LabelConfigHash] != "h2" || !after.State.Running {
		t.Fatalf("recreated container: hash %q running %v", after.Config.Labels[resolve.LabelConfigHash], after.State.Running)
	}
	t.Logf("events: %q", rep.Events)
}

func TestIgnoresUnlabeledContainers(t *testing.T) {
	e := newEnv(t)
	plain := e.name("hand") // sg- prefix, but not managed and not in the assignment
	e.unlabeled(plain)
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{e.web("h1")}}); err != nil {
		t.Fatal(err)
	}
	obs, err := e.d.Running(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range obs {
		if o.Name == plain {
			t.Fatal("Running lists an unlabeled container")
		}
	}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{ConfirmRemoveAll: true}); err != nil {
		t.Fatal(err)
	}
	if e.exists(e.name("web")) {
		t.Error("managed container absent from the assignment was not removed")
	}
	if pi := e.inspect(plain); !pi.State.Running {
		t.Error("unlabeled container was stopped")
	}
}

func TestUnlabeledNameConflictFailsBeforeChanges(t *testing.T) {
	e := newEnv(t)
	e.unlabeled(e.name("web"))
	v4, _ := subnet()
	other := e.web("h1")
	other.Name = e.name("other")
	a := &model.Assignment{
		Containers: []model.Container{other, e.web("h1")},
		Networks:   []model.NetworkSpec{{Name: e.name("net"), IPv4Subnet: v4, Labels: e.labels(resolve.LabelNetwork, "net")}},
	}
	_, err := e.d.Apply(e.ctx, a)
	if err == nil || !strings.Contains(err.Error(), e.name("web")) {
		t.Fatalf("err = %v, want one naming %s", err, e.name("web"))
	}
	if n := e.managedCount(); n != 0 {
		t.Errorf("%d managed containers created", n)
	}
	if _, err := e.d.cli.NetworkInspect(e.ctx, e.name("net"), client.NetworkInspectOptions{}); err == nil {
		t.Error("network created despite the conflict")
	}
}

func TestPinnedSubnet(t *testing.T) {
	e := newEnv(t)
	v4, v6 := subnet()
	net := e.name("default")
	spec := model.NetworkSpec{Name: net, IPv4Subnet: v4, IPv6Subnet: v6, Labels: e.labels(resolve.LabelNetwork, "default")}
	web := e.web("h1")
	web.Networks = []string{net}
	a := &model.Assignment{Containers: []model.Container{web}, Networks: []model.NetworkSpec{spec}}
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	n, err := e.d.cli.NetworkInspect(e.ctx, net, client.NetworkInspectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var subnets []string
	for _, c := range n.Network.IPAM.Config {
		subnets = append(subnets, c.Subnet.String())
	}
	if !containsStr(subnets, v4) || !containsStr(subnets, v6) || !n.Network.EnableIPv6 {
		t.Fatalf("network subnets %v ipv6=%v, want %s and %s", subnets, n.Network.EnableIPv6, v4, v6)
	}
	if n.Network.Labels[resolve.LabelManaged] != "true" {
		t.Error("network not labelled managed")
	}
	// A new deployment label alone does not recreate the network.
	a.Networks[0].Labels = e.labels(resolve.LabelNetwork, "default")
	a.Networks[0].Labels[resolve.LabelDeployment] = "dep2"
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	n2, err := e.d.cli.NetworkInspect(e.ctx, net, client.NetworkInspectOptions{})
	if err != nil || n2.Network.ID != n.Network.ID {
		t.Fatalf("network recreated on a label change (err %v)", err)
	}
	if got, want := n2.Network.Labels[labelPinned], v4+","+v6; got != want {
		t.Errorf("network's %s = %q, want %q", labelPinned, got, want)
	}

	// The pin taken away: the network is made again, on a range Docker
	// chooses, and says it pins nothing.
	a.Networks[0].IPv4Subnet, a.Networks[0].IPv6Subnet = "", ""
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("apply without the pin: %v (events %q)", err, rep.Events)
	}
	n3, err := e.d.cli.NetworkInspect(e.ctx, net, client.NetworkInspectOptions{})
	if err != nil || n3.Network.ID == n.Network.ID {
		t.Fatalf("the pin taken away: network kept (err %v)", err)
	}
	for _, c := range n3.Network.IPAM.Config {
		if c.Subnet.String() == v4 || c.Subnet.String() == v6 {
			t.Errorf("the network still holds the pinned %s", c.Subnet)
		}
	}
	if got := n3.Network.Labels[labelPinned]; got != "," {
		t.Errorf("network's %s = %q, want \",\"", labelPinned, got)
	}
	if !e.inspect(web.Name).State.Running {
		t.Error("web is not running on the network made again")
	}
	// Applied again: kept.
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	if n4, err := e.d.cli.NetworkInspect(e.ctx, net, client.NetworkInspectOptions{}); err != nil || n4.Network.ID != n3.Network.ID {
		t.Fatalf("network made again on an unchanged apply (err %v)", err)
	}
}

// TestKeptPinOverWhatTheNodeTookIsReported: once the node uses a range a
// network of the assignment pins (a route added after it was made), the
// next apply reports the conflict and keeps the network and its container
// as they are, running; with the route gone, it reports none.
func TestKeptPinOverWhatTheNodeTookIsReported(t *testing.T) {
	e := newEnv(t)
	v4, _ := subnet()
	net := e.name("default")
	web := e.web("h1")
	web.Networks = []string{net}
	a := &model.Assignment{Containers: []model.Container{web},
		Networks: []model.NetworkSpec{{Name: net, IPv4Subnet: v4, Labels: e.labels(resolve.LabelNetwork, "default")}}}
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if rep.NetworkConflicts == nil || len(rep.NetworkConflicts) != 0 {
		t.Fatalf("a free pin: conflicts %+v", rep.NetworkConflicts)
	}
	n, err := e.d.cli.NetworkInspect(e.ctx, net, client.NetworkInspectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	started := e.inspect(web.Name).State.StartedAt
	route := netip.MustParsePrefix(v4)
	e.d.HostNets = func(ctx context.Context) ([]HostNet, error) {
		host, err := ReadHostNets(ctx)
		return append(host, HostNet{Prefix: netip.PrefixFrom(route.Addr(), 25), Iface: "tun-test"}), err
	}
	rep, err = e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatalf("an apply with the conflict: %v", err)
	}
	if want := []runtime.NetworkConflict{{Network: net, Range: v4}}; !slices.Equal(rep.NetworkConflicts, want) {
		t.Errorf("conflicts = %+v, want %+v", rep.NetworkConflicts, want)
	}
	n2, err := e.d.cli.NetworkInspect(e.ctx, net, client.NetworkInspectOptions{})
	if err != nil || n2.Network.ID != n.Network.ID {
		t.Fatalf("the network was made again or removed (err %v)", err)
	}
	if st := e.inspect(web.Name).State; !st.Running || st.StartedAt != started {
		t.Errorf("web was stopped or restarted: %+v", st)
	}
	e.d.HostNets = ReadHostNets
	if rep, err = e.d.Apply(e.ctx, a); err != nil || len(rep.NetworkConflicts) != 0 {
		t.Errorf("the route gone: conflicts %+v, %v", rep.NetworkConflicts, err)
	}
}

// TestPinOverTheNodesLinkRefused: a pinned subnet over an address of the
// node's own link is refused before anything is made, read live: the
// network is not made, its app is held back with why, and the range is
// reported in conflict.
func TestPinOverTheNodesLinkRefused(t *testing.T) {
	e := newEnv(t)
	host, err := ReadHostNets(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	nets, err := e.d.cli.NetworkList(e.ctx, client.NetworkListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	bridges := dockerBridges(nets.Items)
	var link netip.Addr
	for _, h := range host {
		if h.Addr && !bridges[h.Iface] && h.Prefix.Addr().Is4() && h.Prefix.Addr().IsPrivate() && h.Prefix.Bits() == 32 {
			link = h.Prefix.Addr()
			break
		}
	}
	if !link.IsValid() {
		t.Skip("the node has no private IPv4 address of its own")
	}
	pin := netip.PrefixFrom(link, 30).Masked().String()
	net := e.name("default")
	web := e.web("h1")
	web.Networks = []string{net}
	a := &model.Assignment{Containers: []model.Container{web},
		Networks: []model.NetworkSpec{{Name: net, IPv4Subnet: pin, Labels: e.labels(resolve.LabelNetwork, "default")}}}
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil || !strings.Contains(rep.Held[web.Name], "overlaps what the node uses") {
		t.Fatalf("pin %s over the node's %s: err = %v, held %q", pin, link, err, rep.Held)
	}
	if !slices.Contains(rep.NetworkConflicts, runtime.NetworkConflict{Network: net, Range: pin}) {
		t.Errorf("conflicts %+v", rep.NetworkConflicts)
	}
	if e.exists(web.Name) {
		t.Errorf("%s made on a refused network", web.Name)
	}
	if _, err := e.d.cli.NetworkInspect(e.ctx, net, client.NetworkInspectOptions{}); err == nil {
		t.Errorf("network %s made over the node's link", net)
	}
}

func TestPortConflictNamesHolder(t *testing.T) {
	e := newEnv(t)
	port := 20000 + int(time.Now().UnixNano()%10000)
	holder := e.name("holder")
	e.unlabeled(holder, fmt.Sprintf("127.0.0.1:%d->80", port))
	v4, _ := subnet()
	web := e.web("h1", model.PortBinding{HostIP: "127.0.0.1", HostPort: port, ContainerPort: 80})
	web.Networks = []string{e.name("net")}
	a := &model.Assignment{
		Containers: []model.Container{web},
		Networks:   []model.NetworkSpec{{Name: e.name("net"), IPv4Subnet: v4, Labels: e.labels(resolve.LabelNetwork, "net")}},
	}
	_, err := e.d.Apply(e.ctx, a)
	if err == nil || !strings.Contains(err.Error(), holder) || !strings.Contains(err.Error(), fmt.Sprint(port)) {
		t.Fatalf("err = %v, want one naming %s and port %d", err, holder, port)
	}
	if n := e.managedCount(); n != 0 {
		t.Errorf("%d managed containers created", n)
	}
	if _, err := e.d.cli.NetworkInspect(e.ctx, e.name("net"), client.NetworkInspectOptions{}); err == nil {
		t.Error("network created despite the port conflict")
	}
}

func TestVolumeOwner(t *testing.T) {
	// The agent runs with UMask=0077; the volume dir is still 0750.
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	e := newEnv(t)
	owner := "4242:4343"
	if os.Geteuid() != 0 {
		// Without root, chown can only give the dir to ourselves.
		owner = fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid())
	}
	vol := e.name("files")
	web := e.web("h1")
	web.Mounts = []model.Mount{{Volume: vol, ContainerPath: "/data"}}
	a := &model.Assignment{
		Containers: []model.Container{web},
		Volumes:    []model.VolumeSpec{{Name: vol, Path: "default/t" + e.id + "/files", Owner: owner}},
	}
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(e.root, "volumes", "default", "t"+e.id, "files")
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o750 {
		t.Errorf("volume dir mode %v, want 0750", fi.Mode().Perm())
	}
	var out bytes.Buffer
	if err := e.d.Exec(e.ctx, web.Name, []string{"stat", "-c", "%u:%g", "/data"}, &out); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out.String()); got != owner {
		t.Errorf("owner seen in the container %q, want %q", got, owner)
	}
	t.Logf("owner %s (euid %d)", owner, os.Geteuid())

	// A volume leaving the assignment keeps its data and says so.
	rep, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{e.web("h1")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("volume dir removed: %v", err)
	}
	if !strings.Contains(strings.Join(rep.Events, "\n"), vol) {
		t.Errorf("no event about the kept volume: %q", rep.Events)
	}
}

func TestExecRefusesUnmanagedContainer(t *testing.T) {
	e := newEnv(t)
	plain := e.name("hand")
	e.unlabeled(plain)
	if err := e.d.Exec(e.ctx, plain, []string{"true"}, &bytes.Buffer{}); err == nil {
		t.Fatal("exec into an unmanaged container succeeded")
	}
}

func TestExecInputFeedsStdin(t *testing.T) {
	e := newEnv(t)
	web := e.web("h1")
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{web}}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := e.d.ExecInput(e.ctx, web.Name, []string{"wc", "-c"}, strings.NewReader("hello, stdin"), &out); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out.String()); got != "12" {
		t.Errorf("wc -c saw %q, want 12", got)
	}
	err := e.d.ExecInput(e.ctx, web.Name, []string{"sh", "-c", "cat >/dev/null; exit 3"}, strings.NewReader("x"), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "code 3") || strings.Contains(err.Error(), "hello") {
		t.Errorf("failing command: %v", err)
	}

	// A stdin that never ends does not outlive ctx.
	pr, pw := io.Pipe()
	defer pw.Close()
	ctx, cancel := context.WithTimeout(e.ctx, 2*time.Second)
	defer cancel()
	start := time.Now()
	if err := e.d.ExecInput(ctx, web.Name, []string{"cat"}, pr, io.Discard); err == nil {
		t.Error("exec with an endless stdin succeeded")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("exec returned %s after its context ended", d)
	}

	plain := e.name("hand")
	e.unlabeled(plain)
	if err := e.d.ExecInput(e.ctx, plain, []string{"cat"}, strings.NewReader("x"), io.Discard); err == nil {
		t.Fatal("exec into an unmanaged container succeeded")
	}
}

func TestErrorsNeverIncludeEnv(t *testing.T) {
	e := newEnv(t)
	const sentinel = "S3NTINEL-must-not-leak-7f3a"
	c := e.web("h1")
	c.Image = "busybox:sheerglass-no-such-tag-" + e.id
	c.Env = map[string]string{"DATABASE_URL": "postgres://u:" + sentinel + "@db/x"}
	rep, err := applySettled(t, e.d, &model.Assignment{Containers: []model.Container{c}})
	if err != nil || rep.Held[c.Name] == "" || runtime.Waits(rep.Held[c.Name]) {
		t.Fatalf("apply of a missing image: err %v, held %q; want its app held back", err, rep.Held)
	}
	t.Logf("held: %v", rep.Held[c.Name])
	if strings.Contains(rep.Held[c.Name], sentinel) || strings.Contains(fmt.Sprintf("%+v", rep), sentinel) {
		t.Fatalf("env value leaked: err %q report %+v", err, rep)
	}
}

func containsStr(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func TestSubnetChangeRecreatesNetworkUnlessUnmanagedUser(t *testing.T) {
	e := newEnv(t)
	v4a, _ := subnet()
	v4b := strings.Replace(v4a, "172.28.", "172.29.", 1)
	net := e.name("default")
	web := e.web("h1")
	web.Networks, web.Aliases = []string{net}, []string{"web"}
	a := &model.Assignment{
		Containers: []model.Container{web},
		Networks:   []model.NetworkSpec{{Name: net, IPv4Subnet: v4a, Labels: e.labels(resolve.LabelNetwork, "default")}},
	}
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	n1, err := e.d.cli.NetworkInspect(e.ctx, net, client.NetworkInspectOptions{})
	if err != nil {
		t.Fatal(err)
	}

	// An unmanaged container on the network blocks recreation.
	plain := e.name("hand")
	id := e.unlabeled(plain)
	if _, err := e.d.cli.NetworkConnect(e.ctx, net, client.NetworkConnectOptions{Container: id}); err != nil {
		t.Fatal(err)
	}
	a.Networks[0].IPv4Subnet = v4b
	_, err = e.d.Apply(e.ctx, a)
	if err == nil || !strings.Contains(err.Error(), plain) {
		t.Fatalf("err = %v, want one naming %s", err, plain)
	}
	if n, _ := e.d.cli.NetworkInspect(e.ctx, net, client.NetworkInspectOptions{}); n.Network.ID != n1.Network.ID {
		t.Fatal("network recreated while an unmanaged container used it")
	}
	if !e.inspect(plain).State.Running {
		t.Fatal("unmanaged container stopped")
	}

	// Without it, the network and its containers are recreated.
	if _, err := e.d.cli.NetworkDisconnect(e.ctx, net, client.NetworkDisconnectOptions{Container: id, Force: true}); err != nil {
		t.Fatal(err)
	}
	rep, err := e.d.Apply(e.ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("events: %q", rep.Events)
	n2, err := e.d.cli.NetworkInspect(e.ctx, net, client.NetworkInspectOptions{})
	if err != nil || n2.Network.ID == n1.Network.ID || n2.Network.IPAM.Config[0].Subnet.String() != v4b {
		t.Fatalf("network not recreated with %s (err %v)", v4b, err)
	}
	if wi := e.inspect(web.Name); !wi.State.Running || wi.NetworkSettings.Networks[net] == nil {
		t.Fatal("web not running on the recreated network")
	}
}

// TestDropNetworkRechecksUsers simulates an unmanaged container joining a
// network after planNetworks approved its recreation: dropNetwork must
// refuse and remove nothing, managed users included.
func TestDropNetworkRechecksUsers(t *testing.T) {
	e := newEnv(t)
	v4, _ := subnet()
	net := e.name("default")
	web := e.web("h1")
	web.Networks = []string{net}
	a := &model.Assignment{
		Containers: []model.Container{web},
		Networks:   []model.NetworkSpec{{Name: net, IPv4Subnet: v4, Labels: e.labels(resolve.LabelNetwork, "default")}},
	}
	if _, err := e.d.Apply(e.ctx, a); err != nil {
		t.Fatal(err)
	}
	nets, err := e.d.cli.NetworkList(e.ctx, client.NetworkListOptions{Filters: make(client.Filters).Add("name", net)})
	if err != nil || len(nets.Items) != 1 {
		t.Fatalf("network list: %v %d", err, len(nets.Items))
	}
	plain := e.name("late")
	id := e.unlabeled(plain)
	if _, err := e.d.cli.NetworkConnect(e.ctx, net, client.NetworkConnectOptions{Container: id}); err != nil {
		t.Fatal(err)
	}
	managed := map[string]container.Summary{}
	err = e.d.dropNetwork(e.ctx, &nets.Items[0], managed, nil, func(string, ...any) {})
	if err == nil || !strings.Contains(err.Error(), plain) {
		t.Fatalf("err = %v, want one naming %s", err, plain)
	}
	if !e.inspect(plain).State.Running {
		t.Fatal("unmanaged container stopped")
	}
	if !e.inspect(web.Name).State.Running {
		t.Fatal("managed user removed although the drop was refused")
	}
	if n, err := e.d.cli.NetworkInspect(e.ctx, net, client.NetworkInspectOptions{}); err != nil || n.Network.ID != nets.Items[0].ID {
		t.Fatal("network removed")
	}
}

// A delivered file is readable by a non-root user inside the container
// (the OpenTelemetry collector runs as uid 10001), even when the agent's
// umask is 0077 and the platform directories are created tight.
func TestFilesReadableByNonRootUser(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	e := newEnv(t)
	c := model.Container{
		Name: e.name("files"), Image: plainImage, Cmd: []string{"sleep", "3600"},
		Labels: e.labels(resolve.LabelService, "files"),
		Files:  []model.File{{Path: "/etc/sheerglass/test.conf", Content: []byte("readable\n")}},
	}
	if err := resolve.SetConfigHash(&c); err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{c}}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := e.d.Exec(e.ctx, c.Name, []string{"chpst", "-u", "nobody", "cat", "/etc/sheerglass/test.conf"}, &out); err != nil {
		t.Fatalf("non-root read: %v (%q)", err, out.String())
	}
	if got := strings.TrimSpace(out.String()); got != "readable" {
		t.Errorf("non-root read %q", got)
	}
}

func TestSweepableNeedsATestNameAndItsLabel(t *testing.T) {
	lab := func(id string) map[string]string { return map[string]string{testLabel: id} }
	cases := []struct {
		name   string
		labels map[string]string
		want   bool
	}{
		{"sg-tdeadbeef-web", lab("deadbeef"), true},
		{"sg-tdeadbeef-web-old-01234567", lab("deadbeef"), true},
		{"sg-tdeadbeef_run_0a1b", lab("deadbeef"), true},
		{"sgtest-src-deadbeef", lab("deadbeef"), true},
		{"sg-caddy-test-deadbeef", lab("deadbeef"), true},
		{"sg-edge-test-deadbeef", lab("deadbeef"), true},
		{"sg-tdeadbeef-web", lab("cafef00d"), false}, // another test's id
		{"sg-tdeadbeef-web", nil, false},
		{"sg-tools-web", lab("deadbeef"), false}, // a real app named t…
		{"sg-caddy", lab("deadbeef"), false},
		{"sg-edge", lab("deadbeef"), false},
		{"galerie-postgres-1", lab("deadbeef"), false},
		{"sg-caddy-test-deadbeef-x", lab("deadbeef"), false},
	}
	for _, c := range cases {
		if got := sweepable(c.name, c.labels); got != c.want {
			t.Errorf("sweepable(%q, %v) = %v, want %v", c.name, c.labels, got, c.want)
		}
	}
}

// testLookup resolves every host to a documentation address, clear of the
// ranges the tests pin.
func testLookup(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
}
