//go:build docker

package docker

import (
	"crypto/rand"
	"io"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
)

// logsOf returns a container's output as docker logs shows it.
func (e *env) logsOf(name string) string {
	e.t.Helper()
	r, err := e.d.cli.ContainerLogs(e.ctx, name, client.ContainerLogsOptions{ShowStdout: true})
	if err != nil {
		e.t.Fatal(err)
	}
	defer r.Close()
	b, _ := io.ReadAll(r)
	return string(b)
}

// The listener runs in a container publishing its port on the loopback, as
// sg-otel does: the daemon, which delivers fluentd logs, reaches it there.
// It prints the words it receives, one per line (msgpack keeps strings
// verbatim; Docker holds back output without a newline).
func TestLogDriverSendsToFluentListener(t *testing.T) {
	e := newEnv(t)
	n, _ := rand.Int(rand.Reader, big.NewInt(10000))
	port := 30000 + int(n.Int64())
	listener := model.Container{
		Name: e.name("fluent"), Image: plainImage,
		Cmd:    []string{"sh", "-c", `while true; do nc -l -p 24224 | tr -c "a-zA-Z0-9._/-" "\n"; done`},
		Labels: e.labels(resolve.LabelService, "fluent"),
		Ports:  []model.PortBinding{{HostIP: "127.0.0.1", HostPort: port, ContainerPort: 24224}},
	}
	marker := "sheerglass-log-marker-" + e.id
	c := model.Container{
		Name: e.name("logger"), Image: plainImage,
		Cmd:    []string{"sh", "-c", "sleep 2; echo " + marker + "; sleep 3600"},
		Labels: e.labels(resolve.LabelService, "logger"),
		Log: &model.LogConfig{Driver: "fluentd", Opts: map[string]string{
			"fluentd-address": "127.0.0.1:" + strconv.Itoa(port),
			"fluentd-async":   "true",
			"tag":             "{{.Name}}",
			"labels":          "sheerglass.org,sheerglass.app,sheerglass.service,sheerglass.deployment",
		}},
		DependsOn: []string{listener.Name},
	}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{listener, c}}); err != nil {
		t.Fatal(err)
	}
	if lc := e.inspect(c.Name).HostConfig.LogConfig; lc.Type != "fluentd" || lc.Config["tag"] != "{{.Name}}" {
		t.Errorf("log config = %+v", lc)
	}
	if lc := e.inspect(listener.Name).HostConfig.LogConfig; lc.Type == "fluentd" {
		t.Errorf("listener without Log got %+v", lc)
	}
	deadline := time.Now().Add(30 * time.Second)
	var got string
	for got = e.logsOf(listener.Name); !strings.Contains(got, marker); got = e.logsOf(listener.Name) {
		if time.Now().After(deadline) {
			t.Fatalf("the container's log line never reached the fluent forward listener; it got %q", got)
		}
		time.Sleep(200 * time.Millisecond)
	}
	// The record carries the container's name and labels.
	for _, want := range []string{c.Name, "sheerglass.app", "t" + e.id, "sheerglass.service", "logger"} {
		if !strings.Contains(got, want) {
			t.Errorf("record lacks %q: %q", want, got)
		}
	}
	// Dual logging: docker logs still shows the line.
	if out := e.logsOf(c.Name); !strings.Contains(out, marker) {
		t.Errorf("docker logs lacks the line: %q", out)
	}
}

func TestHostBindOnlyForPlatformContainersOfNamedImages(t *testing.T) {
	e := newEnv(t)
	c := model.Container{
		Name: e.name("collector"), Image: plainImage,
		Cmd:    []string{"sleep", "3600"},
		Labels: e.labels(resolve.LabelService, "otel"),
		Mounts: []model.Mount{{HostPath: "/var/run/docker.sock", ContainerPath: "/var/run/docker.sock", ReadOnly: true}},
	}
	// An app container may not bind a host path: its app is held back,
	// with the reason, before changes.
	if rep, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{c}}); err != nil ||
		!strings.Contains(rep.Held[c.Name], "platform containers") {
		t.Fatalf("app container with a host bind: err = %v, held %q", err, rep.Held)
	}
	if e.exists(c.Name) {
		t.Fatal("container created despite the refusal")
	}

	// A platform container's image the node does not name in agent.yaml:
	// refused too.
	c.Labels[resolve.LabelApp] = resolve.PlatformApp
	if rep, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{c}}); err != nil ||
		!strings.Contains(rep.Held[c.Name], "docker_socket_images") {
		t.Fatalf("platform container of an image not named: err = %v, held %q", err, rep.Held)
	}
	if e.exists(c.Name) {
		t.Fatal("container created despite the refusal")
	}

	e.d.SocketImages = []string{plainImage}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{c}}); err != nil {
		t.Fatal(err)
	}
	ins := e.inspect(c.Name)
	i := slices.IndexFunc(ins.Mounts, func(m container.MountPoint) bool { return m.Destination == "/var/run/docker.sock" })
	if i < 0 || ins.Mounts[i].RW || ins.Mounts[i].Type != mount.TypeBind {
		t.Errorf("mounts = %+v, want the socket bound read-only", ins.Mounts)
	}
	if gid, ok := fileGroup("/var/run/docker.sock"); ok {
		if !slices.Contains(ins.HostConfig.GroupAdd, strconv.Itoa(gid)) {
			t.Errorf("group add = %v, want the socket's group %d", ins.HostConfig.GroupAdd, gid)
		}
	} else {
		t.Log("no docker socket group on this host")
	}
	if lc := ins.HostConfig.LogConfig; lc.Type == "fluentd" {
		t.Errorf("container without Log got %+v", lc)
	}
}
