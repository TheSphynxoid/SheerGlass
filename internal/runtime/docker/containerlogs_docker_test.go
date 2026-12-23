//go:build docker

package docker

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

func TestContainerLogsRefusesUnmanaged(t *testing.T) {
	e := newEnv(t)
	name := e.unlabeled(e.name("plain"))
	var out strings.Builder
	if err := e.d.ContainerLogs(e.ctx, name, time.Time{}, &out); err == nil {
		t.Fatal("an unmanaged container's logs were read")
	}
	if out.Len() != 0 {
		t.Errorf("a refusal wrote %q", out.String())
	}
	if err := e.d.ContainerLogs(e.ctx, e.name("missing"), time.Time{}, &out); !errors.Is(err, runtime.ErrNoContainer) {
		t.Errorf("missing container: err = %v, want ErrNoContainer", err)
	}
}

func TestContainerLogsSince(t *testing.T) {
	e := newEnv(t)
	c := model.Container{
		Name: e.name("talker"), Image: plainImage,
		Cmd:    []string{"sh", "-c", "echo before; sleep 3; echo after; sleep 3600"},
		Labels: e.labels(resolve.LabelService, "talker"),
	}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{c}}); err != nil {
		t.Fatal(err)
	}
	// since is a second after the first line's time, as the container
	// wrote it: Docker filters at whole seconds, and the later line comes
	// 3 seconds after the first.
	logs := func(since time.Time) string {
		var out strings.Builder
		if err := e.d.ContainerLogs(e.ctx, c.Name, since, &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	var first string
	testwait.For(t, "the first line", func() bool { first = logs(time.Time{}); return strings.Contains(first, "before") })
	at, err := time.Parse(time.RFC3339Nano, strings.SplitN(first, " ", 2)[0])
	if err != nil {
		t.Fatalf("no timestamp: %q", first)
	}
	since := at.Add(time.Second)
	var got string
	testwait.For(t, "the later line", func() bool { got = logs(since); return strings.Contains(got, "after") })
	if strings.Contains(got, "before") {
		t.Errorf("a line before since was returned: %q", got)
	}
	if _, err := time.Parse(time.RFC3339Nano, strings.SplitN(got, " ", 2)[0]); err != nil {
		t.Errorf("no timestamp: %q", got)
	}
}

// rawContainer creates and starts a busybox container with exactly the given
// labels (plus the test label, so cleanup finds it) and log config.
func (e *env) rawContainer(name string, labels map[string]string, lc *container.LogConfig, script string) {
	e.t.Helper()
	if _, err := e.d.ensureImage(e.ctx, plainImage, ""); err != nil {
		e.t.Fatal(err)
	}
	labels[testLabel] = e.id
	hc := &container.HostConfig{}
	if lc != nil {
		hc.LogConfig = *lc
	}
	r, err := e.d.cli.ContainerCreate(e.ctx, client.ContainerCreateOptions{Name: name,
		Config:     &container.Config{Image: plainImage, Cmd: []string{"sh", "-c", script}, Labels: labels},
		HostConfig: hc})
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.d.cli.ContainerStart(e.ctx, r.ID, client.ContainerStartOptions{}); err != nil {
		e.t.Fatal(err)
	}
}

// follower starts a managed container that says a, then b a second later.
func (e *env) follower(name string) {
	e.t.Helper()
	e.rawContainer(name, e.labels(resolve.LabelService, "talker"), nil, "echo a; sleep 1; echo b; sleep 30")
}

func TestFollowLogsStreamsNewLines(t *testing.T) {
	e := newEnv(t)
	name := e.name("talker")
	e.follower(name)
	pr, pw := io.Pipe()
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	defer pr.Close() // after the select: a FollowLogs write in progress returns
	done := make(chan error, 1)
	go func() { done <- e.d.FollowLogs(ctx, name, time.Time{}, pw) }()
	got := make(chan string, 1)
	go func() {
		var sb strings.Builder
		sc := bufio.NewScanner(pr)
		for sc.Scan() {
			sb.WriteString(sc.Text() + "\n")
			if strings.HasSuffix(sc.Text(), " b") {
				got <- sb.String()
				return
			}
		}
	}()
	select {
	case s := <-got:
		if !strings.Contains(s, " a\n") {
			t.Errorf("the first line is missing: %q", s)
		}
		if _, err := time.Parse(time.RFC3339Nano, strings.SplitN(s, " ", 2)[0]); err != nil {
			t.Errorf("no timestamp: %q", s)
		}
	case err := <-done:
		t.Fatalf("FollowLogs ended before b arrived: %v", err)
	case <-time.After(testwait.Ceiling):
		t.Fatal("b did not arrive while the container runs")
	}
}

func TestFollowLogsEndsWithContext(t *testing.T) {
	e := newEnv(t)
	name := e.name("talker")
	e.follower(name)
	ctx, cancel := context.WithCancel(e.ctx)
	done := make(chan error, 1)
	go func() { done <- e.d.FollowLogs(ctx, name, time.Time{}, io.Discard) }()
	time.Sleep(500 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	case <-time.After(testwait.Ceiling):
		t.Fatalf("FollowLogs did not end within %s of cancel", testwait.Ceiling)
	}
}

func TestFollowLogsEndsWhenContainerStops(t *testing.T) {
	e := newEnv(t)
	name := e.name("talker")
	e.follower(name)
	done := make(chan error, 1)
	go func() { done <- e.d.FollowLogs(e.ctx, name, time.Time{}, io.Discard) }()
	time.Sleep(500 * time.Millisecond)
	timeout := 0
	if _, err := e.d.cli.ContainerStop(e.ctx, name, client.ContainerStopOptions{Timeout: &timeout}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("err = %v, want nil", err)
		}
	case <-time.After(testwait.Ceiling):
		t.Fatal("FollowLogs did not end when the container stopped")
	}
}

func TestFollowLogsRefusesUnmanagedAndRun(t *testing.T) {
	e := newEnv(t)
	e.unlabeled(e.name("plain"))
	runName := "sg-t" + e.id + "_run_" + e.id // a run's name: only that makes a run
	rl := e.labels(resolve.LabelService, "talker")
	rl[resolve.LabelRun] = "rn-" + e.id
	e.rawContainer(runName, rl, nil, "sleep 30")
	for _, name := range []string{e.name("plain"), runName} {
		var out strings.Builder
		err := e.d.FollowLogs(e.ctx, name, time.Time{}, &out)
		if err == nil {
			t.Fatalf("%s: a refused container was followed", name)
		}
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error does not name the container: %v", err)
		}
		if out.Len() != 0 {
			t.Errorf("a refusal wrote %q", out.String())
		}
	}
	if err := e.d.FollowLogs(e.ctx, e.name("missing"), time.Time{}, io.Discard); !errors.Is(err, runtime.ErrNoContainer) {
		t.Errorf("missing container: err = %v, want ErrNoContainer", err)
	}
}

// Docker's dual logging serves "docker logs" for a container whose driver
// is fluentd; the live part of a follow depends on it.
func TestContainerLogsUnderFluentdDriver(t *testing.T) {
	e := newEnv(t)
	name := e.name("fluent")
	e.rawContainer(name, e.labels(resolve.LabelService, "fluent"), &container.LogConfig{
		Type:   "fluentd",
		Config: map[string]string{"fluentd-address": "127.0.0.1:1", "fluentd-async": "true"},
	}, "echo dual-logged; sleep 30")
	deadline := time.Now().Add(15 * time.Second)
	for {
		var out strings.Builder
		err := e.d.ContainerLogs(e.ctx, name, time.Time{}, &out)
		if err == nil && strings.Contains(out.String(), "dual-logged") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("docker logs is not served under fluentd: err=%v out=%q", err, out.String())
		}
		time.Sleep(300 * time.Millisecond)
	}
}
