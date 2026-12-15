//go:build docker

package docker

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// A labelled busybox container that exits calls changed, and Running then
// reads its exit code and finish time; Disks measures both filesystems.
func TestWatchRealDaemon(t *testing.T) {
	e := newEnv(t)
	if _, err := e.d.ensureImage(e.ctx, plainImage, ""); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	changes := make(chan struct{}, 16)
	done := make(chan error, 1)
	go func() {
		done <- e.d.Watch(ctx, func() {
			select {
			case changes <- struct{}{}:
			default:
			}
		})
	}()

	name := e.name("exits")
	cfg := &container.Config{Image: plainImage, Cmd: []string{"sh", "-c", "sleep 1; exit 3"},
		Labels: map[string]string{resolve.LabelManaged: "true", testLabel: e.id}}
	r, err := e.d.cli.ContainerCreate(e.ctx, client.ContainerCreateOptions{Name: name, Config: cfg, HostConfig: &container.HostConfig{}})
	if err != nil {
		t.Fatal(err)
	}
	// The stream may connect after the first start: the container is
	// started again each time it has exited until an event arrives.
	testwait.For(t, "an event for the container", func() bool {
		select {
		case <-changes:
			return true
		case err := <-done:
			t.Fatalf("Watch ended: %v", err)
		default:
		}
		if !e.inspect(r.ID).State.Running {
			if _, err := e.d.cli.ContainerStart(e.ctx, r.ID, client.ContainerStartOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		return false
	})
	testwait.For(t, "the exit to be observed", func() bool {
		obs, err := e.d.Running(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			if o.Name == name && o.State == "exited" {
				if o.ExitCode != 3 || o.FinishedAt.IsZero() {
					t.Fatalf("observed %+v, want exit code 3 and a finish time", o)
				}
				return true
			}
		}
		return false
	})
	cancel()
	if err := <-done; err != context.Canceled {
		t.Errorf("Watch = %v, want context.Canceled", err)
	}

	// The engine's root is measured where the agent runs, beside the
	// engine. A test daemon in another VM (Docker Desktop) has a root this
	// machine cannot see: then only the data root is measured, and the
	// error names the docker filesystem.
	info, err := e.d.cli.Info(e.ctx, client.InfoOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"docker", "data"}
	if _, serr := os.Stat(info.Info.DockerRootDir); serr != nil {
		want = []string{"data"}
	}
	disks, err := e.d.Disks(e.ctx)
	if len(want) == 2 && err != nil {
		t.Fatal(err)
	}
	if len(want) == 1 && (err == nil || !strings.Contains(err.Error(), "docker filesystem")) {
		t.Errorf("Disks error %v, want one naming the docker filesystem", err)
	}
	var got []string
	for _, d := range disks {
		got = append(got, d.Name)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("disks %+v, want %v", disks, want)
	}
	for _, d := range disks {
		if d.TotalBytes <= 0 || d.UsedBytes < 0 || d.UsedBytes > d.TotalBytes {
			t.Errorf("disk %+v out of range", d)
		}
	}
}
