package agent

import (
	"context"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

const isWindows = goruntime.GOOS == "windows"

// Facts describes this machine: name, location and availability from cfg,
// arch, CPUs, memory, the filesystems holding StateDir and DataRoot, and
// NVIDIA GPUs when nvidia-smi is present.
func Facts(cfg *config.Agent) (store.Node, error) {
	n := store.Node{
		Name: cfg.NodeName, Arch: goruntime.GOARCH, Location: cfg.Location, Availability: cfg.Availability,
		CPUs: goruntime.NumCPU(),
	}
	mem, err := memoryMB()
	if err != nil {
		return store.Node{}, err
	}
	n.MemoryMB = mem
	var paths []string
	for _, p := range []string{cfg.StateDir, cfg.DataRoot} {
		if p != "" {
			paths = append(paths, p)
		}
	}
	if n.Disks, err = disks(paths); err != nil {
		return store.Node{}, err
	}
	n.GPUs = gpus()
	return n, nil
}

// NodeInfo converts facts to the registration form.
func NodeInfo(n store.Node) api.NodeInfo {
	out := api.NodeInfo{Name: n.Name, Arch: n.Arch, Location: n.Location, Availability: n.Availability,
		CPUs: n.CPUs, MemoryMB: n.MemoryMB, Disks: []api.Disk{}, GPUs: []api.GPU{}}
	for _, d := range n.Disks {
		out.Disks = append(out.Disks, api.Disk{Mount: d.Mount, SizeBytes: d.SizeBytes, FreeBytes: d.FreeBytes})
	}
	for _, g := range n.GPUs {
		out.GPUs = append(out.GPUs, api.GPU{Model: g.Model, MemoryMB: g.MemoryMB})
	}
	return out
}

// gpus asks nvidia-smi, when installed; otherwise the node has none.
func gpus() []store.GPU {
	bin, err := exec.LookPath("nvidia-smi")
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "--query-gpu=name,memory.total", "--format=csv,noheader,nounits").Output()
	if err != nil {
		return nil
	}
	return parseNvidiaSMI(string(out))
}

// parseNvidiaSMI reads "name, memory_mib" lines.
func parseNvidiaSMI(out string) []store.GPU {
	var gs []store.GPU
	for _, line := range strings.Split(out, "\n") {
		i := strings.LastIndex(line, ",")
		if i < 0 {
			continue
		}
		mb, err := strconv.Atoi(strings.TrimSpace(line[i+1:]))
		if err != nil {
			continue
		}
		gs = append(gs, store.GPU{Model: strings.TrimSpace(line[:i]), MemoryMB: mb})
	}
	return gs
}

// existing returns p or its nearest existing ancestor, so facts work before
// the state dir is created.
func existing(p string, stat func(string) error) string {
	for {
		if stat(p) == nil {
			return p
		}
		parent := filepath.Dir(p)
		if parent == p {
			return p
		}
		p = parent
	}
}
