package docker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

// CheckPorts fails, naming each port and what holds it (a container by name,
// or "a host process"), when any wanted host port cannot be bound. It asks
// the Docker daemon from the environment (DOCKER_HOST) which containers
// publish ports.
func CheckPorts(ctx context.Context, wanted []model.PortBinding) error {
	cli, err := client.New(client.FromEnv)
	if err != nil {
		return fmt.Errorf("docker client: %w", err)
	}
	defer cli.Close()
	cs, err := cli.ContainerList(ctx, client.ContainerListOptions{})
	if err != nil {
		return fmt.Errorf("list containers: %w", err)
	}
	return checkPorts(ctx, cs.Items, wanted)
}

// portsToCheck collects the host ports the assignment's containers need that
// are not already published by the managed container of the same name
// (which keeps them, or frees them when it is recreated). Port 0 is skipped.
func portsToCheck(cs []model.Container, existing map[string]container.Summary) []model.PortBinding {
	var out []model.PortBinding
	for _, c := range cs {
		ex, has := existing[c.Name]
		for _, p := range c.Ports {
			if p.HostPort == 0 {
				continue
			}
			if has && ex.State == container.StateRunning && publishes(ex, p) {
				continue
			}
			out = append(out, p)
		}
	}
	return out
}

func publishes(s container.Summary, p model.PortBinding) bool {
	for _, ps := range s.Ports {
		if int(ps.PublicPort) == p.HostPort && ipOverlap(p.HostIP, ps.IP) {
			return true
		}
	}
	return false
}

// ipOverlap reports whether a wanted host IP ("" = all) and a published one
// (unset or unspecified = all) can conflict.
func ipOverlap(wanted string, held netip.Addr) bool {
	if wanted == "" || !held.IsValid() || held.IsUnspecified() {
		return true
	}
	w, err := netip.ParseAddr(wanted)
	if err != nil || w.IsUnspecified() {
		return true
	}
	return w.Unmap() == held.Unmap()
}

// portHolder names the running container publishing p, or "".
func portHolder(p model.PortBinding, cs []container.Summary) string {
	for _, c := range cs {
		if c.State == container.StateRunning && publishes(c, p) {
			return containerName(c)
		}
	}
	return ""
}

// checkPorts checks each wanted port against the running containers, then
// by binding it.
func checkPorts(ctx context.Context, cs []container.Summary, wanted []model.PortBinding) error {
	var msgs []string
	for _, p := range wanted {
		if err := ctx.Err(); err != nil {
			return err
		}
		addr := net.JoinHostPort(p.HostIP, strconv.Itoa(p.HostPort))
		if h := portHolder(p, cs); h != "" {
			msgs = append(msgs, fmt.Sprintf("port %s is held by container %s", addr, h))
			continue
		}
		l, err := net.Listen("tcp", addr)
		if err == nil {
			l.Close()
			continue
		}
		if isAddrInUse(err) {
			msgs = append(msgs, fmt.Sprintf("port %s is held by a host process", addr))
		} else {
			msgs = append(msgs, fmt.Sprintf("port %s cannot be bound: %v", addr, err))
		}
	}
	if len(msgs) > 0 {
		return errors.New(strings.Join(msgs, "; "))
	}
	return nil
}
