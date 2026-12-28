package docker

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// Shared network namespaces (model.Container.NetworkOf): the tailnet's
// Caddy runs in sg-tailnet's namespace, so that only sg-tailnet's
// loopback reaches its listener. Docker binds such a container to its
// holder's id (container:<id>): once the holder is made or started anew,
// the other is left in a namespace that is gone, running and serving
// nothing. So it is made anew after its holder, in the same apply, or at
// the next one (the agent's reconcile tick) when Docker restarted the
// holder meanwhile.

// allowedSysctls are the kernel settings a platform container may be given,
// each with the one value allowed: forwarding off, so that a container on
// several networks routes nothing between them.
var allowedSysctls = map[string]string{
	"net.ipv4.ip_forward":          "0",
	"net.ipv6.conf.all.forwarding": "0",
}

// checkNamespaces refuses, before anything changes, a shared namespace, a
// sysctl or a gateway network the runtime does not make: on a container
// that is no platform container, a shared namespace with anything of a
// network of its own (a network, an address, an alias, a port, an HTTP
// health check, a roll) or whose holder is no other container of the
// assignment it depends on, a holder that shares one itself, a sysctl
// outside allowedSysctls (or on a container that shares a namespace), and
// a gateway network the container does not join.
func checkNamespaces(cs []model.Container) error {
	byName := map[string]model.Container{}
	for _, c := range cs {
		byName[c.Name] = c
	}
	for _, c := range cs {
		fail := func(format string, a ...any) error {
			return fmt.Errorf("container %s: "+format, append([]any{c.Name}, a...)...)
		}
		if (c.NetworkOf != "" || len(c.Sysctls) > 0) && !isPlatform(c) {
			return fail("only a platform container shares a network namespace or has sysctls")
		}
		if c.GatewayNetwork != "" && !slices.Contains(c.Networks, c.GatewayNetwork) {
			return fail("its gateway network %s is not one it joins", c.GatewayNetwork)
		}
		for k, v := range c.Sysctls {
			if want, ok := allowedSysctls[k]; !ok || v != want {
				return fail("sysctl %s=%s is not one the runtime sets", k, v)
			}
		}
		if c.NetworkOf == "" {
			continue
		}
		h, ok := byName[c.NetworkOf]
		switch {
		case len(c.Networks) > 0 || len(c.IPv4) > 0 || len(c.IPv4Alt) > 0 || len(c.Aliases) > 0 || len(c.Ports) > 0 || c.GatewayNetwork != "":
			return fail("it shares %s's network namespace and has a network, address, alias or port of its own", c.NetworkOf)
		case c.Health != nil && c.Health.HTTPPath != "":
			return fail("it shares %s's network namespace and has an HTTP health check", c.NetworkOf)
		case c.Update == "start-first":
			return fail("it shares %s's network namespace and can't roll", c.NetworkOf)
		case len(c.Sysctls) > 0:
			return fail("it shares %s's network namespace, whose sysctls are its holder's", c.NetworkOf)
		case !ok || h.Name == c.Name:
			return fail("it shares the network namespace of %s, which is no other container of the assignment", c.NetworkOf)
		case h.NetworkOf != "":
			return fail("it shares %s's network namespace, which shares another's", c.NetworkOf)
		case !slices.Contains(c.DependsOn, c.NetworkOf):
			return fail("it shares %s's network namespace and does not depend on it", c.NetworkOf)
		}
	}
	return nil
}

// sharedNamespaceStale reports why ex, the container c that shares the
// network namespace of the holder (holder, as listed, decided holderAct),
// must be made anew, "" when it need not:
//   - the holder is made or started anew in this apply;
//   - ex is in the namespace of a container that is not the holder (the
//     holder was replaced meanwhile);
//   - the holder started after ex did (Docker restarted it).
//
// A start time that can't be read decides nothing.
func (d *Driver) sharedNamespaceStale(ctx context.Context, ex container.Summary, holder *container.Summary, holderAct action) (string, error) {
	switch {
	case holder == nil || holderAct == actCreate || holderAct == actRecreate:
		return "the container whose network it shares is made anew", nil
	case holderAct == actStart:
		return "the container whose network it shares is started again", nil
	case ex.HostConfig.NetworkMode != "container:"+holder.ID:
		return "the container whose network it shares was replaced", nil
	}
	started := func(id string) (time.Time, error) {
		r, err := d.cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
		if err != nil {
			return time.Time{}, err
		}
		if r.Container.State == nil || !r.Container.State.Running {
			return time.Time{}, nil
		}
		t, err := time.Parse(time.RFC3339Nano, r.Container.State.StartedAt)
		if err != nil || t.Year() <= 1 {
			return time.Time{}, nil
		}
		return t, nil
	}
	h, err := started(holder.ID)
	if err != nil {
		return "", fmt.Errorf("inspect %s: %w", containerName(*holder), err)
	}
	e, err := started(ex.ID)
	if err != nil {
		return "", fmt.Errorf("inspect %s: %w", containerName(ex), err)
	}
	if !h.IsZero() && !e.IsZero() && h.After(e) {
		return "the container whose network it shares started again since", nil
	}
	return "", nil
}

// noteHolders keeps the names of the containers of cs another shares the
// network namespace of.
func (d *Driver) noteHolders(cs []model.Container) {
	m := map[string]bool{}
	for _, c := range cs {
		if c.NetworkOf != "" {
			m[c.NetworkOf] = true
		}
	}
	d.holders.Store(&m)
}

// holderStarted wakes the agent (Wake) when name, which another container
// shares the network namespace of, started: its apply makes that one anew
// (sharedNamespaceStale). A wake already waiting is enough.
func (d *Driver) holderStarted(name string) {
	if m := d.holders.Load(); m == nil || !(*m)[name] {
		return
	}
	select {
	case d.jobs().wake <- struct{}{}:
	default:
	}
}
