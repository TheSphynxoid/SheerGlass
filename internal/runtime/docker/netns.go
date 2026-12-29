package docker

import (
	"cmp"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/client/pkg/versions"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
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
// several networks routes nothing between them, and IPv6 off, so that no
// IPv6 default route (which gw-priority does not hold on an IPv4 gateway
// network) goes through an app network that has IPv6. Docker gives such a
// container no IPv6 address on an IPv6 network.
var allowedSysctls = map[string]string{
	"net.ipv4.ip_forward":                "0",
	"net.ipv6.conf.all.disable_ipv6":     "1",
	"net.ipv6.conf.default.disable_ipv6": "1",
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
		case !isPlatform(h) || h.Labels[resolve.LabelOrg] != c.Labels[resolve.LabelOrg]:
			return fail("it shares the network namespace of %s, which is not a platform container of its organisation", c.NetworkOf)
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
// network namespace of, and the ids those have now (managed, by name): an
// old holder put back after a failed update starts under its id, its name
// perhaps not yet its own again.
func (d *Driver) noteHolders(cs []model.Container, managed map[string]container.Summary) {
	m := map[string]bool{}
	for _, c := range cs {
		if c.NetworkOf != "" {
			m[c.NetworkOf] = true
			if ex, ok := managed[c.NetworkOf]; ok && ex.ID != "" {
				m[ex.ID] = true
			}
		}
	}
	d.holders.Store(&m)
}

// holderStarted wakes the agent (Wake) when container id, called name,
// which another container shares the network namespace of, started: its
// apply makes that one anew (sharedNamespaceStale). A wake already waiting
// is enough.
func (d *Driver) holderStarted(id, name string) {
	if m := d.holders.Load(); m == nil || !((*m)[name] || (id != "" && (*m)[id])) {
		return
	}
	select {
	case d.jobs().wake <- struct{}{}:
	default:
	}
}

// The fixed words a held holder, and what shares its namespace, is said by
// (Report.Held): the server words each itself.
const (
	reasonEngineTooOld = "tailnet-engine-too-old: not started: Docker keeps the default route of its network namespace on its gateway network only from Docker 28 (API 1.48) on"
	reasonRouteUnsafe  = "tailnet-route-unsafe: stopped: a default route of its network namespace went through another network than its gateway network; tried again once its config or networks change"
	reasonRouteUnread  = "tailnet-route-unread: stopped: the routes of its network namespace could not be read; tried again within a minute"
	reasonRouteForeign = "tailnet-route-foreign: stopped: the process Docker names for its network namespace is in another namespace on the host (Docker runs in a pid namespace of its own), so its routes could not be read; tried again within a minute"
)

// whyForeign is leavesItsGateway's why when the pid Docker gives is not in
// the container's network namespace on the host: Docker in a pid namespace
// of its own (nested, rootless, sysbox), whose pid is another process's
// here. Its table would be that process's, the host's mostly.
const whyForeign = "the process Docker names is not in its network namespace on the host"

// minGatewayAPI is the first API version whose engine honours gw-priority.
const minGatewayAPI = "1.48"

// routeRetry is how long a holder whose routes could not be read is kept
// off before it is tried again (the agent is woken then).
const routeRetry = time.Minute

// maxRouteFile bounds what is read of a namespace's route table: a larger
// one is a table that can't be read.
const maxRouteFile = 256 << 10

// hasIPv6 reports whether the kernel has IPv6 (ProcRoot/sys/net/ipv6).
func (d *Driver) hasIPv6() bool {
	_, err := os.Stat(filepath.Join(cmp.Or(d.ProcRoot, "/proc"), "sys", "net", "ipv6"))
	return err == nil
}

// sysctlsHere is c's sysctls as this kernel can take them: without IPv6
// (booted with ipv6.disable=1, say) there is nothing to set for it, and
// Docker would refuse to start the container. No IPv6, no IPv6 route.
func (d *Driver) sysctlsHere(want map[string]string) map[string]string {
	if len(want) == 0 {
		return nil
	}
	out := maps.Clone(want)
	if !d.hasIPv6() {
		maps.DeleteFunc(out, func(k, _ string) bool { return strings.HasPrefix(k, "net.ipv6.") })
	}
	return out
}

// gatewayPrint is what a holder's unsafe route is remembered by: its config
// and its networks. A change of either tries it again.
func gatewayPrint(c model.Container) string {
	nets := slices.Sorted(slices.Values(c.Networks))
	return c.ConfigHash + "\x00" + strings.Join(nets, "\x00")
}

// routeBlocks is what the driver keeps of holders it stopped: those whose
// default route left their gateway network (unsafe, by name, with their
// gatewayPrint), kept in the record so that an agent restart starts no
// unsafe namespace again, and those whose routes could not be read
// (unread, by name, until when they stay off), in memory.
func (d *Driver) routeBlocks() (unsafe map[string]string, unread map[string]time.Time) {
	d.own.mu.Lock()
	unsafe = maps.Clone(d.record().RouteBlocked)
	d.own.mu.Unlock()
	d.mu.Lock()
	unread = maps.Clone(d.routeUnread)
	d.mu.Unlock()
	return unsafe, unread
}

// noteRoutes records what checkGateways found of holder c: unsafe, its
// routes left its gateway network; unread, they could not be read; neither,
// they are safe.
func (d *Driver) noteRoutes(c model.Container, unsafe, unread bool) {
	d.own.mu.Lock()
	r := d.record()
	if _, had := r.RouteBlocked[c.Name]; unsafe || had {
		if unsafe {
			if r.RouteBlocked == nil {
				r.RouteBlocked = map[string]string{}
			}
			r.RouteBlocked[c.Name] = gatewayPrint(c)
		} else {
			delete(r.RouteBlocked, c.Name)
		}
		d.saveRecord()
	}
	d.own.mu.Unlock()
	d.mu.Lock()
	if unread {
		if d.routeUnread == nil {
			d.routeUnread = map[string]time.Time{}
		}
		until := d.clk().Now().Add(routeRetry)
		d.routeUnread[c.Name] = until
		d.mu.Unlock()
		j := d.jobs()
		j.mu.Lock()
		d.wakeAt(j, d.clk(), until)
		j.mu.Unlock()
		return
	}
	delete(d.routeUnread, c.Name)
	d.mu.Unlock()
}

// pairOff takes out of cs each container with a gateway network that can't
// run as it must, with every container that shares its namespace, and
// says why (by name, Report.Held): on an engine before minGatewayAPI, which
// ignores gw-priority; one whose default route left its gateway network
// (checkGateways), until its config or networks change; and one whose
// routes could not be read, for routeRetry. What is taken out is not made,
// and an existing one goes as a container the assignment no longer has:
// nothing serves where the namespace's route can't be trusted. Every other
// container is applied as ever.
func (d *Driver) pairOff(cs []model.Container) ([]model.Container, map[string]string) {
	off := map[string]string{}
	v := d.cli.ClientVersion()
	unsafe, unread := d.routeBlocks()
	now := d.clk().Now()
	for _, c := range cs {
		if c.GatewayNetwork == "" {
			continue
		}
		switch {
		case v == "" || versions.LessThan(v, minGatewayAPI):
			off[c.Name] = reasonEngineTooOld
		case unsafe[c.Name] != "" && unsafe[c.Name] == gatewayPrint(c):
			off[c.Name] = reasonRouteUnsafe
		case !unread[c.Name].IsZero() && now.Before(unread[c.Name]):
			off[c.Name] = reasonRouteUnread
			d.mu.Lock()
			if d.routeForeign[c.Name] {
				off[c.Name] = reasonRouteForeign
			}
			d.mu.Unlock()
		}
	}
	for _, c := range cs {
		if r, ok := off[c.NetworkOf]; ok && c.NetworkOf != "" {
			off[c.Name] = r
		}
	}
	if len(off) == 0 {
		return cs, nil
	}
	return slices.DeleteFunc(slices.Clone(cs), func(c model.Container) bool { _, ok := off[c.Name]; return ok }), off
}

// checkGateways reads the default routes (IPv4 and IPv6) of each running
// container of cs with a gateway network that only (nil: every one)
// admits. One through any other network, or routes that can't be read,
// stop it and every container sharing its namespace, said so in the map it
// returns (reasonRouteUnsafe, reasonRouteUnread); pairOff keeps them out
// (until their config or networks change, or for routeRetry). It fails
// closed: a gateway Docker did not keep (an engine that ignores gw-priority,
// an IPv6 route of an app network) never carries the namespace's traffic.
// It runs as soon as the holder's turn ends, so that window is that turn's
// alone, and again at the end of the apply for a holder no turn applied.
func (d *Driver) checkGateways(ctx context.Context, cs []model.Container, only func(model.Container) bool, event func(string, ...any)) map[string]string {
	var off map[string]string
	for _, c := range cs {
		if c.GatewayNetwork == "" || only != nil && !only(c) {
			continue
		}
		why, unread := d.leavesItsGateway(ctx, c)
		d.noteRoutes(c, why != "" && !unread, unread)
		d.mu.Lock()
		if why == whyForeign {
			if d.routeForeign == nil {
				d.routeForeign = map[string]bool{}
			}
			d.routeForeign[c.Name] = true
		} else {
			delete(d.routeForeign, c.Name)
		}
		d.mu.Unlock()
		if why == "" {
			continue
		}
		names := []string{c.Name}
		for _, o := range cs {
			if o.NetworkOf == c.Name {
				names = append(names, o.Name)
			}
		}
		for _, n := range slices.Backward(names) { // the sharers first
			timeout := 0
			if _, err := d.cli.ContainerStop(ctx, n, client.ContainerStopOptions{Timeout: &timeout}); err != nil && !cerrdefs.IsNotFound(err) {
				event("container %s could not be stopped", n)
			}
		}
		reason := reasonRouteUnsafe
		switch {
		case why == whyForeign:
			reason = reasonRouteForeign
		case unread:
			reason = reasonRouteUnread
		}
		if off == nil {
			off = map[string]string{}
		}
		for _, n := range names {
			off[n] = reason
		}
		event("stopped container %s and those in its network namespace: %s", c.Name, why)
	}
	return off
}

// leavesItsGateway says why a default route of running container c's
// namespace goes elsewhere than its gateway network's gateway, or can't be
// told (unread), "" when every one goes there, or it does not run. The
// routes are read from the host's proc filesystem (ProcRoot/<pid>/net),
// never through the container, whose programs could print another table,
// and bounded (maxRouteFile). The pid's network namespace on the host must
// be the one Docker's SandboxKey names (whyForeign when not: Docker in a
// pid namespace of its own). The container is inspected again after the
// read: one that stopped or was replaced meanwhile (its pid perhaps
// another process's) is a table that can't be read.
func (d *Driver) leavesItsGateway(ctx context.Context, c model.Container) (why string, unread bool) {
	r, err := d.cli.ContainerInspect(ctx, c.Name, client.ContainerInspectOptions{})
	if err != nil {
		if cerrdefs.IsNotFound(err) {
			return "", false
		}
		return "its state could not be read", true
	}
	if r.Container.State == nil || !r.Container.State.Running {
		return "", false
	}
	pid, started := r.Container.State.Pid, r.Container.State.StartedAt
	if pid <= 0 {
		return "its process could not be told", true
	}
	allowed := map[netip.Addr]bool{}
	if ns := r.Container.NetworkSettings; ns != nil && ns.Networks[c.GatewayNetwork] != nil {
		ep := ns.Networks[c.GatewayNetwork]
		for _, a := range []netip.Addr{ep.Gateway, ep.IPv6Gateway} {
			if a.IsValid() && !a.IsUnspecified() {
				allowed[a] = true
			}
		}
	}
	proc := filepath.Join(cmp.Or(d.RouteRoot, d.ProcRoot, "/proc"), strconv.Itoa(pid))
	if d.RouteRead == nil {
		var key string
		if ns := r.Container.NetworkSettings; ns != nil {
			key = ns.SandboxKey
		}
		if key == "" {
			return "its network namespace could not be told", true
		}
		mine, err := os.Stat(filepath.Join(proc, "ns", "net"))
		if err != nil {
			return "its process could not be told", true
		}
		if docker, err := os.Stat(key); err != nil || !os.SameFile(mine, docker) {
			return whyForeign, true
		}
	}
	dir := filepath.Join(proc, "net")
	read := func(file string) (string, error) {
		if d.RouteRead == nil {
			return readBounded(filepath.Join(dir, file))
		}
		s, err := d.RouteRead(ctx, c.Name, pid, file)
		if err == nil && len(s) > maxRouteFile {
			err = fmt.Errorf("%s holds more than %d bytes", file, maxRouteFile)
		}
		return s, err
	}
	v4, err := read("route")
	if err != nil {
		return "its IPv4 routes could not be read", true
	}
	gws, ok := defaultRoutes4(v4)
	if !ok {
		return "its IPv4 routes could not be read", true
	}
	if v6, err := read("ipv6_route"); err != nil {
		if d.hasIPv6() {
			return "its IPv6 routes could not be read", true
		}
	} else {
		gws = append(gws, defaultRoutes6(v6)...)
	}
	again, err := d.cli.ContainerInspect(ctx, c.Name, client.ContainerInspectOptions{})
	if err != nil || again.Container.ID != r.Container.ID || again.Container.State == nil || !again.Container.State.Running ||
		again.Container.State.Pid != pid || again.Container.State.StartedAt != started {
		return "it changed while its routes were read", true
	}
	for _, gw := range gws {
		if !allowed[gw] {
			return "a default route goes through another network than " + c.GatewayNetwork, false
		}
	}
	return "", false
}

// readBounded is the file at path, refused when it holds more than
// maxRouteFile bytes.
func readBounded(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRouteFile+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxRouteFile {
		return "", fmt.Errorf("%s holds more than %d bytes", filepath.Base(path), maxRouteFile)
	}
	return string(b), nil
}

// defaultRoutes4 are the gateways of the default routes in a
// /proc/net/route (the unspecified address for one with none); ok is false
// when it is no such file.
func defaultRoutes4(text string) (gws []netip.Addr, ok bool) {
	lines := strings.Split(text, "\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "Iface") {
		return nil, false
	}
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		b, err := hex.DecodeString(f[2])
		flags, ferr := strconv.ParseUint(f[3], 16, 32)
		if err != nil || ferr != nil || len(b) != 4 {
			return nil, false
		}
		if flags&0x1 == 0 { // not up
			continue
		}
		gws = append(gws, netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]}))
	}
	return gws, true
}

// defaultRoutes6 are the next hops of the IPv6 default routes in a
// /proc/net/ipv6_route, the loopback's reject route left out.
func defaultRoutes6(text string) []netip.Addr {
	var gws []netip.Addr
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) < 10 || f[0] != strings.Repeat("0", 32) || f[1] != "00" {
			continue
		}
		flags, err := strconv.ParseUint(f[8], 16, 32)
		if err != nil || flags&0x0200 != 0 { // RTF_REJECT
			continue
		}
		b, err := hex.DecodeString(f[4])
		if err != nil || len(b) != 16 {
			gws = append(gws, netip.IPv6Unspecified())
			continue
		}
		gws = append(gws, netip.AddrFrom16([16]byte(b)))
	}
	return gws
}

// restartHeldSharers restarts each container of cs that shares a
// namespace and is held (left as it is), when its holder, the very
// container it joined (same id), started after it: an update of the holder
// was taken back and the old one started again, in a namespace of its own.
// Restarted, it joins that namespace as it is, its config untouched; one
// whose holder was replaced waits for its own apply. Errors are events.
func (d *Driver) restartHeldSharers(ctx context.Context, cs []model.Container, held func(model.Container) bool, event func(string, ...any)) {
	for _, c := range cs {
		if c.NetworkOf == "" || !held(c) {
			continue
		}
		s, err := d.cli.ContainerInspect(ctx, c.Name, client.ContainerInspectOptions{})
		if err != nil {
			continue
		}
		h, err := d.cli.ContainerInspect(ctx, c.NetworkOf, client.ContainerInspectOptions{})
		if err != nil || h.Container.State == nil || !h.Container.State.Running || s.Container.State == nil || s.Container.HostConfig == nil ||
			string(s.Container.HostConfig.NetworkMode) != "container:"+h.Container.ID {
			continue
		}
		ht, herr := time.Parse(time.RFC3339Nano, h.Container.State.StartedAt)
		st, serr := time.Parse(time.RFC3339Nano, s.Container.State.StartedAt)
		if s.Container.State.Running && (herr != nil || serr != nil || !ht.After(st)) {
			continue
		}
		timeout := 0
		if _, err := d.cli.ContainerRestart(ctx, s.Container.ID, client.ContainerRestartOptions{Timeout: &timeout}); err != nil {
			event("container %s could not join the network namespace of %s again", c.Name, c.NetworkOf)
			continue
		}
		event("restarted container %s, held, in the network namespace of %s, which started again", c.Name, c.NetworkOf)
	}
}
