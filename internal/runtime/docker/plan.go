package docker

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
)

// isManaged reports whether an object with labels is SheerGlass's to list,
// change or remove: sheerglass.managed=true and every selector label.
func isManaged(labels, selector map[string]string) bool {
	if labels[resolve.LabelManaged] != "true" {
		return false
	}
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// containerName is a listed container's name without Docker's leading "/".
func containerName(s container.Summary) string {
	if len(s.Names) == 0 {
		return s.ID
	}
	return strings.TrimPrefix(s.Names[0], "/")
}

// order sorts containers so dependencies come before dependents, ties kept
// in assignment order. Dependencies outside the assignment are ignored.
func order(cs []model.Container) ([]model.Container, error) {
	idx := map[string]int{}
	for i, c := range cs {
		idx[c.Name] = i
	}
	var out []model.Container
	state := make([]int, len(cs)) // 0 new, 1 visiting, 2 done
	var visit func(i int, path []string) error
	visit = func(i int, path []string) error {
		switch state[i] {
		case 2:
			return nil
		case 1:
			return fmt.Errorf("dependency cycle: %s", strings.Join(append(path, cs[i].Name), " -> "))
		}
		state[i] = 1
		for _, d := range cs[i].DependsOn {
			if j, ok := idx[d]; ok {
				if err := visit(j, append(path, cs[i].Name)); err != nil {
					return err
				}
			}
		}
		state[i] = 2
		out = append(out, cs[i])
		return nil
	}
	for i := range cs {
		if err := visit(i, nil); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// nameConflicts fails naming every container or network the assignment
// wants that already exists without being managed: SheerGlass never takes
// over, replaces or removes an object it does not own. A run container is
// outside reconcile: it is no conflict under its own name and, under a
// wanted name, is reported rather than replaced. A container whose wanted
// name is the target of a rename (renameSource) is no conflict either:
// that rename fails instead, and the container keeps its name and runs.
func nameConflicts(a *model.Assignment, cs []container.Summary, ns []network.Summary, selector map[string]string) error {
	byName := map[string]container.Summary{}
	for _, c := range cs {
		byName[containerName(c)] = c
	}
	var msgs []string
	for _, c := range a.Containers {
		ex, ok := byName[c.Name]
		_, renamed := renameSource(c, byName, selector)
		switch {
		case !ok:
		case renamed:
		case !isManaged(ex.Labels, selector):
			msgs = append(msgs, fmt.Sprintf("container %s exists and is not managed by SheerGlass", c.Name))
		case isRunContainer(ex):
			msgs = append(msgs, fmt.Sprintf("container %s exists and is a run container", c.Name))
		}
	}
	for _, spec := range a.Networks {
		for _, n := range ns {
			if n.Name == spec.Name && !isManaged(n.Labels, selector) {
				msgs = append(msgs, fmt.Sprintf("network %s exists and is not managed by SheerGlass", spec.Name))
			}
		}
	}
	if len(msgs) > 0 {
		return errors.New(strings.Join(msgs, "; ") + "; rename or remove it by hand")
	}
	return nil
}

// renameSource is the container c is renamed from: the managed container,
// not a run, named c.PriorName, of c's own app, service and resource, and
// true. With no pending rename (PriorName unset or c.Name), no such
// container, or a managed container already named c.Name, it is false:
// c is then decided on as usual.
func renameSource(c model.Container, byName map[string]container.Summary, selector map[string]string) (container.Summary, bool) {
	if c.PriorName == "" || c.PriorName == c.Name {
		return container.Summary{}, false
	}
	if ex, ok := byName[c.Name]; ok && isManaged(ex.Labels, selector) && !isRunContainer(ex) {
		return container.Summary{}, false
	}
	s, ok := byName[c.PriorName]
	if !ok || !isManaged(s.Labels, selector) || isRunContainer(s) {
		return container.Summary{}, false
	}
	return s, true
}

// sameObject reports whether a container labelled have is the one c's
// labels (want) describe: the same app, service and resource, and the
// same organisation when both say. A managed container under c's
// PriorName that is not is never renamed to c's name.
func sameObject(have, want map[string]string) bool {
	for _, k := range []string{resolve.LabelApp, resolve.LabelService, resolve.LabelResource} {
		if have[k] != want[k] {
			return false
		}
	}
	if have[resolve.LabelApp] == "" {
		return false
	}
	ho, wo := have[resolve.LabelOrg], want[resolve.LabelOrg]
	return ho == "" || wo == "" || ho == wo
}

// renameBlocked is why the rename of the managed container s to c.Name
// cannot be made, from the containers listed (byName), or "" when it can:
// s is not c's (sameObject), or another container, which SheerGlass does
// not manage or is a run, holds the name. Docker is then not asked: s
// keeps its name and runs.
func renameBlocked(c model.Container, s container.Summary, byName map[string]container.Summary, selector map[string]string) string {
	if !sameObject(s.Labels, c.Labels) {
		return "it is not the same service's container"
	}
	if ex, ok := byName[c.Name]; ok {
		if isRunContainer(ex) && isManaged(ex.Labels, selector) {
			return "a run container holds that name"
		}
		return "a container SheerGlass does not manage holds that name"
	}
	return ""
}

// mountsRefusal is why the running container c names by its PriorName
// is not renamed when c mounts anything (a volume or a host directory),
// whatever the server sends; "" when c mounts nothing. v0.16.0's server
// never asks for such a rename. Were one made, any later assignment
// naming the container by its old name without PriorName (a rollback to
// an older release, an older agent) would make apply create its twin
// under the old name on the same data while the renamed one still runs,
// and remove the renamed one only afterwards: for postgres, two servers
// on one data directory. Kept under its old name, the container is held
// as any refused rename is: it runs, and nothing is created for it.
func mountsRefusal(c model.Container) string {
	if len(c.Mounts) > 0 {
		return "it mounts a volume or a host directory, and such a container keeps its name"
	}
	return ""
}

type action int

const (
	actKeep action = iota
	actStart
	actCreate
	actRecreate
)

func (a action) String() string {
	return [...]string{"keep", "start", "create", "recreate"}[a]
}

// wantHash is the config hash a container must carry.
func wantHash(c model.Container) string {
	if c.ConfigHash != "" {
		return c.ConfigHash
	}
	return c.Labels[resolve.LabelConfigHash]
}

// DefaultStopGrace is how long a container may take to stop when its
// service sets no stop_grace.
const DefaultStopGrace = 30 * time.Second

// hashMatches reports whether the existing container carries the config
// hash c wants. A container created before U1 (no build-version label)
// also matches when it carries c's prior hash: the hash it was created
// with, before the server switched to the deploy hash.
func hashMatches(c model.Container, ex *container.Summary) bool {
	label := ex.Labels[resolve.LabelConfigHash]
	if label == wantHash(c) {
		return true
	}
	_, hasBuild := ex.Labels[resolve.LabelBuildVersion]
	return !hasBuild && c.PriorHash != "" && label == c.PriorHash
}

// rebuildDue reports whether the existing container was built by an older
// SheerGlass and a deploy (not a recompose) now asks for it: a build
// change never restarts a container on its own. Platform containers are
// never rebuilt for it. A missing build version is 1 (a container built
// before U1 is built exactly as build 1 builds it, and its prior hash proves
// its config); an unreadable one is 0.
func rebuildDue(c model.Container, ex *container.Summary) bool {
	have := 1
	if v, ok := ex.Labels[resolve.LabelBuildVersion]; ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			n = 0
		}
		have = n
	}
	return c.BuildVersion > 0 && have < c.BuildVersion &&
		c.Labels[resolve.LabelApp] != resolve.PlatformApp &&
		ex.Labels[resolve.LabelApp] != resolve.PlatformApp &&
		ex.Labels[resolve.LabelDeployment] != c.Labels[resolve.LabelDeployment]
}

// stopGrace is how long c may take to stop.
func stopGrace(c model.Container) time.Duration {
	if c.StopGrace > 0 {
		return c.StopGrace
	}
	return DefaultStopGrace
}

// graceSeconds is d in whole seconds, rounded up; 0 (or less) stays 0,
// which leaves the stop timeout to Docker.
func graceSeconds(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	return int((d + time.Second - 1) / time.Second)
}

// decide picks what to do for wanted container c given the managed container
// of that name (nil if none) and the local id of c's image. force recreates
// regardless (its network was recreated).
func decide(c model.Container, ex *container.Summary, imageID string, force bool) (action, string) {
	switch {
	case ex == nil:
		return actCreate, ""
	case force:
		return actRecreate, "its network was recreated"
	case !hashMatches(c, ex):
		return actRecreate, "config changed"
	case imageID != "" && ex.ImageID != imageID:
		return actRecreate, "image changed"
	case rebuildDue(c, ex):
		return actRecreate, "built by an older SheerGlass"
	case ex.State == container.StateRunning:
		return actKeep, ""
	default:
		return actStart, ""
	}
}

// stale lists the managed containers that the assignment does not want,
// except those whose id is in skip (adopted under a wanted name, or
// already removed, since cs was listed). Run containers are never stale:
// only the Run methods remove them. Nor is a container under a wanted
// container's PriorName: a rename that failed leaves it running there.
func stale(cs []container.Summary, want []model.Container, selector map[string]string, skip map[string]bool) []container.Summary {
	wanted := map[string]bool{}
	for _, c := range want {
		wanted[c.Name] = true
		if c.PriorName != "" {
			wanted[c.PriorName] = true
		}
	}
	var out []container.Summary
	for _, c := range cs {
		if isManaged(c.Labels, selector) && !isRunContainer(c) && !wanted[containerName(c)] && !skip[c.ID] {
			out = append(out, c)
		}
	}
	return out
}

// staleGrace is how long a stale container may take to stop: a roll's old
// container (<name>-old-<suffix>, left by a crash, under the container's
// name or, while a rename is pending, its PriorName) drains with its
// service's stop_grace; anything else gets 0, which leaves it to Docker.
func staleGrace(s container.Summary, want []model.Container) time.Duration {
	name := containerName(s)
	for _, c := range want {
		if strings.HasPrefix(name, c.Name+"-old-") || (c.PriorName != "" && strings.HasPrefix(name, c.PriorName+"-old-")) {
			return stopGrace(c)
		}
	}
	return 0
}

// recoveryView is cs as crash recovery (recoverLeftovers) sees it: a
// container with a pending rename is named by its PriorName when neither
// its name nor the leftovers of a roll under it (<name>-next- or
// <name>-old-) exist, so the leftovers of a roll that ran under the old
// name are adopted or renamed back under that name, and the rename then
// takes the recovered container. cs is not changed.
func recoveryView(cs []model.Container, managed map[string]container.Summary) []model.Container {
	out := slices.Clone(cs)
	for i, c := range out {
		if c.PriorName == "" || c.PriorName == c.Name {
			continue
		}
		if _, ok := managed[c.Name]; ok || hasRollLeftover(managed, c) {
			continue
		}
		out[i].Name = c.PriorName
	}
	return out
}

// hasRollLeftover reports whether managed holds a roll's container of c
// under c's name: <name>-next-<suffix> labelled LabelNextOf=<name> (as
// leftovers adopts only those), or <name>-old-<suffix> of c's own app,
// service and resource. A container of another service whose name only
// starts like those is none.
func hasRollLeftover(managed map[string]container.Summary, c model.Container) bool {
	for n, s := range managed {
		if strings.HasPrefix(n, c.Name+"-next-") && s.Labels[resolve.LabelNextOf] == c.Name {
			return true
		}
		if strings.HasPrefix(n, c.Name+"-old-") && sameObject(s.Labels, c.Labels) {
			return true
		}
	}
	return false
}

// leftovers splits the unfinished roll containers a crash left behind:
// managed, not a run, labelled LabelNextOf=X and named <X>-next-<suffix>.
// One is adopted as X (adopt[X]) when X is wanted, no managed container is
// named X and it runs, whatever its config hash: the newest when several
// are. With no X, it is the one serving (a crash between the roll's
// renames), and a different hash is rolled start-first to the wanted one
// once it holds X, rather than leaving the service to a container created
// stop-first. Every other one is in drop. A roll's old container
// (<X>-old-<suffix>), which may carry LabelNextOf=X from an earlier roll,
// is neither: it is never adopted, and stale removes it. A rolled
// container keeps LabelNextOf equal to its own name and is neither too.
func leftovers(all []container.Summary, want []model.Container, selector map[string]string) (adopt map[string]container.Summary, drop []container.Summary) {
	wanted := map[string]model.Container{}
	for _, c := range want {
		wanted[c.Name] = c
	}
	present := map[string]bool{}
	var nexts []container.Summary
	for _, s := range all {
		if !isManaged(s.Labels, selector) {
			continue
		}
		name := containerName(s)
		present[name] = true
		if isRunContainer(s) {
			continue
		}
		if x := s.Labels[resolve.LabelNextOf]; x != "" && name != x && strings.HasPrefix(name, x+"-next-") {
			nexts = append(nexts, s)
		}
	}
	// Newest first, so the first adoptable one of each X is adopted.
	sort.SliceStable(nexts, func(i, j int) bool { return nexts[i].Created > nexts[j].Created })
	adopt = map[string]container.Summary{}
	for _, s := range nexts {
		x := s.Labels[resolve.LabelNextOf]
		_, ok := wanted[x]
		_, taken := adopt[x]
		if ok && !taken && !present[x] && s.State == container.StateRunning {
			adopt[x] = s
			continue
		}
		drop = append(drop, s)
	}
	return adopt, drop
}

// networkMatches reports whether an existing network has the subnets and
// IPv6 setting spec pins. Labels and unpinned settings never matter: the
// deployment label changes on every deploy.
func networkMatches(spec model.NetworkSpec, n network.Network) bool {
	has := func(s string) bool {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return false
		}
		return slices.ContainsFunc(n.IPAM.Config, func(c network.IPAMConfig) bool { return c.Subnet == p.Masked() })
	}
	if spec.IPv4Subnet != "" && !has(spec.IPv4Subnet) {
		return false
	}
	if spec.IPv6Subnet != "" && (!n.EnableIPv6 || !has(spec.IPv6Subnet)) {
		return false
	}
	if spec.IPv4Range != "" {
		p, err := netip.ParsePrefix(spec.IPv4Range)
		if err != nil || !slices.ContainsFunc(n.IPAM.Config, func(c network.IPAMConfig) bool { return c.IPRange == p.Masked() }) {
			return false
		}
	}
	return true
}

// checkStaticIPs validates every pinned container address, and every
// alternate slot (IPv4Alt), before anything changes: an IPv4 address on a
// network the container joins, inside that network's pinned subnet, not its
// network address, outside its dynamic range, and wanted once only (by one
// container, as its address or its alternate slot).
func checkStaticIPs(cs []model.Container, nets []model.NetworkSpec) error {
	specs := map[string]model.NetworkSpec{}
	for _, n := range nets {
		specs[n.Name] = n
	}
	owner := map[string]string{} // network/address -> container
	type pin struct{ net, addr, what string }
	for _, c := range cs {
		var pins []pin
		for _, n := range slices.Sorted(maps.Keys(c.IPv4)) {
			pins = append(pins, pin{n, c.IPv4[n], "address"})
		}
		for _, n := range slices.Sorted(maps.Keys(c.IPv4Alt)) {
			pins = append(pins, pin{n, c.IPv4Alt[n], "alternate address"})
		}
		for _, p := range pins {
			netName, addr := p.net, p.addr
			fail := func(format string, args ...any) error {
				return &containerErr{c.Name, fmt.Errorf("%s %s on %s: "+format, append([]any{p.what, addr, netName}, args...)...)}
			}
			if !slices.Contains(c.Networks, netName) {
				return fail("the container does not join that network")
			}
			ip, err := netip.ParseAddr(addr)
			if err != nil || !ip.Is4() {
				return fail("not an IPv4 address")
			}
			sub, err := netip.ParsePrefix(specs[netName].IPv4Subnet)
			if err != nil {
				return fail("the network has no pinned IPv4 subnet")
			}
			sub = sub.Masked()
			if !sub.Contains(ip) {
				return fail("not in %s", sub)
			}
			if ip == sub.Addr() {
				return fail("that is the network address")
			}
			if r, err := netip.ParsePrefix(specs[netName].IPv4Range); err == nil && r.Masked().Contains(ip) {
				return fail("inside the dynamic range %s", r.Masked())
			}
			key := netName + "/" + addr
			if other, ok := owner[key]; ok {
				return fail("also wanted by container %s", other)
			}
			owner[key] = c.Name
		}
	}
	return nil
}

// parseOwner parses "uid:gid" or "uid" (gid = uid), numeric only.
func parseOwner(s string) (uid, gid int, err error) {
	us, gs, ok := strings.Cut(s, ":")
	if !ok {
		gs = us
	}
	uid, err1 := strconv.Atoi(us)
	gid, err2 := strconv.Atoi(gs)
	if err1 != nil || err2 != nil || uid < 0 || gid < 0 {
		return 0, 0, fmt.Errorf("owner %q is not numeric uid:gid", s)
	}
	return uid, gid, nil
}

// healthConfig is the Docker healthcheck for h. HTTP checks are probed by
// the agent instead, so they get none. A startPeriod above 0 (the driver
// passes HealthWait when the daemon's API is 1.44 or newer) gives the
// container that long before failures count, checked every 2 s
// (StartInterval), so a roll sees its first healthy check soon after
// start rather than after a full Interval.
func healthConfig(h *model.Health, startPeriod time.Duration) *container.HealthConfig {
	if h == nil || len(h.Cmd) == 0 {
		return nil
	}
	test := h.Cmd
	switch h.Cmd[0] {
	case "CMD", "CMD-SHELL", "NONE":
	default:
		test = append([]string{"CMD"}, h.Cmd...)
	}
	hc := &container.HealthConfig{Test: slices.Clone(test), Interval: h.Interval, Timeout: h.Timeout, Retries: h.Retries}
	if startPeriod > 0 {
		hc.StartPeriod = startPeriod
		hc.StartInterval = 2 * time.Second
	}
	return hc
}

// checkCommand is the command a Docker health check test runs, for an
// exec: ["CMD", args...] runs args; ["CMD-SHELL", s] runs s under
// /bin/sh -c. Anything else (NONE, empty) is nil.
func checkCommand(test []string) []string {
	switch {
	case len(test) > 1 && test[0] == "CMD":
		return slices.Clone(test[1:])
	case len(test) > 1 && test[0] == "CMD-SHELL":
		return []string{"/bin/sh", "-c", strings.Join(test[1:], " ")}
	}
	return nil
}

// rollMode reports whether c is replaced start-first (the new container
// runs and is healthy before the old one stops) and why. Anything that
// cannot run twice at once, or whose readiness cannot be told, is
// replaced stop-first.
func rollMode(c model.Container) (startFirst bool, why string) {
	if c.Update == model.UpdateStopFirst {
		return false, "update: stop-first"
	}
	if _, ok := c.Labels[resolve.LabelResource]; ok {
		return false, "a resource keeps one writer"
	}
	for _, p := range c.Ports {
		if p.HostPort != 0 {
			return false, fmt.Sprintf("publishes host port %d", p.HostPort)
		}
	}
	for _, n := range slices.Sorted(maps.Keys(c.IPv4)) {
		if c.IPv4Alt[n] == "" {
			return false, fmt.Sprintf("pinned address on %s", n)
		}
	}
	if !hasCheck(c) {
		return false, "no health check"
	}
	return true, "health check"
}

// hasCheck reports whether c has a health check that can tell it ready:
// a Docker command (not NONE), or an HTTP path the agent probes on c's
// first network. Running alone never counts as healthy for a roll.
func hasCheck(c model.Container) bool {
	h := c.Health
	switch {
	case h == nil:
		return false
	case len(h.Cmd) > 0:
		return h.Cmd[0] != "NONE"
	default:
		return h.HTTPPath != "" && len(c.Networks) > 0
	}
}

// nextContainer is c under its temporary roll name, <name>-next-<suffix>,
// carrying LabelNextOf=c.Name and no aliases: nothing is sent to it until
// it is healthy and the roll gives it c's aliases and name (rollAliases).
// Its pinned addresses are the slots the running ex does not hold
// (slotFor). c is not changed.
func nextContainer(c model.Container, ex container.Summary, suffix string) model.Container {
	n := c
	n.Name = c.Name + "-next-" + suffix
	n.Aliases = nil
	n.Labels = maps.Clone(c.Labels)
	if n.Labels == nil {
		n.Labels = map[string]string{}
	}
	n.Labels[resolve.LabelNextOf] = c.Name
	n.IPv4 = slotFor(c, ex)
	return n
}

// slotFor is the pinned address, per network in c.IPv4, that a new
// container replacing the running ex takes while ex still runs: c's
// alternate slot (IPv4Alt) where ex holds c's address on that network, else
// c's address. nil when c pins none.
func slotFor(c model.Container, ex container.Summary) map[string]string {
	if len(c.IPv4) == 0 {
		return nil
	}
	out := make(map[string]string, len(c.IPv4))
	for n, addr := range c.IPv4 {
		out[n] = addr
		alt := c.IPv4Alt[n]
		if alt == "" || ex.NetworkSettings == nil {
			continue
		}
		ep := ex.NetworkSettings.Networks[n]
		if ip, err := netip.ParseAddr(addr); err == nil && ep != nil && ep.IPAddress == ip {
			out[n] = alt
		}
	}
	return out
}

// rollAliases are the aliases a rolled container answers to once healthy:
// c's aliases and c's name, so the name resolves to it before the old
// container gives the name up.
func rollAliases(c model.Container) []string {
	a := slices.Clone(c.Aliases)
	if !slices.Contains(a, c.Name) {
		a = append(a, c.Name)
	}
	return a
}

// rollSuffix is 8 random hex digits for a roll's temporary names.
func rollSuffix() string {
	b := make([]byte, 4)
	rand.Read(b) // never fails (it panics instead), since Go 1.24
	return hex.EncodeToString(b)
}

// checkEnv refuses env Docker would reject, before Docker sees it: Docker's
// error could quote the value. The error names the key only (with a NUL in
// the key, not even that).
func checkEnv(env map[string]string) error {
	for k, v := range env {
		switch {
		case k == "":
			return errors.New("env has an empty variable name")
		case strings.ContainsRune(k, 0):
			return errors.New("env has a variable name containing a NUL byte")
		case strings.Contains(k, "="):
			return fmt.Errorf("env variable name %q contains '='", strings.SplitN(k, "=", 2)[0]+"=…")
		case strings.ContainsRune(v, 0):
			return fmt.Errorf("env variable %s has a value containing a NUL byte", k)
		}
	}
	return nil
}

// envList is env as sorted KEY=value pairs.
func envList(env map[string]string) []string {
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

// withLabels returns base plus the managed label and the selector labels,
// so everything created is ours to find again.
func withLabels(base, selector map[string]string) map[string]string {
	l := maps.Clone(base)
	if l == nil {
		l = map[string]string{}
	}
	maps.Copy(l, selector)
	l[resolve.LabelManaged] = "true"
	return l
}

// unmanagedUsers fails naming every container in users that SheerGlass does
// not manage: a network with such a user is never removed, and none of its
// users is touched.
func unmanagedUsers(netName string, users []container.Summary, selector map[string]string) error {
	var names []string
	for _, u := range users {
		if !isManaged(u.Labels, selector) {
			names = append(names, containerName(u))
		}
	}
	if len(names) > 0 {
		return fmt.Errorf("network %s must be recreated (subnet changed) but %s, which SheerGlass does not manage, uses it",
			netName, strings.Join(names, ", "))
	}
	return nil
}

// runUsers fails naming the run of every run container in users: a
// network a run uses is not recreated under it (the run would lose its
// network or be removed), so the change waits until the run ends or is
// stopped. The error wraps runtime.ErrRunHoldsNetwork.
func runUsers(netName string, users []container.Summary) error {
	var ids []string
	for _, u := range users {
		if isRunContainer(u) {
			ids = append(ids, u.Labels[resolve.LabelRun])
		}
	}
	if len(ids) == 0 {
		return nil
	}
	stop := make([]string, len(ids))
	for i, id := range ids {
		stop[i] = "sheerglass runs stop " + id
	}
	return fmt.Errorf("network %s must be recreated (subnet changed) but run %s uses it; %s stops it, "+
		"and the change can be applied once the run ends: %w",
		netName, strings.Join(ids, ", "), strings.Join(stop, "; "), runtime.ErrRunHoldsNetwork)
}

// checkPortSpecs validates every port binding of the assignment and refuses
// host ports wanted twice (overlapping host IPs), before anything changes.
func checkPortSpecs(cs []model.Container) error {
	type held struct {
		owner string
		ip    string
	}
	byPort := map[int][]held{}
	for _, c := range cs {
		for _, p := range c.Ports {
			if p.ContainerPort <= 0 || p.ContainerPort > 65535 || p.HostPort < 0 || p.HostPort > 65535 {
				return fmt.Errorf("container %s: invalid port binding %d->%d", c.Name, p.HostPort, p.ContainerPort)
			}
			if p.HostIP != "" {
				if _, err := netip.ParseAddr(p.HostIP); err != nil {
					return fmt.Errorf("container %s: port %d: host ip %q is not an IP address", c.Name, p.HostPort, p.HostIP)
				}
			}
			if p.HostPort == 0 {
				continue
			}
			for _, h := range byPort[p.HostPort] {
				var hip netip.Addr
				if h.ip != "" {
					hip = netip.MustParseAddr(h.ip)
				}
				if ipOverlap(p.HostIP, hip) {
					return fmt.Errorf("container %s: host port %d is also wanted by container %s", c.Name, p.HostPort, h.owner)
				}
			}
			byPort[p.HostPort] = append(byPort[p.HostPort], held{c.Name, p.HostIP})
		}
	}
	return nil
}

// hostBinds are the host paths a platform container may bind, read-only:
// the Docker socket, for the telemetry collector's docker_stats receiver.
// A container binding one also joins the path's group (fileGroup), so a
// collector running as a non-root user can read the socket.
var hostBinds = map[string]bool{"/var/run/docker.sock": true}

// checkMounts validates c's mounts before anything changes: each binds
// exactly one of a volume and a host path at an absolute container path;
// a host path only for a platform container (sheerglass.app=_platform),
// only from hostBinds, only read-only, and only into an image the node's
// own agent.yaml names (images, docker_socket_images). The label and the
// image come from the control plane: the node's own list is what keeps a
// control plane, or whoever answers for it, from giving the Docker socket,
// which is root on the host, to an image of its choosing.
func checkMounts(c model.Container, images []string) error {
	for _, m := range c.Mounts {
		fail := func(format string, args ...any) error {
			return &containerErr{c.Name, fmt.Errorf("mount at %q: "+format, append([]any{m.ContainerPath}, args...)...)}
		}
		switch {
		case !path.IsAbs(m.ContainerPath):
			return fail("the container path must be absolute")
		case (m.Volume == "") == (m.HostPath == ""):
			return fail("exactly one of a volume and a host path is required")
		case m.HostPath == "":
			continue
		case c.Labels[resolve.LabelApp] != resolve.PlatformApp:
			return fail("host path %s: only SheerGlass's platform containers may bind host paths", m.HostPath)
		case !hostBinds[m.HostPath]:
			return fail("host path %s is not one SheerGlass binds", m.HostPath)
		case !m.ReadOnly:
			return fail("host path %s must be bound read-only", m.HostPath)
		case !slices.Contains(images, c.Image):
			return fail("host path %s: this node binds it only into an image its agent.yaml names under docker_socket_images, and %s is not one", m.HostPath, c.Image)
		}
	}
	return nil
}

// networkName is the form of a network's name a node takes: Docker's own
// grammar for one, in which no network mode (container:<id>) can be
// written.
var networkName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}$`)

// networkModes are the names Docker reads as a container's network mode
// when they come first among its networks (HostConfig.NetworkMode), not as
// a network: the node's own network, Docker's own, none.
var networkModes = map[string]bool{"host": true, "none": true, "bridge": true, "default": true}

// checkNetworkName refuses a network name Docker could read as a network
// mode (host, none, bridge, default in any case, container:<id>) or that is
// no name of Docker's grammar. A server never names a network so.
func checkNetworkName(n string) error {
	if !networkName.MatchString(n) || networkModes[strings.ToLower(n)] {
		return fmt.Errorf("network %q is no network SheerGlass makes: Docker would read it as a network mode or refuse it", n)
	}
	return nil
}

// checkNetworkNames is checkNetworkName of every network a names, its own
// and those its containers join, before anything is made.
func checkNetworkNames(a *model.Assignment) error {
	for _, n := range a.Networks {
		if err := checkNetworkName(n.Name); err != nil {
			return err
		}
	}
	for _, c := range a.Containers {
		for _, n := range c.Networks {
			if err := checkNetworkName(n); err != nil {
				return &containerErr{c.Name, err}
			}
		}
	}
	return nil
}

// builtinNetworks are Docker's own networks: never joined or left by a
// network sync, whatever their labels.
var builtinNetworks = map[string]bool{"bridge": true, "host": true, "none": true}

// networkDiff is what a kept container ex must join and leave to be on
// exactly c's networks, each sorted. It joins every wanted network it is
// not on, and leaves only the managed networks (managedNets) c does not
// want: Docker's own and any network SheerGlass does not manage are never
// left.
func networkDiff(c model.Container, ex container.Summary, managedNets map[string]bool) (connect, disconnect []string) {
	on := map[string]bool{}
	if ex.NetworkSettings != nil {
		for n := range ex.NetworkSettings.Networks {
			on[n] = true
		}
	}
	want := map[string]bool{}
	for _, n := range c.Networks {
		want[n] = true
		if !on[n] && !builtinNetworks[n] {
			connect = append(connect, n)
		}
	}
	for n := range on {
		if !want[n] && managedNets[n] && !builtinNetworks[n] {
			disconnect = append(disconnect, n)
		}
	}
	slices.Sort(connect)
	connect = slices.Compact(connect)
	slices.Sort(disconnect)
	return connect, disconnect
}

// leavesNetworkMode reports whether syncing ex to c's networks would take
// it off the network it was created on (its network mode). Docker keeps
// that network in the container's config, so the container could not
// start again once the network is removed: it is recreated instead.
func leavesNetworkMode(c model.Container, ex container.Summary, managedNets map[string]bool) bool {
	mode := ex.HostConfig.NetworkMode
	if mode == "" {
		return false
	}
	_, disconnect := networkDiff(c, ex, managedNets)
	return slices.Contains(disconnect, mode)
}
