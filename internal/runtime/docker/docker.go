// Package docker is the Docker Engine runtime: it makes a machine's managed
// containers, networks and volume directories match an assignment.
//
// It lists, changes and removes only objects labelled
// sheerglass.managed=true. Anything else on the machine, even with a name
// the assignment wants, is never touched: Apply then fails naming it.
// Errors and events are built from names, states and Docker's error text;
// container env (which carries secret values) is never formatted.
package docker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
	"github.com/moby/moby/client/pkg/versions"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/runtime/readonly"
)

// DefaultHealthWait bounds how long a dependent waits for its dependencies
// to be running and healthy.
const DefaultHealthWait = 120 * time.Second

// Driver is the Docker runtime.
type Driver struct {
	cli *client.Client
	// ProcRoot is where the host's proc filesystem is ("" for /proc): an
	// IPv6 sysctl is set only where the kernel has IPv6, and a namespace's
	// routes are read there (netns.go). RouteRoot, when set, is where the
	// routes are read instead (a test's kernel without IPv6 has its own
	// ProcRoot).
	ProcRoot  string
	RouteRoot string
	// RouteRead is for tests only. When set, it reads file ("route" or
	// "ipv6_route") of the network namespace of container name, whose
	// process is pid, in place of the host's proc filesystem: a daemon that
	// runs its containers in a pid namespace of its own (Docker Desktop's)
	// has none of their processes on the host. No file of the program sets
	// it (TestRouteReadSetOnlyByTests): the agent reads the host's, and
	// keeps the tailnet pair stopped where it can't (docs/follow-ups.md).
	RouteRead func(ctx context.Context, name string, pid int, file string) (string, error)
	// holders are the containers of the last assignment another shares the
	// network namespace of (netns.go): a start of one wakes the agent.
	holders atomic.Pointer[map[string]bool]
	// routeUnread is, by name, each holder whose routes could not be read,
	// and until when it is kept off (netns.go); a route that left the
	// gateway network is kept in the record (ownRecord.RouteBlocked).
	routeUnread map[string]time.Time
	// routeForeign is, by name, each of routeUnread whose process, as
	// Docker names it, is not in its network namespace on the host.
	routeForeign map[string]bool
	// DataRoot holds volume directories under <DataRoot>/volumes and
	// container files under <DataRoot>/platform.
	DataRoot string
	// Selector narrows what the driver considers its own to objects that also
	// carry these labels, and labels what it creates with them. Production
	// leaves it empty; tests use it to stay inside their own objects.
	Selector map[string]string
	// HealthWait bounds the wait for a dependency (DefaultHealthWait).
	HealthWait time.Duration
	// PollEvery is the dependency readiness poll interval.
	PollEvery time.Duration
	// AuthFile is a docker config.json whose auths entry for an image's
	// registry authenticates its pull, read at pull time. Unset, missing or
	// without an entry: the pull is anonymous.
	AuthFile string
	// PullLogin, when set, is asked for org's login before each pull (the
	// control plane's registry pull login; org "" for a container with no
	// organisation, the box's own). own says whether the node's own login
	// (AuthFile) and the images already on the node may serve org's pull:
	// only the box owner's. For any other organisation the driver uses
	// neither: it pulls with the served login or none, and checks that
	// login's access to an image the node already has before using it.
	// Nil, or an error for a pull of the box's own, fall back to AuthFile.
	PullLogin func(ctx context.Context, ref, org string) (l *model.RegistryAuth, own bool, err error)
	// HostNets reads what the node uses (its addresses and routes), live,
	// before a network with a pinned subnet is made (pinned.go). New sets
	// ReadHostNets; nil (tests) checks none.
	HostNets func(ctx context.Context) ([]HostNet, error)
	// SocketImages are the images a platform container may have the Docker
	// socket bound into (agent.yaml docker_socket_images), each an exact
	// reference. Empty: none, whatever the assignment asks (checkMounts).
	SocketImages []string
	// ControlPlane is the control plane's addresses, which no pinned subnet
	// may hold. Nil: none is known.
	ControlPlane func(ctx context.Context) ([]netip.Addr, error)
	// Resolvers reads the node's DNS resolvers, and LookupHost resolves a
	// host the node reaches (a backup target's, a registry's), each at
	// every pin check (reached.go); Getenv is the environment a backup
	// target's endpoint may come from (os.Getenv when nil). New sets
	// ReadResolvers and LookupHost; nil (tests) reads none.
	Resolvers  func(ctx context.Context) ([]netip.Addr, error)
	LookupHost func(ctx context.Context, host string) ([]netip.Addr, error)
	Getenv     func(string) string
	// ToolOutput runs ssh -G and rclone config dump to tell the host behind
	// a backup target's sftp host alias or rclone remote (backup.RepoHosts);
	// BackupHosts names it where they can't (agent.yaml backup_hosts). New
	// sets ToolOutput (RunTool); nil (tests) asks no tool.
	ToolOutput  func(ctx context.Context, name string, args ...string) ([]byte, error)
	BackupHosts map[string]string
	// PullStall and PullMax are a pull's deadlines, of progress and in all
	// (pull.go; DefaultPullStall and DefaultPullMax when 0), kept by Clock
	// (clock.Real when nil).
	PullStall, PullMax time.Duration
	Clock              clock.Clock

	// accessMu guards ownOrgs (organisations the control plane said own
	// the node's login) and checked (org and image pairs whose access was
	// shown, by a pull or a registry check with that organisation's login).
	accessMu sync.Mutex
	ownOrgs  map[string]bool
	// imageJobs is the pulls and access checks made beside the apply
	// (imagejobs.go), made once (jobsOnce).
	imageJobs *imageJobs
	jobsOnce  sync.Once
	checked   map[string]bool

	probe *http.Client

	// pinsMu guards oldPins: whether each network made before labelPinned
	// pins a range, by its spec at the last plan (sendguard.go).
	pinsMu  sync.Mutex
	oldPins map[string]bool

	// failMu guards failMemo: the containers that failed in their app's
	// turn, by name (appturns.go).
	failMu   sync.Mutex
	failMemo map[string]failNote
	// crashHook, when set (tests), stops a stop-first update at the step
	// it names (setaside.go), as an agent that died there.
	crashHook func(step string) bool

	// applyMu keeps StartRun and RemoveRun out of an Apply: between
	// dropNetwork's check of a network's users and its removal, no run
	// may join it, and a run never starts against half-applied state.
	applyMu sync.Mutex

	// beforeReconnect, when set (tests), is called with a roll's new
	// container's id once it is healthy, before it rejoins its networks.
	beforeReconnect func(id string)

	mu      sync.Mutex
	checks  map[string]httpCheck // container -> HTTP health check, from the last Apply
	volumes map[string]string    // volume -> directory, from the last Apply
	// RecordFile is where the driver keeps what it made and was told
	// (ownRecord); empty keeps it in memory only. Logf, when set, reports a
	// failure to read or write it.
	RecordFile string
	Logf       func(format string, args ...any)
	own        recordState

	// imageLabels is the labels of an image id (inspectImageLabels; tests
	// set their own), remembered in imageLabelCache under labelMu.
	imageLabels     func(ctx context.Context, id string) (map[string]string, error)
	labelMu         sync.Mutex
	imageLabelCache map[string]map[string]string
	// endProcess ends an exec's process (endProcess when nil); tests
	// replace it.
	endProcess func(pid int, containerID string, progs []string) error
}

// httpCheck is an HTTP health check the agent probes itself.
type httpCheck struct {
	network string // the container's first network
	path    string
	port    int
}

var _ runtime.Runtime = (*Driver)(nil)

// New connects to the Docker daemon from the environment (DOCKER_HOST,
// default socket), negotiating the API version on first use. Pulls use
// DefaultRegistryAuthFile unless AuthFile is changed.
func New(dataRoot string) (*Driver, error) {
	cli, err := client.New(client.FromEnv)
	if err != nil {
		return nil, fmt.Errorf("docker client: %w", err)
	}
	d := newDriver(cli, dataRoot)
	d.AuthFile = DefaultRegistryAuthFile
	d.HostNets = ReadHostNets
	d.Resolvers = ReadResolvers
	d.LookupHost = LookupHost
	d.ToolOutput = RunTool
	return d, nil
}

func newDriver(cli *client.Client, dataRoot string) *Driver {
	d := &Driver{
		cli: cli, DataRoot: dataRoot, HealthWait: DefaultHealthWait, PollEvery: 500 * time.Millisecond,
		probe: probeClient(), checks: map[string]httpCheck{}, volumes: map[string]string{},
	}
	d.imageLabels = d.inspectImageLabels
	if fakeImageLabels != nil {
		d.imageLabels = fakeImageLabels
	}
	return d
}

// Close releases the client's connections.
func (d *Driver) Close() error { return d.cli.Close() }

// containerErr is an apply failure tied to one container.
type containerErr struct {
	name string
	err  error
}

func (e *containerErr) Error() string { return "container " + e.name + ": " + e.err.Error() }
func (e *containerErr) Unwrap() error { return e.err }

// netPlan is what Apply does to one wanted network.
type netPlan struct {
	spec     model.NetworkSpec
	existing *network.Summary // managed network of that name, if any
	recreate bool
	// conflict is the pinned range of an existing network, kept as it is,
	// that overlaps what the node uses now (pinOverlap); invalid when none.
	conflict netip.Prefix
	// unread: the network pins a range, and what the node uses could not be
	// read, so whether it conflicts is not known.
	unread bool
	// refused is why the network, new or to be made again with a pin, is
	// not made (its pin overlaps what the node uses, or that can't be
	// read; a run is on it while it must be made again): it and the apps
	// whose containers join it are left as they are.
	refused error
	// byRun: refused because a run container is on it (runUsers).
	byRun bool
}

// Apply makes the managed objects match a. Every check that can refuse the
// assignment (cycles, unmanaged name clashes, unsafe network recreation,
// busy ports) runs before anything changes. One that refuses a value of a
// single app's (its volumes, env, mounts, log config, files, image, a
// network it pins) holds back that app alone (hold.go).
func (d *Driver) Apply(ctx context.Context, a *model.Assignment) (runtime.Report, error) {
	var rep runtime.Report
	d.applyMu.Lock()
	err := d.apply(ctx, a, &rep)
	d.applyMu.Unlock()
	d.observe(ctx, &rep, err)
	return rep, err
}

func (d *Driver) apply(ctx context.Context, a *model.Assignment, rep *runtime.Report) (err error) {
	event := func(format string, args ...any) { rep.Events = append(rep.Events, fmt.Sprintf(format, args...)) }

	cs, err := order(a.Containers)
	if err != nil {
		return err
	}
	if err := checkNetworkNames(a); err != nil {
		return err
	}
	// What the assignment names is SheerGlass's, under the app it gives:
	// recorded before anything is listed.
	d.noteAssignment(cs)
	// A stop-first update an agent died in is settled first (setaside.go).
	asideFailed := d.recoverAside(ctx, cs, event)
	// An update still under way (its new container not confirmed): its app
	// waits as it is, and its deploy stays open.
	pendingAside := d.asideNames()
	list, err := d.listContainers(ctx, client.ContainerListOptions{All: true})
	if err != nil {
		return fmt.Errorf("list containers: %w", err)
	}
	all := list.Items
	d.pruneRecord(all, cs)
	nets, err := d.cli.NetworkList(ctx, client.NetworkListOptions{})
	if err != nil {
		return fmt.Errorf("list networks: %w", err)
	}
	if err := nameConflicts(a, all, nets.Items, d.Selector); err != nil {
		return err
	}
	managed := map[string]container.Summary{}
	for _, c := range all {
		if isManaged(c.Labels, d.Selector) && !isRunContainer(c) { // runs are outside reconcile
			managed[containerName(c)] = c
		}
	}
	// A container to be renamed (PriorName) holds its wanted name's ports
	// under its old name. The renames themselves are worked out after crash
	// recovery, from what exists then.
	byName := map[string]container.Summary{}
	for _, c := range all {
		byName[containerName(c)] = c
	}
	holders := maps.Clone(managed)
	for _, c := range cs {
		if s, ok := renameSource(c, byName, d.Selector); ok {
			holders[c.Name] = s
		}
	}

	plans, err := d.planNetworksFor(ctx, a, nets.Items)
	if err != nil {
		return err
	}
	d.notePins(plans)
	rep.NetworkConflicts = planConflicts(plans)
	rep.RunHolds = slices.ContainsFunc(plans, func(p netPlan) bool { return p.byRun })
	// The apps held back by a network the node refused (heldApps).
	hold := heldApps{}
	for _, p := range plans {
		if p.refused == nil {
			continue
		}
		for _, c := range a.Containers {
			// The platform (Caddy) is not held for an app's network: it
			// stays on the one there is, or joins none (heldroutes.go).
			if slices.Contains(c.Networks, p.spec.Name) && !(isPlatform(c) && !isPlatformNet(p.spec)) {
				hold.add(c, p.refused.Error())
			}
		}
	}
	for _, c := range cs {
		// Under its prior name too: a rename waits for the update, so the
		// replacement is never renamed before it is confirmed.
		switch {
		case asideFailed[c.Name] != "":
			hold.add(c, asideFailed[c.Name])
		case c.PriorName != "" && asideFailed[c.PriorName] != "":
			hold.add(c, asideFailed[c.PriorName])
		case pendingAside[c.Name] || (c.PriorName != "" && pendingAside[c.PriorName]):
			hold.wait(c, asidePending)
		}
	}
	cs = platformOffRefused(cs, plans, nets.Items)
	// A value of one app's that the node refuses (a volume's directory or
	// owner, a container's env, mounts, log config or files) holds back
	// that app alone, with the reason: never another app's change, of its
	// own organisation or another (ownRefusals).
	dirs, refusedVols, err := d.planVolumesEach(ctx, a.Volumes)
	if err != nil {
		return err
	}
	files, refusedFiles, err := planFilesEach(d.DataRoot, cs)
	if err != nil {
		return err
	}
	wantNet := map[string]bool{}
	for _, n := range a.Networks {
		wantNet[n.Name] = true
	}
	for _, c := range cs {
		if err := ownRefusal(c, a, wantNet, refusedVols, refusedFiles, d.SocketImages); err != nil {
			hold.add(c, containerWhy(err))
		}
	}
	// A refused volume no container mounts is not made, and holds nothing.
	// The ports and the addresses pinned are the platform's alone (Caddy's,
	// the tunnel's): no app sets one.
	if err := checkPortSpecs(cs); err != nil {
		return err
	}
	if err := checkStaticIPs(cs, a.Networks); err != nil {
		return err
	}
	if err := checkNamespaces(cs); err != nil {
		return err
	}
	// A namespace whose route can't be trusted is not served (netns.go).
	cs, pairHeld := d.pairOff(cs)
	var pairMu sync.Mutex
	defer func() {
		pairMu.Lock()
		defer pairMu.Unlock()
		for n, why := range pairHeld {
			if rep.Held == nil {
				rep.Held = map[string]string{}
			}
			rep.Held[n] = why
		}
	}()
	d.noteHolders(cs, managed)
	// The assignment is sound. Should the apply fail from here on (another
	// container's image or port, a create), the containers of an app it no
	// longer has anything of go all the same, as stale would have it at the
	// end: one container that can't be applied never keeps a removed or
	// moved app's old container, and the secrets in its env, on the node.
	// An app that stays keeps every container until an apply gets through:
	// its replacements may not exist yet.
	defer func() {
		if err != nil {
			d.retireAfterFailure(ctx, all, cs, event)
		}
	}()
	if err := checkPorts(ctx, all, portsToCheck(cs, holders)); err != nil {
		return err
	}
	// Each organisation's use of an image is checked on its own: one
	// organisation's access never stands for another's. One the node has
	// not yet waits for a job beside the apply (imagejobs.go), its app held
	// back as it was; one that can't be had holds back its app alone.
	images, failed, waits := d.imagesFor(ctx, cs)
	// What the node has is reported even when another image failed: the
	// agent records it (imagerecord.go).
	rep.Images = imageUses(cs, images)
	for _, c := range cs {
		if err := failed[c.Name]; err != nil {
			hold.add(c, err.Error())
		} else if why, ok := waits[c.Name]; ok {
			hold.wait(c, why)
		}
	}
	hold.close(cs)
	// A network a held app's running container is on is not made again:
	// the others that join it are held with it (holdNetworksOfHeld).
	keptForHeld := d.holdNetworksOfHeld(plans, cs, managed, &hold)
	// Caddy keeps the routes it has to a held app (heldroutes.go).
	d.keepHeldRoutes(ctx, cs, managed, files, hold, event)

	// Changes start here.
	forced := map[string]bool{} // networks recreated: their containers are too
	exists := map[string]bool{} // the networks there are once they are made
	for _, n := range nets.Items {
		exists[n.Name] = true
	}
	for _, p := range plans {
		if p.refused != nil || (p.existing != nil && (hold.joins(cs, p.spec) || keptForHeld[p.spec.Name])) {
			// Not made, nor made again: what a held app has stays as it is.
			// One that isn't there yet is made all the same: no held
			// container is on it, and the others that join it need it.
			continue
		}
		if p.recreate {
			// The held namespace part is taken off it, not removed: it
			// keeps serving, and joins the network made again as it runs.
			leave := func(name string) bool {
				if isPlatformNet(p.spec) {
					return false
				}
				id, ok := d.recordedApp(name)
				return ok && hold.has(id) && leavesNetworksAsIs(id)
			}
			if err := d.dropNetwork(ctx, p.existing, managed, leave, event); err != nil {
				if !errors.Is(err, runtime.ErrRunHoldsNetwork) {
					return err
				}
				// A run started on it since the plan: nothing of it was
				// removed, and its apps are held back as they run.
				for _, c := range cs {
					if slices.Contains(c.Networks, p.spec.Name) && !(isPlatform(c) && !isPlatformNet(p.spec)) {
						hold.add(c, err.Error())
					}
				}
				hold.close(cs)
				d.keepHeldRoutes(ctx, cs, managed, files, hold, event)
				rep.RunHolds = true
				continue
			}
			forced[p.spec.Name] = true
		}
		if p.existing == nil || p.recreate {
			if err := d.createNetwork(ctx, p.spec); err != nil {
				return err
			}
			exists[p.spec.Name] = true
			if p.recreate {
				event("recreated network %s (subnet changed)", p.spec.Name)
			} else {
				event("created network %s", p.spec.Name)
			}
		}
	}
	for _, v := range a.Volumes {
		if refusedVols[v.Name] != nil {
			continue // its apps are held back
		}
		// A volume only held apps mount is kept as it is: one that exists
		// is not given to a new owner. One the app never had is made, empty,
		// as a first deploy makes it, so that its runs, imports and backups
		// find it meanwhile; nothing the app runs with changes.
		created, err := d.ensureVolume(dirs[v.Name], v, !heldOnly(cs, hold, v.Name))
		if err != nil {
			return err
		}
		if created {
			event("created volume directory %s for %s", dirs[v.Name], v.Name)
		}
	}
	checks := map[string]httpCheck{}
	d.mu.Lock()
	for _, c := range cs {
		// A held app's containers run as they were: so are their checks.
		if _, ok := hold.why(c); ok {
			if chk, ok := d.checks[c.Name]; ok {
				checks[c.Name] = chk
			}
			continue
		}
		if h := c.Health; h != nil && h.HTTPPath != "" && len(h.Cmd) == 0 && len(c.Networks) > 0 {
			checks[c.Name] = httpCheck{network: c.Networks[0], path: h.HTTPPath, port: h.Port}
		}
	}
	prevChecks := d.checks
	d.checks = checks
	d.mu.Unlock()

	// A crash in the middle of a roll can leave its new container under its
	// temporary name. One that could have finished (leftovers) and is ready
	// to serve (it answers to the service's aliases, or, Unaddressed, is
	// healthy) takes the name it was made for; any other is removed. A
	// service left with only its old container gets it back under its name.
	// All are skipped by stale, which sees them under the names listed
	// before.
	// A container with a pending rename is recovered under the name its
	// unfinished roll ran under (recoveryView), its old one included.
	skip, err := d.recoverLeftovers(ctx, recoveryView(cs, managed), managed, event)
	if err != nil {
		return err
	}
	// The renames, from what exists after recovery: each from the managed
	// container that has the old name now.
	after := map[string]container.Summary{}
	for _, c := range all {
		if !isManaged(c.Labels, d.Selector) || isRunContainer(c) {
			after[containerName(c)] = c
		}
	}
	maps.Copy(after, managed)
	renames := map[string]container.Summary{} // wanted name -> its container now
	for _, c := range cs {
		if c.PriorName != "" && pendingAside[c.PriorName] {
			// Its update under the old name settles first (held above).
			continue
		}
		if s, ok := renameSource(c, after, d.Selector); ok {
			renames[c.Name] = s
		} else if c.PriorName != "" && c.PriorName != c.Name {
			_, have := managed[c.Name]
			if old, ok := managed[c.PriorName]; have && ok && !isRunContainer(old) {
				event("container %s is kept under its old name beside %s while the assignment names it as %s's old name",
					c.PriorName, c.Name, c.Name)
			}
		}
	}

	// A container whose name changes is renamed live, before anything is
	// decided: it keeps running, its id and its state, and is then decided
	// on as any kept container. One whose rename fails keeps its old name,
	// keeps running, and is neither created nor removed in this apply.
	held := d.renameAll(ctx, cs, renames, after, managed, files, event)
	if len(held) > 0 {
		d.mu.Lock()
		for name, prior := range held {
			if chk, ok := checks[name]; ok && prior != "" {
				d.checks[prior] = chk
			}
		}
		d.mu.Unlock()
	}

	// A held app's containers are left as they are: none is created,
	// changed, started or removed, its old ones included, and each is
	// reported with why (Report.Held).
	for _, c := range cs {
		if _, ok := hold.why(c); !ok {
			continue
		}
		if _, ok := held[c.Name]; ok {
			continue
		}
		held[c.Name] = ""
		if _, ok := managed[c.Name]; ok {
			held[c.Name] = c.Name
		}
	}
	for _, s := range all {
		if id, ok := d.recordedApp(containerName(s)); ok && hold.has(id) {
			skip[s.ID] = true
		}
	}
	rep.Held = hold.reasons(cs)

	// The networks a kept container may leave: the managed ones, every
	// one of which still exists (stale ones go only after the containers).
	managedNets := maps.Clone(wantNet)
	for _, n := range nets.Items {
		if isManaged(n.Labels, d.Selector) {
			managedNets[n.Name] = true
		}
	}
	inAssignment := map[string]bool{}
	for _, c := range cs {
		inAssignment[c.Name] = true
	}
	// What becomes of each container is decided before anything changes.
	steps := make([]step, len(cs))
	for i, c := range cs {
		if _, ok := held[c.Name]; ok {
			steps[i] = step{act: actKeep, held: true}
			if s, ok := managed[c.Name]; ok {
				steps[i].ex = &s
			}
			continue
		}
		var ex *container.Summary
		if s, ok := managed[c.Name]; ok {
			ex = &s
		}
		force := false
		for _, n := range c.Networks {
			force = force || forced[n]
		}
		act, why := decide(c, ex, images.byRef[c.Image].ID, force)
		// A kept container joins and leaves networks live: the deploy hash
		// leaves networks out, so an app coming or going restarts nothing
		// that shares a network with it (the box's Caddy and collector). A
		// stopped one is synced before it starts. One that would leave the
		// network it was created on is recreated instead: Docker keeps that
		// network as its network mode and cannot start it once it is gone.
		if (act == actKeep || act == actStart) && leavesNetworkMode(c, *ex, managedNets) {
			act, why = actRecreate, "it leaves the network it was created on"
		}
		// One that shares another's network namespace is made anew after
		// that one is made or started anew, or was meanwhile (netns.go).
		// Its holder comes before it (it depends on it).
		if c.NetworkOf != "" && (act == actKeep || act == actStart) {
			j := slices.IndexFunc(cs[:i], func(h model.Container) bool { return h.Name == c.NetworkOf })
			var holder *container.Summary
			holderAct := actCreate
			if j >= 0 && !steps[j].held {
				holder, holderAct = steps[j].ex, steps[j].act
			} else if j >= 0 {
				holder, holderAct = steps[j].ex, actKeep
			}
			stale, err := d.sharedNamespaceStale(ctx, *ex, holder, holderAct)
			if err != nil {
				return &containerErr{c.Name, err}
			}
			if stale != "" {
				act, why = actRecreate, stale
			}
		}
		st := step{act: act, why: why, ex: ex}
		if act == actRecreate {
			// A running container that can run twice is rolled: its
			// replacement starts, and it stops only once that is healthy.
			// Anything else (and a container not running, which serves
			// nothing) is removed first.
			startFirst, mode := d.rollMode(c)
			// One in another's namespace never runs twice (its listener is
			// the holder's), nor does a holder (its replacement would start
			// under another name, and the other would follow the old one).
			startFirst = startFirst && c.NetworkOf == "" && !slices.ContainsFunc(cs, func(o model.Container) bool { return o.NetworkOf == c.Name })
			st.roll, st.mode = startFirst && ex.State == container.StateRunning, mode
			if startFirst && !st.roll {
				st.mode = "not running"
			}
		}
		steps[i] = st
	}
	// What Caddy runs now, for an app held in its turn (keepRoutesAfter).
	liveBefore := d.liveRoutes(ctx, cs, managed, files)
	// Files are written before containers start; a changed Reload file of a
	// kept container is picked up by the program watching it, in the
	// directory it mounts. A rolled container's are written by the roll, to
	// a directory of the new container's own, so the old one never sees
	// them; so are those of a stop-first update of a running container,
	// whose old one may be started again (replaceStopFirst).
	for i, c := range cs {
		fset, ok := files[c.Name]
		st := steps[i]
		if !ok || st.roll || setsAside(st) || st.held && !keepsServing(c, st) {
			continue
		}
		if st.held {
			c = reloadOnly(c) // what it reads where it runs, nothing else
		}
		if st.act == actKeep || st.act == actStart {
			ms, err := d.createdMounts(ctx, st.ex.ID)
			if err != nil {
				return &containerErr{c.Name, fmt.Errorf("files directory: inspect: %w", err)}
			}
			fset, _ = mountedDir(ms, fset)
		}
		changed, err := writeFiles(c, fset)
		if err != nil {
			return &containerErr{c.Name, err}
		}
		for _, p := range changed {
			event("wrote file %s of container %s", p, c.Name)
		}
	}
	// Each app in its own turn, beside the others (appturns.go): one that
	// fails is held back as it is, and the others go on.
	var evMu sync.Mutex
	turnEvent := func(format string, args ...any) {
		evMu.Lock()
		defer evMu.Unlock()
		event(format, args...)
	}
	d.pruneFailures(cs)
	var late lateHolds
	// A holder of a namespace whose routes must stay on its gateway network
	// is checked as soon as its turn ends (netns.go), not after every
	// other app's: that turn alone is the window.
	gatewayChecked := map[string]bool{}
	checkTurn := func(turn []int) {
		var mine []string
		for _, i := range turn {
			if cs[i].GatewayNetwork != "" && !steps[i].held && !late.has(identityOf(cs[i])) {
				mine = append(mine, cs[i].Name)
			}
		}
		if len(mine) == 0 {
			return
		}
		off := d.checkGateways(ctx, cs, func(c model.Container) bool { return slices.Contains(mine, c.Name) }, turnEvent)
		pairMu.Lock()
		defer pairMu.Unlock()
		for _, n := range mine {
			gatewayChecked[n] = true
		}
		if pairHeld == nil {
			pairHeld = map[string]string{}
		}
		maps.Copy(pairHeld, off)
	}
	turns := appTurns(cs)
	errs := make([]error, len(turns))
	var wg sync.WaitGroup
	for t, turn := range turns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A container skipped as what it depends on failed.
			skipped := map[string]bool{}
			for _, i := range turn {
				c := cs[i]
				if late.has(identityOf(c)) || slices.ContainsFunc(c.DependsOn, func(dep string) bool { return skipped[dep] }) {
					skipped[c.Name] = true
					continue
				}
				err := d.applyStep(ctx, c, steps[i], held, inAssignment, dirs, files, managedNets, exists, turnEvent)
				if err == nil {
					continue
				}
				if ctx.Err() != nil {
					errs[t] = err
					return
				}
				late.add(c, containerWhy(err))
				skipped[c.Name] = true
			}
			checkTurn(turn)
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if len(late.cs) > 0 {
		before := maps.Clone(hold.apps)
		for _, c := range late.cs {
			hold.add(c, late.own[c.Name])
		}
		hold.close(cs)
		// What a held app ran with stays its: its checks, its stale
		// containers, Caddy's routes to it.
		d.mu.Lock()
		for _, c := range cs {
			if _, ok := hold.why(c); !ok || before[identityOf(c)] {
				continue
			}
			if chk, ok := prevChecks[c.Name]; ok {
				d.checks[c.Name] = chk
			} else {
				delete(d.checks, c.Name)
			}
		}
		d.mu.Unlock()
		for _, s := range all {
			if id, ok := d.recordedApp(containerName(s)); ok && hold.has(id) {
				skip[s.ID] = true
			}
		}
		d.keepRoutesAfter(ctx, cs, liveBefore, files, heldHosts(cs, managed, hold, d.recordedApp), event)
		rep.Held = hold.reasons(cs)
	}

	// A held container in a namespace whose holder started again since (an
	// update of the holder taken back) joins it again, as it is.
	d.restartHeldSharers(ctx, cs, func(c model.Container) bool { _, ok := hold.why(c); return ok }, event)
	// The routes of a namespace that must keep its gateway, as they are now.
	// Those no turn checked (held, or failed in theirs) are read now.
	pairMu.Lock()
	checked := maps.Clone(gatewayChecked)
	pairMu.Unlock()
	off := d.checkGateways(ctx, cs, func(c model.Container) bool { return !checked[c.Name] }, event)
	pairMu.Lock()
	if pairHeld == nil {
		pairHeld = map[string]string{}
	}
	maps.Copy(pairHeld, off)
	pairMu.Unlock()

	// The new containers are up: retire what the assignment no longer has.
	// A roll's old container left by a crash drains with its service's
	// stop_grace (staleGrace).
	maps.Copy(skip, d.asideIDs())
	for _, s := range stale(all, cs, d.Selector, skip) {
		if err := d.remove(ctx, s.ID, staleGrace(s, cs)); err != nil {
			if cerrdefs.IsNotFound(err) {
				continue // removed with a recreated network
			}
			return &containerErr{containerName(s), err}
		}
		event("removed container %s (not in the assignment)", containerName(s))
	}
	d.sweepFiles(ctx, files, event)
	for _, n := range nets.Items {
		if isManaged(n.Labels, d.Selector) && !wantNet[n.Name] {
			if _, err := d.cli.NetworkRemove(ctx, n.ID, client.NetworkRemoveOptions{}); err != nil {
				event("network %s is not in the assignment but was not removed: %v", n.Name, err)
				continue
			}
			event("removed network %s (not in the assignment)", n.Name)
		}
	}
	d.dropVolumes(ctx, a, event)
	d.mu.Lock()
	for name := range refusedVols {
		// Held back with its apps: as it was.
		if dir, ok := d.volumes[name]; ok {
			dirs[name] = dir
		}
	}
	for name, dir := range d.volumes {
		if _, ok := dirs[name]; !ok {
			event("volume %s is no longer assigned; its data is kept at %s", name, dir)
		}
	}
	d.volumes = dirs
	d.mu.Unlock()
	return nil
}

// applyStep does step st with c, in its app's turn (apply). An error is
// c's: its app is held back.
func (d *Driver) applyStep(ctx context.Context, c model.Container, st step, held map[string]string, inAssignment map[string]bool,
	dirs map[string]string, files map[string]fileSet, managedNets, exists map[string]bool, event func(string, ...any)) error {
	act, why, ex := st.act, st.why, st.ex
	if st.held {
		if keepsServing(c, st) {
			// The networks of the apps it serves that there are.
			c.Networks = slices.DeleteFunc(slices.Clone(c.Networks), func(n string) bool { return !exists[n] })
			return d.syncNetworks(ctx, c, *ex, managedNets, event)
		}
		return nil
	}
	if act != actKeep {
		// A failure remembered for this config and deployment holds the
		// app at once: nothing is tried, nor waited for.
		if why, ok := d.failedBefore(ctx, c); ok {
			return &containerErr{c.Name, errors.New(why)}
		}
	}
	stopped := false
	var waited []string
	err := d.doStep(ctx, c, act, why, st, ex, held, inAssignment, dirs, files, managedNets, &stopped, &waited, event)
	if err != nil && ctx.Err() == nil {
		d.noteFailure(c, containerWhy(err), stopped, waited)
	} else if err == nil && act != actKeep {
		d.forgetFailure(c.Name)
	}
	return err
}

func (d *Driver) doStep(ctx context.Context, c model.Container, act action, why string, st step, ex *container.Summary, held map[string]string, inAssignment map[string]bool,
	dirs map[string]string, files map[string]fileSet, managedNets map[string]bool, stopped *bool, waited *[]string, event func(string, ...any)) error {
	if act == actKeep || act == actStart {
		if err := d.syncNetworks(ctx, c, *ex, managedNets, event); err != nil {
			return err
		}
	}
	if act == actKeep {
		return nil
	}
	var deps []string
	for _, dep := range c.DependsOn {
		if prior, ok := held[dep]; ok {
			if prior == "" {
				continue // there is none to wait for: it was not created
			}
			dep = prior // it runs under its old name
		} else if !inAssignment[dep] {
			continue
		}
		deps = append(deps, dep)
	}
	if err := d.waitReady(ctx, c.Name, deps); err != nil {
		*waited = deps
		return &containerErr{c.Name, err}
	}
	switch act {
	case actStart:
		if _, err := d.cli.ContainerStart(ctx, ex.ID, client.ContainerStartOptions{}); err != nil {
			return &containerErr{c.Name, fmt.Errorf("start: %w", err)}
		}
		event("started container %s (was %s)", c.Name, ex.State)
	case actRecreate:
		if st.roll {
			return d.roll(ctx, c, *ex, dirs, files[c.Name], event)
		}
		// Tried again only by a new deploy, should it fail: each try
		// stops what runs for a moment.
		*stopped = ex.State == container.StateRunning
		if err := d.replaceStopFirst(ctx, c, *ex, dirs, files[c.Name], event); err != nil {
			return err
		}
		event("recreated container %s stop-first (%s; %s)", c.Name, why, st.mode)
	case actCreate:
		id, err := d.create(ctx, c, dirs, files[c.Name], 0)
		if err != nil {
			if id != "" {
				// A new container that can't start is not kept: its app
				// has nothing of it.
				uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
				d.removeContainer(uctx, id)
				cancel()
			}
			return &containerErr{c.Name, err}
		}
		event("created container %s", c.Name)
	}
	return nil
}

// retireAfterFailure removes, after an apply that failed, the managed
// containers of all (as listed before it) of the apps the assignment cs has
// nothing of any more (staleAfterFailure). One already gone is passed over;
// one that can't be removed now is tried again by the next apply.
func (d *Driver) retireAfterFailure(ctx context.Context, all []container.Summary, cs []model.Container, event func(string, ...any)) {
	for _, s := range d.staleAfterFailure(all, cs) {
		if err := d.remove(ctx, s.ID, staleGrace(s, cs)); err != nil {
			continue
		}
		event("removed container %s (not in the assignment)", containerName(s))
	}
}

// staleAfterFailure is what retireAfterFailure removes of all: of what
// stale lists, the containers of an app that has no container in cs (one
// removed, or moved elsewhere), the app being the one the driver's record
// gives the container's name (recordedApp: the control plane's, from the
// newest assignment that named it, followed through renames and moves),
// never its running labels. A container of an app that cs still has stays
// whatever its name (the failed apply may have been about to replace it,
// under a new name, and the replacement does not exist), and so does one
// the record does not know.
func (d *Driver) staleAfterFailure(all []container.Summary, cs []model.Container) []container.Summary {
	kept := map[appIdentity]bool{}
	for _, c := range cs {
		kept[identityOf(c)] = true
		// And as a control plane that sends no app id gave it.
		kept[appIdentity{Org: c.Labels[resolve.LabelOrg], App: c.Labels[resolve.LabelApp]}] = true
	}
	return slices.DeleteFunc(stale(all, cs, d.Selector, d.asideIDs()), func(s container.Summary) bool {
		id, ok := d.recordedApp(containerName(s))
		return !ok || kept[id]
	})
}

// step is what apply does with one container: act (why), rolled
// start-first when roll, else for actRecreate stop-first (mode). ex is the
// managed container holding its name, nil for none. held is a container
// whose rename failed: nothing is done with it in this apply.
type step struct {
	act       action
	why, mode string
	roll      bool
	held      bool
	ex        *container.Summary
}

// renameAll renames each container in renames (wanted name -> the
// container that has its old name, as listed) to its wanted name, live,
// with ContainerRename only: nothing is stopped, created or removed. A
// renamed container takes its place in managed under the wanted name, and
// its files directory, named after its old name, stays its own (files).
//
// A rename is not made, and the container keeps its old name and runs,
// when renameBlocked says so, the container mounts anything
// (mountsRefusal), or Docker refuses it; each such container is
// returned (wanted name -> the name it keeps) for the apply to leave
// alone, and reported in an event. A container gone since byName was taken
// (a recreated network removed it) is not renamed: its wanted name is then
// created as usual, unless the name is held by another container, when it
// too is left alone (returned with "": nothing runs for it).
func (d *Driver) renameAll(ctx context.Context, cs []model.Container, renames map[string]container.Summary,
	byName map[string]container.Summary, managed map[string]container.Summary, files map[string]fileSet,
	event func(string, ...any)) map[string]string {
	held := map[string]string{}
	for _, c := range cs {
		listed, ok := renames[c.Name]
		if !ok {
			continue
		}
		prior := containerName(listed)
		why := renameBlocked(c, listed, byName, d.Selector)
		s, still := managed[prior]
		if !still || s.ID != listed.ID {
			if why != "" {
				event("container %s was not created: rename to it was not possible: %s", c.Name, why)
				held[c.Name] = ""
			}
			continue
		}
		if why == "" {
			// After the check above: a container gone since it was listed
			// has no twin to fear, and is created as usual.
			why = mountsRefusal(c)
		}
		if why == "" {
			if _, err := d.cli.ContainerRename(ctx, s.ID, client.ContainerRenameOptions{NewName: c.Name}); err != nil {
				why = err.Error()
			}
		}
		if why != "" {
			event("container %s kept its name: rename to %s failed: %s", prior, c.Name, why)
			held[c.Name] = prior
			continue
		}
		delete(managed, prior)
		s.Names = []string{"/" + c.Name}
		managed[c.Name] = s
		if fset, ok := files[c.Name]; ok {
			fset.priorDir = filepath.Join(filepath.Dir(fset.dir), prior)
			files[c.Name] = fset
		}
		event("renamed container %s to %s", prior, c.Name)
	}
	return held
}

// recoverLeftovers adopts or removes the unfinished roll containers among
// managed (leftovers), updating managed to match, and returns their ids.
// An adoptable one must also be on each of c's networks and pass
// adoptable: one that does not is removed instead. A removed one may hold
// the aliases and be serving, so it stops with DefaultStopGrace. One that
// is gone by the time it is inspected, renamed or removed (NotFound) is
// left out, as stale does.
//
// Then, for each c whose name no managed container holds, the newest
// running roll's old container (<c>-old-<suffix>, of c's app and
// service) is renamed back to c's name, so decide rolls from it
// start-first rather than creating c beside a container that still
// serves (and, for the connector, still holds its address). Only with
// neither is c created as usual.
func (d *Driver) recoverLeftovers(ctx context.Context, cs []model.Container, managed map[string]container.Summary, event func(string, ...any)) (map[string]bool, error) {
	byName := map[string]model.Container{}
	for _, c := range cs {
		byName[c.Name] = c
	}
	list := slices.Collect(maps.Values(managed))
	slices.SortFunc(list, func(a, b container.Summary) int { return strings.Compare(a.ID, b.ID) })
	adopt, drop := leftovers(list, cs, d.Selector)
	skip := map[string]bool{}
	for _, x := range slices.Sorted(maps.Keys(adopt)) {
		s := adopt[x]
		old := containerName(s)
		gone := func() {
			delete(managed, old)
			skip[s.ID] = true
		}
		ok, err := d.adoptable(ctx, s.ID, byName[x])
		if cerrdefs.IsNotFound(err) {
			gone()
			continue
		}
		if err != nil {
			return nil, &containerErr{x, fmt.Errorf("leftover container %s: %w", old, err)}
		}
		if !ok {
			drop = append(drop, s)
			continue
		}
		if _, err := d.cli.ContainerRename(ctx, s.ID, client.ContainerRenameOptions{NewName: x}); err != nil {
			if cerrdefs.IsNotFound(err) {
				gone()
				continue
			}
			return nil, &containerErr{x, fmt.Errorf("adopt leftover container %s: rename: %w", old, err)}
		}
		delete(managed, old)
		s.Names = []string{"/" + x}
		managed[x] = s
		skip[s.ID] = true
		event("adopted container %s as %s", old, x)
	}
	for _, s := range drop {
		name, of := containerName(s), s.Labels[resolve.LabelNextOf]
		// remove already treats NotFound as removed.
		if err := d.remove(ctx, s.ID, DefaultStopGrace); err != nil {
			return nil, &containerErr{name, fmt.Errorf("remove leftover container: %w", err)}
		}
		delete(managed, name)
		skip[s.ID] = true
		event("removed leftover container %s (an unfinished update of %s)", name, of)
	}
	for _, c := range cs {
		if _, ok := managed[c.Name]; ok {
			continue
		}
		var back *container.Summary
		for _, name := range slices.Sorted(maps.Keys(managed)) {
			s := managed[name]
			_, wanted := byName[name]
			if !wanted && strings.HasPrefix(name, c.Name+"-old-") && sameService(s.Labels, c.Labels) &&
				s.State == container.StateRunning && (back == nil || s.Created > back.Created) {
				back = &s
			}
		}
		if back == nil {
			continue
		}
		old := containerName(*back)
		if _, err := d.cli.ContainerRename(ctx, back.ID, client.ContainerRenameOptions{NewName: c.Name}); err != nil {
			if cerrdefs.IsNotFound(err) {
				delete(managed, old)
				skip[back.ID] = true
				continue
			}
			return nil, &containerErr{c.Name, fmt.Errorf("rename the old container %s back: %w", old, err)}
		}
		delete(managed, old)
		s := *back
		s.Names = []string{"/" + c.Name}
		managed[c.Name] = s
		skip[s.ID] = true
		event("renamed container %s back to %s (an unfinished update)", old, c.Name)
	}
	return skip, nil
}

// sameService reports whether a container labelled have belongs to the same
// app and service as one labelled want: a container of another
// service whose name only starts like c's (a removed service web-old-x
// for web) is not c's old container.
func sameService(have, want map[string]string) bool {
	for _, k := range []string{resolve.LabelApp, resolve.LabelService} {
		if have[k] != want[k] {
			return false
		}
	}
	return true
}

// adoptable reports whether leftover container id may take c's name. It
// must be on each of c's networks answering to every one of
// rollAliases(c), as a roll's new container is once healthy and rejoined
// (a crash before that leaves it with none). An Unaddressed c's new
// container never rejoins (it gains no aliases), so it must instead be on
// each of c's networks and ready: Docker reports it healthy, or c's HTTP
// check passes. With no check at all it is not adoptable.
func (d *Driver) adoptable(ctx context.Context, id string, c model.Container) (bool, error) {
	r, err := d.cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
	if err != nil {
		return false, fmt.Errorf("inspect: %w", err)
	}
	ns := r.Container.NetworkSettings
	for _, n := range c.Networks {
		if ns == nil || ns.Networks[n] == nil {
			return false, nil
		}
		if c.Unaddressed {
			continue
		}
		for _, a := range rollAliases(c) {
			if !slices.Contains(ns.Networks[n].Aliases, a) {
				return false, nil
			}
		}
	}
	if !c.Unaddressed {
		return true, nil
	}
	ok, _, err := d.readyRef(ctx, id, c.Name, true)
	if errors.Is(err, errNoCheck) {
		return false, nil
	}
	return ok, err
}

// planNetworks decides which wanted networks to create or recreate. A
// managed network is recreated only when its pinned subnets or IPv6 setting
// differ, and never while a container SheerGlass does not manage uses it.
//
// A network that pins a subnet is made only over a range the node does not
// use (checkPin, against what the node uses read now). A network whose pin
// was taken away is made again (pinsDropped, takesNodeLink). One that pins a
// range and is kept is checked the same way at every apply: a pin made
// before the check existed, or a range the node took since, is a conflict
// (netPlan.conflict), reported and kept as it is. Removing it would stop
// its containers by surprise; the app's next deploy is refused until its
// pin changes. When what the node uses can't be read, the apply's
// conflicts are unknown (planConflicts), never none.
//
// planNetworks returns the first network refused (netPlan.refused) as an
// error; Apply plans with planNetworksFor, which holds back only the apps
// whose network was refused.
func (d *Driver) planNetworks(ctx context.Context, specs []model.NetworkSpec, nets []network.Summary) ([]netPlan, error) {
	plans, err := d.planNetworksFor(ctx, &model.Assignment{Networks: specs}, nets)
	if err != nil {
		return nil, err
	}
	for _, p := range plans {
		if p.refused != nil {
			return nil, p.refused
		}
	}
	return plans, nil
}

// planNetworksFor is planNetworks for the networks of a, the assignment
// being applied: what the node reaches is read for it. A network whose pin
// the node refuses, or whose pin is checked against what can't be read, is
// not made: netPlan.refused says why, and Apply holds back the apps whose
// containers join it (heldApps). Every other error is the apply's.
func (d *Driver) planNetworksFor(ctx context.Context, a *model.Assignment, nets []network.Summary) ([]netPlan, error) {
	specs := a.Networks
	var out []netPlan
	var uses *nodeUses
	var usesErr error
	read := false
	readUses := func() (*nodeUses, error) {
		if !read {
			uses, usesErr = d.readNodeUses(ctx, nets, a)
			read = true
		}
		return uses, usesErr
	}
	for _, spec := range specs {
		for _, s := range []string{spec.IPv4Subnet, spec.IPv6Subnet} {
			if s == "" {
				continue
			}
			if _, err := netip.ParsePrefix(s); err != nil {
				return nil, fmt.Errorf("network %s: subnet %q: %w", spec.Name, s, err)
			}
		}
		if spec.IPv4Range != "" {
			r, err := netip.ParsePrefix(spec.IPv4Range)
			sub, serr := netip.ParsePrefix(spec.IPv4Subnet)
			if err != nil || serr != nil || !sub.Masked().Contains(r.Addr()) || r.Bits() < sub.Bits() {
				return nil, fmt.Errorf("network %s: range %q must lie inside its pinned IPv4 subnet", spec.Name, spec.IPv4Range)
			}
		}
		p := netPlan{spec: spec}
		for i := range nets {
			if nets[i].Name == spec.Name && isManaged(nets[i].Labels, d.Selector) {
				p.existing = &nets[i]
			}
		}
		if p.existing != nil {
			ex := p.existing.Network
			p.recreate = !networkMatches(spec, ex) || pinsDropped(spec, ex)
			if _, labelled := ex.Labels[labelPinned]; !p.recreate && !labelled && spec.IPv4Subnet == "" && spec.IPv6Subnet == "" {
				// Made before the label: kept as it runs, never made again
				// by itself; over what the node uses, a conflict. Its uses
				// unread, not known: never "no conflict".
				if u, err := readUses(); err == nil {
					p.conflict = takesNodeLink(ex, u)
				} else {
					p.unread = true
				}
			}
		}
		pins := spec.IPv4Subnet != "" || spec.IPv6Subnet != ""
		if (p.existing == nil || p.recreate) && pins {
			u, err := readUses()
			if err == nil {
				err = u.unknownFor(spec)
			}
			if err != nil {
				p.refused = fmt.Errorf("network %s: pinned range %s: %w", spec.Name, strings.Trim(pinnedLabel(spec), ","), err)
				p.unread = true
			} else if r, err := pinOverlap(spec, nets, u); err != nil {
				p.refused, p.conflict = err, r
			}
			if p.refused != nil {
				// Not made: what it holds stays as it is.
				out = append(out, p)
				continue
			}
		} else if pins {
			if u, err := readUses(); err != nil || u.unknownFor(spec) != nil {
				p.unread = true
			} else if r, err := pinOverlap(spec, nets, u); err != nil {
				p.conflict = r
			}
		}
		if p.recreate {
			users, err := d.networkUsers(ctx, p.existing)
			if err != nil {
				return nil, err
			}
			if err := unmanagedUsers(spec.Name, users, d.Selector); err != nil {
				return nil, err
			}
			if err := runUsers(spec.Name, users); err != nil {
				// The run is its app's: that app is held back, as it runs,
				// until the run ends (Report.RunHolds), and the network is
				// kept as it is. Every other app is applied.
				p.refused, p.byRun = err, true
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// planConflicts is what an apply reports of plans' networks
// (runtime.Report.NetworkConflicts): those in conflict, an empty list when
// none is; nil, unknown, when what the node uses could not be read for a
// kept pinned network. A failed read never says "no conflict": that would
// lift the server's alert and its refusal of the app's deploy.
func planConflicts(plans []netPlan) []runtime.NetworkConflict {
	out := []runtime.NetworkConflict{}
	for _, p := range plans {
		if p.unread {
			return nil
		}
		if p.conflict.IsValid() {
			out = append(out, runtime.NetworkConflict{Network: p.spec.Name, Range: p.conflict.String()})
		}
	}
	return out
}

// networkUsers lists, as of now, the containers attached to n (running) or
// configured to join it (any state). It lists containers itself rather than
// trusting an earlier list, and an attached endpoint it cannot match to a
// listed container is returned without labels, so it counts as unmanaged.
func (d *Driver) networkUsers(ctx context.Context, n *network.Summary) ([]container.Summary, error) {
	ins, err := d.cli.NetworkInspect(ctx, n.ID, client.NetworkInspectOptions{})
	if err != nil {
		return nil, fmt.Errorf("inspect network %s: %w", n.Name, err)
	}
	list, err := d.listContainers(ctx, client.ContainerListOptions{All: true})
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	var out []container.Summary
	seen := map[string]bool{}
	for _, c := range list.Items {
		_, attached := ins.Network.Containers[c.ID]
		joins := false
		if c.NetworkSettings != nil {
			_, joins = c.NetworkSettings.Networks[n.Name]
		}
		if attached || joins {
			out = append(out, c)
			seen[c.ID] = true
		}
	}
	for id, ep := range ins.Network.Containers {
		if !seen[id] {
			out = append(out, container.Summary{ID: id, Names: []string{"/" + ep.Name}})
		}
	}
	return out, nil
}

// dropNetwork removes a managed network and the managed containers using
// it (planNetworks made sure no other container, and no run, does).
// Removed containers leave managed, so they are created again. Those leave
// (by name; nil: none) names are taken off the network instead, and kept,
// as they run: managed then lists them off it.
func (d *Driver) dropNetwork(ctx context.Context, n *network.Summary, managed map[string]container.Summary, leave func(string) bool, event func(string, ...any)) error {
	// Users are looked up again: one may have joined since planNetworks.
	// Every one is checked before any is removed.
	users, err := d.networkUsers(ctx, n)
	if err != nil {
		return err
	}
	if err := unmanagedUsers(n.Name, users, d.Selector); err != nil {
		return err
	}
	if err := runUsers(n.Name, users); err != nil {
		return err
	}
	for _, u := range users {
		if isRunContainer(u) {
			continue // refused above; never removed here
		}
		if name := containerName(u); leave != nil && leave(name) {
			if _, err := d.cli.NetworkDisconnect(ctx, n.ID, client.NetworkDisconnectOptions{Container: u.ID, Force: true}); err != nil {
				return &containerErr{name, fmt.Errorf("leave network %s: %w", n.Name, err)}
			}
			if m, ok := managed[name]; ok && m.NetworkSettings != nil {
				ns := *m.NetworkSettings
				ns.Networks = maps.Clone(ns.Networks)
				delete(ns.Networks, n.Name)
				m.NetworkSettings = &ns
				managed[name] = m
			}
			event("took container %s off network %s to make it again; it is held, and keeps running", name, n.Name)
			continue
		}
		if err := d.remove(ctx, u.ID, 0); err != nil {
			return &containerErr{containerName(u), err}
		}
		delete(managed, containerName(u))
		event("removed container %s to recreate network %s", containerName(u), n.Name)
	}
	if _, err := d.cli.NetworkRemove(ctx, n.ID, client.NetworkRemoveOptions{}); err != nil {
		return fmt.Errorf("remove network %s: %w", n.Name, err)
	}
	return nil
}

func (d *Driver) createNetwork(ctx context.Context, spec model.NetworkSpec) error {
	labels := withLabels(spec.Labels, d.Selector)
	labels[labelPinned] = pinnedLabel(spec)
	opts := client.NetworkCreateOptions{Driver: "bridge", Labels: labels}
	ipam := &network.IPAM{}
	for _, s := range []string{spec.IPv4Subnet, spec.IPv6Subnet} {
		if s != "" {
			ipam.Config = append(ipam.Config, network.IPAMConfig{Subnet: netip.MustParsePrefix(s).Masked()})
		}
	}
	if spec.IPv4Subnet != "" {
		// The gateway is the subnet's first host address, always: without
		// it Docker gives the first address of IPRange when there is one
		// (sg-edge before 0.11.1 got .128), and the public listener binds
		// the gateway. networkMatches ignores the gateway, so an existing
		// network keeps the one it has. A /31 or /32 has no such host:
		// Docker picks, as before.
		if p := netip.MustParsePrefix(spec.IPv4Subnet).Masked(); p.Bits() <= 30 {
			ipam.Config[0].Gateway = p.Addr().Next()
		}
	}
	if spec.IPv4Range != "" && spec.IPv4Subnet != "" {
		ipam.Config[0].IPRange = netip.MustParsePrefix(spec.IPv4Range).Masked()
	}
	if len(ipam.Config) > 0 {
		opts.IPAM = ipam
	}
	if spec.IPv6Subnet != "" {
		on := true
		opts.EnableIPv6 = &on
	}
	if _, err := d.cli.NetworkCreate(ctx, spec.Name, opts); err != nil {
		return fmt.Errorf("create network %s: %w", spec.Name, err)
	}
	return nil
}

// planVolumes is planVolumesEach with the first volume refused, in the
// order of vs, as its error.
func (d *Driver) planVolumes(ctx context.Context, vs []model.VolumeSpec) (map[string]string, error) {
	dirs, refused, err := d.planVolumesEach(ctx, vs)
	if err != nil {
		return nil, err
	}
	for _, v := range vs {
		if err := refused[v.Name]; err != nil {
			return nil, err
		}
	}
	return dirs, nil
}

// planVolumesEach resolves and validates every volume directory and owner
// before anything is created: dirs are the volumes that may be made, by
// name, and refused why each other may not, its own reason (Apply holds
// back the apps that mount it). Of two that overlap, the one a container
// binds already is kept (volume.Overlaps). The error is the node's: what
// its containers bind could not be listed.
func (d *Driver) planVolumesEach(ctx context.Context, vs []model.VolumeSpec) (dirs map[string]string, refused map[string]error, err error) {
	dirs, refused = map[string]string{}, map[string]error{}
	for _, v := range vs {
		dir, err := volume.Dir(d.DataRoot, v)
		if err != nil {
			refused[v.Name] = err
			continue
		}
		if v.Owner != "" {
			if _, _, err := parseOwner(v.Owner); err != nil {
				refused[v.Name] = fmt.Errorf("volume %s: %w", v.Name, err)
				continue
			}
		}
		dirs[v.Name] = dir
	}
	bound, err := d.boundVolumeDirs(ctx)
	if err != nil {
		return nil, nil, err
	}
	for name, err := range volume.Overlaps(dirs, bound) {
		refused[name] = err
		delete(dirs, name)
	}
	return dirs, refused, nil
}

// heldOnly reports whether the volume name is mounted by a container of
// cs, and only by containers of apps held back.
func heldOnly(cs []model.Container, hold heldApps, name string) bool {
	mounted := false
	for _, c := range cs {
		if !slices.ContainsFunc(c.Mounts, func(m model.Mount) bool { return m.HostPath == "" && m.Volume == name }) {
			continue
		}
		if _, held := hold.why(c); !held {
			return false
		}
		mounted = true
	}
	return mounted
}

// ownRefusal is why c's own values are refused (nil when they are not):
// its env, its mounts and log config, a volume it mounts that is refused
// (refusedVols) or not in a, a network it joins not in a (wantNet), its
// files (refusedFiles). Apply holds back c's app for it.
func ownRefusal(c model.Container, a *model.Assignment, wantNet map[string]bool, refusedVols, refusedFiles map[string]error, socketImages []string) error {
	if err := checkEnv(c.Env); err != nil {
		return &containerErr{c.Name, err}
	}
	if err := checkMounts(c, socketImages); err != nil {
		return err
	}
	if err := checkLog(c); err != nil {
		return err
	}
	if err := refusedFiles[c.Name]; err != nil {
		return err
	}
	for _, m := range c.Mounts {
		if m.HostPath != "" {
			continue
		}
		if err := refusedVols[m.Volume]; err != nil {
			return &containerErr{c.Name, err}
		}
		if !slices.ContainsFunc(a.Volumes, func(v model.VolumeSpec) bool { return v.Name == m.Volume }) {
			return &containerErr{c.Name, fmt.Errorf("mounts volume %s, which is not in the assignment", m.Volume)}
		}
	}
	for _, n := range c.Networks {
		if !wantNet[n] {
			return &containerErr{c.Name, fmt.Errorf("joins network %s, which is not in the assignment", n)}
		}
	}
	return nil
}

// BoundVolumeDirs is boundVolumeDirs, for the backup scheduler: an import
// or a restore writes into no directory around or inside one of them.
func (d *Driver) BoundVolumeDirs(ctx context.Context) ([]string, error) {
	return d.boundVolumeDirs(ctx)
}

// boundVolumeDirs are the directories under the volumes folder that a
// container on the node binds, any container: running, stopped, held,
// dropped from the assignment and not yet removed, or a run's. The engine
// binds each again by its path at every start.
func (d *Driver) boundVolumeDirs(ctx context.Context) ([]string, error) {
	list, err := d.cli.ContainerList(ctx, client.ContainerListOptions{All: true})
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	base := filepath.Clean(filepath.Join(d.DataRoot, "volumes"))
	var dirs []string
	for _, c := range list.Items {
		for _, m := range c.Mounts {
			if m.Type != "bind" {
				continue
			}
			if src := filepath.Clean(m.Source); volume.Inside(src, base) {
				dirs = append(dirs, src)
			}
		}
	}
	return dirs, nil
}

// chownVolume gives a volume's directory its owner; a test sees it.
var chownVolume = chown

// ensureVolume creates dir (0750) and gives it to v.Owner; with existing
// false, a directory that already was is left as it is, and only one it
// made gets its mode and owner. It never deletes or empties a directory.
// Every step from the volumes folder is opened without following a link
// (volume.OpenDir), and the mode and the owner are set through the
// directory's descriptor: a link a container put on the way makes root
// neither create, nor chown, anything outside.
func (d *Driver) ensureVolume(dir string, v model.VolumeSpec, existing bool) (created bool, err error) {
	f, created, err := volume.OpenDir(d.DataRoot, dir, true)
	if err != nil {
		return false, fmt.Errorf("volume %s: %w", v.Name, err)
	}
	defer f.Close()
	if !created && !existing {
		return false, nil
	}
	// Mkdirat's mode is masked by the umask (the agent runs with
	// UMask=0077), so a new directory is set to 0750 explicitly. An
	// existing directory keeps the mode its owner gave it.
	if created {
		if err := f.Chmod(0o750); err != nil {
			return created, fmt.Errorf("volume %s: %w", v.Name, err)
		}
	}
	if v.Owner != "" {
		uid, gid, _ := parseOwner(v.Owner)
		if err := chownVolume(f, uid, gid); err != nil {
			return created, fmt.Errorf("volume %s: chown %s: %w", v.Name, v.Owner, err)
		}
	}
	return created, nil
}

// volumeSource is the directory bound for volume name, checked again right
// before the bind: no step from the volumes folder is a link (the engine would
// follow one).
func (d *Driver) volumeSource(name, dir string) (string, error) {
	if dir == "" {
		return "", fmt.Errorf("volume %s: no directory on this node", name)
	}
	f, _, err := volume.OpenDir(d.DataRoot, dir, false)
	if err != nil {
		return "", fmt.Errorf("volume %s: %w", name, err)
	}
	f.Close()
	return dir, nil
}

// each calls fn(0..n-1), at most limit at a time, and returns when all
// have returned.
func each(n, limit int, fn func(i int)) {
	if n == 0 {
		return
	}
	sem := make(chan struct{}, max(limit, 1))
	var wg sync.WaitGroup
	for i := range n {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			fn(i)
		})
	}
	wg.Wait()
}

// ensureImage returns ref's image for a container of org ("" for the box's
// own): its local id and repo digests from the engine's inspect, and
// whether it pulled it, pulling it when it is missing. Present images are not
// pulled again; a new digest arrives as a new ref. An organisation that
// does not own the node (PullLogin) gets neither the node's own login nor
// an image already on the node unless its own login (or none, for a public
// image) shows access to it.
func (d *Driver) ensureImage(ctx context.Context, ref, org string) (imageFound, error) {
	r, err := d.cli.ImageInspect(ctx, ref)
	if err != nil && !cerrdefs.IsNotFound(err) {
		return imageFound{}, fmt.Errorf("inspect image %s: %w", ref, err)
	}
	present := err == nil
	own := true
	var served string
	var lerr error
	// An image already on the node needs no question when the answer is
	// known: org owns the node's login, or its access was shown.
	if d.PullLogin != nil && (!present || (org != "" && !d.knownOwn(org) && !d.wasChecked(org, ref))) {
		l, o, err := d.PullLogin(ctx, ref, org)
		lerr = err
		switch {
		case err == nil:
			served, _ = assignedAuth(l, ref)
			own = org == "" || o
			d.noteOwn(org, own)
		case org != "":
			own = d.knownOwn(org)
		}
	}
	if present {
		if own || d.wasChecked(org, ref) {
			return foundFrom(r, false), nil
		}
		if lerr != nil {
			return imageFound{}, fmt.Errorf("image %s: %w: %w", ref, errCannotCheck, lerr)
		}
		if err := d.registryOK(ctx, ref); err != nil {
			return imageFound{}, fmt.Errorf("image %s: %w", ref, err)
		}
		// Asked within a pull's stall, and given up as a pull is
		// (pullmemo.go remembers it).
		stall, _, _ := d.pullDeadlines()
		if err := d.within(ctx, stall, func(ctx context.Context) error {
			_, err := d.cli.DistributionInspect(ctx, ref, client.DistributionInspectOptions{EncodedRegistryAuth: served})
			return err
		}); givenUp(err) {
			return imageFound{}, fmt.Errorf("pull image %s: %w", ref, err)
		} else if err != nil {
			return imageFound{}, fmt.Errorf("image %s is on this node, but %w", ref, errNoAccess)
		}
		d.markChecked(org, ref)
		return foundFrom(r, false), nil
	}
	// Nothing goes to a registry inside a range an app's network pins
	// (sendguard.go), the logins least of all.
	if err := d.registryOK(ctx, ref); err != nil {
		return imageFound{}, fmt.Errorf("pull image %s: %w", ref, err)
	}
	switch {
	case served != "":
		// The node's own login is read only if the control plane's fails,
		// so a broken auth file does not stop a pull that needs none; and
		// only for the box's own pulls.
		// A pull given up (pull.go) is not tried again: the registry is the
		// same, and so would be the wait.
		if err = d.pull(ctx, ref, served); err != nil && ctx.Err() == nil && own && !givenUp(err) {
			if fileAuth, ferr := registryAuth(d.AuthFile, ref); ferr == nil && fileAuth != served && d.pull(ctx, ref, fileAuth) == nil {
				err = nil
			}
		}
	case own:
		fileAuth, ferr := registryAuth(d.AuthFile, ref)
		if ferr != nil {
			return imageFound{}, fmt.Errorf("pull image %s: %w", ref, ferr)
		}
		err = d.pull(ctx, ref, fileAuth)
	default:
		err = d.pull(ctx, ref, "")
	}
	if err != nil {
		return imageFound{}, fmt.Errorf("pull image %s: %w", ref, err)
	}
	if !own {
		d.markChecked(org, ref)
	}
	r, err = d.cli.ImageInspect(ctx, ref)
	if err != nil {
		return imageFound{}, fmt.Errorf("inspect image %s: %w", ref, err)
	}
	return foundFrom(r, true), nil
}

// noteOwn records the control plane's answer on whether org owns the
// node's login, for a pull while it cannot answer.
func (d *Driver) noteOwn(org string, own bool) {
	if org == "" {
		return
	}
	d.accessMu.Lock()
	defer d.accessMu.Unlock()
	if d.ownOrgs == nil {
		d.ownOrgs = map[string]bool{}
	}
	d.ownOrgs[org] = own
}

func (d *Driver) knownOwn(org string) bool {
	d.accessMu.Lock()
	defer d.accessMu.Unlock()
	return d.ownOrgs[org]
}

func (d *Driver) markChecked(org, ref string) {
	d.accessMu.Lock()
	defer d.accessMu.Unlock()
	if d.checked == nil {
		d.checked = map[string]bool{}
	}
	d.checked[org+"\x00"+ref] = true
}

func (d *Driver) wasChecked(org, ref string) bool {
	d.accessMu.Lock()
	defer d.accessMu.Unlock()
	return d.checked[org+"\x00"+ref]
}

// create creates and starts c, mounting its files directory (if it has
// files) read-only, and returns its id (also when only the start failed).
// startPeriod is its Docker health check's start period (0: none; only a
// roll's new container gets one). Its env goes to Docker and nowhere else.
func (d *Driver) create(ctx context.Context, c model.Container, dirs map[string]string, files fileSet, startPeriod time.Duration) (string, error) {
	labels := withLabels(c.Labels, d.Selector)
	if h := wantHash(c); h != "" {
		labels[resolve.LabelConfigHash] = h
	}
	withOwnLabels(labels)
	cfg := &container.Config{
		Image: c.Image, Cmd: c.Cmd, Env: envList(c.Env), Labels: labels,
		Healthcheck: healthConfig(c.Health, startPeriod), ExposedPorts: network.PortSet{},
	}
	hc := &container.HostConfig{
		RestartPolicy: container.RestartPolicy{Name: container.RestartPolicyUnlessStopped},
		PortBindings:  network.PortMap{},
		Resources:     container.Resources{Memory: int64(c.MemoryMB) << 20, NanoCPUs: int64(c.CPUs * 1e9)},
	}
	for _, p := range c.Ports {
		cp, ok := network.PortFrom(uint16(p.ContainerPort), network.TCP)
		if !ok || p.ContainerPort <= 0 || p.ContainerPort > 65535 || p.HostPort < 0 || p.HostPort > 65535 {
			return "", fmt.Errorf("invalid port binding %d->%d", p.HostPort, p.ContainerPort)
		}
		b := network.PortBinding{HostPort: strconv.Itoa(p.HostPort)}
		if p.HostIP != "" {
			ip, err := netip.ParseAddr(p.HostIP)
			if err != nil {
				return "", fmt.Errorf("port %d: host ip %q: %w", p.HostPort, p.HostIP, err)
			}
			b.HostIP = ip
		}
		cfg.ExposedPorts[cp] = struct{}{}
		hc.PortBindings[cp] = append(hc.PortBindings[cp], b)
	}
	for _, m := range c.Mounts {
		if m.HostPath != "" { // allowlisted and read-only (checkMounts)
			hc.Mounts = append(hc.Mounts, mount.Mount{Type: mount.TypeBind, Source: m.HostPath, Target: m.ContainerPath, ReadOnly: true})
			if gid, ok := fileGroup(m.HostPath); ok {
				hc.GroupAdd = append(hc.GroupAdd, strconv.Itoa(gid))
			}
			continue
		}
		src, err := d.volumeSource(m.Volume, dirs[m.Volume])
		if err != nil {
			return "", err
		}
		hc.Mounts = append(hc.Mounts, mount.Mount{Type: mount.TypeBind, Source: src, Target: m.ContainerPath, ReadOnly: m.ReadOnly})
	}
	if c.Log != nil {
		hc.LogConfig = container.LogConfig{Type: c.Log.Driver, Config: maps.Clone(c.Log.Opts)}
	}
	if files.dir != "" {
		hc.Mounts = append(hc.Mounts, mount.Mount{Type: mount.TypeBind, Source: files.dir, Target: files.mountAt, ReadOnly: true})
	}
	hc.Sysctls = d.sysctlsHere(c.Sysctls) // checkNamespaces: allowedSysctls alone
	if c.CapDropAll {
		hc.CapDrop = []string{"ALL"}
	}
	var nc *network.NetworkingConfig
	if c.NetworkOf != "" {
		// checkNamespaces: no network, port or address of its own. Docker
		// keeps the holder's id.
		hc.NetworkMode = container.NetworkMode("container:" + c.NetworkOf)
	} else if len(c.Networks) > 0 {
		hc.NetworkMode = container.NetworkMode(c.Networks[0])
		nc = &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{}}
		for _, n := range c.Networks {
			es, err := endpointSettings(c, n)
			if err != nil {
				return "", err
			}
			nc.EndpointsConfig[n] = es
		}
	}
	r, err := d.cli.ContainerCreate(ctx, client.ContainerCreateOptions{Name: c.Name, Config: cfg, HostConfig: hc, NetworkingConfig: nc})
	if err != nil {
		if v := d.cli.ClientVersion(); len(c.Networks) > 1 && versions.LessThan(v, "1.44") {
			return "", fmt.Errorf("create: Docker before 25 (API 1.44) cannot create a container on more than one network, "+
				"and this one speaks API %s: %w", v, err)
		}
		return "", fmt.Errorf("create: %w", err)
	}
	d.noteCreated(r.ID)
	if _, err := d.cli.ContainerStart(ctx, r.ID, client.ContainerStartOptions{}); err != nil {
		return r.ID, fmt.Errorf("start: %w", err)
	}
	return r.ID, nil
}

// endpointSettings is how c joins network n: answering to c's aliases, at
// its pinned address there if it has one.
func endpointSettings(c model.Container, n string) (*network.EndpointSettings, error) {
	es := &network.EndpointSettings{Aliases: slices.Clone(c.Aliases)}
	if n == c.GatewayNetwork {
		// Its default route stays there whatever else it joins (Docker
		// 28 and later; an older engine ignores it).
		es.GwPriority = 1
	}
	if addr, ok := c.IPv4[n]; ok {
		ip, err := netip.ParseAddr(addr)
		if err != nil {
			return nil, fmt.Errorf("network %s: address %q: %w", n, addr, err)
		}
		es.IPAMConfig = &network.EndpointIPAMConfig{IPv4Address: ip}
	}
	return es, nil
}

// syncNetworks puts the kept container ex on exactly c's networks, live,
// without restarting it (networkDiff): it joins each network it lacks
// (endpointSettings), then leaves each managed network c no longer wants.
// A join Docker refuses because the container is on the network already
// (the listing was stale) counts as joined. Any other failed join fails
// the container; a failed leave is reported in an
// event and the container stays on that network (which is then not
// removed either). Leaving is never forced, and Docker's own networks and
// unmanaged ones are never left.
func (d *Driver) syncNetworks(ctx context.Context, c model.Container, ex container.Summary, managedNets map[string]bool, event func(string, ...any)) error {
	if c.NetworkOf != "" {
		return nil // its networks are its holder's
	}
	connect, disconnect := networkDiff(c, ex, managedNets)
	for _, n := range connect {
		es, err := endpointSettings(c, n)
		if err != nil {
			return &containerErr{c.Name, err}
		}
		if _, err := d.cli.NetworkConnect(ctx, n, client.NetworkConnectOptions{Container: ex.ID, EndpointConfig: es}); err != nil {
			if alreadyJoined(err) {
				// The listing was stale: it is on the network already.
				continue
			}
			return &containerErr{c.Name, fmt.Errorf("join network %s: %w", n, err)}
		}
		event("connected container %s to network %s", c.Name, n)
	}
	for _, n := range disconnect {
		if _, err := d.cli.NetworkDisconnect(ctx, n, client.NetworkDisconnectOptions{Container: ex.ID}); err != nil {
			event("container %s could not leave network %s: %v", c.Name, n, err)
			continue
		}
		event("disconnected container %s from network %s", c.Name, n)
	}
	return nil
}

// alreadyJoined reports whether err is Docker refusing a network connect
// because the container is on that network already ("endpoint with name
// ... already exists in network ...").
func alreadyJoined(err error) bool {
	return err != nil && strings.Contains(err.Error(), "already exists in network")
}

// healthStartPeriod is the StartPeriod given to a roll's new container's
// Docker health check: HealthWait when the negotiated API is 1.44 or
// newer (which knows StartInterval), else 0 (none).
func (d *Driver) healthStartPeriod() time.Duration {
	if v := d.cli.ClientVersion(); v != "" && versions.GreaterThanOrEqualTo(v, "1.44") {
		return d.healthWait()
	}
	return 0
}

// firstCheckWait is how long a roll's new container with health check h may
// take to get healthy: HealthWait, or on a Docker API older than 1.44
// (which knows no StartInterval, so the first check runs only after
// Interval) at least Interval+Timeout+5s (Docker's 30 s for each unset),
// so a long-interval check can still pass its first run.
func (d *Driver) firstCheckWait(h *model.Health) time.Duration {
	wait := d.healthWait()
	if d.healthStartPeriod() > 0 || healthConfig(h, 0) == nil {
		return wait
	}
	interval, timeout := h.Interval, h.Timeout
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return max(wait, interval+timeout+5*time.Second)
}

// maxFirstCheckWait is the longest a roll waits for its new container's
// first health check. A service whose first check would come later (a long
// interval on a Docker API older than 1.44) is replaced stop-first rather
// than holding the node's apply for that long.
const maxFirstCheckWait = 10 * time.Minute

// rollMode is rollMode(c) on this Docker: a service that would roll
// start-first is replaced stop-first when its new container's first health
// check could not come within maxFirstCheckWait (firstCheckWait).
func (d *Driver) rollMode(c model.Container) (startFirst bool, why string) {
	startFirst, why = rollMode(c)
	if startFirst && d.firstCheckWait(c.Health) > maxFirstCheckWait {
		return false, "health interval too long to roll on this Docker"
	}
	return startFirst, why
}

// healthWait is HealthWait, or DefaultHealthWait when unset.
func (d *Driver) healthWait() time.Duration {
	if d.HealthWait > 0 {
		return d.HealthWait
	}
	return DefaultHealthWait
}

// roll replaces the running managed container ex with c, start-first:
//
//  1. c starts as <name>-next-<suffix> with no aliases, so nothing is
//     sent to it before it is ready, at the pinned slots ex does not hold
//     (slotFor);
//  2. once it is healthy (waitHealthy) it is reconnected to each of its
//     networks, keeping its address there, answering to c's aliases and
//     <name> (rollAliases), so the name resolves to it from then on; it
//     must pass a fresh health check after that (waitFresh). An
//     Unaddressed c (nothing resolves its name) skips this step: it stays
//     on its networks as it started;
//  3. ex is renamed <name>-old-<suffix> and the new one takes <name>;
//  4. ex stops (stop_grace) and is removed, even if ctx is cancelled. It
//     keeps its aliases until it exits, and in-flight requests finish.
//
// At every failure the name is left on a running container: a new
// container that never gets healthy (or cannot be created) is removed and
// ex keeps serving; a failed rename is undone. The new container is
// removed forcibly before it rejoins with the aliases and with stop_grace
// after. Rollback steps run even when ctx is cancelled. Errors are
// containerErrs for c.
func (d *Driver) roll(ctx context.Context, c model.Container, ex container.Summary, dirs map[string]string, files fileSet, event func(string, ...any)) (err error) {
	_, why := rollMode(c)
	suffix := rollSuffix()
	n := nextContainer(c, ex, suffix)
	// The new container's files go to a directory of its own; ex's are
	// left as they are until ex is gone.
	var oldFiles fileSet
	oldOwn := false
	if files.dir != "" {
		if ms, err := d.createdMounts(ctx, ex.ID); err == nil {
			oldFiles, oldOwn = mountedDir(ms, files)
		} // else the next apply's sweepFiles removes it
	}
	files = files.rollDir(suffix)
	// dropped is set once the new container is gone (or never was): its
	// files directory then goes too.
	dropped := false
	defer func() {
		if err != nil && dropped && files.dir != "" {
			os.RemoveAll(files.dir)
		}
	}()
	oldName := c.Name + "-old-" + suffix
	grace := stopGrace(c)
	fail := func(format string, args ...any) error {
		return &containerErr{c.Name, fmt.Errorf(format, args...)}
	}
	undo := func(limit time.Duration) (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.WithoutCancel(ctx), limit)
	}
	// serving is set once the new container has rejoined a network with
	// c's aliases: from then on it may hold requests.
	serving := false
	// dropNext removes the new container, by id when known, else by its
	// name when that names a managed container of this roll: forcibly
	// while it has served nothing, with stop_grace once it may have.
	dropNext := func(id string) error {
		uctx, cancel := undo(grace + 30*time.Second)
		defer cancel()
		if id == "" {
			r, err := d.cli.ContainerInspect(uctx, n.Name, client.ContainerInspectOptions{})
			if cerrdefs.IsNotFound(err) {
				dropped = true
				return nil
			}
			if err != nil {
				return err
			}
			if r.Container.Config == nil || !isManaged(d.ownLabels(uctx, r.Container.ID, n.Name, r.Container.Image, r.Container.Config.Labels), d.Selector) ||
				r.Container.Config.Labels[resolve.LabelNextOf] != c.Name {
				return fmt.Errorf("container %s is not this update's", n.Name)
			}
			id = r.Container.ID
		}
		if serving {
			if err := d.remove(uctx, id, grace); err != nil {
				return err
			}
			dropped = true
			return nil
		}
		if _, err := d.removeContainer(uctx, id); err != nil && !cerrdefs.IsNotFound(err) {
			return err
		}
		dropped = true
		return nil
	}
	// kept describes the outcome of dropping the new container.
	kept := func(err error) string {
		if err != nil {
			return fmt.Sprintf("removing %s failed (%v); the running one is kept", n.Name, err)
		}
		return "removed it, the running one is kept"
	}

	// The new container is probed with c's HTTP check, if any, while it
	// has its temporary name.
	d.mu.Lock()
	if chk, ok := d.checks[c.Name]; ok {
		d.checks[n.Name] = chk
	}
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		delete(d.checks, n.Name)
		d.mu.Unlock()
	}()

	if files.dir != "" {
		if _, err := writeFiles(c, files); err != nil {
			dropped = true // there is no new container
			return fail("new container %s: %v", n.Name, err)
		}
	}
	id, err := d.create(ctx, n, dirs, files, d.healthStartPeriod())
	if err != nil {
		return fail("new container %s: %v; %s", n.Name, err, kept(dropNext(id)))
	}
	if err := d.waitHealthy(ctx, id, n.Name, d.firstCheckWait(c.Health)); err != nil {
		return fail("new container: %v; %s", err, kept(dropNext(id)))
	}

	if c.Unaddressed {
		// Nothing resolves its name or aliases: it keeps the networks it
		// started on (never left, even for a moment) and serves from now on.
		serving = true
	} else {
		// Healthy: it takes c's aliases and name by leaving and rejoining each
		// network (Docker cannot add an alias to a live endpoint). It has had
		// no inbound traffic, and it keeps the address it has on each network,
		// so connections it opened itself see the same local address again.
		r, err := d.cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
		if err != nil {
			return fail("new container %s: inspect: %v; %s", n.Name, err, kept(dropNext(id)))
		}
		had, had6 := map[string]netip.Addr{}, map[string]netip.Addr{}
		if ns := r.Container.NetworkSettings; ns != nil {
			for net, ep := range ns.Networks {
				if ep != nil && ep.IPAddress.IsValid() {
					had[net] = ep.IPAddress
				}
				if ep != nil && ep.GlobalIPv6Address.IsValid() {
					had6[net] = ep.GlobalIPv6Address
				}
			}
		}
		if d.beforeReconnect != nil {
			d.beforeReconnect(id)
		}
		aliases := rollAliases(c)
		for _, net := range n.Networks {
			ip, pinned := had[net], false
			if addr, ok := n.IPv4[net]; ok {
				p, err := netip.ParseAddr(addr)
				if err != nil {
					return fail("new container %s: network %s: address %q: %v; %s", n.Name, net, addr, err, kept(dropNext(id)))
				}
				ip, pinned = p, true
			}
			if _, err := d.cli.NetworkDisconnect(ctx, net, client.NetworkDisconnectOptions{Container: id}); err != nil {
				return fail("new container %s: leave network %s to take the aliases: %v; %s", n.Name, net, err, kept(dropNext(id)))
			}
			es := &network.EndpointSettings{Aliases: slices.Clone(aliases)}
			if ip.IsValid() || had6[net].IsValid() {
				// The IPv6 address too, where the network gave it one.
				es.IPAMConfig = &network.EndpointIPAMConfig{IPv4Address: ip, IPv6Address: had6[net]}
			}
			_, err := d.cli.NetworkConnect(ctx, net, client.NetworkConnectOptions{Container: id, EndpointConfig: es})
			if err != nil && ip.IsValid() && had6[net].IsValid() && cerrdefs.IsInvalidArgument(err) {
				// Docker takes an address only for a family with a configured
				// subnet: a refused IPv6 address does not drop the IPv4 one.
				es.IPAMConfig = &network.EndpointIPAMConfig{IPv4Address: ip}
				_, err = d.cli.NetworkConnect(ctx, net, client.NetworkConnectOptions{Container: id, EndpointConfig: es})
			}
			if err != nil && !pinned && es.IPAMConfig != nil && cerrdefs.IsInvalidArgument(err) {
				// On a network with no configured subnet at all, the container
				// rejoins unpinned.
				es.IPAMConfig = nil
				_, err = d.cli.NetworkConnect(ctx, net, client.NetworkConnectOptions{Container: id, EndpointConfig: es})
			}
			if err != nil {
				return fail("new container %s: rejoin network %s with the aliases: %v; %s", n.Name, net, err, kept(dropNext(id)))
			}
			serving = true
		}
		// It must be healthy again after rejoining, before the old one goes.
		if err := d.waitFresh(ctx, id, n.Name, c.Health); err != nil {
			return fail("new container after rejoining its networks: %v; %s", err, kept(dropNext(id)))
		}
	}

	if _, err := d.cli.ContainerRename(ctx, ex.ID, client.ContainerRenameOptions{NewName: oldName}); err != nil {
		return fail("rename the running container to %s: %v; new container %s", oldName, err, kept(dropNext(id)))
	}
	if _, err := d.cli.ContainerRename(ctx, id, client.ContainerRenameOptions{NewName: c.Name}); err != nil {
		uctx, cancel := undo(time.Minute)
		_, berr := d.cli.ContainerRename(uctx, ex.ID, client.ContainerRenameOptions{NewName: c.Name})
		cancel()
		if berr != nil {
			// Neither holds the name; both are kept running. The next apply
			// adopts the new container as c.Name if it is still ready
			// (recoverLeftovers: it holds the aliases, or, Unaddressed, is
			// healthy), and otherwise removes it and renames the old one
			// back, to roll again from it.
			return fail("rename %s to %s: %v; renaming the old container back failed too (%v): "+
				"%s and %s both run; the next apply gives the name to %s if it is ready, else back to %s",
				n.Name, c.Name, err, berr, oldName, n.Name, n.Name, oldName)
		}
		return fail("rename %s to %s: %v; renamed the old container back, new container %s", n.Name, c.Name, err, kept(dropNext(id)))
	}

	// The drain finishes even if the apply is cancelled (agent shutdown).
	uctx, cancel := undo(grace + 30*time.Second)
	err = d.remove(uctx, ex.ID, grace)
	cancel()
	if err != nil {
		return fail("rolled start-first, but the old container %s was not removed: %v", oldName, err)
	}
	event("rolled container %s start-first (%s)", c.Name, why)
	// The old container's files directory goes with it.
	if oldOwn && oldFiles.dir != files.dir {
		if err := os.RemoveAll(oldFiles.dir); err != nil {
			event("files directory %s of container %s was not removed: %v", oldFiles.dir, c.Name, err)
		}
	}
	return nil
}

// waitFresh requires, within HealthWait, a passing health result taken
// after the new container rejoined its networks. A Docker check is not
// waited for on Docker's schedule (once healthy, it runs only every
// Interval): its command (checkCommand) is run once by exec, each attempt
// bounded by the check's Timeout (30 s unset), retried at 1 s up to its
// Retries (3 unset); exit 0 passes. An HTTP check needs one successful
// probe by the container's address. Running alone is never enough
// (errNoCheck). Errors name the container and an exit code only: the
// command's output is never read.
func (d *Driver) waitFresh(ctx context.Context, id, name string, h *model.Health) error {
	deadline := time.Now().Add(d.healthWait())
	if hc := healthConfig(h, 0); hc != nil {
		cmd := checkCommand(hc.Test)
		if cmd == nil {
			return errNoCheck
		}
		timeout := h.Timeout
		if timeout <= 0 {
			timeout = 30 * time.Second
		}
		tries := h.Retries
		if tries <= 0 {
			tries = 3
		}
		last := "it did not run"
		for i := 0; i < tries; i++ {
			if i > 0 {
				select {
				case <-ctx.Done():
					return fmt.Errorf("health check in %s: %w", name, ctx.Err())
				case <-time.After(time.Second):
				}
			}
			left := time.Until(deadline)
			if left <= 0 {
				break
			}
			code, err := d.execCode(ctx, id, cmd, min(timeout, left))
			switch {
			case err != nil:
				last = err.Error()
			case code == 0:
				return nil
			default:
				last = fmt.Sprintf("exit code %d", code)
			}
		}
		return fmt.Errorf("health check in %s failed (%s)", name, last)
	}
	poll := d.PollEvery
	if poll <= 0 {
		poll = 500 * time.Millisecond
	}
	for {
		ok, state, err := d.probeOnce(ctx, id, name)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("not healthy after %v (%s)", d.healthWait(), state)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("not healthy (%s): %w", state, ctx.Err())
		case <-time.After(poll):
		}
	}
}

// probeOnce probes container id with the HTTP check registered under
// name, by its address on the check's network.
func (d *Driver) probeOnce(ctx context.Context, id, name string) (bool, string, error) {
	d.mu.Lock()
	chk, ok := d.checks[name]
	d.mu.Unlock()
	if !ok {
		return false, "", errNoCheck
	}
	r, err := d.cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
	if err != nil {
		return false, "", fmt.Errorf("inspect: %w", err)
	}
	if st := r.Container.State; st == nil || !st.Running {
		return false, "not running", nil
	}
	var ip netip.Addr
	if ns := r.Container.NetworkSettings; ns != nil && ns.Networks[chk.network] != nil {
		ip = ns.Networks[chk.network].IPAddress
	}
	h := d.probeContainer(ctx, chk, ip)
	return h == runtime.HealthOK, "health " + h, nil
}

// execCode runs cmd in container id, detached and with no stream
// attached, and returns its exit code once it ends (within timeout). Its
// output is never read; errors carry no Docker text, which could quote
// the command.
func (d *Driver) execCode(parent context.Context, id string, cmd []string, timeout time.Duration) (int, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	ex, err := d.cli.ExecCreate(ctx, id, client.ExecCreateOptions{Cmd: cmd})
	if err != nil {
		return 0, errors.New("the check could not be started")
	}
	if _, err := d.cli.ExecStart(ctx, ex.ID, client.ExecStartOptions{Detach: true}); err != nil {
		return 0, errors.New("the check could not be started")
	}
	for {
		st, err := d.cli.ExecInspect(ctx, ex.ID, client.ExecInspectOptions{})
		if err == nil && !st.Running {
			return st.ExitCode, nil
		}
		select {
		case <-ctx.Done():
			// Docker never ends an exec: the check's process is ended
			// here, or it would run on for each try.
			d.endExec(ex.ID, id, cmd)
			if parent.Err() != nil {
				return 0, errors.New("the check was cancelled")
			}
			return 0, fmt.Errorf("the check did not finish within %v", timeout)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// waitHealthy waits, up to wait, until container id runs and is
// healthy: Docker's health check, or else the HTTP check registered under
// checkName. Running alone is never healthy: a container with neither
// check fails at once (errNoCheck).
func (d *Driver) waitHealthy(ctx context.Context, id, checkName string, wait time.Duration) error {
	poll := d.PollEvery
	if poll <= 0 {
		poll = 500 * time.Millisecond
	}
	deadline := time.Now().Add(wait)
	for {
		ok, state, err := d.readyRef(ctx, id, checkName, true)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("not healthy after %v (%s)", wait, state)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("not healthy (%s): %w", state, ctx.Err())
		case <-time.After(poll):
		}
	}
}

// remove stops (gracefully, waiting up to grace before killing; 0 leaves
// the wait to Docker, 10 s) and removes a managed container by id.
func (d *Driver) remove(ctx context.Context, id string, grace time.Duration) error {
	var opts client.ContainerStopOptions
	if s := graceSeconds(grace); s > 0 {
		opts.Timeout = &s
	}
	if _, err := d.cli.ContainerStop(ctx, id, opts); err != nil && !cerrdefs.IsNotFound(err) {
		return fmt.Errorf("stop: %w", err)
	}
	if _, err := d.removeContainer(ctx, id); err != nil {
		if cerrdefs.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("remove: %w", err)
	}
	return nil
}

// removeContainer removes container id, killing it if it runs, with its
// anonymous volumes: those Docker made for the VOLUMEs of its image that
// nothing mounts by name (Docker's RemoveVolumes, docker rm -v). Otherwise
// each is left behind at every recreate, unlabelled, outside the data root
// and never cleaned. A named volume is never removed with a container, so
// SheerGlass's data and whatever is mounted by name stay. Every removal of
// a container goes through here (TestEveryRemovalTakesAnonymousVolumes).
func (d *Driver) removeContainer(ctx context.Context, id string) (client.ContainerRemoveResult, error) {
	return d.cli.ContainerRemove(ctx, id, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true})
}

// waitReady waits, up to HealthWait, until each dependency is running and,
// when it has a health check, healthy.
func (d *Driver) waitReady(ctx context.Context, name string, deps []string) error {
	if len(deps) == 0 {
		return nil
	}
	wait := d.healthWait()
	poll := d.PollEvery
	if poll <= 0 {
		poll = 500 * time.Millisecond
	}
	clk := d.clk()
	deadline := clk.Now().Add(wait)
	for _, dep := range deps {
		for {
			ok, state, err := d.ready(ctx, dep)
			if err != nil {
				return fmt.Errorf("dependency %s: %w", dep, err)
			}
			if ok {
				break
			}
			if clk.Now().After(deadline) {
				return fmt.Errorf("dependency %s not ready after %v (%s)", dep, wait, state)
			}
			t := clk.NewTimer(poll)
			select {
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			case <-t.C():
			}
		}
	}
	return nil
}

// ready reports whether container name is running and, if it has a health
// check, healthy; state describes it otherwise.
func (d *Driver) ready(ctx context.Context, name string) (bool, string, error) {
	return d.readyRef(ctx, name, name, false)
}

// errNoCheck is readyRef's error when a check is required and the
// container has none.
var errNoCheck = errors.New("no health check: running is not healthy")

// readyRef is ready for the container ref (a name or an id), probed with
// the HTTP check registered under checkName. With requireCheck, a
// container with neither check fails with errNoCheck instead of counting
// as ready once it runs.
func (d *Driver) readyRef(ctx context.Context, ref, checkName string, requireCheck bool) (bool, string, error) {
	r, err := d.cli.ContainerInspect(ctx, ref, client.ContainerInspectOptions{})
	if err != nil {
		return false, "", fmt.Errorf("inspect: %w", err)
	}
	st := r.Container.State
	if st == nil || !st.Running {
		return false, "not running", nil
	}
	if st.Health != nil && st.Health.Status != container.NoHealthcheck {
		return st.Health.Status == container.Healthy, "health " + string(st.Health.Status), nil
	}
	d.mu.Lock()
	chk, ok := d.checks[checkName]
	d.mu.Unlock()
	if ok {
		var ip netip.Addr
		if ns := r.Container.NetworkSettings; ns != nil && ns.Networks[chk.network] != nil {
			ip = ns.Networks[chk.network].IPAddress
		}
		h := d.probeContainer(ctx, chk, ip)
		return h == runtime.HealthOK, "health " + h, nil
	}
	if requireCheck {
		return false, "", errNoCheck
	}
	return true, "running", nil
}

// Running lists the managed containers with their state and health. Run
// containers are left out: Runs reports them.
func (d *Driver) Running(ctx context.Context) ([]runtime.Observed, error) {
	f := make(client.Filters).Add("label", resolve.LabelManaged+"=true")
	for k, v := range d.Selector {
		f.Add("label", k+"="+v)
	}
	list, err := d.listContainers(ctx, client.ContainerListOptions{All: true, Filters: f})
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	d.mu.Lock()
	checks := maps.Clone(d.checks)
	d.mu.Unlock()
	var (
		out  []runtime.Observed
		work []func() // each container's inspect and probe, run ObserveParallel at a time
	)
	for _, c := range list.Items {
		if !isManaged(c.Labels, d.Selector) || isRunContainer(c) {
			continue
		}
		out = append(out, runtime.Observed{
			Name: containerName(c), State: string(c.State),
			ConfigHash: c.Labels[resolve.LabelConfigHash], Labels: maps.Clone(c.Labels),
		})
		i := len(out) - 1
		if c.Health != nil { // from API 1.52 (Docker 29) on; else inspectState reads it
			out[i].Health = healthStatus(c.Health.Status)
		}
		chk, probed := checks[out[i].Name]
		probed = probed && c.State == container.StateRunning
		var ip netip.Addr
		if ns := c.NetworkSettings; probed && ns != nil && ns.Networks[chk.network] != nil {
			ip = ns.Networks[chk.network].IPAddress
		}
		// Stopped containers too: their exit code, finish time and restart
		// count are what the control plane alerts on.
		id := c.ID
		work = append(work, func() {
			d.inspectState(ctx, id, &out[i])
			// The agent's own HTTP check is for a container without
			// Docker's, which is known only now.
			if out[i].Health == "" && probed {
				out[i].Health = d.probeContainer(ctx, chk, ip)
			}
		})
	}
	// One hung service or a slow engine no longer holds up every other
	// container's inspect and probe.
	each(len(work), ObserveParallel, func(i int) { work[i]() })
	// A ctx that ended during the inspects and probes leaves some states
	// unread (zero restart counts and exit codes) and some probes judged
	// unhealthy for want of time: nothing of it is reported, the caller
	// says it could not tell instead.
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("observe containers: %w", err)
	}
	return out, nil
}

// ObserveParallel is how many inspects and health probes Running makes at
// once.
const ObserveParallel = 8

// healthStatus is s as a report carries it: "" without a health check.
func healthStatus(s container.HealthStatus) string {
	if s == container.NoHealthcheck {
		return ""
	}
	return string(s)
}

// inspectState fills o's StartedAt (when container id runs), RestartCount,
// ExitCode and FinishedAt from inspect, and, when the listing had none, the
// Health of one listed running: Docker calls every paused or stopped
// container with a check unhealthy, which says nothing of the service. What
// cannot be told (gone since the listing, an engine error, or a time Docker
// leaves unset) stays as it is; it never fails the listing. Only the state
// is read: nothing of the container's config (its env) is kept, nor any
// output of its health check.
func (d *Driver) inspectState(ctx context.Context, id string, o *runtime.Observed) {
	r, err := d.cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
	if err != nil {
		return
	}
	o.RestartCount = r.Container.RestartCount
	st := r.Container.State
	if st == nil {
		return
	}
	if o.Health == "" && o.State == string(container.StateRunning) && st.Health != nil {
		o.Health = healthStatus(st.Health.Status)
	}
	o.ExitCode = st.ExitCode
	o.FinishedAt = engineTime(st.FinishedAt)
	if st.Running {
		o.StartedAt = engineTime(st.StartedAt)
	}
}

// engineTime parses an engine timestamp; zero when it does not parse or is
// Docker's unset time (year 1).
func engineTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Year() <= 1 {
		return time.Time{}
	}
	return t
}

// observe fills rep.Containers with what runs now and ties err to the
// container it concerns.
func (d *Driver) observe(ctx context.Context, rep *runtime.Report, err error) {
	obs, lerr := d.Running(ctx)
	if lerr == nil {
		rep.Containers = obs
	}
	// A held app's containers say why, the one that runs on too.
	for _, name := range slices.Sorted(maps.Keys(rep.Held)) {
		i := slices.IndexFunc(rep.Containers, func(o runtime.Observed) bool { return o.Name == name })
		if i < 0 {
			rep.Containers = append(rep.Containers, runtime.Observed{Name: name, Error: rep.Held[name]})
		} else if rep.Containers[i].Error == "" {
			rep.Containers[i].Error = rep.Held[name]
		}
	}
	var ce *containerErr
	if !errors.As(err, &ce) {
		return
	}
	for i := range rep.Containers {
		if rep.Containers[i].Name == ce.name {
			rep.Containers[i].Error = ce.err.Error()
			return
		}
	}
	rep.Containers = append(rep.Containers, runtime.Observed{Name: ce.name, Error: ce.err.Error()})
}

// Exec runs cmd in a managed container and copies its stdout to stdout.
// Stderr is discarded: it may echo env values.
func (d *Driver) Exec(ctx context.Context, name string, cmd []string, stdout io.Writer) error {
	return d.exec(ctx, name, cmd, nil, stdout)
}

// ExecInput is Exec with stdin copied to cmd's standard input, which is
// closed when stdin ends. It returns when cmd exits or ctx ends, even if
// stdin is still being read.
func (d *Driver) ExecInput(ctx context.Context, name string, cmd []string, stdin io.Reader, stdout io.Writer) error {
	if stdin == nil {
		return errors.New("exec: no input")
	}
	return d.exec(ctx, name, cmd, stdin, stdout)
}

func (d *Driver) exec(ctx context.Context, name string, cmd []string, stdin io.Reader, stdout io.Writer) error {
	if len(cmd) == 0 {
		return errors.New("exec: empty command")
	}
	r, err := d.cli.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
	if err != nil {
		return fmt.Errorf("exec in %s: %w", name, err)
	}
	if r.Container.Config == nil || !isManaged(d.ownLabels(ctx, r.Container.ID, strings.TrimPrefix(r.Container.Name, "/"), r.Container.Image,
		r.Container.Config.Labels), d.Selector) {
		return fmt.Errorf("exec in %s: container is not managed by SheerGlass", name)
	}
	return d.run(ctx, r.Container.ID, name, cmd, nil, stdin, stdout)
}

// ExportFrom runs an allowed read-only command (readonly.CheckCommand)
// in a running container SheerGlass does not manage; see
// runtime.Runtime.ExportFrom. The source is refused when its name (asked
// for or actual) starts with "sg-", when it carries the managed label
// (whatever its value or the selector) or when it is not running; it is
// never started, stopped or changed. Stderr is discarded.
func (d *Driver) ExportFrom(ctx context.Context, name string, cmd []string, stdout io.Writer) error {
	if err := readonly.CheckSource(name); err != nil {
		return fmt.Errorf("export from %s: %w", name, err)
	}
	if err := readonly.CheckCommand(cmd); err != nil {
		return fmt.Errorf("export from %s: %w", name, err)
	}
	r, err := d.cli.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
	if err != nil {
		return fmt.Errorf("export from %s: %w", name, err)
	}
	c := r.Container
	if strings.HasPrefix(strings.TrimPrefix(c.Name, "/"), readonly.ManagedPrefix) {
		return fmt.Errorf("export from %s: container %s is managed by SheerGlass", name, strings.TrimPrefix(c.Name, "/"))
	}
	if c.Config == nil {
		return fmt.Errorf("export from %s: container has no config", name)
	}
	if _, ok := c.Config.Labels[resolve.LabelManaged]; ok {
		return fmt.Errorf("export from %s: container is managed by SheerGlass (label %s)", name, resolve.LabelManaged)
	}
	if c.State == nil || !c.State.Running || c.State.Paused {
		return fmt.Errorf("export from %s: container is not running (SheerGlass never starts or unpauses a source)", name)
	}
	return d.run(ctx, c.ID, name, cmd, []string{readonly.PGOptions}, nil, stdout)
}

// run runs cmd in container id (called name in errors) with env added,
// feeding stdin when set, copying stdout and discarding stderr (it may
// echo env values). Errors name the command and its exit code only.
func (d *Driver) run(ctx context.Context, id, name string, cmd, env []string, stdin io.Reader, stdout io.Writer) error {
	ex, err := d.cli.ExecCreate(ctx, id, client.ExecCreateOptions{Cmd: cmd, Env: env,
		AttachStdin: stdin != nil, AttachStdout: true, AttachStderr: true})
	if err != nil {
		return fmt.Errorf("exec in %s: %w", name, err)
	}
	att, err := d.cli.ExecAttach(ctx, ex.ID, client.ExecAttachOptions{})
	if err != nil {
		if ctx.Err() != nil {
			d.endExec(ex.ID, id, cmd) // it may have started all the same
		}
		return fmt.Errorf("exec in %s: %w", name, err)
	}
	done := make(chan struct{})
	defer close(done)
	go func() { // a cancelled ctx ends the stream
		select {
		case <-ctx.Done():
			att.Close()
		case <-done:
		}
	}()
	if stdin != nil {
		go func() {
			_, _ = io.Copy(att.Conn, stdin)
			_ = att.CloseWrite()
		}()
	}
	_, err = stdcopy.StdCopy(stdout, io.Discard, att.Reader)
	att.Close()
	if ctx.Err() != nil {
		d.endExec(ex.ID, id, cmd)
		return fmt.Errorf("exec in %s: %w", name, ctx.Err())
	}
	if err != nil {
		return fmt.Errorf("exec in %s: read output: %w", name, err)
	}
	st, err := d.cli.ExecInspect(ctx, ex.ID, client.ExecInspectOptions{})
	if err != nil {
		return fmt.Errorf("exec in %s: %w", name, err)
	}
	if st.ExitCode != 0 {
		prog := cmd[0]
		if prog == "timeout" && len(cmd) > 2 { // a bounded command: named by what it runs
			prog = cmd[2]
		}
		return fmt.Errorf("exec in %s: %s exited with code %d", name, prog, st.ExitCode)
	}
	return nil
}

// endExec ends the process of exec execID, cmd in container id, whose
// caller stopped waiting for it (its job ended, the agent stops): the engine
// never ends a command whose output nobody reads, so a dump would run on in
// its container until its own timeout. The process is asked to stop
// (endProcess, which checks it is the exec's). What can't be told or
// signalled is left to the command's own bound.
func (d *Driver) endExec(execID, id string, cmd []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := d.cli.ExecInspect(ctx, execID, client.ExecInspectOptions{})
	if err != nil || !st.Running || st.PID <= 0 {
		return
	}
	end := d.endProcess
	if end == nil {
		end = endProcess
	}
	_ = end(st.PID, id, cmd)
}

// probeContainer runs an HTTP check against the container's IP.
func (d *Driver) probeContainer(ctx context.Context, chk httpCheck, ip netip.Addr) string {
	if !ip.IsValid() || chk.port <= 0 {
		return "unhealthy"
	}
	path := chk.path
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return probeHTTP(ctx, d.probe, "http://"+netip.AddrPortFrom(ip, uint16(chk.port)).String()+path)
}

// NetworkGateway returns the IPv4 gateway Docker gave the managed network
// name ("" when there is none: no such network, or one SheerGlass does not
// manage, whose gateway is never reported). It only inspects.
func (d *Driver) NetworkGateway(ctx context.Context, name string) (string, error) {
	n, err := d.cli.NetworkInspect(ctx, name, client.NetworkInspectOptions{})
	if cerrdefs.IsNotFound(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect network %s: %w", name, err)
	}
	if n.Network.Name != name || !isManaged(n.Network.Labels, d.Selector) {
		return "", nil
	}
	for _, c := range n.Network.IPAM.Config {
		if c.Gateway.Is4() {
			return c.Gateway.String(), nil
		}
	}
	return "", nil
}

// NetworkSubnets returns the subnets, IPv4 and IPv6, Docker gave the
// managed network name (none when there is no such network, or one
// SheerGlass does not manage). It only inspects; an engine that fails is
// an error of the driver's own words.
func (d *Driver) NetworkSubnets(ctx context.Context, name string) ([]string, error) {
	n, err := d.cli.NetworkInspect(ctx, name, client.NetworkInspectOptions{})
	if cerrdefs.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot inspect %s", name)
	}
	if n.Network.Name != name || !isManaged(n.Network.Labels, d.Selector) {
		return nil, nil
	}
	var out []string
	for _, c := range n.Network.IPAM.Config {
		if c.Subnet.IsValid() {
			out = append(out, c.Subnet.Masked().String())
		}
	}
	return out, nil
}

// EdgeAddress is container's IPv4 address on sg-edge, read from Docker:
// the verifier admits checks from it alone (agent.PeerAddrs). Only a
// container that is SheerGlass's (ownLabels, the Selector), running, named
// exactly container and joined to the managed sg-edge (by the network's
// id, not the name) has one; any other is an error wrapping
// runtime.ErrNoContainer. An engine that fails is an error of the
// driver's own words, never the engine's.
func (d *Driver) EdgeAddress(ctx context.Context, container string) (netip.Addr, error) {
	const edge = "sg-edge"
	none := fmt.Errorf("%s has no address on %s to answer from: %w", container, edge, runtime.ErrNoContainer)
	n, err := d.cli.NetworkInspect(ctx, edge, client.NetworkInspectOptions{})
	if cerrdefs.IsNotFound(err) {
		return netip.Addr{}, none
	}
	if err != nil {
		return netip.Addr{}, fmt.Errorf("cannot inspect %s", edge)
	}
	if n.Network.Name != edge || n.Network.ID == "" || !isManaged(n.Network.Labels, d.Selector) {
		return netip.Addr{}, none
	}
	r, err := d.cli.ContainerInspect(ctx, container, client.ContainerInspectOptions{})
	if cerrdefs.IsNotFound(err) {
		return netip.Addr{}, none
	}
	if err != nil {
		return netip.Addr{}, fmt.Errorf("cannot inspect %s", container)
	}
	c := r.Container
	if strings.TrimPrefix(c.Name, "/") != container || c.Config == nil ||
		!isManaged(d.ownLabels(ctx, c.ID, container, c.Image, c.Config.Labels), d.Selector) {
		return netip.Addr{}, none
	}
	if c.State == nil || !c.State.Running || c.NetworkSettings == nil {
		return netip.Addr{}, none
	}
	ep := c.NetworkSettings.Networks[edge]
	if ep == nil || ep.NetworkID != n.Network.ID || !ep.IPAddress.Is4() {
		return netip.Addr{}, none
	}
	return ep.IPAddress, nil
}
