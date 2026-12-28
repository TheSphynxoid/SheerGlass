// Package resolve turns an app's spec plus dashboard overrides, secrets and
// managed resources into what each machine must run, and builds the env view
// that shows every variable with its source (secrets masked).
package resolve

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/data"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Container is the resolved container; the type lives in model so data
// drivers and the runtime can share it.
type Container = model.Container

// SecretSource resolves secret values; secrets.Source (the vault bound to
// a scoped handle) satisfies it.
type SecretSource interface {
	Resolve(ctx context.Context, org, app, name string) (string, error)
}

// Input is everything the resolver needs for one deployment.
type Input struct {
	Org        string
	Deployment string
	App        *spec.App
	Images     map[string]string // service -> image (by digest); required for build services
	Overrides  []store.Override
	Nodes      []store.Node
	// Current are the ids of the nodes the app runs on now (its live
	// fragments); none for an app not yet deployed. While every service's
	// placement admits one of them, the app stays there, so a node that
	// joins later takes no app that already runs elsewhere.
	Current []string
	Sizes   map[string]config.Size
	// Names is the app's names table: every container, volume and
	// network name comes from it (recorded names are kept; new ones are
	// remembered as made, for the deploy to record). It is required: a
	// nil Names is an error, never a silent legacy form. A container whose
	// recorded name has a pending rename is named by its target and
	// carries its current name as PriorName (Table.Prior).
	Names *names.Table
	Vault SecretSource
	// DataDriver runs the app's managed resources (postgres).
	DataDriver data.Driver
	// Data is the app's data identity (store.App's DataOrg and DataName):
	// every volume's path is <Data.Org>/<Data.Name>/<resource>, and the
	// data driver takes it for its paths, role and database. It is never
	// the app's current organisation and name, which a rename or a move
	// changes. An app with a volume or a managed resource needs one.
	Data store.DataIdentity
	// PlatformEnv returns the env the platform injects into a service
	// placed on node (lowest precedence: the file and dashboard override
	// it); nil means none. Resource containers get none.
	PlatformEnv func(service string, node store.Node) map[string]string
}

// PlatformApp is the app label of SheerGlass's own containers (ingress,
// telemetry, backups); the spec's name rules cannot produce it.
const PlatformApp = "_platform"

// DefaultSize is used for services that name no size.
const DefaultSize = "small"

// DefaultNetwork is the network services join when they name none.
const DefaultNetwork = "default"

// Label keys set on every container and network SheerGlass creates.
const (
	LabelManaged    = "sheerglass.managed"
	LabelOrg        = "sheerglass.org"
	LabelApp        = "sheerglass.app"
	LabelService    = "sheerglass.service"
	LabelResource   = "sheerglass.resource"
	LabelNetwork    = "sheerglass.network"
	LabelDeployment = "sheerglass.deployment"
	LabelConfigHash = "sheerglass.config-hash"
	// LabelBuildVersion is not part of the config hash.
	LabelBuildVersion = "sheerglass.build-version"
	// LabelRun marks a throwaway run container with its run id; reconcile
	// never stops, recreates or removes a container carrying it.
	LabelRun = "sheerglass.run"
	// LabelRunDeadline is a run container's deadline, in unix seconds.
	LabelRunDeadline = "sheerglass.run.deadline"
)

// ContainerLabels are the sheerglass.* keys SheerGlass reads on a container
// it made. The runtime creates every container with each of them, empty
// where it has no value, so that a value an image carries never stands:
// Docker merges an image's labels into its containers'.
var ContainerLabels = []string{LabelManaged, LabelOrg, LabelApp, LabelService, LabelResource, LabelNetwork,
	LabelDeployment, LabelConfigHash, LabelBuildVersion, LabelRun, LabelRunDeadline, LabelNextOf}

// Env sources, lowest precedence first (resource and secret describe where a
// value came from, not a precedence level).
const (
	SourcePlatform  = "platform"
	SourceFile      = "file"
	SourceDashboard = "dashboard"
	SourceResource  = "resource"
	SourceSecret    = "secret"
	// SourceExpose is a value built from ${expose.url} or ${expose.host}:
	// the app's public address, which follows a domain override.
	SourceExpose = "expose"
)

var refRe = regexp.MustCompile(`\$\{(resources|secrets|expose)\.([^.}]+)(?:\.([^}]*))?\}`)

// DomainOverrideSuffix ends the override path of an exposed service's
// domain: "<service>.expose.domain".
const DomainOverrideSuffix = ".expose.domain"

// AllowOverrideSuffix ends the override path of who may reach an exposed
// service: "<service>.expose.allow", a JSON list (api's serviceaccess.go).
const AllowOverrideSuffix = ".expose.allow"

// envEntry is one resolved variable; value is the real (unmasked) value.
type envEntry struct {
	value                string
	source               string
	secret               bool
	overridden, conflict bool
}

type resolver struct {
	ctx     context.Context
	in      Input
	netRef  map[string]string                 // network name -> its name in the spec
	outputs map[string]map[string]data.Output // resource -> outputs
	svcNode map[string]store.Node             // service -> node
	resNode map[string]store.Node             // resource -> node
	cands   []store.Node                      // nodes place chooses among: the app's home alone, or every node
	resCont map[string][]string               // resource -> its container names
	ovr     map[string]map[string]string      // service -> NAME -> override value
	domOvr  map[string]string                 // service -> overridden domain
}

// Resolve returns each node's assignment (keyed by node id) and each service's
// env view (keyed by service name, secrets masked). Container.Env carries the
// real values, including secrets; nothing else does.
func Resolve(ctx context.Context, in Input) (map[string]*model.Assignment, map[string][]EnvVar, error) {
	if in.App == nil {
		return nil, nil, errors.New("resolve: no app")
	}
	r, err := newResolver(ctx, in)
	if err != nil {
		return nil, nil, err
	}
	as, env, err := r.run()
	if err != nil {
		return nil, nil, fmt.Errorf("resolve %s: %w", in.App.Name, err)
	}
	return as, env, nil
}

// newResolver checks in and returns its resolver.
func newResolver(ctx context.Context, in Input) (*resolver, error) {
	if in.Names == nil {
		return nil, fmt.Errorf("resolve %s: no names table", in.App.Name)
	}
	if in.Names.App() != in.App.Name {
		return nil, fmt.Errorf("resolve %s: the names table is %s's", in.App.Name, in.Names.App())
	}
	if in.Data.Org == "" || in.Data.Name == "" {
		for _, rn := range sortedKeys(in.App.Resources) {
			if r := in.App.Resources[rn]; r.Volume != nil || r.Postgres != "" {
				return nil, fmt.Errorf("resolve %s: resource %q: the app has no data identity", in.App.Name, rn)
			}
		}
	}
	return &resolver{
		ctx: ctx, in: in, netRef: map[string]string{},
		outputs: map[string]map[string]data.Output{},
		svcNode: map[string]store.Node{}, resNode: map[string]store.Node{},
		resCont: map[string][]string{},
	}, nil
}

func (r *resolver) run() (map[string]*model.Assignment, map[string][]EnvVar, error) {
	app := r.in.App
	if err := r.parseOverrides(); err != nil {
		return nil, nil, err
	}
	consumers, err := r.place()
	if err != nil {
		return nil, nil, err
	}

	as := map[string]*model.Assignment{}
	assignment := func(n store.Node) *model.Assignment {
		if as[n.ID] == nil {
			as[n.ID] = &model.Assignment{NodeID: n.ID}
		}
		return as[n.ID]
	}

	for _, rn := range sortedKeys(app.Resources) {
		if err := r.prepareResource(rn, assignment(r.resNode[rn]), consumers[rn]); err != nil {
			return nil, nil, err
		}
	}

	envs := map[string][]EnvVar{}
	for _, sn := range sortedKeys(app.Services) {
		c, env, err := r.service(sn)
		if err != nil {
			return nil, nil, fmt.Errorf("service %q: %w", sn, err)
		}
		a := assignment(r.svcNode[sn])
		a.Containers = append(a.Containers, c)
		envs[sn] = env
	}

	for _, a := range as {
		ordered, err := order(a.Containers)
		if err != nil {
			return nil, nil, err
		}
		a.Containers = ordered
		for i := range a.Containers {
			if a.Containers[i].Log == nil {
				a.Containers[i].Log = CappedLog()
			}
			if err := SetConfigHash(&a.Containers[i]); err != nil {
				return nil, nil, err
			}
		}
		a.Networks = r.networks(a.Containers)
		sort.Slice(a.Volumes, func(i, j int) bool { return a.Volumes[i].Name < a.Volumes[j].Name })
	}
	return as, envs, nil
}

// place decides every service's and resource's machine. It needs no secrets,
// so ServiceContainer uses it too.
func (r *resolver) place() (map[string][]string, error) {
	app := r.in.App
	r.cands = r.in.Nodes
	if home, ok := r.home(); ok {
		r.cands = []store.Node{home}
	}
	for _, sn := range sortedKeys(app.Services) {
		n, err := Place(app.Services[sn].Placement, r.cands)
		if err != nil {
			return nil, fmt.Errorf("service %q: %w", sn, err)
		}
		r.svcNode[sn] = n
	}
	if err := r.singleNode(); err != nil {
		return nil, err
	}
	// Resources run with their consumers; unconsumed ones with the services.
	consumers := r.consumers()
	for _, rn := range sortedKeys(app.Resources) {
		node, err := r.placeResource(rn, consumers[rn])
		if err != nil {
			return nil, err
		}
		r.resNode[rn] = node
	}
	if err := r.singleNode(); err != nil {
		return nil, err
	}
	return consumers, nil
}

// home is the resolver's home.
func (r *resolver) home() (store.Node, bool) {
	return home(r.in.App, r.in.Nodes, r.in.Current)
}

// ServiceNodes are the nodes a deploy of app would put its services on, of
// nodes, when it runs on the ones current names: as place chooses them.
func ServiceNodes(app *spec.App, nodes []store.Node, current []string) ([]store.Node, error) {
	if n, ok := home(app, nodes, current); ok {
		return []store.Node{n}, nil
	}
	var out []store.Node
	for _, sn := range sortedKeys(app.Services) {
		n, err := Place(app.Services[sn].Placement, nodes)
		if err != nil {
			return nil, fmt.Errorf("service %q: %w", sn, err)
		}
		if !slices.ContainsFunc(out, func(o store.Node) bool { return o.ID == n.ID }) {
			out = append(out, n)
		}
	}
	return out, nil
}

// home is the node of nodes that app runs on now (current), when it is still
// registered and every service's placement admits it. Without one, the app
// is placed as a first deploy is: the first candidate by name.
func home(app *spec.App, nodes []store.Node, current []string) (store.Node, bool) {
	for _, n := range nodes {
		if !slices.Contains(current, n.ID) {
			continue
		}
		fits := true
		// Whether it fits, held or not: an app on a node that awaits the
		// organisation's approval stays there, and its deploy is refused
		// with the hold (Place), never moved to another node.
		free := n
		free.KeyHold = ""
		for _, s := range app.Services {
			if _, err := Place(s.Placement, []store.Node{free}); err != nil {
				fits = false
				break
			}
		}
		if fits {
			return n, true
		}
	}
	return store.Node{}, false
}

// prepareResource adds one resource's volume or containers to a, and records
// its outputs and container names for services that reference it.
func (r *resolver) prepareResource(rn string, a *model.Assignment, users []string) error {
	app := r.in.App
	res := app.Resources[rn]
	switch {
	case res.Volume != nil:
		capBytes, err := ParseBytes(res.Volume.Size)
		if err != nil {
			return fmt.Errorf("resource %q: size: %w", rn, err)
		}
		a.Volumes = append(a.Volumes, model.VolumeSpec{
			Name: r.in.Names.Name(names.Volume, rn), Path: r.in.Data.Org + "/" + r.in.Data.Name + "/" + rn,
			Owner: res.Volume.Owner, CapBytes: capBytes,
		})
	case res.Postgres != "":
		if r.in.DataDriver == nil {
			return fmt.Errorf("resource %q: no data driver", rn)
		}
		cs, vols, err := r.in.DataDriver.Containers(r.ctx, r.in.Names, r.in.Data, r.in.Org, app.Name, rn, res)
		if err != nil {
			return fmt.Errorf("resource %q: %w", rn, err)
		}
		outs, err := r.in.DataDriver.Outputs(r.ctx, r.in.Names, r.in.Data, r.in.Org, app.Name, rn, res)
		if err != nil {
			return fmt.Errorf("resource %q: outputs: %w", rn, err)
		}
		r.outputs[rn] = outs
		nets := r.resourceNetworks(users)
		prior := r.in.Names.Prior(names.Container, rn)
		for _, c := range cs {
			if prior != "" && c.Name == r.in.Names.Name(names.Container, rn) {
				c.PriorName = prior
			}
			c.Labels = r.labels(c.Labels, LabelResource, rn)
			c.Update = model.UpdateStopFirst
			if len(c.Networks) == 0 {
				c.Networks = nets
			}
			if len(c.Aliases) == 0 {
				c.Aliases = []string{rn}
			}
			a.Containers = append(a.Containers, c)
			r.resCont[rn] = append(r.resCont[rn], c.Name)
		}
		a.Volumes = append(a.Volumes, vols...)
	}
	return nil
}

// ServiceSetup is one service's container with the networks and volumes it
// needs, on the machine it is placed on.
type ServiceSetup struct {
	NodeID    string
	Container model.Container
	Networks  []model.NetworkSpec
	Volumes   []model.VolumeSpec
}

// ServiceContainer resolves one service's container exactly as Resolve does,
// but fetches only that service's secrets and the resources it mounts or
// references, so another service's missing secret does not fail it.
func ServiceContainer(ctx context.Context, in Input, service string) (ServiceSetup, error) {
	if in.App == nil {
		return ServiceSetup{}, errors.New("resolve: no app")
	}
	if _, ok := in.App.Services[service]; !ok {
		return ServiceSetup{}, fmt.Errorf("resolve %s: unknown service %q", in.App.Name, service)
	}
	r, err := newResolver(ctx, in)
	if err != nil {
		return ServiceSetup{}, err
	}
	setup, err := r.serviceSetup(service)
	if err != nil {
		return ServiceSetup{}, fmt.Errorf("resolve %s: service %q: %w", in.App.Name, service, err)
	}
	return setup, nil
}

func (r *resolver) serviceSetup(sn string) (ServiceSetup, error) {
	if err := r.parseOverrides(); err != nil {
		return ServiceSetup{}, err
	}
	consumers, err := r.place()
	if err != nil {
		return ServiceSetup{}, err
	}
	var scratch model.Assignment
	var mounted []string
	for _, rn := range sortedKeys(r.in.App.Resources) {
		if slices.Contains(consumers[rn], sn) {
			if err := r.prepareResource(rn, &scratch, consumers[rn]); err != nil {
				return ServiceSetup{}, err
			}
		}
	}
	for _, rn := range r.in.App.Services[sn].Mounts {
		mounted = append(mounted, r.in.Names.Name(names.Volume, rn))
	}
	c, _, err := r.service(sn)
	if err != nil {
		return ServiceSetup{}, err
	}
	if c.Log == nil {
		c.Log = CappedLog()
	}
	if err := SetConfigHash(&c); err != nil {
		return ServiceSetup{}, err
	}
	setup := ServiceSetup{NodeID: r.svcNode[sn].ID, Container: c, Networks: r.networks([]model.Container{c})}
	for _, v := range scratch.Volumes {
		if slices.Contains(mounted, v.Name) {
			setup.Volumes = append(setup.Volumes, v)
		}
	}
	sort.Slice(setup.Volumes, func(i, j int) bool { return setup.Volumes[i].Name < setup.Volumes[j].Name })
	return setup, nil
}

// parseOverrides reads "<service>.env.<NAME>" overrides, and notes
// "<service>.expose.domain" ones for ${expose.*} (the caller has already
// applied them to the app: see api's effectiveApp). "<service>.expose.allow"
// ones are passed over: the caller applied them too, and they change no
// container.
func (r *resolver) parseOverrides() error {
	r.ovr = map[string]map[string]string{}
	r.domOvr = map[string]string{}
	for _, o := range r.in.Overrides {
		if sn, ok := strings.CutSuffix(o.Path, AllowOverrideSuffix); o.Err != nil && ok && sn != "" && !strings.Contains(sn, ".") {
			app := r.in.App.Name
			return fmt.Errorf("the stored access override of service %q can't be read, so who may reach it is not known: "+
				"set it again (`sheerglass access set %s %s ...`) or go back to the spec file's (`sheerglass access clear %s %s`)", sn, app, sn, app, sn)
		}
		if o.Err != nil {
			return fmt.Errorf("the stored override %q can't be read: set it again, or remove it with a reset", o.Path)
		}
		if sn, ok := strings.CutSuffix(o.Path, DomainOverrideSuffix); ok && sn != "" && !strings.Contains(sn, ".") {
			if s, ok := r.in.App.Services[sn]; !ok || s.Expose == nil {
				return fmt.Errorf("override %q: service %q has no expose in the spec", o.Path, sn)
			}
			r.domOvr[sn] = o.Value
			continue
		}
		// Who may reach a service is the ingress's: the caller has applied it
		// to the app (api's effectiveApp), and no container takes it.
		if sn, ok := strings.CutSuffix(o.Path, AllowOverrideSuffix); ok && sn != "" && !strings.Contains(sn, ".") {
			if s, ok := r.in.App.Services[sn]; !ok || s.Expose == nil {
				return fmt.Errorf("override %q: service %q has no expose in the spec", o.Path, sn)
			}
			continue
		}
		sn, name, ok := strings.Cut(o.Path, ".env.")
		if !ok || sn == "" || name == "" || strings.Contains(sn, ".") {
			return fmt.Errorf("override %q: path must be <service>.env.<NAME>", o.Path)
		}
		s, ok := r.in.App.Services[sn]
		if !ok {
			return fmt.Errorf("override %q: unknown service %q", o.Path, sn)
		}
		if slices.Contains(s.Secrets, name) {
			return fmt.Errorf("override %q: %s is a secret; set it with `sheerglass secret set`", o.Path, name)
		}
		if r.ovr[sn] == nil {
			r.ovr[sn] = map[string]string{}
		}
		r.ovr[sn][name] = o.Value
	}
	return nil
}

// consumers maps each resource to the services that mount or reference it
// (in file env or overrides), sorted.
func (r *resolver) consumers() map[string][]string {
	out := map[string][]string{}
	add := func(rn, sn string) {
		if !slices.Contains(out[rn], sn) {
			out[rn] = append(out[rn], sn)
		}
	}
	for _, sn := range sortedKeys(r.in.App.Services) {
		s := r.in.App.Services[sn]
		for _, rn := range s.Mounts {
			add(rn, sn)
		}
		for _, v := range slices.Concat(slices.Collect(maps.Values(s.Env)), slices.Collect(maps.Values(r.ovr[sn]))) {
			for _, m := range refRe.FindAllStringSubmatch(v, -1) {
				if m[1] == "resources" {
					add(m[2], sn)
				}
			}
		}
	}
	for rn := range out {
		sort.Strings(out[rn])
	}
	return out
}

// exposedHosts lists the effective host of each exposed service (its
// domain override, else the spec's), by service name.
func (r *resolver) exposedHosts() []string {
	var out []string
	for _, sn := range sortedKeys(r.in.App.Services) {
		e := r.in.App.Services[sn].Expose
		if e == nil {
			continue
		}
		host := e.Domain
		if d, ok := r.domOvr[sn]; ok {
			host = d
		}
		if host != "" {
			out = append(out, host)
		}
	}
	return out
}

// singleNode checks that every placed service and resource is on one machine:
// each machine has its own Docker networks, so parts on different machines
// cannot reach each other. The error names the first two parts that differ.
func (r *resolver) singleNode() error {
	type part struct {
		desc string
		node store.Node
	}
	var parts []part
	for _, sn := range sortedKeys(r.svcNode) {
		parts = append(parts, part{fmt.Sprintf("service %q", sn), r.svcNode[sn]})
	}
	for _, rn := range sortedKeys(r.resNode) {
		parts = append(parts, part{fmt.Sprintf("resource %q", rn), r.resNode[rn]})
	}
	for _, p := range parts[min(1, len(parts)):] {
		if p.node.ID != parts[0].node.ID {
			return fmt.Errorf("%s is on %s but %s is on %s; an app runs on one machine in this release",
				parts[0].desc, parts[0].node.Name, p.desc, p.node.Name)
		}
	}
	return nil
}

func (r *resolver) placeResource(rn string, users []string) (store.Node, error) {
	if len(users) == 0 {
		if svcs := sortedKeys(r.svcNode); len(svcs) > 0 {
			return r.svcNode[svcs[0]], nil
		}
		n, err := Place(spec.Placement{}, r.cands)
		if err != nil {
			return store.Node{}, fmt.Errorf("resource %q: %w", rn, err)
		}
		return n, nil
	}
	n := r.svcNode[users[0]]
	for _, sn := range users[1:] {
		if r.svcNode[sn].ID != n.ID {
			return store.Node{}, fmt.Errorf("resource %q is used by %q on %s and %q on %s; a resource and its users must share a machine",
				rn, users[0], n.Name, sn, r.svcNode[sn].Name)
		}
	}
	return n, nil
}

func (r *resolver) networkOf(sn string) string {
	n := r.in.App.Services[sn].Network
	if n == "" {
		n = DefaultNetwork
	}
	return r.network(n)
}

// network is the name of the app's network ref, noted for networks.
func (r *resolver) network(ref string) string {
	full := r.in.Names.Name(names.Network, ref)
	r.netRef[full] = ref
	return full
}

// resourceNetworks is the union of its consumers' networks (default if none).
func (r *resolver) resourceNetworks(users []string) []string {
	var nets []string
	for _, sn := range users {
		if n := r.networkOf(sn); !slices.Contains(nets, n) {
			nets = append(nets, n)
		}
	}
	if len(nets) == 0 {
		nets = []string{r.network(DefaultNetwork)}
	}
	sort.Strings(nets)
	return nets
}

// labels returns base plus the managed labels and the kind label (service or
// resource). base is not modified.
func (r *resolver) labels(base map[string]string, kindKey, kindVal string) map[string]string {
	l := maps.Clone(base)
	if l == nil {
		l = map[string]string{}
	}
	l[LabelManaged] = "true"
	l[LabelOrg] = r.in.Org
	l[LabelApp] = r.in.App.Name
	l[LabelDeployment] = r.in.Deployment
	l[kindKey] = kindVal
	return l
}

func (r *resolver) service(sn string) (model.Container, []EnvVar, error) {
	s := r.in.App.Services[sn]
	node := r.svcNode[sn]

	image := s.Image
	if img, ok := r.in.Images[sn]; ok && img != "" {
		image = img
	} else if s.Build != nil {
		return model.Container{}, nil, fmt.Errorf("no built image for service %q", sn)
	}

	size := s.Size
	if size == "" {
		size = DefaultSize
	}
	lim, ok := r.in.Sizes[size]
	if !ok {
		return model.Container{}, nil, fmt.Errorf("unknown size %q", size)
	}
	if l := s.Limits; l != nil {
		if l.CPUs > 0 {
			lim.CPUs = l.CPUs
		}
		if l.MemoryMB > 0 {
			lim.MemoryMB = l.MemoryMB
		}
	}

	entries, deps, err := r.env(sn, s)
	if err != nil {
		return model.Container{}, nil, err
	}
	for _, d := range s.DependsOn {
		if r.svcNode[d].ID != node.ID {
			return model.Container{}, nil, fmt.Errorf("depends on %q, which is on another machine", d)
		}
		deps = append(deps, r.in.Names.Name(names.Container, d))
	}
	for _, rn := range s.Mounts {
		if r.resNode[rn].ID != node.ID {
			return model.Container{}, nil, fmt.Errorf("mounts %q, which is on another machine", rn)
		}
	}
	sort.Strings(deps)
	deps = slices.Compact(deps)

	c := model.Container{
		Name:      r.in.Names.Name(names.Container, sn),
		PriorName: r.in.Names.Prior(names.Container, sn),
		Image:     image,
		Env:       map[string]string{},
		Networks:  []string{r.networkOf(sn)},
		Aliases:   []string{sn},
		Labels:    r.labels(nil, LabelService, sn),
		CPUs:      lim.CPUs,
		MemoryMB:  lim.MemoryMB,
		DependsOn: deps,
	}
	for _, p := range sortedKeys(s.Mounts) {
		c.Mounts = append(c.Mounts, model.Mount{Volume: r.in.Names.Name(names.Volume, s.Mounts[p]), ContainerPath: p})
	}
	c.Update = s.Update
	if s.StopGrace != "" {
		if c.StopGrace, err = time.ParseDuration(s.StopGrace); err != nil {
			return model.Container{}, nil, fmt.Errorf("stop_grace: %w", err)
		}
	}
	if c.Health, err = health(s); err != nil {
		return model.Container{}, nil, err
	}

	var view []EnvVar
	for _, k := range sortedKeys(entries) {
		e := entries[k]
		if err := nodeTakes(k, e); err != nil {
			return model.Container{}, nil, err
		}
		c.Env[k] = e.value
		if e.secret {
			c.SecretEnv = append(c.SecretEnv, k)
		}
		view = append(view, e.view(k))
	}
	return c, view, nil
}

// nodeTakes refuses the variable k, e as resolved, when a node would refuse
// it, and with it its whole assignment, every organisation's apps there
// included: a name it can't set, a value holding a NUL byte, or one longer
// than a process's environment takes (which also seals past what a node
// opens). The spec's own values are refused by spec.Validate; this catches
// what a secret, an override, a resource or the platform gives. It names the
// variable and where its value comes from, never the value.
func nodeTakes(k string, e envEntry) error {
	from := map[string]string{
		SourceSecret: "a secret", SourceDashboard: "a dashboard override", SourceResource: "a resource's output",
		SourcePlatform: "the platform", SourceExpose: "the app's domain", SourceFile: "the spec file",
	}[e.source]
	if from == "" {
		from = "its source"
	}
	switch {
	case k == "" || strings.ContainsAny(k, "=\x00"):
		return fmt.Errorf("env name %q can't be set in a container's environment", k)
	case strings.IndexByte(e.value, 0) >= 0:
		return fmt.Errorf("env %s: its value, from %s, holds a NUL byte, which no container's environment can carry: set it again without one", k, from)
	case spec.EnvTooLong(k, e.value):
		return fmt.Errorf("env %s: its value, from %s, is longer than one variable of a process's environment may be (%d bytes with its name)", k, from, spec.MaxEnvEntry)
	}
	return nil
}

// env resolves a service's variables: platform < file < dashboard override,
// then the secrets it lists. It also returns the resource containers the
// service references, which it must start after.
func (r *resolver) env(sn string, s spec.Service) (map[string]envEntry, []string, error) {
	out := map[string]envEntry{}
	var deps []string
	if r.in.PlatformEnv != nil {
		for k, v := range r.in.PlatformEnv(sn, r.svcNode[sn]) {
			out[k] = envEntry{value: v, source: SourcePlatform}
		}
	}
	set := func(k, raw, source string) error {
		e, used, err := r.interpolate(s, k, raw)
		if err != nil {
			return err
		}
		if e.source == "" {
			e.source = source
		}
		for _, rn := range used {
			if r.resNode[rn].ID != r.svcNode[sn].ID {
				return fmt.Errorf("env %s references %q, which is on another machine", k, rn)
			}
			deps = append(deps, r.resCont[rn]...)
		}
		out[k] = e
		return nil
	}
	for _, k := range sortedKeys(s.Env) {
		if err := set(k, s.Env[k], SourceFile); err != nil {
			return nil, nil, err
		}
	}
	for _, k := range sortedKeys(r.ovr[sn]) {
		ov := r.ovr[sn][k]
		if err := set(k, ov, SourceDashboard); err != nil {
			return nil, nil, err
		}
		e := out[k]
		e.source = SourceDashboard
		e.overridden = true
		if fv, ok := s.Env[k]; ok && fv != ov {
			e.conflict = true
		}
		out[k] = e
	}
	for _, name := range s.Secrets {
		v, err := r.secret(name)
		if err != nil {
			return nil, nil, err
		}
		out[name] = envEntry{value: v, source: SourceSecret, secret: true}
	}
	return out, deps, nil
}

func (r *resolver) secret(name string) (string, error) {
	if r.in.Vault == nil {
		return "", fmt.Errorf("secret %s: no secret source", name)
	}
	v, err := r.in.Vault.Resolve(r.ctx, r.in.Org, r.in.App.Name, name)
	if err != nil {
		return "", fmt.Errorf("secret %s: %w", name, err)
	}
	return v, nil
}

// interpolate expands ${resources.x.y}, ${secrets.X}, ${expose.url} and
// ${expose.host} in raw. The entry's source is "secret", "resource" or
// "expose" when a reference was expanded (in that order of precedence),
// else empty. Errors never contain values.
func (r *resolver) interpolate(s spec.Service, k, raw string) (envEntry, []string, error) {
	var e envEntry
	var used []string
	var err error
	val := refRe.ReplaceAllStringFunc(raw, func(ref string) string {
		if err != nil {
			return ""
		}
		m := refRe.FindStringSubmatch(ref)
		switch m[1] {
		case "secrets":
			if !slices.Contains(s.Secrets, m[2]) {
				err = fmt.Errorf("env %s references secret %q, which is not listed in secrets", k, m[2])
				return ""
			}
			v, serr := r.secret(m[2])
			if serr != nil {
				err = fmt.Errorf("env %s: %w", k, serr)
				return ""
			}
			e.source, e.secret = SourceSecret, true
			return v
		case "expose":
			if m[3] != "" || (m[2] != "url" && m[2] != "host") {
				err = fmt.Errorf("env %s: unknown reference %s; use ${expose.url} or ${expose.host}", k, ref)
				return ""
			}
			hosts := r.exposedHosts()
			if len(hosts) != 1 {
				err = fmt.Errorf("env %s references ${expose.%s}, which needs exactly one exposed service; the app has %d exposed services",
					k, m[2], len(hosts))
				return ""
			}
			if e.source == "" {
				e.source = SourceExpose
			}
			if m[2] == "url" {
				return "https://" + hosts[0]
			}
			return hosts[0]
		default:
			out, ok := r.outputs[m[2]][m[3]]
			if !ok {
				err = fmt.Errorf("env %s: resource %q has no output %q", k, m[2], m[3])
				return ""
			}
			if e.source == "" || e.source == SourceExpose {
				e.source = SourceResource
			}
			e.secret = e.secret || out.Secret
			if !slices.Contains(used, m[2]) {
				used = append(used, m[2])
			}
			return out.Value
		}
	})
	if err != nil {
		return envEntry{}, nil, err
	}
	e.value = val
	return e, used, nil
}

func health(s spec.Service) (*model.Health, error) {
	h := s.Health
	if h == nil {
		return nil, nil
	}
	out := &model.Health{Cmd: slices.Clone(h.Cmd), HTTPPath: h.Path, Retries: h.Retries}
	if h.Path != "" {
		out.Port = h.Port
		if out.Port == 0 && s.Expose != nil {
			out.Port = s.Expose.Port
		}
	}
	for _, d := range []struct {
		raw string
		dst *time.Duration
	}{{h.Interval, &out.Interval}, {h.Timeout, &out.Timeout}} {
		if d.raw == "" {
			continue
		}
		v, err := time.ParseDuration(d.raw)
		if err != nil {
			return nil, fmt.Errorf("health: %w", err)
		}
		*d.dst = v
	}
	return out, nil
}

// networks returns the network specs used by cs, sorted by name.
func (r *resolver) networks(cs []model.Container) []model.NetworkSpec {
	var names []string
	for _, c := range cs {
		for _, n := range c.Networks {
			if !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	sort.Strings(names)
	var out []model.NetworkSpec
	for _, full := range names {
		short := r.netRef[full]
		nw := r.in.App.Networks[short]
		out = append(out, model.NetworkSpec{
			Name: full, IPv4Subnet: nw.IPv4Subnet, IPv6Subnet: nw.IPv6Subnet,
			Labels: r.labels(nil, LabelNetwork, short),
		})
	}
	return out
}

// order sorts containers so dependencies come before dependents, ties by name.
func order(cs []model.Container) ([]model.Container, error) {
	byName := map[string]model.Container{}
	for _, c := range cs {
		byName[c.Name] = c
	}
	var out []model.Container
	done := map[string]bool{}
	for len(out) < len(cs) {
		var ready []string
		for n, c := range byName {
			if done[n] {
				continue
			}
			ok := true
			for _, d := range c.DependsOn {
				if _, local := byName[d]; local && !done[d] {
					ok = false
					break
				}
			}
			if ok {
				ready = append(ready, n)
			}
		}
		if len(ready) == 0 {
			return nil, errors.New("containers have a dependency cycle")
		}
		sort.Strings(ready)
		done[ready[0]] = true
		out = append(out, byName[ready[0]])
	}
	return out, nil
}

// CappedLog is the log config of every container Resolve builds: Docker's
// local driver with a size cap, so a node's log files stay bounded and past
// logs can be read from Docker. A fresh value each call. It is part of the
// config hash.
func CappedLog() *model.LogConfig {
	return &model.LogConfig{Driver: "local", Opts: map[string]string{"max-size": "10m", "max-file": "5"}}
}

// SetConfigHash hashes the container's resolved config, secret values
// included, and stores it in ConfigHash and the config-hash label. The
// deployment label is left out so an unchanged container survives redeploys,
// and so is the content of Reload files: the runtime rewrites those in place.
func SetConfigHash(c *model.Container) error {
	if len(c.Sealed) != 0 {
		// Sealed values are random; the hash is over plaintext, so it must be
		// set before sealing.
		return fmt.Errorf("container %s: config hash after sealing", c.Name)
	}
	h := *c
	h.ConfigHash = ""
	// Which values are secret, and whether they are sealed, describe how a
	// value travels, not what runs: neither changes the container.
	h.SecretEnv = nil
	h.Labels = maps.Clone(c.Labels)
	delete(h.Labels, LabelConfigHash)
	delete(h.Labels, LabelDeployment)
	delete(h.Labels, LabelBuildVersion)
	// The U1 fields describe how a container is replaced, not what runs.
	h.Update, h.StopGrace, h.BuildVersion, h.PriorHash, h.IPv4Alt, h.Unaddressed = "", 0, 0, "", nil, false
	// A pending rename changes no container, nor does the app's id the node
	// is told.
	h.PriorName, h.AppID = "", ""
	h.Files = slices.Clone(c.Files)
	for i := range h.Files {
		if h.Files[i].Reload {
			h.Files[i].Content = nil
		}
	}
	b, err := json.Marshal(h)
	if err != nil {
		return fmt.Errorf("container %s: hash: %w", c.Name, err)
	}
	sum := sha256.Sum256(b)
	c.ConfigHash = hex.EncodeToString(sum[:])
	if c.Labels == nil {
		c.Labels = map[string]string{}
	}
	c.Labels[LabelConfigHash] = c.ConfigHash
	return nil
}

var byteUnits = map[string]int64{
	"": 1, "B": 1,
	"KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12,
	"KIB": 1 << 10, "MIB": 1 << 20, "GIB": 1 << 30, "TIB": 1 << 40,
}

// ParseBytes reads volume sizes like "20GB" or "512MiB"; "" is 0 (grows).
func ParseBytes(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	i := strings.IndexFunc(s, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
	num, unit := s, ""
	if i >= 0 {
		num, unit = s[:i], strings.ToUpper(strings.TrimSpace(s[i:]))
	}
	mult, ok := byteUnits[unit]
	f, err := strconv.ParseFloat(num, 64)
	if !ok || err != nil || f <= 0 {
		return 0, fmt.Errorf("%q is not a size like 20GB", s)
	}
	return int64(f * float64(mult)), nil
}

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}
