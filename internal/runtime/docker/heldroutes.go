package docker

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"

	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// The routes to a held app stay as they are. Caddy's config covers every
// app on the node, and Caddy is the platform's: applied while an app is
// held, it would send that app's domains where the app's new spec says
// (another port, another service), where nothing listens yet. So the
// config Caddy is given keeps the routes Caddy has now for the held apps'
// containers (ingress.KeepRoutes), and changes every other.
//
// The platform itself may be held: Caddy's new image can't be had. Its
// running container is kept, and still given its config (a Reload file,
// read where it runs) and the networks of the apps it routes that exist,
// so the other apps' changes reach it; what needs Caddy's new container
// waits for it.

// heldHosts is the container names that are a held app's: those of cs
// held, their prior names, and those the node runs of a held app.
func heldHosts(cs []model.Container, managed map[string]container.Summary, hold heldApps, recorded func(string) (appIdentity, bool)) map[string]bool {
	out := map[string]bool{}
	for _, c := range cs {
		if _, ok := hold.why(c); ok {
			out[c.Name] = true
			if c.PriorName != "" {
				out[c.PriorName] = true
			}
		}
	}
	for name := range managed {
		if id, ok := recorded(name); ok && hold.has(id) {
			out[name] = true
		}
	}
	return out
}

// isPlatform reports whether c is the platform's (Caddy, cloudflared).
func isPlatform(c model.Container) bool { return c.Labels[resolve.LabelApp] == ingress.PlatformApp }

// keepHeldRoutes gives the Caddy config of cs, where it is, the held apps'
// live routes. A config that can't be read or merged is left as composed,
// and said.
func (d *Driver) keepHeldRoutes(ctx context.Context, cs []model.Container, managed map[string]container.Summary, files map[string]fileSet, hold heldApps, event func(string, ...any)) {
	if len(hold.apps) == 0 {
		return
	}
	hosts := heldHosts(cs, managed, hold, d.recordedApp)
	for i, c := range cs {
		at := slices.IndexFunc(c.Files, func(f model.File) bool { return f.Reload && f.Path == ingress.CaddyConfigPath })
		ex, ok := managed[c.Name]
		if at < 0 || !ok {
			continue
		}
		live, err := d.liveFile(ctx, ex, files[c.Name], c.Files[at].Path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		var kept []byte
		if err == nil {
			kept, err = ingress.KeepRoutes(c.Files[at].Content, live, func(h string) bool { return hosts[h] })
		}
		if err != nil {
			event("the routes of the held apps in container %s's config could not be kept: %v", c.Name, err)
			continue
		}
		c.Files = slices.Clone(c.Files)
		c.Files[at].Content = kept
		cs[i] = c
	}
}

// liveFile is the content of the file at p (a container path) of the files
// directory the existing container ex mounts.
func (d *Driver) liveFile(ctx context.Context, ex container.Summary, fset fileSet, p string) ([]byte, error) {
	ms, err := d.createdMounts(ctx, ex.ID)
	if err != nil {
		return nil, err
	}
	fset, ok := mountedDir(ms, fset)
	if !ok {
		return nil, fs.ErrNotExist
	}
	return os.ReadFile(filepath.Join(fset.dir, path.Base(p)))
}

// reloadOnly is c with its Reload files alone.
func reloadOnly(c model.Container) model.Container {
	c.Files = slices.DeleteFunc(slices.Clone(c.Files), func(f model.File) bool { return !f.Reload })
	return c
}

// keepsServing reports whether c, held, still takes its Reload files and
// the networks it joins: a platform container that runs (st.ex).
func keepsServing(c model.Container, st step) bool {
	return st.held && isPlatform(c) && st.ex != nil && st.ex.State == container.StateRunning
}

// isPlatformNet reports whether n is the platform's own network (sg-edge).
func isPlatformNet(n model.NetworkSpec) bool {
	return n.Labels[resolve.LabelApp] == ingress.PlatformApp
}

// platformOffRefused is cs with the platform's containers off each app
// network a plan refuses that is not there: one app's refused network
// holds back that app alone, never Caddy, which keeps the network the app
// has (and its routes there) or joins none.
func platformOffRefused(cs []model.Container, plans []netPlan, nets []network.Summary) []model.Container {
	gone := map[string]bool{}
	for _, p := range plans {
		if p.refused != nil && !isPlatformNet(p.spec) && !slices.ContainsFunc(nets, func(n network.Summary) bool { return n.Name == p.spec.Name }) {
			gone[p.spec.Name] = true
		}
	}
	if len(gone) == 0 {
		return cs
	}
	for i, c := range cs {
		if isPlatform(c) && slices.ContainsFunc(c.Networks, func(n string) bool { return gone[n] }) {
			c.Networks = slices.DeleteFunc(slices.Clone(c.Networks), func(n string) bool { return gone[n] })
			cs[i] = c
		}
	}
	return cs
}
