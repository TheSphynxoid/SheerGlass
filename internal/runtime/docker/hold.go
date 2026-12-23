package docker

import (
	"errors"
	"fmt"
	"slices"

	"github.com/moby/moby/api/types/container"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// An apply holds back an app it can't apply, and applies the others: one
// app's failure never keeps another's change, of its own organisation or
// another, off the node. An app is held back when a network its containers
// join pins a range the node refuses (planNetworksFor), or when the image
// of one of its containers can't be had (a pull that fails, or makes no
// progress: pull.go). A held app is left as it is, all of it: no container
// of it is created, changed, started or stopped, no network of it, or that
// its running containers are on, made or made again, and its health checks
// stay those it ran with. What the apply does to every container before it
// decides (a live rename to the name the assignment gives, a crash's
// leftovers recovered) is done to a held app's too: neither changes what
// runs. Caddy keeps its routes to it (heldroutes.go). Each of its containers is reported with why
// (runtime.Report.Held): the one that failed with its own reason, the others
// with heldSibling. An app that depends on a held one is held too.

// heldNetwork is the reason of a container held because a network it
// joins, to be made again, is kept for a held app that runs on it.
const heldNetwork = "not applied: its network %s is kept as it is, as an app held back runs on it"

// heldSibling is the reason of a held app's container that did not fail
// itself.
const heldSibling = "not applied: another container of its app could not be applied, so the app is left as it was"

// heldApps is the apps an apply holds back, by identity, with the reason
// of each container that failed.
type heldApps struct {
	apps map[appIdentity]bool
	own  map[string]string // container name -> its own reason
}

// add holds back c's app, c failing for reason.
func (h *heldApps) add(c model.Container, reason string) {
	if h.apps == nil {
		h.apps, h.own = map[appIdentity]bool{}, map[string]string{}
	}
	h.apps[identityOf(c)] = true
	if _, ok := h.own[c.Name]; !ok {
		h.own[c.Name] = reason
	}
}

// has reports whether the app id is held back.
func (h *heldApps) has(id appIdentity) bool { return h.apps[id] }

// why is c's reason when its app is held back.
func (h *heldApps) why(c model.Container) (string, bool) {
	if !h.apps[identityOf(c)] {
		return "", false
	}
	if r, ok := h.own[c.Name]; ok {
		return r, true
	}
	return heldSibling, true
}

// close holds back, too, the apps of cs (in dependency order) that depend
// on a held container.
func (h *heldApps) close(cs []model.Container) {
	held := map[string]bool{}
	for _, c := range cs {
		if _, ok := h.why(c); ok {
			held[c.Name] = true
			continue
		}
		if slices.ContainsFunc(c.DependsOn, func(dep string) bool { return held[dep] }) {
			h.add(c, heldSibling)
			held[c.Name] = true
		}
	}
}

// joins reports whether a held container of cs joins the network name.
func (h *heldApps) joins(cs []model.Container, name string) bool {
	for _, c := range cs {
		if _, ok := h.why(c); ok && slices.Contains(c.Networks, name) {
			return true
		}
	}
	return false
}

// reasons is why each held container of cs is held (nil when none is), as
// an error of that container's reads.
func (h *heldApps) reasons(cs []model.Container) map[string]string {
	var out map[string]string
	for _, c := range cs {
		if r, ok := h.why(c); ok {
			if out == nil {
				out = map[string]string{}
			}
			out[c.Name] = (&containerErr{c.Name, errors.New(r)}).Error()
		}
	}
	return out
}

// heldRunOn reports whether a running container of a held app (by its
// recorded app) is on the network name.
func (d *Driver) heldRunOn(managed map[string]container.Summary, h heldApps, name string) bool {
	for n, c := range managed {
		if c.NetworkSettings == nil {
			continue
		}
		if _, on := c.NetworkSettings.Networks[name]; !on {
			continue
		}
		if id, ok := d.recordedApp(n); ok && h.has(id) {
			return true
		}
	}
	return false
}

// holdNetworksOfHeld holds, too, the containers of cs that join a network
// to be made again that a held app's running container is on: the network
// is kept as it is for that app (kept), and what joins it waits with it,
// but the platform, which stays on it as it is.
func (d *Driver) holdNetworksOfHeld(plans []netPlan, cs []model.Container, managed map[string]container.Summary, h *heldApps) (kept map[string]bool) {
	kept = map[string]bool{}
	for changed := true; changed; {
		changed = false
		for _, p := range plans {
			if p.refused != nil || !p.recreate || !d.heldRunOn(managed, *h, p.spec.Name) {
				continue
			}
			kept[p.spec.Name] = true
			for _, c := range cs {
				// The platform stays on the network as it is, unheld.
				if isPlatform(c) && !isPlatformNet(p.spec) {
					continue
				}
				if _, held := h.why(c); !held && slices.Contains(c.Networks, p.spec.Name) {
					h.add(c, fmt.Sprintf(heldNetwork, p.spec.Name))
					changed = true
				}
			}
		}
		if changed {
			h.close(cs)
		}
	}
	return kept
}
