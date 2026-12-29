package docker

import (
	"errors"
	"fmt"
	"slices"

	"github.com/moby/moby/api/types/container"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// An apply holds back an app it can't apply, and applies the others: one
// app's failure never keeps another's change, of its own organisation or
// another, off the node. An app is held back when a network its containers
// join pins a range the node refuses (planNetworksFor), when a value of its
// own is refused (a volume's directory or owner, a container's env, mounts,
// log config or files: ownRefusal), or when the image of one of its
// containers can't be had (a pull that fails, or makes no progress:
// pull.go). A held app is left as it is, all of it: no container
// of it is created, changed, started or stopped, no volume it has given
// to a new owner (one it never had is made, empty), no network of it, or that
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

// waitingSibling and waitingNetwork are the reasons of a waiting app's
// container that waits for another (waiting).
const (
	waitingSibling = "another container of its app waits for its image"
	waitingNetwork = "its network %s is kept as it is while an app on it waits for its image"
)

// heldApps is the apps an apply holds back, by identity, with the reason
// of each container that failed or waits. An app none of whose containers
// failed waits (wait): for an image a job beside the apply is having
// (imagejobs.go). Its containers are reported as not applied yet
// (runtime.WaitingPrefix), so its deploy stays open; an app with one
// container that failed fails, the waiting ones with heldSibling.
type heldApps struct {
	apps    map[appIdentity]bool
	failing map[appIdentity]bool
	own     map[string]string // container name -> its own reason
	waits   map[string]bool   // container name -> its own reason is a wait
}

func (h *heldApps) hold(c model.Container, reason string, wait bool) {
	if h.apps == nil {
		h.apps, h.failing, h.own, h.waits = map[appIdentity]bool{}, map[appIdentity]bool{}, map[string]string{}, map[string]bool{}
	}
	id := identityOf(c)
	h.apps[id] = true
	if !wait {
		h.failing[id] = true
	}
	if _, ok := h.own[c.Name]; !ok {
		h.own[c.Name], h.waits[c.Name] = reason, wait
	}
}

// add holds back c's app, c failing for reason.
func (h *heldApps) add(c model.Container, reason string) { h.hold(c, reason, false) }

// wait holds back c's app, c waiting for reason.
func (h *heldApps) wait(c model.Container, reason string) { h.hold(c, reason, true) }

// has reports whether the app id is held back.
func (h *heldApps) has(id appIdentity) bool { return h.apps[id] }

// waiting reports whether the app id is held back only to wait.
func (h *heldApps) waiting(id appIdentity) bool { return h.apps[id] && !h.failing[id] }

// why is c's reason when its app is held back.
func (h *heldApps) why(c model.Container) (string, bool) {
	id := identityOf(c)
	if !h.apps[id] {
		return "", false
	}
	if r, ok := h.own[c.Name]; ok && (!h.waits[c.Name] || h.waiting(id)) {
		return r, true
	}
	if h.waiting(id) {
		return waitingSibling, true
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
		var on []model.Container
		for _, d := range cs {
			if held[d.Name] && slices.Contains(c.DependsOn, d.Name) {
				on = append(on, d)
			}
		}
		if len(on) > 0 {
			// It waits with what it depends on, or fails with it.
			h.hold(c, heldSibling, false)
			if !slices.ContainsFunc(on, func(d model.Container) bool { return !h.waiting(identityOf(d)) }) {
				h.failing[identityOf(c)] = false
				h.own[c.Name], h.waits[c.Name] = waitingSibling, true
			}
			held[c.Name] = true
		}
	}
}

// joins reports whether a held container of cs joins the network n. The
// platform's held namespace part (partNamespace) keeps no app network: it
// is taken off one made again (dropNetwork) and joins the new one, as it
// runs.
func (h *heldApps) joins(cs []model.Container, n model.NetworkSpec) bool {
	for _, c := range cs {
		if _, ok := h.why(c); ok && slices.Contains(c.Networks, n.Name) && !(isNamespacePart(c) && !isPlatformNet(n)) {
			return true
		}
	}
	return false
}

// leavesNetworksAsIs reports whether the container recorded as of app id,
// held, is taken off an app network made again rather than removed with it
// (dropNetwork): the platform's namespace part, whose failure keeps no app
// network.
func leavesNetworksAsIs(id appIdentity) bool { return id.Part == partNamespace }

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
			if h.waiting(identityOf(c)) {
				out[c.Name] = runtime.WaitingPrefix + out[c.Name]
			}
		}
	}
	return out
}

// heldRunOn reports whether a running container of a held app (by its
// recorded app) is on the network spec, and whether one of those apps
// failed (or all wait). The platform's namespace part keeps no app network
// (leavesNetworksAsIs).
func (d *Driver) heldRunOn(managed map[string]container.Summary, h heldApps, spec model.NetworkSpec) (on, failing bool) {
	for n, c := range managed {
		if c.NetworkSettings == nil {
			continue
		}
		if _, ok := c.NetworkSettings.Networks[spec.Name]; !ok {
			continue
		}
		if id, ok := d.recordedApp(n); ok && h.has(id) && !(leavesNetworksAsIs(id) && !isPlatformNet(spec)) {
			on = true
			failing = failing || !h.waiting(id)
		}
	}
	return on, failing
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
			on, failing := d.heldRunOn(managed, *h, p.spec)
			if p.refused != nil || !p.recreate || !on {
				continue
			}
			kept[p.spec.Name] = true
			for _, c := range cs {
				// The platform stays on the network as it is, unheld.
				if isPlatform(c) && !isPlatformNet(p.spec) {
					continue
				}
				if _, held := h.why(c); !held && slices.Contains(c.Networks, p.spec.Name) {
					if failing {
						h.add(c, fmt.Sprintf(heldNetwork, p.spec.Name))
					} else {
						h.wait(c, fmt.Sprintf(waitingNetwork, p.spec.Name))
					}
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
