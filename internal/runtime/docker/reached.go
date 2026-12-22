package docker

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// What the node reaches beyond its own links. A pin over an address the
// node reaches through a gateway (its DNS resolver, the backup server, a
// registry) would send the node's own connections there to the app's
// containers: the node's resolver, its backups' logins and its pulls. So the
// pin check holds them too, read at each check: the DNS resolvers the node
// is configured with, and the addresses of each backup target's host and of
// each registry its images come from (Docker's mirrors included), resolved
// then. The gateways of the node's routes are among its routes (HostNet).
// What can't be read or resolved is not known, and a pin is never made on
// what is not known.

// reachedAddr is an address the node reaches, and what it is, for the
// refusal.
type reachedAddr struct {
	addr netip.Addr
	what string
}

// reachTimeout bounds the lookups of one check, all of them together.
const reachTimeout = 10 * time.Second

// errReachUnknown marks a failure to tell what the node reaches.
var errReachUnknown = errors.New("the addresses the node reaches can't be told")

// readReached is what the node reaches for a, the assignment being applied,
// and what of it can't be told, by the organisation it is of: a backup
// target's host or a registry that doesn't resolve is unknown for the pins
// of its own organisation alone, so one organisation's name that does not
// resolve never stops another's pins. When it resolves later, nothing is
// sent there into a pinned range (sendguard.go). What is the node's (its
// resolvers, Docker's mirrors, what the control plane on its box reaches)
// is unknown for every pin: the error.
func (d *Driver) readReached(ctx context.Context, a *model.Assignment) ([]reachedAddr, map[string]error, error) {
	var out []reachedAddr
	if d.Resolvers != nil {
		rs, err := d.Resolvers(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: its DNS resolvers: %w", errReachUnknown, err)
		}
		for _, r := range rs {
			out = append(out, reachedAddr{r.Unmap(), "its DNS resolver"})
		}
	}
	if d.LookupHost == nil || a == nil {
		return out, nil, nil
	}
	type reach struct {
		what string
		orgs map[string]bool // "" for the node's own
	}
	hosts := map[string]*reach{}
	note := func(h, what, org string) {
		r := hosts[h]
		if r == nil {
			r = &reach{what: what, orgs: map[string]bool{}}
			hosts[h] = r
		}
		r.orgs[org] = true
	}
	unknown := map[string]error{}
	getenv := d.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	for _, r := range a.Reaches {
		if r.Host == "" {
			return nil, nil, fmt.Errorf("%w: %s", errReachUnknown, r.What)
		}
		note(r.Host, r.What, "")
	}
	for _, j := range a.Backups {
		for _, t := range j.Targets {
			h, known := backup.RepoHost(t.Repo, getenv)
			if !known {
				if _, ok := unknown[j.Org]; !ok {
					unknown[j.Org] = fmt.Errorf("%w: the host of backup target %s", errReachUnknown, t.Name)
				}
				continue
			}
			if h != "" {
				note(h, "the host of backup target "+t.Name, j.Org)
			}
		}
	}
	var mirrors bool
	for _, c := range a.Containers {
		org := c.Labels[resolve.LabelOrg]
		h, err := registryHost(c.Image)
		if err != nil {
			if _, ok := unknown[org]; !ok {
				unknown[org] = fmt.Errorf("%w: the registry of container %s's image", errReachUnknown, c.Name)
			}
			continue
		}
		if h == "docker.io" {
			h, mirrors = "registry-1.docker.io", true
		}
		if hh, _, err := net.SplitHostPort(h); err == nil {
			h = hh
		}
		note(h, "the registry "+h, org)
	}
	if mirrors {
		ms, err := d.mirrors(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: Docker's registry mirrors: %w", errReachUnknown, err)
		}
		for _, m := range ms {
			note(m, "the registry mirror "+m, "")
		}
	}
	lctx, cancel := context.WithTimeout(ctx, reachTimeout)
	defer cancel()
	var mu sync.Mutex
	var nodeErr error
	names := slices.Sorted(maps.Keys(hosts))
	each(len(names), 8, func(i int) {
		h := names[i]
		var as []netip.Addr
		var err error
		if a, perr := netip.ParseAddr(h); perr == nil {
			as = []netip.Addr{a}
		} else {
			as, err = d.LookupHost(lctx, h)
			if err == nil && len(as) == 0 {
				err = errors.New("no address")
			}
		}
		mu.Lock()
		defer mu.Unlock()
		r := hosts[h]
		if err != nil {
			err = fmt.Errorf("%w: %s can't be resolved: %w", errReachUnknown, r.what, err)
			for _, org := range slices.Sorted(maps.Keys(r.orgs)) {
				if org == "" {
					if nodeErr == nil {
						nodeErr = err
					}
				} else if _, ok := unknown[org]; !ok {
					unknown[org] = err
				}
			}
			return
		}
		for _, a := range as {
			out = append(out, reachedAddr{a.Unmap(), r.what})
		}
	})
	if nodeErr != nil {
		return nil, nil, nodeErr
	}
	return out, unknown, nil
}

// mirrors is the hosts of the registry mirrors Docker pulls Docker Hub's
// images through.
func (d *Driver) mirrors(ctx context.Context) ([]string, error) {
	info, err := d.cli.Info(ctx, client.InfoOptions{})
	if err != nil {
		return nil, err
	}
	var out []string
	if rc := info.Info.RegistryConfig; rc != nil {
		for _, m := range rc.Mirrors {
			h, known := urlHostOf(m)
			if !known {
				return nil, errors.New("a mirror's host can't be told")
			}
			out = append(out, h)
		}
	}
	return out, nil
}

// urlHostOf is the host of a mirror's URL ("https://mirror.lan:5000/").
func urlHostOf(s string) (string, bool) {
	h := s
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	h, _, _ = strings.Cut(h, "/")
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	return h, h != ""
}

// LookupHost resolves host with the system's resolver, as the node's own
// connections (restic's, Docker's) do.
func LookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// ReadResolvers reads the DNS resolvers the node is configured with
// (/etc/resolv.conf). Behind systemd-resolved's local stub it reads the
// servers the stub asks (/run/systemd/resolve/resolv.conf): a node whose
// stub can't say them is not known. No /etc/resolv.conf: none.
func ReadResolvers(ctx context.Context) ([]netip.Addr, error) {
	b, err := os.ReadFile("/etc/resolv.conf")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rs, err := parseResolvConf(b)
	if err != nil {
		return nil, err
	}
	if slices.Contains(rs, resolvedStub) {
		up, err := os.ReadFile("/run/systemd/resolve/resolv.conf")
		if err != nil {
			return nil, fmt.Errorf("systemd-resolved's servers: %w", err)
		}
		more, err := parseResolvConf(up)
		if err != nil {
			return nil, err
		}
		rs = append(rs, more...)
	}
	return rs, nil
}

// resolvedStub is systemd-resolved's local stub.
var resolvedStub = netip.MustParseAddr("127.0.0.53")

// parseResolvConf reads the nameserver lines of a resolv.conf.
func parseResolvConf(b []byte) ([]netip.Addr, error) {
	var out []netip.Addr
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		s, _, _ := strings.Cut(f[1], "%") // a zone
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("nameserver %q is no address", f[1])
		}
		out = append(out, a.Unmap())
	}
	return out, sc.Err()
}
