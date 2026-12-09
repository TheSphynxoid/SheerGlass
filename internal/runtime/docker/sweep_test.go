package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// listDaemon answers a container listing with list, and an inspect of
// each container with the mounts it was created with (created, by id). An
// inspect of an id starting "broken" fails with a server error; anything
// else (an inspect of a container not in created) fails the test.
func listDaemon(t *testing.T, list []container.Summary, created map[string][]mount.Mount) *client.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := versioned.ReplaceAllString(r.URL.Path, "")
		w.Header().Set("Api-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/json")
		switch {
		case p == "/_ping":
			w.Write([]byte("OK"))
		case r.Method == http.MethodGet && p == "/containers/json":
			json.NewEncoder(w).Encode(list)
		case r.Method == http.MethodGet && strings.HasPrefix(id, "broken"):
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte(`{"message":"daemon trouble"}`))
		case r.Method == http.MethodGet && created[id] != nil:
			json.NewEncoder(w).Encode(container.InspectResponse{ID: id, HostConfig: &container.HostConfig{Mounts: created[id]}})
		default:
			t.Errorf("unexpected request %s %s", r.Method, p)
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"message":"unexpected"}`))
		}
	}))
	t.Cleanup(srv.Close)
	cli, err := client.New(client.WithHost("tcp://"+strings.TrimPrefix(srv.URL, "http://")), client.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return cli
}

// After a crash in a roll, the adopted new container mounts sg-a-web@b:
// sg-a-web (the old container's, removed) and sg-a-web@a (a roll that
// stopped before its container) go; another container's directory and
// one another container still mounts stay. When the container holding
// the name mounts none of its directories, nothing of it is removed.
func TestSweepFilesKeepsOnlyMountedDirectories(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mounts string // what sg-a-web mounts at /etc/web
		keep   []string
	}{
		{"adopted", "sg-a-web@b", []string{"sg-a-web@b", "sg-a-web@c", "sg-other"}},
		{"unrecognised", "elsewhere", []string{"sg-a-web", "sg-a-web@a", "sg-a-web@b", "sg-a-web@c", "sg-other"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			base := filepath.Join(root, "platform")
			all := []string{"sg-a-web", "sg-a-web@a", "sg-a-web@b", "sg-a-web@c", "sg-other"}
			for _, n := range all {
				if err := os.MkdirAll(filepath.Join(base, n), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			managed := map[string]string{resolve.LabelManaged: "true"}
			bind := func(src, dst string) []mount.Mount {
				return []mount.Mount{{Type: mount.TypeBind, Source: filepath.Join(base, src), Target: dst, ReadOnly: true}}
			}
			listed := func(id, name string) container.Summary {
				return container.Summary{ID: id, Names: []string{"/" + name}, State: container.StateRunning, Labels: managed,
					Mounts: []container.MountPoint{{Type: mount.TypeBind, Source: "/run/desktop/mnt/host/" + id}}}
			}
			// A draining old container still mounts @c; a container that
			// is not managed mounts nothing of SheerGlass's (it is not read).
			unmanaged := container.Summary{ID: "u", Names: []string{"/u"}, Mounts: []container.MountPoint{{Type: mount.TypeBind, Source: "/x"}}}
			d := newDriver(listDaemon(t, []container.Summary{listed("web", "sg-a-web"), listed("old", "sg-a-web-old-1"), unmanaged},
				map[string][]mount.Mount{"web": bind(tc.mounts, "/etc/web"), "old": bind("sg-a-web@c", "/etc/web")}), root)
			files := map[string]fileSet{
				"sg-a-web": {dir: filepath.Join(base, "sg-a-web"), mountAt: "/etc/web"},
				"sg-other": {dir: filepath.Join(base, "sg-other"), mountAt: "/etc/other"},
			}
			var events []string
			d.sweepFiles(context.Background(), files, func(f string, a ...any) { events = append(events, f) })
			var left []string
			entries, _ := os.ReadDir(base)
			for _, e := range entries {
				left = append(left, e.Name())
			}
			if !slices.Equal(left, tc.keep) {
				t.Errorf("left %q, want %q (events %q)", left, tc.keep, events)
			}
		})
	}
}

// The sweep fails closed. sg-a-web's holder mounts sg-a-web@b in every
// case, and sg-a-web, sg-a-web@a and sg-a-web@c are not mounted by it.
func TestSweepFilesFailsClosed(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "platform")
	all := []string{"sg-a-web", "sg-a-web@a", "sg-a-web@b", "sg-a-web@c"}
	managed := map[string]string{resolve.LabelManaged: "true"}
	bind := func(src string) []mount.Mount {
		return []mount.Mount{{Type: mount.TypeBind, Source: filepath.Join(base, src), Target: "/etc/web", ReadOnly: true}}
	}
	// listed is a managed container whose listing shows a mount by another
	// path (as Docker Desktop does).
	listed := func(id, name string) container.Summary {
		return container.Summary{ID: id, Names: []string{"/" + name}, State: container.StateRunning, Labels: managed,
			Mounts: []container.MountPoint{{Type: mount.TypeBind, Source: "/run/desktop/mnt/host/" + id}}}
	}
	// outsider is a container SheerGlass does not manage, listed with a
	// bind of src; the daemon fails the test if it is inspected.
	outsider := func(id, src string) container.Summary {
		return container.Summary{ID: id, Names: []string{"/" + id}, State: container.StateRunning,
			Mounts: []container.MountPoint{{Type: mount.TypeBind, Source: src, Destination: "/data"}}}
	}
	holder := listed("web", "sg-a-web")
	for _, tc := range []struct {
		name    string
		list    []container.Summary
		created map[string][]mount.Mount
		keep    []string
		event   string
	}{
		{
			name:    "inspect error keeps every directory",
			list:    []container.Summary{holder, listed("broken", "sg-b-api")},
			created: map[string][]mount.Mount{"web": bind("sg-a-web@b")},
			keep:    all,
			event:   "not swept: inspect",
		},
		{
			name:    "no holder keeps every directory",
			list:    []container.Summary{listed("old", "sg-a-web-old-1")},
			created: map[string][]mount.Mount{"old": bind("sg-a-web@c")},
			keep:    all,
		},
		{
			name: "an unmanaged container's mounts are kept",
			list: []container.Summary{holder,
				outsider("u1", filepath.Join(base, "sg-a-web@a")),
				outsider("u2", filepath.Join(base, "sg-a-web", "conf"))},
			created: map[string][]mount.Mount{"web": bind("sg-a-web@b")},
			keep:    []string{"sg-a-web", "sg-a-web@a", "sg-a-web@b"},
		},
		{
			name:    "an unmanaged container mounting the platform directory keeps every directory",
			list:    []container.Summary{holder, outsider("u", base)},
			created: map[string][]mount.Mount{"web": bind("sg-a-web@b")},
			keep:    all,
			event:   "not swept: container u mounts",
		},
		{
			// Its listing shows only a volume, yet it was created with a
			// bind of sg-a-web@c: it is inspected all the same.
			name: "a managed container showing no bind is inspected",
			list: []container.Summary{holder, {ID: "old", Names: []string{"/sg-a-web-old-1"}, Labels: managed,
				Mounts: []container.MountPoint{{Type: mount.TypeVolume, Name: "v", Source: "/var/lib/docker/volumes/v/_data"}}}},
			created: map[string][]mount.Mount{"web": bind("sg-a-web@b"), "old": bind("sg-a-web@c")},
			keep:    []string{"sg-a-web@b", "sg-a-web@c"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.RemoveAll(base); err != nil {
				t.Fatal(err)
			}
			for _, n := range all {
				if err := os.MkdirAll(filepath.Join(base, n), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			d := newDriver(listDaemon(t, tc.list, tc.created), root)
			files := map[string]fileSet{"sg-a-web": {dir: filepath.Join(base, "sg-a-web"), mountAt: "/etc/web"}}
			var events []string
			d.sweepFiles(context.Background(), files, func(f string, a ...any) { events = append(events, fmt.Sprintf(f, a...)) })
			var left []string
			entries, _ := os.ReadDir(base)
			for _, e := range entries {
				left = append(left, e.Name())
			}
			if !slices.Equal(left, tc.keep) {
				t.Errorf("left %q, want %q (events %q)", left, tc.keep, events)
			}
			if tc.event != "" && !slices.ContainsFunc(events, func(e string) bool { return strings.Contains(e, tc.event) }) {
				t.Errorf("events %q, want one with %q", events, tc.event)
			}
		})
	}
}

// A roll's directory is <dir>@<suffix>, and only such a directory or dir
// itself is the container's own.
func TestFilesRollDirIsOwn(t *testing.T) {
	base := filepath.Join(t.TempDir(), "platform")
	fset := fileSet{dir: filepath.Join(base, "sg-a-web"), mountAt: "/etc/web"}
	n := fset.rollDir("ab12")
	if n.dir != filepath.Join(base, "sg-a-web@ab12") || n.mountAt != fset.mountAt {
		t.Fatalf("rollDir = %+v", n)
	}
	if (fileSet{}).rollDir("ab12").dir != "" {
		t.Error("a container without files got a files directory")
	}
	for src, own := range map[string]bool{
		fset.dir: true, n.dir: true,
		filepath.Join(base, "sg-a-web-old"): false, filepath.Join(base, "sg-a-webx"): false,
		filepath.Join(base, "sg-a-web@"): false, filepath.Join(base, "sg-a-web@a", "b"): false,
	} {
		if fset.ownDir(src) != own {
			t.Errorf("ownDir(%s) = %v, want %v", src, !own, own)
		}
	}
}
