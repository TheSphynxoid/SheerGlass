package docker

import (
	"context"
	"encoding/json"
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

// listDaemon answers a container listing with list; anything else fails
// the test.
func listDaemon(t *testing.T, list []container.Summary) *client.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := versioned.ReplaceAllString(r.URL.Path, "")
		w.Header().Set("Api-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case p == "/_ping":
			w.Write([]byte("OK"))
		case r.Method == http.MethodGet && p == "/containers/json":
			json.NewEncoder(w).Encode(list)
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
			bind := func(src, dst string) container.MountPoint {
				return container.MountPoint{Type: mount.TypeBind, Source: filepath.Join(base, src), Destination: dst}
			}
			web := container.Summary{ID: "web", Names: []string{"/sg-a-web"}, State: container.StateRunning,
				Labels: map[string]string{resolve.LabelManaged: "true"}, Mounts: []container.MountPoint{bind(tc.mounts, "/etc/web")}}
			// An unrelated container (a draining one, say) still mounts @c.
			other := container.Summary{ID: "x", Names: []string{"/sg-x"}, Mounts: []container.MountPoint{bind("sg-a-web@c", "/etc/x")}}
			d := newDriver(listDaemon(t, []container.Summary{web, other}), root)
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
