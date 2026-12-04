package agent

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// copyAnswer is what the fake control plane got for one copy.
type copyAnswer struct {
	kind, refusal string
	body          []byte
	bodyErr       error
}

// copyServer is a fake control plane that records copy answers.
type copyServer struct {
	mu      sync.Mutex
	srv     *httptest.Server
	answers map[string]copyAnswer
}

func newCopyServer(t *testing.T) *copyServer {
	s := &copyServer{answers: map[string]copyAnswer{}}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := strings.CutPrefix(r.URL.Path, "/v1/nodes/n-1/copies/")
		if !ok || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		b, err := io.ReadAll(r.Body)
		s.mu.Lock()
		s.answers[id] = copyAnswer{kind: r.Header.Get(api.HeaderCopyKind), refusal: r.Header.Get(api.HeaderCopyError), body: b, bodyErr: err}
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *copyServer) answer(id string) (copyAnswer, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.answers[id]
	return a, ok
}

var mediaVolume = model.VolumeSpec{Name: "sg-galerie-media", Path: "default/galerie/media", Owner: "10001:10001"}

// copyAgent returns an agent against s whose assignment holds galerie's
// media volume, created with files (slash path -> content), and that
// volume's directory.
func copyAgent(t *testing.T, s *copyServer, files map[string]string) (*Agent, string, *[]string) {
	t.Helper()
	a := newTestAgent(t, s.srv.URL, t.TempDir(), &fakeRuntime{})
	a.DataRoot = t.TempDir()
	a.current = &model.Assignment{Generation: 1, NodeID: "n-1", Volumes: []model.VolumeSpec{mediaVolume}}
	var mu sync.Mutex
	lines := &[]string{}
	a.Logf = func(f string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		*lines = append(*lines, strings.TrimSpace(fmt.Sprintf(f, args...)))
	}
	vol := filepath.Join(a.DataRoot, "volumes", "default", "galerie", "media")
	if err := os.MkdirAll(vol, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		p := filepath.Join(vol, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return a, vol, lines
}

func copyOf(id, path string, max int64) api.NodeCopy {
	return api.NodeCopy{ID: id, Volume: mediaVolume, Path: path, Max: max}
}

// runCopies hands cs to a and waits for every copy to end.
func runCopies(a *Agent, cs ...api.NodeCopy) {
	a.startCopies(context.Background(), cs)
	a.copyWG.Wait()
}

func tarNames(t *testing.T, b []byte) map[string]string {
	t.Helper()
	out := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		c, _ := io.ReadAll(tr)
		switch h.Typeflag {
		case tar.TypeSymlink:
			out[h.Name] = "-> " + h.Linkname
		case tar.TypeDir:
			out[h.Name] = "<dir>"
		default:
			out[h.Name] = string(c)
		}
	}
}

func TestCopyOutFileAndTar(t *testing.T) {
	s := newCopyServer(t)
	a, vol, lines := copyAgent(t, s, map[string]string{"photos/a.jpg": "AAA", "photos/sub/b.jpg": "BB"})
	runCopies(a, copyOf("cp-1", "photos/a.jpg", 1<<20), copyOf("cp-2", "photos", 1<<20))
	got, ok := s.answer("cp-1")
	if !ok || got.kind != api.CopyFile || got.refusal != "" || string(got.body) != "AAA" || got.bodyErr != nil {
		t.Errorf("file answer %+v", got)
	}
	got, ok = s.answer("cp-2")
	if !ok || got.kind != api.CopyTar || got.bodyErr != nil {
		t.Fatalf("tar answer %+v", got)
	}
	names := tarNames(t, got.body)
	if names["a.jpg"] != "AAA" || names["sub/b.jpg"] != "BB" || names["sub/"] != "<dir>" || len(names) != 3 {
		t.Errorf("tar %v", names)
	}
	for _, l := range *lines {
		if strings.Contains(l, "AAA") || strings.Contains(l, vol) {
			t.Errorf("log line %q", l)
		}
	}
	// Nothing in the volume changed.
	if b, _ := os.ReadFile(filepath.Join(vol, "photos", "a.jpg")); string(b) != "AAA" {
		t.Errorf("volume file now %q", b)
	}
}

func TestCopyOutRefusals(t *testing.T) {
	s := newCopyServer(t)
	a, vol, _ := copyAgent(t, s, map[string]string{"big.bin": strings.Repeat("x", 100)})
	other := api.NodeCopy{ID: "cp-other", Volume: model.VolumeSpec{Name: "sg-shop-data", Path: "default/shop/data"}, Path: "x", Max: 10}
	runCopies(a,
		copyOf("cp-missing", "nope.txt", 1<<20),
		copyOf("cp-up", "../../../../etc/passwd", 1<<20),
		copyOf("cp-abs", "/etc/passwd", 1<<20),
		copyOf("cp-big", "big.bin", 50),
	)
	runCopies(a, other)
	for id, want := range map[string]string{"cp-missing": "nope.txt", "cp-up": "path", "cp-abs": "path", "cp-big": "max", "cp-other": "not on this node"} {
		got, ok := s.answer(id)
		if !ok || got.refusal == "" || got.kind != "" || len(got.body) != 0 {
			t.Errorf("%s: answer %+v", id, got)
			continue
		}
		if !strings.Contains(got.refusal, want) {
			t.Errorf("%s: refusal %q, want it to say %q", id, got.refusal, want)
		}
		if strings.Contains(got.refusal, vol) || strings.Contains(got.refusal, a.DataRoot) {
			t.Errorf("%s: refusal %q names the host path", id, got.refusal)
		}
	}
}

// The agent reads its own volume's directory, not a path the control plane
// sends with the volume's name.
func TestCopyOutUsesTheAssignedVolume(t *testing.T) {
	s := newCopyServer(t)
	a, _, _ := copyAgent(t, s, map[string]string{"a.txt": "mine"})
	elsewhere := filepath.Join(a.DataRoot, "volumes", "default", "other")
	if err := os.MkdirAll(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(elsewhere, "a.txt"), []byte("theirs"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := copyOf("cp-1", "a.txt", 1<<20)
	c.Volume.Path = "default/other"
	runCopies(a, c)
	if got, _ := s.answer("cp-1"); string(got.body) != "mine" {
		t.Errorf("read %q", got.body)
	}
}

// A tar that passes max is cut: the upload fails rather than ending as if
// complete.
func TestCopyOutTarOverMaxIsCut(t *testing.T) {
	s := newCopyServer(t)
	a, _, _ := copyAgent(t, s, map[string]string{"d/a": strings.Repeat("x", 5000), "d/b": strings.Repeat("y", 5000)})
	runCopies(a, copyOf("cp-1", "d", 6000))
	// The server's handler may record the cut upload just after the agent
	// gave up on it.
	waitFor(t, func() bool { _, ok := s.answer("cp-1"); return ok })
	got, _ := s.answer("cp-1")
	if got.bodyErr == nil {
		t.Errorf("a tar over max arrived whole (%d bytes)", len(got.body))
	}
}

// At most four copies stream at once; the fifth is refused.
func TestCopyOutCap(t *testing.T) {
	s := newCopyServer(t)
	a, _, _ := copyAgent(t, s, map[string]string{"a.txt": "x"})
	a.copyMu.Lock()
	a.copying = map[string]bool{"cp-a": true, "cp-b": true, "cp-c": true, "cp-d": true}
	a.copyMu.Unlock()
	runCopies(a, copyOf("cp-e", "a.txt", 10))
	if got, _ := s.answer("cp-e"); !strings.Contains(got.refusal, fmt.Sprintf("%d copies", maxActiveCopies)) {
		t.Errorf("fifth copy: %+v", got)
	}
}

// A copy already in progress is not started twice.
func TestCopyOutOnce(t *testing.T) {
	s := newCopyServer(t)
	a, _, _ := copyAgent(t, s, map[string]string{"a.txt": "x"})
	a.copyMu.Lock()
	a.copying = map[string]bool{"cp-1": true}
	a.copyMu.Unlock()
	runCopies(a, copyOf("cp-1", "a.txt", 10))
	if _, ok := s.answer("cp-1"); ok {
		t.Error("a copy in progress was started again")
	}
}
