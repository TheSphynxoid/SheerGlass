package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

const copyContent = "file-c0ntents-s3ntinel"

// copyResult is what the owner's CopyOut call got.
type copyResult struct {
	kind string
	body []byte
	err  error
}

// startCopy calls CopyOut as the owner in the background and returns its
// result channel; the body is read whole.
func startCopy(ctx context.Context, f *fixture, volume, path string, max int64) <-chan copyResult {
	ch := make(chan copyResult, 1)
	go func() {
		rc, kind, err := f.owner.CopyOut(ctx, "galerie", volume, path, max)
		if err != nil {
			ch <- copyResult{err: err}
			return
		}
		defer rc.Close()
		b, err := io.ReadAll(rc)
		ch <- copyResult{kind: kind, body: b, err: err}
	}()
	return ch
}

// nextCopy fetches the node's copies until one is there.
func nextCopy(t *testing.T, c *Client, nodeID string) NodeCopy {
	t.Helper()
	var got NodeCopy
	testwait.For(t, "a copy handed to the node", func() bool {
		nr, err := c.NodeRuns(context.Background(), nodeID, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(nr.Copies) == 0 {
			return false
		}
		if len(nr.Copies) != 1 {
			t.Fatalf("copies %+v", nr.Copies)
		}
		got = nr.Copies[0]
		return true
	})
	return got
}

func result(t *testing.T, ch <-chan copyResult) copyResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(testwait.Ceiling):
		t.Fatal("CopyOut did not return")
		return copyResult{}
	}
}

func TestCopyOutPipesAndAudits(t *testing.T) {
	f := deployedGalerie(t)
	ctx := context.Background()
	ch := startCopy(ctx, f, "media", "photos/a.jpg", 0)
	c := nextCopy(t, f.node, f.nodeID)
	if !strings.HasPrefix(c.ID, "cp-") || c.Volume.Name != objName(t, f.st, org, "galerie", "media") || c.Volume.Path != org+"/galerie/media" ||
		c.Path != "photos/a.jpg" || c.Max != DefaultCopyMax {
		t.Errorf("copy %+v", c)
	}
	// Handed out once.
	if nr, err := f.node.NodeRuns(ctx, f.nodeID, 0); err != nil || len(nr.Copies) != 0 {
		t.Errorf("second fetch %+v %v", nr.Copies, err)
	}
	if err := f.node.AnswerCopy(ctx, f.nodeID, c.ID, CopyFile, strings.NewReader(copyContent)); err != nil {
		t.Fatal(err)
	}
	r := result(t, ch)
	if r.err != nil || r.kind != CopyFile || string(r.body) != copyContent {
		t.Fatalf("owner got %q %q %v", r.kind, r.body, r.err)
	}
	e, ok := findEntry(f.auditActions(t), "volume.read")
	if !ok || e.Actor != ActorOwner || e.Target != "galerie/media" || e.Data["app"] != "galerie" ||
		e.Data["volume"] != "media" || e.Data["path"] != "photos/a.jpg" {
		t.Errorf("volume.read audit = %+v (found %v)", e, ok)
	}
	for _, e := range f.auditActions(t) {
		if s := toJSON(t, e); strings.Contains(s, copyContent) {
			t.Errorf("file contents in the audit: %s", s)
		}
	}
	// Answered once: a second answer is unknown.
	err := f.node.AnswerCopy(ctx, f.nodeID, c.ID, CopyFile, strings.NewReader("again"))
	wantStatus(t, err, http.StatusNotFound)

	// A tar of the whole volume.
	ch = startCopy(ctx, f, "media", "", 0)
	c = nextCopy(t, f.node, f.nodeID)
	if c.Path != "." {
		t.Errorf("whole volume path %q", c.Path)
	}
	if err := f.node.AnswerCopy(ctx, f.nodeID, c.ID, CopyTar, strings.NewReader("tarbytes")); err != nil {
		t.Fatal(err)
	}
	if r := result(t, ch); r.err != nil || r.kind != CopyTar || string(r.body) != "tarbytes" {
		t.Errorf("tar: %q %q %v", r.kind, r.body, r.err)
	}
}

// The copy's wait runs on a fake clock: it ends once the wait passes,
// whether the node fetched the copy or not.
func TestCopyOutNodeTimeout(t *testing.T) {
	f := deployedGalerie(t)
	fk := onFakeClock(f)
	f.srv.Service().copyWait = 100 * time.Millisecond
	ctx := context.Background()
	ch := startCopy(ctx, f, "media", "a.txt", 0)
	fk.BlockUntil(1) // the copy waits for its node
	fk.Advance(100 * time.Millisecond)
	err := result(t, ch).err
	wantStatus(t, err, http.StatusBadGateway)
	if !strings.Contains(err.Error(), "node") {
		t.Errorf("timeout error %v", err)
	}
	// Nothing is left for the node.
	if nr, err := f.node.NodeRuns(ctx, f.nodeID, 0); err != nil || len(nr.Copies) != 0 {
		t.Errorf("copies after the timeout %+v %v", nr.Copies, err)
	}

	// Fetched but never answered: the same.
	f.srv.Service().copyWait = 500 * time.Millisecond
	ch = startCopy(ctx, f, "media", "a.txt", 0)
	c := nextCopy(t, f.node, f.nodeID)
	fk.BlockUntil(1)
	fk.Advance(500 * time.Millisecond)
	r := result(t, ch)
	wantStatus(t, r.err, http.StatusBadGateway)
	err = f.node.AnswerCopy(ctx, f.nodeID, c.ID, CopyFile, strings.NewReader("late"))
	wantStatus(t, err, http.StatusNotFound)
}

func TestCopyOutOnlyOwnNodeAnswers(t *testing.T) {
	f := deployedGalerie(t)
	ctx := context.Background()
	joinTok, err := CreateJoinToken(ctx, f.st, f.log, org, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, joinTok, NodeInfo{
		Name: "other", Arch: "amd64", Location: "datacenter", Availability: "always-on", CPUs: 2, MemoryMB: 4096,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	other := NewClient(f.http.URL, reg.NodeToken)

	ch := startCopy(ctx, f, "media", "a.txt", 0)
	// Wait until it is queued, then let the other node look first.
	var id string
	testwait.For(t, "a pending copy", func() bool {
		f.srv.Service().copies.mu.Lock()
		defer f.srv.Service().copies.mu.Unlock()
		for _, pc := range f.srv.Service().copies.m {
			id = pc.id
		}
		return id != ""
	})
	if nr, err := other.NodeRuns(ctx, reg.NodeID, 0); err != nil || len(nr.Copies) != 0 {
		t.Errorf("other node's copies %+v %v", nr.Copies, err)
	}
	wantStatus(t, other.AnswerCopy(ctx, reg.NodeID, id, CopyFile, strings.NewReader("forged")), http.StatusNotFound)
	wantStatus(t, other.AnswerCopy(ctx, f.nodeID, id, CopyFile, strings.NewReader("forged")), http.StatusForbidden)
	wantStatus(t, f.owner.AnswerCopy(ctx, f.nodeID, id, CopyFile, strings.NewReader("forged")), http.StatusForbidden)
	// Not fetched yet: the own node cannot answer it either.
	wantStatus(t, f.node.AnswerCopy(ctx, f.nodeID, id, CopyFile, strings.NewReader("early")), http.StatusNotFound)

	c := nextCopy(t, f.node, f.nodeID)
	if c.ID != id {
		t.Fatalf("copy %s, want %s", c.ID, id)
	}
	if err := f.node.AnswerCopy(ctx, f.nodeID, id, CopyFile, strings.NewReader(copyContent)); err != nil {
		t.Fatal(err)
	}
	if r := result(t, ch); r.err != nil || string(r.body) != copyContent {
		t.Errorf("owner got %q %v", r.body, r.err)
	}
}

func TestCopyOutRefusals(t *testing.T) {
	f := deployedGalerie(t)
	ctx := context.Background()
	for _, c := range []struct {
		name, app, volume, path string
		max                     int64
		code                    int
		want                    string
	}{
		{"dot-dot", "galerie", "media", "../../etc/shadow", 0, http.StatusBadRequest, "path"},
		{"dot-dot inside", "galerie", "media", "a/../../x", 0, http.StatusBadRequest, "path"},
		{"absolute", "galerie", "media", "/etc/shadow", 0, http.StatusBadRequest, "path"},
		{"NUL", "galerie", "media", "a\x00b", 0, http.StatusBadRequest, "path"},
		{"unclean", "galerie", "media", "a//b", 0, http.StatusBadRequest, "path"},
		{"unknown volume", "galerie", "nope", "a", 0, http.StatusNotFound, "nope"},
		{"postgres resource", "galerie", "db", "a", 0, http.StatusBadRequest, "not a volume"},
		{"bad volume name", "galerie", "Bad_Vol", "a", 0, http.StatusBadRequest, "volume"},
		{"unknown app", "blog", "media", "a", 0, http.StatusNotFound, "blog"},
		{"max over 2GiB", "galerie", "media", "a", DefaultCopyMax + 1, http.StatusBadRequest, "max"},
		{"negative max", "galerie", "media", "a", -1, http.StatusBadRequest, "max"},
	} {
		_, _, err := f.owner.CopyOut(ctx, c.app, c.volume, c.path, c.max)
		if err == nil {
			t.Errorf("%s: copied", c.name)
			continue
		}
		var ae *Error
		if !errors.As(err, &ae) || ae.Status != c.code || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want HTTP %d saying %q", c.name, err, c.code, c.want)
		}
	}
	_, _, err := f.node.CopyOut(ctx, "galerie", "media", "a", 0)
	wantStatus(t, err, http.StatusForbidden)
	if _, ok := findEntry(f.auditActions(t), "volume.read"); ok {
		t.Error("a refused copy was audited as a read")
	}
	if nr, err := f.node.NodeRuns(ctx, f.nodeID, 0); err != nil || len(nr.Copies) != 0 {
		t.Errorf("copies %+v %v", nr.Copies, err)
	}
}

// The node's refusal reaches the owner as an error, its message only.
func TestCopyOutNodeRefusal(t *testing.T) {
	f := deployedGalerie(t)
	ctx := context.Background()
	ch := startCopy(ctx, f, "media", "missing.txt", 0)
	c := nextCopy(t, f.node, f.nodeID)
	if err := f.node.RefuseCopy(ctx, f.nodeID, c.ID, "missing.txt: no such file or directory\n\x00x"); err != nil {
		t.Fatal(err)
	}
	r := result(t, ch)
	wantStatus(t, r.err, http.StatusConflict)
	if !strings.Contains(r.err.Error(), "missing.txt: no such file or directory") || strings.ContainsAny(r.err.Error(), "\n\x00") {
		t.Errorf("refusal %q", r.err)
	}
}

// A node that sends more than max (plus the tar slack) is cut off, and
// the owner's stream fails instead of ending cleanly.
func TestCopyOutNodeOverMaxIsCut(t *testing.T) {
	f := deployedGalerie(t)
	ctx := context.Background()
	ch := startCopy(ctx, f, "media", "big", 10)
	c := nextCopy(t, f.node, f.nodeID)
	err := f.node.AnswerCopy(ctx, f.nodeID, c.ID, CopyFile, bytes.NewReader(make([]byte, 10+copySlack+1)))
	wantStatus(t, err, http.StatusRequestEntityTooLarge)
	if r := result(t, ch); r.err == nil {
		t.Errorf("owner read %d bytes with no error", len(r.body))
	}
}

// endless is a reader that never ends.
type endless struct{}

func (endless) Read(p []byte) (int, error) {
	time.Sleep(time.Millisecond)
	return len(p), nil
}

// When the owner goes away, the node's upload fails at once.
func TestCopyOutOwnerGoneFailsTheNode(t *testing.T) {
	f := deployedGalerie(t)
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan error, 1)
	go func() {
		rc, _, err := f.owner.CopyOut(ctx, "galerie", "media", "big", 0)
		if err != nil {
			got <- err
			return
		}
		buf := make([]byte, 100)
		_, err = io.ReadFull(rc, buf)
		cancel()
		rc.Close()
		got <- err
	}()
	c := nextCopy(t, f.node, f.nodeID)
	done := make(chan error, 1)
	go func() { done <- f.node.AnswerCopy(context.Background(), f.nodeID, c.ID, CopyFile, endless{}) }()
	if err := <-got; err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Error("the node's upload succeeded after the owner left")
		}
	case <-time.After(testwait.Ceiling):
		t.Fatal("the node's upload went on after the owner left")
	}
}

func TestCopyRoutesHTTP(t *testing.T) {
	f := deployedGalerie(t)
	own, node := f.owner.Token, f.node.Token
	for _, c := range []struct {
		method, path, token string
		code                int
	}{
		{"GET", "/v1/apps/galerie/volumes/media/files?path=a&max=abc", own, http.StatusBadRequest},
		{"GET", "/v1/apps/galerie/volumes/media/files?path=a&max=0", own, http.StatusBadRequest},
		{"GET", "/v1/apps/galerie/volumes/media/files?path=..", own, http.StatusBadRequest},
		{"GET", "/v1/apps/galerie/volumes/media/files?path=a", node, http.StatusForbidden},
		{"POST", "/v1/nodes/" + f.nodeID + "/copies/cp-0000000000000000", node, http.StatusBadRequest}, // no kind
		{"POST", "/v1/nodes/" + f.nodeID + "/copies/cp-0000000000000000", own, http.StatusForbidden},
	} {
		if got := rawCall(t, f, c.method, c.path, c.token, ""); got != c.code {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, got, c.code)
		}
	}
}

// stalling sends head, then blocks until release is closed.
type stalling struct {
	head    []byte
	release chan struct{}
}

func (s *stalling) Read(p []byte) (int, error) {
	if len(s.head) > 0 {
		n := copy(p, s.head)
		s.head = s.head[n:]
		return n, nil
	}
	<-s.release
	return 0, io.EOF
}

func pendingCopies(f *fixture) int {
	svc := f.srv.Service()
	svc.copies.mu.Lock()
	defer svc.copies.mu.Unlock()
	return len(svc.copies.m)
}

// A node that stops sending is cut after the idle time: the owner's stream
// fails and the node's upload is refused.
func TestCopyOutStalledNodeTimesOut(t *testing.T) {
	f := deployedGalerie(t)
	f.srv.Service().copyIdle = 200 * time.Millisecond
	ctx := context.Background()
	ch := startCopy(ctx, f, "media", "big", 0)
	c := nextCopy(t, f.node, f.nodeID)
	body := &stalling{head: []byte("some bytes"), release: make(chan struct{})}
	defer close(body.release)
	done := make(chan error, 1)
	go func() { done <- f.node.AnswerCopy(ctx, f.nodeID, c.ID, CopyFile, body) }()
	if r := result(t, ch); r.err == nil {
		t.Errorf("owner read %q with no error from a stalled node", r.body)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Error("the stalled upload succeeded")
		}
	case <-time.After(testwait.Ceiling):
		t.Fatal("the stalled upload was never cut")
	}
}

// The owner leaving ends CopyOut at once, even while the node sends
// nothing.
func TestCopyOutOwnerGoneWhileNodeIsSlow(t *testing.T) {
	f := deployedGalerie(t)
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan error, 1)
	go func() {
		rc, _, err := f.owner.CopyOut(ctx, "galerie", "media", "big", 0)
		if err == nil {
			buf := make([]byte, 4)
			_, err = io.ReadFull(rc, buf)
			rc.Close()
		}
		got <- err
	}()
	c := nextCopy(t, f.node, f.nodeID)
	body := &stalling{head: []byte("head"), release: make(chan struct{})}
	defer close(body.release)
	go f.node.AnswerCopy(context.Background(), f.nodeID, c.ID, CopyFile, body)
	if err := <-got; err != nil {
		t.Fatal(err)
	}
	cancel()
	testwait.For(t, "CopyOut to stop waiting on the node after the owner left", func() bool { return pendingCopies(f) == 0 })
}

// Copying out of a volume needs secrets.read: a read-only actor is refused
// in the service, and a read-only token at the route.
func TestCopyOutNeedsSecrets(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	reader := Actor{Org: org, Name: "vera", Access: testAccess(org, "", RoleViewer)}
	err := f.srv.Service().CopyOut(ctx, reader, "galerie", "media", "a.txt", 0, io.Discard, func(string) {})
	if code, _ := ErrorStatus(err); code != http.StatusForbidden {
		t.Errorf("read-only CopyOut: %v, want 403", err)
	}
	tok := putToken(t, f.st, org, "", kindIntegration, "ci", []string{"read"}, time.Time{})
	if code, msg := postAs(t, f, http.MethodGet, "/v1/apps/galerie/volumes/media/files?path=a.txt", tok, ""); code != http.StatusForbidden {
		t.Errorf("read-only token GET files = %d %q, want 403", code, msg)
	}
}
