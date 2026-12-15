package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/volumeread"
)

// Copy-out. The owner asks for a file or a directory of an app's volume;
// the server keeps the request in memory only, wakes the node holding the
// app, and waits up to 60 s for it to answer. The node fetches the copy
// with its runs and answers with one POST whose raw body (the file, or a
// tar of the directory) the server pipes straight into the owner's
// response: nothing is buffered beyond a small chunk, nothing is stored.
// A node answer that fails half-way aborts the owner's response, so a cut
// stream is never taken as whole. The read is audited as volume.read with
// the app, volume and path; never the contents.

// Copy kinds (X-SheerGlass-Kind).
const (
	CopyFile = volumeread.KindFile
	CopyTar  = volumeread.KindTar
)

const (
	// HeaderCopyKind carries the kind of a copy's body, on the node's
	// answer and on the owner's response.
	HeaderCopyKind = "X-SheerGlass-Kind"
	// HeaderCopyError carries the node's refusal of a copy (no body).
	HeaderCopyError = "X-SheerGlass-Error"
	// DefaultCopyMax is a copy's default and largest max: 2 GiB.
	DefaultCopyMax int64 = 2 << 30
	// copySlack is what a node's answer may carry past max (a tar's
	// headers are counted in max by the node; this is a margin).
	copySlack = 1 << 20
	// defaultCopyWait is how long the owner waits for the node to answer.
	defaultCopyWait = 60 * time.Second
	// defaultCopyIdle is how long either side of a copy may go without
	// moving a byte (the node sending, the owner taking) before it is cut.
	defaultCopyIdle = 2 * time.Minute
	// maxCopyError caps a node's refusal message.
	maxCopyError = 300
)

// errCopyOwnerGone ends a node's upload when the owner stopped reading.
var errCopyOwnerGone = errors.New("the owner stopped reading")

// copyTable holds the pending copies. Only CopyOut adds and removes them.
type copyTable = pendingTable[NodeCopy, copyAnswer]

func newCopyTable() *copyTable { return newPendingTable[NodeCopy, copyAnswer]() }

// pendingCopy is one copy between the owner's request and the node's
// answer. The node's handler writes the body into pw; the owner reads pr.
type pendingCopy = pending[NodeCopy, copyAnswer]

// copyAnswer is the head of the node's answer: its kind, or its refusal.
type copyAnswer struct{ kind, refusal string }

// canReadVolume admits who may copy files out of app's volume: secrets.read
// on it, since a volume may hold keys and credentials.
func (s *Service) canReadVolume(ctx context.Context, a Actor, app string) error {
	return s.can(ctx, a, authz.SecretsRead, app)
}

// handleCopyOut answers GET /v1/apps/{app}/volumes/{volume}/files?path=&max=
// (Service.CopyOut): the raw file or tar, its kind in X-SheerGlass-Kind.
func (s *Server) handleCopyOut(w http.ResponseWriter, r *http.Request, p principal) {
	app, ok := appName(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	max := DefaultCopyMax
	if v := q.Get("max"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			writeError(w, http.StatusBadRequest, "max must be a number of bytes (1 or more)")
			return
		}
		max = n
	}
	rc := http.NewResponseController(w)
	defer rc.SetWriteDeadline(time.Time{}) // a kept-alive connection serves on without it
	started := false
	setKind := func(kind string) {
		w.Header().Set(HeaderCopyKind, kind)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_ = rc.Flush()
		started = true
	}
	err := s.CopyOut(r.Context(), p.as(r.Context()), app, r.PathValue("volume"), q.Get("path"), max,
		flushWriter{w: w, rc: rc, idle: s.idle()}, setKind)
	switch {
	case err == nil:
	case started:
		// The body is cut: abort the response so the client sees an
		// error, not a short file that looks whole.
		panic(http.ErrAbortHandler)
	case r.Context().Err() != nil:
		// The owner left.
	default:
		serviceError(w, err)
	}
}

// flushWriter flushes after every write, so the owner gets each chunk as
// it arrives; an owner that takes nothing for idle fails the write.
type flushWriter struct {
	w    io.Writer
	rc   *http.ResponseController
	idle time.Duration
}

// FlushWriter is the copy's writer for w, as handleCopyOut streams it:
// each chunk flushed as it arrives, each write failed after idle without
// the reader taking it (0: the default, 2 minutes). The web UI's download
// streams through it too.
func FlushWriter(w http.ResponseWriter, idle time.Duration) io.Writer {
	if idle <= 0 {
		idle = defaultCopyIdle
	}
	return flushWriter{w: w, rc: http.NewResponseController(w), idle: idle}
}

func (f flushWriter) Write(p []byte) (int, error) {
	_ = f.rc.SetWriteDeadline(time.Now().Add(f.idle))
	n, err := f.w.Write(p)
	if err == nil {
		err = f.rc.Flush()
	}
	return n, err
}

// CopyOut copies path (slash-separated, relative to the volume; "" for all
// of it) out of volume (a volume resource) of app to w: a regular file as
// is, a directory as a tar stream, at most max bytes (1 to 2 GiB; 0 means
// 2 GiB). It audits volume.read (app, volume, path), wakes the node holding
// the app and waits up to 60 s for its answer (KindUnavailable after that).
// setKind is called with CopyFile or CopyTar before the first byte reaches
// w; after it, an error means the stream was cut. The node's refusal is
// KindConflict, carrying its message.
func (s *Service) CopyOut(ctx context.Context, a Actor, app, volume, path string, max int64, w io.Writer, setKind func(string)) error {
	ctx = a.with(ctx)
	if err := refuseAgent(a, "CopyOut"); err != nil {
		return err
	}
	if err := s.canReadVolume(ctx, a, app); err != nil {
		return err
	}
	if err := s.requireMember(ctx, a, "CopyOut"); err != nil {
		return err
	}
	if err := checkApp(app); err != nil {
		return err
	}
	if !appNameRe.MatchString(volume) {
		return serviceErr(KindInvalid, "volume name %q must match %s", volume, appNameRe)
	}
	clean, err := volumeread.CleanPath(path)
	if err != nil {
		return serviceErr(KindInvalid, "%s", err.Error())
	}
	if max == 0 {
		max = DefaultCopyMax
	}
	if max < 0 || max > DefaultCopyMax {
		return serviceErr(KindInvalid, "max must be between 1 byte and 2 GiB")
	}
	sc, err := s.scope(ctx, a, authz.SecretsRead)
	if err != nil {
		return err
	}
	// The app's id first (see refuseChanging).
	appID, err := readAppID(ctx, sc, app)
	if err != nil {
		return err
	}
	s.heldHook(heldRead, app)
	node, vs, err := s.copyVolume(ctx, sc, app, volume)
	if err != nil {
		return err
	}
	id, err := newPendingID("cp-")
	if err != nil {
		return err
	}
	s.heldHook(heldTx, app)
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := s.refuseChanging(ctx, sc.In(tx), app, appID); err != nil {
			return err
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "volume.read",
			Target: app + "/" + volume, App: app, Data: map[string]any{"app": app, "volume": volume, "path": clean, "max": max, "node": node, "copy": id}})
		return err
	})
	if err != nil {
		return err
	}

	pc := newPending[NodeCopy, copyAnswer](a.Org, node, id, NodeCopy{ID: id, Volume: vs, Path: clean, Max: max})
	pr := pc.pr
	s.copies.add(pc)
	defer func() {
		s.copies.drop(pc)
		pr.CloseWithError(errCopyOwnerGone) // the node's upload, if any, fails now
	}()
	// The owner leaving wakes a read blocked on a slow node at once.
	stopAfter := context.AfterFunc(ctx, func() { pr.CloseWithError(errCopyOwnerGone) })
	defer stopAfter()
	s.wake.notify(nodeKey(node))

	wait := s.copyWait
	if wait <= 0 {
		wait = defaultCopyWait
	}
	timer := s.waitClock().NewTimer(wait)
	defer timer.Stop()
	var ans copyAnswer
	select {
	case ans = <-pc.answer:
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C():
		// An answer may have been claimed just now: take it if so.
		if !s.copies.drop(pc) {
			return serviceErr(KindUnavailable, "the node holding %s did not answer within %s; is its agent running?", app, wait)
		}
		ans = <-pc.answer
	}
	if ans.refusal != "" {
		return serviceErr(KindConflict, "the node could not read %s:%s/%s: %s", app, volume, clean, ans.refusal)
	}
	setKind(ans.kind)
	buf := make([]byte, 32<<10)
	for {
		n, rerr := pr.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if errors.Is(rerr, io.EOF) {
			return nil
		}
		if rerr != nil {
			return rerr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}

// copyVolume finds the node holding app and the spec of its volume
// resource volume, from the app's live fragments.
func (s *Service) copyVolume(ctx context.Context, sc *store.Scoped, app, volume string) (string, model.VolumeSpec, error) {
	sp, err := storedApp(ctx, sc, app)
	if err != nil {
		return "", model.VolumeSpec{}, err
	}
	if sp == nil {
		return "", model.VolumeSpec{}, serviceErr(KindNotFound, "app %q has no spec", app)
	}
	res, ok := sp.Resources[volume]
	if !ok {
		return "", model.VolumeSpec{}, serviceErr(KindNotFound, "app %q has no resource %q", app, volume)
	}
	if res.Volume == nil {
		return "", model.VolumeSpec{}, serviceErr(KindInvalid, "resource %q of %s is not a volume", volume, app)
	}
	rec, _, err := recordedNames(ctx, sc, app)
	if err != nil {
		return "", model.VolumeSpec{}, err
	}
	want, ok := findRecorded(rec, names.Volume, volume)
	if !ok {
		return "", model.VolumeSpec{}, serviceErr(KindNotFound, "volume %q of %s is not deployed on any node: deploy the app first", volume, app)
	}
	frags, err := appFragments(ctx, sc, app)
	if err != nil {
		return "", model.VolumeSpec{}, err
	}
	for _, fr := range frags {
		var f model.Assignment
		if err := json.Unmarshal([]byte(fr.fragment), &f); err != nil {
			return "", model.VolumeSpec{}, fmt.Errorf("fragment %s on %s: %w", app, fr.node, err)
		}
		for _, v := range f.Volumes {
			if v.Name == want {
				return fr.node, v, nil
			}
		}
	}
	return "", model.VolumeSpec{}, serviceErr(KindNotFound, "volume %q of %s is not deployed on any node: deploy the app first", volume, app)
}

// handleCopyAnswer answers POST /v1/nodes/{id}/copies/{copy}: the node's
// answer to a copy it was handed, either X-SheerGlass-Error (no body) or
// X-SheerGlass-Kind and the raw body, at most the copy's max plus 1 MiB.
// The body goes straight to the owner; 204 once all of it went. 404 for a
// copy that is not this node's, not handed out or already answered; 410
// when the owner stopped reading; 413 past the limit.
func (s *Server) handleCopyAnswer(w http.ResponseWriter, r *http.Request, p principal) {
	ans := copyAnswer{kind: r.Header.Get(HeaderCopyKind), refusal: copyRefusal(r.Header.Get(HeaderCopyError))}
	if ans.refusal == "" && ans.kind != CopyFile && ans.kind != CopyTar {
		writeError(w, http.StatusBadRequest, "X-SheerGlass-Kind must be file or tar, or X-SheerGlass-Error set")
		return
	}
	orgs, err := s.nodeScope(p).Orgs(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	pc := s.copies.claim(orgs, p.nodeID, r.PathValue("copy"), ans)
	if pc == nil {
		writeError(w, http.StatusNotFound, "no such copy")
		return
	}
	if ans.refusal != "" {
		pc.pw.Close()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	defer http.NewResponseController(w).SetReadDeadline(time.Time{})
	body := &idleReader{r: http.MaxBytesReader(w, r.Body, pc.req.Max+copySlack), rc: http.NewResponseController(w), idle: s.idle()}
	_, err = io.Copy(pc.pw, body)
	var tooBig *http.MaxBytesError
	switch {
	case err == nil:
		pc.pw.Close()
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, errCopyOwnerGone), errors.Is(err, io.ErrClosedPipe):
		writeError(w, http.StatusGone, "the owner stopped reading")
	case errors.As(err, &tooBig):
		pc.pw.CloseWithError(err)
		writeError(w, http.StatusRequestEntityTooLarge, "the copy is over its max")
	default:
		pc.pw.CloseWithError(err)
		writeError(w, http.StatusBadRequest, "could not read the copy (stalled, or cut short)")
	}
}

// copyRefusal is a node's refusal message made safe for a header and an
// error: printable characters only, at most maxCopyError bytes.
func copyRefusal(msg string) string {
	msg = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, msg)
	return truncateText(strings.TrimSpace(msg), maxCopyError)
}

// idle is how long a copy's peer may stall (defaultCopyIdle unless a test
// set copyIdle).
func (s *Service) idle() time.Duration {
	if s.copyIdle > 0 {
		return s.copyIdle
	}
	return defaultCopyIdle
}

// idleReader reads a node's upload, failing a read that waits more than
// idle for a byte: a stalled node does not hold the owner forever. cut
// fails the read in progress and every later one at once.
type idleReader struct {
	r    io.Reader
	rc   *http.ResponseController
	idle time.Duration

	mu       sync.Mutex
	cutErr   error // set by cut
	finished bool  // the handler is done: cut does nothing
	eof      bool  // the upload was read whole: cut does nothing
}

func (i *idleReader) Read(p []byte) (int, error) {
	i.mu.Lock()
	if i.cutErr != nil {
		i.mu.Unlock()
		return 0, i.cutErr
	}
	_ = i.rc.SetReadDeadline(time.Now().Add(i.idle))
	i.mu.Unlock()
	k, err := i.r.Read(p)
	if err != nil {
		i.mu.Lock()
		if i.cutErr != nil {
			err = i.cutErr
		} else if err == io.EOF {
			// The whole upload is read (the server's background read starts
			// now): a cut from here on would only leave a past read deadline
			// that cancels the connection's context, so cut does nothing.
			i.eof = true
		}
		i.mu.Unlock()
	}
	return k, err
}

// cut makes the read in progress and every later one fail with err, by
// moving the connection's read deadline to now: the connection is closed
// after the answer rather than its unread body drained. It does nothing
// once finish was called.
func (i *idleReader) cut(err error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.finished || i.eof || i.cutErr != nil {
		return
	}
	i.cutErr = err
	_ = i.rc.SetReadDeadline(time.Now())
}

// finish ends cut's effect for the handler's return; it reports whether
// the upload was cut, when the read deadline must stay in the past so the
// server does not drain the rest of the upload before answering.
func (i *idleReader) finish() (wasCut bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.finished = true
	return i.cutErr != nil
}
