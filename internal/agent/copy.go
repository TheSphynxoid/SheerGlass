package agent

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/volumeread"
)

// Copy-out. The control plane hands out copies with the node's runs. For
// each one the agent reads a file or a directory of one of the volumes in
// its own current assignment (found by name; the directory comes from the
// agent's assignment, never from the copy) through volumeread, which never
// leaves the volume, never follows a symlink and never writes, and streams
// it to the control plane in one POST: the file as is, a directory as a
// tar. A read that would pass the copy's max is refused before anything is
// sent (a file) or cuts the upload (a tar), so the control plane never
// takes a short stream as whole. The agent's log names copies, volumes and
// paths only, never contents.

// maxActiveCopies is how many copies a node streams at once; more are
// refused (the owner may try again).
const maxActiveCopies = 4

// startCopies starts a goroutine for each copy not already in progress.
// It reads the current assignment, so it runs on the poll loop's goroutine.
func (a *Agent) startCopies(ctx context.Context, cs []api.NodeCopy) {
	for _, c := range cs {
		a.copyMu.Lock()
		if a.copying == nil {
			a.copying = map[string]bool{}
		}
		if a.copying[c.ID] {
			a.copyMu.Unlock()
			continue
		}
		busy := len(a.copying) >= maxActiveCopies
		a.copying[c.ID] = true
		a.copyMu.Unlock()
		dir, err := a.copyDir(c.Volume.Name)
		if busy {
			err = fmt.Errorf("the node is already sending %d copies; try again shortly", maxActiveCopies)
		}
		a.copyWG.Add(1)
		go func() {
			defer a.copyWG.Done()
			defer func() {
				a.copyMu.Lock()
				delete(a.copying, c.ID)
				a.copyMu.Unlock()
			}()
			a.copyOut(ctx, c, dir, err)
		}()
	}
}

// copyDir is the directory of the current assignment's volume name.
func (a *Agent) copyDir(name string) (string, error) {
	var v *model.VolumeSpec
	if a.current != nil {
		for i := range a.current.Volumes {
			if a.current.Volumes[i].Name == name {
				v = &a.current.Volumes[i]
				break
			}
		}
	}
	if v == nil {
		return "", fmt.Errorf("volume %s is not on this node", name)
	}
	dir, err := volume.Dir(a.DataRoot, *v)
	if err != nil {
		return "", fmt.Errorf("volume %s has no directory on this node", name)
	}
	return dir, nil
}

// copyOut answers copy c from volume directory dir, or with refusal when
// it is set.
func (a *Agent) copyOut(ctx context.Context, c api.NodeCopy, dir string, refusal error) {
	what := fmt.Sprintf("copy %s (%s %q)", c.ID, c.Volume.Name, c.Path)
	refuse := func(why error) {
		a.logf("sheerglass-agent: %s: refused: %v", what, why)
		if err := a.Client.RefuseCopy(ctx, a.NodeID, c.ID, why.Error()); err != nil && ctx.Err() == nil {
			a.logf("sheerglass-agent: %s: answer: %v", what, err)
		}
	}
	if refusal != nil {
		refuse(refusal)
		return
	}
	if c.Max <= 0 {
		refuse(errors.New("the copy has no max"))
		return
	}
	e, err := volumeread.Open(dir, c.Path)
	if err != nil {
		refuse(err)
		return
	}
	defer e.Close()
	if e.Kind == volumeread.KindFile && e.Size > c.Max {
		refuse(fmt.Errorf("%s is %d bytes, over the max of %d (raise it with --max, up to 2GiB)", c.Path, e.Size, c.Max))
		return
	}
	pr, pw := io.Pipe()
	produced := make(chan struct{})
	go func() {
		defer close(produced)
		var err error
		if e.Kind == volumeread.KindFile {
			err = copyFile(pw, e, c.Max)
		} else {
			err = volumeread.WriteTar(pw, e.Root, e.Dir, c.Max)
		}
		pw.CloseWithError(err) // nil ends the body; an error cuts the upload
	}()
	err = a.Client.AnswerCopy(ctx, a.NodeID, c.ID, e.Kind, pr)
	pr.CloseWithError(errors.New("upload ended")) // stops the reader if the upload ended first
	<-produced                                    // before e is closed
	if err != nil {
		if ctx.Err() == nil {
			a.logf("sheerglass-agent: %s: not sent: %v", what, err)
		}
		return
	}
	a.logf("sheerglass-agent: %s: sent (%s)", what, e.Kind)
}

// copyFile copies e's file to w, failing rather than send more than max
// bytes (the file may grow while it is read).
func copyFile(w io.Writer, e volumeread.Entry, max int64) error {
	if _, err := io.Copy(w, io.LimitReader(e.File, max)); err != nil {
		return err
	}
	var b [1]byte
	if n, _ := e.File.Read(b[:]); n > 0 {
		return fmt.Errorf("the file grew past the max of %d bytes while it was read", max)
	}
	return nil
}
