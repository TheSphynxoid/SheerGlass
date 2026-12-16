// Package startup tells how far a starting sheerglassd is: bringing its database
// up to date can take minutes. The file works while nothing listens yet, and
// the upgrader, which is root, reads it.
package startup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// File is the progress file's name in the state folder.
const File = "start-progress.json"

// The phases of a start, in order. Failed can follow any of them.
const (
	Migrating = "migrating" // the old values are being encrypted
	Checking  = "checking"  // each is opened again and compared
	Scrubbing = "scrubbing" // the old plain text is being removed from the file
	Ready     = "ready"
	Failed    = "failed"
)

var phases = []string{Migrating, Checking, Scrubbing, Ready, Failed}

// maxFile bounds what Read reads.
const maxFile = 4 << 10

// Progress is how far a start is. Done and Total count rows, and are 0 where
// that can't be told. It holds no text but the words above and the version.
type Progress struct {
	Version   string    `json:"version"`
	Phase     string    `json:"phase"`
	Done      int64     `json:"done"`
	Total     int64     `json:"total"`
	UpdatedAt time.Time `json:"updated_at"`
}

var versionForm = regexp.MustCompile(`^[A-Za-z0-9.+-]{0,64}$`)

func (p Progress) check() error {
	switch {
	case !slices.Contains(phases, p.Phase):
		return errors.New("startup: the phase is none of those of a start")
	case !versionForm.MatchString(p.Version):
		return errors.New("startup: the version is not one")
	case p.Done < 0 || p.Total < 0:
		return errors.New("startup: the counts are not counts")
	}
	return nil
}

// Write puts p into dir's progress file, replacing it whole, mode 0600.
func Write(dir string, p Progress) error {
	if err := p.check(); err != nil {
		return err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+File+".*") // 0600
	if err != nil {
		return fmt.Errorf("startup: %w", err)
	}
	_, err = f.Write(append(b, '\n'))
	err = errors.Join(err, f.Close())
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(dir, File))
	}
	if err != nil {
		os.Remove(f.Name())
		return fmt.Errorf("startup: %w", err)
	}
	return nil
}

// Read is dir's progress file, which must be a regular file of at most 4 KiB
// and no link: whoever runs as the server's user can put anything there. The
// error is os.ErrNotExist when there is none.
func Read(dir string) (Progress, error) {
	f, err := openNoFollow(filepath.Join(dir, File))
	if err != nil {
		return Progress{}, fmt.Errorf("startup: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return Progress{}, fmt.Errorf("startup: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return Progress{}, errors.New("startup: the progress file is not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return Progress{}, fmt.Errorf("startup: %w", err)
	}
	if len(b) > maxFile {
		return Progress{}, errors.New("startup: the progress file is too large")
	}
	var p Progress
	if err := json.Unmarshal(b, &p); err != nil {
		return Progress{}, errors.New("startup: the progress file does not parse") // err would quote it
	}
	if err := p.check(); err != nil {
		return Progress{}, err
	}
	return p, nil
}

// refreshEvery is how often a Reporter writes the file while a start goes on,
// so that a reader can tell a long phase from a server that died.
const refreshEvery = 2 * time.Second

// Reporter keeps the progress file of one start.
type Reporter struct {
	dir  string
	clk  clock.Clock
	logf func(format string, args ...any)

	mu     sync.Mutex
	now    Progress
	failed bool // a write did, and was logged
	ended  bool
	stop   chan struct{}
	done   chan struct{}
}

// NewReporter starts reporting to dir for a server of version, until End.
// Nothing is written before the first Phase.
func NewReporter(dir, version string, clk clock.Clock, logf func(string, ...any)) *Reporter {
	if !versionForm.MatchString(version) {
		version = ""
	}
	r := &Reporter{dir: dir, clk: clk, logf: logf, now: Progress{Version: version}, stop: make(chan struct{}), done: make(chan struct{})}
	go r.refresh()
	return r
}

func (r *Reporter) refresh() {
	defer close(r.done)
	t := r.clk.NewTimer(refreshEvery)
	defer t.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-t.C():
			r.mu.Lock()
			if r.now.Phase != "" && !r.ended {
				r.write()
			}
			r.mu.Unlock()
			t.Reset(refreshEvery)
		}
	}
}

// write writes r.now; r.mu is held. A failure stops nothing.
func (r *Reporter) write() {
	r.now.UpdatedAt = r.clk.Now().UTC()
	if err := Write(r.dir, r.now); err != nil && !r.failed {
		r.failed = true
		r.logf("sheerglassd: the progress of this start can't be written; the start goes on: %v", err)
	}
}

// Phase reports phase with done of total. A new phase is written at once, a
// step of the same one within refreshEvery.
func (r *Reporter) Phase(phase string, done, total int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended {
		return
	}
	fresh := r.now.Phase != phase
	r.now.Phase, r.now.Done, r.now.Total = phase, done, total
	if fresh {
		r.write()
	}
}

// Now is the latest progress. Its Phase is "" before the first.
func (r *Reporter) Now() Progress {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.now
}

// End reports phase, Ready or Failed, as the last one. Only the first End
// counts.
func (r *Reporter) End(phase string) { r.end(phase) }

// Stop ends the reports where they are: the server was told to stop while it
// started, which is no failure. The file then isn't refreshed any more.
func (r *Reporter) Stop() { r.end("") }

func (r *Reporter) end(phase string) {
	r.mu.Lock()
	if r.ended {
		r.mu.Unlock()
		return
	}
	r.ended = true
	if phase != "" {
		r.now.Phase, r.now.Done, r.now.Total = phase, 0, 0
		r.write()
	}
	close(r.stop)
	r.mu.Unlock()
	<-r.done
}
