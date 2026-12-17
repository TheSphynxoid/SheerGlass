package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// AssignmentFile is the persisted assignment inside the state dir. It holds
// resolved env values, secrets included, so it is mode 0600.
const AssignmentFile = "assignment.json"

// NodeIDFile holds the node id written by join.
const NodeIDFile = "node-id"

// ServerPinFile holds the control plane's pin(s), one per line, as the join
// token carried it (written by join, read by run next to agent.yaml's
// server_pins).
const ServerPinFile = "server-pin"

// persist writes a to <dir>/assignment.json.
func persist(dir string, a *model.Assignment) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return WriteFileAtomic(filepath.Join(dir, AssignmentFile), b)
}

// loadPersisted reads <dir>/assignment.json; it returns nil, nil when there
// is none.
func loadPersisted(dir string) (*model.Assignment, error) {
	b, err := os.ReadFile(filepath.Join(dir, AssignmentFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var a model.Assignment
	if err := json.Unmarshal(b, &a); err != nil {
		// Never echo the content: it holds secret values.
		return nil, fmt.Errorf("%s is corrupt", AssignmentFile)
	}
	return &a, nil
}

// WriteFileAtomic replaces path with data, mode 0600, creating its directory
// with mode 0700. It writes a temp file in the same directory, syncs it and
// renames it over path, so a crash leaves either the old or the new file.
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil && !isWindows {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	err = os.Rename(tmp, path)
	// Windows refuses a rename over a file another process has open at that
	// moment (a reader); the window is brief, so wait it out.
	for i := 0; err != nil && isWindows && i < 20; i++ {
		time.Sleep(5 * time.Millisecond)
		err = os.Rename(tmp, path)
	}
	if err != nil {
		return err
	}
	ok = true
	syncDir(dir)
	return nil
}

// syncDir makes a rename durable where the platform allows it.
func syncDir(dir string) {
	if isWindows {
		return
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

// ErrStateBelongsToOtherNode is returned by PrepareJoin when the state dir
// holds an assignment for a different node id.
var ErrStateBelongsToOtherNode = errors.New("state dir holds another node's assignment")

// PrepareJoin checks the state dir before a join's node id is written.
// When assignment.json exists and the node id changes (for example the
// control plane was reset and handed out a new id), it refuses unless reset,
// in which case it moves the file to assignment.json.bak-<unix seconds>.
// The old id is read from node-id, else from the assignment itself.
func PrepareJoin(stateDir, newID string, reset bool, now time.Time) error {
	path := filepath.Join(stateDir, AssignmentFile)
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	oldID := ""
	if b, err := os.ReadFile(filepath.Join(stateDir, NodeIDFile)); err == nil {
		oldID = strings.TrimSpace(string(b))
	} else if a, err := loadPersisted(stateDir); err == nil && a != nil {
		oldID = a.NodeID
	}
	if oldID == newID {
		return nil
	}
	if !reset {
		return fmt.Errorf("%w: %s is for node %q but the control plane registered this machine as %q; "+
			"rerun join with --reset-state to set it aside, with a new token from `sheerglassd join-token --replace <node name>` "+
			"(the control plane has registered this name)", ErrStateBelongsToOtherNode, path, oldID, newID)
	}
	bak := fmt.Sprintf("%s.bak-%d", path, now.Unix())
	if err := os.Rename(path, bak); err != nil {
		return err
	}
	syncDir(stateDir)
	return nil
}

// oldAssignmentRe is the name PrepareJoin gives an assignment it sets aside.
var oldAssignmentRe = regexp.MustCompile(`^` + regexp.QuoteMeta(AssignmentFile) + `\.bak-[0-9]+$`)

// removeOldAssignments removes the assignments a join set aside: they hold
// secret values, and once the current one is applied nothing needs them.
// Only regular files of that name go, never assignment.json or a node key. It
// returns the names it removed.
func removeOldAssignments(dir string) (removed []string, err error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, e := range ents {
		if !oldAssignmentRe.MatchString(e.Name()) || !e.Type().IsRegular() {
			continue
		}
		p := filepath.Join(dir, e.Name())
		zeroKeyFile(p)
		if err := os.Remove(p); err != nil {
			errs = append(errs, err)
			continue
		}
		removed = append(removed, e.Name())
	}
	if len(removed) > 0 {
		syncDir(dir)
	}
	return removed, errors.Join(errs...)
}

// zeroKeyFile overwrites the file at p with zeros, in place, and flushes it,
// before it is removed. On an SSD or a copy-on-write file system the old
// blocks may stay all the same.
func zeroKeyFile(p string) {
	f, err := os.OpenFile(p, os.O_WRONLY, 0)
	if err != nil {
		return
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil {
		_, _ = f.Write(make([]byte, fi.Size()))
		_ = f.Sync()
	}
}
