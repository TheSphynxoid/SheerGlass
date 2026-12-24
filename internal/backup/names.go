package backup

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// NamesKeyFile, in the agent's state folder, is the random key the names of
// repositories in StateFile are made with. Without it nobody who reads that
// file can test a guessed repository URL (with its password) against a name.
const NamesKeyFile = "names.key"

// Namer names repositories with a key of its own (HMAC-SHA256).
type Namer struct {
	key []byte
	// ephemeral: the key lives in this process only, so nothing is
	// migrated to names made with it.
	ephemeral bool
}

// ErrNamesKeyReplaced is RepoNamer's error, beside a usable Namer, when the
// key file couldn't be read: it was set aside and a new one made.
var ErrNamesKeyReplaced = errors.New("the key of the repositories' names could not be read")

// RepoNamer is the Namer of the key in dir, made (0600) when there is none.
// One that can't be read, or is damaged, is set aside (names.key.bad-<time>)
// and a new one made: the Namer is then returned with ErrNamesKeyReplaced,
// for the caller to log. The names then change once, and at worst a
// repository's check, prune or size measurement runs early.
func RepoNamer(dir string) (*Namer, error) {
	p := filepath.Join(dir, NamesKeyFile)
	b, err := os.ReadFile(p)
	if err == nil && len(b) == 32 {
		return &Namer{key: b}, nil
	}
	var replaced error
	if !errors.Is(err, os.ErrNotExist) {
		why := "it is damaged"
		if err != nil {
			why = err.Error()
		}
		bad := fmt.Sprintf("%s.bad-%d", p, time.Now().Unix())
		if rerr := os.Rename(p, bad); rerr != nil {
			return nil, fmt.Errorf("%w (%s), and it can't be set aside: %v", ErrNamesKeyReplaced, why, rerr)
		}
		replaced = fmt.Errorf("%w (%s): it was set aside as %s, and a new one made", ErrNamesKeyReplaced, why, bad)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, "."+NamesKeyFile+".tmp-*")
	if err != nil {
		return nil, err
	}
	_, err = tmp.Write(key)
	if err == nil {
		err = tmp.Chmod(0o600)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), p)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return nil, fmt.Errorf("write %s: %w", p, err)
	}
	syncFolder(dir)
	return &Namer{key: key}, replaced
}

// syncFolder flushes dir's names, where the system allows it.
func syncFolder(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// ephemeralNamer is a Namer whose key lives in this process only: for names
// that are never written down (the control plane's own state backup), or an
// agent whose key file can't be written.
func ephemeralNamer() *Namer {
	key := make([]byte, 32)
	_, _ = rand.Read(key) // never fails
	return &Namer{key: key, ephemeral: true}
}

// Name is repo's name: "repo:" and 32 hex digits.
func (n *Namer) Name(repo string) string {
	m := hmac.New(sha256.New, n.key)
	m.Write([]byte(repo))
	return "repo:" + hex.EncodeToString(m.Sum(nil)[:16])
}

// WasNamed reports whether old is repo's name from before names were keyed.
func (n *Namer) WasNamed(old, repo string) bool { return old == repoKey(repo) }

// keyedRe is the form of a keyed name (Namer.Name).
var keyedRe = regexp.MustCompile(`^repo:[0-9a-f]{32}$`)

// zeroFile overwrites the file at p with zeros, in place, and flushes it. On
// an SSD or a copy-on-write file system the old blocks may stay all the same.
func zeroFile(p string) {
	f, err := os.OpenFile(p, os.O_WRONLY, 0)
	if err != nil {
		return
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Mode().IsRegular() {
		_, _ = f.Write(make([]byte, fi.Size()))
		_ = f.Sync()
	}
}

// unkeyedRe is the form of a name from before names were keyed (repoKey).
var unkeyedRe = regexp.MustCompile(`^repo:[0-9a-f]{16}$`)

// migrateNames carries the state of each repository jobs back up to from its
// unkeyed name to its keyed one, the jobs' sizes too, and then drops every
// unkeyed name left, so the file holds none. It runs once there are jobs,
// and saves what it changed.
func (s *Scheduler) migrateNames(jobs []model.BackupJob) {
	if len(jobs) == 0 || s.namesMigrated {
		return
	}
	s.namesMigrated = true
	s.Restic.keyOf(model.BackupTarget{}) // makes Names
	if s.Restic.Names.ephemeral {
		// Names that are lost at the next start: the state stays as it is.
		return
	}
	changed := false
	current := map[string]bool{}
	for _, j := range jobs {
		for _, t := range j.Targets {
			repo, err := s.Restic.Repo(t)
			if err != nil {
				continue
			}
			old, name := repoKey(repo), s.Restic.keyOf(t)
			current[name] = true
			if st, ok := s.state[old]; ok {
				if s.state[name] == nil {
					s.state[name] = st
				}
				delete(s.state, old)
				changed = true
			}
			if js := s.state[key(j)]; js != nil {
				if sz, ok := js.Sizes[old]; ok {
					if js.Sizes[name] == nil {
						js.Sizes[name] = sz
					}
					delete(js.Sizes, old)
					changed = true
				}
			}
		}
	}
	// Every unkeyed name goes, and every keyed one no job names now (of a
	// key that was replaced, or a repository given up).
	gone := func(k string) bool { return unkeyedRe.MatchString(k) || keyedRe.MatchString(k) && !current[k] }
	hadUnkeyed := false
	for k, st := range s.state {
		if gone(k) {
			hadUnkeyed = hadUnkeyed || unkeyedRe.MatchString(k)
			delete(s.state, k)
			changed = true
			continue
		}
		for sk := range st.Sizes {
			if gone(sk) {
				hadUnkeyed = hadUnkeyed || unkeyedRe.MatchString(sk)
				delete(st.Sizes, sk)
				changed = true
			}
		}
	}
	if hadUnkeyed {
		// The file held hashes a guess can be tested against: its blocks are
		// overwritten before it is replaced.
		zeroFile(filepath.Join(s.StateDir, StateFile))
	}
	if changed {
		if err := s.save(); err != nil {
			s.logf("sheerglass-agent: save backup state: %v", err)
		}
	}
}
