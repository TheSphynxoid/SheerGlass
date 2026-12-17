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

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// NamesKeyFile, in the agent's state folder, is the random key the names of
// repositories in StateFile are made with. Without it nobody who reads that
// file can test a guessed repository URL (with its password) against a name.
const NamesKeyFile = "names.key"

// Namer names repositories with a key of its own (HMAC-SHA256).
type Namer struct{ key []byte }

// RepoNamer is the Namer of the key in dir, made (0600) when there is none or
// it is damaged: the names then change once, and at worst a repository's
// check, prune or size measurement runs early.
func RepoNamer(dir string) (*Namer, error) {
	p := filepath.Join(dir, NamesKeyFile)
	b, err := os.ReadFile(p)
	if err == nil && len(b) == 32 {
		return &Namer{key: b}, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", p, err)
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
	return &Namer{key: key}, nil
}

// ephemeralNamer is a Namer whose key lives in this process only: for names
// that are never written down (the control plane's own state backup).
func ephemeralNamer() *Namer {
	key := make([]byte, 32)
	_, _ = rand.Read(key) // never fails
	return &Namer{key: key}
}

// Name is repo's name: "repo:" and 32 hex digits.
func (n *Namer) Name(repo string) string {
	m := hmac.New(sha256.New, n.key)
	m.Write([]byte(repo))
	return "repo:" + hex.EncodeToString(m.Sum(nil)[:16])
}

// WasNamed reports whether old is repo's name from before names were keyed.
func (n *Namer) WasNamed(old, repo string) bool { return old == repoKey(repo) }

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
	changed := false
	for _, j := range jobs {
		for _, t := range j.Targets {
			repo, err := s.Restic.Repo(t)
			if err != nil {
				continue
			}
			old, name := repoKey(repo), s.Restic.keyOf(t)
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
	for k, st := range s.state {
		if unkeyedRe.MatchString(k) {
			delete(s.state, k)
			changed = true
			continue
		}
		for sk := range st.Sizes {
			if unkeyedRe.MatchString(sk) {
				delete(st.Sizes, sk)
				changed = true
			}
		}
	}
	if changed {
		if err := s.save(); err != nil {
			s.logf("sheerglass-agent: save backup state: %v", err)
		}
	}
}
