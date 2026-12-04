package upgrade

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

// Why a version is on the skip list.
const (
	SkipFailed         = "failed"          // an upgrade to it failed
	SkipRolledBack     = "rolled_back"     // an upgrade to it was rolled back
	SkipManualRollback = "manual_rollback" // the owner rolled back from it
)

// MaxSkipped bounds skipped.json: the newest entries are kept.
const MaxSkipped = 50

// SkippedEntry is one version automatic updates must not install.
type SkippedEntry struct {
	Version string    `json:"version"`
	Reason  string    `json:"reason"`
	At      time.Time `json:"at"`
}

type skippedFile struct {
	Versions []SkippedEntry `json:"versions"`
}

var skipReasons = map[string]bool{SkipFailed: true, SkipRolledBack: true, SkipManualRollback: true}

// ReadSkipped reads skipped.json at path; a missing file is an empty list.
func ReadSkipped(path string) ([]SkippedEntry, error) {
	b, err := readSkippedFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := release.StrictObjectKeys(b, "versions"); err != nil {
		return nil, fmt.Errorf("%s: not valid JSON with only versions", path)
	}
	var f skippedFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: a value of the wrong type", path)
	}
	for _, e := range f.Versions {
		if !release.ValidVersion(e.Version) || !skipReasons[e.Reason] {
			return nil, fmt.Errorf("%s: an entry with a bad version or reason", path)
		}
	}
	return f.Versions, nil
}

// SkippedSet is the versions in skipped.json. A missing file is an empty
// set and no error; an unreadable one is an error (callers that must not
// act without the list fail closed on it).
func SkippedSet(path string) (map[string]bool, error) {
	es, err := ReadSkipped(path)
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, e := range es {
		set[e.Version] = true
	}
	return set, nil
}

// AddSkipped adds version to skipped.json at path (replacing its earlier
// entry), keeping the newest MaxSkipped. An unreadable file is replaced;
// lost then says why its earlier entries were lost (the add still succeeded).
func AddSkipped(path, version, reason string, now time.Time) (lost, err error) {
	if !release.ValidVersion(version) || !skipReasons[reason] {
		return nil, errors.New("skipped: bad version or reason")
	}
	old, lost := ReadSkipped(path)
	out := make([]SkippedEntry, 0, len(old)+1)
	for _, e := range old {
		if e.Version != version {
			out = append(out, e)
		}
	}
	out = append(out, SkippedEntry{Version: version, Reason: reason, At: now.UTC()})
	if len(out) > MaxSkipped {
		out = out[len(out)-MaxSkipped:]
	}
	b, err := json.MarshalIndent(skippedFile{Versions: out}, "", "  ")
	if err != nil {
		return lost, err
	}
	return lost, writeAtomic(path, append(b, '\n'), 0o644)
}

// readSkippedFile reads skipped.json without following a symbolic link or
// blocking on a FIFO, and only a regular file of at most maxStateFile bytes.
func readSkippedFile(path string) ([]byte, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() > maxStateFile {
		return nil, fmt.Errorf("%s is too large", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxStateFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxStateFile {
		return nil, fmt.Errorf("%s is too large", path)
	}
	return b, nil
}
