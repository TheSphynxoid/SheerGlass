package upgrade

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/TheSphynxoid/sheerglass/internal/safefile"
	"io"
	"os"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

// The states of an upgrade asked for through a request file, in
// /var/lib/sheerglass-update/status.json.
const (
	StateRequested  = "requested"   // sheerglassd wrote the request
	StateFetching   = "fetching"    // the root side is downloading the release
	StateVerified   = "verified"    // downloaded and verified; the new release's upgrade starts
	StateUpgrading  = "upgrading"   // the new release's upgrade runs
	StateCompleted  = "completed"   // the upgrade finished (or the box already ran the release)
	StateFailed     = "failed"      // refused, or failed with nothing left changed
	StateRolledBack = "rolled_back" // a part failed its checks and was rolled back
)

var states = map[string]bool{StateRequested: true, StateFetching: true, StateVerified: true, StateUpgrading: true,
	StateCompleted: true, StateFailed: true, StateRolledBack: true}

// Status is the last upgrade request's progress. Written by root, read by
// sheerglassd for the UI and the CLI.
type Status struct {
	State   string    `json:"state"`
	From    string    `json:"from"`    // the running version when asked
	To      string    `json:"to"`      // the version asked for
	Message string    `json:"message"` // why it failed, or what happened
	Backup  string    `json:"backup"`  // the upgrade's backup directory, once known
	Auto    bool      `json:"auto"`    // an automatic patch update
	At      time.Time `json:"at"`

	// CutOffIn is set by ReadSettled, and never stored: the state in the
	// file, which says that an upgrade runs, when none does.
	CutOffIn string `json:"-"`
}

// Latest is the newest published release the box saw, in
// /var/lib/sheerglass-update/latest.json.
type Latest struct {
	Version   string    `json:"version"`
	CheckedAt time.Time `json:"checked_at"`
}

// Request is the upgrade request sheerglassd writes for the root side, in
// /var/lib/sheerglassd/upgrade-request.json. Only Version is acted on.
type Request struct {
	Version string `json:"version"`
	Auto    bool   `json:"auto"`
	By      string `json:"by"` // who asked, for the log
}

// MaxRequestSize is the largest request file read.
const MaxRequestSize = 1024

// maxStateFile bounds status.json and latest.json.
const maxStateFile = 64 << 10

// WriteStatus writes s to path atomically, mode 0644.
func WriteStatus(path string, s Status) error {
	if !states[s.State] {
		return fmt.Errorf("unknown upgrade state %q", s.State)
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(b, '\n'), 0o644)
}

// ReadStatus reads status.json.
func ReadStatus(path string) (*Status, error) {
	var s Status
	if err := readJSON(path, &s); err != nil {
		return nil, err
	}
	if !states[s.State] {
		return nil, fmt.Errorf("%s: unknown state", path)
	}
	return &s, nil
}

// WriteLatest writes l to path atomically, mode 0644.
func WriteLatest(path string, l Latest) error {
	if !release.ValidVersion(l.Version) {
		return errors.New("latest release: invalid version")
	}
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(b, '\n'), 0o644)
}

// ReadLatest reads latest.json.
func ReadLatest(path string) (*Latest, error) {
	var l Latest
	if err := readJSON(path, &l); err != nil {
		return nil, err
	}
	if !release.ValidVersion(l.Version) {
		return nil, fmt.Errorf("%s: invalid version", path)
	}
	return &l, nil
}

func readJSON(path string, v any) error {
	f, err := openNoFollow(path)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxStateFile+1))
	if err != nil {
		return err
	}
	if len(b) > maxStateFile {
		return fmt.Errorf("%s is too large", path)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// WriteRequest writes r to path atomically, mode 0640, after the checks
// ReadRequest applies.
func WriteRequest(path string, r Request) error {
	if err := r.check(); err != nil {
		return err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeAtomic(path, b, 0o640)
}

// errSymlink is a file that is a symbolic link; openNoFollow names the path.
var errSymlink = errors.New("is a symbolic link")

// ReadRequest reads an upgrade request written by the unprivileged
// sheerglassd, trusting nothing in it but a version: it never follows a
// symbolic link, never blocks on a FIFO, reads only a regular file of at
// most MaxRequestSize bytes, and accepts only strict JSON with a valid
// vMAJOR.MINOR.PATCH version and a short printable "by".
func ReadRequest(path string) (*Request, error) {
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
		return nil, errors.New("the request is not a regular file")
	}
	if fi.Size() > MaxRequestSize {
		return nil, fmt.Errorf("the request is larger than %d bytes", MaxRequestSize)
	}
	return parseRequest(f)
}

// parseRequest reads at most MaxRequestSize+1 bytes from r.
func parseRequest(r io.Reader) (*Request, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxRequestSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxRequestSize {
		return nil, fmt.Errorf("the request is larger than %d bytes", MaxRequestSize)
	}
	if err := release.StrictObjectKeys(b, "version", "auto", "by"); err != nil {
		return nil, errors.New("the request is not valid JSON with only version, auto and by")
	}
	var req Request
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return nil, errors.New("the request has a value of the wrong type")
	}
	if err := req.check(); err != nil {
		return nil, err
	}
	return &req, nil
}

func (r Request) check() error {
	if !release.ValidVersion(r.Version) {
		return errors.New("the request's version is not vMAJOR.MINOR.PATCH")
	}
	if !utf8.ValidString(r.By) || utf8.RuneCountInString(r.By) > 64 {
		return errors.New("the request's by is longer than 64 characters")
	}
	for _, c := range r.By {
		if !unicode.IsPrint(c) {
			return errors.New("the request's by has a character that is not printable")
		}
	}
	return nil
}

// ErrRequestNotRemoved wraps a failure to remove the request file.
var ErrRequestNotRemoved = errors.New("the upgrade request could not be removed")

// TakeRequest reads the request at path (as ReadRequest) and removes it,
// valid or not: a request is acted on at most once, and a bad one does not
// trigger the path unit again. A symbolic link is removed, never its
// target. It returns an error wrapping os.ErrNotExist when there is no
// request, and one wrapping ErrRequestNotRemoved when it is left behind.
func TakeRequest(path string) (*Request, error) {
	req, err := ReadRequest(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if rmErr := safefile.Remove(path); rmErr != nil {
		return nil, fmt.Errorf("%w: %v", ErrRequestNotRemoved, rmErr)
	}
	return req, err
}

// Outcome is what an Upgrader's Run did: the backup directory and each
// part's outcome (Part*), empty when it stopped before the backup.
type Outcome struct {
	Backup        string
	Server, Agent string
}

// FinalStatus is the status after Run returned err with outcome o: base's
// from, to and auto, with the state, message and backup filled in. When
// the server part upgraded and the agent part rolled back, the message
// starts by saying so.
func FinalStatus(base Status, o Outcome, err error, now time.Time) Status {
	s := base
	s.Backup, s.At, s.Message = o.Backup, now, ""
	switch {
	case err == nil:
		s.State = StateCompleted
	case o.Server == PartRollbackFailed || o.Agent == PartRollbackFailed:
		s.State = StateFailed
	case o.Server == PartRolledBack || o.Agent == PartRolledBack:
		s.State = StateRolledBack
	default:
		s.State = StateFailed
	}
	if err != nil {
		s.Message = err.Error()
		// Only the agent went back: say plainly that the server upgrade
		// stands, so "rolled back" is not read as the whole upgrade.
		if o.Server == PartUpgraded && o.Agent == PartRolledBack {
			s.Message = fmt.Sprintf("the server runs %s; the agent was rolled back to %s: %s",
				orUnknown(base.To), orUnknownAgent(base.From), s.Message)
		}
	}
	return s
}

// orUnknownAgent names the agent version an agent rollback went back to.
func orUnknownAgent(v string) string {
	if v == "" {
		return "the previous agent"
	}
	return v
}

// StaleAfter is how old a running status may be: the update service is
// stopped after 60 minutes (TimeoutStartSec) and then has up to 90 seconds
// (systemd's default TimeoutStopSec) to roll back, so an older one never
// finished. The margin keeps a rollback in its last seconds from being
// marked interrupted.
const StaleAfter = 75 * time.Minute

// ClockSlack is how far ahead a stored time may be and still count as now:
// the reader's clock was read just before, or set back a little since.
const ClockSlack = 2 * time.Minute

// Age is how long ago at was, at now; 0 for up to ClockSlack ahead. ok is
// false for a time further ahead, from when the clock was wrong (or it is
// now): it says nothing.
func Age(at, now time.Time) (age time.Duration, ok bool) {
	age = now.Sub(at)
	return max(age, 0), age >= -ClockSlack
}

// RunningByDate reports whether s says an upgrade is in progress (fetching,
// verified or upgrading) with a date that vouches for it: not in the future,
// and younger than StaleAfter at now. Otherwise see Outdated.
func RunningByDate(s *Status, now time.Time) bool {
	if s == nil || !IsRunningState(s.State) {
		return false
	}
	age, ok := Age(s.At, now)
	return ok && age < StaleAfter
}

// Outdated reports whether s says an upgrade is in progress with a date that
// says nothing: in the future, or StaleAfter ago or more. The upgrade may
// have been cut off, or run on while the clock was changed. Only the
// upgrade lock (LockFile) tells: whoever upgrades the box holds it, until
// the outcome is in status.json. It is free for a moment while the request
// path hands over to the new release; the status is then new.
func Outdated(s *Status, now time.Time) bool {
	return s != nil && IsRunningState(s.State) && !RunningByDate(s, now)
}

// InterruptedMessage says what became of s, an Outdated status of an upgrade
// that no longer runs.
func InterruptedMessage(s *Status, now time.Time) string {
	msg := "interrupted: the upgrade did not finish. It can be asked for again"
	if _, ok := Age(s.At, now); !ok {
		msg += ". Its last sign of life is dated in the future, so this server's clock was wrong then, or is now"
	}
	return msg + " (see journalctl -u sheerglass-update and the newest backup's upgrade.log)"
}

// ReadSettled is ReadStatus for a reader that can't write the file: an
// upgrade that runs no longer is failed, with CutOffIn set and its date as
// stored. If running, the version of the server that asks, is the one it was
// for, it got there, and only its outcome is missing: then it is completed,
// and says so. held reports whether the upgrade lock is held; it is only asked
// when the date says nothing.
func ReadSettled(path string, now time.Time, running string, held func() bool) (*Status, error) {
	s, err := ReadStatus(path)
	if err != nil || !Outdated(s, now) || held() {
		return s, err
	}
	// It may have ended since it was read: the outcome is written before the
	// lock is released.
	again, err := ReadStatus(path)
	if err != nil || again.State != s.State || !again.At.Equal(s.At) {
		return again, err
	}
	if release.ValidVersion(running) && s.To == running {
		again.State = StateCompleted
		again.Message = "this server runs " + running + ", but how the upgrade ended could not be recorded (a full disk does that; see journalctl -u sheerglass-update and the newest backup's upgrade.log)"
		return again, nil
	}
	again.Message, again.State, again.CutOffIn = InterruptedMessage(s, now), StateFailed, s.State
	return again, nil
}

// IsRunningState reports whether state is one of the in-progress states.
func IsRunningState(state string) bool {
	return state == StateFetching || state == StateVerified || state == StateUpgrading
}
