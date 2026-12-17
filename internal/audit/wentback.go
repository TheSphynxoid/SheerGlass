package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// WentBackFile, in the state folder, says what the last rollback or restore
// replaced: when, why, the heads before and after, the entries it took away and
// what it put aside. It is an explanation for a person, never a proof: no check
// is skipped and no alert is held back because of it, and it says only whether
// what is missing fits what it records.
const WentBackFile = "audit.went-back.json"

// WentBack is WentBackFile.
type WentBack struct {
	Time   time.Time `json:"time"`
	Cause  string    `json:"cause"`            // "rollback" or "restore"
	Backup string    `json:"backup,omitempty"` // the upgrade backup's folder, or the snapshot
	Schema int       `json:"schema,omitempty"` // of the database put back
	// HeadsBefore and HeadsAfter are the heads files' heads, for a person.
	HeadsBefore []string `json:"heads_before,omitempty"`
	HeadsAfter  []string `json:"heads_after,omitempty"`
	// Lost is the entries of each log that the database replaced had and the
	// one put back doesn't.
	Lost     []LostRange `json:"lost,omitempty"`
	PutAside []string    `json:"put_aside,omitempty"`
	// Carried: the audit log of the database replaced was carried into the one
	// put back, so it never went back, and the heads stay.
	Carried bool   `json:"carried,omitempty"`
	Note    string `json:"note,omitempty"`

	// Word is whose word the record is, as ReadWentBackOf found it; never
	// written.
	Word Word `json:"-"`
}

// Word is how far a record of the state folder is vouched for. The state
// folder is the server's user's, who can write it; root keeps its own copy
// beside the update state (/var/lib/sheerglass-update), which that user can
// only read.
type Word int

const (
	// Unconfirmed: root keeps no copy, so the record is the server user's word.
	Unconfirmed Word = iota
	// Confirmed: root's copy says the same.
	Confirmed
	// Differs: root's copy says something else; the record is root's copy's.
	Differs
)

// LostRange is entries From to To of Org's log.
type LostRange struct {
	Org  string `json:"org"`
	From int64  `json:"from"`
	To   int64  `json:"to"`
}

// LostBetween is what the logs that end at before have and those that end at
// after don't, by organisation.
func LostBetween(before, after map[string]int64) []LostRange {
	var out []LostRange
	for _, org := range slices.Sorted(func(yield func(string) bool) {
		for o := range before {
			if !yield(o) {
				return
			}
		}
	}) {
		if b, a := before[org], after[org]; b > a {
			out = append(out, LostRange{Org: org, From: a + 1, To: b})
		}
	}
	return out
}

// maxWentBack bounds what is read of the file.
const maxWentBack = 4 << 20

// ReadWentBack reads WentBackFile in dir; ok is false when there is none.
func ReadWentBack(dir string) (w WentBack, ok bool, err error) {
	b, err := readSmallFile(filepath.Join(dir, WentBackFile), maxWentBack)
	if errors.Is(err, fs.ErrNotExist) {
		return WentBack{}, false, nil
	}
	if err != nil {
		return WentBack{}, false, err
	}
	if err := json.Unmarshal(b, &w); err != nil {
		return WentBack{}, false, fmt.Errorf("%s is damaged", WentBackFile)
	}
	return w, true, nil
}

// ReadWentBackOf reads the record in the state folder dir and root's copy at
// rootCopy ("" for none), and says whose word it is (Word). When they differ,
// root's copy is the record, and it says so.
func ReadWentBackOf(dir, rootCopy string) (w WentBack, ok bool, err error) {
	w, ok, err = ReadWentBack(dir)
	if err != nil || rootCopy == "" {
		return w, ok, err
	}
	b, rerr := readSmallFile(rootCopy, maxWentBack)
	if errors.Is(rerr, fs.ErrNotExist) {
		return w, ok, nil
	}
	var root WentBack
	if rerr != nil || json.Unmarshal(b, &root) != nil {
		if ok {
			w.Word = Differs
		}
		return w, ok, nil
	}
	mine, _ := json.Marshal(w)
	theirs, _ := json.Marshal(root)
	if ok && string(mine) == string(theirs) {
		w.Word = Confirmed
		return w, true, nil
	}
	root.Word = Differs
	return root, true, nil
}

// Explains reports whether entry seq of org's log is one the recorded event
// took away.
func (w WentBack) Explains(org string, seq int64) bool {
	return slices.ContainsFunc(w.Lost, func(r LostRange) bool { return r.Org == org && r.From <= seq && seq <= r.To })
}

// Says is a sentence about whether the recorded event explains that entries
// seqs of org's log are missing or not as they were, for an alert or a
// command's output. It decides nothing.
func (w WentBack) Says(org string, seqs []int64) string {
	what := "a " + w.Cause
	if w.Cause == "" {
		what = "an event"
	}
	at := w.Time.UTC().Format("2006-01-02 15:04 UTC")
	var took []string
	for _, r := range w.Lost {
		if r.Org != org {
			continue
		}
		if r.From == r.To {
			took = append(took, strconv.FormatInt(r.From, 10))
		} else {
			took = append(took, fmt.Sprintf("%d to %d", r.From, r.To))
		}
	}
	var not []string
	for _, s := range seqs {
		if !w.Explains(org, s) {
			not = append(not, strconv.FormatInt(s, 10))
		}
	}
	if len(not) > 10 {
		not = append(not[:10], fmt.Sprintf("and %d more", len(not)-10))
	}
	var head string
	switch w.Word {
	case Confirmed:
		head = fmt.Sprintf("The server's record (%s), which root's copy confirms, tells of %s on %s", WentBackFile, what, at)
	case Differs:
		head = fmt.Sprintf("The server's record (%s) differs from root's copy, so somebody changed one of them; root's copy tells of %s on %s", WentBackFile, what, at)
	default:
		head = fmt.Sprintf("The server's record (%s, written by the server's own user, with no copy of root's to confirm it) tells of %s on %s", WentBackFile, what, at)
	}
	switch {
	case len(took) == 0 && w.Carried:
		return head + " that carried the log over and took no entry of it away, so it explains none of this."
	case len(took) == 0:
		return head + " that took no entry of this log away, so it explains none of this."
	case len(not) == 0:
		return head + " that took entries " + strings.Join(took, ", ") + " of this log away: that fits what is missing. The record is an explanation, not a proof."
	}
	return head + " that took entries " + strings.Join(took, ", ") + " of this log away, which doesn't explain entry " + strings.Join(not, ", ") +
		": more is missing than it took. Treat that as a break-in until somebody knows why."
}

// auditFiles are the log's files beside the database.
var auditFiles = []string{KeyFile, NextKeyFile, HeadsFile, NextHeadsFile}

// NoteRestore is what a restore (sheerglassd restore) does with the log's files
// in the state folder dir, once the database of snapshot is in place and ends
// says where its logs end. Each of the signing key and the heads files that is
// there is put aside, renamed <name>.aside-restore-<snapshot> and never
// deleted: nothing is signed until a person accepts the break, which begins a
// new log, and no heads of another state of the log stand beside this one.
// What it replaced, and the entries the heads named that the database lacks,
// go into WentBackFile, and into root's copy at rootCopy ("" for none). On a lost box there is nothing to put aside, and
// nothing says which entries came after the snapshot.
func NoteRestore(dir, rootCopy, snapshot string, ends map[string]int64, now time.Time) (WentBack, error) {
	w := WentBack{Time: now.UTC(), Cause: "restore", Backup: snapshot}
	if b, err := readSmallFile(filepath.Join(dir, HeadsFile), maxHeadsFile); err == nil {
		if _, heads, err := KeptHeads(b); err == nil {
			before := map[string]int64{}
			for _, h := range heads {
				before[h.Org] = h.Seq
				w.HeadsBefore = append(w.HeadsBefore, fmt.Sprintf("%s up to entry %d (%s)", h.Org, h.Seq, h.Hash))
			}
			w.Lost = LostBetween(before, ends)
		} else {
			w.HeadsBefore = []string{"(the file can't be read)"}
		}
	}
	for _, n := range auditFiles {
		p := filepath.Join(dir, n)
		if !fileThere(p) {
			continue
		}
		aside := n + asideMark + "restore-" + snapshot
		for i := 2; fileThere(filepath.Join(dir, aside)); i++ {
			aside = fmt.Sprintf("%s%srestore-%s-%d", n, asideMark, snapshot, i)
		}
		w.PutAside = append(w.PutAside, aside)
	}
	switch {
	case len(w.PutAside) > 0:
		w.Note = "the signing key and the heads of the log were put aside: nothing is signed until a person accepts the break (sheerglassd audit-accept), which begins a new log"
	default:
		w.Note = "no signing key and no heads of the log were here (a lost box): nothing names the entries written after the snapshot, and nothing is signed until a person accepts the break (sheerglassd audit-accept)"
	}
	b, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return w, err
	}
	b = append(b, '\n')
	if err := writeFile(dir, WentBackFile, b); err != nil {
		return w, err
	}
	if rootCopy != "" {
		// Root's, beside the update state: the server's user can't change it.
		if err := os.MkdirAll(filepath.Dir(rootCopy), 0o755); err != nil {
			return w, err
		}
		if err := writeFile(filepath.Dir(rootCopy), filepath.Base(rootCopy), b); err != nil {
			return w, err
		}
		if err := os.Chmod(rootCopy, 0o644); err != nil {
			return w, err
		}
	}
	for _, aside := range w.PutAside {
		n, _, _ := strings.Cut(aside, asideMark)
		if fileThere(filepath.Join(dir, n)) && !fileThere(filepath.Join(dir, aside)) {
			if err := os.Rename(filepath.Join(dir, n), filepath.Join(dir, aside)); err != nil {
				return w, err
			}
		}
	}
	return w, syncFolder(dir)
}

func fileThere(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}
