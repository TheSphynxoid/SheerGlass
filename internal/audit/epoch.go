package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The signing key moves on. In each period another key signs. To move on, the
// server makes a new pair, signs its public half together with the heads of
// all logs with the present key, and erases that one. Whoever takes the server
// over afterwards has no key for an earlier period, so every change to what was
// logged then shows.

const (
	// moveEvery is how long one key signs while entries are written, and so
	// how much of the newest activity whoever takes over the server can still
	// rewrite.
	moveEvery = 15 * time.Minute
	// idleMoves is how many times moveEvery a key is kept when nothing is
	// written: a day.
	idleMoves = 96
	// staleMoves is when a key that didn't move is a problem: two days.
	staleMoves = 2 * idleMoves
)

// maxPeriod bounds a period's number. The key moves 35,000 times a year at most.
const maxPeriod = 1 << 40

// timeNow dates periods and seals. Nothing is decided by it.
var timeNow = time.Now

// sign signs e, which was just written after before, or leaves it unsigned and
// says so in the server's log. An error is the database's.
//
// Nothing is signed over a mismatch: the newest signed head must be the entry
// before, and its signature right. Otherwise the last good signature stays, and
// the check reports the entries after it until an operator accepts the break.
func (l *Log) sign(ctx context.Context, chain *store.Scoped, before end, e *Entry) error {
	if l.signer == nil {
		return nil
	}
	if err := l.remember(ctx, chain); err != nil {
		return err
	}
	run, why, err := l.unsignable(ctx, chain, before)
	if err != nil || why == notYet {
		return err
	}
	if why == "" {
		err := l.signHead(ctx, chain, run.LogID, e)
		if err == nil {
			l.note(e.OrgID, "", "")
		}
		if !errors.Is(err, ErrNoKey) {
			return err
		}
		why = err.Error()
	}
	org, seq := e.OrgID, e.Seq
	chain.AfterCommit(func() { l.notedUnsigned(org, seq) })
	l.note(e.OrgID, "unsigned", fmt.Sprintf("audit: organisation %s: the entries from %d on have no signature: %s", store.Printed(e.OrgID), e.Seq, why))
	return nil
}

// signHead signs e as its log's head and stores the signature. Once that is
// committed, this process remembers it: somebody who can write the database can
// cut the newest entries off together with their signature.
func (l *Log) signHead(ctx context.Context, chain *store.Scoped, logID string, e *Entry) error {
	sig, period, err := l.signer.SignHead(ctx, chain, Head{Org: e.OrgID, Seq: e.Seq, Hash: e.Hash})
	if err != nil {
		return err
	}
	if err := chain.PutAuditHead(ctx, store.AuditHead{Period: period, Seq: e.Seq, Hash: e.Hash, Signature: sig}); err != nil {
		return err
	}
	h := Head{LogID: logID, Org: e.OrgID, Seq: e.Seq, Hash: e.Hash}
	chain.AfterCommit(func() { l.state.saw(h) })
	return nil
}

// unsignable is why the entry after before can't be signed, "" if it can, and
// the run it belongs to.
func (l *Log) unsignable(ctx context.Context, chain *store.Scoped, before end) (Run, string, error) {
	now, ok, err := chain.AuditPeriod(ctx, 0)
	if err != nil {
		return Run{}, "", err
	}
	if !ok {
		if err := l.neverSigned(); err != nil {
			return Run{}, err.Error(), nil
		}
		return Run{}, notYet, nil
	}
	run, err := l.signer.Holds(now)
	if err != nil {
		return run, err.Error(), nil
	}
	if why, err := l.foreign(ctx, chain); err != nil || why != "" {
		return run, why, err
	}
	h, ok, err := chain.AuditHead(ctx)
	if err != nil {
		return run, "", err
	}
	if seen, ok := l.state.seenHeads(run.LogID)[chain.Org()]; ok && (h.Seq < seen.Seq || h.Seq == seen.Seq && h.Hash != seen.Hash) {
		return run, ReasonGone, nil
	}
	if l.state.unsignedSince(chain.Org(), run.LogID, h.Seq) {
		return run, "entries before them have none", nil
	}
	if !ok && before.seq == 0 {
		return run, "", nil // a new log
	}
	if !ok || h.Seq != before.seq || h.Hash != before.hash || h.Period < run.First {
		return run, "the entry before them is not the one that was signed last", nil
	}
	by := now
	if h.Period != now.Number {
		if by, _, err = chain.AuditPeriod(ctx, h.Period); err != nil {
			return run, "", err
		}
	}
	text := headText(h.Period, Head{LogID: run.LogID, Org: chain.Org(), Seq: h.Seq, Hash: h.Hash})
	if !l.state.signed(by.PublicKey, text, h.Signature) {
		return run, "the signature of the entry before them is not right", nil
	}
	return run, "", nil
}

// notYet is an entry from before the first key, which is made a quarter of an
// hour after the first start. It is nothing to report.
const notYet = "not yet"

// foreign is what is in the database that SheerGlass didn't make, "" if
// nothing is.
func (l *Log) foreign(ctx context.Context, chain *store.Scoped) (string, error) {
	l.state.mu.Lock()
	mark := l.state.schema
	l.state.mu.Unlock()
	now, changes, err := chain.Schema(ctx, mark)
	if err != nil {
		return "", err
	}
	if len(changes) > 0 {
		return l.schemaText(ctx, changes), nil
	}
	if now != mark {
		l.state.mu.Lock()
		l.state.schema = now
		l.state.mu.Unlock()
	}
	return "", nil
}

// note logs text, unless why was the last thing noted for key. "" is nothing
// wrong, and logs nothing.
func (l *Log) note(key, why, text string) {
	l.state.mu.Lock()
	same := l.state.noted[key] == why
	if l.state.noted == nil {
		l.state.noted = map[string]string{}
	}
	l.state.noted[key] = why
	l.state.mu.Unlock()
	if !same && why != "" {
		log.Printf(`%s; see "The audit log's signatures" in docs/install.md`, text)
	}
}

// Ready reports why the log can't be signed, when the server starts. It changes
// nothing: the key moves, or is made, only a quarter of an hour later
// (KeepMoving). Until then a new version that doesn't work can be taken back,
// and the old one finds its database and its key as they were.
//
// After an error the server works all the same: entries are written without a
// signature, and the check reports them.
func (l *Log) Ready(ctx context.Context) error {
	if l.signer == nil {
		return errors.New("audit: no signer")
	}
	if err := l.remember(ctx, l.st); err != nil {
		return err
	}
	now, signed, err := l.st.AuditPeriod(ctx, 0)
	if err != nil {
		return err
	}
	if !signed {
		return l.neverSigned()
	}
	if _, err = l.signer.Holds(now); err != nil {
		return err
	}
	// What was signed since the file was written is remembered from here on.
	_, err = l.newCheck(ctx, now.Number)
	return err
}

const (
	// tooOld is when a key is moved soon after a start: while a server runs,
	// none gets that old. One that starts again all the time would otherwise
	// never move its key.
	tooOld   = 25 * time.Hour
	moveSoon = 2 * time.Minute
)

// age is how long ago the key was made, by the time that is signed with it, or
// without one, how long the database has been ready for a first key. Nothing but
// a warning, and moving the key early, is decided by it.
func (l *Log) age(ctx context.Context, ps []store.AuditPeriod) (time.Duration, error) {
	if n := len(ps); n > 0 {
		at, err := strconv.ParseInt(ps[n-1].Started, 10, 64)
		if err != nil {
			return 0, nil // damaged, and reported
		}
		return timeNow().Sub(time.Unix(0, at)), nil
	}
	since, err := l.st.OldTextBefore(ctx)
	if err != nil || since.Unix() <= 0 {
		return 0, err
	}
	return timeNow().Sub(since), nil
}

// standsStill reports whether the key is older than any should be. A server that
// was just started hasn't had the time to move it.
func (l *Log) standsStill(ctx context.Context, ps []store.AuditPeriod) (bool, error) {
	l.state.mu.Lock()
	starting, moved := l.state.starting, l.state.moved
	l.state.mu.Unlock()
	if starting || moved || len(ps) == 0 && l.neverSigned() != nil {
		return false, nil
	}
	age, err := l.age(ctx, ps)
	return age >= staleMoves*moveEvery, err
}

// Start moves the signing key on. A database that was never signed, on a box
// that never had a key, gets its first one, and each log that is there an entry
// that seals it.
func (l *Log) Start(ctx context.Context) error {
	if l.signer == nil {
		return errors.New("audit: no signer")
	}
	_, signed, err := l.st.AuditPeriod(ctx, 0)
	if err != nil {
		return err
	}
	if signed {
		return l.MoveKey(ctx)
	}
	if err := l.neverSigned(); err != nil {
		return err
	}
	c, err := l.newCheck(ctx, 0)
	if err != nil {
		return err
	}
	l.state.mu.Lock()
	long := l.state.stale // tried for two days
	l.state.mu.Unlock()
	return l.begin(ctx, kindFirst, c, long, nil)
}

// neverSigned refuses a first key when there is one already: the periods were
// taken out of the database, or it is from before them. Only a person can say
// that this is right.
func (l *Log) neverSigned() error {
	made, err := l.signer.Made()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNoKey, err)
	}
	if made {
		return fmt.Errorf("%w: there is a signing key, but this database was never signed", ErrNoKey)
	}
	return nil
}

// MoveKey moves the signing key on by one period. Only the running server calls
// it. Being stopped anywhere leaves one key that fits the database.
func (l *Log) MoveKey(ctx context.Context) error {
	if l.signer == nil {
		return errors.New("audit: no signer")
	}
	if err := l.remember(ctx, l.st); err != nil {
		return err
	}
	// Durable: after a power cut the database must not be back at the period
	// whose key is erased below.
	err := l.st.DurableTx(ctx, func(tx *store.Store) error {
		now, ok, err := tx.AuditPeriod(ctx, 0)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: no signing key was made for this database", ErrNoKey)
		}
		if changes, err := tx.SchemaChanges(ctx); err != nil {
			return err
		} else if len(changes) > 0 {
			return fmt.Errorf("audit: the signing key stays: %s", l.schemaText(ctx, changes))
		}
		// An earlier move may have been stopped before its end.
		if err := l.signer.Settle(now); err != nil && !errors.Is(err, ErrNotErased) {
			return err
		}
		logs, err := l.In(tx).signedLogs(ctx, now)
		if err != nil {
			return err
		}
		next, err := l.signer.NewPeriod(store.AuditPeriod{Number: now.Number + 1, Kind: kindNext, PrevHash: periodHash(now),
			LogsHash: logsHash(logs), Started: decimal(timeNow().UnixNano())}, &now)
		if err != nil {
			return err
		}
		if err := tx.AddAuditPeriod(ctx, next); err != nil {
			return err
		}
		return afterStep("period added")
	})
	if err != nil {
		return err
	}
	return l.settled(ctx)
}

// settled is settle, and then the file with the newest heads, signed by the new
// key.
func (l *Log) settled(ctx context.Context) error {
	err := l.settle(ctx)
	if err == nil || errors.Is(err, ErrNotErased) {
		l.state.mu.Lock()
		l.state.dirty, l.state.moved = true, true
		l.state.mu.Unlock()
		l.keepNow(ctx)
	}
	return err
}

// settle erases the old key, with the write lock held, as every change to the
// key files is made. If it fails, both keys are there, and the next move does
// it.
//
// It settles the newest period, not the one that the caller made: between the
// caller's commit and here, another process may have moved the key again, and
// the file beside is then that one's.
func (l *Log) settle(ctx context.Context) error {
	if err := afterStep("committed"); err != nil {
		return err
	}
	return l.st.Tx(ctx, func(tx *store.Store) error {
		now, ok, err := tx.AuditPeriod(ctx, 0)
		if err != nil || !ok {
			return err
		}
		return l.signer.Settle(now)
	})
}

// errHeadsChanged leaves the key where it is.
var errHeadsChanged = errors.New("audit: the signing key stays, because the signed heads in the database were changed")

// signedLogs is every log's newest signed head, checked: a key signs no list
// that wasn't signed before, head by head or by the last list. The signer has
// vouched for now's row, and so for that list.
func (l *Log) signedLogs(ctx context.Context, now store.AuditPeriod) ([]Head, error) {
	run, err := l.signer.Holds(now)
	if err != nil {
		return nil, err
	}
	list := func(upTo int64) (out []Head, rows []store.AuditHead, err error) {
		if rows, err = l.st.AuditHeads(ctx, upTo); err != nil {
			return nil, nil, err
		}
		rows = slices.DeleteFunc(rows, func(h store.AuditHead) bool { return h.Period < run.First })
		for _, h := range rows {
			out = append(out, Head{LogID: run.LogID, Org: h.Org, Seq: h.Seq, Hash: h.Hash})
		}
		return out, rows, nil
	}
	var before []Head // the last list
	var seals map[string]seal
	if now.Number == run.First {
		ends, err := l.st.AuditLogs(ctx)
		if err != nil {
			return nil, err
		}
		if seals, err = l.sealsOf(ctx, ends, now.Number); err != nil {
			return nil, err
		}
	} else if before, _, err = list(now.Number - 1); err != nil {
		return nil, err
	}
	if now.Number == run.First {
		if !fitSeals(seals, now.LogsHash) {
			return nil, errHeadsChanged
		}
		before = sealHeads(seals)
	}
	if !bytes.Equal(logsHash(before), now.LogsHash) {
		return nil, errHeadsChanged
	}
	out, rows, err := list(now.Number)
	if err != nil {
		return nil, err
	}
	for i, h := range rows {
		if h.Period == now.Number && !l.state.signed(now.PublicKey, headText(h.Period, out[i]), h.Signature) {
			return nil, errHeadsChanged
		}
	}
	for _, h := range before {
		if !slices.ContainsFunc(out, func(o Head) bool { return o.Org == h.Org && o.Seq >= h.Seq }) {
			return nil, errHeadsChanged
		}
	}
	for org, h := range l.state.seenHeads(run.LogID) {
		if !slices.ContainsFunc(out, func(o Head) bool { return o.Org == org && o.Seq >= h.Seq }) {
			return nil, errHeadsChanged
		}
	}
	return out, nil
}

// begin starts a run of signing keys with a new log id, and seals each log that
// is there with an entry that says how it was: how many entries, the first bad
// one, and a hash over all of them as they are. c is the check that came before.
// said is the entry for the platform's log, if any.
//
// A log whose key is missing can't be sealed. It may be back in a moment, so
// that fails the whole, unless leaveOut says that it is lost.
func (l *Log) begin(ctx context.Context, kind string, c *check, leaveOut bool, said func(period int64) Entry) error {
	// Most of the work comes before the transaction, which holds up every
	// write.
	if c.logs == nil {
		if err := c.walkAll(ctx); err != nil {
			return err
		}
	}
	err := l.st.DurableTx(ctx, func(tx *store.Store) error {
		in := l.In(tx)
		if kind == kindAccepted {
			// What the person was shown goes: left, it would go on changing
			// what is written.
			if changes, err := tx.SchemaChanges(ctx); err != nil {
				return err
			} else if !slices.Equal(changes, c.schema) {
				return ErrOtherProblems
			}
			if err := tx.RestoreSchema(ctx); err != nil {
				return err
			}
			if err := tx.DropAuditPeriods(ctx, maxPeriod); err != nil {
				return err
			}
		} else if changes, err := tx.SchemaChanges(ctx); err != nil {
			return err
		} else if len(changes) > 0 {
			return errors.New(l.schemaText(ctx, changes))
		}
		state, err := tx.AuditState(ctx)
		if err != nil {
			return err
		}
		shown := slices.DeleteFunc(slices.Clone(c.state.Periods), func(p store.AuditPeriod) bool { return p.Number >= maxPeriod })
		// The platform's log is always there from now on: its seal says more.
		if !slices.ContainsFunc(state.Logs, func(e store.AuditLogEnd) bool { return e.Org == platformLog }) {
			state.Logs = append(state.Logs, store.AuditLogEnd{Org: platformLog})
		}
		oldText, err := in.findOldTexts(ctx, kind, state.Logs, func(org string) int64 { return c.of(org).lastEntry() })
		if err != nil {
			return err
		}
		p := store.AuditPeriod{Number: 1, Kind: kind, PrevHash: make([]byte, sha256.Size), Started: decimal(timeNow().UnixNano())}
		if n := len(state.Periods); n > 0 {
			p.Number = state.Periods[n-1].Number + 1
		}
		if len(shown) != len(state.Periods) {
			return errors.New("the signing key moved meanwhile; try again")
		}
		if kind == kindAccepted {
			p.PrevHash = periodsHash(state.Periods)
		} else if err := l.neverSigned(); err != nil {
			return err
		}
		seals, entries, rows := map[string]seal{}, map[string]*Entry{}, map[string][]any{}
		for _, e := range state.Logs {
			if e.Org == "" {
				continue
			}
			sc, w := in.whole(e.Org), c.logs[e.Org]
			if err := in.catchUp(ctx, sc, &w, e.Seq); err != nil {
				return err
			}
			s := seal{Period: p.Number, Entries: e.Seq, Odd: e.Odd, Snapshot: w.snap.String()}
			if bad, ok := c.of(e.Org).first(); ok {
				s.FirstBad = bad.From
			}
			if e.Org == platformLog {
				s.OldText = oldText
				if kind == kindFirst {
					s.PutAside = PutAsideKeys(l.signer.Folder())
				}
			}
			raw, err := json.Marshal(s)
			if err != nil {
				return err
			}
			entry := &Entry{OrgID: e.Org, Actor: "system", Source: SourceSystem, Action: SealAction, Target: "audit",
				DigestVersion: DigestV4, At: time.Unix(0, timeNow().UnixNano()).UTC()}
			_, row, err := in.insert(ctx, sc, sc, entry, string(raw))
			if errors.Is(err, errNotEncrypted) && ctx.Err() == nil && leaveOut {
				// One organisation's lost key must not leave every log unsigned
				// for good. This one stays so, and the check reports it.
				l.note(e.Org, "unsigned", fmt.Sprintf("audit: organisation %s: its log can't be sealed, and has no signature: %v", store.Printed(e.Org), err))
				continue
			} else if errors.Is(err, errNotEncrypted) && ctx.Err() == nil {
				return fmt.Errorf("%w: %s (%w)", ErrLocked, store.Printed(e.Org), err)
			} else if err != nil {
				return err
			}
			s.seq, s.hash = entry.Seq, entry.Hash
			seals[e.Org], entries[e.Org], rows[e.Org] = s, entry, row
		}
		p.LogsHash = logsHash(sealHeads(seals))
		first, err := l.signer.NewPeriod(p, nil)
		if err != nil {
			return err
		}
		if err := tx.AddAuditPeriod(ctx, first); err != nil {
			return err
		}
		// A head that names no period so far is a damaged or a forged one. Left,
		// it would pass for the newest, or for one of a period to come.
		if err := tx.DropAuditHeads(ctx, p.Number); err != nil {
			return err
		}
		for _, org := range slices.Sorted(maps.Keys(entries)) {
			if err := in.signHead(ctx, in.whole(org), logID(first.PublicKey), entries[org]); err != nil {
				return err
			}
			if err := readBack(ctx, in.whole(org), rows[org]); err != nil {
				return err
			}
		}
		if said != nil {
			e, err := in.Append(ctx, said(p.Number))
			if err != nil {
				return err
			}
			if entries[e.OrgID] != nil {
				entries[e.OrgID] = &e
			}
		}
		if err := l.keepFirst(ctx, tx, logID(first.PublicKey), entries); err != nil {
			return err
		}
		return afterStep("period added")
	})
	if err != nil {
		return fmt.Errorf("audit: seal the logs: %w", err)
	}
	l.state.mu.Lock()
	// What was remembered is of the run before.
	l.state.loaded, l.state.unsigned, l.state.lost, l.state.keepErr = true, nil, "", ""
	l.state.mu.Unlock()
	return l.settled(ctx)
}

// catchUp takes the snapshot of w on to the entry to.
func (l *Log) catchUp(ctx context.Context, sc *store.Scoped, w *walked, to int64) error {
	at := walker{l: l, snap: w.snap}
	for {
		es, err := batch(ctx, sc, w.to, to)
		if err != nil {
			return err
		}
		for _, e := range es {
			if _, err := at.entry(ctx, sc, e); err != nil {
				return err
			}
			w.to = e.seq
		}
		w.snap = at.snap
		if len(es) < walkBatch {
			return nil
		}
	}
}

// ErrOtherProblems refuses to accept what the person didn't see.
var ErrOtherProblems = errors.New("audit: the problems are not the ones that were shown")

// ErrLocked refuses to accept a break while an organisation's key is missing.
var ErrLocked = errors.New("audit: the key of these organisations' records is missing from the database, so their entries can't be judged")

// ErrStandsStill is the answer when the only problem is that the key hasn't moved
// for two days: it moves by itself, or the cause is elsewhere.
var ErrStandsStill = errors.New("audit: the signing key only hasn't moved for two days, which accepting doesn't change: start the server, and set its clock if it is wrong")

// firstSigned is before any log was ever signed.
var firstSigned = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// Acceptance is a person's yes to what a check found.
type Acceptance struct {
	By, Reason string
	// Seen is the Fingerprint of what the person was shown.
	Seen string
	// LeaveOutLocked goes on although an organisation's key is missing.
	LeaveOutLocked bool
	// WithoutText goes on although the text of what is removed from the database
	// can't be kept whole.
	WithoutText bool
}

// ErrIntact refuses to accept a break where there is none.
var ErrIntact = errors.New("audit: the log is intact, so there is nothing to accept")

// Accept begins a new run of signing keys, with a new log id, over logs that
// are broken or whose key is lost. Nothing is repaired: what is there is sealed
// as it is, and every later check names the break with by and reason, which go
// into the platform's log. seen is the Fingerprint of what the person was shown:
// with other problems by now, nothing changes (ErrOtherProblems). by is a
// person; an AI agent must never get here.
//
// An organisation's key that is missing just now is no break to accept
// (ErrLocked): its entries may be as they should. leaveOut is for one that is
// lost for good: what can't be opened stays so, and that log gets no signature.
//
// What it takes out of the database is first written to a file of the state
// folder, whose name it returns ("" for nothing): what a trigger did is the best
// trace of who made it.
func (l *Log) Accept(ctx context.Context, a Acceptance) (evidence string, err error) {
	by, reason, leaveOut := strings.TrimSpace(a.By), strings.TrimSpace(a.Reason), a.LeaveOutLocked
	if l.signer == nil || by == "" || reason == "" {
		return "", errors.New("audit: accepting a break needs a person and a reason")
	}
	c, err := l.newCheck(ctx, 0)
	if err != nil {
		return "", err
	}
	if err := c.walkAll(ctx); err != nil {
		return "", err
	}
	was, err := c.result(ctx)
	if err != nil {
		return "", err
	}
	if len(was.Problems) == 0 {
		return "", ErrIntact
	}
	if was.Fingerprint() != a.Seen {
		return "", ErrOtherProblems
	}
	if !slices.ContainsFunc(was.Problems, func(p Problem) bool { return p.Reason != ReasonStale }) {
		return "", ErrStandsStill
	}
	if len(c.locked) > 0 && !leaveOut {
		return "", fmt.Errorf("%w: %s", ErrLocked, store.Printed(strings.Join(c.locked, ", ")))
	}
	ps, hash, err := l.forTheRecord(ctx, was.Problems)
	if err != nil {
		return "", err
	}
	data := map[string]any{"by": by, "reason": reason, "old_log_id": was.LogID,
		"problems": ps, "problems_total": len(was.Problems), "problems_hash": hash, "foreign_total": len(was.Schema)}
	if len(was.Schema) > 0 {
		var sum string
		var whole bool
		if evidence, sum, whole, err = l.keepEvidence(was.Schema, a.WithoutText); err != nil {
			return "", err
		}
		name := evidence
		defer func() {
			// Nothing was removed then.
			if now, ok, perr := l.st.AuditPeriod(context.WithoutCancel(ctx), 0); name != "" && err != nil && perr == nil && (!ok || len(c.state.Periods) > 0 && now.Number == c.state.Periods[len(c.state.Periods)-1].Number) {
				_ = os.Remove(filepath.Join(l.signer.Folder(), name))
				evidence = ""
			}
		}()
		data["foreign"] = forEntry(was.Schema)
		if name != "" {
			data["foreign_file"], data["foreign_file_sha256"] = name, sum
		}
		if !whole {
			data["foreign_incomplete"] = true
		}
	}
	err = l.begin(ctx, kindAccepted, c, leaveOut, func(period int64) Entry {
		data["period"] = period
		return Entry{OrgID: platformLog, Actor: by, Action: AcceptAction, Target: "audit", Data: data}
	})
	return evidence, err
}

// recorded is a problem in the entry of an accepted break.
type recorded struct {
	Org    string `json:"org,omitempty"`
	From   int64  `json:"from,omitempty"`
	To     int64  `json:"to,omitempty"`
	Reason string `json:"reason"`
}

// forTheRecord is the problems that the entry of an accepted break names, and
// the hash of all of them. There may be too many to name, and somebody can make
// many to hide one. So first come the keys and the database, then the platform's
// log, then one of each organisation that there is, then the rest.
func (l *Log) forTheRecord(ctx context.Context, all []Problem) ([]recorded, string, error) {
	orgs, err := l.st.Orgs(ctx)
	if err != nil {
		return nil, "", err
	}
	known := map[string]bool{}
	for _, o := range orgs {
		known[o.ID] = true
	}
	had := map[string]bool{}
	rank := map[Problem]int{}
	for _, p := range all {
		switch {
		case p.Org == "":
			rank[p] = 0
		case p.Org == platformLog:
			rank[p] = 1
		case known[p.Org] && !had[p.Org]:
			rank[p] = 2
		case known[p.Org]:
			rank[p] = 3
		default:
			rank[p] = 4
		}
		had[p.Org] = true
	}
	ps := slices.Clone(all)
	slices.SortStableFunc(ps, func(a, b Problem) int { return rank[a] - rank[b] })
	list := make([]recorded, 0, len(ps))
	for _, p := range ps {
		list = append(list, recorded(p))
	}
	b, err := json.Marshal(list)
	if err != nil {
		return nil, "", err
	}
	return list[:min(len(list), maxProblems)], hexSum(b), nil
}

// KeepMoving makes the first key a quarter of an hour after the server started,
// if there is none, and then moves it every 15 minutes in which an entry was
// written, and once a day otherwise, until ctx ends. It counts its own waits, so
// a clock that jumps changes nothing, except that a key which is more than a day
// old when the server starts is moved after two minutes.
//
// check, if any, is called after each wait, so never before the key had its turn
// to move, with the period that was the newest before it: what was written since
// then is to be checked. daily is true once a day.
func (l *Log) KeepMoving(ctx context.Context, clk clock.Clock, check func(ctx context.Context, from int64, daily bool)) {
	starting := func(is bool) {
		l.state.mu.Lock()
		l.state.starting = is
		l.state.mu.Unlock()
	}
	starting(true)
	defer starting(false)
	wait, idle := l.firstWait(ctx), 0
	l.expectFirstKey(ctx, clk.Now().Add(wait))
	for n := 1; clk.Sleep(ctx, wait) == nil; n++ {
		idle++
		from := l.newestPeriod(ctx)
		due, err := l.due(ctx)
		due = due || wait == moveSoon
		wait = moveEvery
		if err != nil || due || idle >= idleMoves {
			if err == nil {
				err = l.Start(ctx)
			}
			if ctx.Err() != nil {
				return
			}
			if err == nil || errors.Is(err, ErrNotErased) {
				idle = 0
			}
			l.state.mu.Lock()
			l.state.stale = idle >= staleMoves
			l.state.mu.Unlock()
			if err != nil {
				l.note("", err.Error(), fmt.Sprintf("audit: the signing key didn't move on as it should: %v", err))
			} else {
				l.note("", "", "")
			}
		}
		starting(false)
		l.expectFirstKey(ctx, clk.Now().Add(wait))
		if check != nil {
			check(ctx, from, n%idleMoves == 0)
		}
	}
}

// expectFirstKey keeps at, when there is no key yet, as about when the first
// one is made: the proof tells it, so that a log that isn't signed yet is said
// as that. With a key it keeps nothing.
func (l *Log) expectFirstKey(ctx context.Context, at time.Time) {
	_, ok, err := l.st.AuditPeriod(ctx, 0)
	if err != nil || ok {
		at = time.Time{}
	}
	l.state.mu.Lock()
	l.state.signsAt = at
	l.state.mu.Unlock()
}

// newestPeriod is the number of the newest signing period, 0 (check everything)
// when there is none or it can't be read.
func (l *Log) newestPeriod(ctx context.Context) int64 {
	p, _, err := l.st.AuditPeriod(ctx, 0)
	if err != nil {
		return 0
	}
	return p.Number
}

// firstWait is how long after a start the key is looked at.
func (l *Log) firstWait(ctx context.Context) time.Duration {
	var ps []store.AuditPeriod
	now, ok, err := l.st.AuditPeriod(ctx, 0)
	if err != nil {
		return moveEvery
	}
	if ok {
		ps = append(ps, now)
	}
	age, err := l.age(ctx, ps)
	if ok && err == nil && (age < -time.Hour || timeNow().Add(-age).Before(firstSigned)) {
		l.note("clock", "wrong", "audit: the signing key was made at a time that can't be right, so this server's clock is wrong, or was then")
	}
	if err != nil || age < tooOld {
		return moveEvery
	}
	if age >= staleMoves*moveEvery {
		l.note("", "old", fmt.Sprintf("audit: the signing key has not moved for %d hours; it moves in two minutes", int(age.Hours())))
	}
	return moveSoon
}

// due reports whether there is no key yet, or a log changed since it moved.
func (l *Log) due(ctx context.Context) (bool, error) {
	now, ok, err := l.st.AuditPeriod(ctx, 0)
	if err != nil || !ok {
		return !ok, err
	}
	hs, err := l.st.AuditHeads(ctx, now.Number)
	return slices.ContainsFunc(hs, func(h store.AuditHead) bool { return h.Period == now.Number }), err
}
