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
	"slices"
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
)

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
	why, err := l.unsignable(ctx, chain, before)
	if err != nil {
		return err
	}
	if why == "" {
		err := l.signHead(ctx, chain, e)
		if err == nil {
			l.note(e.OrgID, "", "")
		}
		if !errors.Is(err, ErrNoKey) {
			return err
		}
		why = err.Error()
	}
	l.note(e.OrgID, "unsigned", fmt.Sprintf("audit: organisation %s: the entries from %d on have no signature: %s", e.OrgID, e.Seq, why))
	return nil
}

// signHead signs e as its log's head and stores the signature.
func (l *Log) signHead(ctx context.Context, chain *store.Scoped, e *Entry) error {
	sig, period, err := l.signer.SignHead(ctx, chain, Head{Org: e.OrgID, Seq: e.Seq, Hash: e.Hash})
	if err != nil {
		return err
	}
	return chain.PutAuditHead(ctx, store.AuditHead{Period: period, Seq: e.Seq, Hash: e.Hash, Signature: sig})
}

// unsignable is why the entry after before can't be signed, "" if it can.
func (l *Log) unsignable(ctx context.Context, chain *store.Scoped, before end) (string, error) {
	now, ok, err := chain.AuditPeriod(ctx, 0)
	if err != nil {
		return "", err
	}
	if !ok {
		return "no signing key was made for this database", nil
	}
	run, err := l.signer.Holds(now)
	if err != nil {
		return err.Error(), nil
	}
	h, ok, err := chain.AuditHead(ctx)
	if err != nil {
		return "", err
	}
	if !ok && before.seq == 0 {
		return "", nil // a new log
	}
	if !ok || h.Seq != before.seq || h.Hash != before.hash || h.Period < run.First {
		return "the entry before them is not the one that was signed last", nil
	}
	by := now
	if h.Period != now.Number {
		if by, _, err = chain.AuditPeriod(ctx, h.Period); err != nil {
			return "", err
		}
	}
	text := headText(h.Period, Head{LogID: run.LogID, Org: chain.Org(), Seq: h.Seq, Hash: h.Hash})
	if !l.state.signed(by.PublicKey, text, h.Signature) {
		return "the signature of the entry before them is not right", nil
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

// Start makes the signing key ready when the server starts. A database that
// was never signed, on a box that never had a key, gets its first one, and each
// log that is there an entry that seals it. Otherwise the key moves on.
//
// After an error the server works all the same: entries are written without a
// signature, and the check reports them.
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
	return l.begin(ctx, kindFirst, c, nil)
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
	var next store.AuditPeriod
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
		// An earlier move may have been stopped before its end.
		if err := l.signer.Settle(now); err != nil {
			return err
		}
		logs, err := l.In(tx).signedLogs(ctx, now)
		if err != nil {
			return err
		}
		next, err = l.signer.NewPeriod(store.AuditPeriod{Number: now.Number + 1, Kind: kindNext, PrevHash: periodHash(now),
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
	return l.settle(ctx, next)
}

// settle erases the old key, with the write lock held, as every change to the
// key files is made. If it fails, both keys are there, and the next move does
// it.
func (l *Log) settle(ctx context.Context, p store.AuditPeriod) error {
	if err := afterStep("committed"); err != nil {
		return err
	}
	return l.st.Tx(ctx, func(*store.Store) error { return l.signer.Settle(p) })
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
	if now.Number == run.First {
		ends, err := l.st.AuditLogs(ctx)
		if err != nil {
			return nil, err
		}
		seals, err := l.sealsOf(ctx, ends, now.Number)
		if err != nil {
			return nil, err
		}
		before = sealHeads(seals)
	} else if before, _, err = list(now.Number - 1); err != nil {
		return nil, err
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
	return out, nil
}

// begin starts a run of signing keys with a new log id, and seals each log that
// is there with an entry that says how it was: how many entries, the first bad
// one, and a hash over all of them as they are. c is the check that came before.
// said is the entry for the platform's log, if any.
func (l *Log) begin(ctx context.Context, kind string, c *check, said func(period int64) Entry) error {
	// Most of the work comes before the transaction, which holds up every
	// write.
	if c.logs == nil {
		if err := c.walkAll(ctx); err != nil {
			return err
		}
	}
	var first store.AuditPeriod
	err := l.st.DurableTx(ctx, func(tx *store.Store) error {
		in := l.In(tx)
		state, err := tx.AuditState(ctx)
		if err != nil {
			return err
		}
		p := store.AuditPeriod{Number: 1, Kind: kind, PrevHash: make([]byte, sha256.Size), Started: decimal(timeNow().UnixNano())}
		if n := len(state.Periods); n > 0 {
			p.Number = state.Periods[n-1].Number + 1
		}
		if n := len(c.state.Periods); n != len(state.Periods) {
			return errors.New("the signing key moved meanwhile; try again")
		}
		if kind == kindAccepted {
			p.PrevHash = periodsHash(state.Periods)
		} else if err := l.neverSigned(); err != nil {
			return err
		}
		seals, entries := map[string]seal{}, map[string]*Entry{}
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
			raw, err := json.Marshal(s)
			if err != nil {
				return err
			}
			entry := &Entry{OrgID: e.Org, Actor: "system", Source: SourceSystem, Action: SealAction, Target: "audit",
				DigestVersion: DigestV4, At: time.Unix(0, timeNow().UnixNano()).UTC()}
			if _, err := in.insert(ctx, sc, sc, entry, string(raw)); errors.Is(err, errNotEncrypted) && ctx.Err() == nil {
				// One organisation's lost key must not leave every log unsigned.
				// This one stays so, and the check reports it.
				l.note(e.Org, "unsigned", fmt.Sprintf("audit: organisation %s: its log can't be sealed, and has no signature: %v", e.Org, err))
				continue
			} else if err != nil {
				return err
			}
			s.seq, s.hash = entry.Seq, entry.Hash
			seals[e.Org], entries[e.Org] = s, entry
		}
		p.LogsHash = logsHash(sealHeads(seals))
		if first, err = l.signer.NewPeriod(p, nil); err != nil {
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
			if err := in.signHead(ctx, in.whole(org), entries[org]); err != nil {
				return err
			}
		}
		if said != nil {
			if _, err := in.Append(ctx, said(p.Number)); err != nil {
				return err
			}
		}
		return afterStep("period added")
	})
	if err != nil {
		return fmt.Errorf("audit: seal the logs: %w", err)
	}
	return l.settle(ctx, first)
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

// ErrIntact refuses to accept a break where there is none.
var ErrIntact = errors.New("audit: the log is intact, so there is nothing to accept")

// Accept begins a new run of signing keys, with a new log id, over logs that
// are broken or whose key is lost. Nothing is repaired: what is there is sealed
// as it is, and every later check names the break with by and reason, which go
// into the platform's log. by is a person; an AI agent must never get here.
func (l *Log) Accept(ctx context.Context, by, reason string) error {
	by, reason = strings.TrimSpace(by), strings.TrimSpace(reason)
	if l.signer == nil || by == "" || reason == "" {
		return errors.New("audit: accepting a break needs a person and a reason")
	}
	c, err := l.newCheck(ctx, 0)
	if err != nil {
		return err
	}
	if err := c.walkAll(ctx); err != nil {
		return err
	}
	was, err := c.result(ctx)
	if err != nil {
		return err
	}
	if len(was.Problems) == 0 {
		return ErrIntact
	}
	type problem struct {
		Org    string `json:"org,omitempty"`
		From   int64  `json:"from,omitempty"`
		To     int64  `json:"to,omitempty"`
		Reason string `json:"reason"`
	}
	var ps []problem
	for _, p := range was.Problems[:min(len(was.Problems), maxProblems)] {
		ps = append(ps, problem(p))
	}
	return l.begin(ctx, kindAccepted, c, func(period int64) Entry {
		return Entry{OrgID: platformLog, Actor: by, Action: AcceptAction, Target: "audit",
			Data: map[string]any{"period": period, "by": by, "reason": reason, "old_log_id": was.LogID, "problems": ps}}
	})
}

// KeepMoving moves the key every 15 minutes in which an entry was written, and
// once a day otherwise, until ctx ends. It counts its own waits, so a clock
// that jumps changes nothing.
func (l *Log) KeepMoving(ctx context.Context, clk clock.Clock) {
	for idle := 1; clk.Sleep(ctx, moveEvery) == nil; idle++ {
		used, err := l.used(ctx)
		if err == nil && !used && idle < idleMoves {
			continue
		}
		if err == nil {
			err = l.MoveKey(ctx)
		}
		switch {
		case err == nil:
			idle = 0
			l.note("", "", "")
		case ctx.Err() == nil:
			l.note("", err.Error(), fmt.Sprintf("audit: the signing key didn't move on: %v", err))
		}
	}
}

// used reports whether a log changed since the key moved.
func (l *Log) used(ctx context.Context) (bool, error) {
	now, ok, err := l.st.AuditPeriod(ctx, 0)
	if err != nil || !ok {
		return false, err
	}
	hs, err := l.st.AuditHeads(ctx, now.Number)
	return slices.ContainsFunc(hs, func(h store.AuditHead) bool { return h.Period == now.Number }), err
}
