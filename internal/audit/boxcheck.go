package audit

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Why a log, or the row of signing keys, isn't intact. They are all there is
// to say: never anything from an entry.
const (
	ReasonAltered     = "the entry does not fit its hash"
	ReasonUnreadable  = "the entry can't be opened"
	ReasonMissing     = "entries are missing"
	ReasonLink        = "the entry does not follow the one before it"
	ReasonNumber      = "an entry's number is damaged"
	ReasonUnsigned    = "the entries are not signed"
	ReasonHead        = "the entries do not fit the signed head"
	ReasonSignature   = "the signed head was changed"
	ReasonChanged     = "entries from before the log was sealed have changed since"
	ReasonPeriods     = "the row of signing keys was changed"
	ReasonLogs        = "the logs do not fit the list that was signed when the key moved"
	ReasonNoKey       = "the signing key is missing or can't be opened"
	ReasonOtherKey    = "the signing key does not belong to this database"
	ReasonNeverSigned = "the log was never signed"
	ReasonGone        = "entries that this server wrote are gone"
	ReasonSchema      = "the database is not as SheerGlass made it"
	ReasonWorded      = "this version of SheerGlass expects the database's tables in other words"
	ReasonKept        = "the file with the newest entries' numbers is missing, or can't be read or written"
	ReasonIndex       = "an index of the audit log leaves entries out"
	ReasonStale       = "the signing key has not moved for two days"
)

// Problem is entries of a log, From to To, that the check can't vouch for. Org
// is "" for what concerns the signing keys or every log; From and To are then 0.
type Problem struct {
	Org      string
	From, To int64
	Reason   string
}

// Break is a break that an operator accepted. By and Reason are empty when the
// entry that says so can't be read.
type Break struct {
	At         time.Time
	By, Reason string
}

// BoxResult is the state of every log of the box.
type BoxResult struct {
	// LogID is the fingerprint of the first signing key. The server can't
	// vouch for it: whoever controls the server can start another log with
	// another one. A machine outside compares it with the one it remembers.
	LogID    string
	Problems []Problem
	Breaks   []Break
	// Schema is what is foreign in the database (ReasonSchema).
	Schema []store.SchemaChange
	// Locked is true when an organisation's key is missing (ErrLocked).
	Locked bool
	// Hint is a sentence or two to show beside the problems, or "".
	Hint string
}

// Result is the state of one log.
type Result struct {
	State State
	LogID string
	// FirstBad is the first entry that nothing vouches for, 0 when the log is
	// intact. It may be one that is gone, or one that isn't there yet, when
	// only the signing key is wrong.
	FirstBad int64
	SignedTo int64  // the newest entry a signature covers
	Reason   string // one of the reasons above, "" when intact
	// OldTo is the newest entry from before the log was sealed (when the first
	// signing key was made, or a break accepted). Of the entries up to it the
	// check proves only that they are as they were then.
	OldTo int64
	// Breaks are the breaks that an operator accepted, as this log tells them.
	// Who and why is in the platform's log alone: the cause may be another
	// organisation's.
	Breaks []LogBreak
}

// LogBreak is an accepted break as one log tells it.
type LogBreak struct {
	At time.Time
	// FirstBad is the first bad entry of this log then; 0 when it was intact,
	// and the break concerned the signing keys or another log.
	FirstBad int64
}

// maxProblems bounds what is reported of one log. The last problem then
// reaches to the last bad entry.
const maxProblems = 100

// logState is what a Log remembers in memory.
type logState struct {
	mu sync.Mutex
	// good is the signatures that were found right, or made here. Each is of
	// its key, text and signature, so it stays right.
	good map[[sha256.Size]byte]struct{}
	// seals is the sealing entries of the period whose periodHash is sealsOf,
	// once their list was found right.
	sealsOf [sha256.Size]byte
	seals   map[string]seal
	noted   map[string]string // what was last logged, by organisation
	// seen is the newest head of each log that this process signed, or found
	// rightly signed: the log can't be shorter later.
	seen map[string]Head
	// unsigned is the entries of each log that were written without a signature.
	unsigned map[string]unsignedRange
	// The file that keeps both (keep.go): loaded, whether it was read; dirty,
	// whether there is more to write; lost, the log id of the run in which it
	// was missing; keepErr, why it can't be read just now; keepFails, how many
	// times in a row it could not be written.
	load       sync.Mutex
	loaded     bool
	dirty      bool
	lost       string
	keepErr    string
	keepFails  int
	sqlite     string // kept.SQLite
	schemaText string // and its text then
	moved      bool   // this process moved the key, so it needs no clock to tell its age
	wake       chan struct{}
	starting   bool             // the server runs, and hasn't come to move the key yet
	signsAt    time.Time        // with no key yet: about when KeepMoving makes the first one
	schema     string           // the outline of the schema that was found right
	stale      bool             // the key has not moved for staleMoves
	oldTo      map[string]int64 // oldTexts.to
}

// saw remembers h, the signed head of a log.
func (s *logState) saw(h Head) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if was, ok := s.seen[h.Org]; ok && was.LogID == h.LogID && was.Seq >= h.Seq {
		return
	}
	if s.seen == nil {
		s.seen = map[string]Head{}
	}
	s.seen[h.Org] = h
	s.dirty = true
}

// seenHeads is what is remembered of the run logID.
func (s *logState) seenHeads(logID string) map[string]Head {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]Head{}
	for org, h := range s.seen {
		if h.LogID == logID {
			out[org] = h
		}
	}
	return out
}

// maxGood bounds good, at about 40 bytes each.
const maxGood = 1 << 18

// signed reports whether sig is pub's signature of text.
func (s *logState) signed(pub, text, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	id := signatureID(pub, text, sig)
	s.mu.Lock()
	_, ok := s.good[id]
	s.mu.Unlock()
	if ok {
		return true
	}
	if !ed25519.Verify(pub, text, sig) {
		return false
	}
	s.remember(id)
	return true
}

func signatureID(pub, text, sig []byte) [sha256.Size]byte {
	return sha256.Sum256(parts("", string(pub), string(text), string(sig)))
}

func (s *logState) remember(id [sha256.Size]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.good == nil || len(s.good) >= maxGood {
		s.good = map[[sha256.Size]byte]struct{}{}
	}
	s.good[id] = struct{}{}
}

// SealAction is the entry that begins a run of signing keys in each log that
// is there. Its data say how the log was then (seal).
const SealAction = "audit.sealed"

// AcceptAction is the entry, in the platform's log, of an accepted break.
const AcceptAction = "audit.break_accepted"

// platformLog is the organisation id of the box's own log.
const platformLog = "_platform"

// seal is a sealing entry.
type seal struct {
	seq      int64
	hash     string
	shut     bool   // its data can't be opened, so nothing below is known
	Period   int64  `json:"period"`
	Entries  int64  `json:"entries"`             // how many were there
	FirstBad int64  `json:"first_bad,omitempty"` // a break that was there already
	Odd      int64  `json:"damaged_numbers,omitempty"`
	Snapshot string `json:"snapshot"` // of every entry before it (snapshot)
	// OldText is, in the platform's log alone, oldTexts.to.
	OldText map[string]int64 `json:"old_text,omitzero"`
	// PutAside is, in the platform's log alone and in a first seal, the signing
	// keys of an earlier log that a rollback put aside (PutAsideKeys).
	PutAside []string `json:"put_aside,omitempty"`
}

// whole is the handle of SheerGlass's own check on org's whole log.
func (l *Log) whole(org string) *store.Scoped {
	return l.st.For(store.NewScope(org, store.AppSet{All: true}))
}

// sealIn is the sealing entry of period in sc's log, if it has one.
func sealIn(ctx context.Context, sc *store.Scoped, period int64) (seal, bool, error) {
	var s seal
	var sealed []byte
	err := sc.Q().QueryRowContext(ctx, `SELECT seq, hash, data_enc FROM audit WHERE org_id=@sg_org
		AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND action=@action AND typeof(seq)='integer'
		ORDER BY seq DESC LIMIT 1`, sql.Named("action", SealAction)).Scan(&s.seq, &s.hash, &sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return seal{}, false, nil
	}
	if err != nil {
		return seal{}, false, err
	}
	b, err := openCell(ctx, sc, "data_enc", s.seq, sealed)
	if unreadable(err) {
		// It may be the one: its number and hash are in the clear, and the
		// signed list tells.
		s.shut = true
		return s, true, nil
	}
	if err != nil {
		return seal{}, false, err
	}
	if json.Unmarshal(b, &s) != nil || s.Period != period {
		return seal{}, false, nil
	}
	return s, true, nil
}

// sealsOf is the sealing entries of period in all logs.
func (l *Log) sealsOf(ctx context.Context, logs []store.AuditLogEnd, period int64) (map[string]seal, error) {
	out := map[string]seal{}
	for _, e := range logs {
		if e.Org == "" {
			continue // nobody's: Append refuses it
		}
		s, ok, err := sealIn(ctx, l.whole(e.Org), period)
		if err != nil {
			return nil, err
		}
		if ok {
			out[e.Org] = s
		}
	}
	return out, nil
}

// sealHeads is the list that the first period of a run signed.
func sealHeads(seals map[string]seal) []Head {
	var hs []Head
	for _, org := range slices.Sorted(maps.Keys(seals)) {
		hs = append(hs, Head{Org: org, Seq: seals[org].seq, Hash: seals[org].hash})
	}
	return hs
}

// problems is what is wrong with one log.
type problems struct {
	org string
	ps  []Problem
}

func (p *problems) add(from, to int64, reason string) {
	to = max(from, to)
	for i := len(p.ps) - 1; i >= 0; i-- {
		if q := &p.ps[i]; q.Reason == reason && q.From <= from && q.To >= from-1 {
			q.To = max(q.To, to)
			return
		}
	}
	if len(p.ps) >= maxProblems {
		last := &p.ps[len(p.ps)-1]
		last.To = max(last.To, to)
		return
	}
	p.ps = append(p.ps, Problem{Org: p.org, From: from, To: to, Reason: reason})
}

// first is the problem with the lowest number.
func (p *problems) first() (Problem, bool) {
	if len(p.ps) == 0 {
		return Problem{}, false
	}
	return slices.MinFunc(p.ps, func(a, b Problem) int { return cmp.Compare(a.From, b.From) }), true
}

// lastEntry is the last entry that a problem is about, 0 for none.
func (p *problems) lastEntry() (to int64) {
	for _, q := range p.ps {
		to = max(to, q.To)
	}
	return to
}

// check is one look at the signatures and the logs.
type check struct {
	l     *Log
	state store.AuditState
	// from: the periods from this number on are checked, and the entries
	// written in them. full: that is the whole of the present run.
	from     int64
	full     bool
	signed   bool                         // there are periods, so every log must be signed
	run      Run                          // the present one
	again    bool                         // it began with an accepted break
	seals    map[string]seal              // its sealing entries
	heads    map[string][]store.AuditHead // its rightly signed heads, by period
	vouched  map[string]int64             // how far the last list that fits covers a log
	seen     map[string]Head              // what this process knew before it looked
	unsigned map[string]unsignedRange     // the same, of logState.unsigned
	schema   []store.SchemaChange
	blind    bool      // the schema is changed so that nothing else can be read
	box      []Problem // the keys', the lists' and the database's own
	own      map[string]*problems
	logs     map[string]walked // by walkAll
	locked   []string          // the logs with entries whose key is missing just now
}

func (c *check) of(org string) *problems {
	p, ok := c.own[org]
	if !ok {
		p = &problems{org: org}
		c.own[org] = p
	}
	return p
}

func (c *check) wrong(reason string) {
	if p := (Problem{Reason: reason}); !slices.Contains(c.box, p) {
		c.box = append(c.box, p)
	}
}

// stateAndKey is the state of the signatures and the run that the signer holds
// for its newest period, or why it holds none. The key may move between the two
// looks, so one that doesn't fit is looked at again; the last time with the
// write lock held, as every move holds it.
func (l *Log) stateAndKey(ctx context.Context) (state store.AuditState, held Run, why, err error) {
	look := func(st *store.Store) error {
		var err error
		if state, err = st.AuditState(ctx); err != nil || l.signer == nil || len(state.Periods) == 0 {
			return err
		}
		held, why = l.signer.Holds(state.Periods[len(state.Periods)-1])
		return nil
	}
	for range 3 {
		if err = look(l.st); err != nil || why == nil {
			return state, held, why, err
		}
	}
	err = l.st.Tx(ctx, look)
	return state, held, why, err
}

// newCheck reads the periods and the signed heads and checks them, from period
// from on. The entries themselves are walk's.
func (l *Log) newCheck(ctx context.Context, from int64) (*check, error) {
	remembered := l.remember(ctx, l.st)
	l.state.mu.Lock()
	seen, unsigned, stale := maps.Clone(l.state.seen), maps.Clone(l.state.unsigned), l.state.stale // before the look: what is signed meanwhile isn't in it
	l.state.mu.Unlock()
	changes, err := l.st.SchemaChanges(ctx)
	if err != nil {
		return nil, err
	}
	state, held, why, err := l.stateAndKey(ctx)
	if err != nil && len(changes) > 0 {
		// The tables can't even be read: that is the finding.
		return &check{l: l, schema: changes, blind: true, own: map[string]*problems{}, vouched: map[string]int64{},
			box: []Problem{{Reason: ReasonSchema}}}, nil
	}
	if err != nil {
		return nil, err
	}
	if remembered != nil {
		return nil, remembered
	}
	c := &check{l: l, state: state, from: from, full: true, seals: map[string]seal{}, heads: map[string][]store.AuditHead{},
		vouched: map[string]int64{}, own: map[string]*problems{}, seen: seen, unsigned: unsigned, schema: changes}
	if len(c.schema) > 0 {
		if l.worded(ctx, c.schema) {
			c.wrong(ReasonWorded)
		} else {
			c.wrong(ReasonSchema)
		}
	} else {
		l.foundRight(ctx)
	}
	ps := state.Periods
	if !stale && l.signer != nil {
		if stale, err = l.standsStill(ctx, ps); err != nil {
			return nil, err
		}
	}
	if stale {
		c.wrong(ReasonStale)
	}
	if len(ps) == 0 {
		// Before the first signature the log is as good as its hashes. But one
		// that was signed, on a box that has the key, lost its signatures.
		switch {
		case len(state.Heads) > 0:
			c.wrong(ReasonPeriods)
		case l.signer != nil && l.neverSigned() != nil:
			c.wrong(ReasonNeverSigned)
		}
		return c, c.checkIndexes(ctx)
	}
	c.signed = true
	start, last := len(ps)-1, ps[len(ps)-1]
	for start > 0 && ps[start].Kind == kindNext {
		start--
	}
	run := ps[start:]
	c.run = Run{LogID: logID(run[0].PublicKey), First: run[0].Number}
	c.again = run[0].Kind != kindFirst
	if c.from = min(c.from, last.Number); c.from > c.run.First {
		c.full = false
	} else {
		c.from = c.run.First
	}
	if l.signer != nil {
		switch {
		case errors.Is(why, errOtherKey):
			c.wrong(ReasonOtherKey)
		case why != nil:
			c.wrong(ReasonNoKey)
		case held != c.run:
			c.wrong(ReasonPeriods)
		}
	}
	valid := c.validPeriods(ps[:start], run)
	c.checkHeads(valid, last.Number)
	if err := c.checkLists(ctx, valid); err != nil {
		return nil, err
	}
	if l.signer != nil && why == nil && l.state.keepProblem(c.run.LogID) {
		c.wrong(ReasonKept) // after what is surely wrong
	}
	return c, c.checkIndexes(ctx)
}

// checkIndexes is for a full check alone: it reads every entry.
func (c *check) checkIndexes(ctx context.Context) error {
	if !c.full {
		return nil
	}
	ok, err := c.l.st.IndexesFit(ctx)
	if err == nil && !ok {
		c.wrong(ReasonIndex)
	}
	return c.unlessChanged(err)
}

// unlessChanged is err, which came from reading the tables, unless a changed
// schema explains it, which is reported then.
func (c *check) unlessChanged(err error) error {
	if len(c.schema) > 0 {
		return nil
	}
	return err
}

// validPeriods is the periods of the run up to the first one that doesn't fit.
// before are the ones of earlier runs.
func (c *check) validPeriods(before, run []store.AuditPeriod) []store.AuditPeriod {
	for i, p := range run {
		var ok bool
		if i == 0 {
			number, prev := int64(1), make([]byte, sha256.Size)
			if len(before) > 0 {
				number = before[len(before)-1].Number + 1
			}
			if p.Kind == kindAccepted {
				prev = periodsHash(before)
			}
			ok = p.Number == number && bytes.Equal(p.PrevHash, prev) &&
				(p.Kind == kindAccepted || p.Kind == kindFirst && len(before) == 0) &&
				c.l.state.signed(p.PublicKey, periodText(p), p.Signature)
		} else {
			last := run[i-1]
			ok = p.Kind == kindNext && p.Number == last.Number+1 && bytes.Equal(p.PrevHash, periodHash(last)) &&
				(p.Number < c.from || c.l.state.signed(last.PublicKey, periodText(p), p.Signature))
		}
		if !ok {
			c.wrong(ReasonPeriods)
			return run[:i]
		}
	}
	return run
}

// checkHeads keeps the heads of the run that are rightly signed. newest is the
// number of the last period.
func (c *check) checkHeads(valid []store.AuditPeriod, newest int64) {
	for _, h := range c.state.Heads {
		if h.Period >= 0 && h.Period < c.run.First {
			continue // of a run that ended with an accepted break
		}
		if h.Period-c.run.First >= int64(len(valid)) && h.Period <= newest {
			continue // the period is wrong, and reported; not this head
		}
		last := int64(0)
		if hs := c.heads[h.Org]; len(hs) > 0 {
			last = hs[len(hs)-1].Seq
		}
		i := h.Period - c.run.First
		ok := i >= 0 && i < int64(len(valid)) && h.Seq > last
		// An earlier period's head is covered by the list that the next one
		// signed. So a check doesn't verify a signature for every log and every
		// period there ever was.
		if ok && i == int64(len(valid))-1 {
			text := headText(h.Period, Head{LogID: c.run.LogID, Org: h.Org, Seq: h.Seq, Hash: h.Hash})
			ok = c.l.state.signed(valid[i].PublicKey, text, h.Signature)
		}
		if !ok {
			c.of(h.Org).add(last+1, h.Seq, ReasonSignature)
			continue
		}
		c.heads[h.Org] = append(c.heads[h.Org], h)
	}
	for org, hs := range c.heads {
		if h := hs[len(hs)-1]; h.Period == newest {
			c.l.state.saw(Head{LogID: c.run.LogID, Org: org, Seq: h.Seq, Hash: h.Hash})
		}
	}
}

// checkLists compares the list that each period signed with the heads as they
// are stored. A list is one hash, so a wrong one doesn't tell whose log it is.
func (c *check) checkLists(ctx context.Context, valid []store.AuditPeriod) error {
	if len(valid) == 0 {
		return nil
	}
	if err := c.findSeals(ctx, valid[0]); err != nil {
		return err
	}
	for org, s := range c.seals {
		c.vouched[org] = s.seq
	}
	byPeriod := map[int64][]Head{}
	for _, h := range c.state.Heads {
		byPeriod[h.Period] = append(byPeriod[h.Period], Head{Org: h.Org, Seq: h.Seq, Hash: h.Hash})
	}
	var now []Head
	for i := 1; i < len(valid); i++ {
		changed := byPeriod[valid[i-1].Number]
		for _, h := range changed { // both are sorted by organisation
			at, ok := slices.BinarySearchFunc(now, h.Org, func(a Head, org string) int { return cmp.Compare(a.Org, org) })
			if ok {
				now[at] = h
			} else {
				now = slices.Insert(now, at, h)
			}
		}
		if !bytes.Equal(logsHash(now), valid[i].LogsHash) {
			c.wrong(ReasonLogs)
			return nil
		}
		for _, h := range changed {
			c.vouched[h.Org] = h.Seq
		}
	}
	return nil
}

// findSeals finds the sealing entries of the run that first begins, and checks
// them against its list. Once right, they are remembered: they never change,
// and finding one reads a whole log.
func (c *check) findSeals(ctx context.Context, first store.AuditPeriod) error {
	id, s := [sha256.Size]byte(periodHash(first)), c.l.state
	s.mu.Lock()
	known := s.seals != nil && s.sealsOf == id
	if known {
		c.seals = s.seals
	}
	s.mu.Unlock()
	if known {
		return nil
	}
	var err error
	if c.seals, err = c.l.sealsOf(ctx, c.state.Logs, first.Number); err != nil {
		return err
	}
	if !fitSeals(c.seals, first.LogsHash) {
		c.wrong(ReasonLogs)
		return nil
	}
	for _, e := range c.seals {
		if e.shut {
			return nil // not to be remembered: its key may be back later
		}
	}
	s.mu.Lock()
	s.sealsOf, s.seals = id, c.seals
	s.mu.Unlock()
	return nil
}

// fitSeals reports whether seals are the ones in a signed list. Those that can't
// be opened may be of an earlier run: if the list fits without them, they are
// taken out.
func fitSeals(seals map[string]seal, list []byte) bool {
	if bytes.Equal(logsHash(sealHeads(seals)), list) {
		return true
	}
	without := maps.Clone(seals)
	maps.DeleteFunc(without, func(_ string, s seal) bool { return s.shut })
	if len(without) == len(seals) || !bytes.Equal(logsHash(sealHeads(without)), list) {
		return false
	}
	maps.DeleteFunc(seals, func(_ string, s seal) bool { return s.shut })
	return true
}

// snapshot goes over the entries of a log as they are: readable or not, and
// whatever their hashes say. A seal has the one over all entries before it.
type snapshot [sha256.Size]byte

func (s *snapshot) add(seq int64, what ...string) {
	*s = sha256.Sum256(parts(tagSnapshot, append([]string{string(s[:]), decimal(seq)}, what...)...))
}

func (s snapshot) String() string { return fmt.Sprintf("%x", s[:]) }

// walkBatch is how many entries are read at once. Between two batches nothing
// is held, so no write and no checkpoint waits for a check.
const walkBatch = 1000

// betweenBatches is called after each one, for a test that writes there.
var betweenBatches = func() {}

// stored is an entry as the walk reads it.
type stored struct {
	seq, at, version                     int64
	actor, source, action, target, appID string
	data                                 []byte
	hashes                               storedHashes
	odd                                  bool   // version or at is no number
	texts                                bool   // what must be text is text
	raw                                  string // at and version, as they are
}

func batch(ctx context.Context, sc *store.Scoped, after, to int64) ([]stored, error) {
	rows, err := sc.Q().QueryContext(ctx,
		`SELECT seq, actor, source, digest_version, action, target, app_id, data_enc, at, prev_hash, hash, old_hashes_enc,
			typeof(actor)='text' AND typeof(source)='text' AND typeof(action)='text' AND typeof(target)='text' AND typeof(app_id)='text'
				AND typeof(prev_hash)='text' AND typeof(hash)='text' FROM audit
		WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
			AND typeof(seq)='integer' AND seq>@after AND seq<=@to ORDER BY seq LIMIT @n`,
		sql.Named("after", after), sql.Named("to", to), sql.Named("n", walkBatch))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []stored
	for rows.Next() {
		var e stored
		var ver, at any
		if err := rows.Scan(&e.seq, &e.actor, &e.source, &ver, &e.action, &e.target, &e.appID, &e.data, &at,
			&e.hashes.prev, &e.hashes.hash, &e.hashes.sealed, &e.texts); err != nil {
			return nil, err
		}
		e.raw = fmt.Sprintf("%v %v", at, ver)
		var ok1, ok2 bool
		e.version, ok1 = ver.(int64)
		e.at, ok2 = at.(int64)
		e.odd = !ok1 || !ok2
		out = append(out, e)
	}
	return out, rows.Err()
}

// walked is what walk found in one log.
type walked struct {
	signedTo int64
	to       int64    // the last entry read
	snap     snapshot // over every entry up to it (a full walk only)
}

// walk checks the entries of sc's log.
func (c *check) walk(ctx context.Context, sc *store.Scoped) (walked, error) {
	if c.blind {
		return walked{}, nil
	}
	w, err := c.walkLog(ctx, sc)
	return w, c.unlessChanged(err)
}

func (c *check) walkLog(ctx context.Context, sc *store.Scoped) (walked, error) {
	org := sc.Org()
	var log store.AuditLogEnd
	if i := slices.IndexFunc(c.state.Logs, func(e store.AuditLogEnd) bool { return e.Org == org }); i >= 0 {
		log = c.state.Logs[i]
	}
	p, heads := c.of(org), c.heads[org]
	mark, hasSeal := c.seals[org]
	w := &walker{l: c.l, p: p, prev: GenesisHash, known: true, top: DigestV1}
	defer func() {
		if w.locked && !slices.Contains(c.locked, org) {
			c.locked = append(c.locked, org)
		}
	}()
	if hasSeal && c.full {
		ks, err := c.l.st.HashKeys(ctx)
		if err != nil {
			return walked{}, err
		}
		w.compareWith(ks)
	}
	var base int64 // the walk begins after it
	if !c.full {
		for len(heads) > 0 && heads[0].Period < c.from {
			base, w.prev, w.top = heads[0].Seq, heads[0].Hash, DigestV4
			heads = heads[1:]
		}
		hasSeal = false
	}
	out := walked{signedTo: base, to: base}
	matched, before := base, len(p.ps)
	for {
		es, err := batch(ctx, sc, out.to, log.Seq)
		if err != nil {
			return out, err
		}
		betweenBatches()
		for _, e := range es {
			// What an accepted break left is as it is: the seal after it says
			// whether it has changed since.
			w.quiet = c.again && hasSeal && e.seq < mark.seq
			if e.seq != out.to+1 {
				w.wrong(out.to+1, e.seq-1, ReasonMissing)
				w.known = false
			}
			if hasSeal && e.seq == mark.seq {
				w.known = w.known && !c.again
				// A change that the hashes show is named by its entry.
				shown := len(p.ps) > before && mark.FirstBad == 0 && !c.again
				if !mark.shut && !w.matches(mark.Snapshot) && !shown {
					p.add(1, e.seq-1, ReasonChanged)
				}
				if e.hashes.hash != mark.hash {
					p.add(e.seq, e.seq, ReasonHead)
				}
			}
			hash, err := w.entry(ctx, sc, e)
			if err != nil {
				return out, err
			}
			for len(heads) > 0 && heads[0].Seq <= e.seq {
				if heads[0].Seq == e.seq && heads[0].Hash == hash {
					out.signedTo = e.seq
				} else {
					p.add(matched+1, heads[0].Seq, ReasonHead)
				}
				matched, heads = heads[0].Seq, heads[1:]
			}
			// After the signed heads: what they report already isn't another
			// problem, or a second look would find more than the first.
			if h, ok := c.seen[org]; ok && h.Seq == e.seq && h.LogID == c.run.LogID && h.Hash != hash {
				p.add(e.seq, e.seq, ReasonHead)
			}
			out.to = e.seq
		}
		if len(es) < walkBatch {
			break
		}
	}
	out.snap = w.snap
	if out.to < log.Seq { // removed since the numbers were read
		p.add(out.to+1, log.Seq, ReasonMissing)
	}
	switch {
	case len(heads) > 0:
		// From the first one that is gone, also when new entries have taken
		// some of the numbers since.
		p.add(matched+1, heads[len(heads)-1].Seq, ReasonMissing)
	case c.signed && out.to > matched:
		p.add(matched+1, out.to, ReasonUnsigned)
	}
	// What was seen signed, or written without a signature, must still be there.
	last := int64(0)
	if hs := c.heads[org]; len(hs) > 0 {
		last = hs[len(hs)-1].Seq
	}
	if h, ok := c.seen[org]; ok && c.signed && h.LogID == c.run.LogID && last < h.Seq {
		p.add(last+1, h.Seq, ReasonGone)
	}
	if r, ok := c.unsigned[org]; ok && c.signed && r.holds(c.run.LogID, last) {
		if out.to >= r.from {
			p.add(r.from, min(r.to, out.to), ReasonUnsigned)
		}
		if log.Seq < r.to {
			p.add(max(r.from, log.Seq+1), r.to, ReasonGone)
		}
	}
	if log.Odd > 0 && (!c.again || log.Odd != c.seals[org].Odd && !c.seals[org].shut) {
		p.add(out.to+1, out.to+1, ReasonNumber)
	}
	return out, nil
}

// walker goes from entry to entry along the hashes.
type walker struct {
	l     *Log
	p     *problems
	quiet bool   // report nothing
	prev  string // the hash of the entry before, if known
	known bool
	top   int64 // the highest digest version so far
	// snap is what a seal written now holds. It takes an entry that no hash
	// key's salt fits (one from before v4, or an altered one) with no salt at
	// all, so that no rotation of the master key changes it.
	snap snapshot
	// keyed is, for each of keys, the snapshot that a seal written while that
	// key was the active one holds: such an entry was taken with the active
	// key's salt then. A rotation keeps every hash key, so whichever key a
	// seal was written under is among them. Only a walk that compares with a
	// seal has them.
	keys  atrest.HashKeys
	keyed []snapshot
	// locked: an entry's key is missing, which is no damage: it may be back.
	locked bool
}

// compareWith makes w keep the snapshots that a seal may hold (matches).
func (w *walker) compareWith(ks atrest.HashKeys) {
	w.keys, w.keyed = ks, make([]snapshot, len(ks))
	for i := range w.keyed {
		w.keyed[i] = w.snap
	}
}

// matches reports whether a seal's snapshot is one of w's.
func (w *walker) matches(sealed string) bool {
	if w.snap.String() == sealed {
		return true
	}
	return slices.ContainsFunc(w.keyed, func(s snapshot) bool { return s.String() == sealed })
}

// addSalted adds an entry that is the same in every snapshot.
func (w *walker) addSalted(seq int64, what ...string) {
	w.snap.add(seq, what...)
	for i := range w.keyed {
		w.keyed[i].add(seq, what...)
	}
}

// addUnsalted adds an entry whose text no salt fits: what holds at i its
// content hash, with no salt in snap and with each key's in keyed.
func (w *walker) addUnsalted(org string, seq int64, what []string, i int, text []byte) {
	what = slices.Clone(what)
	what[i] = hexSum(parts(tagSnapshot, "unsalted", string(text)))
	w.snap.add(seq, what...)
	for k, key := range w.keys {
		what[i] = contentHash(key.Hash("audit-salt", org+"/"+decimal(seq)), text)
		w.keyed[k].add(seq, what...)
	}
}

func (w *walker) wrong(from, to int64, reason string) {
	if !w.quiet && w.p != nil {
		w.p.add(from, to, reason)
	}
}

// entry checks e and returns its stored hash, "" if it can't be read. Reported
// is an entry that is altered or doesn't follow the one before it, or whose
// encrypted data or hashes don't open (also one moved from another entry); an
// unknown digest version; a lower one than before (a downgrade); an entry of v1
// with a stored source; and one before v3 with an app id, which its digest
// doesn't cover.
func (w *walker) entry(ctx context.Context, sc *store.Scoped, e stored) (hash string, err error) {
	defer func() { w.prev, w.known = hash, hash != "" }()
	prev, hash, err := e.hashes.open(ctx, sc, e.seq, int(e.version))
	open := err == nil && !e.odd
	if err != nil && !unreadable(err) {
		return "", err
	}
	w.locked = w.locked || err != nil && !store.IsDamaged(err)
	data, err := openCell(ctx, sc, "data_enc", e.seq, e.data)
	open = open && err == nil
	if err != nil && !unreadable(err) {
		return "", err
	}
	w.locked = w.locked || err != nil && !store.IsDamaged(err)
	if hash == "" && e.version >= DigestV4 && isHash(e.hashes.hash) {
		hash = e.hashes.hash // in the clear, whatever else is damaged
	}
	columns := []string{e.actor, e.source, e.action, e.target, e.appID}
	if !open {
		w.wrong(e.seq, e.seq, ReasonUnreadable)
		w.addSalted(e.seq, append(columns, "unreadable", e.raw, string(e.data), string(e.hashes.sealed), e.hashes.prev, e.hashes.hash)...)
		return hash, nil
	}
	text, err := entryText(int(e.version), e.seq, sc.Org(), e.actor, e.source, e.action, e.target, e.appID, string(data), time.Unix(0, e.at))
	if err != nil { // the data is no JSON
		w.wrong(e.seq, e.seq, ReasonAltered)
		w.addUnsalted(sc.Org(), e.seq, append(columns, "malformed", ""), len(columns)+1, data)
		return hash, nil
	}
	salt, fits, err := w.l.saltOf(ctx, sc.Org(), e.seq, text, prev, hash)
	if err != nil {
		return "", err
	}
	content := contentHash(salt, text)
	// The text of v1 names no version and no source, nor that of v2 the app.
	what := []string{decimal(e.version), e.source, e.appID, content, prev, hash, fmt.Sprint(e.texts)}
	if fits {
		w.addSalted(e.seq, what...)
	} else {
		w.addUnsalted(sc.Org(), e.seq, what, 3, text)
	}
	calc := linkHash(prev, content)
	if e.version < DigestV4 {
		calc = hexSum(append([]byte(prev), text...))
	}
	switch {
	// The same bytes as another type have the same hash, and no filter finds
	// them.
	case !e.texts || e.version < DigestV1 || e.version > DigestV4 || e.version < w.top ||
		e.version == DigestV1 && e.source != "" || e.version < DigestV3 && e.appID != "" || calc != hash:
		w.wrong(e.seq, e.seq, ReasonAltered)
	case w.known && prev != w.prev:
		w.wrong(e.seq, e.seq, ReasonLink)
	}
	w.top = max(w.top, min(e.version, DigestV4))
	return hash, nil
}

// Verify checks the log of the handle's organisation: every entry against its
// hash and the one before it, and the signatures. It needs the whole chain: a
// handle that does not reach every app is refused (store.ErrOutOfScope).
//
// What it can't see: the newest entries cut off by somebody who can also write
// to the server's folder (keep.go); false entries that the server itself signed, once
// somebody controls it; and what was changed before the log was sealed. A head
// that another machine remembers shows the first (Head.Line).
func (l *Log) Verify(ctx context.Context, sc *store.Scoped) (Result, error) {
	if !sc.AppSet().All {
		return Result{}, fmt.Errorf("audit: verify walks the whole chain: %w", store.ErrOutOfScope)
	}
	c, err := l.newCheck(ctx, 0)
	if err != nil {
		return Result{}, err
	}
	w, err := c.walk(ctx, sc)
	if err != nil {
		return Result{}, err
	}
	// What is wrong with the keys or the lists may be wrong with this log: it
	// is vouched for as far as the last list that fits.
	p := problems{org: sc.Org()}
	for _, b := range c.box {
		at := c.vouched[sc.Org()] + 1
		if b.Reason == ReasonNoKey || b.Reason == ReasonOtherKey {
			at = w.signedTo + 1
		}
		p.add(at, at, b.Reason)
	}
	p.ps = append(p.ps, c.of(sc.Org()).ps...)
	out := Result{State: c.stateOf(sc.Org()), LogID: c.run.LogID, SignedTo: w.signedTo, OldTo: max(0, c.seals[sc.Org()].seq-1)}
	if first, ok := p.first(); ok {
		out.FirstBad, out.Reason = first.From, first.Reason
	}
	out.Breaks, err = c.logBreaks(ctx, sc)
	return out, c.unlessChanged(err)
}

// logBreaks are the accepted breaks that sc's log has a sealing entry of.
func (c *check) logBreaks(ctx context.Context, sc *store.Scoped) ([]LogBreak, error) {
	accepted := map[int64]bool{}
	for _, p := range c.state.Periods {
		if p.Kind == kindAccepted {
			accepted[p.Number] = true
		}
	}
	if len(accepted) == 0 {
		return nil, nil
	}
	rows, err := sc.Q().QueryContext(ctx, `SELECT seq, at, data_enc FROM audit WHERE org_id=@sg_org
		AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND action=@action AND typeof(seq)='integer' ORDER BY seq`,
		sql.Named("action", SealAction))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LogBreak
	for rows.Next() {
		var seq int64
		var at any
		var sealed []byte
		if err := rows.Scan(&seq, &at, &sealed); err != nil {
			return nil, err
		}
		b, err := openCell(ctx, sc, "data_enc", seq, sealed)
		if unreadable(err) {
			continue // reported as such
		}
		if err != nil {
			return nil, err
		}
		var s seal
		n, _ := at.(int64)
		if json.Unmarshal(b, &s) == nil && accepted[s.Period] {
			delete(accepted, s.Period) // one for each
			out = append(out, LogBreak{At: time.Unix(0, n).UTC(), FirstBad: s.FirstBad})
		}
	}
	return out, rows.Err()
}

// CheckAll checks every log and every signing key, from period from on; 0 is
// all. A check from a later period trusts what was before it.
func (l *Log) CheckAll(ctx context.Context, from int64) (BoxResult, error) {
	c, err := l.newCheck(ctx, from)
	if err != nil {
		return BoxResult{}, err
	}
	if err := c.walkAll(ctx); err != nil {
		return BoxResult{}, err
	}
	return c.result(ctx)
}

// walkAll walks every log that is there or was signed.
func (c *check) walkAll(ctx context.Context) error {
	orgs := map[string]bool{}
	for _, e := range c.state.Logs {
		orgs[e.Org] = true
	}
	for org := range c.heads {
		orgs[org] = true
	}
	for org := range c.seen {
		orgs[org] = true
	}
	for org := range c.unsigned {
		orgs[org] = true
	}
	delete(orgs, "") // nobody's: Append refuses it
	c.logs = map[string]walked{}
	for _, org := range slices.Sorted(maps.Keys(orgs)) {
		w, err := c.walk(ctx, c.l.whole(org))
		if err != nil {
			return err
		}
		c.logs[org] = w
	}
	return nil
}

func (c *check) result(ctx context.Context) (BoxResult, error) {
	out := BoxResult{LogID: c.run.LogID, Problems: slices.Clone(c.box), Schema: c.schema, Locked: len(c.locked) > 0}
	for _, org := range slices.Sorted(maps.Keys(c.own)) {
		out.Problems = append(out.Problems, c.own[org].ps...)
	}
	for _, p := range c.state.Periods {
		if p.Kind != kindAccepted {
			continue
		}
		b, err := c.l.accepted(ctx, p)
		if err != nil {
			return BoxResult{}, err
		}
		out.Breaks = append(out.Breaks, b)
	}
	out.Hint = c.l.hint(ctx, out.Problems, c.schema)
	return out, nil
}

// accepted is the break that began p, as the platform's log tells it.
func (l *Log) accepted(ctx context.Context, p store.AuditPeriod) (Break, error) {
	var out Break
	if n, err := strconv.ParseInt(p.Started, 10, 64); err == nil {
		out.At = time.Unix(0, n).UTC()
	}
	sc := l.whole(platformLog)
	rows, err := sc.Q().QueryContext(ctx, `SELECT seq, data_enc FROM audit WHERE org_id=@sg_org
		AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND action=@action AND typeof(seq)='integer' ORDER BY seq`,
		sql.Named("action", AcceptAction))
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var seq int64
		var sealed []byte
		if err := rows.Scan(&seq, &sealed); err != nil {
			return out, err
		}
		b, err := openCell(ctx, sc, "data_enc", seq, sealed)
		if unreadable(err) {
			continue
		}
		if err != nil {
			return out, err
		}
		var said struct {
			Period     int64
			By, Reason string
		}
		if json.Unmarshal(b, &said) == nil && said.Period == p.Number {
			out.By, out.Reason = said.By, said.Reason
		}
	}
	return out, rows.Err()
}
