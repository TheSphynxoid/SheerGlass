package audit

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Whoever can write the database can cut the newest entries off together with
// their signatures. So the newest signed head of every log is also kept outside
// it, in a file beside the signing key and signed with it: after a start, a log
// must still reach as far as the file says. The file also keeps which entries
// were left without a signature, because somebody could otherwise clear them
// away, with the cause, before the next start.

const (
	// HeadsFile is that file, in the state folder. It holds no secret.
	HeadsFile = "audit.heads"
	// NextHeadsFile is the first one of a new run of keys. It is written before
	// the run is, so a run without any is one that lost it.
	NextHeadsFile = HeadsFile + ".next"
	// oldHeadsFile is one that could not be used, put aside.
	oldHeadsFile = HeadsFile + ".damaged"

	keptMagic = "sheerglass-audit-heads 1\n"
	// maxHeadsFile bounds what is read of it: some 200,000 logs.
	maxHeadsFile = 32 << 20
	// keepEvery is how often it is written while entries are.
	keepEvery = time.Minute
	// maxKeepFails is how often it can't be written before the check says so: a
	// day.
	maxKeepFails = int(24 * time.Hour / keepEvery)
	// maxKeptAge is how many periods back the key that signed the file may be.
	// The file is written after each move.
	maxKeptAge = 200
)

// kept is what the file says.
type kept struct {
	LogID string     `json:"log_id"`
	Heads []keptHead `json:"heads"`
	// Unsigned is entries that were written without a signature.
	Unsigned []keptRange `json:"unsigned,omitempty"`
	// Lost: the file before this one was gone or damaged.
	Lost bool `json:"lost,omitempty"`
	// SQLite is the version under which the schema was last found right, and
	// Schema its text then (store.SchemaText), or what this server's own
	// migrations have made of it since.
	SQLite string `json:"sqlite,omitempty"`
	Schema string `json:"schema,omitempty"`
}

type keptHead struct {
	Org  string `json:"org"`
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

type keptRange struct {
	Org  string `json:"org"`
	From int64  `json:"from"`
	To   int64  `json:"to"`
}

// unsignedRange is keptRange in memory. logID is "" while no key says which run
// it is.
type unsignedRange struct {
	logID    string
	from, to int64
}

// errDamaged is a file that will not get better by itself.
var errDamaged = errors.New("the file is damaged, or not signed by this server")

// parseKept reads the file's content: what it says, and whose signature it has.
func parseKept(b []byte) (k kept, pub []byte, err error) {
	rest, ok := bytes.CutPrefix(b, []byte(keptMagic))
	body, tail, ok2 := bytes.Cut(rest, []byte("\n"))
	p, s, ok3 := bytes.Cut(bytes.TrimSuffix(tail, []byte("\n")), []byte(" "))
	pub, err1 := hex.DecodeString(string(p))
	sig, err2 := hex.DecodeString(string(s))
	if !ok || !ok2 || !ok3 || err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize ||
		!ed25519.Verify(pub, parts(tagKept, string(body)), sig) || json.Unmarshal(body, &k) != nil {
		return kept{}, nil, errDamaged
	}
	return k, pub, nil
}

// periods is a store, or a handle in a transaction.
type periods interface {
	AuditPeriod(ctx context.Context, n int64) (store.AuditPeriod, bool, error)
}

func (l *Log) headsPath() string { return filepath.Join(l.signer.Folder(), HeadsFile) }

// readKept reads the file, or if it says nothing about run, the present one, the
// file that was written when run began. ok is false when neither does. An error
// other than errDamaged and fs.ErrNotExist may pass.
func (l *Log) readKept(ctx context.Context, q periods, run Run, present []byte) (k kept, ok bool, err error) {
	if k, ok, err = l.readKeptFile(ctx, q, HeadsFile, run, present); ok {
		return k, true, nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return kept{}, false, err // damaged, or unreadable: no other file hides that
	}
	next, ok, _ := l.readKeptFile(ctx, q, NextHeadsFile, run, present)
	if !ok {
		return kept{}, false, err
	}
	// It stands in only until the first Keep of its run, in the run's first
	// period: later audit.heads must be there.
	if now, _, perr := q.AuditPeriod(ctx, 0); perr != nil {
		return kept{}, false, perr
	} else if now.Number != run.First {
		return kept{}, false, errDamaged
	}
	return next, true, nil
}

func (l *Log) readKeptFile(ctx context.Context, q periods, name string, run Run, present []byte) (k kept, ok bool, err error) {
	b, err := readSmallFile(filepath.Join(l.signer.Folder(), name), maxHeadsFile)
	if err != nil {
		return kept{}, false, err
	}
	k, pub, err := parseKept(b)
	if err != nil || k.LogID != run.LogID {
		return kept{}, false, err
	}
	if bytes.Equal(pub, present) {
		return k, true, nil
	}
	// The key has moved since.
	now, _, err := q.AuditPeriod(ctx, 0)
	for n := now.Number; err == nil && n >= run.First && n > now.Number-maxKeptAge; n-- {
		var p store.AuditPeriod
		if p, _, err = q.AuditPeriod(ctx, n); err == nil && bytes.Equal(p.PublicKey, pub) {
			return k, true, nil
		}
	}
	if err == nil {
		err = errDamaged
	}
	return kept{}, false, err
}

// remember reads the file once, before anything is signed or checked.
func (l *Log) remember(ctx context.Context, q periods) error {
	if l.signer == nil {
		return nil
	}
	s := l.state
	s.load.Lock()
	defer s.load.Unlock()
	if s.loaded {
		return nil
	}
	now, signed, err := q.AuditPeriod(ctx, 0)
	if err != nil {
		return err
	}
	fits := signed
	if signed { // first: the key that fits may still be beside its place
		_, err := l.signer.Holds(now)
		fits = err == nil
	}
	present, run, err := l.signer.Present()
	if err != nil {
		return nil // without a key there is nothing to compare, and the check says so
	}
	k, ok, err := l.readKept(ctx, q, run, present)
	switch {
	case ok:
	case !fits:
		return nil // the key isn't this database's, which is reported; perhaps later
	case err != nil && !errors.Is(err, errDamaged) && !errors.Is(err, fs.ErrNotExist):
		// Until it can be read it isn't written over.
		s.mu.Lock()
		s.keepErr = err.Error()
		s.mu.Unlock()
		l.note("heads", err.Error(), fmt.Sprintf("audit: the file with the newest entries' numbers can't be read: %v", err))
		return nil
	default: // also in a run's first period: its first file is older than the run
		k = kept{LogID: run.LogID, Lost: true}
		l.note("heads", "lost", fmt.Sprintf("audit: %s is missing or damaged, so nobody can tell whether the newest entries are still there", l.headsPath()))
	}
	for _, h := range k.Heads {
		s.saw(Head{LogID: k.LogID, Org: h.Org, Seq: h.Seq, Hash: h.Hash})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range k.Unsigned {
		s.leftUnsigned(r.Org, k.LogID, r.From, r.To)
	}
	if k.Lost {
		s.lost = k.LogID
	}
	s.sqlite, s.schemaText, s.keepErr, s.loaded = k.SQLite, k.Schema, "", true
	if _, after := l.st.OpenedSchema(); k.Schema != after {
		s.dirty = true // this process migrated it
	}
	return nil
}

// leftUnsigned remembers entries of org without a signature, and reports whether
// there were none before. s.mu is held.
func (s *logState) leftUnsigned(org, logID string, from, to int64) (first bool) {
	was, ok := s.unsigned[org]
	if ok && (was.logID == logID || was.logID == "" || logID == "") {
		from, to, logID = min(from, was.from), max(to, was.to), cmp.Or(logID, was.logID)
	}
	if s.unsigned == nil {
		s.unsigned = map[string]unsignedRange{}
	}
	s.unsigned[org] = unsignedRange{logID, from, to}
	s.dirty = true
	return !ok
}

// holds reports whether r is of the run logID. signed is the log's newest signed
// entry: one after r shows that a break was accepted since.
func (r unsignedRange) holds(logID string, signed int64) bool {
	return (r.logID == "" || r.logID == logID) && signed < r.to
}

// unsignedSince reports whether org has entries without a signature in the run
// logID.
func (s *logState) unsignedSince(org, logID string, signed int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.unsigned[org]
	return ok && r.holds(logID, signed)
}

// notedUnsigned is leftUnsigned for an entry that was just written. The first
// one has the file written at once.
func (l *Log) notedUnsigned(org string, seq int64) {
	logID := ""
	if _, run, err := l.signer.Present(); err == nil {
		logID = run.LogID
	}
	l.state.mu.Lock()
	first := l.state.leftUnsigned(org, logID, seq, seq)
	l.state.mu.Unlock()
	if first {
		select {
		case l.state.wake <- struct{}{}:
		default:
		}
	}
}

// Keep writes the file, if there is anything new. It is the running server's.
//
// What the file says must be true also after a power cut, so the database is
// made safe first. The file is written with the write lock held, as the key
// files are, and never says less than the one before it.
func (l *Log) Keep(ctx context.Context) error {
	if l.signer == nil {
		return nil
	}
	if err := l.remember(ctx, l.st); err != nil {
		return err
	}
	s := l.state
	s.mu.Lock()
	if !s.dirty || !s.loaded {
		dirty := s.dirty
		s.mu.Unlock()
		if dirty {
			return l.cantKeep(ctx)
		}
		return nil
	}
	s.dirty = false
	mine := keptNow{maps.Clone(s.seen), maps.Clone(s.unsigned), s.lost}
	s.mu.Unlock()
	err := l.keep(ctx, mine)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.dirty = true
		s.keepFails++
		return fmt.Errorf("audit: write %s: %w", l.headsPath(), err)
	}
	s.keepFails = 0
	return nil
}

// cantKeep is why there is something to keep and nothing to sign it with; nil
// before the log's first signature, when the file has no purpose yet.
func (l *Log) cantKeep(ctx context.Context) error {
	if _, signed, err := l.st.AuditPeriod(ctx, 0); err != nil || !signed {
		return err
	}
	_, _, err := l.signer.Present()
	l.state.mu.Lock()
	if unread := l.state.keepErr; err == nil && unread != "" {
		err = errors.New(unread)
	}
	l.state.mu.Unlock()
	if err == nil {
		err = errOtherKey
	}
	return fmt.Errorf("audit: write %s: %w", l.headsPath(), err)
}

// keptNow is what this process has to say in the file.
type keptNow struct {
	seen     map[string]Head
	unsigned map[string]unsignedRange
	lost     string
}

func (l *Log) keep(ctx context.Context, mine keptNow) error {
	version, err := l.st.SQLiteVersion(ctx)
	if err != nil {
		return err
	}
	changes, err := l.st.SchemaChanges(ctx)
	if err != nil {
		return err
	}
	worded := len(changes) > 0 && l.worded(ctx, changes)
	if err := l.st.Durable(ctx); err != nil {
		return err
	}
	if err := afterStep("database flushed"); err != nil {
		return err
	}
	sqlite, schema := "", ""
	err = l.st.Tx(ctx, func(tx *store.Store) error {
		if now, ok, err := tx.AuditPeriod(ctx, 0); err != nil {
			return err
		} else if ok {
			_, _ = l.signer.Holds(now) // another process may have moved the key
		}
		present, run, err := l.signer.Present()
		if err != nil {
			return err
		}
		was, _, err := l.readKept(ctx, tx, run, present)
		if errors.Is(err, errDamaged) {
			// It stays for whoever looks into it.
			if err := os.Rename(l.headsPath(), filepath.Join(l.signer.Folder(), oldHeadsFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		out := mine.with(was, run.LogID)
		// The text as it was found right. One that only the migrations of this
		// process changed takes its place, with the version left as it was.
		changes, err := tx.SchemaChanges(ctx)
		if err != nil {
			return err
		}
		text, err := tx.SchemaText(ctx)
		if err != nil {
			return err
		}
		if _, after := l.st.OpenedSchema(); len(changes) == 0 {
			out.SQLite, out.Schema = version, text
		} else if worded && text == after {
			out.Schema = text
		}
		sqlite, schema = out.SQLite, out.Schema
		body, err := json.Marshal(out)
		if err != nil {
			return err
		}
		pub, sig, err := l.signer.SignKept(parts(tagKept, string(body)))
		if err != nil {
			return err
		}
		if err := writeFile(l.signer.Folder(), HeadsFile, fmt.Appendf(nil, "%s%s\n%x %x\n", keptMagic, body, pub, sig)); err != nil {
			return err
		}
		// The next run writes it anew. Left, it would stand in for this file.
		if err := os.Remove(filepath.Join(l.signer.Folder(), NextHeadsFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	})
	if err == nil {
		l.state.mu.Lock()
		l.state.sqlite, l.state.schemaText = sqlite, schema
		l.state.mu.Unlock()
	}
	return err
}

// keepFirst writes what is known as a new run begins, in the transaction that
// begins it, with the key that it begins with.
func (l *Log) keepFirst(ctx context.Context, tx *store.Store, logID string, heads map[string]*Entry) error {
	version, err := tx.SQLiteVersion(ctx)
	if err != nil {
		return err
	}
	text, err := tx.SchemaText(ctx)
	if err != nil {
		return err
	}
	out := kept{LogID: logID, SQLite: version, Schema: text, Heads: []keptHead{}}
	for _, org := range slices.Sorted(maps.Keys(heads)) {
		out.Heads = append(out.Heads, keptHead{org, heads[org].Seq, heads[org].Hash})
	}
	body, err := json.Marshal(out)
	if err != nil {
		return err
	}
	pub, sig, err := l.signer.SignNext(parts(tagKept, string(body)))
	if err != nil {
		return err
	}
	return writeFile(l.signer.Folder(), NextHeadsFile, fmt.Appendf(nil, "%s%s\n%x %x\n", keptMagic, body, pub, sig))
}

// with is what both was and m know of the run logID.
func (m keptNow) with(was kept, logID string) kept {
	heads, open := map[string]keptHead{}, map[string]keptRange{}
	for _, h := range was.Heads {
		heads[h.Org] = h
	}
	for org, h := range m.seen {
		if h.LogID == logID && h.Seq > heads[org].Seq {
			heads[org] = keptHead{org, h.Seq, h.Hash}
		}
	}
	for _, r := range was.Unsigned {
		open[r.Org] = r
	}
	for org, r := range m.unsigned {
		// One of no known run may be from before a break was accepted.
		if r.logID != logID && (r.logID != "" || heads[org].Seq >= r.to) {
			continue
		}
		if o, ok := open[org]; ok {
			r.from, r.to = min(r.from, o.From), max(r.to, o.To)
		}
		open[org] = keptRange{org, r.from, r.to}
	}
	out := kept{LogID: logID, Lost: was.Lost || m.lost == logID, SQLite: was.SQLite, Schema: was.Schema, Heads: []keptHead{}}
	for _, org := range slices.Sorted(maps.Keys(heads)) {
		out.Heads = append(out.Heads, heads[org])
	}
	for _, org := range slices.Sorted(maps.Keys(open)) {
		out.Unsigned = append(out.Unsigned, open[org])
	}
	return out
}

// writeFile puts b in place of dir's file name, whole or not at all: on a full
// disk the old one stays.
func writeFile(dir, name string, b []byte) error {
	tmp := filepath.Join(dir, name+".tmp")
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := writeNew(tmp, b); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	step := "heads written"
	if name == NextHeadsFile {
		step = "first heads written"
	}
	if err := afterStep(step); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncFolder(dir)
}

// writeNew writes b to a new file and flushes it.
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// keepNow is Keep where a failure must not stop what it follows.
func (l *Log) keepNow(ctx context.Context) {
	if err := l.Keep(ctx); err != nil && ctx.Err() == nil {
		l.note("heads", "write", err.Error())
	}
}

// KeepHeads writes the file once a minute while entries are written, and at once
// after the first one without a signature, until ctx ends. Whoever runs it calls
// Keep when everything else has stopped.
func (l *Log) KeepHeads(ctx context.Context, clk clock.Clock) {
	for {
		t := clk.NewTimer(keepEvery)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-l.state.wake:
			t.Stop()
		case <-t.C():
		}
		l.keepNow(ctx)
	}
}

// keepProblem reports whether the file can't do its work: it was lost in the run
// logID, or can't be read, or could not be written for a day.
func (s *logState) keepProblem(logID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lost != "" && s.lost == logID || s.keepErr != "" || s.keepFails >= maxKeepFails
}

// worded reports whether the tables are word for word as they were when this
// server last found them right, but for what its own migrations did, and only
// their text differs from what this version expects, which runs on another
// SQLite. Then SheerGlass's idea of them has changed, and not they.
func (l *Log) worded(ctx context.Context, changes []store.SchemaChange) bool {
	if !l.updated(ctx, changes) {
		return false
	}
	l.state.mu.Lock()
	text := l.state.schemaText
	l.state.mu.Unlock()
	before, after := l.st.OpenedSchema()
	now, err := l.st.SchemaText(ctx)
	return err == nil && text != "" && now == after && (text == before || text == after)
}

// updated reports whether only the text of tables and indexes differs, and
// SQLite is another version than the one under which they were last right.
func (l *Log) updated(ctx context.Context, changes []store.SchemaChange) bool {
	l.state.mu.Lock()
	was := l.state.sqlite
	l.state.mu.Unlock()
	if was == "" || len(changes) == 0 || slices.ContainsFunc(changes, func(c store.SchemaChange) bool { return c.How != store.Changed }) {
		return false
	}
	now, err := l.st.SQLiteVersion(ctx)
	return err == nil && now != was
}

// What a person is told beside a reason.
const (
	hintWorded = "The tables are word for word as they were when this server last found them right, so this is probably a fault of the last update of SheerGlass, and needn't be an attack. " +
		"Please report it, and install the version that puts it right. Accepting doesn't help here."
	hintUpdated = "SheerGlass was updated since the tables were last found right, and they have changed since as well. This can't tell whether the update did it or somebody else. " +
		"Copy the state folder first and report it. If nobody can explain it, treat it as a break-in and put a backup of the database back."
	hintClock = "If this server's clock is wrong, or was wrong when the key last moved, that explains it: set the clock. Otherwise start the server, or look in its journal for why the key doesn't move. " +
		"It is over when the key has moved, so there is nothing to accept."
)

// hint is what to say beside the reasons ps; "" for nothing.
func (l *Log) hint(ctx context.Context, ps []Problem, changes []store.SchemaChange) string {
	has := func(r string) bool { return slices.ContainsFunc(ps, func(p Problem) bool { return p.Reason == r }) }
	switch {
	case has(ReasonWorded):
		return hintWorded
	case has(ReasonSchema) && l.updated(ctx, changes):
		return hintUpdated
	case has(ReasonStale):
		return hintClock
	}
	return ""
}

// foundRight remembers that the schema is as this version expects it. A change
// from here on is nobody's but somebody else's.
func (l *Log) foundRight(ctx context.Context) {
	version, err := l.st.SQLiteVersion(ctx)
	if err != nil {
		return
	}
	text, err := l.st.SchemaText(ctx)
	if err != nil {
		return
	}
	l.state.mu.Lock()
	defer l.state.mu.Unlock()
	l.state.sqlite, l.state.schemaText = version, text
}

// schemaText says what differs, for the server's journal.
func (l *Log) schemaText(ctx context.Context, changes []store.SchemaChange) string {
	reason, hint := ReasonSchema, ""
	if l.worded(ctx, changes) {
		reason, hint = ReasonWorded, hintWorded
	} else if l.updated(ctx, changes) {
		hint = hintUpdated
	}
	if hint != "" {
		hint = ". " + hint
	}
	return fmt.Sprintf("%s (%v)%s", reason, changes[0], hint)
}

// removed is what an accepted break takes out of the database, with the text
// that made it: the best trace of what it was for. A text that is no valid
// UTF-8 is in the other field, exactly.
type removed struct {
	Type   string `json:"type"`
	Name   string `json:"name,omitempty"`
	Name64 string `json:"name_base64,omitempty"`
	Table  string `json:"table,omitempty"`
	Tab64  string `json:"table_base64,omitempty"`
	How    string `json:"how"`
	SQL    string `json:"sql,omitempty"`
	SQL64  string `json:"sql_base64,omitempty"`
	// End is the end of a text that was cut, where its beginning isn't enough.
	End   string `json:"sql_end,omitempty"`
	End64 string `json:"sql_end_base64,omitempty"`
	Bytes int    `json:"sql_bytes"`
	Hash  string `json:"sql_sha256"`
	Cut   bool   `json:"cut,omitempty"` // only the beginning is here
}

// maxEvidence is how much text can be kept whole: what is foreign in a database
// is a few lines, unless somebody wants it to be too long to keep.
var maxEvidence = 64 << 20

const (
	maxPart        = 64 << 10 // of one text, where it can't be whole
	maxPartly      = 8 << 20  // of all, then
	minPart        = 4 << 10  // of each trigger and view, at least
	maxRecordedSQL = 2000     // of one, in the entry
	maxRecorded    = 20       // how many the entry has
)

// ErrEvidence refuses to remove anything whose text can't be kept whole.
var ErrEvidence = errors.New("audit: what would be removed from the database can't be kept whole, so nothing was removed")

// exactly is s for a JSON text: as it is, or in base64 if that would change it.
func exactly(s string) (text, b64 string) {
	if utf8.ValidString(s) {
		return s, ""
	}
	return "", base64.StdEncoding.EncodeToString([]byte(s))
}

func cut(s string, n int) string { return s[:min(len(s), n)] }

// acts reports whether c does something by itself.
func acts(c store.SchemaChange) bool { return c.Type == "trigger" || c.Type == "view" }

// activeFirst is changes with triggers and views first, the shortest of them
// first: many long ones can't push a short one out.
func activeFirst(changes []store.SchemaChange) []store.SchemaChange {
	out := slices.Clone(changes)
	slices.SortStableFunc(out, func(a, b store.SchemaChange) int {
		rank := func(c store.SchemaChange) int {
			if acts(c) {
				return 0
			}
			return 1
		}
		if d := rank(a) - rank(b); d != 0 || !acts(a) {
			return d
		}
		return len(a.SQL) - len(b.SQL)
	})
	return out
}

// ends is s, or with more than part bytes its beginning and its end, of part
// together.
func ends(s string, part int) (begin, end string) {
	if len(s) <= part {
		return s, ""
	}
	return s[:part/2], s[len(s)-part/2:]
}

// record is c with its text whole, or with part >= 0 at most part of it.
func record(c store.SchemaChange, part int) removed {
	r := removed{Type: store.Printed(c.Type), How: c.How, Bytes: len(c.SQL), Hash: hexSum([]byte(c.SQL))}
	sql, end, name, table := c.SQL, "", c.Name, c.Table
	if part >= 0 {
		sql, end = ends(c.SQL, part)
		name, table = cut(c.Name, max(part, 256)), cut(c.Table, max(part, 256))
		r.Cut = end != "" || len(name) < len(c.Name) || len(table) < len(c.Table)
	}
	r.Name, r.Name64 = exactly(name)
	r.Table, r.Tab64 = exactly(table)
	r.SQL, r.SQL64 = exactly(sql)
	r.End, r.End64 = exactly(end)
	return r
}

// removals is changes, triggers and views first, with every text whole, or
// with partly as much as a sensible file has: first the beginning and the end of
// every trigger and view, then as many of them whole as fit, and of everything
// else the beginning and the end.
func removals(changes []store.SchemaChange, partly bool) []removed {
	out := make([]removed, 0, len(changes))
	if !partly {
		for _, c := range activeFirst(changes) {
			out = append(out, record(c, -1))
		}
		return out
	}
	first := activeFirst(changes)
	limit := maxPartly
	for _, c := range first {
		if acts(c) {
			limit -= min(len(c.SQL), minPart) // each one's share, kept for it
		}
	}
	for _, c := range first {
		part := min(maxPart, max(limit, 0))
		if acts(c) {
			extra := max(len(c.SQL)-minPart, 0)
			if extra <= limit {
				part = -1 // whole
				limit -= extra
			} else {
				part = minPart
			}
		}
		r := record(c, part)
		if !acts(c) {
			limit -= len(r.SQL) + len(r.End)
		}
		out = append(out, r)
	}
	return out
}

// forEntry is changes for the entry, triggers and views first. Its texts are for
// reading: escaped as in Go, and cut to their beginning and end.
func forEntry(changes []store.SchemaChange) []removed {
	out := []removed{}
	quoted := func(s string) string { q := strconv.Quote(s); return q[1 : len(q)-1] }
	first := activeFirst(changes)
	for _, c := range first[:min(len(first), maxRecorded)] {
		sql, end := ends(c.SQL, maxRecordedSQL)
		out = append(out, removed{Type: store.Printed(c.Type), Name: store.Printed(c.Name), Table: store.Printed(c.Table), How: c.How,
			SQL: quoted(sql), End: quoted(end), Bytes: len(c.SQL), Hash: hexSum([]byte(c.SQL)), Cut: end != ""})
	}
	return out
}

// printable is JSON in which every character that a terminal may act on is
// escaped.
func printable(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, r := range string(b) {
		switch {
		case r == '\n' || strconv.IsPrint(r):
			out = utf8.AppendRune(out, r)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			out = fmt.Appendf(out, "\\u%04x\\u%04x", hi, lo)
		default:
			out = fmt.Appendf(out, "\\u%04x", r)
		}
	}
	return out
}

// keepEvidence writes what changes are to a new file of the state folder, and
// returns its name and hash. It writes everything, or with partly, and only if
// that can't be, as much as a sensible file has. whole is false then.
func (l *Log) keepEvidence(changes []store.SchemaChange, partly bool) (name, hash string, whole bool, err error) {
	size := 0
	for _, c := range changes {
		size += len(c.SQL) + len(c.Name) + len(c.Table)
	}
	if size <= maxEvidence {
		if name, hash, err = l.writeEvidence(removals(changes, false)); err == nil {
			return name, hash, true, nil
		}
	} else {
		err = fmt.Errorf("it has %d MiB", size>>20)
	}
	if !partly {
		return "", "", false, fmt.Errorf("%w: %v", ErrEvidence, err)
	}
	if name, hash, err = l.writeEvidence(removals(changes, true)); err != nil {
		l.note("evidence", err.Error(), fmt.Sprintf("audit: what is removed from the database could not be kept: %v", err))
		return "", "", false, nil
	}
	return name, hash, false, nil
}

func (l *Log) writeEvidence(rs []removed) (name, hash string, err error) {
	if err := afterStep("evidence"); err != nil {
		return "", "", err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // for a person to read
	enc.SetIndent("", "  ")
	if err := enc.Encode(rs); err != nil {
		return "", "", err
	}
	b := printable(buf.Bytes())
	hash = hexSum(b)
	for n := 1; ; n++ {
		name = fmt.Sprintf("audit.removed-%s-%d.json", timeNow().UTC().Format("20060102T150405Z"), n)
		path := filepath.Join(l.signer.Folder(), name)
		err := writeNew(path, b)
		if errors.Is(err, fs.ErrExist) && n < 1000 {
			continue
		}
		if err == nil {
			err = syncFolder(l.signer.Folder())
		}
		if err != nil {
			if !errors.Is(err, fs.ErrExist) {
				_ = os.Remove(path) // half a file
			}
			return "", "", err
		}
		return name, hash, nil
	}
}

// KeptHeads is what a heads file says: its log id and the head of each log. It
// checks the file's form and that its signature fits the key it names, not
// whose key that is: for a person to read, never for a check.
func KeptHeads(b []byte) (logID string, heads []Head, err error) {
	k, _, err := parseKept(b)
	if err != nil {
		return "", nil, err
	}
	for _, h := range k.Heads {
		heads = append(heads, Head{LogID: k.LogID, Org: h.Org, Seq: h.Seq, Hash: h.Hash})
	}
	return k.LogID, heads, nil
}

// asideMark is in the name of a file that a rollback put aside:
// <name>.aside-<time>.
const asideMark = ".aside-"

// AsideMark is in the name of a file put aside: <name>.aside-<backup>.
const AsideMark = asideMark

// PutAsideKeys are the signing keys in dir that a rollback put aside, by name:
// an earlier log's, whose database went back to a release that signs nothing.
// The first seal of the next log names them.
func PutAsideKeys(dir string) []string {
	var out []string
	for _, n := range []string{KeyFile, NextKeyFile} {
		m, _ := filepath.Glob(filepath.Join(dir, n+asideMark+"*"))
		for _, p := range m {
			out = append(out, filepath.Base(p))
		}
	}
	slices.Sort(out)
	return out
}
