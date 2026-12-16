package audit

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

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
	// SQLite is the version under which the schema was last found right.
	SQLite string `json:"sqlite,omitempty"`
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

// readKept reads the file. ok is false when it says nothing about run, the
// present one. An error other than errDamaged and fs.ErrNotExist may pass.
func (l *Log) readKept(ctx context.Context, q periods, run Run, present []byte) (k kept, ok bool, err error) {
	b, err := readSmallFile(l.headsPath(), maxHeadsFile)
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
	case now.Number == run.First:
		k = kept{LogID: run.LogID} // it isn't written yet, or still of the run before
	default:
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
	s.sqlite, s.keepErr, s.loaded = k.SQLite, "", true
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
		s.mu.Unlock()
		return nil
	}
	s.dirty = false
	mine := keptNow{maps.Clone(s.seen), maps.Clone(s.unsigned), s.lost, s.schema != ""}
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

// keptNow is what this process has to say in the file.
type keptNow struct {
	seen        map[string]Head
	unsigned    map[string]unsignedRange
	lost        string
	schemaRight bool
}

func (l *Log) keep(ctx context.Context, mine keptNow) error {
	version, err := l.st.SQLiteVersion(ctx)
	if err != nil {
		return err
	}
	if err := l.st.Durable(ctx); err != nil {
		return err
	}
	if err := afterStep("database flushed"); err != nil {
		return err
	}
	return l.st.Tx(ctx, func(tx *store.Store) error {
		if now, ok, err := tx.AuditPeriod(ctx, 0); err != nil {
			return err
		} else if ok {
			_, _ = l.signer.Holds(now) // another process may have moved the key
		}
		present, run, err := l.signer.Present()
		if err != nil {
			return nil // reported as the key's problem
		}
		was, _, err := l.readKept(ctx, tx, run, present)
		if errors.Is(err, errDamaged) {
			// It stays for whoever looks into it.
			if err := os.Rename(l.headsPath(), filepath.Join(l.signer.Folder(), oldHeadsFile)); err != nil {
				return err
			}
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		out := mine.with(was, run.LogID)
		if mine.schemaRight {
			out.SQLite = version
		}
		body, err := json.Marshal(out)
		if err != nil {
			return err
		}
		pub, sig, err := l.signer.SignKept(parts(tagKept, string(body)))
		if err != nil {
			return err
		}
		return writeFile(l.signer.Folder(), HeadsFile, fmt.Appendf(nil, "%s%s\n%x %x\n", keptMagic, body, pub, sig))
	})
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
	out := kept{LogID: logID, Lost: was.Lost || m.lost == logID, SQLite: was.SQLite, Heads: []keptHead{}}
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
	if err := afterStep("heads written"); err != nil {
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

// worded reports whether only the text of tables and indexes differs, and was
// right under another version of SQLite. That is most likely SheerGlass's own
// fault: SQLite writes the text of a changed table itself, and another version
// may do it in other words.
func (l *Log) worded(ctx context.Context, changes []store.SchemaChange) bool {
	l.state.mu.Lock()
	was := l.state.sqlite
	l.state.mu.Unlock()
	if was == "" || slices.ContainsFunc(changes, func(c store.SchemaChange) bool { return c.How != store.Changed }) {
		return false
	}
	now, err := l.st.SQLiteVersion(ctx)
	return err == nil && now != was
}

// schemaText says what differs, for the server's journal.
func (l *Log) schemaText(ctx context.Context, changes []store.SchemaChange) string {
	if l.worded(ctx, changes) {
		return fmt.Sprintf("%s (%v). It began with an update of SheerGlass, so it is most likely a fault of that update and no attack; please report it",
			ReasonWorded, changes[0])
	}
	return fmt.Sprintf("%s (%v)", ReasonSchema, changes[0])
}

// removed is what an accepted break takes out of the database, with the text
// that made it: the best trace of what it was for.
type removed struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Table string `json:"table,omitempty"`
	How   string `json:"how"`
	SQL   string `json:"sql,omitempty"` // its beginning, if it is long
	Bytes int    `json:"sql_bytes"`
	Hash  string `json:"sql_sha256"` // of all of it
}

const (
	maxRemovedSQL  = 64 << 10 // of one, in the file
	maxRemovedAll  = 8 << 20  // of all, in the file
	maxRecordedSQL = 2000     // of one, in the entry
	maxRecorded    = 20       // how many the entry has
)

func cut(s string, n int) string {
	return string(bytes.ToValidUTF8([]byte(s[:min(len(s), n)]), []byte("?")))
}

func removals(changes []store.SchemaChange) []removed {
	out, left := make([]removed, 0, len(changes)), maxRemovedAll
	for _, c := range changes {
		r := removed{Type: cut(c.Type, 200), Name: cut(c.Name, 200), Table: cut(c.Table, 200), How: c.How,
			SQL: cut(c.SQL, min(maxRemovedSQL, left)), Bytes: len(c.SQL), Hash: hexSum([]byte(c.SQL))}
		left = max(left-len(r.SQL), 0)
		out = append(out, r)
	}
	return out
}

// keepEvidence writes rs to a new file of the state folder, and returns its name
// and hash.
func (l *Log) keepEvidence(rs []removed) (name, hash string, err error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // for a person to read
	enc.SetIndent("", "  ")
	if err := enc.Encode(rs); err != nil {
		return "", "", err
	}
	b := buf.Bytes()
	hash = hexSum(b)
	for n := 1; ; n++ {
		name = fmt.Sprintf("audit.removed-%s-%d.json", timeNow().UTC().Format("20060102T150405Z"), n)
		err := writeNew(filepath.Join(l.signer.Folder(), name), b)
		if errors.Is(err, fs.ErrExist) && n < 1000 {
			continue
		}
		if err == nil {
			err = syncFolder(l.signer.Folder())
		}
		if err != nil {
			return "", "", fmt.Errorf("audit: keep what is removed from the database: %w", err)
		}
		return name, hash, nil
	}
}
