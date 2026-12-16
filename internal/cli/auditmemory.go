package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
)

// What this computer remembers of each server's audit logs: the newest entry
// it saw of each organisation's log, and its hash, which covers every entry
// before it. A server that is somebody else's can sign anything, but it can't
// show a log that continues what was seen here unless it really does.

// auditMemoryFile is the memory, beside cli.yaml.
const auditMemoryFile = "audit-heads"

// The marks of lines that are kept, not compared with.
const (
	markRefused  = "refused"  // what a server showed that didn't continue the head
	markReplaced = "replaced" // a head given up with --accept-restart
)

const auditMemoryHeader = "# The newest audit log entry that this computer saw of each server and organisation.\n" +
	"# `sheerglass audit verify` checks that the log only grew since. Keep this file; it holds nothing secret.\n"

// memLine is one line of the memory.
type memLine struct {
	server, mark string
	head         audit.Head
	at           time.Time
	raw          string // a line that is none of these, kept as it is
}

func (l memLine) String() string {
	if l.raw != "" {
		return l.raw
	}
	if l.mark != "" {
		return l.server + " " + l.mark + " " + l.head.Line(l.at)
	}
	return l.server + " " + l.head.Line(l.at)
}

type auditMemory struct {
	path  string
	lines []memLine
}

// parseMemLine reads a line of the memory, or of a head file, whose lines have
// no server.
func parseMemLine(s string) (memLine, bool) {
	f := strings.SplitN(s, " ", 3)
	l := memLine{}
	if len(f) == 3 && !strings.HasPrefix(s, "sheerglass-audit-head ") {
		l.server, s = f[0], f[1]+" "+f[2]
		if mark, rest, ok := strings.Cut(s, " "); ok && (mark == markRefused || mark == markReplaced) {
			l.mark, s = mark, rest
		}
	}
	h, at, err := audit.ParseHead(s)
	if err != nil {
		return memLine{}, false
	}
	l.head, l.at = h, at
	return l, true
}

// readAuditMemory reads the memory at path; a missing file is an empty one.
func readAuditMemory(path string) (auditMemory, error) {
	m := auditMemory{path: path}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return m, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		s := sc.Text()
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		l, ok := parseMemLine(s)
		if !ok || l.server == "" {
			l = memLine{raw: s}
		}
		m.lines = append(m.lines, l)
	}
	return m, sc.Err()
}

// current is the head remembered of org's log on server.
func (m auditMemory) current(server, org string) (memLine, bool) {
	for _, l := range m.lines {
		if l.raw == "" && l.mark == "" && l.server == server && l.head.Org == org {
			return l, true
		}
	}
	return memLine{}, false
}

// seen reports whether anything was remembered of server.
func (m auditMemory) seen(server string) (memLine, bool) {
	for _, l := range m.lines {
		if l.raw == "" && l.mark == "" && l.server == server {
			return l, true
		}
	}
	return memLine{}, false
}

// remember makes h the head of its log on server. It never goes back within one
// log: a head that is older than the one remembered changes nothing. Another
// log id replaces it only with replace, and the old line is kept.
func (m *auditMemory) remember(server string, h audit.Head, at time.Time, replace bool) {
	for i, l := range m.lines {
		if l.raw != "" || l.mark != "" || l.server != server || l.head.Org != h.Org {
			continue
		}
		switch {
		case l.head.LogID == h.LogID && l.head.Seq >= h.Seq:
			return
		case l.head.LogID == h.LogID:
			m.lines[i] = memLine{server: server, head: h, at: at}
			return
		case !replace:
			return // a conflict: kept as it is
		}
		m.lines[i].mark = markReplaced
		m.lines = append(m.lines, memLine{server: server, head: h, at: at})
		return
	}
	m.lines = append(m.lines, memLine{server: server, head: h, at: at})
}

// refused keeps h, which a server showed and which didn't fit, once.
func (m *auditMemory) refused(server string, h audit.Head, at time.Time) {
	for _, l := range m.lines {
		if l.mark == markRefused && l.server == server && l.head == h {
			return
		}
	}
	m.lines = append(m.lines, memLine{server: server, mark: markRefused, head: h, at: at})
}

// write replaces the file through a temporary one, mode 0600.
func (m auditMemory) write() error {
	var b strings.Builder
	b.WriteString(auditMemoryHeader)
	for _, l := range m.lines {
		b.WriteString(l.String() + "\n")
	}
	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".audit-heads-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(b.String()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, m.path)
}

// updateAuditMemory changes the memory at path with fn, with the file locked,
// so that two commands at once lose nothing.
func (c *CLI) updateAuditMemory(ctx context.Context, path string, fn func(m *auditMemory)) error {
	unlock, err := lockTokenFile(ctx, path, c.clock())
	if err != nil {
		return err
	}
	defer unlock()
	m, err := readAuditMemory(path)
	if err != nil {
		return err
	}
	fn(&m)
	return m.write()
}

// witness is one comparison of a server's log with what this computer saw.
type witness struct {
	c      *CLI
	cl     *api.Client
	server string
	path   string
	// entries checks every entry itself; onePage fetches one page at most;
	// restart accepts another log id; base, from a head file, takes the place
	// of the memory, which is left as it is then.
	entries, onePage, restart bool
	base                      *audit.Head
	now                       time.Time
}

// witnessed is what a witness found. Notes are for a person, on stdout for
// audit verify and on stderr otherwise; Conflict is a log that doesn't continue
// what was seen; Warning is a doubt that isn't one.
type witnessed struct {
	head     audit.Head // the head that is proven now, if Seq > 0
	notes    []string
	warning  string
	conflict error
}

// farAfter asks a proof for the newest entry alone.
const farAfter = int64(1) << 62

func (c *CLI) witness(ctx context.Context, cl *api.Client, f *flags, w witness) witnessed {
	cfg, _ := c.config(f)
	w.c, w.cl, w.server, w.now = c, cl, strings.TrimRight(cfg.Server, "/"), c.now()
	if p, err := c.configPath(); err == nil {
		w.path = filepath.Join(filepath.Dir(p), auditMemoryFile)
	}
	return w.run(ctx)
}

func (w witness) run(ctx context.Context) (out witnessed) {
	mem, merr := readAuditMemory(w.path)
	if merr != nil && w.base == nil {
		out.warning = fmt.Sprintf("this computer's memory of audit logs, %s, can't be read (%v), so nothing was compared, and it was left as it is", w.path, merr)
	}
	top, err := w.cl.AuditProof(ctx, farAfter, false)
	var he *api.Error
	if errors.As(err, &he) {
		switch he.Status {
		case http.StatusNotFound:
			if l, ok := mem.seen(w.server); ok || w.base != nil {
				if w.base != nil {
					l = memLine{head: *w.base}
				}
				out.conflict = fmt.Errorf("the server answers no proof of its audit log, but this computer has one of entry %d (seen %s). "+
					"An older release of SheerGlass that was put back does that, and so does a server that hides something. Ask an operator of this server", l.head.Seq, when(l.at))
				return out
			}
			out.notes = append(out.notes, "This server can't show a proof of its audit log yet (a release before v0.19.0), so this computer remembers nothing of it.")
			return out
		case http.StatusForbidden, http.StatusUnauthorized:
			return witnessed{} // the log isn't this token's to read
		}
	}
	if err != nil {
		out.warning = fmt.Sprintf("the audit log could not be compared with what this computer saw: %v", err)
		return out
	}
	if top.LogID == "" || top.Seq == 0 {
		out.notes = append(out.notes, "The audit log isn't signed yet, so there is nothing to remember. A server signs it a quarter of an hour after it starts.")
		return out
	}
	newest := audit.Head{LogID: top.LogID, Org: top.Org, Seq: top.Seq, Hash: top.Hash}
	var was memLine
	known := false
	switch {
	case w.base != nil:
		was, known = memLine{head: *w.base}, true
		if w.base.Org != top.Org {
			out.conflict = fmt.Errorf("the head file is of another organisation's log (%s) than the one this token reads (%s)", w.base.Org, top.Org)
			return out
		}
	case merr == nil:
		was, known = mem.current(w.server, top.Org)
	}
	refuse := func(format string, args ...any) witnessed {
		out.conflict = fmt.Errorf(format, args...)
		if w.base == nil && merr == nil {
			if err := w.update(ctx, func(m *auditMemory) { m.refused(w.server, newest, w.now) }); err != nil {
				out.warning = fmt.Sprintf("what the server showed could not be kept in %s: %v", w.path, err)
			}
		}
		return out
	}
	saw := func() string {
		if w.base != nil {
			return fmt.Sprintf("the head file has entry %d", was.head.Seq)
		}
		return fmt.Sprintf("this computer saw entry %d on %s", was.head.Seq, when(was.at))
	}
	h := was.head
	switch {
	case !known:
		if !w.entries {
			h = newest
			break
		}
		// The first look: the start is trusted, and everything after it checked.
		p, err := w.cl.AuditProof(ctx, 0, true)
		if err != nil {
			out.warning = fmt.Sprintf("the audit log could not be compared: %v", err)
			return out
		}
		h = audit.Head{LogID: p.LogID, Org: p.Org, Seq: p.After, Hash: p.Start}
		if h.Seq == 0 {
			h.Hash = audit.GenesisHash
		}
	case was.head.LogID != newest.LogID && !w.restart:
		return refuse("this server's audit log has another log id than the one this computer remembers (%s). "+
			"That happens when an operator accepted a break in the logs, for example after putting a backup back, and also when somebody begins a false log. "+
			"Ask an operator of this server. If they confirm it, run `sheerglass audit verify --accept-restart`: the old head stays in %s", saw(), w.path)
	case was.head.LogID != newest.LogID:
		h = newest
	case newest.Seq < was.head.Seq:
		return refuse("the audit log ends at entry %d, but %s. A backup of the server's database that was put back explains this, "+
			"and so does somebody removing entries. Ask an operator of this server", newest.Seq, saw())
	case newest.Seq == was.head.Seq && newest.Hash != was.head.Hash:
		return refuse("entry %d of the audit log is not the one that this computer saw: %s, and its hash differs. "+
			"A backup that was put back and written to since explains this, and so does a changed log. Ask an operator of this server", newest.Seq, saw())
	}
	at, err := w.follow(ctx, &h, &newest, was.head.Seq < newest.Seq || !known && w.entries)
	if err != nil {
		if errors.Is(err, audit.ErrConflict) {
			if !known {
				return refuse("the server's audit log doesn't check out: %v", err)
			}
			return refuse("%s, and the server's audit log doesn't continue it: %v. Ask an operator of this server", saw(), err)
		}
		out.warning = err.Error()
	}
	if h.Seq == 0 {
		return out
	}
	out.head = h
	switch {
	case !known && merr != nil:
		out.notes = append(out.notes, fmt.Sprintf("The audit log checks out up to entry %d, as far as this computer can tell without its memory.", h.Seq))
	case !known:
		out.notes = append(out.notes, fmt.Sprintf("This is the first time that this computer looks at this audit log: it now remembers entry %d, in %s. "+
			"From now on it checks that the log only grows.", h.Seq, w.path))
	case was.head.LogID != h.LogID:
		out.notes = append(out.notes, fmt.Sprintf("This computer now remembers the new log, up to entry %d. The old head is kept in %s.", h.Seq, w.path))
	case h.Seq > was.head.Seq:
		out.notes = append(out.notes, fmt.Sprintf("The audit log only grew since %s: it goes on to entry %d.", saw(), h.Seq))
	default:
		out.notes = append(out.notes, fmt.Sprintf("The audit log is as %s.", saw()))
	}
	if !at.IsZero() {
		out.notes = append(out.notes, fmt.Sprintf("The newest entry is of %s.", when(at)))
	}
	if w.base == nil && merr == nil {
		if err := w.update(ctx, func(m *auditMemory) { m.remember(w.server, h, w.now, w.restart) }); err != nil {
			out.warning = fmt.Sprintf("this computer's memory of audit logs, %s, could not be written: %v", w.path, err)
		}
	}
	return out
}

// follow takes h on along the server's proof to the newest entry, or one page
// of it with onePage, and returns the time of the last entry it read. newest is
// renewed with each page. Anything that doesn't continue h is audit.ErrConflict.
func (w witness) follow(ctx context.Context, h, newest *audit.Head, needed bool) (time.Time, error) {
	var at time.Time
	for needed {
		p, err := w.cl.AuditProof(ctx, h.Seq, w.entries)
		if err != nil {
			return at, fmt.Errorf("the audit log could not be compared after entry %d: %w", h.Seq, err)
		}
		switch {
		case p.LogID != h.LogID:
			return at, fmt.Errorf("%w: the log id changed while it was read", audit.ErrConflict)
		case p.After != h.Seq:
			return at, fmt.Errorf("%w: the server shows the entries after %d, not after %d", audit.ErrConflict, p.After, h.Seq)
		case len(p.Links) == 0 && p.Seq > h.Seq:
			return at, fmt.Errorf("%w: the server names entry %d as its newest, and shows none after %d", audit.ErrConflict, p.Seq, h.Seq)
		}
		*newest = audit.Head{LogID: p.LogID, Org: p.Org, Seq: p.Seq, Hash: p.Hash}
		var links []audit.Link
		for _, k := range p.Links {
			if k.Content == "" {
				next, err := audit.Continues(*h, links)
				if err != nil {
					return at, err
				}
				*h = next
				return at, fmt.Errorf("entry %d of the audit log can't be opened on the server, so this computer checked it up to entry %d. "+
					"`sheerglass audit verify` says more", k.Seq, h.Seq)
			}
			if w.entries {
				pl := audit.ProofLink{Link: audit.Link{Seq: k.Seq, Content: k.Content}, Salt: k.Salt, Entry: k.Entry}
				if err := pl.Check(h.Org); err != nil {
					return at, err
				}
				if _, _, t, err := audit.ReadEntry(k.Entry); err == nil {
					at = t
				}
			}
			links = append(links, audit.Link{Seq: k.Seq, Content: k.Content})
		}
		next, err := audit.Continues(*h, links)
		if err != nil {
			return at, err
		}
		*h = next
		switch {
		case h.Seq > newest.Seq:
			return at, fmt.Errorf("%w: the server shows entries up to %d, and names %d as its newest", audit.ErrConflict, h.Seq, newest.Seq)
		case h.Seq == newest.Seq && h.Hash != newest.Hash:
			return at, fmt.Errorf("%w: the entries don't lead to the hash that the server names for entry %d", audit.ErrConflict, h.Seq)
		}
		needed = h.Seq < newest.Seq && !w.onePage
	}
	return at, nil
}

func (w witness) update(ctx context.Context, fn func(m *auditMemory)) error {
	if w.path == "" {
		return errors.New("no place for it")
	}
	return w.c.updateAuditMemory(ctx, w.path, fn)
}

// readHeadFile reads the head of a file that `audit head --out` wrote.
func readHeadFile(path string) (*audit.Head, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for _, s := range strings.Split(string(b), "\n") {
		if l, ok := parseMemLine(strings.TrimSpace(s)); ok && l.mark == "" {
			return &l.head, nil
		}
	}
	return nil, fmt.Errorf("%s has no line of a saved audit log head", path)
}

// report prints what a witness found: the notes to out, a warning to stderr.
func (c *CLI) report(r witnessed, notesToStderr bool) {
	out := c.Stdout
	if notesToStderr {
		out = c.Stderr
	}
	for _, n := range r.notes {
		if notesToStderr && !strings.HasPrefix(n, "This is the first time") {
			continue // status says only what is new
		}
		fmt.Fprintln(out, n)
	}
	if r.warning != "" {
		fmt.Fprintln(c.Stderr, "note: "+r.warning)
	}
}

// auditHead prints the head of the organisation's log, once it is compared with
// what this computer saw.
func (c *CLI) auditHead(ctx context.Context, args []string) error {
	f := c.newFlags("audit head", "audit head [--out FILE]")
	outFile := f.String("out", "", "write the line to FILE (mode 0600) instead of printing it")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return f.usageError()
	}
	cl, err := c.client(f)
	if err != nil {
		return err
	}
	r := c.witness(ctx, cl, f, witness{})
	c.report(r, true)
	if r.conflict != nil {
		return r.conflict
	}
	if r.head.Seq == 0 {
		return errors.New("there is no head to keep yet")
	}
	line := r.head.Line(c.now()) + "\n"
	if *outFile == "" {
		_, err := fmt.Fprint(c.Stdout, line)
		return err
	}
	return os.WriteFile(*outFile, []byte(line), 0o600)
}
