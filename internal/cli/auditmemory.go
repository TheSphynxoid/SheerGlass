package cli

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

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
	markRefused   = "refused"   // what a server showed that didn't continue the head
	markReplaced  = "replaced"  // a head given up with --accept-restart
	markForgotten = "forgotten" // a head given up with audit forget
)

const auditMemoryHeader = "# The newest audit log entry that this computer saw of each server and organisation.\n" +
	"# `sheerglass audit verify` checks that the log only grew since. Keep this file; it holds nothing secret.\n"

// The kinds of lines that are no head: the organisation that a sign-in is of,
// and a person's reason.
const (
	kindSignedIn = "signed-in" // <server> signed-in <token key> <org> <slug or -> <time>
	kindOrg      = "org"       // <server> org <slug> <org> <time>: what a name stands for
	kindSaw      = "saw"       // <server> saw <token key> <org> <time>: a head was kept through it
	kindNote     = "note"      // <server> note <time> <text>
)

// memLine is one line of the memory.
type memLine struct {
	server, mark string
	head         audit.Head
	at           time.Time
	// A signed-in line: token is tokenKey of the token file, org its
	// organisation, slug the name the person chose it by ("" if unknown). An
	// org line: slug and org. A saw line: token and org. A note: text.
	kind, token, org, slug, text string
	raw                          string // a line that is none of these, kept as it is
}

func (l memLine) String() string {
	switch {
	case l.raw != "":
		return l.raw
	case l.kind == kindSignedIn:
		return l.server + " " + kindSignedIn + " " + l.token + " " + l.org + " " + cmp.Or(l.slug, "-") + " " + l.at.UTC().Format(time.RFC3339)
	case l.kind == kindOrg:
		return l.server + " " + kindOrg + " " + l.slug + " " + l.org + " " + l.at.UTC().Format(time.RFC3339)
	case l.kind == kindSaw:
		return l.server + " " + kindSaw + " " + l.token + " " + l.org + " " + l.at.UTC().Format(time.RFC3339)
	case l.kind == kindNote:
		return l.server + " " + kindNote + " " + l.at.UTC().Format(time.RFC3339) + " " + l.text
	case l.mark != "":
		return l.server + " " + l.mark + " " + l.head.Line(l.at)
	}
	return l.server + " " + l.head.Line(l.at)
}

// maxMemLine bounds a line that is read: anything longer is no line of ours.
const maxMemLine = 1024

// plainID reports whether s can be an organisation id or a server address in
// the memory: printable, without spaces, bounded.
func plainID(s string, n int) bool {
	if s == "" || len(s) > n {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f || !strconv.IsPrint(r) {
			return false
		}
	}
	return true
}

// validHead reports whether h is a head that may be compared and kept: hashes of
// 64 hex characters, and a plain organisation id.
func validHead(h audit.Head) bool {
	_, _, err := audit.ParseHead(h.Line(time.Unix(0, 0)))
	return err == nil && plainID(h.Org, 64)
}

// parseMemLine reads a line of the memory, or of a head file, whose lines have
// no server.
func parseMemLine(s string) (memLine, bool) {
	if len(s) > maxMemLine {
		return memLine{}, false
	}
	f := strings.Fields(s)
	if len(f) == 5 && (f[1] == kindOrg || f[1] == kindSaw) {
		at, err := time.Parse(time.RFC3339, f[4])
		if err != nil || !plainID(f[0], 512) || !plainID(f[2], 64) || !plainID(f[3], 64) || f[1] == kindSaw && !isHex(f[2], 32) {
			return memLine{}, false
		}
		l := memLine{server: f[0], kind: f[1], org: f[3], at: at}
		if f[1] == kindOrg {
			l.slug = f[2]
		} else {
			l.token = f[2]
		}
		return l, true
	}
	if len(f) == 6 && f[1] == kindSignedIn {
		at, err := time.Parse(time.RFC3339, f[5])
		if err != nil || !plainID(f[0], 512) || !isHex(f[2], 32) || !plainID(f[3], 64) || !plainID(f[4], 64) {
			return memLine{}, false
		}
		slug := f[4]
		if slug == "-" {
			slug = ""
		}
		return memLine{server: f[0], kind: kindSignedIn, token: f[2], org: f[3], slug: slug, at: at}, true
	}
	if len(f) >= 3 && f[1] == kindNote {
		at, err := time.Parse(time.RFC3339, f[2])
		if err != nil || !plainID(f[0], 512) {
			return memLine{}, false
		}
		return memLine{server: f[0], kind: kindNote, at: at, text: strings.Join(f[3:], " ")}, true
	}
	l := memLine{}
	if len(f) > 0 && f[0] != "sheerglass-audit-head" {
		if !plainID(f[0], 512) {
			return memLine{}, false
		}
		l.server, f = f[0], f[1:]
		if len(f) > 0 && (f[0] == markRefused || f[0] == markReplaced || f[0] == markForgotten) {
			l.mark, f = f[0], f[1:]
		}
	}
	h, at, err := audit.ParseHead(strings.Join(f, " "))
	if err != nil || !plainID(h.Org, 64) {
		return memLine{}, false
	}
	l.head, l.at = h, at
	return l, true
}

// isHex reports whether s is n hex characters.
func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
}

type auditMemory struct {
	path  string
	lines []memLine
	bad   int // lines that can't be read: kept as they are, and passed over
}

// readAuditMemory reads the memory at path; a missing file is an empty one. A
// line that can't be read is kept, and counted.
func readAuditMemory(path string) (auditMemory, error) {
	m := auditMemory{path: path}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return m, err
	}
	for _, s := range strings.Split(string(b), "\n") {
		s = strings.TrimRight(s, "\r")
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		l, ok := parseMemLine(s)
		if !ok || l.server == "" {
			l = memLine{raw: s}
			m.bad++
		}
		m.lines = append(m.lines, l)
	}
	return m, nil
}

// current is the head remembered of org's log on server.
func (m auditMemory) current(server, org string) (memLine, bool) {
	for _, l := range m.lines {
		if l.raw == "" && l.kind == "" && l.mark == "" && l.server == server && l.head.Org == org {
			return l, true
		}
	}
	return memLine{}, false
}

// seen reports whether anything was remembered of server.
func (m auditMemory) seen(server string) (memLine, bool) {
	for _, l := range m.lines {
		if l.raw == "" && l.kind == "" && l.mark == "" && l.server == server {
			return l, true
		}
	}
	return memLine{}, false
}

// signedIn is the sign-in line of the token with key token on server.
func (m auditMemory) signedIn(server, token string) (memLine, bool) {
	for _, l := range m.lines {
		if l.kind == kindSignedIn && l.server == server && l.token == token {
			return l, true
		}
	}
	return memLine{}, false
}

// orgOf is what the name slug stands for on server, as a sign-in last said.
func (m auditMemory) orgOf(server, slug string) (memLine, bool) {
	for _, l := range m.lines {
		if slug != "" && l.kind == kindOrg && l.server == server && l.slug == slug {
			return l, true
		}
	}
	return memLine{}, false
}

// name keeps that slug stands for org on server.
func (m *auditMemory) name(server, slug, org string, at time.Time) {
	if slug == "" {
		return
	}
	m.lines = slices.DeleteFunc(m.lines, func(l memLine) bool { return l.kind == kindOrg && l.server == server && l.slug == slug })
	m.lines = append(m.lines, memLine{server: server, kind: kindOrg, slug: slug, org: org, at: at})
}

// bind makes org the organisation of token on server. slug "" keeps the one
// known for the same organisation.
func (m *auditMemory) bind(server, token, org, slug string, at time.Time) {
	if was, ok := m.signedIn(server, token); ok && was.org == org {
		slug = cmp.Or(slug, was.slug)
	}
	m.lines = slices.DeleteFunc(m.lines, func(l memLine) bool {
		return l.kind == kindSignedIn && l.server == server && l.token == token
	})
	m.lines = append(m.lines, memLine{server: server, kind: kindSignedIn, token: token, org: org, slug: slug, at: at})
}

// sawThrough keeps that a head of org was remembered through token's sign-in.
func (m *auditMemory) sawThrough(server, token, org string, at time.Time) {
	if !m.saw(server, token, org) {
		m.lines = append(m.lines, memLine{server: server, kind: kindSaw, token: token, org: org, at: at})
	}
}

// saw reports whether a head of org was remembered through token's sign-in.
func (m auditMemory) saw(server, token, org string) bool {
	return slices.ContainsFunc(m.lines, func(l memLine) bool {
		return l.kind == kindSaw && l.server == server && l.token == token && l.org == org
	})
}

// forget gives up the head of org on server: it is kept, marked, and nothing
// is compared with it any more.
func (m *auditMemory) forget(server, org string) {
	for i, l := range m.lines {
		if l.raw == "" && l.kind == "" && l.mark == "" && l.server == server && l.head.Org == org {
			m.lines[i].mark = markForgotten
		}
	}
	m.lines = slices.DeleteFunc(m.lines, func(l memLine) bool { return l.kind == kindSaw && l.server == server && l.org == org })
}

// note keeps a person's reason, on one line.
func (m *auditMemory) note(server, text string, at time.Time) {
	text = strings.Join(strings.Fields(termSafe(text)), " ")
	if len(text) > 500 {
		text = text[:500]
	}
	m.lines = append(m.lines, memLine{server: server, kind: kindNote, text: text, at: at})
}

// remember makes h the head of its log on server. It never goes back within one
// log: a head that is older than the one remembered changes nothing. Another
// log id replaces it only with replace, and the old line is kept.
func (m *auditMemory) remember(server string, h audit.Head, at time.Time, replace bool) {
	for i, l := range m.lines {
		if l.raw != "" || l.kind != "" || l.mark != "" || l.server != server || l.head.Org != h.Org {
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

// tokenKey names a sign-in in the memory: a hash of the token file's path, so
// that two sign-ins on one computer are told apart. It holds nothing secret.
func tokenKey(tokenFile string) string {
	if abs, err := filepath.Abs(tokenFile); err == nil {
		tokenFile = abs
	}
	sum := sha256.Sum256([]byte("sheerglass-audit-token\x00" + tokenFile))
	return hex.EncodeToString(sum[:16])
}

// termSafe is the CLI's own text, with text from outside in it, as a terminal
// may show it: every character that a terminal may act on is escaped, a line
// break and a tab excepted. Text from outside goes through termLine first.
func termSafe(s string) string { return escapeTerm(s, true) }

// termLine is text from outside (a server, a file) as it may be shown within a
// line of the CLI's own: also a line break is escaped, so that it can't begin a
// line that looks like the CLI's.
func termLine(s string) string { return escapeTerm(s, false) }

func escapeTerm(s string, lines bool) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case lines && (r == '\n' || r == '\t') || r != utf8.RuneError && strconv.IsPrint(r):
			b.WriteRune(r)
		case r == utf8.RuneError:
			b.WriteString(`\ufffd`)
		case r > 0xffff:
			fmt.Fprintf(&b, `\U%08x`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

// rememberSignIn keeps the organisation that a sign-in is of, so that the server
// can't answer for another one unseen. A sign-in that maps this token file, or
// the slug, to another organisation id than the one whose log this computer
// saw is a conflict: the token is written, but the memory stays with the old
// organisation until the person says otherwise. A failure is told, and stops
// nothing.
func (c *CLI) rememberSignIn(ctx context.Context, cfg Config, org, slug string) {
	p, err := c.configPath()
	if err != nil || org == "" || !plainID(org, 64) {
		return
	}
	if !plainID(slug, 64) {
		slug = ""
	}
	path := filepath.Join(filepath.Dir(p), auditMemoryFile)
	server, token := auditServerKey(strings.TrimRight(cfg.Server, "/")), tokenKey(cfg.TokenFile)
	var conflict string
	err = c.updateAuditMemory(ctx, path, func(m *auditMemory) {
		// A person may switch between their organisations: only the same name
		// for another organisation, whose log was seen, is a conflict.
		if l, ok := m.orgOf(server, slug); ok && l.org != org {
			if head, ok := m.current(server, l.org); ok {
				conflict = fmt.Sprintf("this sign-in names the organisation %s with the id %s, but this computer saw entry %d of its log under the id %s on %s. "+
					"An organisation or a server that was made anew under the same name does that, and so does a server that shows another log. "+
					"Ask an operator of this server. If they confirm it, run `sheerglass audit verify --accept-restart --reason \"...\"`: "+
					"this computer then checks the new organisation's log and remembers it, and keeps the old head",
					slug, org, head.head.Seq, l.org, when(head.at))
				m.bind(server, token, l.org, slug, c.now()) // stays with what was seen
				return
			}
		}
		m.bind(server, token, org, slug, c.now())
		m.name(server, slug, org, c.now())
	})
	if err != nil {
		fmt.Fprintf(c.Stderr, "note: the organisation of this sign-in could not be kept in %s: %s\n", path, termLine(err.Error()))
	}
	if conflict != "" {
		fmt.Fprintln(c.Stderr, "! audit log: "+termSafe(conflict))
	}
}

// serverKey names a server in the memory: its address, or a hash of a long one,
// so that every line stays short.
func auditServerKey(server string) string {
	if len(server) <= 200 {
		return server
	}
	sum := sha256.Sum256([]byte(server))
	return "sha256:" + hex.EncodeToString(sum[:16])
}

// afterMemoryRead is called between reading and writing the memory, for a test.
var afterMemoryRead = func() {}

// updateAuditMemory changes the memory at path with fn, with the file locked,
// so that two commands at once lose nothing.
func (c *CLI) updateAuditMemory(ctx context.Context, path string, fn func(m *auditMemory)) error {
	unlock, err := lockTokenFile(ctx, path, c.clock())
	if err != nil {
		return fmt.Errorf("another sheerglass command holds %s.lock: %w", path, err)
	}
	defer unlock()
	m, err := readAuditMemory(path)
	if err != nil {
		return err
	}
	afterMemoryRead()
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
	token                     string // tokenKey of the sign-in
	reason                    string // with restart: why, where it can't be proven
	// withheld counts the links checked by their hash alone: entries the
	// server holds back from this reader (follow).
	withheld *int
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
	w.c, w.cl, w.server, w.now, w.token = c, cl, auditServerKey(strings.TrimRight(cfg.Server, "/")), c.now(), tokenKey(cfg.TokenFile)
	if p, err := c.configPath(); err == nil {
		w.path = filepath.Join(filepath.Dir(p), auditMemoryFile)
	}
	return w.run(ctx)
}

func (w witness) run(ctx context.Context) (out witnessed) {
	w.withheld = new(int)
	defer func() {
		// A server may hold back any entry: how many it did is said, as
		// those were checked by the chain alone, not by what they say or
		// which organisation's they are.
		if n := *w.withheld; n > 0 && w.entries {
			what := fmt.Sprintf("%d entries of this log are", n)
			if n == 1 {
				what = "1 entry of this log is"
			}
			out.notes = append(out.notes, what+" held back from this sign-in: this computer checked that their hashes continue the chain, "+
				"not what they say or that they are this organisation's. Someone who may read the whole log checks that.")
		}
	}()
	mem, merr := readAuditMemory(w.path)
	if merr != nil && w.base == nil {
		out.warning = fmt.Sprintf("this computer's memory of audit logs, %s, can't be read (%v), so nothing was compared, and it was left as it is", w.path, merr)
	} else if mem.bad > 0 && w.base == nil {
		out.warning = fmt.Sprintf("%d line(s) of %s can't be read: they are kept as they are, and passed over", mem.bad, w.path)
	}
	// Seen is a log that this sign-in saw: only then can the server not go
	// quiet. A sign-in alone, or another sign-in's head, is no reason.
	binding, isBound := mem.signedIn(w.server, w.token)
	bound := binding.org
	lastSeen, seen := mem.current(w.server, bound)
	seen = seen && isBound && mem.saw(w.server, w.token, bound)
	if w.base != nil {
		lastSeen, seen = memLine{head: *w.base}, true
	}
	top, err := w.cl.AuditProof(ctx, farAfter, false)
	var he *api.Error
	switch {
	case err != nil && seen && errors.As(err, &he) && he.Status == http.StatusNotFound:
		out.conflict = fmt.Errorf("the audit log can't be compared: the server answers no proof of it, but this computer has one of entry %d (seen %s). "+
			"An older release of SheerGlass that was put back does that, and so does a server that hides something. Ask an operator of this server", lastSeen.head.Seq, when(lastSeen.at))
		return out
	case err != nil && seen:
		// Once a log was seen, a server can't go quiet: whatever stops the
		// proof is said.
		out.conflict = fmt.Errorf("the audit log can't be compared with what this computer saw: the server answered no proof (%s). "+
			"A token that lost its right to read the log, or a server that is down, does that, and so does a server that hides something", termLine(err.Error()))
		return out
	case errors.As(err, &he) && he.Status == http.StatusNotFound:
		out.notes = append(out.notes, "This server can't show a proof of its audit log yet (a release before v0.20.0), so this computer remembers nothing of it.")
		return out
	case errors.As(err, &he) && (he.Status == http.StatusForbidden || he.Status == http.StatusUnauthorized):
		return witnessed{} // the log isn't this token's to read
	case err != nil:
		out.warning = fmt.Sprintf("the audit log could not be compared with what this computer saw: %s", termLine(err.Error()))
		return out
	}
	if top.LogID == "" {
		// The server says that its log isn't signed yet: no key was made since
		// the upgrade to v0.20.0, or since a start after a rollback or a
		// restore. That is said as it is, never as a malformed head.
		until := "a quarter of an hour after the server starts"
		if !top.SignsAt.IsZero() {
			until = "about " + when(top.SignsAt)
		}
		if !seen {
			out.notes = append(out.notes, fmt.Sprintf("The audit log isn't signed yet, so there is nothing to remember: the server signs it from %s. "+
				"That is so after the upgrade to v0.20.0, and after a start that follows a rollback or a restore.", until))
			return out
		}
		// Once a log was seen, a server can't go quiet: a log that this
		// computer saw signed is signed by a later one too.
		out.conflict = fmt.Errorf("the server says that its audit log isn't signed yet (it signs it from %s), but this computer saw entry %d of a signed log on %s. "+
			"A start after a rollback or a restore does that, and so does a server that hides something. Run `sheerglass audit verify` again after that time%s",
			until, lastSeen.head.Seq, when(lastSeen.at), wentBackSays(top, bound, lastSeen.head.Seq))
		return out
	}
	newest := audit.Head{LogID: top.LogID, Org: top.Org, Seq: top.Seq, Hash: top.Hash}
	if !validHead(newest) {
		out.conflict = errors.New("the server's answer about its audit log is no head that can be compared: its log id, organisation or hash is malformed. Nothing was kept")
		return out
	}
	org := newest.Org
	switch {
	case w.base != nil:
		org = w.base.Org
	case isBound:
		org = bound
	}
	switchOrg := newest.Org != org && w.restart && strings.TrimSpace(w.reason) != "" && w.base == nil
	if switchOrg {
		org = newest.Org // the person's word: checked as at a first look
	}
	if newest.Org != org {
		what := "the organisation that this computer knows for this sign-in"
		if w.base != nil {
			what = "the organisation of the head file"
		}
		out.conflict = fmt.Errorf("the server answers for another organisation (%s) than %s (%s). "+
			"If you signed in to another organisation elsewhere with this token file, sign in again with `sheerglass login`; otherwise a server that shows another log does this. Nothing was kept",
			newest.Org, what, org)
		return out
	}
	var was memLine
	known := false
	switch {
	case w.base != nil:
		was, known = memLine{head: *w.base}, true
	case merr == nil:
		was, known = mem.current(w.server, org)
	}
	if switchOrg {
		was, known = memLine{}, false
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
	proven := false // with restart: the old head is in the new log
	walk := false   // with a reason: the new log, from its start
	switch {
	case !known:
		if !w.entries {
			h = newest
			break
		}
		// The first look: the start is trusted, and everything after it checked.
		p, err := w.cl.AuditProof(ctx, 0, true)
		if err != nil {
			out.warning = fmt.Sprintf("the audit log could not be compared: %s", termLine(err.Error()))
			return out
		}
		h = audit.Head{LogID: p.LogID, Org: org, Seq: p.After, Hash: p.Start}
		if h.Seq == 0 {
			h.Hash = audit.GenesisHash
		}
	case was.head.LogID != newest.LogID && !w.restart:
		return refuse("this server's audit log has another log id than the one this computer remembers (%s). "+
			"That happens when an operator accepted a break in the logs, for example after putting a backup back, and when the server was installed anew at the same address; "+
			"it also happens when somebody begins a false log. Ask an operator of this server. If they confirm it, run `sheerglass audit verify --accept-restart`: "+
			"it checks whether the entry that this computer saw is still in the new log, and the old head stays in %s", saw(), w.path)
	case was.head.LogID != newest.LogID:
		// An accepted break keeps every entry: the old head must lead to the
		// new log's newest entry. Where it doesn't, only a person's reason goes on.
		try := was.head
		try.LogID = newest.LogID
		tryNewest := newest
		_, err := w.follow(ctx, &try, &tryNewest, try.Seq < newest.Seq)
		proven = err == nil && try.Seq == tryNewest.Seq && try.Hash == tryNewest.Hash
		if proven {
			h, newest = try, tryNewest
			break
		}
		if strings.TrimSpace(w.reason) == "" {
			out.conflict = fmt.Errorf("the new log doesn't hold entry %d with the hash that this computer saw, so it can't be taken as the same log over an accepted break. "+
				"A break that was accepted after entries were gone, or a server that was installed anew, does that. "+
				"If you know which, run `sheerglass audit verify --accept-restart --reason \"...\"`; the reason is kept in %s%s", was.head.Seq, w.path, wentBackSays(top, org, was.head.Seq))
			return out
		}
		// The person's word: the new log is checked as at a first look.
		p, err := w.cl.AuditProof(ctx, 0, w.entries)
		if err != nil {
			out.conflict = fmt.Errorf("the new audit log can't be compared: %s", termLine(err.Error()))
			return out
		}
		h = audit.Head{LogID: p.LogID, Org: org, Seq: p.After, Hash: p.Start}
		if h.Seq == 0 {
			h.Hash = audit.GenesisHash
		}
		walk = true
		*w.withheld = 0 // the walk reads again what the try read
	case newest.Seq < was.head.Seq:
		return refuse("the audit log ends at entry %d, but %s. A backup of the server's database that was put back explains this, "+
			"and so does somebody removing entries. Ask an operator of this server%s", newest.Seq, saw(), wentBackSays(top, org, newest.Seq+1, was.head.Seq))
	case newest.Seq == was.head.Seq && newest.Hash != was.head.Hash:
		return refuse("entry %d of the audit log is not the one that this computer saw: %s, and its hash differs. "+
			"A backup that was put back and written to since explains this, and so does a changed log. Ask an operator of this server", newest.Seq, saw())
	}
	if was.head.LogID == newest.LogID || !known || walk {
		at, err := w.follow(ctx, &h, &newest, h.Seq < newest.Seq)
		switch {
		case errors.Is(err, audit.ErrConflict) && (!known || walk):
			return refuse("the server's audit log doesn't check out: %v", err)
		case errors.Is(err, audit.ErrConflict):
			return refuse("%s, and the server's audit log doesn't continue it: %v. Ask an operator of this server", saw(), err)
		case errors.Is(err, errUnreadable):
			out.warning = err.Error()
		case err != nil && known:
			out.conflict = fmt.Errorf("the audit log can't be compared with what this computer saw: %s", termLine(err.Error()))
			return out
		case err != nil:
			out.warning = termLine(err.Error())
		}
		if !at.IsZero() {
			defer func() { out.notes = append(out.notes, fmt.Sprintf("The newest entry is of %s.", when(at))) }()
		}
	}
	if h.Seq == 0 {
		return out
	}
	out.head = h
	switch {
	case switchOrg:
		out.notes = append(out.notes, fmt.Sprintf("This computer now remembers the log of the organisation %s, for the reason you gave, up to entry %d; the old organisation's head is kept in %s.", org, h.Seq, w.path))
	case !known && merr != nil:
		out.notes = append(out.notes, fmt.Sprintf("The audit log checks out up to entry %d, as far as this computer can tell without its memory.", h.Seq))
	case !known:
		out.notes = append(out.notes, fmt.Sprintf("This is the first time that this computer looks at this audit log: it now remembers entry %d, in %s. "+
			"From now on it checks that the log only grows.", h.Seq, w.path))
	case was.head.LogID != h.LogID && proven:
		out.notes = append(out.notes, fmt.Sprintf("The new log is the old one over an accepted break: entry %d that this computer saw is still in it. "+
			"This computer now remembers the new log, up to entry %d; the old head is kept in %s.", was.head.Seq, h.Seq, w.path))
	case was.head.LogID != h.LogID:
		out.notes = append(out.notes, fmt.Sprintf("This computer now remembers the new log, up to entry %d, for the reason you gave. The old head and the reason are kept in %s.", h.Seq, w.path))
	case h.Seq > was.head.Seq:
		out.notes = append(out.notes, fmt.Sprintf("The audit log only grew since %s: it goes on to entry %d.", saw(), h.Seq))
	default:
		out.notes = append(out.notes, fmt.Sprintf("The audit log is as %s.", saw()))
	}
	if w.base == nil && merr == nil {
		if err := w.update(ctx, func(m *auditMemory) {
			if !isBound || switchOrg {
				m.bind(w.server, w.token, org, binding.slug, w.now)
			}
			if switchOrg {
				m.name(w.server, binding.slug, org, w.now)
			}
			m.sawThrough(w.server, w.token, org, w.now)
			switch {
			case switchOrg:
				m.note(w.server, "another organisation id ("+org+") taken without proof: "+w.reason, w.now)
			case was.head.LogID != "" && was.head.LogID != h.LogID && !proven:
				m.note(w.server, "another log id taken without proof: "+w.reason, w.now)
			}
			m.remember(w.server, h, w.now, w.restart)
		}); err != nil {
			out.warning = fmt.Sprintf("this computer's memory of audit logs, %s, could not be written: %v", w.path, err)
		}
	}
	return out
}

// errUnreadable is an entry that the server can't open: no conflict, but no proof
// beyond it either.
var errUnreadable = errors.New("an entry can't be opened on the server")

// follow takes h on along the server's proof to the newest entry, or one page
// of it with onePage, and returns the time of the last entry it read. newest is
// renewed with each page. Anything that doesn't continue h is audit.ErrConflict.
func (w witness) follow(ctx context.Context, h, newest *audit.Head, needed bool) (time.Time, error) {
	var at time.Time
	for needed {
		p, err := w.cl.AuditProof(ctx, h.Seq, w.entries)
		if err != nil {
			return at, fmt.Errorf("the audit log could not be compared after entry %d: %s", h.Seq, termLine(err.Error()))
		}
		switch {
		case p.LogID != h.LogID:
			return at, fmt.Errorf("%w: the log id changed while it was read", audit.ErrConflict)
		case p.Org != h.Org:
			return at, fmt.Errorf("%w: the organisation changed while it was read", audit.ErrConflict)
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
				return at, fmt.Errorf("%w: entry %d of the audit log can't be opened on the server, so this computer checked it up to entry %d. "+
					"`sheerglass audit verify` says more", errUnreadable, k.Seq, h.Seq)
			}
			// An entry whose text the server holds back from this reader
			// links the chain by its hash alone.
			withheld := k.Withheld && k.Entry == "" && k.Salt == ""
			if withheld && w.withheld != nil {
				*w.withheld++
			}
			if w.entries && !withheld {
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
		if l, ok := parseMemLine(strings.TrimSpace(s)); ok && l.mark == "" && l.kind == "" {
			return &l.head, nil
		}
	}
	return nil, fmt.Errorf("%s has no line of a saved audit log head (or its organisation id is no plain one)", path)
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
		fmt.Fprintln(out, termSafe(n))
	}
	if r.warning != "" {
		fmt.Fprintln(c.Stderr, "note: "+termSafe(r.warning))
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

// auditForget gives up the head that this computer remembers of the
// organisation of this sign-in on the server, as when the token may no longer
// read the log. It asks first, or needs --yes.
func (c *CLI) auditForget(ctx context.Context, args []string) error {
	f := c.newFlags("audit forget", "audit forget [--yes]")
	yes := f.Bool("yes", false, "forget it without asking")
	pos, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return f.usageError()
	}
	cfg, err := c.config(f)
	if err != nil {
		return err
	}
	p, err := c.configPath()
	if err != nil {
		return err
	}
	path := filepath.Join(filepath.Dir(p), auditMemoryFile)
	server, token := auditServerKey(strings.TrimRight(cfg.Server, "/")), tokenKey(cfg.TokenFile)
	m, err := readAuditMemory(path)
	if err != nil {
		return err
	}
	b, ok := m.signedIn(server, token)
	head, has := m.current(server, b.org)
	if !ok || !has {
		fmt.Fprintln(c.Stdout, "This computer remembers no audit log head for this sign-in on "+termLine(cfg.Server)+".")
		return nil
	}
	fmt.Fprintf(c.Stdout, "This computer remembers entry %d of the audit log of %s on %s (seen %s, hash %s).\n",
		head.head.Seq, termLine(cmp.Or(b.slug, b.org)), termLine(cfg.Server), when(head.at), head.head.Hash)
	fmt.Fprintln(c.Stdout, "Once forgotten, a server that cut or replaced the log since can't be told from one that didn't.")
	if !*yes {
		if err := c.confirm(c.Stdout, "Forget it?"); err != nil {
			return err
		}
	}
	if err := c.updateAuditMemory(ctx, path, func(m *auditMemory) { m.forget(server, b.org) }); err != nil {
		return err
	}
	fmt.Fprintf(c.Stdout, "Forgotten. The line stays in %s, marked forgotten; the next look begins afresh.\n", path)
	return nil
}

// wentBackSays is what the server's record of its last rollback or restore says
// about entries seqs of org's log, as a sentence to add; "" without one. It
// decides nothing: what doesn't continue stays a conflict.
func wentBackSays(p *api.AuditProof, org string, seqs ...int64) string {
	if p == nil || p.WentBack == nil {
		return ""
	}
	w := audit.WentBack{Time: p.WentBack.At, Cause: p.WentBack.Cause, Carried: p.WentBack.Carried}
	switch {
	case p.WentBack.Differs:
		w.Word = audit.Differs
	case p.WentBack.Confirmed:
		w.Word = audit.Confirmed
	}
	for _, r := range p.WentBack.Lost[:min(len(p.WentBack.Lost), 100)] {
		w.Lost = append(w.Lost, audit.LostRange{Org: org, From: r.From, To: r.To})
	}
	switch w.Cause {
	case "rollback", "restore":
	default:
		w.Cause = "" // the server's word, which is no word of SheerGlass's
	}
	return ". " + termLine(strings.TrimSuffix(w.Says(org, seqs), "."))
}
