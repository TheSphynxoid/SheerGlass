package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/docs"
	"github.com/TheSphynxoid/sheerglass/internal/release"
)

const (
	docsUsage = "docs [<topic>] [--offline] | docs changes [--since vX.Y.Z] [--offline] [--json]"

	// docsLimit is how long a server may take to give a document, docsLock
	// how long to wait while another command renews the token.
	docsLimit = 5 * time.Second
	docsLock  = 2 * time.Second
	// docsMax is the longest document taken from a server.
	docsMax = 4 << 20
)

var errInterrupted = errors.New("interrupted")

// docsCmd prints the documents of the server in use, or this program's own
// where the server gives none, and says so. With no topic it lists them.
func (c *CLI) docsCmd(ctx context.Context, args []string) error {
	f := c.newFlags("docs", docsUsage)
	offline := f.Bool("offline", false, "print this program's own document and ask no server")
	since := f.String("since", "", "docs changes: the release you know (vX.Y.Z), or the fingerprint you noted")
	asJSON := f.Bool("json", false, "docs changes: print JSON")
	pos, err := f.parse(args)
	changes := len(pos) == 1 && pos[0] == "changes"
	switch {
	case err != nil:
		return err
	case len(pos) > 1, !changes && (*since != "" || *asJSON):
		return f.usageError()
	case changes:
		return c.docsChanges(ctx, f, *since, *offline, *asJSON)
	case len(pos) == 0:
		return c.docsTopics()
	}
	doc, own, ok := docs.Topic(pos[0])
	if !ok {
		return unknownSub(pos, fmt.Errorf("no topic %q; run sheerglass docs for the list", pos[0]))
	}
	text := strings.HasSuffix(doc.Path, ".md") || strings.HasSuffix(doc.Path, ".txt")
	why := ""
	if !*offline {
		got := c.serverDoc(ctx, f, doc.Path)
		if ctx.Err() != nil {
			return errInterrupted
		}
		if got.why == "" {
			if docs.Stamped(doc.Path) && !got.stamped {
				fmt.Fprint(c.Stdout, "> From the server, which does not say for which release: it is older than v0.19.0.\n\n")
			}
			_, err := c.Stdout.Write(got.body)
			return err
		}
		why = fmt.Sprintf("Not from the server: %s. This document is built into this sheerglass (%s) and may be out of date.", got.why, c.version())
	}
	if why != "" {
		if text {
			fmt.Fprintf(c.Stdout, "> %s\n\n", why)
		} else {
			// What reads JSON or YAML must not find a sentence before it.
			fmt.Fprintf(c.Stderr, "sheerglass: %s\n", why)
		}
	}
	if docs.Stamped(doc.Path) {
		fmt.Fprint(c.Stdout, docs.Stamp(c.version()))
	}
	_, err = c.Stdout.Write(own)
	return err
}

func (c *CLI) docsTopics() error {
	t := newTable(c.Stdout)
	for _, d := range docs.Topics() {
		fmt.Fprintf(t, "%s\t%s\n", d.Name, d.About)
	}
	if err := t.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(c.Stdout, "\nsheerglass docs <topic> prints one, from the server in use (--offline: this program's own).\n"+
		"You know an older release? sheerglass docs changes --since vX.Y.Z says what is different.")
	return nil
}

// A servedDoc is what a server gave for a document; why says why it gave
// none.
type servedDoc struct {
	body                 []byte
	version, fingerprint string // of its first line; version "" if it isn't told
	stamped              bool
	status               int // 0 without an answer
	// keptBack: it is certainly a server of SheerGlass, and it tells more to
	// somebody who is signed in.
	keptBack bool
	why      string
}

// serverDoc fetches the document at p from the server in use. It needs no
// token, but sends the one there is: on its public address a server tells its
// version, and gives the list of changes, to signed-in callers only.
func (c *CLI) serverDoc(ctx context.Context, f *flags, p string) servedDoc {
	file, err := c.configPath()
	if err != nil {
		return servedDoc{why: "the config file was not found"}
	}
	cfg, err := loadConfig(file)
	if err != nil {
		return servedDoc{why: "the config file can't be read"}
	}
	saved := serverKey(cfg.Server)
	if f.server != "" {
		cfg.Server = f.server
	}
	if f.tokenFile != "" {
		cfg.TokenFile = f.tokenFile
	}
	cfg.InsecureHTTP = f.insecureHTTP
	if cfg.Server == "" {
		return servedDoc{why: "no server is set"}
	}
	token, renew, elsewhere := "", false, false
	if cfg.TokenFile != "" {
		if tf, err := readTokenFile(cfg.TokenFile); err == nil {
			c.agent = tf.agent()
			// People point docs at other servers, as it needs no sign-in.
			if elsewhere = f.tokenFile == "" && serverKey(cfg.Server) != saved; elsewhere {
				tf = tokenFile{}
			}
			if renew = tf.needsRenewal(c.now()); !renew {
				token = tf.Access
			}
		}
	}
	got := c.getDoc(ctx, cfg, token, p)
	// An agent's token lasts an hour, so at the start of a session it has
	// usually ended. Renew it only if the server has just answered as
	// SheerGlass does and kept something back, and once for a command.
	if renew && got.keptBack && !c.renewTried {
		c.renewTried = true
		if tf, err := c.renewAgentToken(ctx, cfg, docsLock, true); err == nil {
			if again := c.getDoc(ctx, cfg, tf.Access, p); again.status != 0 {
				got = again
			}
		}
	}
	if got.version != "" {
		c.noteServer(cfg.Server, got.version)
	}
	if elsewhere && got.status == http.StatusUnauthorized {
		got.why += ". Your saved token is for another server, so it was not sent: --token-file names one to send"
	}
	return got
}

// getDoc asks cfg's server once.
func (c *CLI) getDoc(ctx context.Context, cfg Config, token, p string) servedDoc {
	cl, err := c.apiClient(cfg, token)
	if err != nil {
		return servedDoc{why: "the server can't be used (" + oneLine(err.Error()) + ")"}
	}
	ctx, cancel := withLimit(ctx, c.clock(), docsLimit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cl.BaseURL+"/"+p, nil)
	if err != nil {
		return servedDoc{why: "the server's address can't be used"}
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	hc := *cl.HTTP
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := hc.Do(req)
	if err != nil {
		err = whyEnded(ctx, err)
		var ue *url.Error // its text holds the address, and a user name in it
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return servedDoc{why: "the server can't be reached (" + oneLine(err.Error()) + ")"}
	}
	defer res.Body.Close()
	got := servedDoc{status: res.StatusCode}
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		got.why = "it gives this only to somebody who is signed in (an agent: sheerglass login --agent)"
		b, err := io.ReadAll(io.LimitReader(res.Body, 1<<10))
		got.keptBack = err == nil && strings.HasPrefix(string(b), docs.SignInForChanges)
		return got
	case http.StatusNotFound:
		got.why = "it has no such document, so it is older or its public address is off"
		return got
	default:
		got.why = fmt.Sprintf("it answered %d", res.StatusCode)
		return got
	}
	if kind, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type")); !docType(p, kind) {
		got.why = "what it answered is not a document of SheerGlass"
		return got
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, docsMax+1))
	switch {
	case err != nil:
		return servedDoc{why: "the server's answer broke off (" + oneLine(whyEnded(ctx, err).Error()) + ")"}
	case len(b) > docsMax:
		got.why = "its document is too long"
		return got
	}
	got.body = plainText(b)
	got.version, got.fingerprint, got.stamped = docs.ReadStamp(got.body)
	got.keptBack = got.stamped && got.version == ""
	return got
}

// docType reports whether a server sends the document at p as kind.
func docType(p, kind string) bool {
	switch path.Ext(p) {
	case ".json":
		return kind == "application/json"
	case ".md":
		return kind == "text/markdown"
	case ".yaml":
		return kind == "text/yaml"
	}
	return kind == "text/plain"
}

// plainText takes out of a server's document what could act on a terminal or
// hide text from a reader: control characters but line ends and tabs, marks
// without a shape (which turn the direction of writing, say), and what is no
// text.
func plainText(b []byte) []byte {
	return []byte(strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(string(b), "\uFFFD")))
}

// oneLine is s in one short line.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(string(plainText([]byte(strings.ReplaceAll(s, "\n", " "))))), " ")
	if r := []rune(s); len(r) > 200 {
		return string(r[:200]) + "..."
	}
	return s
}

// changesView is what docs changes tells, and its --json.
type changesView struct {
	// Server and CLI are the versions; Server is "" when it isn't known.
	Server string `json:"server_version"`
	CLI    string `json:"cli_version"`
	// Older is which of the two is older: "cli", "server", "none" (the same
	// release) or "" (not known).
	Older string `json:"older"`
	// Fingerprint is of the server's documents, "" when it isn't known.
	Fingerprint string `json:"fingerprint"`
	// From is whose list this is: "server" or "cli".
	From string `json:"from"`
	// Notes are what the reader must know about the list.
	Notes    []string       `json:"notes"`
	Since    string         `json:"since,omitempty"`
	Releases []docs.Release `json:"releases"`
}

var fingerprintRe = regexp.MustCompile(`^[0-9a-f]{12}$`)

// docsChanges prints the server's version, this program's, the fingerprint
// and what changed since the release the reader knows.
func (c *CLI) docsChanges(ctx context.Context, f *flags, since string, offline, asJSON bool) error {
	print := fingerprintRe.MatchString(since)
	if since != "" && !print {
		if !strings.HasPrefix(since, "v") {
			since = "v" + since
		}
		if !release.ValidVersion(since) {
			return usageErr{"--since wants a release (v0.18.0) or a fingerprint (12 letters and digits)"}
		}
	}
	// What follows says whether this program is older.
	c.updateAsked = true
	v := changesView{CLI: c.version(), From: "cli", Notes: []string{}, Since: since, Releases: []docs.Release{}}
	note := func(format string, args ...any) { v.Notes = append(v.Notes, fmt.Sprintf(format, args...)) }
	_, own, _ := docs.Topic("changes")
	list := docs.Changes(own)
	if !offline {
		got := c.serverDoc(ctx, f, docs.ChangesPath)
		if ctx.Err() != nil {
			return errInterrupted
		}
		if theirs := docs.Changes(got.body); got.why == "" && len(theirs) > 0 {
			list, v.From, v.Server, v.Fingerprint = theirs, "server", got.version, got.fingerprint
		} else {
			if got.why == "" {
				got.why = "its list can't be read"
			}
			if got.status != 0 {
				// It answers: ask it for what it does tell.
				if v.Server = c.askVersion(ctx); v.Server == "" || semver.Compare(v.Server, "v0.19.0") >= 0 {
					g := c.serverDoc(ctx, f, "llms.txt")
					v.Fingerprint = g.fingerprint
					if v.Server == "" {
						v.Server = g.version
					}
				}
			}
			note("Not the server's list: %s. This one is built into this sheerglass, so it ends with %s.", got.why, list[0].Version)
		}
	}
	serverOK := release.ValidVersion(v.Server)
	if serverOK && release.ValidVersion(v.CLI) {
		v.Older = [...]string{"cli", "none", "server"}[semver.Compare(v.CLI, v.Server)+1]
	}
	if v.Older == "cli" {
		note("This sheerglass is older than the server and doesn't know its newer commands. It is your person's program: ask them before you run sheerglass self-update --yes.")
	}
	if v.Older == "server" {
		note("The server is older than this sheerglass: what came after %s may not work with it.", v.Server)
	}

	oldest := list[len(list)-1].Version
	changed := !print || v.Fingerprint != since
	for _, r := range list {
		if serverOK && semver.Compare(r.Version, v.Server) > 0 {
			continue // not on the server yet
		}
		// The fingerprint doesn't cover this list, so the newest entry is shown
		// in any case.
		if print && !changed && len(v.Releases) == 0 || changed && (since == "" || print || semver.Compare(r.Version, since) > 0) {
			v.Releases = append(v.Releases, r)
		}
	}
	switch {
	case print && v.Fingerprint == "":
		note("The server's fingerprint is not known, so this is the whole list. Read the guide again: sheerglass docs agents")
	case print && changed:
		note("The documents are not the ones you noted. A fingerprint names no release, so this is the whole list. Read the guide again: sheerglass docs agents")
	case print:
		note("The guide is the one you noted, and so are the other documents but this list. Its newest entry follows.")
	case since == "":
	case serverOK && semver.Compare(since, v.Server) > 0:
		note("You know %s, but the server runs %s, which is older. Read its guide: sheerglass docs agents", since, v.Server)
	case len(v.Releases) == 0:
		note("The list has nothing newer than %s.", since)
	case semver.Compare(since, oldest) < 0:
		note("The list begins with %s. You know an older release, so read the guide again: sheerglass docs agents", oldest)
	}
	if asJSON {
		return json.NewEncoder(c.Stdout).Encode(v)
	}
	return c.printChanges(v)
}

func (c *CLI) printChanges(v changesView) error {
	var b strings.Builder
	or := func(s, none string) string {
		if s == "" {
			return none
		}
		return s
	}
	fmt.Fprintf(&b, "server:      %s\n", or(v.Server, "not known"))
	fmt.Fprintf(&b, "sheerglass:  %s\n", v.CLI)
	fmt.Fprintf(&b, "fingerprint: %s (of the server's documents)\n", or(v.Fingerprint, "not known"))
	for _, n := range v.Notes {
		fmt.Fprintf(&b, "\n%s\n", n)
	}
	for _, r := range v.Releases {
		fmt.Fprintf(&b, "\n## %s\n\n%s\n", r.Version, r.Changes)
	}
	_, err := io.WriteString(c.Stdout, b.String())
	return err
}
