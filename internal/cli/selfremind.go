package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/mod/semver"
	"golang.org/x/term"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

// The values of self_update in the config file: what happens when this
// program is older than the server in use.
const (
	selfRemind = "remind" // a line on stderr, once a day at most; the default
	selfAuto   = "auto"   // update to the server's version
	selfOff    = "off"    // nothing
)

const (
	// selfUpdateEvery is the least time between two reminders, and between
	// two tries of auto.
	selfUpdateEvery = 24 * time.Hour
	// autoIdle is how long auto waits while nothing arrives, autoLimit how
	// long in all.
	autoIdle  = 10 * time.Second
	autoLimit = 5 * time.Minute
)

// stderrIsTerminal reports whether a person may be reading w; tests replace
// it.
var stderrIsTerminal = func(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// seenServer is the server a command talked to and the version it told.
type seenServer struct {
	sync.Mutex
	server, version string
}

// serverKey is a server's address without a user name or password.
func serverKey(server string) string {
	u, err := url.Parse(server)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// noteServer remembers the version a server told with an answer. A
// development build's, or what is no version, is not worth comparing.
func (c *CLI) noteServer(server, version string) {
	if len(version) > 64 || !release.ValidVersion(version) {
		return
	}
	c.seen.Lock()
	defer c.seen.Unlock()
	c.seen.server, c.seen.version = serverKey(server), version
}

// selfStateName is the file next to cli.yaml that the state is kept in.
const selfStateName = "self-update.json"

// selfState is what one command leaves for the next. It can be deleted at
// any time.
type selfState struct {
	// Server and Version: the server last talked to, and its version.
	Server  string `json:"server,omitempty"`
	Version string `json:"version,omitempty"`
	// Reminded is when the last reminder was shown, AgentTold when an agent
	// last got its own, Tried when auto last tried.
	Reminded  time.Time `json:"reminded,omitzero"`
	AgentTold time.Time `json:"agent_told,omitzero"`
	Tried     time.Time `json:"tried,omitzero"`
}

func (c *CLI) selfStatePath() (string, error) {
	path, err := c.configPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(path), selfStateName), nil
}

// loadSelfState reads the state; one that can't be read is an empty one.
func (c *CLI) loadSelfState() (st selfState) {
	path, err := c.selfStatePath()
	if err != nil {
		return st
	}
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &st) != nil {
		return selfState{}
	}
	return st
}

// saveSelfState replaces the state in one step.
func (c *CLI) saveSelfState(st selfState) error {
	path, err := c.selfStatePath()
	if err != nil {
		return err
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".self-update-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(append(b, '\n'))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// dueAgain reports whether what was last done at then may be done again. A
// time ahead of now is from a clock that has been put right.
func dueAgain(then, now time.Time) bool {
	return then.IsZero() || then.After(now) || now.Sub(then) >= selfUpdateEvery
}

// afterCommand runs after a command that worked. If the server it talked to
// is newer than this program, it says so or updates, as self_update in the
// config file says. Nothing here fails the command, and nothing goes to
// stdout, which is the command's.
func (c *CLI) afterCommand(ctx context.Context) {
	c.seen.Lock()
	server, version := c.seen.server, c.seen.version
	c.seen.Unlock()
	if version == "" || ctx.Err() != nil {
		return
	}
	st := c.loadSelfState()
	if st.Server != server || st.Version != version {
		st.Server, st.Version = server, version
		_ = c.saveSelfState(st)
	}
	running := c.version()
	if c.updateAsked || !release.ValidVersion(running) || semver.Compare(version, running) <= 0 {
		return
	}
	mode, err := c.selfUpdateMode()
	if err != nil || mode == selfOff {
		return
	}
	// Nobody reads a script's or a pipe's stderr, and nothing may hold one up.
	// An agent reads it, and only an agent has an agent's token; but the
	// program is its person's, so it never updates by itself for an agent
	// unless a person could see it.
	terminal := stderrIsTerminal(c.Stderr)
	if c.jsonErrors || !terminal && !c.agent {
		return
	}
	prog, err := c.program()
	if err != nil {
		return
	}
	_, managed := c.manager(prog)
	auto, last := mode == selfAuto && managed == "" && terminal, &st.Reminded
	switch {
	case auto:
		last = &st.Tried
	case c.agent:
		last = &st.AgentTold
	}
	now := c.now()
	if !dueAgain(*last, now) {
		return
	}
	// Note it first: what can't be noted would come after every command, and
	// so would the wait for a program that hangs.
	*last = now
	if c.saveSelfState(st) != nil {
		return
	}
	// After a long command, the program may have been updated meanwhile.
	if have, err := programVersion(ctx, c.clock(), prog, askLimit); err != nil || have != running {
		return
	}
	older := fmt.Sprintf("sheerglass %s is older than your server (%s).", running, version)
	if !auto && c.agent {
		if managed == "" {
			managed = "sheerglass self-update --yes"
		}
		fmt.Fprintf(c.Stderr, "%s The documents have changed since: run sheerglass docs changes --since %s. To update sheerglass, ask your person first, then: %s\n",
			older, running, managed)
		return
	}
	if !auto {
		if managed == "" {
			managed = "sheerglass self-update"
		}
		fmt.Fprintln(c.Stderr, older, "To update it:", managed)
		return
	}
	fmt.Fprintf(c.Stderr, "%s Your command is done. Downloading %s now, as self_update says; Ctrl-C stops it.\n", older, version)
	ctx, cancel := withLimit(ctx, c.clock(), autoLimit)
	defer cancel()
	c.self.idle = autoIdle
	defer func() { c.self.idle = 0 }()
	if err := c.updateSelfTo(ctx, version); err != nil {
		fmt.Fprintf(c.Stderr, "sheerglass: %v\n", err)
		return
	}
	fmt.Fprintln(c.Stderr, "sheerglass is now "+version)
}

// selfUpdateMode is self_update in the config file.
func (c *CLI) selfUpdateMode() (string, error) {
	path, err := c.configPath()
	if err != nil {
		return "", err
	}
	cfg, err := loadConfig(path)
	if err != nil {
		return "", err
	}
	if cfg.SelfUpdate == "" {
		return selfRemind, nil
	}
	return cfg.SelfUpdate, nil
}

// updateSelfTo updates this program to version, without a question.
func (c *CLI) updateSelfTo(ctx context.Context, version string) error {
	plan, err := c.planSelfUpdate(ctx, version)
	switch {
	case err != nil:
		return fmt.Errorf("sheerglass was not updated: %w. Nothing was changed", whyEnded(ctx, err))
	case plan.Action == selfRefused:
		return fmt.Errorf("sheerglass was not updated: %s", plan.Message)
	case plan.Action == selfNone:
		return nil
	}
	return c.installSelf(ctx, plan)
}

// offerSelfUpdate asks, once the server runs version, whether this program
// should be updated to it too. Where it can't ask, afterCommand does what
// self_update says. The server's upgrade is done whatever happens here.
func (c *CLI) offerSelfUpdate(ctx context.Context, f *flags, version string, yes bool) {
	if cfg, err := c.config(f); err == nil {
		c.noteServer(cfg.Server, version)
	}
	running := c.version()
	if yes || !release.ValidVersion(running) || semver.Compare(version, running) <= 0 ||
		!stdinIsTerminal(c.Stdin) || !stderrIsTerminal(c.Stderr) {
		return
	}
	if mode, err := c.selfUpdateMode(); err != nil || mode != selfRemind {
		return
	}
	prog, err := c.program()
	if err != nil {
		return
	}
	if _, managed := c.manager(prog); managed != "" {
		return
	}
	c.updateAsked = true
	if ok, err := c.askYes(fmt.Sprintf("Update sheerglass on this computer too (%s -> %s)?", running, version), ""); err != nil || !ok {
		return
	}
	if err := c.updateSelfTo(ctx, version); err != nil {
		fmt.Fprintf(c.Stderr, "sheerglass: the server is upgraded, but not the program on this computer: %v. To try again: sheerglass self-update\n", err)
		return
	}
	fmt.Fprintln(c.Stdout, "sheerglass is now "+version)
}

// serverNote says that target is newer than the server in use, as the last
// command heard it; "" if it isn't or nothing is known. It asks nobody: the
// server tells its version only for a token, and self-update reads none.
func (c *CLI) serverNote(f *flags, target string) string {
	server := f.server
	if path, err := c.configPath(); err == nil && server == "" {
		if cfg, err := loadConfig(path); err == nil {
			server = cfg.Server
		}
	}
	st := c.loadSelfState()
	if server == "" || st.Server != serverKey(server) || !release.ValidVersion(st.Version) || semver.Compare(target, st.Version) <= 0 {
		return ""
	}
	return fmt.Sprintf("%s is newer than your server (%s when last seen). That is fine, but a new command may need the server's upgrade", target, st.Version)
}
