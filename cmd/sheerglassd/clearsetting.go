package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/safefile"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// clearedNote, in the state folder, names the settings clear-setting cleared,
// for the next start to record in the audit log. It holds keys, a time and a
// name, never a value.
const clearedNote = "settings-cleared.json"

// clearedSetting is one entry of clearedNote.
type clearedSetting struct {
	Org string    `json:"org"`
	Key string    `json:"key"`
	At  time.Time `json:"at"`
	By  string    `json:"by"`
}

// runClearSetting is `sheerglassd clear-setting [KEY]`: a setting of the
// default organisation whose stored value can't be opened keeps the server
// from starting; this puts it back to its default, with the server stopped.
// Run it as the server's user. Without KEY it names the damaged settings.
func runClearSetting(args []string, out io.Writer) (err error) {
	fs := flag.NewFlagSet("clear-setting", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return fmt.Errorf("clear-setting: unexpected argument %q\n%s", fs.Arg(1), usage)
	}
	cfg, err := config.LoadServer(*cfgPath)
	if err != nil {
		return fmt.Errorf("clear-setting: %w", err)
	}
	done, err := stateAccess(cfg.StateDir)
	if err != nil {
		return fmt.Errorf("clear-setting: %w", err)
	}
	defer func() { err = errors.Join(err, done()) }() // after the lock and the database are closed
	release, err := lockState(cfg.StateDir)
	if errors.Is(err, errStateInUse) {
		return errors.New("clear-setting: the server is running: stop it and its socket first (sudo systemctl stop sheerglassd.socket sheerglassd); nothing was changed")
	}
	if err != nil {
		return fmt.Errorf("clear-setting: %w", err)
	}
	defer release()
	_, st, log, err := openState(*cfgPath)
	if err != nil {
		return fmt.Errorf("clear-setting: %w", err)
	}
	defer st.Close()
	ctx := context.Background()
	org := cfg.OrgDefault
	ss := settings.NewStore(secrets.New(log), log)
	sc := st.For(store.NewScope(org, store.AppSet{All: true}))
	damaged, err := ss.Damaged(ctx, sc)
	if err != nil {
		return fmt.Errorf("clear-setting: %w", err)
	}
	if fs.NArg() == 0 {
		if len(damaged) == 0 {
			return fmt.Errorf("clear-setting: every setting of organisation %s opens; nothing to clear", org)
		}
		return fmt.Errorf("clear-setting: name the setting to clear; these of organisation %s can't be opened: %s", org, strings.Join(damaged, ", "))
	}
	key := fs.Arg(0)
	if _, ok := settings.Lookup(key); !ok {
		return fmt.Errorf("clear-setting: %q is no setting", key)
	}
	if !slices.Contains(damaged, key) {
		return fmt.Errorf("clear-setting: %s: %w", key, settings.ErrNotDamaged)
	}
	fmt.Fprintf(out, "The setting %s of organisation %s can't be opened. Clearing it puts it back to its default; what it held is lost, "+
		"and you set it again once the server runs.\n", key, org)
	fmt.Fprint(promptOut, "Type yes to clear it: ")
	answer, rerr := bufio.NewReader(stdin).ReadString('\n')
	if rerr != nil && (answer == "" || !errors.Is(rerr, io.EOF)) || strings.TrimSpace(answer) != "yes" {
		return errors.New("clear-setting: not confirmed; nothing was changed")
	}
	// The note is on disk before the row goes, so the audit entry is never
	// lost; a start records only a clear that happened (recordClearedSettings).
	c := clearedSetting{Org: org, Key: key, At: time.Now().UTC(), By: whoRuns()}
	if err := noteCleared(cfg.StateDir, c); err != nil {
		return fmt.Errorf("clear-setting: the note for the audit log could not be written: %w; nothing was changed", err)
	}
	if err := ss.ClearDamaged(ctx, sc, key); err != nil {
		// Taken back, so that the note names only clears; if that fails too,
		// the next start sees the setting still damaged and audits nothing.
		_ = dropCleared(cfg.StateDir, c)
		return fmt.Errorf("clear-setting: %w", err)
	}
	fmt.Fprintf(out, "Cleared %s: it is at its default. The next start records this in the audit log. "+
		"Start the server (sudo systemctl start sheerglassd.socket sheerglassd), then set it again.\n", key)
	return nil
}

// whoRuns is who ran the command: the person behind sudo, else this user.
func whoRuns() string {
	if s := os.Getenv("SUDO_USER"); s != "" {
		return s
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return "unknown"
}

// noteCleared adds c to the state folder's clearedNote, flushed.
func noteCleared(stateDir string, c clearedSetting) error {
	p := filepath.Join(stateDir, clearedNote)
	list, err := readCleared(p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeCleared(stateDir, append(list, c))
}

// dropCleared takes c out of the state folder's clearedNote.
func dropCleared(stateDir string, c clearedSetting) error {
	list, err := readCleared(filepath.Join(stateDir, clearedNote))
	if err != nil {
		return err
	}
	return writeCleared(stateDir, slices.DeleteFunc(list, func(x clearedSetting) bool { return x.Org == c.Org && x.Key == c.Key && x.At.Equal(c.At) }))
}

// writeCleared writes list as clearedNote, through a flushed temporary file
// and a flushed folder. Root runs it (with a bound key) in the server's
// folder: every name is reached through the folder (package safefile), the
// temporary file is made anew (whatever was at its name is removed, never
// written through), and it is the folder owner's before it gets its name.
func writeCleared(stateDir string, list []clearedSetting) error {
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	d, err := safefile.OpenDir(stateDir)
	if err != nil {
		return err
	}
	defer d.Close()
	tmp := clearedNote + ".tmp"
	if err := d.Remove(tmp); err != nil {
		return err
	}
	f, err := d.Create(tmp, 0o600)
	if err != nil {
		return err
	}
	err = ownLikeFolder(f, stateDir)
	if err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if beforeNoteRename != nil {
		if err := beforeNoteRename(); err != nil {
			return err
		}
	}
	if err := d.Rename(tmp, clearedNote); err != nil {
		return err
	}
	return d.Sync()
}

// beforeNoteRename, when set (tests), runs before the note's rename; an error
// stops there, as a kill would.
var beforeNoteRename func() error

// readCleared reads clearedNote at p, bounded: a regular file of its folder
// only (openStateFile), never through a link, never waiting on a FIFO.
func readCleared(p string) ([]clearedSetting, error) {
	f, err := openStateFile(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var list []clearedSetting
	err = json.NewDecoder(io.LimitReader(f, 64<<10)).Decode(&list)
	return list, err
}

// recordClearedSettings writes an audit entry settings.cleared for each
// setting clear-setting cleared, at the start after it, and then removes the
// note. The note is written before the row goes, so a setting still damaged
// was not cleared (the command stopped): it is said in the log, not audited.
// An entry already written (a start that stopped before the removal) is not
// written again. A note that can't be read is set aside once, and named. A
// failure is logged and stops nothing: the next start tries again.
func recordClearedSettings(ctx context.Context, st *store.Store, log *audit.Log, stateDir string, logw io.Writer) {
	p := filepath.Join(stateDir, clearedNote)
	list, err := readCleared(p)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		aside := p + ".unreadable-" + strconv.FormatInt(time.Now().Unix(), 10)
		if rerr := os.Rename(p, aside); rerr != nil {
			fmt.Fprintf(logw, "sheerglassd: %s can't be read (%v), nor set aside: %v\n", p, err, rerr)
			return
		}
		fmt.Fprintf(logw, "sheerglassd: %s can't be read, so the settings that clear-setting cleared are not in the audit log: %v. It is set aside as %s\n", p, err, aside)
		return
	}
	ss := settings.NewStore(secrets.New(log), log)
	for _, c := range list {
		damaged, err := ss.Damaged(ctx, st.For(store.NewScope(c.Org, store.AppSet{All: true})))
		if err != nil {
			fmt.Fprintf(logw, "sheerglassd: recording that %s was cleared: %v (tried again at the next start)\n", c.Key, err)
			return
		}
		if slices.Contains(damaged, c.Key) {
			fmt.Fprintf(logw, "sheerglassd: clear-setting stopped before it cleared %s of organisation %s: it still can't be opened\n", c.Key, c.Org)
			continue
		}
		at := c.At.UTC().Format(time.RFC3339Nano)
		sc := st.For(store.NewScope(c.Org, store.AppSet{All: true}))
		es, err := log.List(ctx, sc, audit.Filter{Action: "settings.cleared", Target: c.Key})
		if err != nil {
			fmt.Fprintf(logw, "sheerglassd: recording that %s was cleared: %v (tried again at the next start)\n", c.Key, err)
			return
		}
		done := false
		for _, e := range es {
			done = done || fmt.Sprint(e.Data["at"]) == at
		}
		if done {
			continue
		}
		if _, err := log.Append(ctx, audit.Entry{OrgID: c.Org, Actor: "sheerglassd clear-setting", Action: "settings.cleared", Target: c.Key,
			Data: map[string]any{"at": at, "by": c.By}}); err != nil {
			fmt.Fprintf(logw, "sheerglassd: recording that %s was cleared: %v (tried again at the next start)\n", c.Key, err)
			return
		}
		fmt.Fprintf(logw, "sheerglassd: the setting %s of organisation %s was cleared by clear-setting (%s, %s); it is at its default\n", c.Key, c.Org, c.By, at)
	}
	if err := os.Remove(p); err != nil {
		fmt.Fprintf(logw, "sheerglassd: %v\n", err)
	}
}
