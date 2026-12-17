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
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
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
func runClearSetting(args []string, out io.Writer) error {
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
	if err := ownState(cfg.StateDir); err != nil {
		return fmt.Errorf("clear-setting: %w", err)
	}
	release, err := lockState(cfg.StateDir)
	if errors.Is(err, errStateInUse) {
		return errors.New("clear-setting: the server is running: stop it and its socket first (sudo systemctl stop sheerglassd.socket sheerglassd); nothing was changed")
	}
	if err != nil {
		return fmt.Errorf("clear-setting: %w", err)
	}
	defer release()
	_, st, err := openState(*cfgPath)
	if err != nil {
		return fmt.Errorf("clear-setting: %w", err)
	}
	defer st.Close()
	ctx := context.Background()
	org := cfg.OrgDefault
	log := audit.New(st)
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
	fmt.Fprintf(out, "The setting %s of organisation %s can't be opened. Clearing it puts it back to its default; what it held is lost, "+
		"and you set it again once the server runs.\n", key, org)
	fmt.Fprint(promptOut, "Type yes to clear it: ")
	answer, rerr := bufio.NewReader(stdin).ReadString('\n')
	if rerr != nil && (answer == "" || !errors.Is(rerr, io.EOF)) || strings.TrimSpace(answer) != "yes" {
		return errors.New("clear-setting: not confirmed; nothing was changed")
	}
	if err := ss.ClearDamaged(ctx, sc, key); err != nil {
		return fmt.Errorf("clear-setting: %w", err)
	}
	if err := noteCleared(cfg.StateDir, clearedSetting{Org: org, Key: key, At: time.Now().UTC(), By: whoRuns()}); err != nil {
		return fmt.Errorf("clear-setting: %s is cleared, but the note for the audit log could not be written: %w", key, err)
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

// noteCleared adds c to the state folder's clearedNote.
func noteCleared(stateDir string, c clearedSetting) error {
	p := filepath.Join(stateDir, clearedNote)
	list, err := readCleared(p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	b, err := json.Marshal(append(list, c))
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// readCleared reads clearedNote at p, bounded.
func readCleared(p string) ([]clearedSetting, error) {
	f, err := os.Open(p)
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
// note. An entry already written (a start that stopped before the removal) is
// not written again. A failure is logged and stops nothing: the next start
// tries again.
func recordClearedSettings(ctx context.Context, st *store.Store, stateDir string, logw io.Writer) {
	p := filepath.Join(stateDir, clearedNote)
	list, err := readCleared(p)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		fmt.Fprintf(logw, "sheerglassd: %s can't be read, so the settings that clear-setting cleared are not in the audit log: %v\n", p, err)
		return
	}
	log := audit.New(st)
	for _, c := range list {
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
