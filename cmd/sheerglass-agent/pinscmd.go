package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/agent"
	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/config"
)

// readPinFile is the pins in state_dir/server-pin, one per line.
func readPinFile(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			p, err := api.NormalizePin(line)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			out = append(out, p)
		}
	}
	return out, nil
}

// writePinFile replaces the file with pins (0600, through a temporary file).
func writePinFile(path string, pins []string) error {
	var sb strings.Builder
	for _, p := range pins {
		sb.WriteString(p)
		sb.WriteString("\n")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return agent.WriteFileAtomic(path, []byte(sb.String()))
}

// runPins is `pins list|add <pin>|remove <pin>`: the control plane's pins the
// agent saved from its join token (state_dir/server-pin). agent.yaml's
// server_pins are not edited here (the file is the owner's); list shows them.
// Changes reach a running agent at its next start.
func runPins(args []string, out io.Writer) error {
	if len(args) == 0 || (args[0] != "list" && args[0] != "add" && args[0] != "remove") {
		return errors.New("pins: list, add <pin> or remove <pin>\n" + usage)
	}
	sub := args[0]
	fs := flag.NewFlagSet("pins "+sub, flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "agent config file")
	// Flags may follow the pin.
	var pos []string
	rest := args[1:]
	for {
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	cfg, err := config.LoadAgent(*cfgPath)
	if err != nil {
		return err
	}
	file := filepath.Join(cfg.StateDir, agent.ServerPinFile)
	have, err := readPinFile(file)
	if err != nil {
		return err
	}
	var cfgPins []string
	for _, p := range cfg.ServerPins {
		n, err := api.NormalizePin(p)
		if err != nil {
			return fmt.Errorf("server_pins in %s: %w", *cfgPath, err)
		}
		cfgPins = append(cfgPins, n)
	}
	if sub == "list" {
		if len(pos) != 0 {
			return fmt.Errorf("pins list: unexpected argument %q", pos[0])
		}
		for _, p := range have {
			fmt.Fprintf(out, "%s  (%s)\n", p, file)
		}
		for _, p := range cfgPins {
			fmt.Fprintf(out, "%s  (server_pins in %s; edit that file to change it)\n", p, *cfgPath)
		}
		if len(have)+len(cfgPins) == 0 {
			fmt.Fprintln(out, "no pins")
		}
		return nil
	}
	if len(pos) != 1 {
		return fmt.Errorf("pins %s: one pin is needed (sha256:...)", sub)
	}
	pin, err := api.NormalizePin(pos[0])
	if err != nil {
		return fmt.Errorf("pins %s: %w", sub, err)
	}
	switch sub {
	case "add":
		if slices.Contains(have, pin) {
			fmt.Fprintln(out, "already pinned; nothing changed")
			return nil
		}
		if err := writePinFile(file, append(have, pin)); err != nil {
			return fmt.Errorf("pins add: %w", err)
		}
		fmt.Fprintf(out, "added %s to %s; restart the agent to use it\n", pin, file)
	case "remove":
		i := slices.Index(have, pin)
		if i < 0 {
			if slices.Contains(cfgPins, pin) {
				return fmt.Errorf("pins remove: %s is under server_pins in %s, not in %s; edit agent.yaml to retire it", pin, *cfgPath, file)
			}
			return fmt.Errorf("pins remove: %s is not pinned (`pins list`; a pin from agent.yaml's server_pins is removed by editing that file)", pin)
		}
		left := slices.Delete(slices.Clone(have), i, i+1)
		if len(left) == 0 && len(cfgPins) == 0 {
			return errors.New("pins remove: that is the last pin, and with none the agent could not trust the server; " +
				"add the new pin first (`pins add`), or re-join with a join token minted by the server (`sheerglassd join-token --replace <node>`)")
		}
		if err := writePinFile(file, left); err != nil {
			return fmt.Errorf("pins remove: %w", err)
		}
		fmt.Fprintf(out, "removed %s from %s; restart the agent. If agent.yaml's server_pins lists it too, remove it there as well\n", pin, file)
	}
	return nil
}
