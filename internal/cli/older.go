package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

// askVersion asks the server this command used for its version, "" if it
// doesn't say. A server before v0.19.0 says it only here.
func (c *CLI) askVersion(ctx context.Context) string {
	if c.used == nil || c.used.Token == "" {
		return ""
	}
	ctx, cancel := withLimit(ctx, c.clock(), docsLimit)
	defer cancel()
	info, err := c.used.Info(ctx)
	if err != nil || len(info.Version) > 64 || !release.ValidVersion(info.Version) {
		return ""
	}
	return info.Version
}

// lastVersion is the version of the server in use as the last command heard
// it, "" if none did. It asks nobody.
func (c *CLI) lastVersion() string {
	server := ""
	for i, a := range c.args {
		if a == "--" {
			break
		}
		name, value, has := strings.Cut(strings.TrimPrefix(a, "-"), "=")
		if name != "-server" && name != "server" || !strings.HasPrefix(a, "-") {
			continue
		}
		if !has && i+1 < len(c.args) {
			value = c.args[i+1]
		}
		server = value
	}
	if server == "" {
		file, err := c.configPath()
		if err != nil {
			return ""
		}
		cfg, err := loadConfig(file)
		if err != nil {
			return ""
		}
		server = cfg.Server
	}
	st := c.loadSelfState()
	if server == "" || st.Server != serverKey(server) || !release.ValidVersion(st.Version) {
		return ""
	}
	return st.Version
}

// sayWhoIsOlder adds to an error about something one side doesn't know which
// side is older, and where to read what changed.
func (c *CLI) sayWhoIsOlder(err error) error {
	var unknown unknownCommand
	var sub unknownSubcommand
	if errors.As(err, new(flagFirst)) {
		return err // a wrong command line, which no version explains
	}
	route, command := errors.Is(err, errUnknownRoute), errors.As(err, &unknown) || errors.As(err, &sub)
	if !route && !command && exitFor(err) != exitUsage {
		return err
	}
	running, server := c.version(), ""
	if route {
		// It just answered, so asking costs little, and it may have been
		// upgraded since the last command.
		server = c.askVersion(context.Background())
	}
	if server == "" {
		server = c.lastVersion()
	}
	known := server != "" && release.ValidVersion(running)
	older := 0
	if known {
		older = semver.Compare(running, server)
	}
	const changes = "sheerglass docs changes"
	switch {
	case known && older < 0 && !route:
		return fmt.Errorf("%w. This may be why: this sheerglass (%s) is older than the server (%s). What changed: %s --since %s", err, running, server, changes, running)
	case !route && !command:
		return err // a wrong command line like any other
	case route && known && older > 0:
		return fmt.Errorf("%w: it is older (%s) than this sheerglass (%s). What changed: %s", err, server, running, changes)
	case route && known:
		return fmt.Errorf("%w. It is not older (%s) than this sheerglass (%s): the command may work only on the server's private address, or be gone. What changed: %s", err, server, running, changes)
	case route:
		return fmt.Errorf("%w: it is older than this sheerglass (%s), or the command works only on its private address. %s says which is older", err, running, changes)
	case known:
		return fmt.Errorf("%w. This sheerglass (%s) is not older than the server (%s), so it is gone or never was. What changed: %s", err, running, server, changes)
	}
	return fmt.Errorf("%w. If a guide names it, this sheerglass (%s) may be older or newer than the guide: %s", err, running, changes)
}
