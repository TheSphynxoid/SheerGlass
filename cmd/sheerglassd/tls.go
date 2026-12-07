package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/config"
)

// tlsDirName is where EnsureServerCert keeps the certificate (state_dir/tls).
const tlsDirName = "tls"

// privateTLS is the wrapper Serve applies to the private listener: TLS and
// plain HTTP side by side, plain HTTP while listen.plain_http is on (read at
// each connection). A settings holder that fails to load before it has ever
// loaded counts as plain on (fail-open, at start only: once a snapshot has
// loaded, its last value is kept by the holder).
//
// The listener is always wrapped. When the certificate cannot be made or
// read, the ERROR is logged and TLS handshakes fail, but plain connections
// still follow listen.plain_http: a broken certificate never reopens
// plaintext the owner turned off, and with plain on, clients keep working
// while `sheerglassd tls rotate` (as the server's user) makes a new one,
// which is picked up without a restart.
func (s *server) privateTLS(logw io.Writer) []func(net.Listener) net.Listener {
	host, _, err := net.SplitHostPort(s.cfg.Listen)
	if err != nil {
		fmt.Fprintf(logw, "sheerglassd: ERROR: TLS is OFF on %s: %v\n", s.cfg.Listen, err)
		return nil
	}
	plain := func() bool {
		snap, err := s.holder.For(context.Background(), s.cfg.OrgDefault)
		return err != nil || snap.ListenPlainHTTP
	}
	wrap, pin, err := api.TLSWrap(s.cfg.StateDir, host, plain)
	if err != nil {
		fmt.Fprintf(logw, "sheerglassd: ERROR: no usable TLS certificate for %s, so TLS connections fail: %v\n"+
			"sheerglassd: ERROR: plain HTTP still follows listen.plain_http; fix %s (or run `sheerglassd tls rotate` as the server's user, `sudo -u sheerglass`); no restart is needed\n",
			s.cfg.Listen, err, filepath.Join(s.cfg.StateDir, tlsDirName))
	} else {
		fmt.Fprintf(logw, "sheerglassd: TLS on %s too; server key pin %s\n", s.cfg.Listen, pin)
	}
	return []func(net.Listener) net.Listener{wrap}
}

// runTLS is `sheerglassd tls fingerprint|rotate`.
func runTLS(args []string, out io.Writer) error {
	if len(args) < 1 {
		return errors.New("tls: fingerprint or rotate\n" + usage)
	}
	sub := args[0]
	fs := flag.NewFlagSet("tls "+sub, flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfig, "server config file")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("tls %s: unexpected argument %q", sub, fs.Arg(0))
	}
	cfg, err := config.LoadServer(*cfgPath)
	if err != nil {
		return err
	}
	if cfg.StateDir == "" {
		return errors.New("tls: state_dir is not set")
	}
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return fmt.Errorf("tls: listen %q: %w", cfg.Listen, err)
	}
	switch sub {
	case "fingerprint":
		_, pin, err := api.EnsureServerCert(cfg.StateDir, host)
		if err != nil {
			return err
		}
		fmt.Fprintln(out, pin)
		return nil
	case "rotate":
		var old string
		if _, p, err := api.EnsureServerCert(cfg.StateDir, host); err == nil {
			old = p
		} else if _, serr := os.Stat(filepath.Join(cfg.StateDir, tlsDirName)); serr == nil {
			old = "(unreadable)"
		}
		pin, err := api.RotateServerCert(cfg.StateDir, host)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "old pin: %s\nnew pin: %s\n\n"+
			"A running sheerglassd serves the new certificate from its next connection, once it can read\n"+
			"the files (run this as its user, `sudo -u sheerglass`; the server logs an ERROR if it cannot). Clients pinned to the old\n"+
			"pin refuse it. The order to follow: add the new pin to every node and CLI (keeping the old one) before\n"+
			"you rotate, then remove the old one. If you have rotated already, give them the new pin now:\n"+
			"  sheerglass login --pin NEW ...     and      server_pins in agent.yaml\n",
			old, pin)
		return nil
	default:
		return fmt.Errorf("tls: unknown subcommand %q (fingerprint or rotate)", sub)
	}
}
