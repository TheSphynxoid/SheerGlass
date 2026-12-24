//go:build unix

package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// A FIFO or a link where the heads file belongs never holds the witness up: it
// is set aside as a file that can't be read, and heads are kept afresh.
func TestHeadsFileFIFOOrLinkSetAside(t *testing.T) {
	for name, plant := range map[string]func(path string) error{
		"a FIFO": func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"a link": func(p string) error { return os.Symlink("/etc/hostname", p) },
	} {
		t.Run(name, func(t *testing.T) {
			a := newWitnessLog(t)
			a.add(t, "owner", 3)
			s := serveWitness(t, a)
			w := newWitnessAgent(t, s.srv.URL)
			path := filepath.Join(w.StateDir, HeadsFile)
			if err := plant(path); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- w.witnessRound(context.Background(), time.Now()) }()
			var err error
			testwait.For(t, "the round", func() bool {
				select {
				case err = <-done:
					return true
				default:
					return false
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(w.journal(), "ERROR: audit") || headOf(t, w.file(t)) == "" {
				t.Errorf("journal %s", w.journal())
			}
		})
	}
}
