//go:build unix

package upgrade

import (
	"context"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Root reads from the server's folder only what can't stop or fill it: a FIFO
// or a huge file in place of the master key or the database is refused at
// once, with a plain reason, and nothing stops.
func TestRootReadsNoFIFOAndNoHugeFile(t *testing.T) {
	for name, c := range map[string]struct {
		path func(b *box) string
		make func(t *testing.T, p string)
		want string
	}{
		"a FIFO as the key":      {func(b *box) string { return b.paths.MasterKey }, mkfifo, "not a regular file"},
		"a huge key":             {func(b *box) string { return b.paths.MasterKey }, huge, "has 1073741824 bytes"},
		"a FIFO as the database": {func(b *box) string { return b.paths.StateDB }, mkfifo, "not a regular file"},
	} {
		t.Run(name, func(t *testing.T) {
			b := oldBox(t)
			p := c.path(b)
			must(t, os.Remove(p))
			c.make(t, p)
			done := make(chan error, 1)
			go func() { done <- b.upgrader(true, false).Run(context.Background()) }()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "nothing was changed") {
					t.Errorf("err = %v", err)
				}
			case <-time.After(time.Minute):
				t.Fatal("it waits")
			}
			for _, call := range b.sd.calls {
				if strings.HasPrefix(call, "stop") || strings.HasPrefix(call, "restart") {
					t.Errorf("%s was called", call)
				}
			}
		})
	}
	b := oldBox(t)
	must(t, os.Remove(b.paths.MasterKey))
	mkfifo(t, b.paths.MasterKey)
	if _, err := LoadMasterKey(b.paths.MasterKey); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("err = %v", err)
	}
}

func mkfifo(t *testing.T, p string) { must(t, syscall.Mkfifo(p, 0o600)) }

func huge(t *testing.T, p string) {
	f, err := os.Create(p)
	must(t, err)
	must(t, f.Truncate(1<<30))
	must(t, f.Close())
}
