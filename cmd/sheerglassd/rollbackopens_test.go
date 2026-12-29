package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// Before a rollback restores its database: a service a list closes now that
// it would open refuses it, named by app, service and domain; --accept-open
// lets it go on; nothing found says nothing; a database that can't be read
// refuses, saying why, unless --accept-open; a stop by hand during the look
// refuses whatever --accept-open says.
func TestRollbackRefusesToOpenWhatAListCloses(t *testing.T) {
	withDB := &upgrade.RollbackPlan{Server: true, Time: time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)}
	opening := []api.Opening{
		{Org: "acme", App: "shop", Service: "web", Domain: "shop.example.test", ThenOrg: "acme", ThenApp: "shop", ThenService: "web", ThenDomain: "shop.example.test"},
		{Org: "acme", App: "shop\x1b[2J", Service: "routes.metrics", Domain: "m.example.test", ThenOrg: "default", ThenApp: "galerie", ThenService: "routes.metrics", ThenDomain: "m.example.test"},
	}
	stopped := fmt.Errorf("the look: %w", upgrade.ErrRollbackStopped)
	unread := fmt.Errorf("the database the rollback puts back %w: decrypt: bad tag", upgrade.ErrRollbackUnread)
	for _, c := range []struct {
		name     string
		rp       *upgrade.RollbackPlan
		accept   bool
		opens    []api.Opening
		err      error
		refused  bool
		says     []string
		silent   bool
		noLookup bool
		stopped  bool
	}{
		{name: "a list added since", rp: withDB, opens: opening, refused: true,
			says: []string{"2 services that a list closes now",
				"  app \"shop\" of organisation \"acme\": service \"web\" on \"shop.example.test\"\n",
				"  app \"shop\\x1b[2J\" of organisation \"acme\": service \"routes.metrics\" on \"m.example.test\", " +
					"served after the rollback as app \"galerie\" of organisation \"default\", service \"routes.metrics\" on \"m.example.test\"\n"}},
		{name: "accept-open", rp: withDB, accept: true, opens: opening,
			says: []string{"service \"web\" on \"shop.example.test\"", "--accept-open: the rollback goes on"}},
		{name: "no list", rp: withDB, silent: true},
		{name: "unreadable", rp: withDB, err: unread, refused: true, says: []string{"can't be told", "decrypt: bad tag"}},
		{name: "unreadable, accept-open", rp: withDB, accept: true, err: unread, says: []string{"can't be told", "goes on all the same"}},
		{name: "stopped by hand, accept-open", rp: withDB, accept: true, err: stopped, refused: true, stopped: true, says: []string{"stopped", "Nothing was changed"}},
		{name: "no database put back", rp: &upgrade.RollbackPlan{Server: true}, opens: opening, silent: true, noLookup: true},
		{name: "agent only", rp: &upgrade.RollbackPlan{Agent: true, Time: withDB.Time}, opens: opening, silent: true, noLookup: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			looked := false
			err := rollbackOpensCheck(&out, c.rp, c.accept, func() ([]api.Opening, error) {
				looked = true
				return c.opens, c.err
			})
			if (err != nil) != c.refused {
				t.Errorf("err = %v, want refused %v", err, c.refused)
			}
			if c.refused && strings.Contains(err.Error(), "--accept-open") == c.stopped {
				t.Errorf("the refusal and --accept-open: %v", err)
			}
			if c.stopped && (!errors.Is(err, upgrade.ErrRollbackStopped) || strings.Contains(out.String(), "goes on")) {
				t.Errorf("a stop by hand: %v\n%s", err, out.String())
			}
			if c.err != nil && c.refused && !c.stopped && !errors.Is(err, upgrade.ErrRollbackUnread) && !strings.Contains(err.Error(), "bad tag") {
				t.Errorf("the refusal doesn't say why: %v", err)
			}
			if looked == c.noLookup {
				t.Errorf("looked = %v", looked)
			}
			for _, s := range c.says {
				if !strings.Contains(out.String(), s) {
					t.Errorf("output lacks %q:\n%s", s, out.String())
				}
			}
			if strings.Contains(out.String(), "\x1b") {
				t.Errorf("a control character reached the terminal:\n%q", out.String())
			}
			if c.silent && out.Len() != 0 {
				t.Errorf("said:\n%s", out.String())
			}
		})
	}
}
