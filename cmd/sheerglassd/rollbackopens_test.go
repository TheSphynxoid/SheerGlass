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
	stops := []api.Stopping{{Org: "acme", App: "office", Service: "routes.back", Domain: "back.example.test"}, {Org: "acme", App: "new\x1b[2J", Service: "web", Domain: "new.example.test"}}
	below := &upgrade.RollbackPlan{Server: true, Time: withDB.Time, From: "v0.20.6", To: "v0.21.0"}
	stopped := fmt.Errorf("the look: %w", upgrade.ErrRollbackStopped)
	unread := fmt.Errorf("the database the rollback puts back %w: decrypt: bad tag", upgrade.ErrRollbackUnread)
	for _, c := range []struct {
		name     string
		rp       *upgrade.RollbackPlan
		accept   bool
		opens    []api.Opening
		stops    []api.Stopping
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
		{name: "stops serving", rp: withDB, stops: stops,
			says: []string{"It stops serving 2 domains",
				"the database it puts back serves nothing on them",
				"  app \"office\" of organisation \"acme\": service \"routes.back\" on \"back.example.test\"\n",
				"  app \"new\\x1b[2J\" of organisation \"acme\": service \"web\" on \"new.example.test\"\n"}},
		{name: "stops serving, and opens", rp: withDB, stops: stops, opens: opening, refused: true,
			says: []string{"It stops serving 2 domains", "2 services that a list closes now"}},
		{name: "below v0.21.0", rp: below,
			says: []string{"Below v0.21.0 a box in direct mode no longer serves app domains itself"}},
		{name: "unreadable", rp: withDB, err: unread, refused: true, says: []string{"can't be told", "decrypt: bad tag"}},
		{name: "unreadable, accept-open", rp: withDB, accept: true, err: unread, says: []string{"can't be told", "goes on all the same"}},
		{name: "stopped by hand, accept-open", rp: withDB, accept: true, err: stopped, refused: true, stopped: true, says: []string{"stopped", "Nothing was changed"}},
		{name: "no database put back", rp: &upgrade.RollbackPlan{Server: true}, opens: opening, silent: true, noLookup: true},
		{name: "agent only", rp: &upgrade.RollbackPlan{Agent: true, Time: withDB.Time}, opens: opening, silent: true, noLookup: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			looked := false
			err := rollbackOpensCheck(&out, c.rp, c.accept, func() (api.RollbackLook, error) {
				looked = true
				return api.RollbackLook{Opens: c.opens, Stops: c.stops}, c.err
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
