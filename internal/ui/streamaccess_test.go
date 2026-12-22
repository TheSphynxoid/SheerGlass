package ui

import (
	"context"
	"go/ast"
	"net/url"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/astcheck"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// A stream ends once the access it was opened with ends, also when its
// session was switched to another organisation meanwhile: a member removed
// from the organisation the stream reads gets nothing more from it.
func TestStreamsRecheckTheirAccess(t *testing.T) {
	f := newUIFixtureUI(t, nil, func(o *Options) { o.StreamEvery = 20 * time.Millisecond })
	ctx := context.Background()
	dee := f.account(t, "dee", api.RoleDeployer)
	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := allApps(f.st, acme.ID).SetMember(ctx, dee.ID, string(api.RoleViewer), ""); err != nil {
		t.Fatal(err)
	}
	f.signInAs(t, dee)
	o, err := f.st.Org(ctx, fixtureOrg)
	if err != nil {
		t.Fatal(err)
	}
	if res := f.post(t, "/org/switch", url.Values{"org": {o.Slug}}); res.StatusCode != 303 {
		t.Fatalf("switch to %s = %d", o.Slug, res.StatusCode)
	}
	done := make(chan bool, 1)
	opened := make(chan struct{})
	go func() {
		ended, err := streamEnded(f, testwait.Ceiling, opened)
		done <- ended && err == nil
	}()
	<-opened
	if res := f.post(t, "/org/switch", url.Values{"org": {"acme"}}); res.StatusCode != 303 {
		t.Fatalf("switch to acme = %d", res.StatusCode)
	}
	if _, err := f.svc.RemoveMember(ctx, api.OwnerActor(fixtureOrg, api.SourceCLI), dee.Name); err != nil {
		t.Fatal(err)
	}
	select {
	case ended := <-done:
		if !ended {
			t.Errorf("the stream of the organisation dee was removed from was still open %s later", testwait.Ceiling)
		}
	case <-time.After(3 * testwait.Ceiling):
		t.Fatal("no result")
	}
}

// Every stream checks its access with stillAllowed: no handler but the
// admission and stillAllowed itself looks only at whether the session is valid.
func TestStreamsCheckOnlyThroughStillAllowed(t *testing.T) {
	files, err := astcheck.ParseDir(".")
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"stillAllowed": true, "wrap": true, "SignedIn": true}
	for _, file := range files {
		for _, d := range file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || allowed[fd.Name.Name] {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Valid" {
					if x, ok := sel.X.(*ast.SelectorExpr); ok && x.Sel.Name == "sessions" {
						t.Errorf("%s checks a session with sessions.Valid: a stream rechecks its access with u.stillAllowed", fd.Name.Name)
					}
				}
				return true
			})
		}
	}
}

// A stream reads as the actor stillAllowed found last, never one it kept
// from when it opened: a function that rechecks its access keeps no actor
// of its own (q.actor or u.actor(q) in a variable).
func TestStreamsReadAsTheActorOfNow(t *testing.T) {
	files, err := astcheck.ParseDir(".")
	if err != nil {
		t.Fatal(err)
	}
	isActor := func(e ast.Expr) bool {
		if c, ok := e.(*ast.CallExpr); ok {
			e = c.Fun
		}
		sel, ok := e.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "actor"
	}
	for _, file := range files {
		for _, d := range file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Name.Name == "stillAllowed" {
				continue
			}
			rechecks := false
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "stillAllowed" {
					rechecks = true
				}
				return true
			})
			if !rechecks {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch s := n.(type) {
				case *ast.AssignStmt:
					for _, r := range s.Rhs {
						if isActor(r) {
							t.Errorf("%s keeps an actor in a variable: it rechecks its access, so it reads as u.actor(q) of now", fd.Name.Name)
						}
					}
				case *ast.ValueSpec:
					for _, r := range s.Values {
						if isActor(r) {
							t.Errorf("%s keeps an actor in a variable: it rechecks its access, so it reads as u.actor(q) of now", fd.Name.Name)
						}
					}
				}
				return true
			})
		}
	}
}
