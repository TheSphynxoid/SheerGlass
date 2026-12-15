package api

import (
	"bytes"
	"context"
	"io"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/redact"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// asAgent is a as an agent of its own person: the same access, reached
// through a grant.
func asAgent(a Actor) Actor {
	a.GrantID, a.ClientID, a.ClientName, a.Source = "g1", "c1", "Claude Code", SourceOAuth
	return a
}

// pastLogsOf reads galerie's past hour of logs as a, the node answering
// with body.
func pastLogsOf(t *testing.T, f *fixture, a Actor, body string) string {
	t.Helper()
	type res struct {
		out string
		err error
	}
	ch := make(chan res, 1)
	go func() {
		rc, err := f.srv.Service().Logs(context.Background(), a, "galerie", "", time.Hour, false)
		if err != nil {
			ch <- res{err: err}
			return
		}
		defer rc.Close()
		b, err := io.ReadAll(rc)
		ch <- res{string(b), err}
	}()
	r := nextLogs(t, f.node, f.nodeID)
	if err := <-answerAsync(f.node, f.nodeID, r.ID, strings.NewReader(body)); err != nil {
		t.Fatalf("answer: %v", err)
	}
	select {
	case got := <-ch:
		if got.err != nil {
			t.Fatal(got.err)
		}
		return got.out
	case <-time.After(10 * time.Second):
		t.Fatal("the logs read did not end")
		return ""
	}
}

// An agent reads an app's logs with the values the app gets from the
// vault redacted; its person reads them as they are.
func TestAgentLogsRedacted(t *testing.T) {
	f := deployedGalerie(t)
	ada := memberActor(t, f.st, org, "ada", RoleAdmin)
	line := "2026-12-15T10:00:00Z api using " + sessionSecret + "\n"
	if got := pastLogsOf(t, f, asAgent(ada), line); strings.Contains(got, sessionSecret) || !strings.Contains(got, "using "+redact.Marker) {
		t.Errorf("agent read %q", got)
	}
	if got := pastLogsOf(t, f, ada, line); !strings.Contains(got, "using "+sessionSecret) {
		t.Errorf("person read %q", got)
	}
}

// A value shorter than redact.MinLen is left in what an agent reads.
func TestShortValuesNotRedacted(t *testing.T) {
	f := deployedGalerie(t)
	if err := f.vault.Set(context.Background(), allApps(f.st, org), "galerie", "PIN", "1234567", "owner"); err != nil {
		t.Fatal(err)
	}
	ada := memberActor(t, f.st, org, "ada", RoleAdmin)
	got := pastLogsOf(t, f, asAgent(ada), "2026-12-15T10:00:00Z api pin 1234567\n")
	if !strings.Contains(got, "pin 1234567") {
		t.Errorf("agent read %q, want the short value kept", got)
	}
}

// A value that a resource gives the app (its database's generated
// password, kept in the vault under the app as the postgres driver keeps
// it: the test driver keeps none), not one listed in its secrets, is
// redacted as well.
func TestReceivedVaultValueRedacted(t *testing.T) {
	f := deployedGalerie(t)
	if err := f.vault.Set(context.Background(), allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "sheerglass"); err != nil {
		t.Fatal(err)
	}
	ada := memberActor(t, f.st, org, "ada", RoleAdmin)
	got := pastLogsOf(t, f, asAgent(ada), "2026-12-15T10:00:00Z db password "+dbPassword+"\n")
	if strings.Contains(got, dbPassword) {
		t.Errorf("agent read %q", got)
	}
}

// A value split across two writes of a followed stream is redacted.
func TestFollowRedactsAcrossChunks(t *testing.T) {
	f := deployedGalerie(t)
	ada := memberActor(t, f.st, org, "ada", RoleAdmin)
	rc, err := f.srv.Service().Logs(context.Background(), asAgent(ada), "galerie", "", time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rc.Close() })
	ch := followLines(rc)
	past, live := nodeReads(t, f.node, f.nodeID)
	pd := answerAsync(f.node, f.nodeID, past.ID, strings.NewReader(""))
	u := answerLiveTo(t, fakeFollower{f.node, f.nodeID, "box"}, live, LogFollowHello)
	half := len(sessionSecret) / 2
	at := lineAt(live.Since.Add(time.Second), "")
	u.write(t, at+"abc "+sessionSecret[:half])
	u.write(t, sessionSecret[half:]+" def\n")
	got := nextLine(t, ch)
	if strings.Contains(got, sessionSecret) || !strings.Contains(got, "abc "+redact.Marker+" def") {
		t.Errorf("agent's line %q", got)
	}
	if err := <-pd; err != nil {
		t.Errorf("past answer: %v", err)
	}
}

// An agent reads a run's output redacted, however it pages through it; a
// value split across two appends is redacted too.
func TestRunOutputRedactedForAgent(t *testing.T) {
	f := runnableGalerie(t)
	ctx := context.Background()
	info, err := f.owner.StartRun(ctx, "galerie", RunRequest{Service: "api", Command: []string{"env"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.node.NodeRuns(ctx, f.nodeID, 8); err != nil {
		t.Fatal(err)
	}
	if err := f.node.RunStarted(ctx, f.nodeID, info.ID); err != nil {
		t.Fatal(err)
	}
	first := "SESSION_SECRET=" + sessionSecret[:5]
	if _, err := f.node.AppendRunOutput(ctx, f.nodeID, info.ID, 0, []byte(first)); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	ada := memberActor(t, f.st, org, "ada", RoleAdmin)
	agent := asAgent(ada)
	var seen bytes.Buffer
	off := int64(0)
	poll := func() RunOutput {
		out, err := svc.RunOutput(ctx, agent, info.ID, off, 0)
		if err != nil {
			t.Fatal(err)
		}
		seen.Write(out.Data)
		off = max(off, out.Start+int64(len(out.Data)))
		if out.Next > 0 {
			off = out.Next
		}
		return out
	}
	poll()
	rest := sessionSecret[5:] + "\nEXTRA=" + runExtraSecret + "\n"
	if _, err := f.node.AppendRunOutput(ctx, f.nodeID, info.ID, int64(len(first)), []byte(rest)); err != nil {
		t.Fatal(err)
	}
	poll()
	// Every offset into the output, a value's middle included, reads
	// redacted.
	for from := int64(0); from < int64(len(first)+len(rest)); from++ {
		out, err := svc.RunOutput(ctx, agent, info.ID, from, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range []string{sessionSecret, runExtraSecret} {
			if containsPartOf(string(out.Data), v) {
				t.Fatalf("from %d: %q keeps part of a value", from, out.Data)
			}
		}
	}
	if err := f.node.FinishRun(ctx, f.nodeID, info.ID, RunFinish{State: store.RunSucceeded, ExitCode: new(int)}); err != nil {
		t.Fatal(err)
	}
	if out := poll(); !out.Done {
		t.Errorf("run not done: %+v", out)
	}
	if got := seen.String(); got != "SESSION_SECRET="+redact.Marker+"\nEXTRA="+redact.Marker+"\n" {
		t.Errorf("agent followed %q", got)
	}
	// The person reads it as it is.
	out, err := svc.RunOutput(ctx, ada, info.ID, 0, 0)
	if err != nil || !strings.Contains(string(out.Data), sessionSecret) {
		t.Errorf("person read %q, %v", out.Data, err)
	}
}

// containsPartOf reports whether s holds 6 or more bytes of v in a row.
func containsPartOf(s, v string) bool {
	for i := 0; i+6 <= len(v); i++ {
		if strings.Contains(s, v[i:i+6]) {
			return true
		}
	}
	return false
}

// An app's health probe output, as an agent reads it, is redacted.
func TestHealthLogRedactedForAgent(t *testing.T) {
	f := deployedGalerie(t)
	ctx := context.Background()
	reportHealthLog(t, f, "probe saw "+sessionSecret)
	ada := memberActor(t, f.st, org, "ada", RoleAdmin)
	svc := f.srv.Service()
	read := func(a Actor) string {
		d, err := svc.App(ctx, a, "galerie")
		if err != nil {
			t.Fatal(err)
		}
		var outs []string
		for _, c := range d.Containers {
			for _, p := range c.HealthLog {
				outs = append(outs, p.Output)
			}
		}
		if len(outs) == 0 {
			t.Fatalf("no health log in %+v", d.Containers)
		}
		return strings.Join(outs, "|")
	}
	if got := read(asAgent(ada)); strings.Contains(got, sessionSecret) || !strings.Contains(got, redact.Marker) {
		t.Errorf("agent read %q", got)
	}
	if got := read(ada); !strings.Contains(got, sessionSecret) {
		t.Errorf("person read %q", got)
	}
}

// Nothing an agent's redacted read does logs a value.
func TestRedactorNeverLogs(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	f := deployedGalerie(t)
	if err := f.vault.Set(context.Background(), allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "sheerglass"); err != nil {
		t.Fatal(err)
	}
	ada := memberActor(t, f.st, org, "ada", RoleAdmin)
	pastLogsOf(t, f, asAgent(ada), "2026-12-15T10:00:00Z api "+sessionSecret+" "+dbPassword+"\n")
	reportHealthLog(t, f, sessionSecret)
	if _, err := f.srv.Service().App(context.Background(), asAgent(ada), "galerie"); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{sessionSecret, dbPassword} {
		if strings.Contains(buf.String(), v) {
			t.Errorf("the log holds a value")
		}
	}
}

// reportHealthLog has the node report galerie's api with one health probe
// whose output is out.
func reportHealthLog(t *testing.T, f *fixture, out string) {
	t.Helper()
	ctx := context.Background()
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	rep := healthyGalerie(t, f, a.Generation)
	rep.Containers[0].HealthLog = []HealthProbe{{End: time.Now().UTC(), ExitCode: 1, Output: out}}
	if err := f.node.Report(ctx, f.nodeID, rep); err != nil {
		t.Fatal(err)
	}
}
