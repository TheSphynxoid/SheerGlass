package ui

import (
	"context"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// An app's Runs section: its jobs (from the latest spec) with a Run now
// action each, the run history, and one run's record with its output. There
// is no free-form command box: a run is a job of the spec file (the CLI's
// `run` takes any command). The output is streamed as escaped text.

const secRuns = pages.SecRuns

// runsListed is how many runs the section lists.
const runsListed = 50

// runBadge is run state as a badge. The states are the strings of RunInfo.State
// (the UI does not import the store).
func runBadge(state string) (components.BadgeKind, string) {
	switch state {
	case "queued":
		return components.StatusQueued.Badge()
	case "running":
		return components.StatusInProgress.Badge()
	case "succeeded":
		return components.StatusDone.Badge()
	case "failed":
		return components.StatusFailed.Badge()
	case "timed_out":
		return components.StatusTimedOut.Badge()
	case "stopped":
		return components.StatusStopped.Badge()
	case "skipped":
		return components.StatusSkipped.Badge()
	}
	return components.StatusUnknown.Badge()
}

func runRow(app string, r api.RunInfo) pages.RunRow {
	row := pages.RunRow{ID: r.ID, Href: pages.SectionPath(app, secRuns) + "/" + url.PathEscape(r.ID), Job: r.Job,
		Trigger: r.Trigger, Actor: r.Actor, Service: r.Service, Error: r.Error, Started: "—", Took: "—", Exit: "—",
		Running: r.State == "queued" || r.State == "running"}
	row.Kind, row.Word = runBadge(r.State)
	if r.StartedAt != nil {
		row.Started = when(*r.StartedAt)
		if r.FinishedAt != nil {
			row.Took = r.FinishedAt.Sub(*r.StartedAt).Round(time.Second).String()
		}
	} else if r.CreatedAt != nil {
		row.Started = when(*r.CreatedAt)
	}
	if r.ExitCode != nil {
		row.Exit = strconv.Itoa(*r.ExitCode)
	}
	return row
}

// runsProps fills the Runs section of p: the jobs of the app's spec with
// their last runs, and the history.
func (u *UI) runsProps(r *http.Request, q *request, p *pages.AppProps, d api.AppDetail) error {
	runs, err := u.svc.Runs(r.Context(), q.actor, p.Name, "")
	if err != nil {
		return err
	}
	for _, j := range d.Jobs {
		row := pages.JobRow{Name: j.Name, Service: j.Service, Command: strings.Join(j.Command, " "), Schedule: j.Schedule,
			Timezone: j.Timezone, Concurrency: j.Concurrency, Next: "—"}
		if j.Next != nil {
			row.Next = when(*j.Next)
		}
		for _, run := range runs {
			if run.Job == j.Name {
				rr := runRow(p.Name, run)
				row.LastWord, row.LastKind, row.LastHref, row.LastAt = rr.Word, rr.Kind, rr.Href, rr.Started
				break
			}
		}
		p.Jobs = append(p.Jobs, row)
	}
	for _, run := range runs[:min(len(runs), runsListed)] {
		p.Runs = append(p.Runs, runRow(p.Name, run))
	}
	return nil
}

// appRunsPage is the section.
func (u *UI) appRunsPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.appSection(w, r, q, secRuns)
}

// runJob queues a run of one of the spec's jobs now, after the confirmation.
// A plain post lands on the new run's page; htmx gets the section's panel.
func (u *UI) runJob(w http.ResponseWriter, r *http.Request, q *request) {
	app, job := r.PathValue("app"), r.PathValue("job")
	if formValue(r, "confirm") == "" {
		u.appAnswer(w, r, q, app, answered{section: secRuns}, confirmRefusal("run "+job+" now"))
		return
	}
	info, err := u.svc.RunJob(r.Context(), u.actor(q), app, job)
	href := pages.SectionPath(app, secRuns) + "/" + url.PathEscape(info.ID)
	if err == nil && !isHTMX(r) {
		http.Redirect(w, r, href, http.StatusSeeOther)
		return
	}
	u.appAnswer(w, r, q, app, answered{section: secRuns, note: fmt.Sprintf("Run %s of %s queued.", info.ID, job),
		href: href, hrefText: "Follow the run"}, err)
}

// stopRun asks for a run to stop, after the confirmation. htmx gets the
// run's panel with a note; a plain post is sent back to the run's page,
// which also shows a refusal.
func (u *UI) stopRun(w http.ResponseWriter, r *http.Request, q *request) {
	app, id := r.PathValue("app"), r.PathValue("id")
	// Another app's run is not found here, so its id cannot be stopped
	// from this app's page.
	if _, ok := u.ownRun(w, r, q, app, id); !ok {
		return
	}
	var err error
	if formValue(r, "confirm") == "" {
		err = confirmRefusal("stop the run")
	} else {
		err = u.svc.StopRun(r.Context(), u.actor(q), id)
	}
	if err != nil {
		u.runRefused(w, r, q, app, id, err)
		return
	}
	if !isHTMX(r) {
		http.Redirect(w, r, pages.SectionPath(app, secRuns)+"/"+url.PathEscape(id), http.StatusSeeOther)
		return
	}
	p, perr := u.runProps(r, q, app, id)
	if perr != nil {
		log.Printf("sheerglassd: ui: %s %s: reading the run after the action: %v", r.Method, routeOf(r), perr)
		w.Header().Set("HX-Retarget", "#runs-notice")
		w.Header().Set("HX-Reswap", "innerHTML")
		render(w, r, http.StatusOK, pages.NoticeLine(pages.Notice{Section: secRuns, Message: "Run " + id + " is stopping. Reload the page to see it."}))
		return
	}
	p.Notice = &pages.Notice{Section: secRuns, Message: fmt.Sprintf("Run %s is stopping.", id)}
	render(w, r, http.StatusOK, pages.RunPanel(p))
}

// runRefused answers a refused action on a run: the notice (htmx) or the
// run's page with the banner.
func (u *UI) runRefused(w http.ResponseWriter, r *http.Request, q *request, app, id string, err error) {
	code, _ := api.ErrorStatus(err)
	n := appNotice(secRuns, err)
	if code == http.StatusInternalServerError {
		log.Printf("sheerglassd: ui: %s %s: %v", r.Method, routeOf(r), err)
	}
	if isHTMX(r) {
		w.Header().Set("HX-Retarget", "#runs-notice")
		w.Header().Set("HX-Reswap", "innerHTML")
		render(w, r, code, pages.NoticeLine(n))
		return
	}
	p, perr := u.runProps(r, q, app, id)
	if perr != nil {
		appFailed(w, perr)
		return
	}
	p.Notice = &n
	render(w, r, code, pages.App(p))
}

// ownRun is run id of app, answering 404 (and reporting false) for an
// unknown run or another app's.
func (u *UI) ownRun(w http.ResponseWriter, r *http.Request, q *request, app, id string) (api.RunInfo, bool) {
	info, err := u.svc.RunInfo(r.Context(), q.actor, id)
	if err == nil && info.App != app {
		err = &api.ServiceError{Kind: api.KindNotFound, Message: "no such run"}
	}
	if err != nil {
		appFailed(w, err)
		return api.RunInfo{}, false
	}
	return info, true
}

// completeUTF8 is how many leading bytes of b end on a whole character: an
// incomplete one at the end waits for its rest.
func completeUTF8(b []byte) int {
	for i := 1; i <= min(len(b), utf8.UTFMax-1); i++ {
		c := b[len(b)-i]
		if c < utf8.RuneSelf {
			return len(b)
		}
		if utf8.RuneStart(c) {
			if !utf8.FullRune(b[len(b)-i:]) {
				return len(b) - i
			}
			return len(b)
		}
	}
	return len(b)
}

// runProps is the Runs section showing run id of app: its record and the
// output kept so far. An unknown run, or another app's, is a not-found.
func (u *UI) runProps(r *http.Request, q *request, app, id string) (pages.AppProps, error) {
	info, err := u.svc.RunInfo(r.Context(), q.actor, id)
	if err == nil && info.App != app {
		err = &api.ServiceError{Kind: api.KindNotFound, Message: "no such run"}
	}
	if err != nil {
		return pages.AppProps{}, err
	}
	// Output the actor may not read (a database query's, or a run whose env
	// held secrets, without secrets.read) leaves the record, said so.
	hidden, proof := "", false
	out, err := u.svc.RunOutput(r.Context(), u.actor(q), id, 0, 0)
	if err != nil {
		if code, msg := api.ErrorStatus(err); code == http.StatusForbidden {
			proof = errors.Is(err, api.ErrProofNeeded)
			out, err, hidden = api.RunOutput{Done: true}, nil, msg
		}
	}
	if err != nil {
		return pages.AppProps{}, err
	}
	p, err := u.appProps(r, q, app, secRuns)
	if err != nil {
		return p, err
	}
	data := out.Data
	if !out.Done {
		data = data[:completeUTF8(data)]
	}
	v := &pages.RunView{RunRow: runRow(app, info), Command: strings.Join(info.Command, " "), Image: info.Image,
		EnvNames: info.EnvNames, SecretNames: info.SecretNames, Query: info.Query, QueryFingerprint: info.QueryFingerprint, QueryNeeds: info.QueryNeeds, Hidden: hidden, ProofNeeded: proof,
		Output: strings.ToValidUTF8(string(data), "\uFFFD"), Offset: out.Start + int64(len(data)), Live: !out.Done}
	if out.Start > 0 {
		v.Output = "[earlier output was not kept]\n" + v.Output
	}
	v.OutputURL = pages.SectionPath(app, secRuns) + "/" + url.PathEscape(id) + "/output?from=" + strconv.FormatInt(v.Offset, 10)
	p.Run = v
	p.Layout.Title = app + " · Run " + id
	return p, nil
}

// appRunPage shows one run.
func (u *UI) appRunPage(w http.ResponseWriter, r *http.Request, q *request) {
	p, err := u.runProps(r, q, r.PathValue("app"), r.PathValue("id"))
	if err != nil {
		appFailed(w, err)
		return
	}
	render(w, r, http.StatusOK, pages.App(p))
}

// runOutput follows a run's output from ?from= (default 0): one `chunk`
// event per piece, each the text HTML-escaped, then `ended` when the run is
// over. The stream ends with the client, the session or the server. Run
// output is the command's own: it is read through RunOutput, which only the
// owner may do.
func (u *UI) runOutput(w http.ResponseWriter, r *http.Request, q *request) {
	app, id := r.PathValue("app"), r.PathValue("id")
	if _, ok := w.(http.Flusher); !ok {
		http.Error(w, "streaming is not supported", http.StatusInternalServerError)
		return
	}
	from := int64(0)
	if v := r.URL.Query().Get("from"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			http.Error(w, "from must be a byte offset", http.StatusBadRequest)
			return
		}
		from = n
	}
	// Last-Event-ID is the offset after the last chunk a reconnecting browser
	// saw: go on from there, repeating nothing.
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			from = max(from, n)
		}
	}
	if _, ok := u.ownRun(w, r, q, app, id); !ok {
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	if u.shutdown != nil {
		go func() {
			select {
			case <-u.shutdown:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	// Read as the actor of now: stillAllowed below refreshes it.
	out, err := u.svc.RunOutput(ctx, u.actor(q), id, from, 0)
	if err != nil {
		serviceRefusal(w, err)
		return
	}
	s, ok := newSSE(w, r)
	if !ok {
		return
	}
	wait := min(u.heartbeat, 20*time.Second)
	var pending []byte // an incomplete character at the end of what was read
	for {
		buf := append(pending, out.Data...)
		n := len(buf)
		if !out.Done {
			n = completeUTF8(buf)
		}
		pending = append([]byte(nil), buf[n:]...)
		var text string
		if out.Start > from {
			text = "[earlier output was not kept]\n"
		}
		text += strings.ToValidUTF8(string(buf[:n]), "\uFFFD")
		from = out.Start + int64(len(out.Data))
		// The id is the offset after the text sent: held-back bytes of an
		// incomplete character are not counted, so a resume repeats none.
		sent := from - int64(len(pending))
		if text != "" && s.eventID("chunk", strconv.FormatInt(sent, 10), "<span>"+html.EscapeString(text)+"</span>") != nil {
			return
		}
		if out.Done {
			s.event("ended", "")
			return
		}
		for {
			if !u.stillAllowed(ctx, q) {
				return
			}
			out, err = u.svc.RunOutput(ctx, u.actor(q), id, from, wait)
			if err != nil {
				if ctx.Err() == nil {
					log.Printf("sheerglassd: ui: run output of %s: %v", id, err)
				}
				return
			}
			if len(out.Data) > 0 || out.Done {
				break
			}
			if s.comment("keep-alive") != nil {
				return
			}
		}
	}
}
