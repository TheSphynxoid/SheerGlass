package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nicholas-fedor/shoutrrr/pkg/services/chat/discord"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/chat/googlechat"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/chat/lark"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/chat/matrix"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/chat/mattermost"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/chat/rocketchat"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/chat/signal"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/chat/slack"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/chat/teams"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/chat/telegram"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/chat/wecom"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/chat/zulip"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/incident/opsgenie"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/incident/pagerduty"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/push/bark"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/push/gotify"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/push/ifttt"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/push/join"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/push/ntfy"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/push/pushbullet"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/push/pushover"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/push/signalgrid"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/sms/twilio"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/specialized/generic"
	"github.com/nicholas-fedor/shoutrrr/pkg/services/specialized/notifiarr"
	"github.com/nicholas-fedor/shoutrrr/pkg/types"
)

// shoutrrrService is a Shoutrrr service whose every HTTP request goes
// through the client it is given: the only kind SheerGlass offers.
type shoutrrrService interface {
	types.Service
	types.HTTPClientSetter
}

// shoutrrrServices are the Shoutrrr services offered, by URL scheme: every
// one the fork (v0.18.0) supports that accepts an injected HTTP client.
// Left out: smtp (SheerGlass's own mail is used), logger (it writes to
// the server's log), mqtt (it dials TCP itself, past the egress check)
// and hangouts (googlechat's old name).
var shoutrrrServices = map[string]func() shoutrrrService{
	"bark":       func() shoutrrrService { return &bark.Service{} },
	"discord":    func() shoutrrrService { return &discord.Service{} },
	"generic":    func() shoutrrrService { return &generic.Service{} },
	"googlechat": func() shoutrrrService { return &googlechat.Service{} },
	"gotify":     func() shoutrrrService { return &gotify.Service{} },
	"ifttt":      func() shoutrrrService { return &ifttt.Service{} },
	"join":       func() shoutrrrService { return &join.Service{} },
	"lark":       func() shoutrrrService { return &lark.Service{} },
	"matrix":     func() shoutrrrService { return &matrix.Service{} },
	"mattermost": func() shoutrrrService { return &mattermost.Service{} },
	"notifiarr":  func() shoutrrrService { return &notifiarr.Service{} },
	"ntfy":       func() shoutrrrService { return &ntfy.Service{} },
	"opsgenie":   func() shoutrrrService { return &opsgenie.Service{} },
	"pagerduty":  func() shoutrrrService { return &pagerduty.Service{} },
	"pushbullet": func() shoutrrrService { return &pushbullet.Service{} },
	"pushover":   func() shoutrrrService { return &pushover.Service{} },
	"rocketchat": func() shoutrrrService { return &rocketchat.Service{} },
	"signal":     func() shoutrrrService { return &signal.Service{} },
	"signalgrid": func() shoutrrrService { return &signalgrid.Service{} },
	"slack":      func() shoutrrrService { return &slack.Service{} },
	"teams":      func() shoutrrrService { return &teams.Service{} },
	"telegram":   func() shoutrrrService { return &telegram.Service{} },
	"twilio":     func() shoutrrrService { return &twilio.Service{} },
	"wecom":      func() shoutrrrService { return &wecom.Service{} },
	"zulip":      func() shoutrrrService { return &zulip.Service{} },
}

// ChannelServices are the services a channel may use: the Shoutrrr ones
// offered, then "webhook" (SheerGlass's signed webhook).
var ChannelServices = func() []string {
	s := make([]string, 0, len(shoutrrrServices)+1)
	for k := range shoutrrrServices {
		s = append(s, k)
	}
	slices.Sort(s)
	return append(s, KindWebhook)
}()

// hostServices are the services whose URL's host is the server they send
// to (a self-hosted one, possibly private, or the provider's API host the
// person chose): it is checked at save and shown in the channel's
// display. teams names its server in its host= query (targetHost). Every
// other service sends to its provider's fixed host, and its URL's host
// part is often a token.
var hostServices = map[string]bool{
	"bark": true, "generic": true, "googlechat": true, "gotify": true, "lark": true, "matrix": true,
	"mattermost": true, "ntfy": true, "opsgenie": true, "pagerduty": true, "rocketchat": true,
	"signal": true, "zulip": true,
}

// targetHost is the host service's URL u sends to when the URL names it,
// or "" when the service sends to its provider's fixed host (or its
// default, for an empty host).
func targetHost(service string, u *url.URL) string {
	if hostServices[service] {
		return u.Hostname()
	}
	if service == "teams" {
		h := u.Query().Get("host")
		if w, err := url.Parse(h); err == nil && w.Hostname() != "" {
			return w.Hostname()
		}
		if w, err := url.Parse("https://" + h); err == nil {
			return w.Hostname()
		}
	}
	return ""
}

// Fixed refusals of a Shoutrrr URL; none names a part of it.
var (
	errShoutrrrParse   = errors.New("the channel URL does not parse")
	errShoutrrrService = errors.New("the channel URL's service is not one SheerGlass offers; the services are " +
		strings.Join(ChannelServices, ", "))
)

func errShoutrrrInvalid(service string) error {
	return fmt.Errorf("the %s URL is not valid: see the %s URL format in the Shoutrrr documentation", service, service)
}

// discard is the logger services are given: they may log URLs.
var discard = log.New(io.Discard, "", 0)

// parseShoutrrr parses a channel URL: its service (the scheme before any
// "+", as Shoutrrr's router reads it), a new service of that kind, and
// the URL the service is initialised with (a custom URL converted).
func parseShoutrrr(raw string) (string, shoutrrrService, *url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return "", nil, nil, errShoutrrrParse
	}
	scheme := strings.ToLower(u.Scheme)
	if i := strings.IndexByte(scheme, '+'); i >= 0 {
		scheme = scheme[:i]
	}
	mk, ok := shoutrrrServices[scheme]
	if !ok {
		return "", nil, nil, errShoutrrrService
	}
	svc := mk()
	if strings.ToLower(u.Scheme) != scheme {
		cs, ok := any(svc).(types.CustomURLService)
		if !ok {
			return "", nil, nil, errShoutrrrInvalid(scheme)
		}
		if u, err = cs.GetServiceURLFromCustom(u); err != nil {
			return "", nil, nil, errShoutrrrInvalid(scheme)
		}
	}
	return scheme, svc, u, nil
}

// refuseAll is a transport that sends nothing: a service given it while
// its URL is checked cannot reach the network.
type refuseAll struct{}

func (refuseAll) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("notify: no request while a channel is checked")
}

// Describe is the display of a channel whose URL is rawURL ("<service>"
// or "<service> · <host>"), as ValidateTarget gives it, without checking
// that the host may be reached or looking it up. An http or https URL is a
// webhook's. Its error is fixed text.
func Describe(rawURL string) (string, error) {
	if u, err := url.Parse(rawURL); err == nil && (strings.EqualFold(u.Scheme, "https") || strings.EqualFold(u.Scheme, "http")) {
		if u.Hostname() == "" || u.Opaque != "" {
			return "", errWebhookURL
		}
		return display(KindWebhook, u.Hostname()), nil
	}
	service, _, u, err := parseShoutrrr(rawURL)
	if err != nil {
		return "", err
	}
	return display(service, targetHost(service, u)), nil
}

// display is how a channel of service sending to host is shown: the host
// ("" for a service that names none) with control characters taken out.
func display(service, host string) string {
	if host == "" {
		return service
	}
	return service + " · " + oneLine(strings.ToLower(host))
}

// ValidateTarget checks a channel's target as it is saved, and returns its
// service and display ("<service>" or "<service> · <host>"). A Shoutrrr
// URL must parse as one of the services offered; a service that names its
// server has the host checked against the egress rules. A webhook URL
// must be https (http only to an allowed host), and its host is checked.
// Every error is fixed text (or the egress's refusal, which names the
// host only), never a part of the URL.
func ValidateTarget(ctx context.Context, e Egress, t Target) (service, shown string, err error) {
	switch t.Kind {
	case KindWebhook:
		u, err := webhookURL(e, t.URL)
		if err != nil {
			return "", "", err
		}
		if err := checkHost(ctx, e, u.Hostname()); err != nil {
			return "", "", err
		}
		return KindWebhook, display(KindWebhook, u.Hostname()), nil
	case KindShoutrrr:
	default:
		return "", "", errors.New("a channel's kind is shoutrrr or webhook")
	}
	service, svc, u, err := parseShoutrrr(t.URL)
	if err != nil {
		return "", "", err
	}
	if service == "matrix" {
		// Matrix signs in while it is initialised: its URL is checked
		// for a host and a password or token only.
		if u.Hostname() == "" {
			return "", "", errShoutrrrInvalid(service)
		}
		if p, _ := u.User.Password(); u.User == nil || p == "" {
			return "", "", errShoutrrrInvalid(service)
		}
	} else {
		none := &http.Client{Transport: refuseAll{}}
		svc.SetHTTPClient(none)
		if err := svc.Initialize(u, discard); err != nil {
			return "", "", errShoutrrrInvalid(service)
		}
	}
	h := targetHost(service, u)
	if h != "" {
		if err := checkHost(ctx, e, h); err != nil {
			return "", "", err
		}
	}
	return service, display(service, h), nil
}

// checkHost runs the egress check on host: its refusal as it is (it names
// the host and the setting), a failed lookup as fixed text.
func checkHost(ctx context.Context, e Egress, host string) error {
	err := e.CheckHost(ctx, host)
	if err == nil || errors.Is(err, ErrBlocked) {
		return err
	}
	return fmt.Errorf("host %s could not be looked up", strings.ToLower(host))
}

// recorder is the transport a Shoutrrr service sends through: the
// egress's, noting the last answer (its status line and the head of a
// failed one's body) or the last connection error, which Shoutrrr's own
// errors do not carry in a form to classify.
type recorder struct {
	rt http.RoundTripper
	// ctx is the delivery's context: every request ends with it too (the
	// fork's services send with context.Background).
	ctx context.Context

	mu     sync.Mutex
	status int
	line   string
	head   []byte
	err    error
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	done := func() {}
	if r.ctx != nil {
		if err := r.ctx.Err(); err != nil {
			// The delivery's time is up: a service that tries again gets no
			// further, and what was answered before stands.
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.status == 0 && r.err == nil {
				r.err = err
			}
			return nil, err
		}
		// The request ends with the delivery's context too.
		ctx, cancel := context.WithCancel(req.Context())
		stop := context.AfterFunc(r.ctx, cancel)
		done = func() { stop(); cancel() }
		req = req.WithContext(ctx)
	}
	resp, err := r.rt.RoundTrip(req)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		done()
		r.err, r.status, r.line, r.head = err, 0, "", nil
		return nil, err
	}
	r.err, r.status, r.line, r.head = nil, resp.StatusCode, resp.Status, nil
	// Whatever the service reads of an answer ends at answerMax: most read
	// it whole, into memory.
	var body io.Reader = io.LimitReader(resp.Body, answerMax)
	if resp.StatusCode >= 300 {
		head, _ := io.ReadAll(io.LimitReader(body, readMax))
		r.head = head
		body = io.MultiReader(bytes.NewReader(head), body)
	}
	resp.Body = &endBody{Reader: body, c: resp.Body, done: done}
	return resp, nil
}

// endBody is an answer's body that ends its request's context when it is
// closed.
type endBody struct {
	io.Reader
	c    io.Closer
	once sync.Once
	done func()
}

func (b *endBody) Close() error {
	err := b.c.Close()
	b.once.Do(b.done)
	return err
}

// shoutrrrMessage is m as one message of service: the subject (the title
// after the organisation), the body, and the link. The subject and the body
// may quote what a tool or a person wrote, so neither can mention anyone or
// hold a link that works (inert); the link is SheerGlass's own.
func shoutrrrMessage(service string, m Message) string {
	gap := zeroWidth
	if service == "twilio" {
		// In an SMS one character outside the plain set more than halves
		// what a message holds.
		gap = " "
	}
	out := []string{inert(m.Subject, gap)}
	if m.Body != "" {
		out = append(out, inert(m.Body, gap))
	}
	if m.Link != "" {
		out = append(out, m.Link)
	}
	return strings.Join(out, "\n\n")
}

// zeroWidth is a space no reader sees, and no chat service reads past.
const zeroWidth = "\u200b"

var (
	mentionSign = regexp.MustCompile(`@(\S)`)
	linkScheme  = regexp.MustCompile(`:(//)`)
	hostDot     = regexp.MustCompile(`\.(\pL)`)
	markdownEnd = regexp.MustCompile(`\]([(\[])`)
	angleOpen   = regexp.MustCompile(`<([\pL!@#/?])`)
)

// inert is s with nothing in it that a chat service acts on: gap splits a
// mention (@everyone), a link's scheme, the dots of a bare host name and a
// Markdown link, and the angle bracket that opens a tag, a mention or a link
// (<!channel>, <users/all>, <at ...>, <https://...|text>) is another
// character. The text reads the same.
func inert(s, gap string) string {
	s = angleOpen.ReplaceAllString(s, "\u2039$1")
	s = mentionSign.ReplaceAllString(s, "@"+gap+"$1")
	s = linkScheme.ReplaceAllString(s, ":"+gap+"$1")
	s = hostDot.ReplaceAllString(s, "."+gap+"$1")
	return markdownEnd.ReplaceAllString(s, "]"+gap+"$1")
}

// ctxSleeper waits as Discord's sender asks (a 429's Retry-After), but never
// past the delivery's time.
type ctxSleeper struct{ ctx context.Context }

func (s ctxSleeper) Sleep(d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-s.ctx.Done():
	case <-t.C:
	}
}

// sendShoutrrr sends m through the Shoutrrr service t.URL names, with an
// HTTP client that dials only through the egress and follows no redirect.
// The client is given before the service is initialised (Matrix signs in
// then) and again after (some services make their own client there).
// Timeout bounds the delivery: the fork's services take no context, so
// the delivery's is given to each request they make.
func (s *Senders) sendShoutrrr(ctx context.Context, t Target, m Message) Outcome {
	service, svc, u, err := parseShoutrrr(t.URL)
	if err != nil {
		return Outcome{Class: FailConfig, Detail: err.Error()}
	}
	secrets := append(urlSecrets(t.URL, !hostServices[service]), t.Secret)
	ctx, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()
	client := s.httpClient()
	defer client.CloseIdleConnections()
	rec := &recorder{rt: client.Transport, ctx: ctx}
	client.Transport = rec
	svc.SetHTTPClient(client)
	if err := svc.Initialize(u, discard); err != nil {
		if o, ok := rec.outcome(secrets); ok {
			return o
		}
		return Outcome{Class: FailConfig, Detail: errShoutrrrInvalid(service).Error()}
	}
	svc.SetHTTPClient(client)
	if d, ok := svc.(*discord.Service); ok {
		d.Sleeper = ctxSleeper{ctx} // set by Initialize: the only service that waits
	}
	if err := svc.Send(shoutrrrMessage(service, m), &types.Params{}); err != nil {
		if o, ok := rec.outcome(secrets); ok {
			return o
		}
		// The service refused before any request, or after a 2xx (an
		// answer such as Slack's "ok": false): retried.
		return Outcome{Class: FailTransient, Detail: scrub(service+": "+err.Error(), secrets...)}
	}
	if o, ok := rec.outcome(secrets); ok {
		// A 3xx not followed: the service took it for success, but
		// nothing was delivered.
		return o
	}
	return Outcome{OK: true, Status: rec.statusCode()}
}

func (r *recorder) statusCode() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status
}

// outcome is the failure the last request recorded: a connection error,
// or an answer of 300 or more. ok is false when there is none.
func (r *recorder) outcome(secrets []string) (Outcome, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.err != nil:
		return connFailure(r.err), true
	case r.status >= 300:
		return Outcome{Class: classifyStatus(r.status), Status: r.status,
			Detail: scrub(httpDetail(r.line, trimPartial(r.head, secrets)), secrets...)}, true
	}
	return Outcome{}, false
}
