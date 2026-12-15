package notify

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/redact"
)

// FailClass is how a failed delivery fails: by its configuration, which
// counts towards turning the channel off, or for now, which is retried.
type FailClass int

// Failure classes.
const (
	FailNone FailClass = iota
	// FailConfig: the channel's configuration is wrong (HTTP 401, 403 or
	// 404, a URL that does not parse, a private address, SMTP 550 or 553
	// on the sender). Three in a row turn the channel off.
	FailConfig
	// FailTransient: anything else (an outage, 5xx, 429, a timeout). It
	// is retried and never turns the channel off.
	FailTransient
)

func (c FailClass) String() string {
	switch c {
	case FailNone:
		return "none"
	case FailConfig:
		return "config"
	case FailTransient:
		return "transient"
	}
	return "unknown"
}

// Outcome is one delivery attempt's result. Status is the HTTP status (or
// the SMTP reply code) when there was one. Detail is the provider's answer,
// redacted of every part of the channel's URL and secret, at most
// detailMax bytes: it may be stored and shown.
type Outcome struct {
	OK     bool
	Class  FailClass
	Status int
	Detail string
}

// Target is where a channel delivers. Kind is "shoutrrr" (URL, a Shoutrrr
// service URL) or "webhook" (URL and Secret, which signs the body).
// Service is the channel's stored service name. Org is the organisation's
// slug, which the webhook's body names.
type Target struct {
	Kind, Service, URL, Secret string
	Org                        string
}

// The kinds of Target.
const (
	KindShoutrrr = "shoutrrr"
	KindWebhook  = "webhook"
)

// SMTP is a mail server to send through. TLS is starttls, tls or none
// (none never signs in).
type SMTP struct {
	Host                     string
	Port                     int
	Username, Password, From string
	TLS                      string
}

// DefaultTimeout bounds one delivery when Senders.Timeout is 0.
const DefaultTimeout = 15 * time.Second

// detailMax is the most an Outcome's Detail carries.
const detailMax = 300

// Senders sends notifications: through Shoutrrr, as signed webhooks, and
// by mail. Every connection goes through Egress. Clock stamps webhook
// signatures and mail (nil: the real clock); Timeout bounds one delivery
// (0: DefaultTimeout).
type Senders struct {
	Egress  Egress
	Clock   clock.Clock
	Timeout time.Duration

	// roots, when set (tests), are the CAs a mail server's certificate is
	// checked against instead of the system's.
	roots *x509.CertPool
	// tune, when set (tests), changes each HTTP transport before its use.
	tune func(*http.Transport)
}

// httpClient is the HTTP client of one delivery.
func (s *Senders) httpClient() *http.Client {
	c := s.Egress.HTTPClient(s.timeout())
	if s.tune != nil {
		s.tune(c.Transport.(*http.Transport))
	}
	return c
}

func (s *Senders) timeout() time.Duration {
	if s.Timeout > 0 {
		return s.Timeout
	}
	return DefaultTimeout
}

func (s *Senders) now() time.Time {
	if s.Clock != nil {
		return s.Clock.Now()
	}
	return time.Now()
}

// Send delivers e, as m, to the channel target t.
func (s *Senders) Send(ctx context.Context, t Target, e Event, m Message) Outcome {
	switch t.Kind {
	case KindWebhook:
		return s.sendWebhook(ctx, t, e)
	case KindShoutrrr:
		return s.sendShoutrrr(ctx, t, m)
	}
	return Outcome{Class: FailConfig, Detail: "the channel's kind is not one SheerGlass sends to"}
}

// classifyStatus is the class of a failed HTTP answer: 401, 403 and 404
// say the channel is wrong; any other (429, 5xx, a redirect not followed,
// another 4xx) is retried.
func classifyStatus(code int) FailClass {
	switch code {
	case 401, 403, 404:
		return FailConfig
	}
	return FailTransient
}

// connFailure is the outcome of a connection that failed before any
// answer: a refused private address is the channel's configuration; a
// timeout or another network error is retried. Its detail is fixed text
// (the blocked host aside), never the error's, which can quote the URL.
func connFailure(err error) Outcome {
	var b *BlockedError
	switch {
	case errors.As(err, &b):
		return Outcome{Class: FailConfig, Detail: b.Error()}
	case errors.Is(err, ErrBlocked):
		return Outcome{Class: FailConfig, Detail: "the host resolves to a private address"}
	case timeout(err):
		return Outcome{Class: FailTransient, Detail: "timed out"}
	}
	return Outcome{Class: FailTransient, Detail: "could not connect"}
}

func timeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) ||
		(errors.As(err, &ne) && ne.Timeout())
}

// minSecretPart is the shortest path segment or query value redacted on
// its own: shorter ones (a query flag such as "yes" or "1") are no secret,
// and redacting them would garble the detail. Userinfo is redacted
// whatever its length.
const minSecretPart = 4

// urlSecrets lists the parts of rawURL no output may carry: the URL, its
// userinfo, every path segment, query value and the fragment, escaped and
// unescaped, and, with host, its host (a token, in many Shoutrrr URLs).
func urlSecrets(rawURL string, host bool) []string {
	parts := []string{rawURL}
	u, err := url.Parse(rawURL)
	if err != nil {
		// Unparsable: every run of the text between separators.
		for _, f := range strings.FieldsFunc(rawURL, func(r rune) bool { return strings.ContainsRune(":/@?&=#", r) }) {
			parts = append(parts, f)
		}
		return parts
	}
	add := func(ss ...string) {
		for _, s := range ss {
			if len(s) >= minSecretPart {
				parts = append(parts, s)
			}
			if un, err := url.PathUnescape(s); err == nil && un != s && len(un) >= minSecretPart {
				parts = append(parts, un)
			}
		}
	}
	if u.User != nil {
		// Always, however short: the user and password are credentials.
		user := u.User.Username()
		pass, _ := u.User.Password()
		for _, s := range []string{u.User.String(), user, pass, url.QueryEscape(user), url.QueryEscape(pass)} {
			if s != "" {
				parts = append(parts, s)
			}
		}
	}
	if host {
		add(u.Host, u.Hostname())
	}
	add(u.EscapedPath(), u.Path)
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		add(seg)
	}
	add(u.RawQuery, u.Fragment, u.Opaque)
	for _, vs := range u.Query() {
		for _, v := range vs {
			add(v, url.QueryEscape(v))
		}
	}
	return parts
}

// scrub redacts every secret part from s and cuts it to detailMax bytes,
// on a character boundary, with control characters flattened.
func scrub(s string, secrets ...string) string {
	s = redact.Values(s, secrets...)
	s = strings.Map(func(r rune) rune {
		if r < ' ' || (r >= 0x7f && r <= 0x9f) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	s = strings.TrimSpace(s)
	if len(s) > detailMax {
		cut := detailMax
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return s
}
