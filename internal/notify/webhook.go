package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// SignatureHeader carries a webhook's signature.
const SignatureHeader = "SheerGlass-Signature"

// SignWebhook signs body, sent at t, with secret, as Stripe does:
// "t=<unix>,v1=<hex HMAC-SHA256(secret, "<unix>.<body>")>". The timestamp
// is signed with the body, so a receiver can refuse an old one.
func SignWebhook(secret string, t time.Time, body []byte) string {
	ts := strconv.FormatInt(t.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return "t=" + ts + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// webhookPayload is a webhook's body. Every field is always present.
type webhookPayload struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Clears   string `json:"clears"`
	Org      string `json:"org"`
	App      string `json:"app"`
	Node     string `json:"node"`
	Subject  string `json:"subject"`
	Title    string `json:"title"`
	Body     string `json:"body"`
	Link     string `json:"link"`
	At       string `json:"at"`
}

// WebhookBody is the JSON a webhook receives for e in the organisation
// orgSlug ("" for a box event): its id, kind, severity, the severity a
// recovery clears, the organisation's slug, the app's and node's names,
// the subject, the title, body and link, and the time (RFC 3339, UTC).
func WebhookBody(e Event, orgSlug string) []byte {
	title := oneLine(e.Title)
	if title == "" {
		title = Title(e)
	}
	node := e.NodeName
	if node == "" {
		node = e.Node
	}
	at := ""
	if !e.At.IsZero() {
		at = e.At.UTC().Format(time.RFC3339)
	}
	b, err := json.Marshal(webhookPayload{
		ID: e.ID, Kind: string(e.Kind), Severity: string(e.severity()), Clears: string(e.Clears),
		Org: orgSlug, App: e.App, Node: node, Subject: e.Subject,
		Title: title, Body: e.Body, Link: e.Link, At: at,
	})
	if err != nil {
		panic("notify: webhook body: " + err.Error()) // strings only: cannot fail
	}
	return b
}

// errWebhookURL refuses a webhook URL; it names no part of it.
var errWebhookURL = errors.New("a webhook URL must be https:// with a host (http:// only to a host in notify.allowed_private_hosts)")

// webhookURL parses a webhook's URL: https, or http to an allowed host.
func webhookURL(e Egress, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Opaque != "" {
		return nil, errWebhookURL
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !e.allowed(u.Hostname()) {
			return nil, errWebhookURL
		}
	default:
		return nil, errWebhookURL
	}
	return u, nil
}

// sendWebhook POSTs e's body, signed, to t.URL. No redirect is followed.
func (s *Senders) sendWebhook(ctx context.Context, t Target, e Event) Outcome {
	secrets := append(urlSecrets(t.URL, false), t.Secret)
	if _, err := webhookURL(s.Egress, t.URL); err != nil {
		return Outcome{Class: FailConfig, Detail: err.Error()}
	}
	body := WebhookBody(e, t.Org)
	ctx, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL, bytes.NewReader(body))
	if err != nil {
		return Outcome{Class: FailConfig, Detail: errWebhookURL.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "SheerGlass")
	req.Header.Set(SignatureHeader, SignWebhook(t.Secret, s.now(), body))
	client := s.httpClient()
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return connFailure(err)
	}
	defer resp.Body.Close()
	head, _ := io.ReadAll(io.LimitReader(resp.Body, readMax))
	head = trimPartial(head, secrets)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return Outcome{OK: true, Status: resp.StatusCode}
	}
	return Outcome{Class: classifyStatus(resp.StatusCode), Status: resp.StatusCode,
		Detail: scrub(httpDetail(resp.Status, head), secrets...)}
}

// answerMax is the most a sender reads of one answer (its headers, its body)
// or of a whole SMTP conversation: what an outside server sends is never
// held in memory beyond it.
const answerMax = 64 << 10

// readMax is how much of a failed answer's body is read for its detail:
// more than detailMax, so a secret cut at the end of what was read is
// past the detail's end once the rest is redacted.
const readMax = 4096

// trimPartial drops, from a body cut at readMax, as many trailing bytes
// as the longest secret, so a secret cut short (and so not redacted)
// never reaches the detail.
func trimPartial(head []byte, secrets []string) []byte {
	if len(head) < readMax {
		return head
	}
	n := 0
	for _, s := range secrets {
		n = max(n, len(s))
	}
	return head[:len(head)-min(n, len(head))]
}

// httpDetail is a failed answer's detail: its status line and body.
func httpDetail(status string, body []byte) string {
	d := "HTTP " + status
	if b := strings.TrimSpace(string(body)); b != "" {
		d += ": " + b
	}
	return d
}
