package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// The values of SMTP.TLS.
const (
	SMTPStartTLS = "starttls"
	SMTPTLS      = "tls"
	SMTPNone     = "none"
)

// smtpStep names what a mail server refused, for the detail.
type smtpStep string

// Mail sends m to the address to through the mail server cfg. The
// connection dials through the egress; with starttls it is upgraded
// before anything else (a server that does not offer it is refused), with
// tls it is TLS from the start, with none it stays plain and never signs
// in. A 550 or 553 to the sender (MAIL FROM) is the server's
// configuration (FailConfig); any other refusal, a 5xx to the recipient
// included (it is the person's own address), is retried. The detail is the
// server's reply, redacted of the password, user and recipient.
func (s *Senders) Mail(ctx context.Context, cfg SMTP, to string, m Message) Outcome {
	secrets := []string{cfg.Password, cfg.Username, to}
	if cfg.Host == "" {
		return Outcome{Class: FailConfig, Detail: "no mail server is set (smtp.host)"}
	}
	from, err := mail.ParseAddress(cfg.From)
	if err != nil {
		return Outcome{Class: FailConfig, Detail: "the sender address (smtp.from) is not an address"}
	}
	rcpt, err := mail.ParseAddress(to)
	if err != nil {
		return Outcome{Class: FailTransient, Detail: "the recipient is not an address"}
	}
	port := cfg.Port
	if port == 0 {
		port = 587
	}
	mode := cfg.TLS
	if mode == "" {
		mode = SMTPStartTLS
	}
	if mode != SMTPStartTLS && mode != SMTPTLS && mode != SMTPNone {
		return Outcome{Class: FailConfig, Detail: "smtp.tls must be starttls, tls or none"}
	}
	msg, err := s.mailMessage(from, rcpt, m)
	if err != nil {
		return Outcome{Class: FailTransient, Detail: "could not write the message"}
	}

	ctx, cancel := context.WithTimeout(ctx, s.timeout())
	defer cancel()
	conn, err := s.Egress.DialContext(ctx, "tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(port)))
	if err != nil {
		return connFailure(err)
	}
	// The connection is closed when the delivery's time is up, which ends
	// whatever step waits on it.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer conn.Close()

	tlsConf := &tls.Config{ServerName: cfg.Host, RootCAs: s.roots, MinVersion: tls.VersionTLS12}
	if mode == SMTPTLS {
		tc := tls.Client(conn, tlsConf)
		if err := tc.HandshakeContext(ctx); err != nil {
			return s.mailFailure(ctx, "TLS", err, secrets)
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		return s.mailFailure(ctx, "greeting", err, secrets)
	}
	defer c.Close()
	if err := c.Hello("localhost"); err != nil {
		return s.mailFailure(ctx, "EHLO", err, secrets)
	}
	if mode == SMTPStartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return Outcome{Class: FailTransient, Detail: "the mail server does not offer STARTTLS (smtp.tls starttls)"}
		}
		if err := c.StartTLS(tlsConf); err != nil {
			return s.mailFailure(ctx, "STARTTLS", err, secrets)
		}
	}
	if mode != SMTPNone && cfg.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)); err != nil {
			return s.mailFailure(ctx, "AUTH", err, secrets)
		}
	}
	if err := c.Mail(from.Address); err != nil {
		o := s.mailFailure(ctx, "MAIL FROM", err, secrets)
		if o.Status == 550 || o.Status == 553 {
			o.Class = FailConfig
		}
		return o
	}
	if err := c.Rcpt(rcpt.Address); err != nil {
		return s.mailFailure(ctx, "RCPT TO", err, secrets)
	}
	w, err := c.Data()
	if err != nil {
		return s.mailFailure(ctx, "DATA", err, secrets)
	}
	if _, err := w.Write(msg); err != nil {
		return s.mailFailure(ctx, "DATA", err, secrets)
	}
	if err := w.Close(); err != nil {
		return s.mailFailure(ctx, "DATA", err, secrets)
	}
	_ = c.Quit() // the message is accepted; a failed goodbye changes nothing
	return Outcome{OK: true, Status: 250}
}

// mailFailure is the outcome of a refused or failed step: a server reply
// is retried, with its code and text; a connection that ended is too.
func (s *Senders) mailFailure(ctx context.Context, step smtpStep, err error, secrets []string) Outcome {
	var te *textproto.Error
	if errors.As(err, &te) {
		return Outcome{Class: FailTransient, Status: te.Code,
			Detail: scrub(fmt.Sprintf("SMTP %s: %d %s", step, te.Code, te.Msg), secrets...)}
	}
	if ctx.Err() != nil {
		return Outcome{Class: FailTransient, Detail: "timed out"}
	}
	var ce *tls.CertificateVerificationError
	if errors.As(err, &ce) {
		return Outcome{Class: FailTransient, Detail: "SMTP " + string(step) + ": the mail server's certificate is not trusted"}
	}
	if o := connFailure(err); o.Detail != "could not connect" {
		return o
	}
	return Outcome{Class: FailTransient, Detail: "SMTP " + string(step) + " failed"}
}

// mailMessage is m as a MIME message from from to rcpt: a
// multipart/alternative of the text and the HTML, both quoted-printable.
func (s *Senders) mailMessage(from, rcpt *mail.Address, m Message) ([]byte, error) {
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	domain := "sheerglass.invalid"
	if _, d, ok := strings.Cut(from.Address, "@"); ok && d != "" {
		domain = d
	}
	h := []string{
		"From: " + from.String(),
		"To: " + rcpt.String(),
		"Subject: " + mime.QEncoding.Encode("utf-8", oneLine(m.Subject)),
		"Date: " + s.now().Format(time.RFC1123Z),
		"Message-ID: <" + hex.EncodeToString(id) + "@" + domain + ">",
		"Auto-Submitted: auto-generated",
		"MIME-Version: 1.0",
		`Content-Type: multipart/alternative; boundary="` + mw.Boundary() + `"`,
	}
	b.WriteString(strings.Join(h, "\r\n") + "\r\n\r\n")
	for _, p := range []struct{ typ, body string }{{"text/plain", m.Text}, {"text/html", m.HTML}} {
		pw, err := mw.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {p.typ + "; charset=utf-8"},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		if err != nil {
			return nil, err
		}
		qw := quotedprintable.NewWriter(pw)
		if _, err := qw.Write([]byte(p.body)); err != nil {
			return nil, err
		}
		if err := qw.Close(); err != nil {
			return nil, err
		}
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
