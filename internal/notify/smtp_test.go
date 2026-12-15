package notify

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// selfSigned is a certificate for 127.0.0.1 and the pool that trusts it.
func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// fakeSMTP is an SMTP server on 127.0.0.1 for one test: it records the
// commands it gets (an AUTH without its payload) and the message.
type fakeSMTP struct {
	cert      *tls.Certificate // nil: no TLS at all
	implicit  bool             // TLS from the start, not STARTTLS
	noTLSExt  bool             // do not offer STARTTLS
	mailReply string           // the answer to MAIL FROM ("" : 250)
	rcptReply string           // the answer to RCPT TO ("" : 250)
	authMechs string           // the AUTH mechanisms offered ("" : PLAIN)

	port string
	mu   sync.Mutex
	cmds []string
	data string
	auth []string // the mechanism, then a LOGIN's user and password
	done chan struct{}
}

func (f *fakeSMTP) start(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	_, f.port, _ = net.SplitHostPort(ln.Addr().String())
	f.done = make(chan struct{})
	go func() {
		defer close(f.done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		f.serve(c)
	}()
}

func (f *fakeSMTP) note(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cmds = append(f.cmds, s)
}

func (f *fakeSMTP) commands() []string {
	<-f.done
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cmds...)
}

func (f *fakeSMTP) serve(c net.Conn) {
	var conf *tls.Config
	if f.cert != nil {
		conf = &tls.Config{Certificates: []tls.Certificate{*f.cert}}
	}
	secure := false
	if f.implicit {
		c = tls.Server(c, conf)
		secure = true
	}
	tp := textproto.NewConn(c)
	tp.PrintfLine("220 mail.test ESMTP")
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		verb, _, _ := strings.Cut(line, " ")
		verb = strings.ToUpper(verb)
		if verb == "AUTH" {
			f.note("AUTH")
		} else {
			f.note(line)
		}
		switch verb {
		case "EHLO", "HELO":
			ext := []string{"mail.test"}
			if conf != nil && !secure && !f.noTLSExt {
				ext = append(ext, "STARTTLS")
			}
			ext = append(ext, "AUTH "+or(f.authMechs, "PLAIN"), "8BITMIME")
			for i, e := range ext {
				sep := "-"
				if i == len(ext)-1 {
					sep = " "
				}
				tp.PrintfLine("250%s%s", sep, e)
			}
		case "STARTTLS":
			tp.PrintfLine("220 go ahead")
			tc := tls.Server(c, conf)
			if tc.Handshake() != nil {
				return
			}
			c, secure = tc, true
			tp = textproto.NewConn(c)
		case "AUTH":
			mech := strings.Fields(line)[1]
			f.mu.Lock()
			f.auth = append(f.auth, mech)
			f.mu.Unlock()
			if mech == "LOGIN" {
				for _, q := range []string{"Username:", "Password:"} {
					tp.PrintfLine("334 %s", base64.StdEncoding.EncodeToString([]byte(q)))
					a, err := tp.ReadLine()
					if err != nil {
						return
					}
					b, _ := base64.StdEncoding.DecodeString(a)
					f.mu.Lock()
					f.auth = append(f.auth, string(b))
					f.mu.Unlock()
				}
			}
			tp.PrintfLine("235 2.7.0 accepted")
		case "MAIL":
			tp.PrintfLine("%s", or(f.mailReply, "250 2.1.0 ok"))
		case "RCPT":
			tp.PrintfLine("%s", or(f.rcptReply, "250 2.1.5 ok"))
		case "DATA":
			tp.PrintfLine("354 go ahead")
			b, err := io.ReadAll(tp.DotReader())
			if err != nil {
				return
			}
			f.mu.Lock()
			f.data = string(b)
			f.mu.Unlock()
			tp.PrintfLine("250 2.0.0 queued")
		case "QUIT":
			tp.PrintfLine("221 bye")
			return
		default:
			tp.PrintfLine("502 not here")
		}
	}
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func mailConf(f *fakeSMTP, mode string) SMTP {
	p, _ := strconv.Atoi(f.port)
	return SMTP{Host: "127.0.0.1", Port: p, Username: "mailer", Password: "pw-s3cret",
		From: "SheerGlass <notify@example.net>", TLS: mode}
}

var mailMsg = Message{Subject: "[Acme] shop: deploy failed", Text: "shop: deploy failed\n\nexit 1\n", HTML: "<p>shop: deploy failed</p>\n<p>exit 1</p>\n"}

func TestMailSTARTTLS(t *testing.T) {
	cert, pool := selfSigned(t)
	f := &fakeSMTP{cert: &cert}
	f.start(t)
	at := time.Date(2026, 12, 15, 9, 30, 0, 0, time.UTC)
	s := &Senders{Egress: loopback(), Clock: clock.NewFake(at), roots: pool}
	o := s.Mail(context.Background(), mailConf(f, SMTPStartTLS), "ann@example.net", mailMsg)
	if !o.OK {
		t.Fatalf("outcome = %+v", o)
	}
	cmds := strings.Join(f.commands(), "\n")
	for _, want := range []string{"STARTTLS", "AUTH", "MAIL FROM:<notify@example.net>", "RCPT TO:<ann@example.net>", "DATA"} {
		if !strings.Contains(cmds, want) {
			t.Errorf("the server did not get %q:\n%s", want, cmds)
		}
	}
	if strings.Index(cmds, "STARTTLS") > strings.Index(cmds, "AUTH") {
		t.Error("AUTH before STARTTLS")
	}
	msg, err := mail.ReadMessage(strings.NewReader(f.data))
	if err != nil {
		t.Fatal(err)
	}
	if subj, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject")); subj != mailMsg.Subject {
		t.Errorf("Subject = %q", subj)
	}
	if d, _ := msg.Header.Date(); !d.Equal(at) {
		t.Errorf("Date = %v", d)
	}
	mt, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/alternative" {
		t.Fatalf("Content-Type = %q", msg.Header.Get("Content-Type"))
	}
	r := multipart.NewReader(msg.Body, params["boundary"])
	var types []string
	for {
		p, err := r.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(p) // the reader undoes quoted-printable
		types = append(types, strings.Split(p.Header.Get("Content-Type"), ";")[0])
		if !strings.Contains(string(b), "exit 1") {
			t.Errorf("part %s lacks the body: %q", p.Header.Get("Content-Type"), b)
		}
	}
	if strings.Join(types, ",") != "text/plain,text/html" {
		t.Errorf("parts = %v", types)
	}
}

func TestMailTLSModes(t *testing.T) {
	cert, pool := selfSigned(t)

	// none: plain, and no AUTH even with a user.
	f := &fakeSMTP{}
	f.start(t)
	s := &Senders{Egress: loopback(), roots: pool}
	if o := s.Mail(context.Background(), mailConf(f, SMTPNone), "ann@example.net", mailMsg); !o.OK {
		t.Fatalf("none: %+v", o)
	}
	for _, c := range f.commands() {
		if c == "AUTH" || c == "STARTTLS" {
			t.Errorf("none sent %s", c)
		}
	}

	// tls: TLS from the start.
	f = &fakeSMTP{cert: &cert, implicit: true}
	f.start(t)
	if o := s.Mail(context.Background(), mailConf(f, SMTPTLS), "ann@example.net", mailMsg); !o.OK {
		t.Fatalf("tls: %+v", o)
	}
	if !strings.Contains(strings.Join(f.commands(), "\n"), "AUTH") {
		t.Error("tls did not sign in")
	}

	// starttls against a server that does not offer it: refused before
	// any password or message.
	f = &fakeSMTP{cert: &cert, noTLSExt: true}
	f.start(t)
	o := s.Mail(context.Background(), mailConf(f, SMTPStartTLS), "ann@example.net", mailMsg)
	if o.OK || o.Class != FailTransient || !strings.Contains(o.Detail, "STARTTLS") {
		t.Errorf("no STARTTLS: %+v", o)
	}
	for _, c := range f.commands() {
		if c == "AUTH" || strings.HasPrefix(c, "MAIL") {
			t.Errorf("no STARTTLS, yet sent %s", c)
		}
	}

	// A certificate nobody trusts.
	f = &fakeSMTP{cert: &cert}
	f.start(t)
	o = (&Senders{Egress: loopback()}).Mail(context.Background(), mailConf(f, SMTPStartTLS), "ann@example.net", mailMsg)
	if o.OK || o.Class != FailTransient || !strings.Contains(o.Detail, "certificate") {
		t.Errorf("untrusted: %+v", o)
	}
}

func TestMailClassify(t *testing.T) {
	_, pool := selfSigned(t)
	s := &Senders{Egress: loopback(), roots: pool}
	for _, c := range []struct {
		f      *fakeSMTP
		class  FailClass
		status int
	}{
		{&fakeSMTP{mailReply: "550 5.7.1 notify@example.net may not send here"}, FailConfig, 550},
		{&fakeSMTP{mailReply: "553 5.1.8 bad sender"}, FailConfig, 553},
		{&fakeSMTP{mailReply: "451 4.3.0 try later"}, FailTransient, 451},
		{&fakeSMTP{rcptReply: "550 5.1.1 ann@example.net unknown, pw-s3cret"}, FailTransient, 550},
	} {
		c.f.start(t)
		o := s.Mail(context.Background(), mailConf(c.f, SMTPNone), "ann@example.net", mailMsg)
		if o.OK || o.Class != c.class || o.Status != c.status {
			t.Errorf("%s/%s: %+v, want %s %d", c.f.mailReply, c.f.rcptReply, o, c.class, c.status)
		}
		for _, leak := range []string{"ann@example.net", "pw-s3cret"} {
			if strings.Contains(o.Detail, leak) {
				t.Errorf("detail %q carries %q", o.Detail, leak)
			}
		}
	}
	// A private mail server not allowed is refused at dial.
	o := (&Senders{Egress: Egress{Resolver: &fakeResolver{}}}).Mail(context.Background(),
		SMTP{Host: "127.0.0.1", Port: 25, From: "a@example.net"}, "ann@example.net", mailMsg)
	if o.Class != FailConfig || !strings.Contains(o.Detail, "private address") {
		t.Errorf("blocked: %+v", o)
	}
}

// The mail's headers cannot be added to through a subject.
func TestMailSubjectOneLine(t *testing.T) {
	s := &Senders{}
	from, _ := mail.ParseAddress("a@example.net")
	to, _ := mail.ParseAddress("b@example.net")
	b, err := s.mailMessage(from, to, Message{Subject: "x\r\nBcc: c@example.net", Text: "t", HTML: "<p>t</p>"})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := mail.ReadMessage(bufio.NewReader(strings.NewReader(string(b))))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Header.Get("Bcc") != "" {
		t.Error("the subject added a header")
	}
}

// A server that offers LOGIN and not PLAIN (as Microsoft 365) is signed in
// to with LOGIN, over TLS only; one that offers both gets PLAIN.
func TestMailLOGIN(t *testing.T) {
	cert, pool := selfSigned(t)
	s := &Senders{Egress: loopback(), roots: pool}
	f := &fakeSMTP{cert: &cert, authMechs: "LOGIN XOAUTH2"}
	f.start(t)
	if o := s.Mail(context.Background(), mailConf(f, SMTPStartTLS), "ann@example.net", mailMsg); !o.OK {
		t.Fatalf("LOGIN: %+v", o)
	}
	f.commands()
	if strings.Join(f.auth, ",") != "LOGIN,mailer,pw-s3cret" {
		t.Errorf("LOGIN exchange = %v", f.auth)
	}
	f = &fakeSMTP{cert: &cert, authMechs: "LOGIN PLAIN"}
	f.start(t)
	if o := s.Mail(context.Background(), mailConf(f, SMTPStartTLS), "ann@example.net", mailMsg); !o.OK {
		t.Fatalf("both: %+v", o)
	}
	f.commands()
	if strings.Join(f.auth, ",") != "PLAIN" {
		t.Errorf("both offered: signed in with %v", f.auth)
	}
	// LOGIN never sends the password without TLS.
	a := &loginAuth{user: "mailer", pass: "pw-s3cret", host: "127.0.0.1"}
	if _, _, err := a.Start(&smtp.ServerInfo{Name: "127.0.0.1", TLS: false, Auth: []string{"LOGIN"}}); err == nil {
		t.Error("LOGIN started without TLS")
	}
	if _, _, err := a.Start(&smtp.ServerInfo{Name: "other.example.net", TLS: true}); err == nil {
		t.Error("LOGIN started to another server")
	}
	if _, err := a.Next([]byte("Something else:"), true); err == nil {
		t.Error("LOGIN answered an unknown question")
	}
}
