package notify

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// What an outside server may do to SheerGlass, over every way out: each
// service offered, the webhook and SMTP. A service added to
// shoutrrrServices is in these tests by that alone, and fails them until
// serviceURLs has a URL for it.

// readBound is the most bytes any one delivery may take off the wire: the
// headers and the body of an answer, TLS and what the transport reads ahead,
// for the few requests a service makes.
const readBound = 1 << 20

// countedConn counts what is read from a connection, and fails once that is
// well past readBound, so that a sender with no bound fails soon.
type countedConn struct {
	net.Conn
	n *atomic.Int64
}

func (c countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.n.Add(int64(n)) > 2*readBound {
		return n, errors.New("too much was read")
	}
	return n, err
}

// everyWayOut calls f for each channel service offered with its target and
// senders whose every connection goes to srv, whatever host it is for; read
// counts the bytes they take.
func everyWayOut(t *testing.T, srv *httptest.Server, f func(t *testing.T, service string, s *Senders, tg Target, read *atomic.Int64)) {
	for _, svc := range ChannelServices {
		t.Run(svc, func(t *testing.T) {
			tg := Target{Kind: KindWebhook, URL: "https://hooks.example.net/p4th", Secret: "x"}
			if svc != KindWebhook {
				u, ok := serviceURLs[svc]
				if !ok {
					t.Fatalf("no URL for %s in serviceURLs", svc)
				}
				tg = Target{Kind: KindShoutrrr, URL: u}
			}
			read := new(atomic.Int64)
			s := &Senders{Egress: Egress{Resolver: &fakeResolver{}}, tune: func(tr *http.Transport) {
				tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
				tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
					c, err := (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
					if err != nil {
						return nil, err
					}
					return countedConn{c, read}, nil
				}
			}}
			f(t, svc, s, tg, read)
		})
	}
}

// answering is a TLS server whose every answer h makes.
func answering(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = discard
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// endless writes fill until the client goes away.
func endless(w io.Writer, fill string) {
	b := []byte(strings.Repeat(fill, 32<<10/len(fill)))
	for {
		if _, err := w.Write(b); err != nil {
			return
		}
	}
}

// No answer, however long, is read past a bound, and none is unpacked: the
// service reads what came, at most answerMax of it.
func TestEveryAnswerIsBounded(t *testing.T) {
	var bomb bytes.Buffer
	z := gzip.NewWriter(&bomb)
	zeros := make([]byte, 1<<20)
	for range 64 {
		z.Write(zeros)
	}
	z.Close()
	answers := map[string]http.HandlerFunc{
		"endless 200":  func(w http.ResponseWriter, _ *http.Request) { endless(w, "x\n") },
		"endless 500":  func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403); endless(w, "x\n") },
		"endless line": func(w http.ResponseWriter, _ *http.Request) { endless(w, "x") },
		"gzip bomb": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(bomb.Bytes())
		},
		"endless header": func(w http.ResponseWriter, _ *http.Request) {
			c, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			io.WriteString(c, "HTTP/1.1 200 OK\r\nX: ")
			endless(c, "x")
		},
	}
	for name, h := range answers {
		t.Run(name, func(t *testing.T) {
			var asked atomic.Int64
			srv := answering(t, func(w http.ResponseWriter, r *http.Request) { asked.Add(1); h(w, r) })
			everyWayOut(t, srv, func(t *testing.T, _ string, s *Senders, tg Target, read *atomic.Int64) {
				asked.Store(0)
				tune := s.tune
				s.tune = func(tr *http.Transport) {
					if !tr.DisableCompression {
						t.Error("the transport unpacks compressed answers")
					}
					tune(tr)
				}
				o := s.Send(context.Background(), tg, Event{Kind: JobFailed}, Message{Subject: "[Acme] x", Text: "x\n"})
				if asked.Load() == 0 {
					t.Fatalf("nothing was sent: %+v", o)
				}
				if n := read.Load(); n > readBound {
					t.Errorf("%d bytes were read, want at most %d (%d requests)", n, readBound, asked.Load())
				}
				if len(o.Detail) > detailMax {
					t.Errorf("a detail of %d bytes", len(o.Detail))
				}
			})
		})
	}
}

// SMTP: an endless greeting, in one line or in many, and an endless reply
// later on, over a plain connection and inside TLS.
func TestMailAnswerIsBounded(t *testing.T) {
	cert, pool := selfSigned(t)
	for name, talk := range map[string]func(c net.Conn){
		"endless greeting line":  func(c net.Conn) { io.WriteString(c, "220 "); endless(c, "x") },
		"endless greeting lines": func(c net.Conn) { endless(c, "220-x\r\n") },
		"endless EHLO": func(c net.Conn) {
			io.WriteString(c, "220 mail.test ESMTP\r\n")
			c.Read(make([]byte, 512))
			endless(c, "250-x\r\n")
		},
	} {
		for _, mode := range []string{SMTPNone, SMTPTLS} {
			t.Run(name+" "+mode, func(t *testing.T) {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				var sent atomic.Int64
				done := make(chan struct{})
				go func() {
					defer close(done)
					c, err := ln.Accept()
					if err != nil {
						return
					}
					defer c.Close()
					if mode == SMTPTLS {
						c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
					}
					talk(writeCounted{c, &sent})
				}()
				s := &Senders{Egress: loopback(), roots: pool}
				o := s.Mail(context.Background(), SMTP{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, From: "sg@example.net", TLS: mode},
					"ada@example.net", Message{Subject: "s", Text: "t\n"})
				ln.Close()
				<-done
				if o.OK || o.Class != FailTransient || !strings.Contains(o.Detail, "too long") {
					t.Errorf("outcome %+v", o)
				}
				// What the server got rid of: the bound, and what the system
				// buffers hold between the two.
				if n := sent.Load(); n > 16<<20 {
					t.Errorf("the server sent %d bytes before it was cut off", n)
				}
			})
		}
	}
	// The cap itself, over all the reads of a conversation.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go endless(b, "x")
	if n, err := io.Copy(io.Discard, &cappedConn{Conn: a, left: answerMax}); n != answerMax || err != errMailTooLong {
		t.Errorf("read %d bytes, %v; want %d, then the refusal", n, err, answerMax)
	}
}

type writeCounted struct {
	net.Conn
	n *atomic.Int64
}

func (c writeCounted) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if c.n.Add(int64(n)) > 32<<20 {
		return n, errors.New("the client takes everything")
	}
	return n, err
}

// No service holds the worker past the delivery's time, whatever the server
// asks it to wait: a 429 with a Retry-After of minutes, or a fault to try
// again.
func TestNoServiceOutlivesItsDelivery(t *testing.T) {
	for _, code := range []int{http.StatusTooManyRequests, http.StatusBadGateway} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			srv := answering(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", "200") // under Discord's own ceiling
				w.WriteHeader(code)
			})
			everyWayOut(t, srv, func(t *testing.T, _ string, s *Senders, tg Target, _ *atomic.Int64) {
				s.Timeout = time.Second
				done := make(chan Outcome, 1)
				go func() {
					done <- s.Send(context.Background(), tg, Event{Kind: JobFailed}, Message{Subject: "s", Text: "t\n"})
				}()
				var o Outcome
				testwait.For(t, "the send's end with its delivery", func() bool {
					select {
					case o = <-done:
						return true
					default:
						return false
					}
				})
				if o.OK || o.Class != FailTransient {
					t.Errorf("outcome %+v", o)
				}
			})
		})
	}
}

// sentTexts is every string of a request's body, however it is encoded.
func sentTexts(r *http.Request) string {
	b, _ := io.ReadAll(r.Body)
	var v any
	if json.Unmarshal(b, &v) == nil {
		var out []string
		var walk func(any)
		walk = func(v any) {
			switch v := v.(type) {
			case string:
				out = append(out, v)
			case []any:
				for _, e := range v {
					walk(e)
				}
			case map[string]any:
				for _, e := range v {
					walk(e)
				}
			}
		}
		walk(v)
		return strings.Join(out, "\n")
	}
	if q, err := url.ParseQuery(string(b)); err == nil && strings.Contains(r.Header.Get("Content-Type"), "form") {
		var out []string
		for _, vs := range q {
			out = append(out, vs...)
		}
		return strings.Join(out, "\n")
	}
	return string(b)
}

// Text a tool or a person wrote mentions no one and holds no working link in
// any service; it still reads the same, and SheerGlass's own link works.
func TestNoServiceActsOnToolText(t *testing.T) {
	const own = "https://sg.example.net/apps/shop"
	e := Event{Kind: DeployFailed, App: "shop", Link: own, Title: "shop: @here deploy failed",
		Body: "ERROR: @everyone @channel <!channel> <users/all> <at user_id=\"all\">x</at> <@123> @**all** " +
			"[sign in](https://evil.example/a) <https://evil.example/b|sign in> http://evil.example/c www.evil.example mallory@evil.example"}
	live := []string{"@everyone", "@channel", "@here", "@123", "@**", "<!", "<users", "<at", "</at", "<https", "](", "://evil", "evil.example", "www.evil"}
	var mu sync.Mutex
	var got []string
	srv := answering(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, sentTexts(r)+"\n"+strings.Join(r.Header.Values("Title"), "\n"))
		if q := r.URL.Query(); len(q) > 0 {
			for _, vs := range q {
				got = append(got, vs...)
			}
		}
		// What Matrix's sign-in and the services that read their answer need.
		io.WriteString(w, `{"flows":[{"type":"m.login.password"}],"user_id":"@b:x","room_alias":"","event_id":"e","ok":true,"success":true,"result":"success","code":200,"errcode":0,"StatusCode":0,"access_token":"t","joined_rooms":["!r00m:matrix.example.net"],"room_id":"!r00m:matrix.example.net"}`)
	})
	everyWayOut(t, srv, func(t *testing.T, service string, s *Senders, tg Target, _ *atomic.Int64) {
		if service == KindWebhook {
			return // JSON for a program, which must get the text as it is
		}
		mu.Lock()
		got = nil
		mu.Unlock()
		o := s.Send(context.Background(), tg, e, Render(e, "Acme"))
		mu.Lock()
		defer mu.Unlock()
		all := strings.Join(got, "\n")
		for _, bad := range live {
			if strings.Contains(all, bad) {
				t.Errorf("%q is sent as it is: %q", bad, all)
			}
		}
		plain := strings.Join(strings.FieldsFunc(all, func(r rune) bool { return unicode.IsSpace(r) || r == '\u200b' }), "")
		for _, want := range []string{"ERROR:@everyone", "http://evil.example/c", own} {
			if !strings.Contains(plain, want) {
				t.Errorf("the message lacks %q: %+v, %q", want, o, all)
			}
		}
		if !strings.Contains(all, own) {
			t.Errorf("SheerGlass's own link does not work: %q", all)
		}
	})
}
