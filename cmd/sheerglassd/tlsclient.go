package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"path/filepath"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// localAPIClient is the client the upgrade health checks use against this
// box's own server at addr. When the server's certificate is on disk
// (state_dir/tls/server.crt) it speaks https and trusts exactly that key
// (the pin; the name is not checked, the address may be the socket's); if the
// server does not answer TLS (a release before TLS, or none yet), it falls
// back to plain http, which a server with listen.plain_http off refuses with
// 426. Without a certificate file it is plain http, as before.
func localAPIClient(stateDir, addr, token string) *api.Client {
	c := api.NewClient("http://"+addr, token)
	if pin := localPin(stateDir); pin != "" {
		c.HTTP = &http.Client{Transport: &pinnedOrPlain{pin: pin}}
	}
	return c
}

// maxCertFile bounds what localPin reads of the certificate file.
const maxCertFile = 64 << 10

// localPin is the pin of state_dir/tls/server.crt, "" when there is none.
// Root reads it for an upgrade and a rollback, from a folder the server's
// user owns: a regular file only, bounded, never through a link at its name
// or by waiting on a FIFO there.
func localPin(stateDir string) string {
	b, err := readStateFile(filepath.Join(stateDir, tlsDirName, "server.crt"), maxCertFile)
	if err != nil {
		return ""
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return ""
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return ""
	}
	return api.Pin(cert)
}

// pinnedOrPlain sends an http:// request over TLS pinned to pin, and over
// plain http only if the TLS attempt fails before any answer.
type pinnedOrPlain struct {
	pin string
}

func (p *pinnedOrPlain) RoundTrip(req *http.Request) (*http.Response, error) {
	var sawCert bool
	secure := req.Clone(req.Context())
	secure.URL.Scheme = "https"
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // replaced by the pin check below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			sawCert = len(raw) > 0
			if len(raw) == 0 {
				return errNoPeerCert
			}
			c, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			if api.Pin(c) != p.pin {
				return errPinMismatch
			}
			return nil
		}}}
	defer tr.CloseIdleConnections()
	if req.GetBody != nil {
		b, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		secure.Body = b
	}
	resp, err := tr.RoundTrip(secure)
	if err == nil {
		return resp, nil
	}
	// Plain http only when the server did not speak TLS at all (it answered
	// the handshake with plain HTTP). Anything after a certificate was seen,
	// a pin mismatch above all, is the answer: the token is not sent in clear.
	var rh tls.RecordHeaderError
	if sawCert || !errors.As(err, &rh) {
		return nil, err
	}
	plain := req.Clone(req.Context())
	if req.GetBody != nil {
		b, berr := req.GetBody()
		if berr != nil {
			return nil, err
		}
		plain.Body = b
	}
	pt := &http.Transport{DisableKeepAlives: true}
	defer pt.CloseIdleConnections()
	return pt.RoundTrip(plain)
}

var (
	errNoPeerCert  = pinError("the server sent no certificate")
	errPinMismatch = pinError("the server's key is not the one on disk")
)

type pinError string

func (e pinError) Error() string { return string(e) }
