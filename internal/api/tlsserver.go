package api

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// The private listener's server certificate: ECDSA P-256, valid ten years,
// kept under <state_dir>/tls (directory 0700, key 0600). Clients pin the
// SubjectPublicKeyInfo (Pin), not the certificate, so a renewal on the same
// key changes nothing for them; only RotateServerCert does.
const (
	tlsDir        = "tls"
	tlsCertFile   = "server.crt"
	tlsKeyFile    = "server.key"
	tlsValidity   = 10 * 365 * 24 * time.Hour
	tlsRenewAhead = 30 * 24 * time.Hour
	// muxPeek bounds how long a new connection may stay silent before the
	// listener gives up on telling TLS from plain HTTP.
	muxPeek = 10 * time.Second
)

// tlsNow is the clock certificates are dated by (tests move it).
var tlsNow = time.Now

// Pin is the form clients pin: "sha256:" and the hex SHA-256 of the
// certificate's SubjectPublicKeyInfo.
func Pin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// EnsureServerCert returns the server certificate under stateDir, making it
// when there is none. An existing key is never replaced: a certificate that
// is missing, expires within 30 days or does not name listenHost is issued
// again on the same key, so the pin stays. A key that cannot be read, or
// that does not match the certificate, is an error (the caller decides; it
// must not silently change the pin).
func EnsureServerCert(stateDir, listenHost string) (*tls.Certificate, string, error) {
	dir := filepath.Join(stateDir, tlsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", fmt.Errorf("tls: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, "", fmt.Errorf("tls: %w", err)
	}
	// Whoever runs this (root, for `sheerglassd tls`), the server's own
	// user must be able to read the files: they follow the state dir.
	defer chownLike(stateDir, dir, filepath.Join(dir, tlsKeyFile), filepath.Join(dir, tlsCertFile))
	keyPath, certPath := filepath.Join(dir, tlsKeyFile), filepath.Join(dir, tlsCertFile)
	keyPEM, err := os.ReadFile(keyPath)
	if errors.Is(err, os.ErrNotExist) {
		return issue(dir, listenHost, nil)
	}
	if err != nil {
		return nil, "", fmt.Errorf("tls: reading the server key: %w", err)
	}
	key, err := parseKey(keyPEM)
	if err != nil {
		return nil, "", fmt.Errorf("tls: %s: %w", keyPath, err)
	}
	if c, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil {
			c.Leaf = leaf
			if leaf.NotAfter.Sub(tlsNow()) > tlsRenewAhead && leaf.VerifyHostname(sanName(listenHost)) == nil {
				return &c, Pin(leaf), nil
			}
		}
	} else if _, serr := os.Stat(certPath); serr == nil {
		return nil, "", fmt.Errorf("tls: the certificate is unreadable or does not match the key (%s): %v", certPath, err)
	}
	return issue(dir, listenHost, key)
}

// RotateServerCert replaces both key and certificate and returns the new
// pin. A running server picks the new certificate up at its next handshake.
func RotateServerCert(stateDir, listenHost string) (string, error) {
	dir := filepath.Join(stateDir, tlsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("tls: %w", err)
	}
	defer chownLike(stateDir, dir, filepath.Join(dir, tlsKeyFile), filepath.Join(dir, tlsCertFile))
	_, pin, err := issue(dir, listenHost, nil)
	return pin, err
}

// nextDir is where a staged rotation's pair waits (state_dir/tls/next).
const nextDir = "next"

// StageServerCert makes a new key and certificate in state_dir/tls/next and
// returns its pin, changing nothing the server uses. Give the pin to every
// client (as an additional pin) first; ActivateServerCert then switches. A
// staged pair already there is replaced.
func StageServerCert(stateDir, listenHost string) (string, error) {
	dir := filepath.Join(stateDir, tlsDir)
	next := filepath.Join(dir, nextDir)
	if err := os.MkdirAll(next, 0o700); err != nil {
		return "", fmt.Errorf("tls: %w", err)
	}
	defer chownLike(stateDir, dir, next, filepath.Join(next, tlsKeyFile), filepath.Join(next, tlsCertFile))
	_, pin, err := issue(next, listenHost, nil)
	return pin, err
}

// StagedPin is the pin of the pair staged by StageServerCert, false when
// none is staged (or it cannot be read).
func StagedPin(stateDir string) (string, bool) {
	b, err := os.ReadFile(filepath.Join(stateDir, tlsDir, nextDir, tlsCertFile))
	if err != nil {
		return "", false
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", false
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "", false
	}
	return Pin(c), true
}

// ActivateServerCert makes the staged pair (StageServerCert) the one in use
// and returns its pin. A running server serves it from its next handshake.
func ActivateServerCert(stateDir string) (string, error) {
	dir := filepath.Join(stateDir, tlsDir)
	next := filepath.Join(dir, nextDir)
	keyPEM, kerr := os.ReadFile(filepath.Join(next, tlsKeyFile))
	certPEM, cerr := os.ReadFile(filepath.Join(next, tlsCertFile))
	if kerr != nil || cerr != nil {
		return "", errors.New("tls: nothing is staged (run `sheerglassd tls rotate --stage` first)")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return "", errors.New("tls: the staged key and certificate do not match; stage again")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return "", fmt.Errorf("tls: %w", err)
	}
	defer chownLike(stateDir, dir, filepath.Join(dir, tlsKeyFile), filepath.Join(dir, tlsCertFile))
	// The key first, as issue does: a reader that sees the new key beside the
	// old certificate keeps what it has until the certificate lands.
	if err := writeAtomic(filepath.Join(dir, tlsKeyFile), keyPEM); err != nil {
		return "", err
	}
	if err := writeAtomic(filepath.Join(dir, tlsCertFile), certPEM); err != nil {
		return "", err
	}
	if err := os.RemoveAll(next); err != nil {
		return "", fmt.Errorf("tls: %w", err)
	}
	return Pin(leaf), nil
}

// sanName is the name a certificate for host must verify for.
func sanName(host string) string {
	if host == "" {
		return "localhost"
	}
	return host
}

func parseKey(p []byte) (*ecdsa.PrivateKey, error) {
	b, _ := pem.Decode(p)
	if b == nil {
		return nil, errors.New("not a PEM key")
	}
	k, err := x509.ParseECPrivateKey(b.Bytes)
	if err != nil {
		return nil, errors.New("not an EC private key")
	}
	if k.Curve != elliptic.P256() {
		return nil, errors.New("not a P-256 key")
	}
	return k, nil
}

// issue writes a certificate for host in dir, on key or on a new key (nil).
// The key is written first: a reader that sees a new key beside the old
// certificate finds them mismatched and keeps what it has until the
// certificate lands.
func issue(dir, host string, key *ecdsa.PrivateKey) (*tls.Certificate, string, error) {
	fresh := key == nil
	if fresh {
		var err error
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return nil, "", fmt.Errorf("tls: %w", err)
		}
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return nil, "", fmt.Errorf("tls: %w", err)
	}
	now := tlsNow()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "sheerglassd"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(tlsValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else if host != "" && host != "localhost" {
		tmpl.DNSNames = append(tmpl.DNSNames, host)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, "", fmt.Errorf("tls: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, "", fmt.Errorf("tls: %w", err)
	}
	if fresh {
		kb, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, "", fmt.Errorf("tls: %w", err)
		}
		if err := writeAtomic(filepath.Join(dir, tlsKeyFile), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})); err != nil {
			return nil, "", err
		}
	}
	if err := writeAtomic(filepath.Join(dir, tlsCertFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return nil, "", err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, Pin(leaf), nil
}

// writeAtomic writes data to path through a 0600 temporary file and a
// rename. Errors name the path, never the content.
func writeAtomic(path string, data []byte) error {
	return writeFileAtomic("tls", path, data)
}

// writeFileAtomic is writeAtomic whose errors start with what.
func writeFileAtomic(what, path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	name := f.Name()
	fail := func(err error) error {
		f.Close()
		os.Remove(name)
		return fmt.Errorf("%s: writing %s: %w", what, path, err)
	}
	if err := f.Chmod(0o600); err != nil && !isWindows() {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(name)
		return fmt.Errorf("%s: writing %s: %w", what, path, err)
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return fmt.Errorf("%s: writing %s: %w", what, path, err)
	}
	return nil
}

func isWindows() bool { return os.PathSeparator == '\\' }

// certSource serves the certificate on disk, reloading it when the files
// change (rotation, renewal) and keeping the last good one while they do not
// load (a rotation caught between its two writes).
type certSource struct {
	dir  string
	mu   sync.Mutex
	cert *tls.Certificate
	sig  string
	// bad is the signature of a pair that failed to load, logged once.
	bad string
}

func (c *certSource) get() *tls.Certificate {
	c.mu.Lock()
	defer c.mu.Unlock()
	sig := fileSig(filepath.Join(c.dir, tlsCertFile)) + fileSig(filepath.Join(c.dir, tlsKeyFile))
	if sig == c.sig {
		return c.cert
	}
	loaded, err := tls.LoadX509KeyPair(filepath.Join(c.dir, tlsCertFile), filepath.Join(c.dir, tlsKeyFile))
	if err != nil {
		if c.bad != sig {
			c.bad = sig
			// The error names a path, never key material.
			log.Printf("sheerglassd: ERROR: the TLS files under %s changed but cannot be loaded (%v); %s", c.dir, err, c.keeping())
		}
		return c.cert
	}
	c.cert, c.sig = &loaded, sig
	return c.cert
}

func (c *certSource) keeping() string {
	if c.cert == nil {
		return "TLS handshakes fail until they can be"
	}
	return "still serving the previous certificate"
}

func fileSig(p string) string {
	fi, err := os.Stat(p)
	if err != nil {
		return "-"
	}
	return fmt.Sprintf("%d/%d;", fi.ModTime().UnixNano(), fi.Size())
}

// TLSWrap makes the certificate (EnsureServerCert) and returns the wrapper
// Serve applies to the private listener: TLS and plain HTTP side by side
// (MuxListener), plain HTTP answered while plain() is true, and the pin.
//
// The wrapper is returned even with an error (no usable certificate): TLS
// handshakes then fail, plain connections still follow plain() (so a broken
// certificate never reopens plaintext that plain() refuses), and the
// certificate is picked up as soon as the files can be loaded.
func TLSWrap(stateDir, listenHost string, plain func() bool) (func(net.Listener) net.Listener, string, error) {
	c, pin, err := EnsureServerCert(stateDir, listenHost)
	src := &certSource{dir: filepath.Join(stateDir, tlsDir), cert: c}
	if err == nil {
		src.sig = fileSig(filepath.Join(src.dir, tlsCertFile)) + fileSig(filepath.Join(src.dir, tlsKeyFile))
	}
	return func(l net.Listener) net.Listener { return MuxListener(l, src.get, plain) }, pin, err
}

// MuxListener serves TLS and plain HTTP on l, told apart by the first byte
// of a connection (a TLS handshake starts with 0x16, an HTTP method with a
// letter). While plain() is false a plain connection is answered
// "HTTP/1.1 426 Upgrade Required" and closed. plain is read per connection.
func MuxListener(l net.Listener, cert func() *tls.Certificate, plain func() bool) net.Listener {
	m := &muxListener{Listener: l, conns: make(chan net.Conn), done: make(chan struct{})}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := cert(); c != nil {
				return c, nil
			}
			return nil, errors.New("no server certificate")
		},
	}
	go m.loop(cfg, plain)
	return m
}

type muxListener struct {
	net.Listener
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	err   error
}

func (m *muxListener) loop(cfg *tls.Config, plain func() bool) {
	var delay time.Duration
	for {
		c, err := m.Listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				m.shutdown(err)
				return
			}
			// Any other error (too many open files, a reset) is waited out,
			// as net/http does: the private listener must not die for good
			// while the process lives.
			if delay == 0 {
				delay = 5 * time.Millisecond
			} else if delay *= 2; delay > time.Second {
				delay = time.Second
			}
			log.Printf("sheerglassd: accept on the private listener: %v; retrying in %s", err, delay)
			select {
			case <-time.After(delay):
			case <-m.done:
				return
			}
			continue
		}
		delay = 0
		go m.route(c, cfg, plain)
	}
}

func (m *muxListener) route(c net.Conn, cfg *tls.Config, plain func() bool) {
	c.SetReadDeadline(time.Now().Add(muxPeek))
	br := bufio.NewReaderSize(c, 1)
	b, err := br.Peek(1)
	c.SetReadDeadline(time.Time{})
	if err != nil {
		c.Close()
		return
	}
	pc := &peeked{Conn: c, r: br}
	var out net.Conn = pc
	if b[0] == 0x16 {
		out = tls.Server(pc, cfg)
	} else if !plain() {
		const body = "this server answers over TLS only\n"
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(c, "HTTP/1.1 426 Upgrade Required\r\nUpgrade: TLS/1.2\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		drainAndClose(c)
		return
	}
	select {
	case m.conns <- out:
	case <-m.done:
		out.Close()
	}
}

// drainAndClose closes c after reading (a bounded amount of) what the client
// already sent, so the close does not reset the connection under the answer.
func drainAndClose(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	io.CopyN(io.Discard, c, 8192)
	c.Close()
}

func (m *muxListener) Accept() (net.Conn, error) {
	select {
	case c := <-m.conns:
		return c, nil
	case <-m.done:
		return nil, m.err
	}
}

// shutdown ends Accept (and a backoff wait) with err, once.
func (m *muxListener) shutdown(err error) {
	m.once.Do(func() {
		m.err = err
		close(m.done)
	})
}

func (m *muxListener) Close() error {
	m.shutdown(net.ErrClosed)
	return m.Listener.Close()
}

// peeked is a connection whose first byte has been looked at.
type peeked struct {
	net.Conn
	r *bufio.Reader
}

func (p *peeked) Read(b []byte) (int, error) { return p.r.Read(b) }
