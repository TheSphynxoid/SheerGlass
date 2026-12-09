package api

import (
	"crypto/tls"
	"net/http"
	"testing"
)

// The control plane's TLS (the server listener and the pinned client the
// CLI and agents use) negotiates the hybrid post-quantum key exchange
// X25519MLKEM768, so traffic recorded today cannot be decrypted later by a
// quantum computer. Go enables it by default; this keeps a future config
// change (CurvePreferences, a GODEBUG) from turning it off unnoticed.
func TestTLSNegotiatesPostQuantumKeyExchange(t *testing.T) {
	addr, pin, _ := serveTLS(t, t.TempDir(), false)
	c, err := PinnedHTTPClient(nil, []string{pin})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, "https://"+addr+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.TLS == nil {
		t.Fatal("no TLS connection state")
	}
	if res.TLS.CurveID != tls.X25519MLKEM768 {
		t.Errorf("key exchange = %v, want X25519MLKEM768", res.TLS.CurveID)
	}
	if res.TLS.Version != tls.VersionTLS13 {
		t.Errorf("TLS version = %x, want TLS 1.3", res.TLS.Version)
	}
}
