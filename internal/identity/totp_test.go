package identity

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

var rfcSecret = []byte("12345678901234567890")

func TestTOTPRFC6238Vectors(t *testing.T) {
	for _, v := range []struct {
		unix int64
		code string
	}{{59, "287082"}, {1111111109, "081804"}, {1234567890, "005924"}} {
		step, ok := CheckTOTP(rfcSecret, v.code, time.Unix(v.unix, 0), 0)
		if !ok || step != v.unix/30 {
			t.Errorf("T=%d: step=%d ok=%v", v.unix, step, ok)
		}
	}
}

func TestTOTPSkewAndReplay(t *testing.T) {
	now := time.Unix(1234567890, 0)
	if _, ok := CheckTOTP(rfcSecret, "005924", now.Add(30*time.Second), 0); !ok {
		t.Error("code for now-30s should pass")
	}
	if _, ok := CheckTOTP(rfcSecret, "005924", now.Add(60*time.Second), 0); ok {
		t.Error("code for now-60s should fail")
	}
	step, ok := CheckTOTP(rfcSecret, "005924", now, 0)
	if !ok {
		t.Fatal("first use should pass")
	}
	if _, ok := CheckTOTP(rfcSecret, "005924", now, step); ok {
		t.Error("replay of the same step should fail")
	}
	if _, ok := CheckTOTP(rfcSecret, "00592", now, 0); ok {
		t.Error("short code should fail")
	}
}

func TestNewTOTPSecret(t *testing.T) {
	s, uri, err := NewTOTPSecret()
	if err != nil || len(s) != 20 {
		t.Fatalf("len=%d err=%v", len(s), err)
	}
	if !strings.HasPrefix(uri, "otpauth://totp/SheerGlass:") || !strings.Contains(uri, "issuer=SheerGlass") {
		t.Errorf("uri %q", uri)
	}
	if got := TOTPURI("a@b.c", rfcSecret); !strings.Contains(got, "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") {
		t.Errorf("uri %q", got)
	}
}

func TestSetupKeyIsTheURIsSecret(t *testing.T) {
	secret, _, err := NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	uri := TOTPURI("dana", secret)
	key, err := SetupKey(uri)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(uri)
	if got := strings.ReplaceAll(key, " ", ""); got != u.Query().Get("secret") || strings.Contains(key, "=") {
		t.Errorf("setup key %q, URI secret %q", key, u.Query().Get("secret"))
	}
	for _, g := range strings.Fields(key) {
		if len(g) > 4 {
			t.Errorf("group %q is longer than 4", g)
		}
	}
	var out strings.Builder
	if err := WriteEnrolment(&out, uri); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Setup key: " + key, "Account: dana   Issuer: SheerGlass", uri, "█", "Google Authenticator"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if _, err := SetupKey("https://x/?secret=ABC"); err == nil {
		t.Error("a non-otpauth URI gave a key")
	}
}
