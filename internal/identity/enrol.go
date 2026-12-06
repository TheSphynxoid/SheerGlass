package identity

import (
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/qr"
)

// SetupKey is the secret of an otpauth:// URI as an authenticator app's
// "setup key": base32 in groups of four, upper case, no padding.
func SetupKey(uri string) (string, error) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "otpauth" {
		return "", fmt.Errorf("identity: not an otpauth URI")
	}
	s := strings.ToUpper(strings.ReplaceAll(u.Query().Get("secret"), " ", ""))
	if s == "" {
		return "", fmt.Errorf("identity: the URI has no secret")
	}
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(s[i:min(i+4, len(s))])
	}
	return b.String(), nil
}

// WriteEnrolment prints a new seed for a terminal: its QR code, the setup
// key, the account and the URI. Callers print it only where the seed is
// shown once. The key is there so nothing depends on the QR code.
func WriteEnrolment(w io.Writer, uri string) error {
	key, err := SetupKey(uri)
	if err != nil {
		return err
	}
	account := ""
	if u, err := url.Parse(uri); err == nil {
		account = strings.TrimPrefix(strings.TrimPrefix(u.Path, "/"), totpIssuer+":")
	}
	if art, err := qr.Terminal(uri); err == nil {
		fmt.Fprintf(w, "\n%s\n", art)
	} else {
		fmt.Fprintln(w, "\n(no QR code: use the setup key)")
	}
	fmt.Fprintf(w, "Setup key: %s\n", key)
	fmt.Fprintf(w, "Account: %s   Issuer: %s   Type: time-based, 6 digits, 30 s\n\n", account, totpIssuer)
	fmt.Fprintf(w, "    %s\n\n", uri)
	fmt.Fprintln(w, "Google Authenticator: + → Scan a QR code, or Enter a setup key.")
	return nil
}
