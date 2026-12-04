package identity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"time"
)

const (
	totpSecretLen = 20
	totpPeriod    = 30
	totpDigits    = 6
	totpIssuer    = "SheerGlass"
)

// NewTOTPSecret returns a fresh 20-byte secret and its otpauth URI. The
// account label in the URI is empty; use TOTPURI to name it.
func NewTOTPSecret() (secret []byte, uri string, err error) {
	secret = make([]byte, totpSecretLen)
	if _, err := rand.Read(secret); err != nil {
		return nil, "", fmt.Errorf("identity: totp secret: %w", err)
	}
	return secret, TOTPURI("", secret), nil
}

// TOTPURI builds the otpauth:// URI an authenticator app scans.
func TOTPURI(account string, secret []byte) string {
	q := url.Values{}
	q.Set("secret", base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret))
	q.Set("issuer", totpIssuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + totpIssuer + ":" + url.PathEscape(account) + "?" + q.Encode()
}

func totpCode(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, bin%1000000)
}

// CheckTOTP accepts a code for the steps around now (one either side) and
// refuses any step at or below lastStep, so a code works once. It returns the
// matched step for the caller to store as the new lastStep.
func CheckTOTP(secret []byte, code string, now time.Time, lastStep int64) (step int64, ok bool) {
	if len(code) != totpDigits || len(secret) == 0 {
		return 0, false
	}
	cur := now.Unix() / totpPeriod
	for s := cur - 1; s <= cur+1; s++ {
		if s <= lastStep || s < 0 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(totpCode(secret, s)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}
