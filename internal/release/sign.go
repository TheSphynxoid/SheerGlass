// Package release holds the pure primitives for signed SheerGlass releases:
// ed25519 key and signature handling, the SHA256SUMS format and release.json.
// Offline root keys sign a bundle of signing keys; a CI signing key signs
// SHA256SUMS.
//
// # The security notice
//
// It also reads the security notice (ParseNotice, Notice.Check), the list of
// security fixes that comes with each release. A server reads the lists of
// releases made years after it, and can't be corrected, so whoever changes
// the list or its format keeps to this:
//
//   - Within format 1, keys may be added anywhere, and nothing else changes.
//     Servers ignore a key they don't know, so a new one may only inform. One
//     that changed whether a version is affected, another severity, or
//     another meaning of a key needs a new format.
//   - A new format is published beside format 1, as another release asset,
//     and format 1 is kept up to date. A server that finds only a newer
//     format answers "unknown" for good.
//   - No object holds two keys that are equal, or differ only in case, not
//     even under a key that servers don't know: the whole list is refused.
//     Data such as a person's name is therefore a value, never a key.
//   - The limits stay: 256 KiB, 500 fixes, 32 levels, "format" and "serial"
//     as whole numbers without an exponent, and the characters that texts may
//     hold (accented letters as one character, no links, no "@").
//   - Ranges follow the tags, also one that was never released: someone may
//     have built it.
//   - "fixed" names the first version with the fix in each minor that got it.
//     Such a version vouches for the later ones of its own minor only. It
//     also names vX.Y.0, if the minor had the fix from the start and
//     "fixed_from" names it, or an affected version of that minor comes
//     later.
//   - "fixed_from" is required. Look at the newest tag: if it doesn't have
//     the fix, write "". Otherwise name the version in which the newest minor
//     got it. It claims that every higher version, in any minor, has the fix.
//     Where it is "" without need, later minors are "unknown".
//
// A version that no range covers is safe only before the first range, from
// "fixed_from" on, or from a fix in its own minor on. Most mistakes
// therefore give "unknown" or "affected", or the list is refused. What no
// server can see: a lowest range that is missing or starts too late; a flaw
// that came back in a minor after its fix, where the new range is missing or
// starts too late; and a version in "fixed" or "fixed_from" that doesn't
// have the fix. "releasesign notice-rule" compares the list with the history
// of every tag; docs/releasing.md says what it can't prove.
package release

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// ParsePublicKeys reads one base64 ed25519 public key per line. Blank lines
// and lines starting with # are skipped. At least one key is required.
func ParsePublicKeys(b []byte) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(line)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("public key on line %d is not a base64 ed25519 key", i+1)
		}
		keys = append(keys, ed25519.PublicKey(raw))
	}
	if len(keys) == 0 {
		return nil, errors.New("no public keys")
	}
	return keys, nil
}

// ParsePrivateKey reads a base64 64-byte ed25519 private key. Errors never
// carry the input.
func ParsePrivateKey(b []byte) (ed25519.PrivateKey, error) {
	raw, err := decodeLine(b)
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return nil, errors.New("not a base64 ed25519 private key")
	}
	priv := ed25519.PrivateKey(raw)
	if !priv.Public().(ed25519.PublicKey).Equal(ed25519.NewKeyFromSeed(priv.Seed()).Public()) {
		return nil, errors.New("private key is inconsistent")
	}
	return priv, nil
}

// EncodePublicKey is the one-line base64 form of a public key.
func EncodePublicKey(k ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(k) }

// EncodePrivateKey is the one-line base64 form of a private key.
func EncodePrivateKey(k ed25519.PrivateKey) string { return base64.StdEncoding.EncodeToString(k) }

// Sign returns the signature file for msg: base64 of the signature and a newline.
func Sign(priv ed25519.PrivateKey, msg []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg)) + "\n")
}

// VerifyAny reports nil when sigFile holds a valid signature of msg under at
// least one of keys.
func VerifyAny(keys []ed25519.PublicKey, msg, sigFile []byte) error {
	sig, err := decodeLine(sigFile)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("malformed signature")
	}
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, msg, sig) {
			return nil
		}
	}
	return errors.New("signature does not verify under any trusted key")
}

// VerifyRelease runs the first two steps of the chain: the signing-key bundle
// must be signed by a root key, and SHA256SUMS by a key in that bundle. It
// returns the parsed sums. Checking the downloaded files against them is the
// caller's job.
func VerifyRelease(roots []ed25519.PublicKey, signingKeys, signingKeysSig, sums, sumsSig []byte) (Sums, error) {
	if err := VerifyAny(roots, signingKeys, signingKeysSig); err != nil {
		return nil, fmt.Errorf("signing-keys.pub: %w", err)
	}
	keys, err := ParsePublicKeys(signingKeys)
	if err != nil {
		return nil, fmt.Errorf("signing-keys.pub: %w", err)
	}
	if err := VerifyAny(keys, sums, sumsSig); err != nil {
		return nil, fmt.Errorf("SHA256SUMS: %w", err)
	}
	return ParseSums(sums)
}

// decodeLine decodes the one-line base64 format: one optional trailing
// newline, no other line break, canonical (strict) base64.
func decodeLine(b []byte) ([]byte, error) {
	s := strings.TrimSuffix(string(b), "\n")
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("not a single line")
	}
	return base64.StdEncoding.Strict().DecodeString(s)
}
