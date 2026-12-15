package atrest

import (
	"strings"
	"testing"
)

func TestHashKeepsPurposesApart(t *testing.T) {
	k := testKey(t)
	h := k.Hash("request", "text")
	// Pinned, against a value computed with another HMAC: a change would
	// recreate containers and void pending approvals.
	if want := "h1.0102030405060708.a8b9e71a4df88538b548cf564108c8597ed5b783dd699919f9d2a632762e7afb"; h != want {
		t.Errorf("Hash = %s, want %s", h, want)
	}
	if k.Hash("request", "text") != h {
		t.Error("the hash of one text changes")
	}
	otherSecret := testSecret()
	otherSecret[0] ^= 1
	other, err := NewKey(testID, otherSecret)
	if err != nil {
		t.Fatal(err)
	}
	for what, got := range map[string]string{
		"another purpose":               k.Hash("command", "text"),
		"no purpose":                    k.Hash("", "text"),
		"another text":                  k.Hash("request", "text2"),
		"purpose and text split anew":   k.Hash("requestt", "ext"),
		"purpose and text split anew 2": k.Hash("reques", "ttext"),
		"another key":                   other.Hash("request", "text"),
	} {
		if got == h {
			t.Errorf("%s: the same hash", what)
		}
	}
}

func TestHashMatchesPlainAndKeyed(t *testing.T) {
	k := testKey(t)
	other, _, err := RandomKey()
	if err != nil {
		t.Fatal(err)
	}
	const text = "sha256:made-up"
	h := k.Hash("config", text)
	for _, c := range []struct {
		what, purpose, stored string
		want                  bool
	}{
		{"the text itself", "config", text, true},
		{"its hash", "config", h, true},
		{"its hash for another purpose", "request", h, false},
		{"its hash under another key", "config", other.Hash("config", text), false},
		{"another text", "config", text + "x", false},
		{"part of the text", "config", text[:8], false},
		{"another text's hash", "config", k.Hash("config", text+"x"), false},
		{"a cut hash", "config", h[:len(h)-1], false},
		{"a longer hash", "config", h + "0", false},
		{"the hash in capitals", "config", strings.ToUpper(h), false},
		{"another key's id on the hash", "config", strings.Replace(h, testID.String(), other.ID().String(), 1), false},
		{"nothing", "config", "", false},
	} {
		if got := k.HashMatches(c.purpose, c.stored, text); got != c.want {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
	}
}
