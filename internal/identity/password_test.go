package identity

import (
	"strings"
	"testing"
)

func TestPasswordRoundTrip(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=2,p=2$") {
		t.Fatalf("unexpected hash format: %q", h)
	}
	ok, err := CheckPassword(h, "correct horse battery")
	if err != nil || !ok {
		t.Fatalf("right password: ok=%v err=%v", ok, err)
	}
	ok, err = CheckPassword(h, "wrong horse battery")
	if err != nil || ok {
		t.Fatalf("wrong password: ok=%v err=%v", ok, err)
	}
	h2, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if h == h2 {
		t.Fatal("two hashes of the same password are identical")
	}
}

func TestCheckPasswordMalformed(t *testing.T) {
	for _, h := range []string{"$argon2id$v=19$garbage", "", "plain", "$argon2id$v=19$m=65536,t=2,p=2$!!$!!"} {
		if ok, err := CheckPassword(h, "pw"); err == nil || ok {
			t.Errorf("hash %q: ok=%v err=%v, want error", h, ok, err)
		}
	}
}
