package agent

import (
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// The key refusal is read from its code; only a server older than codes
// is matched on its text.
func TestKeyProofRequiredReadsTheCode(t *testing.T) {
	cases := []struct {
		ae   api.Error
		want bool
	}{
		{api.Error{Status: 400, Code: api.CodeKeyProofRequired, Message: "reworded in a later release"}, true},
		{api.Error{Status: 400, Code: api.CodeInvalid, Message: api.ErrKeyProofRequired}, false},
		{api.Error{Status: 400, Message: api.ErrKeyProofRequired}, true},
		{api.Error{Status: 400, Message: "bad request body"}, false},
	}
	for _, c := range cases {
		if got := keyProofRequired(&c.ae); got != c.want {
			t.Errorf("%+v: %v, want %v", c.ae, got, c.want)
		}
	}
}
