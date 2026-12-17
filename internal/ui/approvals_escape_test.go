package ui

import (
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// The approval page shows the request body with bidirectional and other
// invisible format characters escaped, so that a value reads as it is.
func TestApprovalBodyEscapesFormatCharacters(t *testing.T) {
	masked := []byte("{\"method\":\"PUT\",\"path\":{\"app\":\"blog\"},\"body\":{\"value\":\"https://good.example.net\u202e/ten.live//:sptth\u200b\u2066x\"}}")
	row := approvalRow(api.HoldView{ID: "h1", Masked: masked})
	for _, r := range []string{"\u202e", "\u200b", "\u2066"} {
		if strings.Contains(row.Body, r) {
			t.Errorf("the body carries %U raw: %q", []rune(r)[0], row.Body)
		}
	}
	for _, want := range []string{`\u202E`, `\u200B`, `\u2066`, "https://good.example.net"} {
		if !strings.Contains(row.Body, want) {
			t.Errorf("the body lacks %s: %q", want, row.Body)
		}
	}
}
