package pages

import (
	"context"
	"strings"
	"testing"
)

// The query dialog says a read-only query runs as the owner only to whoever
// would run it so: secrets.read and deploy both (CanQueryWrite), not
// secrets.read alone.
func TestQueryDialogSaysWhoseQueryItIs(t *testing.T) {
	for _, tc := range []struct {
		reveal, write bool
		want          string
	}{
		{true, true, "It runs as the database's owner"},
		{true, false, "It runs as the database's read-only role"},
		{false, false, "It runs as the database's read-only role"},
	} {
		p := AppProps{Name: "galerie", Actions: AppActions{CanQuery: true, CanReveal: tc.reveal, CanQueryWrite: tc.write}}
		var b strings.Builder
		if err := queryDialog(p, 0, ResourceRow{Name: "db", Type: "postgres"}).Render(context.Background(), &b); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), tc.want) {
			t.Errorf("secrets.read %v, deploy too %v: the dialog does not say %q", tc.reveal, tc.write, tc.want)
		}
	}
}
