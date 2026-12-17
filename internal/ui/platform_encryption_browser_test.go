//go:build browser

package ui

// This test runs on the browser harness of the new web UI (browser_test.go,
// testdata/browser/driver.js), which comes with the merge of main: on the
// branch secrets-at-rest alone it does not build under the tag browser.

import (
	"context"
	"fmt"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The encryption page at a computer's and a phone's width: what is left to do
// comes first, its command is copied whole and fits the screen, and nothing
// scrolls sideways.
func TestBrowserEncryptionPage(t *testing.T) {
	t.Parallel()
	f := browserFixture(t)
	if _, err := store.Unscoped(f.st, "test: a scrub given up").ExecContext(context.Background(), `UPDATE at_rest SET scrub='pending'`); err != nil {
		t.Fatal(err)
	}
	for _, width := range []int{1280, 390} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			got := browse(t, f.uiFixture, f.client, "/platform/encryption", browseOpts{Width: width, Script: `
				const first = document.querySelector("main section.panel");
				out.first = first && first.querySelector("#encryption-todo-h") ? "todo" : "other";
				const copy = document.querySelector("#encryption-state-database [data-copy]");
				out.copy = copy ? copy.dataset.copy : "";
				const r = copy ? copy.getBoundingClientRect() : null;
				out.fits = String(!!r && r.right <= innerWidth + 0.5 && r.width >= 24 && r.height >= 24);
				out.wide = String(document.documentElement.scrollWidth > innerWidth);
				out.badges = String(document.querySelectorAll("main .need-badge").length);`})
			wantOut(t, got, map[string]string{"first": "todo", "fits": "true", "wide": "false",
				"copy": "sudo systemctl stop sheerglassd.socket sheerglassd && sudo -u sheerglass sheerglassd scrub; sudo systemctl start sheerglassd.socket sheerglassd"})
			if got.Out["badges"] == "0" || got.Out["badges"] == "" {
				t.Errorf("no badge on the page: %v", got.Out)
			}
		})
	}
}
