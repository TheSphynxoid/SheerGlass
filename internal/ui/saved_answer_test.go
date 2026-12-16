package ui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// TestSavedButNotReadBack: what was saved is told as saved, also when the
// page cannot be read again for the answer. An error there would make a
// person do it twice.
func TestSavedButNotReadBack(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	q := &request{} // nobody's: every read for the answer fails
	for _, tc := range []struct {
		name, to string
		want     []string
		answer   func(w http.ResponseWriter, r *http.Request)
	}{
		{"settings", "#settings-preview", []string{"Saved. Reload the page to see it.", "the tunnel was not told"}, func(w http.ResponseWriter, r *http.Request) {
			f.ui.renderSaved(w, r, q, "general", &pages.SettingsSaved{}, []string{"the tunnel was not told"})
		}},
		{"settings, nothing to save", "#settings-preview", []string{"nothing was saved"}, func(w http.ResponseWriter, r *http.Request) {
			f.ui.renderSaved(w, r, q, "general", nil, nil)
		}},
		{"checklist", "#overview-notice", []string{"Done. Reload the page to see it.", "the tunnel was not told"}, func(w http.ResponseWriter, r *http.Request) {
			f.ui.answer(w, r, q, []string{"the tunnel was not told"}, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", nil)
			r.Header.Set("HX-Request", "true")
			w := httptest.NewRecorder()
			tc.answer(w, r)
			if w.Code != http.StatusOK || w.Header().Get("HX-Retarget") != tc.to || w.Header().Get("HX-Reswap") != "innerHTML" {
				t.Errorf("%d to %q, want 200 to %s", w.Code, w.Header().Get("HX-Retarget"), tc.to)
			}
			for _, want := range tc.want {
				if !strings.Contains(w.Body.String(), want) {
					t.Errorf("the answer lacks %q: %s", want, w.Body)
				}
			}
		})
	}
	// A plain post of the settings goes to the page, as one that was read does.
	w := httptest.NewRecorder()
	f.ui.renderSaved(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/", nil), q, "general", &pages.SettingsSaved{}, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/settings/general" {
		t.Errorf("plain: %d to %q", w.Code, w.Header().Get("Location"))
	}
}
