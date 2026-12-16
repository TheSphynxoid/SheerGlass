package ui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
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

// TestShownOnceIsShown: what is shown only once is shown also when the page
// around it cannot be read. Otherwise it is lost, and for the authenticator
// the way in with it.
func TestShownOnceIsShown(t *testing.T) {
	f := newSecretsFixture(t)
	q := &request{} // nobody's: every read for the page fails
	const secret = "shown-once-0123456789"
	inv := &pages.InviteLink{URL: "http://box.example.net/invite/" + secret, Code: secret, Role: "viewer"}
	for _, tc := range []struct {
		name, list string
		with, bare func(w http.ResponseWriter, r *http.Request)
	}{
		{"token", `href="/tokens"`, func(w http.ResponseWriter, r *http.Request) {
			f.ui.tokensPageWith(w, r, q, http.StatusOK, nil, &pages.NewToken{Name: "ci", Token: secret})
		}, func(w http.ResponseWriter, r *http.Request) { f.ui.tokensPageWith(w, r, q, http.StatusOK, nil, nil) }},
		{"invite", `href="/members"`, func(w http.ResponseWriter, r *http.Request) {
			f.ui.membersPageWith(w, r, q, http.StatusOK, nil, inv)
		}, func(w http.ResponseWriter, r *http.Request) { f.ui.membersPageWith(w, r, q, http.StatusOK, nil, nil) }},
		{"operator invite", `href="/platform/accounts"`, func(w http.ResponseWriter, r *http.Request) {
			f.ui.platformAccountsWith(w, r, q, http.StatusOK, nil, nil, inv, nil)
		}, func(w http.ResponseWriter, r *http.Request) {
			f.ui.platformAccountsWith(w, r, q, http.StatusOK, nil, nil, nil, nil)
		}},
		{"webhook secret", `href="/notify"`, func(w http.ResponseWriter, r *http.Request) {
			f.ui.notifyPageWith(w, r, q, http.StatusOK, rotatedAnswer(w, "ops", secret))
		}, func(w http.ResponseWriter, r *http.Request) {
			f.ui.notifyPageWith(w, r, q, http.StatusOK, notifyAnswer{})
		}},
		{"new webhook", `href="/notify"`, func(w http.ResponseWriter, r *http.Request) {
			f.ui.notifyPageWith(w, r, q, http.StatusOK, channelCreatedAnswer(w, api.ChannelCreated{WebhookSecret: secret}))
		}, func(w http.ResponseWriter, r *http.Request) {
			f.ui.notifyPageWith(w, r, q, http.StatusOK, notifyAnswer{})
		}},
		{"box webhook secret", `href="/platform/notify"`, func(w http.ResponseWriter, r *http.Request) {
			f.ui.platformNotifyWith(w, r, q, http.StatusOK, rotatedAnswer(w, "ops", secret))
		}, func(w http.ResponseWriter, r *http.Request) {
			f.ui.platformNotifyWith(w, r, q, http.StatusOK, notifyAnswer{})
		}},
		{"authenticator", `href="/account"`, func(w http.ResponseWriter, r *http.Request) {
			f.ui.accountPageWith(w, r, q, http.StatusOK, nil, &pages.NewSeed{Key: secret, URI: "otpauth://totp/x"})
		}, func(w http.ResponseWriter, r *http.Request) { f.ui.accountPageWith(w, r, q, http.StatusOK, nil, nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			tc.with(w, httptest.NewRequest(http.MethodPost, "/", nil))
			b := w.Body.String()
			_, main, _ := strings.Cut(b, "<main")
			if w.Code != http.StatusOK || !strings.Contains(main, secret) || !strings.Contains(main, "could not be read") || !strings.Contains(main, tc.list) {
				t.Errorf("%d: the answer lacks the secret, the note or the link to the list: %s", w.Code, main)
			}
			if strings.Contains(main, "No token yet") || strings.Contains(main, "No channel yet") || strings.Contains(main, "No rule") || strings.Contains(main, "<table") {
				t.Error("the answer shows a list that was not read")
			}
			w = httptest.NewRecorder()
			tc.bare(w, httptest.NewRequest(http.MethodGet, "/", nil))
			if w.Code < 400 {
				t.Errorf("the page alone answers %d when it cannot be read", w.Code)
			}
		})
	}
}
