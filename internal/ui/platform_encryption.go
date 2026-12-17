package ui

import (
	"net/http"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The operator's Encryption page: what is encrypted at rest and what is
// left to do, as `sheerglass platform encryption` prints it (the same
// api.EncryptionView.Facts), each with the command that finishes it on the
// box. It only reads: the work is done by box commands. The platform guard
// answers anyone but an operator 404, and the service checks the operator
// flag again.

// platformEncryptionPage is /platform/encryption.
func (u *UI) platformEncryptionPage(w http.ResponseWriter, r *http.Request, q *request) {
	v, err := u.svc.Encryption(r.Context(), q.actor)
	if err != nil {
		internalError(w, err)
		return
	}
	p := pages.PlatformEncryptionProps{Layout: u.platformShell(r, q, "Encryption", "platform-encryption")}
	for _, f := range v.Facts(time.Now()) {
		row := pages.EncryptionFact{ID: "encryption-" + strings.ToLower(strings.ReplaceAll(f.Topic, " ", "-")), Topic: f.Topic, State: f.State}
		if pages.IsCommand(f.Do) {
			row.Command = f.Do
		} else {
			row.Step = f.Do
			if strings.Contains(f.Do, " in docs/install.md") {
				row.Doc = "/docs/install.md"
			}
		}
		switch f.Kind {
		case api.FactTodo:
			row.Badge, row.Word = components.BadgeNeutral, "To do"
			p.Todo = append(p.Todo, row)
			continue
		case api.FactWaiting:
			row.Badge, row.Word = components.BadgeAccent, "Under way"
		case api.FactChoice:
			row.Badge, row.Word = components.BadgeNeutral, "Choice"
		case api.FactNotice:
			row.Badge, row.Word = components.BadgeAccent, "Option"
		default:
			row.Badge, row.Word = components.BadgeOK, "Done"
		}
		p.Rest = append(p.Rest, row)
	}
	render(w, r, http.StatusOK, pages.PlatformEncryption(p))
}
