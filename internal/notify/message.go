package notify

import (
	"fmt"
	"html"
	"strings"
)

// Message is an event's text for a sender: a one-line subject, a plain
// text body and the same body as HTML (mail), and the two parts below the
// title for a service that takes one text: the event's body, and its link.
type Message struct {
	Subject, Text, HTML string
	Body, Link          string
}

// Title is the fixed copy of an event's title, one per kind. Its raiser
// stores it as e.Title. Line breaks in names are flattened, so a title is
// always one line.
func Title(e Event) string {
	// An app's kind raised with no app (the control plane's own backup, a
	// box event) has no app prefix.
	app := e.App
	if app == "" {
		app = e.AppID
	}
	if app != "" {
		app += ": "
	}
	node := e.NodeName
	if node == "" {
		node = e.Node
	}
	s := e.Subject
	var t string
	switch e.Kind {
	case DeployFailed:
		t = app + "deploy failed"
	case DeploySucceeded:
		t = app + "deployed"
	case ServiceDown:
		t = app + s + " is down"
	case ServiceRestarting:
		t = app + s + " keeps restarting"
	case ServiceUnhealthy:
		t = app + s + " is unhealthy"
	case ServiceRecovered:
		t = app + s + " recovered"
	case BackupFailed:
		t = app + "backup of " + s + " failed"
	case BackupMissed:
		t = app + "no backup of " + s + " for over a day"
	case BackupRecovered:
		t = app + "backup of " + s + " succeeded again"
	case JobFailed:
		t = app + "job " + s + " failed"
	case NodeDown:
		t = "node " + node + " is not responding"
	case NodeRecovered:
		t = "node " + node + " is back"
	case NodeApplyStuck:
		t = "node " + node + " has been applying its assignment for too long"
	case NodePullGivenUp:
		t = "node " + node + " gave up pulling an image of " + s
	case DiskLow:
		t = fmt.Sprintf("node %s: %s is %d%% full", node, s, e.Percent)
	case CleanupFailed:
		t = "node " + node + ": image cleanup failed"
	case CertExpiring:
		t = "certificate for " + s + " expires " + date(e)
	case TokenExpiring:
		t = "token " + s + " expires " + date(e)
	case ChannelDisabled:
		t = "channel " + s + " was turned off"
	case UpgradeAvailable:
		t = "SheerGlass " + s + " is available"
	case SecurityAffected:
		t = "this server has a known security problem, " + s
		if node != "" {
			t = "agent on " + node + ": known security problem, " + s
		}
	case SecurityFixed:
		t = "security problem " + s + " is fixed"
	case AuditBroken:
		if t = "the audit log does not check out"; e.severity() == Warning {
			t = "part of the audit log can't be checked"
		}
		if node != "" {
			// A node's word, which may be wrong itself.
			t = "node " + node + " says the audit log does not check out"
		}
	case AuditBoxBroken:
		if t = "the server's audit logs do not check out"; e.severity() == Warning {
			t = "part of the server's audit logs can't be checked"
		}
		if node != "" {
			t = "node " + node + " says the server's audit logs do not check out"
		}
	case AuditAccepted:
		t = "the problem with the audit log is over"
	case AuditBoxAccepted:
		t = "the problem with the server's audit logs is over"
	case ScrubPending:
		t = "the state database still holds plain text from before v0.20.0"
	case CodesGuessed:
		t = "someone who knows the password of account " + s + " is guessing its authenticator codes"
	case NodeInsecure:
		t = "node " + node + " polls the control plane over plain HTTP"
	case NodeNetworkConflict:
		t = "node " + node + ": " + s + ", which overlaps what the node uses"
	case PlainBackups:
		t = "older upgrade backups hold the state database as plain text"
	case NodeKeyChanged:
		if t = "node " + node + "'s key changed"; e.severity() == Critical {
			t = "node " + node + " has a new key to approve"
		}
	default:
		t = string(e.Kind) + ": " + s
	}
	return oneLine(t)
}

func date(e Event) string {
	if e.Expires.IsZero() {
		return "soon"
	}
	return e.Expires.UTC().Format("2006-01-02")
}

// oneLine replaces every line break and control character with a space, so
// a name cannot add a header line to a mail subject.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
}

// Render makes the message of e for organisation orgName ("" for a box
// event). The title is e.Title, or Title(e) when the event has none. The
// subject is the title after the organisation's name; the text is the
// title, e.Body and the link, as paragraphs; the HTML is the same text in
// <p>s, HTML-escaped, the link an <a> only when it is http(s).
func Render(e Event, orgName string) Message {
	title := oneLine(e.Title)
	if title == "" {
		title = Title(e)
	}
	prefix := "SheerGlass"
	if orgName != "" {
		prefix = oneLine(orgName)
	}
	m := Message{Subject: "[" + prefix + "] " + title}

	paras := []string{title}
	if b := strings.TrimSpace(e.Body); b != "" {
		paras = append(paras, b)
	}
	link := strings.TrimSpace(e.Link)
	text := paras
	if link != "" {
		text = append(text, link)
	}
	m.Body, m.Link = strings.TrimSpace(e.Body), link
	m.Text = strings.Join(text, "\n\n") + "\n"

	var h strings.Builder
	for _, p := range paras {
		h.WriteString("<p>")
		h.WriteString(strings.ReplaceAll(html.EscapeString(p), "\n", "<br>\n"))
		h.WriteString("</p>\n")
	}
	if link != "" {
		esc := html.EscapeString(link)
		if strings.HasPrefix(link, "https://") || strings.HasPrefix(link, "http://") {
			h.WriteString(`<p><a href="` + esc + `">` + esc + "</a></p>\n")
		} else {
			h.WriteString("<p>" + esc + "</p>\n")
		}
	}
	m.HTML = h.String()
	return m
}
