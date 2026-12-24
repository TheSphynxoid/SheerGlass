package spec

import (
	"regexp"
	"slices"
	"strings"
)

// secretWords end the name of a variable that holds a secret, as a word of
// their own or run together with the one before (PGPASSWORD).
var secretWords = []string{"PASSWORD", "PASSWD", "PASSPHRASE", "SECRET", "TOKEN", "APIKEY", "CREDENTIAL", "CREDENTIALS"}

// secretKeys are the words that make a last word KEY one that opens something,
// whatever its value. openKeys are those that make it one that doesn't: a
// database's or a cache's, or one that is meant to be public. Any other _KEY
// (STRIPE_KEY) goes by its value (looksDrawn).
var (
	secretKeys = []string{"ACCESS", "API", "APP", "AUTH", "ENCRYPTION", "MASTER", "PRIVATE", "SECRET", "SIGNING"}
	openKeys   = []string{"CACHE", "FOREIGN", "GROUP", "IDEMPOTENCY", "INDEX", "OBJECT", "PARTITION", "PRIMARY", "PUBLIC", "PUBLISHABLE", "ROUTING",
		"SHARD", "SITE", "SORT", "VERIFICATION"}
)

// drawnForm is the form of a key that a service gives out.
var drawnForm = regexp.MustCompile(`^[A-Za-z0-9_+/=.-]{16,}$`)

// looksDrawn reports whether v looks like a key that a service gave out and
// not like a name or a path: long, of one piece, with letters and digits.
func looksDrawn(v string) bool {
	return drawnForm.MatchString(v) && !pathForm.MatchString(v) && strings.ContainsAny(v, "0123456789") &&
		strings.ContainsFunc(v, func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' })
}

// pathForm is the path of a file, which may hold a secret and isn't one.
var pathForm = regexp.MustCompile(`^(/[A-Za-z0-9._-]+){2,}$`)

// nameWords is the words of an env variable's name, without a number at its
// end (API_TOKEN_2).
func nameWords(envName string) []string {
	words := strings.FieldsFunc(strings.ToUpper(envName), func(r rune) bool { return r == '_' })
	for len(words) > 1 && strings.Trim(words[len(words)-1], "0123456789") == "" {
		words = words[:len(words)-1]
	}
	return words
}

// LooksSecret reports whether envName, the name of an env variable, says that
// its value is a secret: DB_PASSWORD, API_TOKEN, AWS_SECRET_ACCESS_KEY. What is
// said about a secret (TOKEN_TTL, PASSWORD_MIN_LENGTH) is none.
func LooksSecret(envName string) bool {
	words := nameWords(envName)
	if len(words) == 0 {
		return false
	}
	last, before := words[len(words)-1], words[:len(words)-1]
	switch last {
	case "PASS", "PWD":
		return len(before) > 0 // PWD is the working directory
	case "KEY":
		return len(before) > 0 && slices.Contains(secretKeys, before[len(before)-1])
	case "BASE": // SECRET_KEY_BASE
		return len(before) > 1 && before[len(before)-1] == "KEY" && before[len(before)-2] == "SECRET"
	}
	return slices.ContainsFunc(secretWords, func(w string) bool { return strings.HasSuffix(last, w) })
}

// maybeKey reports whether envName is of a key that may open something or not.
func maybeKey(envName string) bool {
	words := nameWords(envName)
	return len(words) > 1 && words[len(words)-1] == "KEY" && !slices.Contains(openKeys, words[len(words)-2])
}

// The ways an address is written with a password in it.
var (
	// A URL.
	urlPassword = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^/?#\s:@]*:([^/?#\s]+)@`)
	// Go's MySQL driver: app:password@tcp(db:3306)/app.
	dsnPassword = regexp.MustCompile(`^[^\s:@/]+:(\S+)@(?:tcp|tcp6|unix)\(`)
	// Server=db;User=sa;Password=... and host=db user=app password=... Each
	// name is at the start or after a separator, and one that says where to
	// connect or as whom must be there too: a log format has neither.
	pairPassword = regexp.MustCompile(`(?i)(?:^|[;\s])\s*(?:password|pwd)\s*=\s*("[^"]*"|'[^']*'|[^;\s]+)`)
	// jdbc:sqlserver://db;user=sa;password=... and
	// jdbc:postgresql://db/app?user=a&password=...: after the address of a URL,
	// with a user beside it. A link to a page that asks for a password has none.
	paramPassword = regexp.MustCompile(`(?i)^\s*[a-z][a-z0-9+.:-]*://\S*[?&;](?:password|pwd)=([^&;#\s]+)`)
	paramUser     = regexp.MustCompile(`(?i)[?&;](?:user|username|uid|userid)=[^&;#\s]`)
	pairAddress   = regexp.MustCompile(`(?i)(?:^|[;\s])\s*(?:server|host|data source|address|addr|initial catalog|database|dbname)\s*=\s*[^;\s%{<]`)
)

// hasAddressPassword reports whether v is an address with a password written
// in it, and not one that a reference puts there, or a template's empty place.
func hasAddressPassword(v string) bool {
	written := func(m []string) bool { return !refRe.MatchString(m[1]) }
	if slices.ContainsFunc(urlPassword.FindAllStringSubmatch(v, -1), written) || slices.ContainsFunc(dsnPassword.FindAllStringSubmatch(v, -1), written) {
		return true
	}
	// A template's empty place isn't a password: %p, {password}, <password>, ***.
	real := func(m []string) bool {
		p := strings.Trim(m[1], `"'`)
		return written(m) && p != "" && !strings.ContainsAny(p[:1], "%{<*")
	}
	return pairAddress.MatchString(v) && slices.ContainsFunc(pairPassword.FindAllStringSubmatch(v, -1), real) ||
		paramUser.MatchString(v) && slices.ContainsFunc(paramPassword.FindAllStringSubmatch(v, -1), real)
}

// plainAnswers are values no secret has: the variable is a switch, or not set.
var plainAnswers = []string{"", "0", "1", "true", "false", "yes", "no", "on", "off"}

// LiteralSecret is an env variable that has a secret written in the spec, going
// by its name or by what its value looks like.
type LiteralSecret struct {
	Name      string
	Where     string // the service, or "job <name>"
	InAddress bool   // only the password in its URL or connection string is
}

// LiteralSecrets lists a's, services first, each by name. A value that is one
// reference is none: one the resolver knows (refRe), as any other ${...} is
// deployed as it stands.
func (a *App) LiteralSecrets() []LiteralSecret {
	var out []LiteralSecret
	add := func(where string, env map[string]string) {
		for _, n := range sortedKeys(env) {
			v := strings.TrimSpace(env[n])
			switch {
			case refRe.FindString(v) == v || slices.Contains(plainAnswers, strings.ToLower(v)):
			case LooksSecret(n) && !pathForm.MatchString(v) || maybeKey(n) && looksDrawn(v):
				out = append(out, LiteralSecret{Name: n, Where: where})
			case hasAddressPassword(v):
				out = append(out, LiteralSecret{Name: n, Where: where, InAddress: true})
			}
		}
	}
	for _, s := range sortedKeys(a.Services) {
		add(s, a.Services[s].Env)
	}
	for _, j := range sortedKeys(a.Jobs) {
		add("job "+j, a.Jobs[j].Env)
	}
	return out
}
