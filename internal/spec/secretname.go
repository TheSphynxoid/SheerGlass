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
// where SORT_KEY or PUBLIC_KEY doesn't.
var secretKeys = []string{"ACCESS", "API", "APP", "AUTH", "ENCRYPTION", "MASTER", "PRIVATE", "SECRET", "SIGNING"}

// LooksSecret reports whether envName, the name of an env variable, says that
// its value is a secret: DB_PASSWORD, API_TOKEN, AWS_SECRET_ACCESS_KEY. What is
// said about a secret (TOKEN_TTL, PASSWORD_MIN_LENGTH) is none.
func LooksSecret(envName string) bool {
	words := strings.FieldsFunc(strings.ToUpper(envName), func(r rune) bool { return r == '_' })
	for len(words) > 1 && strings.Trim(words[len(words)-1], "0123456789") == "" {
		words = words[:len(words)-1] // API_TOKEN_2
	}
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

// onlyReference is a value that is one reference and nothing else.
var onlyReference = regexp.MustCompile(`^\$\{[^{}]*\}$`)

// plainAnswers are values no secret has: the variable is a switch, or not set.
var plainAnswers = []string{"", "0", "1", "true", "false", "yes", "no", "on", "off"}

// LiteralSecret is an env variable whose name says that it is a secret and
// whose value is written in the spec.
type LiteralSecret struct {
	Name  string
	Where string // the service, or "job <name>"
}

// LiteralSecrets lists a's, services first, each by name.
func (a *App) LiteralSecrets() []LiteralSecret {
	var out []LiteralSecret
	add := func(where string, env map[string]string) {
		for _, n := range sortedKeys(env) {
			v := strings.TrimSpace(env[n])
			if LooksSecret(n) && !onlyReference.MatchString(v) && !slices.Contains(plainAnswers, strings.ToLower(v)) {
				out = append(out, LiteralSecret{n, where})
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
