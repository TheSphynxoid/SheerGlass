package resolve

import (
	"context"

	"github.com/TheSphynxoid/sheerglass/internal/secrets"
)

// EnvVar is one variable as shown to users. Value is masked when Secret;
// real secret values live only in Container.Env.
type EnvVar struct {
	Name       string `json:"name"`
	Value      string `json:"value"`
	Source     string `json:"source"` // "platform" | "file" | "dashboard" | "resource" | "secret" | "expose"
	Secret     bool   `json:"secret"`
	Overridden bool   `json:"overridden"` // a dashboard override set it
	Conflict   bool   `json:"conflict"`   // the file also sets it, to a different value
	// Unseen: an agent set this value without approval and no person has
	// set or confirmed it since (the API fills it in).
	Unseen bool `json:"unseen,omitempty"`
	// UnseenSHA256, of an unseen variable, is the hex SHA-256 of its value
	// as set (before any reference in it is expanded): what confirming it
	// names, so that a value changed since is not confirmed unseen.
	UnseenSHA256 string `json:"unseen_sha256,omitempty"`
	// UnseenWhy, when set, is why an unseen variable counts as one although
	// it may have been seen (an entry of the audit log can't be opened).
	UnseenWhy string `json:"unseen_why,omitempty"`
}

func (e envEntry) view(name string) EnvVar {
	v := EnvVar{Name: name, Value: e.value, Source: e.source, Secret: e.secret,
		Overridden: e.overridden, Conflict: e.conflict}
	if v.Secret {
		v.Value = secrets.MaskedDisplay
	}
	return v
}

// EnvView returns each service's variables, sorted by name, with their
// sources and secrets masked. It resolves the same data as Resolve.
func EnvView(ctx context.Context, in Input) (map[string][]EnvVar, error) {
	_, env, err := Resolve(ctx, in)
	if err != nil {
		return nil, err
	}
	return env, nil
}

var _ SecretSource = secrets.Source{}
