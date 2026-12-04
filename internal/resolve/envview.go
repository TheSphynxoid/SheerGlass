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

var _ SecretSource = (*secrets.Vault)(nil)
