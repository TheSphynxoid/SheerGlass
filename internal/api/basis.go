package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The proposal basis (Ruling 10): what a proposal's actions were judged
// against. It is computed, never stored apart from the proposal: an action
// runs only while the basis it carries is the app's basis now.

// Basis is the state a proposal's actions depend on.
type Basis struct {
	AppID              string     `json:"app_id"`
	AppName            string     `json:"app_name"`
	DeploymentID       string     `json:"deployment_id"`
	DeploymentState    string     `json:"deployment_state"`
	SpecHash           string     `json:"spec_hash"`
	EnvGen             string     `json:"env_gen"`
	SecretNamesGen     string     `json:"secret_names_gen"`
	Grant              BasisGrant `json:"grant"`
	BindingsHash       string     `json:"bindings_hash"`
	AgentsSettingsHash string     `json:"agents_settings_hash"`
}

// BasisGrant is the agent access a basis was computed for.
type BasisGrant struct {
	ID          string   `json:"id"`
	Scopes      []string `json:"scopes"`
	Apps        []string `json:"apps"` // nil: every app
	Mode        string   `json:"mode"`
	AutoActions []string `json:"auto_actions"`
}

// basisEffects are the basis fields an action of each method may change
// itself (Ruling 11): after it ends, a basis that changed only in these
// fields is carried to the next action. A method not here changes none.
var basisEffects = map[string][]string{
	"Deploy":    {"deployment_id", "deployment_state", "spec_hash"},
	"Redeploy":  {"deployment_id", "deployment_state"},
	"SetEnv":    {"env_gen"},
	"ResetEnv":  {"env_gen"},
	"SetSecret": {"secret_names_gen"},
}

// hash is the SHA-256 of b's canonical JSON, in hex.
func (b Basis) hash() (string, error) {
	j, err := marshalCanonical(b)
	if err != nil {
		return "", err
	}
	return sha256Hex(string(j)), nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// hashLines is the SHA-256 of the sorted lines, each ended by a newline.
func hashLines(lines []string) string {
	l := slices.Clone(lines)
	slices.Sort(l)
	var b strings.Builder
	for _, s := range l {
		b.WriteString(s)
		b.WriteByte('\n')
	}
	return sha256Hex(b.String())
}

// sortedCopy is s sorted, nil kept nil.
func sortedCopy(s []string) []string {
	if s == nil {
		return nil
	}
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}

// basisOf computes the basis of the app with id appID, seen through sc, for
// a (an agent): its name, latest deployment and spec, env overrides, secret
// names, a's access, a's person's bindings in the organisation and the
// organisation's agents.* settings. An app sc does not see is KindNotFound.
func (s *Service) basisOf(ctx context.Context, sc *store.Scoped, a Actor, appID string) (Basis, error) {
	if !a.IsAgent() {
		return Basis{}, errors.New("api: basis: the actor is not an agent")
	}
	apps, err := sc.Apps(ctx)
	if err != nil {
		return Basis{}, err
	}
	b := Basis{AppID: appID}
	for _, ap := range apps {
		if ap.ID == appID {
			b.AppName = ap.Name
		}
	}
	if b.AppName == "" {
		return Basis{}, serviceErr(KindNotFound, "app not found")
	}
	app := b.AppName
	deps, err := sc.DeploymentsLimit(ctx, app, 1)
	if err != nil {
		return Basis{}, err
	}
	if len(deps) > 0 {
		b.DeploymentID, b.DeploymentState = deps[0].ID, deps[0].State
	}
	raw, _, err := sc.LatestSpec(ctx, app)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return Basis{}, err
	default:
		b.SpecHash = sha256Hex(string(raw))
	}
	ovs, err := sc.Overrides(ctx, app)
	if err != nil {
		return Basis{}, err
	}
	var env []string
	for _, o := range ovs {
		env = append(env, strconv.Quote(o.Path)+"="+strconv.Quote(o.Value))
	}
	b.EnvGen = hashLines(env)
	ms, err := s.vault.List(ctx, sc, app)
	if err != nil {
		return Basis{}, err
	}
	var names []string
	for _, m := range ms {
		names = append(names, m.Name)
	}
	b.SecretNamesGen = hashLines(names)
	g, err := s.st.Grant(ctx, a.GrantID)
	if err != nil {
		return Basis{}, fmt.Errorf("api: basis: the agent's access: %w", err)
	}
	mode := g.Mode
	if mode != store.ModeAuto {
		mode = store.ModeCareful
	}
	b.Grant = BasisGrant{ID: g.ID, Scopes: sortedCopy(g.Scopes), Apps: sortedCopy(g.Apps), Mode: mode,
		AutoActions: sortedCopy(g.AutoActions)}
	if b.Grant.Scopes == nil {
		b.Grant.Scopes = []string{}
	}
	if b.Grant.AutoActions == nil {
		b.Grant.AutoActions = []string{}
	}
	bs, err := sc.Bindings(ctx, a.Account)
	if err != nil {
		return Basis{}, err
	}
	var bl []string
	for _, rb := range bs {
		bl = append(bl, strings.Join([]string{rb.RoleID, rb.ScopeKind, rb.ScopeID}, "|"))
	}
	b.BindingsHash = hashLines(bl)
	snap, err := s.snapshot(ctx, a.Org)
	if err != nil {
		return Basis{}, err
	}
	agents := []string{"agents.max_grant_days=" + strconv.Itoa(snap.AgentMaxGrantDays)}
	for _, m := range sortedCopy(snap.AgentExtraRisky) {
		agents = append(agents, "agents.extra_risky="+m)
	}
	b.AgentsSettingsHash = hashLines(agents)
	return b, nil
}
