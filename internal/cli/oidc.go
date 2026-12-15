package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// deploy --oidc runs in a GitHub Actions job. It proves itself with the
// job's OIDC token, never with the config file or a token of its own,
// and follows the deploy with the follow handle the answer carries. Both
// are secrets: in a job (GITHUB_ACTIONS=true) each is masked once, with
// ::add-mask::, before anything else is printed, and neither is printed
// otherwise, errors included.

// The job's OIDC token endpoint, as GitHub Actions gives it to a job with
// "permissions: id-token: write".
const (
	envTokenURL  = "ACTIONS_ID_TOKEN_REQUEST_URL"
	envTokenAuth = "ACTIONS_ID_TOKEN_REQUEST_TOKEN"
)

const (
	// ciHoldWait is how long deploy --oidc waits for a held deploy's
	// approval: the server's lifetime of an approval hold.
	ciHoldWait = 15 * time.Minute
	// ciHoldPoll is how often it asks about the approval.
	ciHoldPoll = 5 * time.Second
	// ciNetTries is how many failures in a row to reach the server a
	// follow rides out before it gives up.
	ciNetTries = 3
)

// A CI deploy's states, as the follow route reads them.
const (
	ciHeld       = "held"
	ciStarted    = "started"
	ciUnchanged  = "unchanged"
	ciSuperseded = "superseded"
	ciExpired    = "expired"
	ciFailed     = "failed"
)

// errCIOlder is what an unknown CI route means.
var errCIOlder = errors.New("this server is older than v0.19.0: CI deploys need v0.19.0 or later")

// ciErr marks an error of a CI command: an unknown route there means a
// server older than CI deploys, and, when tokenless (deploy --oidc, which
// sends no saved token), a 401 is not about the saved token.
type ciErr struct {
	err       error
	tokenless bool
}

func (e *ciErr) Error() string { return e.err.Error() }
func (e *ciErr) Unwrap() error { return e.err }

// missingOIDC is the failure of a job without a token endpoint: no
// permissions: id-token: write, or not a GitHub Actions job at all.
func missingOIDC(name string) error {
	return usageErr{fmt.Sprintf(`no GitHub OIDC token: the job needs "permissions: id-token: write" (%s is unset)`, name)}
}

// fetchOIDC asks the job's token endpoint for an OIDC token for audience:
// GET $ACTIONS_ID_TOKEN_REQUEST_URL&audience=<url-escaped audience> with
// "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN"; the answer is
// {"value": <jwt>}. Its errors carry neither the request token nor the
// endpoint's address or answer, only its status.
func fetchOIDC(ctx context.Context, env func(string) string, hc *http.Client, audience string) (string, error) {
	u, auth := env(envTokenURL), env(envTokenAuth)
	if u == "" {
		return "", missingOIDC(envTokenURL)
	}
	if auth == "" {
		return "", missingOIDC(envTokenAuth)
	}
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u+sep+"audience="+url.QueryEscape(audience), nil)
	if err != nil {
		return "", fmt.Errorf("%s is not a URL", envTokenURL)
	}
	req.Header.Set("Authorization", "bearer "+auth)
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("GitHub's OIDC token endpoint: %w", withoutURL(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub's OIDC token endpoint answered %s", resp.Status)
	}
	var v struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&v); err != nil || !tokenShaped(v.Value, "") {
		return "", errors.New("GitHub's OIDC token endpoint answered no token")
	}
	return v.Value, nil
}

// withoutURL is err without the address of the request it is about.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// tokenShaped reports whether s is a bearer credential of the expected
// form: prefix, then only letters, digits and "-_.". A value with anything
// else (a line break, a space) could break the ::add-mask:: line, so it is
// never used or printed.
func tokenShaped(s, prefix string) bool {
	rest, ok := strings.CutPrefix(s, prefix)
	if !ok || rest == "" || len(s) > 16<<10 {
		return false
	}
	for _, r := range rest {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

// getenv is the environment variable k (c.Getenv, or the process's).
func (c *CLI) getenv(k string) string {
	if c.Getenv != nil {
		return c.Getenv(k)
	}
	return os.Getenv(k)
}

// mask has GitHub Actions hide secret in the job's log from now on: in a
// job, it prints ::add-mask::<secret>, and nothing elsewhere.
func (c *CLI) mask(secret string) {
	if c.getenv("GITHUB_ACTIONS") == "true" {
		fmt.Fprintf(c.Stdout, "::add-mask::%s\n", secret)
	}
}

// oidcDeploy is a deploy --oidc command line.
type oidcDeploy struct {
	server, org, app, spec string
	images                 map[string]string
	timeout                time.Duration
}

// ciOrigin is the origin of --server, which must be the box's public
// address: https, a host, no path. The audience is it with /ci.
func ciOrigin(server string) (string, error) {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.Fragment != "" {
		return "", usageErr{"deploy --oidc: --server must be the box's public address, https://<public.hostname>"}
	}
	return "https://" + strings.ToLower(u.Host), nil
}

// deployOIDC sends the deploy with the job's token, waits for a held
// deploy's approval and sends it again with a fresh token, then follows
// it to its end.
func (c *CLI) deployOIDC(ctx context.Context, o oidcDeploy) error {
	origin, err := ciOrigin(o.server)
	if err != nil {
		return err
	}
	req := api.CIDeployRequest{Org: o.org, App: o.app, Images: o.images}
	if o.spec != "" {
		raw, err := os.ReadFile(o.spec)
		if err != nil {
			return err
		}
		req.Spec = string(raw)
	}
	hc := c.httpClient
	if hc == nil {
		hc = &http.Client{}
	}
	cl := api.NewClient(origin, "")
	cl.HTTP = hc
	audience := origin + "/ci"
	res, err := c.sendCI(ctx, cl, audience, "", req)
	if err != nil {
		return err
	}
	if res.State == ciHeld {
		fmt.Fprintf(c.Stdout, "waiting for approval: %s\n", res.ApprovalURL)
		if err := c.awaitCIApproval(ctx, cl, res.Follow); err != nil {
			return err
		}
		fmt.Fprintln(c.Stdout, "approved; sending the deploy again with the approval")
		if res, err = c.sendCI(ctx, cl, audience, res.ApprovalID, req); err != nil {
			return err
		}
		if res.State == ciHeld {
			return errors.New("the server held the approved deploy again")
		}
	}
	return c.followCI(ctx, cl, o.app, res, o.timeout)
}

// sendCI fetches a fresh token from the job, masks it, sends the deploy
// with it (and the approval, unless ""), and masks the answer's follow
// handle.
func (c *CLI) sendCI(ctx context.Context, cl *api.Client, audience, approval string, req api.CIDeployRequest) (api.CIDeployResponse, error) {
	jwt, err := fetchOIDC(ctx, c.getenv, cl.HTTP, audience)
	if err != nil {
		return api.CIDeployResponse{}, err
	}
	c.mask(jwt)
	res, err := cl.DeployFromCI(ctx, jwt, approval, req)
	if err != nil {
		return api.CIDeployResponse{}, &ciErr{err: err, tokenless: true}
	}
	if !tokenShaped(res.Follow, "sgf_") {
		return api.CIDeployResponse{}, errors.New("the server's answer carries no follow handle")
	}
	c.mask(res.Follow)
	fmt.Fprintf(c.Stdout, "CI deploy %s %s\n", res.ID, res.State)
	for _, w := range res.Warnings {
		fmt.Fprintf(c.Stdout, "warning: %s\n", w)
	}
	return res, nil
}

// followErr is a failure to read the follow route: an expired handle is
// said in words, never shown.
func followErr(err error) error {
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
		return errors.New("the deploy's follow handle stopped working (it lasts 30 minutes); see the app's deployments in SheerGlass")
	}
	return &ciErr{err: err, tokenless: true}
}

// readFollow reads the follow route, riding out ciNetTries failures in a
// row to reach the server (counted in *fails); an answer of the server is
// never retried.
func readFollow(ctx context.Context, cl *api.Client, handle string, fails *int) (api.CIFollowView, bool, error) {
	v, err := cl.FollowCI(ctx, handle)
	if err == nil {
		*fails = 0
		return v, true, nil
	}
	var ae *api.Error
	if !errors.As(err, &ae) && ctx.Err() == nil && *fails < ciNetTries {
		*fails++
		return v, false, nil
	}
	return v, false, followErr(err)
}

// awaitCIApproval polls a held deploy every ciHoldPoll until its approval
// is approved (nil) or denied, expired or used (an approval_refused
// failure), or ciHoldWait passes.
func (c *CLI) awaitCIApproval(ctx context.Context, cl *api.Client, handle string) error {
	clk := c.clock()
	deadline := clk.Now().Add(ciHoldWait)
	fails := 0
	for {
		if err := clk.Sleep(ctx, ciHoldPoll); err != nil {
			return err
		}
		v, ok, err := readFollow(ctx, cl, handle, &fails)
		if err != nil {
			return err
		}
		if ok && v.State != ciHeld {
			return fmt.Errorf("the held CI deploy of %s is %s: %s", v.App, v.State, orDash(v.Error))
		}
		if a := v.Approval; ok && a != nil {
			switch a.State {
			case "approved":
				return nil
			case "denied":
				return codedErr{api.CodeApprovalRefused, "the deploy's approval was denied"}
			case "expired":
				return codedErr{api.CodeApprovalRefused, "the deploy's approval expired before anyone approved it; re-run the job to ask again"}
			case "used":
				return codedErr{api.CodeApprovalRefused, "the deploy's approval was already used"}
			}
		}
		if !clk.Now().Before(deadline) {
			return codedErr{api.CodeApprovalRefused, fmt.Sprintf("no one approved the deploy within %s; re-run the job to ask again", ciHoldWait)}
		}
	}
}

// followCI follows the deploy res through its handle until it ends: its
// deployment done (nil) or failed, the deploy unchanged or superseded
// (nil: a newer deploy of the app was accepted), expired or failed; or
// timeout passes.
func (c *CLI) followCI(ctx context.Context, cl *api.Client, app string, res api.CIDeployResponse, timeout time.Duration) error {
	if res.State == ciUnchanged {
		fmt.Fprintf(c.Stdout, "unchanged: %s already runs these images and this spec; nothing was deployed\n", app)
		return nil
	}
	clk := c.clock()
	deadline := clk.Now().Add(timeout)
	every := c.PollInterval
	if every <= 0 {
		every = DefaultPollInterval
	}
	started, fails := "", 0
	for {
		v, ok, err := readFollow(ctx, cl, res.Follow, &fails)
		if err != nil {
			return err
		}
		if ok {
			d := v.Deployment
			if d != nil && d.ID != started {
				started = d.ID
				fmt.Fprintf(c.Stdout, "deployment %s started\n", d.ID)
			}
			switch v.State {
			case ciStarted:
				switch {
				case d == nil:
				case d.State == api.DeployDone:
					fmt.Fprintf(c.Stdout, "deployment %s done\n", d.ID)
					if d.CI != nil && d.CI.SHA != "" {
						fmt.Fprintf(c.Stdout, "deployed %s at %s\n", app, shortCommit(d.CI.SHA))
					} else {
						fmt.Fprintf(c.Stdout, "deployed %s\n", app)
					}
					return nil
				case d.State == api.DeployFailed:
					return fmt.Errorf("deployment %s failed: %s", d.ID, d.Error)
				}
			case ciUnchanged:
				fmt.Fprintf(c.Stdout, "unchanged: %s already runs these images and this spec; nothing was deployed\n", app)
				return nil
			case ciSuperseded:
				fmt.Fprintf(c.Stdout, "superseded: a newer CI deploy of %s was accepted before this one started; it deploys instead\n", app)
				return nil
			case ciExpired:
				return fmt.Errorf("the CI deploy of %s waited 30 minutes in its queue and expired: %s", app, orDash(v.Error))
			case ciFailed:
				return fmt.Errorf("the CI deploy of %s failed: %s", app, orDash(v.Error))
			}
		}
		if !clk.Now().Before(deadline) {
			if started != "" {
				return fmt.Errorf("deployment %s timed out after %s, still running; see the app in SheerGlass", started, timeout)
			}
			return fmt.Errorf("the CI deploy of %s did not start within %s; see the app in SheerGlass", app, timeout)
		}
		if err := clk.Sleep(ctx, every); err != nil {
			return err
		}
	}
}
